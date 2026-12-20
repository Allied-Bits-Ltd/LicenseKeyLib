// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace AlliedBits.LicenseKeyLib.Generation;

/// <summary>
/// Signs with the private key of a certificate. The key is obtained once from its provider and never exported.
/// The signer is not required to be thread-safe, because signing providers may not be.
/// </summary>
/// <remarks>
/// Errors: a problem with an argument the caller passed (no private key on the certificate given to
/// <see cref="FromCertificate"/>, a refused CA list or suite) is an <see cref="ArgumentException"/>; a problem with the
/// content of a store or file (<see cref="FromStore"/>, <see cref="FromPkcs12File"/>, <see cref="FromPemFiles"/>) is an
/// <see cref="InvalidOperationException"/>. Null or malformed arguments are refused before the signer takes ownership
/// of anything; a certificate list that is refused afterwards is disposed when the signer would own it.
/// </remarks>
public sealed class CertificateLicenseSigner : ILicenseSigner, IDisposable
{
    private const string EcOid = "1.2.840.10045.2.1";
    private const string RsaOid = "1.2.840.113549.1.1.1";

    private readonly ECDsa? _ecdsa;
    private readonly RSA? _rsa;
    private readonly bool _ownsCertificates;
    private readonly X509Certificate2[] _caCertificates;
    private bool _disposed;

    private CertificateLicenseSigner(
        X509Certificate2 certificate,
        X509Certificate2[] caCertificates,
        bool ownsCertificates,
        SignatureSuite suite,
        ECDsa? ecdsa,
        RSA? rsa)
    {
        Certificate = certificate;
        _caCertificates = caCertificates;
        _ownsCertificates = ownsCertificates;
        Suite = suite;
        _ecdsa = ecdsa;
        _rsa = rsa;
    }

    /// <inheritdoc/>
    public X509Certificate2 Certificate { get; }

    /// <inheritdoc/>
    public IReadOnlyList<X509Certificate2> CaCertificates => _caCertificates;

    /// <inheritdoc/>
    public SignatureSuite Suite { get; }

    /// <summary>Creates a signer from a certificate that has a private key.</summary>
    /// <param name="certificate">The signer certificate.</param>
    /// <param name="caCertificates">CA certificates to embed, ordered from the signer's issuer towards the root; the root is not included.</param>
    /// <param name="ownsCertificates">When <see langword="true"/>, the signer disposes the certificate and the CA certificates.</param>
    /// <param name="suite">The suite; when <see langword="null"/>, the default for the key.</param>
    /// <returns>The signer.</returns>
    /// <exception cref="ArgumentException">The certificate has no private key (<c>no-private-key</c>), no suite fits the key (<c>no-default-suite</c>), the suite does not fit the key, or the CA list holds a null element (<c>null-ca-certificate</c>) or a self-issued certificate (<c>root-in-ca-certificates</c>).</exception>
    public static CertificateLicenseSigner FromCertificate(
        X509Certificate2 certificate,
        IEnumerable<X509Certificate2>? caCertificates = null,
        bool ownsCertificates = false,
        SignatureSuite? suite = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        var cas = caCertificates is null ? [] : caCertificates.ToArray();
        try
        {
            CheckCaCertificates(cas);
            return Create(certificate, cas, ownsCertificates, suite, fromContent: false);
        }
        catch when (ownsCertificates)
        {
            DisposeAll(certificate, cas);
            throw;
        }
    }

    /// <summary>Creates a signer from a certificate in an operating-system store; the key stays in its provider.</summary>
    /// <param name="location">The store location.</param>
    /// <param name="thumbprint">The SHA-1 (40 digits) or SHA-256 (64 digits) thumbprint; separators are ignored.</param>
    /// <param name="caCertificates">CA certificates to embed, ordered towards the root; the signer takes ownership of them.</param>
    /// <param name="suite">The suite; when <see langword="null"/>, the default for the key.</param>
    /// <returns>The signer, which owns the certificate it found.</returns>
    /// <exception cref="ArgumentException">The thumbprint is malformed (<c>thumbprint</c>), the suite does not fit, or the CA list is refused as in <see cref="FromCertificate"/>.</exception>
    /// <exception cref="InvalidOperationException">No certificate, several certificates, no private key, or no default suite (<c>certificate-not-found</c>, <c>multiple-certificates</c>, <c>no-private-key</c>, <c>no-default-suite</c>).</exception>
    public static CertificateLicenseSigner FromStore(
        StoreLocation location,
        string thumbprint,
        IEnumerable<X509Certificate2>? caCertificates = null,
        SignatureSuite? suite = null)
    {
        var normalized = NormalizeThumbprint(thumbprint);
        var cas = caCertificates is null ? [] : caCertificates.ToArray();
        X509Certificate2? found = null;
        try
        {
            CheckCaCertificates(cas);
            using var store = new X509Store(StoreName.My, location);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            var matches = new List<X509Certificate2>();
            foreach (var candidate in store.Certificates)
            {
                var hash = normalized.Length == 40
                    ? candidate.Thumbprint
                    : candidate.GetCertHashString(HashAlgorithmName.SHA256);
                if (string.Equals(hash, normalized, StringComparison.OrdinalIgnoreCase))
                {
                    matches.Add(candidate);
                }
                else
                {
                    candidate.Dispose();
                }
            }

            if (matches.Count == 0)
            {
                throw new InvalidOperationException("certificate-not-found");
            }

            if (matches.Count > 1)
            {
                DisposeAll(null, matches);
                throw new InvalidOperationException("multiple-certificates");
            }

            found = matches[0];
            return Create(found, cas, true, suite, fromContent: true);
        }
        catch
        {
            found?.Dispose();
            DisposeAll(null, cas);
            throw;
        }
    }

    /// <summary>Creates a signer from a PKCS#12 (PFX) file.</summary>
    /// <param name="path">The file path.</param>
    /// <param name="password">The file password, or <see langword="null"/> when there is none.</param>
    /// <param name="suite">The suite; when <see langword="null"/>, the default for the key.</param>
    /// <returns>The signer, which owns the certificates it keeps. The CA certificates are the non-self-issued certificates that lead from the signer towards the root; the root is not embedded.</returns>
    /// <exception cref="ArgumentException">The suite does not fit the key.</exception>
    /// <exception cref="InvalidOperationException">No certificate with a private key, several, or no default suite (<c>no-private-key</c>, <c>multiple-private-keys</c>, <c>no-default-suite</c>).</exception>
    /// <exception cref="CryptographicException">The file cannot be read, for example because the password is wrong.</exception>
    public static CertificateLicenseSigner FromPkcs12File(string path, string? password, SignatureSuite? suite = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        var flags = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
        var all = X509CertificateLoader.LoadPkcs12CollectionFromFile(path, password, flags, Pkcs12LoaderLimits.Defaults);
        var pool = new List<X509Certificate2>(all);
        var kept = new List<X509Certificate2>();
        try
        {
            var withKey = pool.Where(c => c.HasPrivateKey).ToList();
            if (withKey.Count == 0)
            {
                throw new InvalidOperationException("no-private-key");
            }

            if (withKey.Count > 1)
            {
                throw new InvalidOperationException("multiple-private-keys");
            }

            var signer = withKey[0];
            kept.Add(signer);
            pool.Remove(signer);
            var cas = TakeIssuerPath(signer, pool, kept);
            var result = Create(signer, cas, true, suite, fromContent: true);
            kept.Clear();
            return result;
        }
        finally
        {
            DisposeAll(null, kept);
            DisposeAll(null, pool);
        }
    }

    /// <summary>Creates a signer from a PEM certificate file and a PEM private-key file.</summary>
    /// <param name="certificatePath">
    /// A file with one or more <c>CERTIFICATE</c> blocks: the signer certificate and, optionally, its CA certificates in
    /// any order. Text around the blocks, other block types and a UTF-8 byte-order mark are ignored.
    /// </param>
    /// <param name="privateKeyPath">
    /// A file with exactly one private-key block: PKCS#8 (<c>PRIVATE KEY</c>), encrypted PKCS#8
    /// (<c>ENCRYPTED PRIVATE KEY</c>), or an unencrypted traditional <c>EC PRIVATE KEY</c> or <c>RSA PRIVATE KEY</c>.
    /// Other block types are ignored, so the same file may be passed for both paths.
    /// </param>
    /// <param name="password">The password of an encrypted PKCS#8 key; ignored for an unencrypted key.</param>
    /// <param name="suite">The suite; when <see langword="null"/>, the default for the key.</param>
    /// <returns>
    /// The signer, which owns the certificates it keeps. The signer certificate is the one whose public key matches the
    /// private key. The CA certificates are the non-self-issued certificates that lead from the signer towards the root;
    /// the root is not embedded, and other certificates are ignored.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// A path is null or empty, a file is not ASCII or UTF-8 (<c>unsupported-encoding</c>, for a UTF-16 byte-order mark),
    /// the key is encrypted and the password is null (<c>password-required</c>), the key is in
    /// another format (<c>unsupported-key-format</c>, for example a legacy <c>Proc-Type: 4,ENCRYPTED</c> key), or the suite
    /// does not fit the key.
    /// </exception>
    /// <exception cref="InvalidOperationException">
    /// No certificate (<c>certificate-not-found</c>), no key block or several (<c>no-private-key</c>,
    /// <c>multiple-private-keys</c>), no certificate or two different certificates with the key's public key
    /// (<c>key-mismatch</c>, <c>multiple-certificates</c>; the second is the case of a renewed certificate for the same key
    /// in the same file, while the same certificate listed twice is taken once), or no default suite
    /// (<c>no-default-suite</c>).
    /// </exception>
    /// <exception cref="CryptographicException">A block cannot be decoded, for example because the password is wrong.</exception>
    /// <exception cref="IOException">A file cannot be read.</exception>
    /// <exception cref="UnauthorizedAccessException">A file cannot be opened for reading.</exception>
    public static CertificateLicenseSigner FromPemFiles(
        string certificatePath,
        string privateKeyPath,
        string? password = null,
        SignatureSuite? suite = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(certificatePath);
        ArgumentException.ThrowIfNullOrEmpty(privateKeyPath);

        var pool = ReadPemCertificates(certificatePath);
        var kept = new List<X509Certificate2>();
        AsymmetricAlgorithm? key = null;
        try
        {
            if (pool.Count == 0)
            {
                throw new InvalidOperationException("certificate-not-found");
            }

            key = ReadPemPrivateKey(privateKeyPath, password, pool);
            var matches = pool.Where(c => HasPublicKeyOf(c, key)).ToList();

            // The same certificate listed twice (for example a chain file that starts with the signer, appended to the
            // signer's own file) counts once; the extra copies stay in the pool and are disposed with it.
            matches = [.. matches.DistinctBy(c => Convert.ToHexString(c.RawData))];
            if (matches.Count == 0)
            {
                throw new InvalidOperationException("key-mismatch");
            }

            if (matches.Count > 1)
            {
                throw new InvalidOperationException("multiple-certificates");
            }

            var publicOnly = matches[0];
            pool.Remove(publicOnly);
            kept.Add(publicOnly);
            var signer = key switch
            {
                ECDsa ecdsa => publicOnly.CopyWithPrivateKey(ecdsa),
                _ => publicOnly.CopyWithPrivateKey((RSA)key),
            };
            kept.Add(signer);
            var cas = TakeIssuerPath(signer, pool, kept);
            kept.Remove(publicOnly);
            publicOnly.Dispose();

            var result = Create(signer, cas, true, suite, fromContent: true);
            kept.Clear();
            return result;
        }
        finally
        {
            key?.Dispose();
            DisposeAll(null, kept);
            DisposeAll(null, pool);
        }
    }

    /// <inheritdoc/>
    /// <exception cref="ObjectDisposedException">The signer is disposed.</exception>
    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        switch (Suite)
        {
            case SignatureSuite.EcdsaP256Sha256:
                return _ecdsa!.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            case SignatureSuite.EcdsaP384Sha384:
                return _ecdsa!.SignData(data, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            case SignatureSuite.EcdsaP521Sha512:
                return _ecdsa!.SignData(data, HashAlgorithmName.SHA512, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            case SignatureSuite.RsaPssSha256:
                return _rsa!.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            case SignatureSuite.RsaPssSha384:
                return _rsa!.SignData(data, HashAlgorithmName.SHA384, RSASignaturePadding.Pss);
            case SignatureSuite.RsaPkcs1Sha256:
                return _rsa!.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            default:
                throw new InvalidOperationException("key-mismatch");
        }
    }

    /// <summary>Disposes the private-key objects and, when owned, the certificates. Calling it again has no effect.</summary>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _ecdsa?.Dispose();
        _rsa?.Dispose();
        if (_ownsCertificates)
        {
            DisposeAll(Certificate, _caCertificates);
        }
    }

    internal static string NormalizeThumbprint(string thumbprint)
    {
        ArgumentNullException.ThrowIfNull(thumbprint);
        var digits = new char[thumbprint.Length];
        var count = 0;
        foreach (var c in thumbprint)
        {
            if (c is (>= '0' and <= '9') or (>= 'a' and <= 'f') or (>= 'A' and <= 'F'))
            {
                digits[count++] = char.ToUpperInvariant(c);
            }
        }

        if (count is not (40 or 64))
        {
            throw new ArgumentException("thumbprint: expected 40 or 64 hex digits", nameof(thumbprint));
        }

        return new string(digits, 0, count);
    }

    private static CertificateLicenseSigner Create(
        X509Certificate2 certificate,
        X509Certificate2[] cas,
        bool ownsCertificates,
        SignatureSuite? suite,
        bool fromContent)
    {
        if (!certificate.HasPrivateKey)
        {
            throw NoPrivateKey(fromContent);
        }

        SignatureSuite chosen;
        if (suite is null)
        {
            var def = SignatureSuites.DefaultFor(certificate);
            if (def is null)
            {
                throw fromContent
                    ? new InvalidOperationException("no-default-suite")
                    : new ArgumentException("no-default-suite", nameof(certificate));
            }

            chosen = def.Value;
        }
        else
        {
            if (!SignatureSuites.IsCompatible(suite.Value, certificate, out var reason))
            {
                throw new ArgumentException(reason, nameof(suite));
            }

            chosen = suite.Value;
        }

        var isEc = chosen is SignatureSuite.EcdsaP256Sha256 or SignatureSuite.EcdsaP384Sha384 or SignatureSuite.EcdsaP521Sha512;
        ECDsa? ecdsa = null;
        RSA? rsa = null;
        if (isEc)
        {
            ecdsa = certificate.GetECDsaPrivateKey();
        }
        else
        {
            rsa = certificate.GetRSAPrivateKey();
        }

        if (ecdsa is null && rsa is null)
        {
            throw NoPrivateKey(fromContent);
        }

        return new CertificateLicenseSigner(certificate, cas, ownsCertificates, chosen, ecdsa, rsa);
    }

    private static Exception NoPrivateKey(bool fromContent, string paramName = "certificate") =>
        fromContent ? new InvalidOperationException("no-private-key") : new ArgumentException("no-private-key", paramName);

    private static void CheckCaCertificates(X509Certificate2[] caCertificates)
    {
        foreach (var ca in caCertificates)
        {
            if (ca is null)
            {
                throw new ArgumentException("null-ca-certificate", nameof(caCertificates));
            }

            if (IsSelfIssued(ca))
            {
                throw new ArgumentException("root-in-ca-certificates", nameof(caCertificates));
            }
        }
    }

    /// <summary>
    /// Moves the non-self-issued certificates that lead from the signer towards the root from the pool to
    /// <paramref name="kept"/>, and returns them in that order. A self-issued signer has no CA certificates.
    /// </summary>
    private static X509Certificate2[] TakeIssuerPath(X509Certificate2 signer, List<X509Certificate2> pool, List<X509Certificate2> kept)
    {
        var cas = new List<X509Certificate2>();
        var current = signer;
        while (!IsSelfIssued(current))
        {
            var issuer = pool.FirstOrDefault(c =>
                !IsSelfIssued(c) && c.SubjectName.RawData.AsSpan().SequenceEqual(current.IssuerName.RawData));
            if (issuer is null)
            {
                break;
            }

            pool.Remove(issuer);
            kept.Add(issuer);
            cas.Add(issuer);
            current = issuer;
        }

        return [.. cas];
    }

    /// <summary>Reads a text file as UTF-8, with every byte-order mark (U+FEFF) turned into a line break.</summary>
    /// <remarks>The caller clears the returned characters; the raw bytes are cleared here.</remarks>
    private static char[] ReadPemText(string path, string paramName)
    {
        var bytes = File.ReadAllBytes(path);
        try
        {
            if (bytes is [0xFF, 0xFE, ..] or [0xFE, 0xFF, ..])
            {
                throw new ArgumentException("unsupported-encoding", paramName);
            }

            var text = Encoding.UTF8.GetChars(bytes);
            text.AsSpan().Replace('\uFEFF', '\n');
            return text;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static List<X509Certificate2> ReadPemCertificates(string certificatePath)
    {
        var text = ReadPemText(certificatePath, nameof(certificatePath));
        var certificates = new List<X509Certificate2>();
        try
        {
            ReadOnlySpan<char> rest = text;
            while (PemEncoding.TryFind(rest, out var fields))
            {
                if (rest[fields.Label].SequenceEqual(PemLabels.Certificate))
                {
                    var der = new byte[fields.DecodedDataLength];
                    if (!Convert.TryFromBase64Chars(rest[fields.Base64Data], der, out var written))
                    {
                        throw new CryptographicException("bad-certificate");
                    }

                    certificates.Add(X509CertificateLoader.LoadCertificate(der.AsSpan(0, written)));
                }

                rest = rest[fields.Location.End..];
            }

            return certificates;
        }
        catch
        {
            DisposeAll(null, certificates);
            throw;
        }
        finally
        {
            Array.Clear(text);
        }
    }

    private static AsymmetricAlgorithm ReadPemPrivateKey(string privateKeyPath, string? password, List<X509Certificate2> certificates)
    {
        var text = ReadPemText(privateKeyPath, nameof(privateKeyPath));
        try
        {
            ReadOnlySpan<char> all = text;

            // Legacy OpenSSL encryption puts RFC 1421 headers into the block, which PemEncoding does not find.
            if (HasLegacyEncryptedKey(all))
            {
                throw new ArgumentException("unsupported-key-format", nameof(privateKeyPath));
            }

            Range? block = null;
            var label = string.Empty;
            var offset = 0;
            while (PemEncoding.TryFind(all[offset..], out var fields))
            {
                var found = all[offset..][fields.Label];
                if (found.EndsWith("PRIVATE KEY", StringComparison.Ordinal))
                {
                    if (!found.SequenceEqual(PemLabels.Pkcs8)
                        && !found.SequenceEqual(PemLabels.EncryptedPkcs8)
                        && !found.SequenceEqual(PemLabels.EcPrivateKey)
                        && !found.SequenceEqual(PemLabels.RsaPrivateKey))
                    {
                        throw new ArgumentException("unsupported-key-format", nameof(privateKeyPath));
                    }

                    if (block is not null)
                    {
                        throw new InvalidOperationException("multiple-private-keys");
                    }

                    block = new Range(offset + fields.Location.Start.Value, offset + fields.Location.End.Value);
                    label = found.ToString();
                }

                offset += fields.Location.End.Value;
            }

            if (block is null)
            {
                throw new InvalidOperationException("no-private-key");
            }

            var encrypted = label == PemLabels.EncryptedPkcs8;
            if (encrypted && password is null)
            {
                throw new ArgumentException("password-required", nameof(password));
            }

            // A traditional block names its algorithm. PKCS#8 names it inside the (possibly encrypted) structure, so try
            // the algorithms of the certificates first; a wrong password fails for each, and the last error propagates.
            bool[] tryEc = label switch
            {
                PemLabels.EcPrivateKey => [true],
                PemLabels.RsaPrivateKey => [false],
                _ => certificates.Any(c => c.GetKeyAlgorithm() == RsaOid) && !certificates.Any(c => c.GetKeyAlgorithm() == EcOid)
                    ? [false, true]
                    : [true, false],
            };
            var pem = all[block.Value];
            for (var i = 0; ; i++)
            {
                AsymmetricAlgorithm key = tryEc[i] ? ECDsa.Create() : RSA.Create();
                try
                {
                    if (encrypted)
                    {
                        key.ImportFromEncryptedPem(pem, password);
                    }
                    else
                    {
                        key.ImportFromPem(pem);
                    }

                    return key;
                }
                catch (CryptographicException) when (i < tryEc.Length - 1)
                {
                    key.Dispose();
                }
                catch
                {
                    key.Dispose();
                    throw;
                }
            }
        }
        finally
        {
            Array.Clear(text);
        }
    }

    /// <summary>Whether a private-key block carries a legacy <c>Proc-Type:</c> header; text outside the blocks is not searched.</summary>
    private static bool HasLegacyEncryptedKey(ReadOnlySpan<char> text)
    {
        const string Begin = "-----BEGIN ";
        const string End = "-----END ";
        const string Dashes = "-----";
        var rest = text;
        while (true)
        {
            var begin = rest.IndexOf(Begin, StringComparison.Ordinal);
            if (begin < 0)
            {
                return false;
            }

            rest = rest[(begin + Begin.Length)..];
            var labelEnd = rest.IndexOf(Dashes, StringComparison.Ordinal);
            if (labelEnd < 0)
            {
                return false;
            }

            var label = rest[..labelEnd];
            rest = rest[(labelEnd + Dashes.Length)..];
            var end = rest.IndexOf(End, StringComparison.Ordinal);
            var body = end < 0 ? rest : rest[..end];
            if (label.EndsWith("PRIVATE KEY", StringComparison.Ordinal) && body.Contains("Proc-Type:", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (end < 0)
            {
                return false;
            }

            rest = rest[(end + End.Length)..];
        }
    }

    /// <summary>
    /// Whether the certificate holds the public key of <paramref name="key"/>. The public parameters are compared, not the
    /// SubjectPublicKeyInfo bytes, so that equivalent encodings match (an RSA AlgorithmIdentifier with or without NULL
    /// parameters, for example). A certificate whose key cannot be read does not match.
    /// </summary>
    private static bool HasPublicKeyOf(X509Certificate2 certificate, AsymmetricAlgorithm key)
    {
        try
        {
            switch (key)
            {
                case ECDsa ecdsa:
                {
                    using var other = certificate.GetECDsaPublicKey();
                    if (other is null)
                    {
                        return false;
                    }

                    var a = ecdsa.ExportParameters(false);
                    var b = other.ExportParameters(false);
                    return SameNamedCurve(a.Curve, b.Curve) && SameInteger(a.Q.X, b.Q.X) && SameInteger(a.Q.Y, b.Q.Y);
                }

                case RSA rsa:
                {
                    using var other = certificate.GetRSAPublicKey();
                    if (other is null)
                    {
                        return false;
                    }

                    var a = rsa.ExportParameters(false);
                    var b = other.ExportParameters(false);
                    return SameInteger(a.Modulus, b.Modulus) && SameInteger(a.Exponent, b.Exponent);
                }

                default:
                    return false;
            }
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool SameNamedCurve(ECCurve a, ECCurve b)
    {
        if (!a.IsNamed || !b.IsNamed)
        {
            return false;
        }

        return a.Oid.Value is { } x && b.Oid.Value is { } y
            ? x == y
            : string.Equals(a.Oid.FriendlyName, b.Oid.FriendlyName, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Compares two unsigned big-endian integers, ignoring leading zero bytes.</summary>
    private static bool SameInteger(byte[]? a, byte[]? b)
    {
        if (a is null || b is null)
        {
            return false;
        }

        var x = a.AsSpan().TrimStart((byte)0);
        var y = b.AsSpan().TrimStart((byte)0);
        return x.SequenceEqual(y);
    }

    private static bool IsSelfIssued(X509Certificate2 c) =>
        c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData);

    private static void DisposeAll(X509Certificate2? first, IEnumerable<X509Certificate2?> others)
    {
        first?.Dispose();
        foreach (var c in others)
        {
            c?.Dispose();
        }
    }

    private static class PemLabels
    {
        public const string Certificate = "CERTIFICATE";
        public const string Pkcs8 = "PRIVATE KEY";
        public const string EncryptedPkcs8 = "ENCRYPTED PRIVATE KEY";
        public const string EcPrivateKey = "EC PRIVATE KEY";
        public const string RsaPrivateKey = "RSA PRIVATE KEY";
    }
}
