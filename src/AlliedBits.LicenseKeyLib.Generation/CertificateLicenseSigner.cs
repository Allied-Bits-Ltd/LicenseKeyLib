// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib.Generation;

/// <summary>
/// Signs with the private key of a certificate. The key is obtained once from its provider and never exported.
/// The signer is not required to be thread-safe, because signing providers may not be.
/// </summary>
/// <remarks>
/// Errors: a problem with an argument the caller passed (no private key on the certificate given to
/// <see cref="FromCertificate"/>, a refused CA list or suite) is an <see cref="ArgumentException"/>; a problem with the
/// content of a store or file (<see cref="FromStore"/>, <see cref="FromPkcs12File"/>) is an
/// <see cref="InvalidOperationException"/>. Null or malformed arguments are refused before the signer takes ownership
/// of anything; a certificate list that is refused afterwards is disposed when the signer would own it.
/// </remarks>
public sealed class CertificateLicenseSigner : ILicenseSigner, IDisposable
{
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

            var cas = new List<X509Certificate2>();
            var current = signer;
            while (true)
            {
                if (IsSelfIssued(current))
                {
                    break;
                }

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

            var result = Create(signer, [.. cas], true, suite, fromContent: true);
            kept.Clear();
            return result;
        }
        finally
        {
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
}
