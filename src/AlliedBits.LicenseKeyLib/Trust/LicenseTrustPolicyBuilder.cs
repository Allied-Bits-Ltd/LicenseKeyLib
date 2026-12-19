// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib;

/// <summary>Collects the settings of a <see cref="LicenseTrustPolicy"/>. Not thread-safe; <see cref="Build"/> snapshots everything.</summary>
public sealed class LicenseTrustPolicyBuilder
{
    private readonly List<byte[]> _roots = [];
    private readonly List<(byte[] SignerDer, byte[] Spki, byte[][] CaDers)> _referenced = [];
    private readonly List<(byte[] Hash, DateOnly? Cutoff, ulong[] Allowed)> _distrusted = [];
    private readonly HashSet<ulong> _revoked = [];
    private HashSet<SignatureSuite> _suites = [.. DefaultSuites];
    private string? _eku;

    private static SignatureSuite[] DefaultSuites =>
    [
        SignatureSuite.EcdsaP256Sha256,
        SignatureSuite.EcdsaP384Sha384,
        SignatureSuite.EcdsaP521Sha512,
        SignatureSuite.RsaPssSha256,
        SignatureSuite.RsaPssSha384,
    ];

    /// <summary>Pins a root certificate. It must be self-issued and a CA, must not repeat an extension, and must meet the minimum algorithm strength.</summary>
    /// <param name="root">The root certificate (only its DER bytes are kept).</param>
    /// <returns>This builder.</returns>
    public LicenseTrustPolicyBuilder AddRoot(X509Certificate2 root)
    {
        ArgumentNullException.ThrowIfNull(root);
        CheckRoot(root, nameof(root));
        AddRootDer(root.RawData);
        return this;
    }

    /// <summary>Pins a root certificate given as DER. It must be self-issued and a CA, must not repeat an extension, and must meet the minimum algorithm strength.</summary>
    /// <remarks>The bytes must be exactly one DER-encoded certificate: PEM text and trailing bytes are refused (<c>bad-certificate</c>). Use <see cref="AddRootPem"/> for PEM.</remarks>
    /// <param name="der">The DER encoding.</param>
    /// <returns>This builder.</returns>
    public LicenseTrustPolicyBuilder AddRoot(ReadOnlySpan<byte> der)
    {
        var copy = der.ToArray();
        CheckRootDer(copy, nameof(der));
        AddRootDer(copy);
        return this;
    }

    /// <summary>Pins every certificate found in PEM text (one or more CERTIFICATE blocks).</summary>
    /// <remarks>
    /// Each block must decode to exactly one DER-encoded certificate, with no trailing bytes (<c>bad-certificate</c>).
    /// Text around the blocks is ignored, and so is a byte-order mark (U+FEFF) at the start of the text or directly before
    /// <c>-----BEGIN</c>, as text editors put it at the start of a file and <see cref="System.Text.Encoding.GetString(byte[])"/>
    /// keeps it. A U+FEFF inside a block makes that block unreadable.
    /// </remarks>
    /// <param name="pem">The PEM text.</param>
    /// <returns>This builder.</returns>
    public LicenseTrustPolicyBuilder AddRootPem(string pem)
    {
        ArgumentNullException.ThrowIfNull(pem);
        var found = new List<byte[]>();

        // A byte-order mark directly before "-----BEGIN" hides the block from PemEncoding. Only such marks (at the start
        // of the text or of a concatenated file) are removed; one inside a block is left to make the block unreadable.
        var rest = pem.TrimStart('\uFEFF').Replace("\uFEFF-----BEGIN", "-----BEGIN", StringComparison.Ordinal).AsSpan();
        while (PemEncoding.TryFind(rest, out var fields))
        {
            if (rest[fields.Label].SequenceEqual("CERTIFICATE"))
            {
                try
                {
                    found.Add(Convert.FromBase64String(rest[fields.Base64Data].ToString()));
                }
                catch (FormatException)
                {
                    throw new ArgumentException("bad-certificate", nameof(pem));
                }
            }

            rest = rest[fields.Location.End..];
        }

        if (found.Count == 0)
        {
            throw new ArgumentException("bad-certificate", nameof(pem));
        }

        foreach (var der in found)
        {
            CheckRootDer(der, nameof(pem));
        }

        foreach (var der in found)
        {
            AddRootDer(der);
        }

        return this;
    }

    /// <summary>Sets the extended key usage OID that signer certificates must carry; a later call replaces it.</summary>
    /// <param name="oid">A dotted-decimal OID.</param>
    /// <returns>This builder.</returns>
    public LicenseTrustPolicyBuilder RequireSignerEku(string oid)
    {
        ArgumentNullException.ThrowIfNull(oid);
        if (!IsValidOid(oid))
        {
            throw new ArgumentException("bad-oid", nameof(oid));
        }

        _eku = oid;
        return this;
    }

    /// <summary>Replaces the allowed suites (the default is 1 to 5).</summary>
    /// <param name="suites">At least one defined suite.</param>
    /// <returns>This builder.</returns>
    public LicenseTrustPolicyBuilder AllowSuites(params SignatureSuite[] suites)
    {
        ArgumentNullException.ThrowIfNull(suites);
        if (suites.Length == 0)
        {
            throw new ArgumentException("no-suites", nameof(suites));
        }

        foreach (var suite in suites)
        {
            if (!Enum.IsDefined(suite))
            {
                throw new ArgumentException("unknown-suite", nameof(suites));
            }
        }

        _suites = [.. suites];
        return this;
    }

    /// <summary>Registers a signer certificate that keys can reference by its SPKI hash, with the CA certificates that lead to a pinned root.</summary>
    /// <remarks>
    /// When several registered signers share a public key (for example a renewed certificate for the same key), the
    /// validator tries them in registration order and the first one whose signature verifies is the signer: its chain
    /// decides the result, even when it fails and a later entry would have succeeded. Register the preferred
    /// certificate first, and remove certificates that should no longer be used. The signer and every CA certificate
    /// must meet the minimum algorithm strength (<c>weak-algorithm</c>).
    /// </remarks>
    /// <param name="signer">The signer certificate.</param>
    /// <param name="caCertificates">The CA certificates between the signer and the root.</param>
    /// <returns>This builder.</returns>
    public LicenseTrustPolicyBuilder AddReferencedSigner(X509Certificate2 signer, params X509Certificate2[] caCertificates)
    {
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(caCertificates);
        if (IsSelfIssued(signer))
        {
            throw new ArgumentException("self-signed-in-key", nameof(signer));
        }

        if (!AlgorithmStrength.IsStrong(signer))
        {
            throw new ArgumentException(AlgorithmStrength.WeakAlgorithm, nameof(signer));
        }

        var cas = new byte[caCertificates.Length][];
        for (var i = 0; i < caCertificates.Length; i++)
        {
            ArgumentNullException.ThrowIfNull(caCertificates[i]);
            if (!AlgorithmStrength.IsStrong(caCertificates[i]))
            {
                throw new ArgumentException(AlgorithmStrength.WeakAlgorithm, nameof(caCertificates));
            }

            cas[i] = caCertificates[i].RawData;
        }

        _referenced.Add((signer.RawData, LicenseTrustPolicy.ComputeSpkiSha256(signer), cas));
        return this;
    }

    /// <summary>Distrusts a certificate by the SHA-256 of its SubjectPublicKeyInfo.</summary>
    /// <param name="spkiSha256">The 32-byte hash.</param>
    /// <param name="cutoffDate">Licences issued on or after this date are refused; null refuses all.</param>
    /// <param name="allowedLicenseIds">Licence IDs that stay accepted.</param>
    /// <returns>This builder.</returns>
    public LicenseTrustPolicyBuilder Distrust(ReadOnlySpan<byte> spkiSha256, DateOnly? cutoffDate = null, IEnumerable<ulong>? allowedLicenseIds = null)
    {
        if (spkiSha256.Length != 32)
        {
            throw new ArgumentException("spki-hash-length", nameof(spkiSha256));
        }

        var allowed = allowedLicenseIds is null ? [] : allowedLicenseIds.ToArray();
        if (allowed.Any(id => id == 0))
        {
            throw new ArgumentException("out-of-range:license-id", nameof(allowedLicenseIds));
        }

        _distrusted.Add((spkiSha256.ToArray(), cutoffDate, allowed));
        return this;
    }

    /// <summary>Revokes licence IDs.</summary>
    /// <param name="licenseIds">The IDs (each at least 1).</param>
    /// <returns>This builder.</returns>
    public LicenseTrustPolicyBuilder Revoke(params ulong[] licenseIds)
    {
        ArgumentNullException.ThrowIfNull(licenseIds);
        if (licenseIds.Any(id => id == 0))
        {
            throw new ArgumentException("out-of-range:license-id", nameof(licenseIds));
        }

        _revoked.UnionWith(licenseIds);
        return this;
    }

    /// <summary>Creates an immutable policy from the current settings.</summary>
    /// <returns>The policy.</returns>
    /// <exception cref="InvalidOperationException">No root (<c>no-root</c>) or no signer EKU (<c>no-signer-eku</c>).</exception>
    public LicenseTrustPolicy Build()
    {
        if (_roots.Count == 0)
        {
            throw new InvalidOperationException("no-root");
        }

        if (_eku is null)
        {
            throw new InvalidOperationException("no-signer-eku");
        }

        var roots = _roots.Select(r => new ReadOnlyMemory<byte>((byte[])r.Clone())).ToImmutableArray();
        var referenced = _referenced
            .Select(r => new LicenseTrustPolicy.ReferencedSigner(
                (byte[])r.SignerDer.Clone(),
                (byte[])r.Spki.Clone(),
                r.CaDers.Select(c => new ReadOnlyMemory<byte>((byte[])c.Clone())).ToImmutableArray()))
            .ToImmutableArray();
        var distrusted = _distrusted
            .Select(d => new DistrustedCertificate((byte[])d.Hash.Clone(), d.Cutoff, d.Allowed.ToFrozenSet()))
            .ToImmutableArray();
        return new LicenseTrustPolicy(roots, _eku, _suites.ToFrozenSet(), referenced, distrusted, _revoked.ToFrozenSet());
    }

    private static bool IsSelfIssued(X509Certificate2 certificate) =>
        certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);

    private static void CheckRoot(X509Certificate2 root, string paramName)
    {
        if (!IsSelfIssued(root))
        {
            throw new ArgumentException("root-not-self-signed", paramName);
        }

        if (ChainValidator.HasDuplicateExtension(root))
        {
            throw new ArgumentException("duplicate-extension", paramName);
        }

        var isCa = root.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority);
        if (!isCa)
        {
            throw new ArgumentException("root-not-ca", paramName);
        }

        // A pinned root's own signature counts too, although no validator checks it: a weak root is never pinned.
        if (!AlgorithmStrength.IsStrong(root))
        {
            throw new ArgumentException(AlgorithmStrength.WeakAlgorithm, paramName);
        }
    }

    private static void CheckRootDer(byte[] der, string paramName)
    {
        X509Certificate2 certificate;
        try
        {
            certificate = X509CertificateLoader.LoadCertificate(der);
        }
        catch (CryptographicException)
        {
            throw new ArgumentException("bad-certificate", paramName);
        }

        using (certificate)
        {
            // The loader also accepts PEM text and DER followed by other bytes; a root is pinned by its exact DER bytes,
            // so anything else would be accepted here and then never match a chain.
            if (!certificate.RawData.AsSpan().SequenceEqual(der))
            {
                throw new ArgumentException("bad-certificate", paramName);
            }

            CheckRoot(certificate, paramName);
        }
    }

    private static bool IsValidOid(string oid)
    {
        var arcs = oid.Split('.');
        if (arcs.Length < 2)
        {
            return false;
        }

        foreach (var arc in arcs)
        {
            if (arc.Length == 0 || (arc.Length > 1 && arc[0] == '0') || !arc.All(char.IsAsciiDigit))
            {
                return false;
            }
        }

        return arcs[0] is "0" or "1" or "2";
    }

    private void AddRootDer(byte[] der)
    {
        if (!_roots.Any(r => r.AsSpan().SequenceEqual(der)))
        {
            _roots.Add((byte[])der.Clone());
        }
    }
}
