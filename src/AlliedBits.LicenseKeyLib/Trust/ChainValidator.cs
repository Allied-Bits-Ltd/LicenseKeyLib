// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib;

/// <summary>A validated chain. The caller owns every certificate in <see cref="Chain"/> and disposes them.</summary>
/// <param name="Root">The pinned root the chain ends at (the same instance as the last element of <see cref="Chain"/>).</param>
/// <param name="Chain">The certificates from the signer to the root; empty when validation failed.</param>
internal readonly record struct ChainResult(X509Certificate2? Root, IReadOnlyList<X509Certificate2> Chain);

/// <summary>
/// Decides whether a signer certificate chains to a pinned root and may sign licences. <see cref="X509Chain"/> only
/// builds the path and checks the certificate signatures; every policy decision is made here, so that the result is
/// the same on every platform.
/// </summary>
internal static class ChainValidator
{
    private const int MaxChainLength = 4;
    private const string BasicConstraintsOid = "2.5.29.19";
    private const string KeyUsageOid = "2.5.29.15";
    private const string ExtendedKeyUsageOid = "2.5.29.37";
    private const string AnyExtendedKeyUsageOid = "2.5.29.37.0";

    // Problems the manual checks decide instead (time, constraints, usage, policy). Signature, trust, path, cycle and
    // revocation problems are never ignored.
    private const X509VerificationFlags IgnoredFlags =
        X509VerificationFlags.IgnoreNotTimeValid
        | X509VerificationFlags.IgnoreCtlNotTimeValid
        | X509VerificationFlags.IgnoreNotTimeNested
        | X509VerificationFlags.IgnoreInvalidBasicConstraints
        | X509VerificationFlags.IgnoreWrongUsage
        | X509VerificationFlags.IgnoreInvalidPolicy;

    private const X509ChainStatusFlags IgnoredStatus =
        X509ChainStatusFlags.NotTimeValid
        | X509ChainStatusFlags.CtlNotTimeValid
        | X509ChainStatusFlags.NotTimeNested
        | X509ChainStatusFlags.InvalidBasicConstraints
        | X509ChainStatusFlags.NotValidForUsage
        | X509ChainStatusFlags.CtlNotValidForUsage
        | X509ChainStatusFlags.InvalidPolicyConstraints;

    private static readonly ChainResult Empty = new(null, []);

    /// <summary>Builds and checks the chain of a signer certificate.</summary>
    /// <param name="signer">The signer certificate (the caller's; not disposed here).</param>
    /// <param name="extraCertificates">Untrusted CA certificates that may complete the path (the key's and the policy's); not disposed here.</param>
    /// <param name="policy">The trust policy with the pinned roots and the required signer EKU.</param>
    /// <param name="issueDate">The licence's issue date; every certificate must have been valid on it.</param>
    /// <param name="result">On success, the chain from the signer to the pinned root, owned by the caller.</param>
    /// <param name="error">On failure, <see cref="LicenseValidationStatus.ChainUntrusted"/> or <see cref="LicenseValidationStatus.SignerNotAuthorized"/> with a detail code.</param>
    /// <returns><see langword="true"/> when the signer is trusted and authorized.</returns>
    public static bool TryValidate(
        X509Certificate2 signer,
        IReadOnlyList<X509Certificate2> extraCertificates,
        LicenseTrustPolicy policy,
        DateOnly issueDate,
        out ChainResult result,
        out CodecError error)
    {
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(extraCertificates);
        ArgumentNullException.ThrowIfNull(policy);

        result = Empty;
        List<X509Certificate2>? chain = null;
        try
        {
            // Some platforms (OpenSSL) refuse a certificate with a repeated extension while building the path, which
            // would report no-chain; the certificates we were given are therefore checked first, on every platform.
            // The check after the build still covers certificates the platform adds itself.
            if (HasDuplicateExtension(signer) || HasAnyDuplicateExtension(extraCertificates))
            {
                error = NotAuthorized("duplicate-extension");
                return false;
            }

            // The platforms differ in the algorithms they accept (key sizes, SHA-1), so the minimum strength is checked
            // here, for the certificates we were given before the path is built and for the built path after it.
            if (!AlgorithmStrength.IsStrong(signer) || !AlgorithmStrength.AreStrong(extraCertificates))
            {
                error = NotAuthorized(AlgorithmStrength.WeakAlgorithm);
                return false;
            }

            if (!TryBuild(signer, extraCertificates, policy, out chain, out error))
            {
                return false;
            }

            if (!CheckChain(chain, signer, policy, issueDate, out error))
            {
                DisposeAll(chain);
                return false;
            }

            result = new ChainResult(chain[^1], chain);
            error = default;
            return true;
        }
        // Validate never throws: a platform that refuses a certificate or an operation in its own way is a failed chain.
        catch (Exception e) when (e is CryptographicException or ArgumentException or PlatformNotSupportedException)
        {
            if (chain is not null)
            {
                DisposeAll(chain);
            }

            error = Untrusted("no-chain");
            return false;
        }
    }

    // Builds the path with X509Chain and returns copies of its certificates, which the caller owns. The X509Chain,
    // its element certificates and the loaded roots are disposed here, whatever happens.
    private static bool TryBuild(
        X509Certificate2 signer,
        IReadOnlyList<X509Certificate2> extraCertificates,
        LicenseTrustPolicy policy,
        out List<X509Certificate2> chain,
        out CodecError error)
    {
        chain = [];
        var roots = new List<X509Certificate2>();
        X509Chain? x509Chain = null;
        X509ChainElementCollection? elements = null;
        try
        {
            foreach (var der in policy.Roots)
            {
                roots.Add(X509CertificateLoader.LoadCertificate(der.Span));
            }

            x509Chain = new X509Chain();
            var chainPolicy = x509Chain.ChainPolicy;
            chainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chainPolicy.CustomTrustStore.AddRange(roots.ToArray());
            chainPolicy.ExtraStore.AddRange(extraCertificates.ToArray());
            chainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chainPolicy.DisableCertificateDownloads = true;
            chainPolicy.VerificationTimeIgnored = true;
            chainPolicy.VerificationFlags = IgnoredFlags;

            var built = x509Chain.Build(signer);
            elements = x509Chain.ChainElements;

            var status = X509ChainStatusFlags.NoError;
            foreach (var chainStatus in x509Chain.ChainStatus)
            {
                status |= chainStatus.Status;
            }

            foreach (var element in elements)
            {
                foreach (var elementStatus in element.ChainElementStatus)
                {
                    status |= elementStatus.Status;
                }
            }

            status &= ~IgnoredStatus;
            if (!built || status != X509ChainStatusFlags.NoError || elements.Count == 0)
            {
                // A path that ends at a self-signed certificate that is not pinned; anything else is no path at all.
                error = Untrusted(status == X509ChainStatusFlags.UntrustedRoot ? "root-not-pinned" : "no-chain");
                return false;
            }

            foreach (var element in elements)
            {
                chain.Add(X509CertificateLoader.LoadCertificate(element.Certificate.RawData));
            }

            error = default;
            return true;
        }
        catch
        {
            DisposeAll(chain);
            chain = [];
            throw;
        }
        finally
        {
            if (elements is not null)
            {
                foreach (var element in elements)
                {
                    if (!IsCallers(element.Certificate, signer, extraCertificates))
                    {
                        element.Certificate.Dispose();
                    }
                }
            }

            x509Chain?.Dispose();
            DisposeAll(roots);
        }
    }

    // The checks of the design's validation step 6, in order; the first failure wins.
    private static bool CheckChain(List<X509Certificate2> chain, X509Certificate2 signer, LicenseTrustPolicy policy, DateOnly issueDate, out CodecError error)
    {
        if (!chain[0].RawData.AsSpan().SequenceEqual(signer.RawData))
        {
            error = Untrusted("no-chain");
            return false;
        }

        if (!IsPinned(chain[^1], policy))
        {
            error = Untrusted("root-not-pinned");
            return false;
        }

        if (chain.Count > MaxChainLength)
        {
            error = Untrusted("chain-too-long");
            return false;
        }

        foreach (var certificate in chain)
        {
            if (!CertificateDates.ValidOn(certificate, issueDate))
            {
                error = Untrusted("not-valid-at-issue-date");
                return false;
            }
        }

        // RFC 5280 section 4.2: a certificate must not include more than one instance of an extension. Which instance
        // the checks below would see depends on the platform, so such a certificate is refused outright.
        foreach (var certificate in chain)
        {
            if (HasDuplicateExtension(certificate))
            {
                error = NotAuthorized("duplicate-extension");
                return false;
            }
        }

        // Every certificate in the path, root included: SHA-256 or stronger signatures, RSA keys of at least 2048 bits,
        // EC keys on P-256, P-384 or P-521.
        if (!AlgorithmStrength.AreStrong(chain))
        {
            error = NotAuthorized(AlgorithmStrength.WeakAlgorithm);
            return false;
        }

        if (CheckSigner(chain[0], policy.SignerEku) is { } signerProblem)
        {
            error = NotAuthorized(signerProblem);
            return false;
        }

        for (var i = 1; i < chain.Count; i++)
        {
            var isRoot = i == chain.Count - 1;
            if (CheckCa(chain[i], cAsBelow: i - 1, isRoot, policy.SignerEku) is { } caProblem)
            {
                error = NotAuthorized(caProblem);
                return false;
            }
        }

        error = default;
        return true;
    }

    private static string? CheckSigner(X509Certificate2 signer, string signerEku)
    {
        // anyExtendedKeyUsage does not authorize a signer: the licence EKU must be listed.
        var eku = FindExtension<X509EnhancedKeyUsageExtension>(signer, ExtendedKeyUsageOid, static e => new(e, e.Critical));
        if (eku is null || !ContainsOid(eku.EnhancedKeyUsages, signerEku))
        {
            return "missing-eku";
        }

        var keyUsage = FindExtension<X509KeyUsageExtension>(signer, KeyUsageOid, static e => new(e, e.Critical));
        if (keyUsage is not null && (keyUsage.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)
        {
            return "key-usage";
        }

        var constraints = FindExtension<X509BasicConstraintsExtension>(signer, BasicConstraintsOid, static e => new(e, e.Critical));
        if (constraints is not null && constraints.CertificateAuthority)
        {
            return "signer-is-ca";
        }

        return null;
    }

    // cAsBelow: the number of CA certificates between this one and the signer, checked against a path length constraint.
    // The pinned root was checked as a CA when the policy was built; only its path length constraint is checked here.
    private static string? CheckCa(X509Certificate2 ca, int cAsBelow, bool isRoot, string signerEku)
    {
        var constraints = FindExtension<X509BasicConstraintsExtension>(ca, BasicConstraintsOid, static e => new(e, e.Critical));
        if (isRoot)
        {
            return constraints is { HasPathLengthConstraint: true } && cAsBelow > constraints.PathLengthConstraint ? "ca-constraints" : null;
        }

        if (constraints is null || !constraints.CertificateAuthority
            || (constraints.HasPathLengthConstraint && cAsBelow > constraints.PathLengthConstraint))
        {
            return "ca-constraints";
        }

        var keyUsage = FindExtension<X509KeyUsageExtension>(ca, KeyUsageOid, static e => new(e, e.Critical));
        if (keyUsage is null || (keyUsage.KeyUsages & X509KeyUsageFlags.KeyCertSign) == 0)
        {
            return "ca-key-usage";
        }

        var eku = FindExtension<X509EnhancedKeyUsageExtension>(ca, ExtendedKeyUsageOid, static e => new(e, e.Critical));
        if (eku is not null && !ContainsOid(eku.EnhancedKeyUsages, signerEku) && !ContainsOid(eku.EnhancedKeyUsages, AnyExtendedKeyUsageOid))
        {
            return "ca-eku";
        }

        return null;
    }

    private static bool HasAnyDuplicateExtension(IReadOnlyList<X509Certificate2> certificates)
    {
        foreach (var certificate in certificates)
        {
            if (HasDuplicateExtension(certificate))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Whether the certificate carries two extensions with the same OID.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns><see langword="true"/> when an extension OID repeats.</returns>
    internal static bool HasDuplicateExtension(X509Certificate2 certificate)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var extension in certificate.Extensions)
        {
            if (!seen.Add(extension.Oid?.Value ?? string.Empty))
            {
                return true;
            }
        }

        return false;
    }

    private static T? FindExtension<T>(X509Certificate2 certificate, string oid, Func<X509Extension, T> decode)
        where T : X509Extension
    {
        foreach (var extension in certificate.Extensions)
        {
            if (string.Equals(extension.Oid?.Value, oid, StringComparison.Ordinal))
            {
                return extension as T ?? decode(extension);
            }
        }

        return null;
    }

    private static bool ContainsOid(OidCollection oids, string oid)
    {
        foreach (var candidate in oids)
        {
            if (string.Equals(candidate.Value, oid, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsPinned(X509Certificate2 certificate, LicenseTrustPolicy policy)
    {
        var raw = certificate.RawData;
        foreach (var root in policy.Roots)
        {
            if (root.Span.SequenceEqual(raw))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsCallers(X509Certificate2 certificate, X509Certificate2 signer, IReadOnlyList<X509Certificate2> extraCertificates)
    {
        if (ReferenceEquals(certificate, signer))
        {
            return true;
        }

        foreach (var extra in extraCertificates)
        {
            if (ReferenceEquals(certificate, extra))
            {
                return true;
            }
        }

        return false;
    }

    private static void DisposeAll(List<X509Certificate2> certificates)
    {
        foreach (var certificate in certificates)
        {
            certificate.Dispose();
        }

        certificates.Clear();
    }

    private static CodecError Untrusted(string detail) => new(LicenseValidationStatus.ChainUntrusted, detail);

    private static CodecError NotAuthorized(string detail) => new(LicenseValidationStatus.SignerNotAuthorized, detail);
}
