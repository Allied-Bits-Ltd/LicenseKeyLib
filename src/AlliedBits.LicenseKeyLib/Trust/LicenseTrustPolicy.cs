// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib;

/// <summary>The immutable, thread-safe trust configuration a product compiles in. It holds DER bytes only.</summary>
public sealed class LicenseTrustPolicy
{
    private readonly ImmutableArray<ReferencedSigner> _referencedSigners;

    internal LicenseTrustPolicy(
        ImmutableArray<ReadOnlyMemory<byte>> roots,
        string signerEku,
        FrozenSet<SignatureSuite> allowedSuites,
        ImmutableArray<ReferencedSigner> referencedSigners,
        ImmutableArray<DistrustedCertificate> distrusted,
        FrozenSet<ulong> revokedLicenseIds)
    {
        Roots = roots;
        SignerEku = signerEku;
        AllowedSuites = allowedSuites;
        _referencedSigners = referencedSigners;
        Distrusted = distrusted;
        RevokedLicenseIds = revokedLicenseIds;
    }

    /// <summary>Gets the DER encodings of the pinned root certificates.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> Roots { get; }

    /// <summary>Gets the OID (dotted decimal) that every signer certificate must carry as extended key usage.</summary>
    public string SignerEku { get; }

    /// <summary>Gets the signature suites the policy accepts.</summary>
    public IReadOnlySet<SignatureSuite> AllowedSuites { get; }

    /// <summary>Gets the distrusted certificates.</summary>
    public IReadOnlyList<DistrustedCertificate> Distrusted { get; }

    /// <summary>Gets the revoked licence IDs.</summary>
    public IReadOnlySet<ulong> RevokedLicenseIds { get; }

    /// <summary>Computes the SHA-256 of a certificate's SubjectPublicKeyInfo.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>The 32-byte hash.</returns>
    public static byte[] ComputeSpkiSha256(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo());
    }

    // Every referenced signer whose SPKI SHA-256 starts with the 8-byte ID; the validator tries each until a signature verifies.
    internal IReadOnlyList<(ReadOnlyMemory<byte> SignerDer, IReadOnlyList<ReadOnlyMemory<byte>> CaDers)> FindReferencedSigners(ReadOnlySpan<byte> referencedId)
    {
        var result = new List<(ReadOnlyMemory<byte>, IReadOnlyList<ReadOnlyMemory<byte>>)>();
        if (referencedId.Length == 0)
        {
            return result;
        }

        foreach (var entry in _referencedSigners)
        {
            if (entry.SpkiSha256.AsSpan().StartsWith(referencedId))
            {
                result.Add((entry.SignerDer, entry.CaDers));
            }
        }

        return result;
    }

    internal sealed record ReferencedSigner(byte[] SignerDer, byte[] SpkiSha256, ImmutableArray<ReadOnlyMemory<byte>> CaDers);
}
