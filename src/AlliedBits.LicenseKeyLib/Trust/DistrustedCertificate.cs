// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Collections.Frozen;

namespace AlliedBits.LicenseKeyLib;

/// <summary>A certificate (identified by the SHA-256 of its SubjectPublicKeyInfo) that the policy no longer trusts.</summary>
public sealed class DistrustedCertificate
{
    private readonly byte[] _spkiSha256;

    internal DistrustedCertificate(byte[] spkiSha256, DateOnly? cutoffDate, FrozenSet<ulong> allowedLicenseIds)
    {
        _spkiSha256 = spkiSha256;
        CutoffDate = cutoffDate;
        AllowedLicenseIds = allowedLicenseIds;
    }

    /// <summary>Gets the SHA-256 of the certificate's SubjectPublicKeyInfo (32 bytes).</summary>
    public ReadOnlyMemory<byte> SpkiSha256 => _spkiSha256;

    /// <summary>Gets the date from which licences issued under the certificate are refused (inclusive); null refuses all of them.</summary>
    public DateOnly? CutoffDate { get; }

    /// <summary>Gets the licence IDs that stay accepted although the certificate is distrusted.</summary>
    public IReadOnlySet<ulong> AllowedLicenseIds { get; }

    /// <summary>Tells whether a licence issued on the given date, with the given ID, is refused because of this entry.</summary>
    /// <param name="issueDate">The licence's issue date.</param>
    /// <param name="licenseId">The licence ID.</param>
    /// <returns>True when the licence is refused.</returns>
    public bool Refuses(DateOnly issueDate, ulong licenseId)
    {
        if (AllowedLicenseIds.Contains(licenseId))
        {
            return false;
        }

        return CutoffDate is not { } cutoff || issueDate >= cutoff;
    }
}
