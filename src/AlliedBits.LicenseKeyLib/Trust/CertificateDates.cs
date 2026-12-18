// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib;

/// <summary>Certificate validity in UTC calendar dates, so that the result does not depend on the machine's time zone.</summary>
internal static class CertificateDates
{
    /// <summary>Converts a certificate time to its UTC date. <see cref="X509Certificate2"/> reports local times.</summary>
    /// <param name="certificateTime">A time; <see cref="DateTimeKind.Local"/> and <see cref="DateTimeKind.Unspecified"/> are taken as local time.</param>
    /// <returns>The UTC calendar date.</returns>
    public static DateOnly UtcDate(DateTime certificateTime)
    {
        var utc = certificateTime.Kind == DateTimeKind.Utc ? certificateTime : certificateTime.ToUniversalTime();
        return DateOnly.FromDateTime(utc);
    }

    /// <summary>Tells whether the certificate was valid on the issue date, allowing one day on each side.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="issueDate">The licence's issue date.</param>
    /// <returns><see langword="true"/> when NotBefore − 1 day ≤ issue date ≤ NotAfter + 1 day, in UTC dates.</returns>
    public static bool ValidOn(X509Certificate2 certificate, DateOnly issueDate)
    {
        // Day numbers avoid overflow at DateOnly.MinValue and MaxValue.
        var notBefore = UtcDate(certificate.NotBefore).DayNumber;
        var notAfter = UtcDate(certificate.NotAfter).DayNumber;
        var issue = issueDate.DayNumber;
        return issue >= notBefore - 1 && issue <= notAfter + 1;
    }
}
