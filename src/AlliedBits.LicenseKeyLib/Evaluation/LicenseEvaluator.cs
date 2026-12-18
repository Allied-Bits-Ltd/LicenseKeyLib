// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>Applies the commercial meaning of an authentic licence (design §6): term, version coverage, update eligibility.</summary>
public static class LicenseEvaluator
{
    /// <summary>Evaluates a licence for a product build at the moment the context's time provider reports.</summary>
    /// <param name="license">The licence, as returned by the validator.</param>
    /// <param name="context">The running product, its build and the clock.</param>
    /// <returns>The evaluation.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="license"/>, <paramref name="context"/> or its time provider is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The context's product ID is below 1 or its major version is negative.</exception>
    public static LicenseEvaluation Evaluate(AuthenticLicense license, LicenseEvaluationContext context)
    {
        ArgumentNullException.ThrowIfNull(license);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(context.TimeProvider, nameof(context) + "." + nameof(LicenseEvaluationContext.TimeProvider));
        ArgumentOutOfRangeException.ThrowIfLessThan(context.ProductId, 1, nameof(context));
        ArgumentOutOfRangeException.ThrowIfNegative(context.MajorVersion, nameof(context));

        var data = license.Data;
        var localToday = DateOnly.FromDateTime(context.TimeProvider.GetLocalNow().DateTime);

        // §6.5: one day of tolerance for time zones; the term then uses the later of the issue and release dates.
        var clockBehind = localToday < SaturatingAddDays(data.IssueDate, -1)
            || localToday < SaturatingAddDays(context.ReleaseDate, -1);
        var effectiveToday = clockBehind
            ? (data.IssueDate > context.ReleaseDate ? data.IssueDate : context.ReleaseDate)
            : localToday;

        // §6.2
        var term = LicenseTermStatus.Perpetual;
        int? daysLeft = null;
        DateOnly? graceLastDay = null;
        if (data.ExpirationDate is { } expiration)
        {
            if (effectiveToday <= expiration)
            {
                term = LicenseTermStatus.Active;
                daysLeft = expiration.DayNumber - effectiveToday.DayNumber;
            }
            else
            {
                var last = SaturatingAddDays(expiration, data.CooldownDays ?? 0);
                if (effectiveToday <= last)
                {
                    term = LicenseTermStatus.GracePeriod;
                    graceLastDay = last;
                }
                else
                {
                    term = LicenseTermStatus.Expired;
                }
            }
        }

        // §6.3
        var failures = VersionCoverageFailures.None;
        if (data.MinimumMajorVersion is { } minimum && context.MajorVersion < minimum)
        {
            failures |= VersionCoverageFailures.BelowMinimumMajorVersion;
        }

        if (data.MajorVersionLimit is { } limit && context.MajorVersion >= limit)
        {
            failures |= VersionCoverageFailures.MajorVersionLimitReached;
        }

        var dateLimit = data.EligibleReleaseDateLimit ?? data.UpdateEligibilityEndDate;
        if (dateLimit is { } d && context.ReleaseDate > d)
        {
            failures |= VersionCoverageFailures.ReleasedAfterDateLimit;
        }

        // §6.4
        var updateEligible = data.UpdateEligibilityEndDate is not { } end || localToday <= end;

        return new LicenseEvaluation(
            data.ProductId == context.ProductId,
            localToday,
            clockBehind,
            effectiveToday,
            term,
            daysLeft,
            graceLastDay,
            failures,
            updateEligible);
    }

    // Date arithmetic must never throw: results saturate at DateOnly.MinValue and DateOnly.MaxValue.
    private static DateOnly SaturatingAddDays(DateOnly date, int days)
    {
        var number = (long)date.DayNumber + days;
        return DateOnly.FromDayNumber((int)Math.Clamp(number, DateOnly.MinValue.DayNumber, DateOnly.MaxValue.DayNumber));
    }
}
