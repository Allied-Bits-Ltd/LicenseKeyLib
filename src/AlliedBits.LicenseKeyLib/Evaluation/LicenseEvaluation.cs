// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>
/// The commercial meaning of an authentic licence for one product build at one moment (design §6). All dates are
/// inclusive calendar dates and "today" is the local date. Immutable.
/// </summary>
public sealed class LicenseEvaluation
{
    internal LicenseEvaluation(
        bool productMatches,
        DateOnly localToday,
        bool clockBehind,
        DateOnly effectiveToday,
        LicenseTermStatus term,
        int? daysLeft,
        DateOnly? gracePeriodLastDay,
        VersionCoverageFailures versionFailures,
        bool isUpdateEligible)
    {
        ProductMatches = productMatches;
        LocalToday = localToday;
        ClockBehind = clockBehind;
        EffectiveToday = effectiveToday;
        Term = term;
        DaysLeft = daysLeft;
        GracePeriodLastDay = gracePeriodLastDay;
        VersionFailures = versionFailures;
        IsUpdateEligible = isUpdateEligible;
    }

    /// <summary>Gets a value indicating whether the licence's product ID equals the context's product ID.</summary>
    public bool ProductMatches { get; }

    /// <summary>Gets today's date as the context's <see cref="TimeProvider"/> reports it in the local time zone.</summary>
    public DateOnly LocalToday { get; }

    /// <summary>
    /// Gets a value indicating whether the clock looks set back: <see cref="LocalToday"/> is more than one day (the
    /// tolerance for time zones) before the licence's issue date or before the build's release date. The term is then
    /// evaluated at <see cref="EffectiveToday"/> instead of <see cref="LocalToday"/>.
    /// </summary>
    public bool ClockBehind { get; }

    /// <summary>
    /// Gets the date the term was evaluated at: <see cref="LocalToday"/>, or when <see cref="ClockBehind"/> is set the
    /// later of the issue date and the release date.
    /// </summary>
    public DateOnly EffectiveToday { get; }

    /// <summary>Gets where <see cref="EffectiveToday"/> stands against the licence term.</summary>
    public LicenseTermStatus Term { get; }

    /// <summary>
    /// Gets the days from <see cref="EffectiveToday"/> to the expiration date (0 on the last day) when
    /// <see cref="Term"/> is <see cref="LicenseTermStatus.Active"/>; otherwise <see langword="null"/>.
    /// </summary>
    public int? DaysLeft { get; }

    /// <summary>
    /// Gets the last day of the grace period (expiration date plus cooldown, inclusive) when <see cref="Term"/> is
    /// <see cref="LicenseTermStatus.GracePeriod"/>; otherwise <see langword="null"/>.
    /// </summary>
    public DateOnly? GracePeriodLastDay { get; }

    /// <summary>Gets a value indicating whether the build satisfies every version restriction of the licence.</summary>
    public bool IsVersionCovered => VersionFailures == VersionCoverageFailures.None;

    /// <summary>
    /// Gets the version restrictions the build fails. They do not depend on the clock. <see cref="VersionCoverageFailures.None"/>
    /// when the build is covered.
    /// </summary>
    public VersionCoverageFailures VersionFailures { get; }

    /// <summary>
    /// Gets a value indicating whether <see cref="LocalToday"/> is on or before the licence's update eligibility end
    /// date, or the licence has none. Installers and download services use it; it never stops installed software.
    /// </summary>
    public bool IsUpdateEligible { get; }

    /// <summary>
    /// Gets a convenience verdict: the product matches, the term is not <see cref="LicenseTermStatus.Expired"/> (a grace
    /// period still counts) and the version is covered. Products remain free to apply stricter or product-specific
    /// rules (licence type, evaluation flag, features).
    /// </summary>
    public bool CanRun => ProductMatches && Term != LicenseTermStatus.Expired && IsVersionCovered;
}
