// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>
/// The restrictions of the licence that a product build fails (design §6.3). Every restriction that is set must hold,
/// so several flags can be set at once; <see cref="None"/> means the build is covered.
/// </summary>
[Flags]
public enum VersionCoverageFailures
{
    /// <summary>No restriction fails; the build is covered.</summary>
    None = 0,

    /// <summary>The build's major version is below the licence's minimum major version.</summary>
    BelowMinimumMajorVersion = 1,

    /// <summary>The build's major version is not below the licence's major version limit.</summary>
    MajorVersionLimitReached = 2,

    /// <summary>
    /// The build was released after the last covered release date: the eligible release date limit, or when that is
    /// not set, the update eligibility end date.
    /// </summary>
    ReleasedAfterDateLimit = 4,
}
