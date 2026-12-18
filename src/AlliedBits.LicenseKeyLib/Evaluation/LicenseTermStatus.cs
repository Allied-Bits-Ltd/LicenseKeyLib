// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>Where "today" stands against the term of a licence (design §6.2). All dates are inclusive.</summary>
public enum LicenseTermStatus
{
    /// <summary>The licence has no expiration date and never expires.</summary>
    Perpetual,

    /// <summary>The licence has an expiration date and today is on or before it.</summary>
    Active,

    /// <summary>Today is after the expiration date but on or before the last day of the cooldown after it.</summary>
    GracePeriod,

    /// <summary>The term, including any cooldown, has ended.</summary>
    Expired,
}
