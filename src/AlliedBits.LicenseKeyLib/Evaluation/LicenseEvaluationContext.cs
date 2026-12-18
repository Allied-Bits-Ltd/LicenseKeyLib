// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>What the product tells the evaluator about the running build and the clock.</summary>
public sealed class LicenseEvaluationContext
{
    /// <summary>Gets the ID of the running product; the licence must carry the same product ID.</summary>
    public required int ProductId { get; init; }

    /// <summary>Gets the major version of the running build, 0 or more.</summary>
    public required int MajorVersion { get; init; }

    /// <summary>
    /// Gets the release date of the running build (a calendar date, inclusive). Version coverage compares it with the
    /// licence's date limit and never looks at the clock.
    /// </summary>
    public required DateOnly ReleaseDate { get; init; }

    /// <summary>
    /// Gets the source of the current time; the default is <see cref="TimeProvider.System"/>. "Today" is the date in
    /// its <see cref="TimeProvider.GetLocalNow"/> (the user's local date; for a server, the server's time zone).
    /// </summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
