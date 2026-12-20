// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Collections.ObjectModel;

namespace AlliedBits.LicenseKeyLib.Generation;

/// <summary>
/// The result of <see cref="LicenseKeyGenerator.Validate"/>: the detail codes that
/// <see cref="LicenseKeyGenerator.GenerateBinary"/> would refuse the data with.
/// </summary>
public sealed class LicenseGenerationValidation
{
    internal LicenseGenerationValidation(IEnumerable<string> errors)
    {
        Errors = new ReadOnlyCollection<string>([.. errors]);
    }

    /// <summary>Gets a value indicating whether the checks found no problem (<see cref="Errors"/> is empty).</summary>
    public bool IsValid => Errors.Count == 0;

    /// <summary>
    /// Gets the detail codes of the problems found, in the order the generator checks them; empty when the data passes.
    /// The codes are those that <see cref="LicenseKeyGenerator.GenerateBinary"/> puts into its exceptions, without the
    /// parameter name, and never contain values from the data.
    /// </summary>
    public IReadOnlyList<string> Errors { get; }
}
