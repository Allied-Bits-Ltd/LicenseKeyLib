// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>Describes how a licence key is laid out as text.</summary>
public sealed class LicenseKeyTextFormat
{
    /// <summary>Gets the default layout: one line, no separators.</summary>
    public static LicenseKeyTextFormat SingleLine { get; } = new();

    /// <summary>Gets a layout with groups of five symbols separated by hyphens, on one line.</summary>
    public static LicenseKeyTextFormat Grouped { get; } = new() { UseGroups = true };

    /// <summary>Gets a value indicating whether the symbols are written in groups of five separated by <c>-</c>.</summary>
    public bool UseGroups { get; init; }

    /// <summary>
    /// Gets the maximum width of a line in characters, or 0 for no line breaks. Lines are separated by <c>\n</c>.
    /// With groups, a line holds whole groups and the width must be at least 5.
    /// </summary>
    public int LineWidth { get; init; }
}
