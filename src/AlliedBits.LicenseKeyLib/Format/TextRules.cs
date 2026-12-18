// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;
using System.Text;

namespace AlliedBits.LicenseKeyLib;

/// <summary>Rules for free text in a key (licensee name, order information).</summary>
internal static class TextRules
{
    private const int MaxScalars = 256;

    /// <summary>Returns <see langword="null"/> when the text is valid, else a short reason code.</summary>
    public static string? Check(string value) => Check(value, NormalizationSupported);

    /// <summary>
    /// Gets whether this runtime can really test Unicode normalization. Under invariant globalization
    /// <see cref="string.IsNormalized(NormalizationForm)"/> always returns <see langword="true"/>; then the
    /// <c>not-nfc</c> check is skipped (and only that check). Probed once.
    /// </summary>
    internal static bool NormalizationSupported { get; } = ProbeNormalization();

    /// <summary>Checks <paramref name="value"/>, skipping only the NFC step when <paramref name="normalizationSupported"/> is false.</summary>
    internal static string? Check(string value, bool normalizationSupported)
    {
        var span = value.AsSpan();
        var count = 0;
        var control = false;
        var bidi = false;
        var noncharacter = false;
        Rune first = default;
        Rune last = default;
        while (!span.IsEmpty)
        {
            if (Rune.DecodeFromUtf16(span, out var rune, out var consumed) != OperationStatus.Done)
            {
                return "invalid-utf16";
            }

            if (count == 0)
            {
                first = rune;
            }

            last = rune;
            count++;
            var v = rune.Value;
            control |= v <= 0x1F || (v >= 0x7F && v <= 0x9F);
            bidi |= (v >= 0x202A && v <= 0x202E) || (v >= 0x2066 && v <= 0x2069);
            noncharacter |= (v >= 0xFDD0 && v <= 0xFDEF) || (v & 0xFFFE) == 0xFFFE;
            span = span[consumed..];
        }

        if (count == 0)
        {
            return "empty";
        }

        if (count > MaxScalars)
        {
            return "too-many-characters";
        }

        if (control)
        {
            return "control-character";
        }

        if (bidi)
        {
            return "bidi-character";
        }

        if (noncharacter)
        {
            return "noncharacter";
        }

        if (Rune.IsWhiteSpace(first) || Rune.IsWhiteSpace(last))
        {
            return "surrounding-whitespace";
        }

        if (!normalizationSupported)
        {
            return null;
        }

        try
        {
            return value.IsNormalized(NormalizationForm.FormC) ? null : "not-nfc";
        }
        catch (ArgumentException)
        {
            return "not-nfc";
        }
    }

    private static bool ProbeNormalization()
    {
        try
        {
            return !"e\u0301".IsNormalized(NormalizationForm.FormC);
        }
        catch (ArgumentException)
        {
            return false;
        }
    }
}
