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
    public static string? Check(string value)
    {
        var span = value.AsSpan();
        var count = 0;
        var control = false;
        var bidi = false;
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

        if (Rune.IsWhiteSpace(first) || Rune.IsWhiteSpace(last))
        {
            return "surrounding-whitespace";
        }

        return value.IsNormalized(NormalizationForm.FormC) ? null : "not-nfc";
    }
}
