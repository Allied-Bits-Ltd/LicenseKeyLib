// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;
using System.Diagnostics.CodeAnalysis;

namespace AlliedBits.LicenseKeyLib;

/// <summary>
/// Writes and reads binary licence keys as Crockford Base32 text with one check symbol.
/// </summary>
public static class LicenseKeyText
{
    /// <summary>The maximum length of text accepted by <see cref="TryDecode"/>, white space included.</summary>
    public const int MaxTextLength = 32768;

    private const int StackBufferBytes = 1024;

    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U";

    /// <summary>Encodes bytes as upper-case Base32 text followed by a check symbol.</summary>
    /// <param name="data">The bytes to encode.</param>
    /// <param name="format">The layout, or <see langword="null"/> for <see cref="LicenseKeyTextFormat.SingleLine"/>.</param>
    /// <returns>The text.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The line width of <paramref name="format"/> is negative, or with groups
    /// between 1 and 4.</exception>
    public static string Encode(ReadOnlySpan<byte> data, LicenseKeyTextFormat? format = null)
    {
        format ??= LicenseKeyTextFormat.SingleLine;
        bool groups = format.UseGroups;
        int width = format.LineWidth;
        if (width < 0 || (groups && width is > 0 and < 5))
        {
            throw new ArgumentOutOfRangeException(nameof(format), width, "The line width is out of range.");
        }

        int dataSymbols = (int)(((long)data.Length * 8 + 4) / 5);
        int total = dataSymbols + 1;
        int length;
        int groupsPerLine = 0;
        if (groups)
        {
            length = total + ((total + 4) / 5) - 1;
            groupsPerLine = width == 0 ? 0 : (width + 1) / 6;
        }
        else
        {
            length = width == 0 ? total : total + ((total - 1) / width);
        }

        return string.Create(length, new EncodeState(data, dataSymbols, groups, width, groupsPerLine), static (span, state) =>
        {
            int pos = 0;
            int check = 0;
            int acc = 0;
            int accBits = 0;
            int next = 0;
            for (int i = 0; i < state.DataSymbols + 1; i++)
            {
                if (i > 0)
                {
                    if (state.Groups)
                    {
                        if (i % 5 == 0)
                        {
                            bool newLine = state.GroupsPerLine > 0 && (i / 5) % state.GroupsPerLine == 0;
                            span[pos++] = newLine ? '\n' : '-';
                        }
                    }
                    else if (state.Width > 0 && i % state.Width == 0)
                    {
                        span[pos++] = '\n';
                    }
                }

                int value;
                if (i == state.DataSymbols)
                {
                    value = check;
                }
                else
                {
                    if (accBits < 5)
                    {
                        acc = (acc << 8) | (next < state.Data.Length ? state.Data[next] : 0);
                        next++;
                        accBits += 8;
                    }

                    accBits -= 5;
                    value = (acc >> accBits) & 31;
                    acc &= (1 << accBits) - 1;
                    check = ((check * 32) + value) % 37;
                }

                span[pos++] = Alphabet[value];
            }
        });
    }

    /// <summary>Decodes text produced by <see cref="Encode"/>; it never throws for bad input.</summary>
    /// <param name="text">The text. ASCII white space and hyphens are ignored; case is ignored.</param>
    /// <param name="data">The decoded bytes on success.</param>
    /// <param name="error">On failure one of <c>empty</c>, <c>too-long</c>, <c>invalid-character</c>,
    /// <c>misplaced-check-symbol</c>, <c>invalid-length</c>, <c>non-zero-padding</c>, <c>check-symbol-mismatch</c>.</param>
    /// <returns><see langword="true"/> when the text is a valid key text.</returns>
    public static bool TryDecode(ReadOnlySpan<char> text, [NotNullWhen(true)] out byte[]? data, [NotNullWhen(false)] out string? error)
    {
        data = null;
        if (text.Length > MaxTextLength)
        {
            error = "too-long";
            return false;
        }

        // Every symbol but the check symbol carries 5 bits, and there are at most text.Length symbols. A typical key fits
        // on the stack; longer input rents from the pool, cleared before it is returned.
        int capacity = (text.Length * 5 / 8) + 1;
        byte[]? rented = null;
        Span<byte> buffer = capacity <= StackBufferBytes
            ? stackalloc byte[StackBufferBytes]
            : (rented = ArrayPool<byte>.Shared.Rent(capacity));
        try
        {
            return Decode(text, buffer[..capacity], out data, out error);
        }
        finally
        {
            if (rented is not null)
            {
                rented.AsSpan(0, capacity).Clear();
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    // One pass over the text; buffer holds at least every data byte the text can produce.
    private static bool Decode(ReadOnlySpan<char> text, Span<byte> buffer, [NotNullWhen(true)] out byte[]? data, [NotNullWhen(false)] out string? error)
    {
        data = null;
        int written = 0;
        int acc = 0;
        int accBits = 0;
        int check = 0;
        int previous = -1; // the last symbol read; it becomes data when another symbol follows
        int symbols = 0;

        foreach (char c in text)
        {
            if (c is ' ' or '\t' or '\n' or '\v' or '\f' or '\r' or '-')
            {
                continue;
            }

            int value = SymbolValue(c);
            if (value < 0)
            {
                error = "invalid-character";
                return false;
            }

            if (previous >= 0)
            {
                if (previous >= 32)
                {
                    error = "misplaced-check-symbol";
                    return false;
                }

                check = ((check * 32) + previous) % 37;
                acc = (acc << 5) | previous;
                accBits += 5;
                if (accBits >= 8)
                {
                    accBits -= 8;
                    buffer[written++] = (byte)(acc >> accBits);
                    acc &= (1 << accBits) - 1;
                }
            }

            previous = value;
            symbols++;
        }

        if (symbols == 0)
        {
            error = "empty";
            return false;
        }

        int dataSymbols = symbols - 1;
        int bytes = (int)((long)dataSymbols * 5 / 8);
        if ((((long)bytes * 8) + 4) / 5 != dataSymbols)
        {
            error = "invalid-length";
            return false;
        }

        if (previous != check)
        {
            error = "check-symbol-mismatch";
            return false;
        }

        if (acc != 0)
        {
            error = "non-zero-padding";
            return false;
        }

        data = buffer[..bytes].ToArray();
        error = null;
        return true;
    }

    private static int SymbolValue(char c)
    {
        switch (c)
        {
            case >= '0' and <= '9': return c - '0';
            case 'O' or 'o': return 0;
            case 'I' or 'i' or 'L' or 'l': return 1;
            case '*': return 32;
            case '~': return 33;
            case '$': return 34;
            case '=': return 35;
            case 'U' or 'u': return 36;
        }

        if (c is >= 'a' and <= 'z')
        {
            c = (char)(c - 32);
        }

        if (c is < 'A' or > 'Z')
        {
            return -1;
        }

        int index = Alphabet.IndexOf(c, StringComparison.Ordinal);
        return index is >= 0 and < 32 ? index : -1;
    }

    private readonly ref struct EncodeState(ReadOnlySpan<byte> data, int dataSymbols, bool groups, int width, int groupsPerLine)
    {
        public ReadOnlySpan<byte> Data { get; } = data;

        public int DataSymbols { get; } = dataSymbols;

        public bool Groups { get; } = groups;

        public int Width { get; } = width;

        public int GroupsPerLine { get; } = groupsPerLine;
    }
}
