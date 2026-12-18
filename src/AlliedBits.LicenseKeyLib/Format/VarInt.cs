// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;

namespace AlliedBits.LicenseKeyLib;

/// <summary>Unsigned LEB128 varints (shortest form required, at most 10 bytes) and their ZigZag signed variant.</summary>
internal static class VarInt
{
    private const int MaxBytes = 10;

    /// <summary>Reads a varint at <paramref name="pos"/>. On failure <paramref name="pos"/> is unspecified.</summary>
    public static bool TryRead(ReadOnlySpan<byte> s, ref int pos, out ulong value) =>
        TryRead(s, ref pos, out value, out _);

    /// <summary>
    /// Reads a varint at <paramref name="pos"/> and, on failure, tells whether the input ended too early
    /// (<paramref name="truncated"/> is <see langword="true"/>) or the encoding is invalid (overlong, non-shortest or overflowing).
    /// On failure <paramref name="pos"/> is unspecified.
    /// </summary>
    public static bool TryRead(ReadOnlySpan<byte> s, ref int pos, out ulong value, out bool truncated)
    {
        value = 0;
        truncated = false;
        var p = pos;
        for (var i = 0; i < MaxBytes; i++)
        {
            if ((uint)p >= (uint)s.Length)
            {
                truncated = true;
                return false;
            }

            var b = s[p++];
            if (i == MaxBytes - 1 && b > 0x01)
            {
                return false;
            }

            value |= (ulong)(b & 0x7F) << (7 * i);
            if ((b & 0x80) == 0)
            {
                if (b == 0 && i > 0)
                {
                    return false;
                }

                pos = p;
                return true;
            }
        }

        return false;
    }

    /// <summary>Writes the shortest varint encoding of <paramref name="value"/>.</summary>
    public static void Write(IBufferWriter<byte> w, ulong value)
    {
        Span<byte> buffer = stackalloc byte[MaxBytes];
        var n = 0;
        while (value >= 0x80)
        {
            buffer[n++] = (byte)(value | 0x80);
            value >>= 7;
        }

        buffer[n++] = (byte)value;
        w.Write(buffer[..n]);
    }

    /// <summary>Reads a ZigZag-mapped signed varint.</summary>
    public static bool TryReadSigned(ReadOnlySpan<byte> s, ref int pos, out long value)
    {
        if (!TryRead(s, ref pos, out var raw))
        {
            value = 0;
            return false;
        }

        value = ZigZagDecode(raw);
        return true;
    }

    /// <summary>Maps a ZigZag-encoded value back to the signed value.</summary>
    public static long ZigZagDecode(ulong raw) => (long)(raw >> 1) ^ -(long)(raw & 1);

    /// <summary>Writes a ZigZag-mapped signed varint.</summary>
    public static void WriteSigned(IBufferWriter<byte> w, long value) =>
        Write(w, (ulong)((value << 1) ^ (value >> 63)));
}
