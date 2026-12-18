// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;

namespace AlliedBits.LicenseKeyLib;

/// <summary>Dates as varint day numbers since 2000-01-01, valid through 9999-12-31.</summary>
internal static class LicenseDate
{
    private static readonly DateOnly Last = new(9999, 12, 31);

    /// <summary>Gets day 0: 2000-01-01.</summary>
    public static DateOnly Epoch => new(2000, 1, 1);

    /// <summary>Returns whether <paramref name="d"/> lies in 2000-01-01 … 9999-12-31.</summary>
    public static bool IsInRange(DateOnly d) => d >= Epoch && d <= Last;

    /// <summary>Reads a date; fails on a bad varint or a day number beyond 9999-12-31.</summary>
    public static bool TryRead(ReadOnlySpan<byte> s, ref int pos, out DateOnly date)
    {
        date = default;
        if (!VarInt.TryRead(s, ref pos, out var days))
        {
            return false;
        }

        var max = (ulong)(Last.DayNumber - Epoch.DayNumber);
        if (days > max)
        {
            return false;
        }

        date = DateOnly.FromDayNumber(Epoch.DayNumber + (int)days);
        return true;
    }

    /// <summary>Writes a date.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The date is outside 2000-01-01 … 9999-12-31.</exception>
    public static void Write(IBufferWriter<byte> w, DateOnly date)
    {
        if (!IsInRange(date))
        {
            throw new ArgumentOutOfRangeException(nameof(date), "The date must be between 2000-01-01 and 9999-12-31.");
        }

        VarInt.Write(w, (ulong)(date.DayNumber - Epoch.DayNumber));
    }
}
