// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

#pragma warning disable CA5394 // Random is fine here: the mutations are deliberately reproducible from a seed, nothing is secret.

namespace AlliedBits.LicenseKeyLib.Fuzz;

/// <summary>A seed key with the validator (policy) it is valid under.</summary>
internal sealed record FuzzSeed(string Name, byte[] Key, LicenseKeyValidator Validator, string RootsHex, bool MustBeAuthentic);

/// <summary>The mutations of the fuzzer.</summary>
internal static class Mutator
{
    private static readonly ulong[] InterestingValues =
    [
        0, 1, 2, 3, 7, 8, 63, 64, 127, 128, 129, 255, 256, 1023, 1024, 1025, 4095, 4096, 4097, 16383, 16384, 16385,
        65535, 65536, int.MaxValue, (ulong)int.MaxValue + 1, uint.MaxValue, long.MaxValue, ulong.MaxValue,
    ];

    /// <summary>Applies one to three random mutations to a copy of <paramref name="key"/>; <paramref name="steps"/> receives their descriptions.</summary>
    public static byte[] Mutate(byte[] key, IReadOnlyList<FuzzSeed> seeds, Random random, List<string> steps)
    {
        var data = (byte[])key.Clone();
        var count = random.Next(4) == 0 ? random.Next(2, 4) : 1;
        for (var i = 0; i < count; i++)
        {
            data = random.Next(9) switch
            {
                0 => FlipBits(data, random, steps),
                1 => SetByte(data, random, steps),
                2 => Insert(data, random, steps),
                3 => Delete(data, random, steps),
                4 => Truncate(data, random, steps),
                5 => Splice(data, seeds, random, steps),
                6 or 7 => EditVarint(data, random, steps),
                _ => SwapCertificate(data, seeds, random, steps),
            };
        }

        return data;
    }

    private static int Position(byte[] data, Random random, int extra = 0)
    {
        // Half of the positions fall into the first 64 bytes, where the header and the lengths are.
        var limit = Math.Max(1, data.Length + extra);
        return random.Next(2) == 0 ? random.Next(Math.Min(64, limit)) : random.Next(limit);
    }

    private static byte[] FlipBits(byte[] data, Random random, List<string> steps)
    {
        if (data.Length == 0)
        {
            return data;
        }

        var flips = random.Next(1, 4);
        for (var i = 0; i < flips; i++)
        {
            var pos = Position(data, random);
            var bit = random.Next(8);
            data[pos] ^= (byte)(1 << bit);
            steps.Add($"flip bit {bit} of byte {pos}");
        }

        return data;
    }

    private static byte[] SetByte(byte[] data, Random random, List<string> steps)
    {
        if (data.Length == 0)
        {
            return data;
        }

        var pos = Position(data, random);
        var value = random.Next(4) switch
        {
            0 => (byte)0,
            1 => (byte)0xFF,
            2 => (byte)0x80,
            _ => (byte)random.Next(256),
        };
        data[pos] = value;
        steps.Add($"set byte {pos} to 0x{value:X2}");
        return data;
    }

    private static byte[] Insert(byte[] data, Random random, List<string> steps)
    {
        var pos = Position(data, random, 1);
        var count = random.Next(1, 9);
        var extra = new byte[count];
        random.NextBytes(extra);
        steps.Add($"insert {count} bytes at {pos}");
        return [.. data.AsSpan(0, Math.Min(pos, data.Length)), .. extra, .. data.AsSpan(Math.Min(pos, data.Length))];
    }

    private static byte[] Delete(byte[] data, Random random, List<string> steps)
    {
        if (data.Length == 0)
        {
            return data;
        }

        var pos = Position(data, random);
        var count = Math.Min(random.Next(1, 9), data.Length - pos);
        steps.Add($"delete {count} bytes at {pos}");
        return [.. data.AsSpan(0, pos), .. data.AsSpan(pos + count)];
    }

    private static byte[] Truncate(byte[] data, Random random, List<string> steps)
    {
        var length = random.Next(data.Length + 1);
        steps.Add($"truncate to {length}");
        return data[..length];
    }

    private static byte[] Splice(byte[] data, IReadOnlyList<FuzzSeed> seeds, Random random, List<string> steps)
    {
        var other = seeds[random.Next(seeds.Count)];
        var cutA = random.Next(data.Length + 1);
        var cutB = random.Next(other.Key.Length + 1);
        steps.Add($"splice first {cutA} bytes with {other.Name} from {cutB}");
        return [.. data.AsSpan(0, cutA), .. other.Key.AsSpan(cutB)];
    }

    /// <summary>Overwrites or inserts a varint (an interesting value, or an over-long or truncated form) where a length or a number may sit.</summary>
    private static byte[] EditVarint(byte[] data, Random random, List<string> steps)
    {
        var pos = Position(data, random, 1);
        pos = Math.Min(pos, data.Length);
        var value = random.Next(3) == 0 ? (ulong)random.Next(0, 5000) : InterestingValues[random.Next(InterestingValues.Length)];
        var encoded = new List<byte>();
        var v = value;
        while (v >= 0x80)
        {
            encoded.Add((byte)(v | 0x80));
            v >>= 7;
        }

        encoded.Add((byte)v);
        string form;
        switch (random.Next(4))
        {
            case 0: // over-long: a redundant zero continuation
                encoded[^1] |= 0x80;
                encoded.Add(0);
                form = "over-long";
                break;
            case 1: // unterminated
                encoded[^1] |= 0x80;
                form = "unterminated";
                break;
            default:
                form = "plain";
                break;
        }

        var insert = random.Next(3) == 0;
        var replaced = insert ? 0 : Math.Min(random.Next(1, 3), data.Length - pos);
        steps.Add($"{(insert ? "insert" : "overwrite")} {form} varint {value} at {pos}");
        return [.. data.AsSpan(0, pos), .. encoded, .. data.AsSpan(pos + replaced)];
    }

    /// <summary>Replaces an embedded certificate with one of another key (and fixes a length prefix in front of it, half of the time).</summary>
    private static byte[] SwapCertificate(byte[] data, IReadOnlyList<FuzzSeed> seeds, Random random, List<string> steps)
    {
        var mine = FindCertificates(data);
        if (mine.Count == 0)
        {
            return EditVarint(data, random, steps);
        }

        var other = seeds[random.Next(seeds.Count)];
        var theirs = FindCertificates(other.Key);
        if (theirs.Count == 0)
        {
            return EditVarint(data, random, steps);
        }

        var (start, length) = mine[random.Next(mine.Count)];
        var (otherStart, otherLength) = theirs[random.Next(theirs.Count)];
        var replacement = other.Key.AsSpan(otherStart, otherLength).ToArray();
        var fixPrefix = random.Next(2) == 0;
        var prefixLength = 0;
        byte[] prefix = [];
        if (fixPrefix)
        {
            // A length prefix of 1 to 2 bytes in front of the certificate that holds its old length.
            for (var n = 1; n <= 2 && start - n >= 0; n++)
            {
                var p = start - n;
                if (VarInt.TryRead(data, ref p, out var value) && p == start && value == (ulong)length)
                {
                    prefixLength = n;
                    var buffer = new System.Buffers.ArrayBufferWriter<byte>();
                    VarInt.Write(buffer, (ulong)otherLength);
                    prefix = buffer.WrittenSpan.ToArray();
                    break;
                }
            }
        }

        steps.Add($"swap certificate at {start} ({length} bytes) with one of {other.Name} ({otherLength} bytes){(prefixLength > 0 ? ", length prefix fixed" : string.Empty)}");
        return [.. data.AsSpan(0, start - prefixLength), .. prefix, .. replacement, .. data.AsSpan(start + length)];
    }

    /// <summary>Finds DER SEQUENCEs that look like certificates (SEQUENCE with a 2-byte length holding a SEQUENCE).</summary>
    private static List<(int Start, int Length)> FindCertificates(byte[] data)
    {
        var found = new List<(int, int)>();
        for (var i = 0; i + 8 < data.Length; i++)
        {
            if (data[i] == 0x30 && data[i + 1] == 0x82 && data[i + 4] == 0x30)
            {
                var length = 4 + ((data[i + 2] << 8) | data[i + 3]);
                if (length >= 100 && i + length <= data.Length)
                {
                    found.Add((i, length));
                    i += length - 1;
                }
            }
        }

        return found;
    }
}
