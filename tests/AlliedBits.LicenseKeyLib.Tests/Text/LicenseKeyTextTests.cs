// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib.Tests.Text;

public class LicenseKeyTextTests
{
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U";

    private static byte[] SampleKey(int length, int seed = 12345)
    {
        var bytes = new byte[length];
        new Random(seed).NextBytes(bytes);
        return bytes;
    }

    [Theory]
    [InlineData(new byte[] { }, "0")]
    [InlineData(new byte[] { 0x00 }, "000")]
    [InlineData(new byte[] { 0xFF }, "ZWN")]
    public void Encodes_reference_vectors(byte[] data, string expected) =>
        Assert.Equal(expected, LicenseKeyText.Encode(data));

    [Fact]
    public void Header_of_a_v1_key_reads_ABKEYS01() =>
        Assert.StartsWith("ABKEYS01", LicenseKeyText.Encode(new byte[] { 0x52, 0xE6, 0xEF, 0x64, 0x01, 0x00 }));

    [Fact]
    public void Check_symbol_uses_extended_alphabet()
    {
        var seen = new HashSet<char>();
        for (int len = 0; len < 40 && seen.Count < 5; len++)
        {
            for (int seed = 0; seed < 200; seed++)
            {
                string text = LicenseKeyText.Encode(SampleKey(len, seed));
                char last = text[^1];
                if ("*~$=U".Contains(last))
                {
                    seen.Add(last);
                    Assert.True(LicenseKeyText.TryDecode(text, out var back, out _));
                    Assert.Equal(SampleKey(len, seed), back);
                }
            }
        }

        Assert.Equal(5, seen.Count);
    }

    [Fact]
    public void Round_trips_every_length_0_to_64_with_leading_and_trailing_zero_bytes()
    {
        for (int len = 0; len <= 64; len++)
        {
            foreach (var format in new[] { null, LicenseKeyTextFormat.Grouped, new LicenseKeyTextFormat { UseGroups = true, LineWidth = 17 }, new LicenseKeyTextFormat { LineWidth = 7 } })
            {
                var data = SampleKey(len);
                if (len > 0) { data[0] = 0; data[^1] = 0; }
                if (len > 3) { data[1] = 0; data[^2] = 0; }
                string text = LicenseKeyText.Encode(data, format);
                Assert.True(LicenseKeyText.TryDecode(text, out var back, out var error), error);
                Assert.Equal(data, back);
                Assert.Equal(text.ToUpperInvariant(), text);
            }

            var zeros = new byte[len];
            Assert.True(LicenseKeyText.TryDecode(LicenseKeyText.Encode(zeros), out var z, out _));
            Assert.Equal(zeros, z);
        }
    }

    [Fact]
    public void Decoding_ignores_whitespace_hyphens_case_and_maps_aliases()
    {
        // "000" is 0x00; spelled with aliases: o -> 0, O -> 0
        Assert.True(LicenseKeyText.TryDecode("oO0", out var a, out _));
        Assert.Equal(new byte[] { 0 }, a);

        // 1 aliases
        byte[] data = { 0x08, 0x42, 0x10, 0x84 };
        string text = LicenseKeyText.Encode(data);
        string aliased = text.Replace('1', 'l').Replace("0", "o");
        Assert.True(LicenseKeyText.TryDecode(aliased.ToLowerInvariant(), out var b, out var e1), e1);
        Assert.Equal(data, b);
        Assert.True(LicenseKeyText.TryDecode(text.Replace('1', 'I'), out var c, out _));
        Assert.Equal(data, c);

        string messy = " " + string.Join("\r\n\t - ", text.Select(ch => ch.ToString())) + "\n";
        Assert.True(LicenseKeyText.TryDecode(messy, out var d, out var e2), e2);
        Assert.Equal(data, d);
        Assert.True(LicenseKeyText.TryDecode("\v\f" + text + "\v\f", out var f, out _));
        Assert.Equal(data, f);
    }

    [Fact]
    public void Grouped_format_uses_groups_of_five_and_line_width()
    {
        var data = SampleKey(10);
        string plain = LicenseKeyText.Encode(data); // 16 data symbols + check = 17
        Assert.Equal(17, plain.Length);
        string grouped = LicenseKeyText.Encode(data, LicenseKeyTextFormat.Grouped);
        Assert.Equal($"{plain[..5]}-{plain[5..10]}-{plain[10..15]}-{plain[15..]}", grouped);

        string wrapped = LicenseKeyText.Encode(data, new LicenseKeyTextFormat { UseGroups = true, LineWidth = 11 });
        Assert.Equal($"{plain[..5]}-{plain[5..10]}\n{plain[10..15]}-{plain[15..]}", wrapped);

        // width 10 holds one group, width 16 holds two groups
        Assert.Equal($"{plain[..5]}\n{plain[5..10]}\n{plain[10..15]}\n{plain[15..]}",
            LicenseKeyText.Encode(data, new LicenseKeyTextFormat { UseGroups = true, LineWidth = 10 }));
        Assert.Equal($"{plain[..5]}-{plain[5..10]}\n{plain[10..15]}-{plain[15..]}",
            LicenseKeyText.Encode(data, new LicenseKeyTextFormat { UseGroups = true, LineWidth = 16 }));

        // without groups
        Assert.Equal($"{plain[..6]}\n{plain[6..12]}\n{plain[12..]}",
            LicenseKeyText.Encode(data, new LicenseKeyTextFormat { LineWidth = 6 }));

        // total symbol counts (data + check) that are multiples of 5: no trailing hyphen or newline
        var grouped5 = new LicenseKeyTextFormat { UseGroups = true, LineWidth = 5 };
        var plain5 = new LicenseKeyTextFormat { LineWidth = 5 };
        string five = LicenseKeyText.Encode(SampleKey(2));
        Assert.Equal(5, five.Length);
        Assert.Equal(five, LicenseKeyText.Encode(SampleKey(2), LicenseKeyTextFormat.Grouped));
        Assert.Equal(five, LicenseKeyText.Encode(SampleKey(2), grouped5));
        Assert.Equal(five, LicenseKeyText.Encode(SampleKey(2), plain5));

        string s = LicenseKeyText.Encode(SampleKey(15));
        Assert.Equal(25, s.Length);
        string[] parts = { s[..5], s[5..10], s[10..15], s[15..20], s[20..] };
        Assert.Equal(string.Join("-", parts), LicenseKeyText.Encode(SampleKey(15), LicenseKeyTextFormat.Grouped));
        Assert.Equal(string.Join("\n", parts), LicenseKeyText.Encode(SampleKey(15), grouped5));
        Assert.Equal(string.Join("\n", parts), LicenseKeyText.Encode(SampleKey(15), plain5));
    }

    [Fact]
    public void Encode_rejects_bad_line_width()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => LicenseKeyText.Encode(new byte[3], new LicenseKeyTextFormat { UseGroups = true, LineWidth = 4 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => LicenseKeyText.Encode(new byte[3], new LicenseKeyTextFormat { LineWidth = -1 }));
        Assert.NotNull(LicenseKeyText.Encode(new byte[3], new LicenseKeyTextFormat { LineWidth = 1 }));
    }

    [Fact]
    public void Every_single_symbol_change_and_adjacent_swap_is_detected()
    {
        var data = SampleKey(40);
        string text = LicenseKeyText.Encode(data);
        string[] allowed = { "check-symbol-mismatch", "invalid-length", "non-zero-padding", "misplaced-check-symbol" };

        void AssertRejected(string changed)
        {
            bool ok = LicenseKeyText.TryDecode(changed, out var back, out var error);
            if (ok)
            {
                Assert.Fail($"Accepted a changed text; decoded equal to original: {back!.AsSpan().SequenceEqual(data)}");
            }

            Assert.Contains(error, allowed);
        }

        for (int i = 0; i < text.Length; i++)
        {
            foreach (char symbol in Alphabet)
            {
                if (symbol == text[i]) { continue; }
                AssertRejected(text[..i] + symbol + text[(i + 1)..]);
            }

            if (i + 1 < text.Length && text[i] != text[i + 1])
            {
                AssertRejected(text[..i] + text[i + 1] + text[i] + text[(i + 2)..]);
            }
        }
    }

    [Theory]
    [InlineData("\u00A0", "invalid-character")]
    [InlineData("\uFEFF", "invalid-character")]
    [InlineData("\u200B", "invalid-character")]
    [InlineData("#", "invalid-character")]
    [InlineData("U", "misplaced-check-symbol")]
    [InlineData("*", "misplaced-check-symbol")]
    public void Rejects_bad_input_without_throwing(string inserted, string error)
    {
        string text = inserted + LicenseKeyText.Encode(SampleKey(12));
        Assert.False(LicenseKeyText.TryDecode(text, out var data, out var actual));
        Assert.Null(data);
        Assert.Equal(error, actual);
    }

    [Fact]
    public void Rejects_impossible_length_non_zero_padding_and_too_long_input()
    {
        Assert.False(LicenseKeyText.TryDecode("", out _, out var e));
        Assert.Equal("empty", e);
        Assert.False(LicenseKeyText.TryDecode(" - \r\n", out _, out e));
        Assert.Equal("empty", e);

        // one data symbol is not the length of any byte string
        Assert.False(LicenseKeyText.TryDecode("00", out _, out e));
        Assert.Equal("invalid-length", e);

        // 0xFF encodes as ZWN; the padding of W (11100) is 00; use X (11101) for non-zero padding with a valid check symbol
        int check = ((31 * 32) + Alphabet.IndexOf('X')) % 37;
        Assert.False(LicenseKeyText.TryDecode("ZX" + Alphabet[check], out _, out e));
        Assert.Equal("non-zero-padding", e);

        // wrong check symbol
        Assert.False(LicenseKeyText.TryDecode("ZWM", out _, out e));
        Assert.Equal("check-symbol-mismatch", e);

        // only a check symbol, wrong
        Assert.False(LicenseKeyText.TryDecode("U", out _, out e));
        Assert.Equal("check-symbol-mismatch", e);

        string max = new('0', LicenseKeyText.MaxTextLength);
        Assert.False(LicenseKeyText.TryDecode(max + "0", out var data, out e));
        Assert.Equal("too-long", e);
        Assert.Null(data);
        Assert.False(LicenseKeyText.TryDecode(new string(' ', LicenseKeyText.MaxTextLength + 1), out _, out e));
        Assert.Equal("too-long", e);

        // exactly at the limit: processed (all zeros with a zero check symbol is a valid 20479-byte key)
        Assert.True(LicenseKeyText.TryDecode(max, out var maxData, out _));
        Assert.Equal(20479, maxData.Length);
    }

    [Theory]
    [InlineData(600)]   // a typical key: the buffer is on the stack
    [InlineData(1023)]  // 1638 characters: the buffer needs 1024 bytes, the most that goes on the stack
    [InlineData(1024)]  // 1640 characters: rented from the pool
    [InlineData(12000)] // with the separators below, still within the text limit
    public void Round_trips_around_the_stack_and_pool_buffer_sizes(int length)
    {
        var data = SampleKey(length, seed: length);
        var text = LicenseKeyText.Encode(data);
        Assert.True(LicenseKeyText.TryDecode(text, out var decoded, out var error), error);
        Assert.Equal(data, decoded);

        // Separators make the text longer than its symbols; the buffer is sized from the text, so it still fits.
        Assert.True(LicenseKeyText.TryDecode(string.Join(" ", text.Chunk(4).Select(c => new string(c))), out decoded, out error), error);
        Assert.Equal(data, decoded);
    }

    [Fact]
    public void Decodes_the_largest_accepted_input()
    {
        var data = SampleKey(16384);
        string compact = LicenseKeyText.Encode(data);
        Assert.True(compact.Length <= LicenseKeyText.MaxTextLength);
        Assert.True(LicenseKeyText.TryDecode(compact, out var back, out _));
        Assert.Equal(data, back);
    }
}
