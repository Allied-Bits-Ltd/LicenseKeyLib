// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;
using System.Text;

namespace AlliedBits.LicenseKeyLib.Tests.Format;

public class PrimitivesTests
{
    private static byte[] Hex(string hex) => Convert.FromHexString(hex);

    [Theory]
    [InlineData("", true)]
    [InlineData("80", true)]
    [InlineData("FFFF", true)]
    [InlineData("8000", false)]
    [InlineData("FFFFFFFFFFFFFFFFFF02", false)]
    [InlineData("80808080808080808080", false)]
    public void VarInt_reports_whether_a_failure_is_a_truncation(string hex, bool truncated)
    {
        var pos = 0;
        Assert.False(VarInt.TryRead(Hex(hex), ref pos, out _, out var reportedTruncated));
        Assert.Equal(truncated, reportedTruncated);
    }

    [Theory]
    [InlineData(0UL, "00")]
    [InlineData(127UL, "7F")]
    [InlineData(128UL, "8001")]
    [InlineData(ulong.MaxValue, "FFFFFFFFFFFFFFFFFF01")]
    public void VarInt_round_trips(ulong value, string hex)
    {
        var writer = new ArrayBufferWriter<byte>();
        VarInt.Write(writer, value);
        Assert.Equal(hex, Convert.ToHexString(writer.WrittenSpan));

        var pos = 0;
        Assert.True(VarInt.TryRead(Hex(hex), ref pos, out var read));
        Assert.Equal(value, read);
        Assert.Equal(hex.Length / 2, pos);
    }

    [Theory]
    [InlineData("8000")]
    [InlineData("FF00")]
    [InlineData("80")]
    [InlineData("FFFFFFFFFFFFFFFFFF02")]
    [InlineData("FFFFFFFFFFFFFFFFFFFF01")]
    public void VarInt_rejects_non_canonical_truncated_and_overflowing(string hex)
    {
        var pos = 0;
        Assert.False(VarInt.TryRead(Hex(hex), ref pos, out _));
    }

    [Theory]
    [InlineData(0xFFFF)]
    [InlineData(0xFDD0)]
    [InlineData(0xFDEF)]
    [InlineData(0xFFFE)]
    [InlineData(0x1FFFF)]
    [InlineData(0x10FFFF)]
    public void Text_rules_reject_noncharacters(int codePoint)
    {
        Assert.Equal("noncharacter", TextRules.Check("A" + char.ConvertFromUtf32(codePoint)));
    }

    [Fact]
    public void Normalization_probe_is_true_with_real_globalization_support()
    {
        Assert.True(TextRules.NormalizationSupported);
    }

    [Fact]
    public void Nfc_step_is_skipped_only_when_normalization_is_unsupported()
    {
        Assert.Equal("not-nfc", TextRules.Check("Mu\u0308ller", true));
        Assert.Null(TextRules.Check("Mu\u0308ller", false));
        Assert.Equal("control-character", TextRules.Check("a\u0001", false));
    }

    [Fact]
    public void VarInt_reads_from_an_offset_and_stops_at_the_end_of_the_value()
    {
        var pos = 1;
        Assert.True(VarInt.TryRead(Hex("FF8001AA"), ref pos, out var value));
        Assert.Equal(128UL, value);
        Assert.Equal(3, pos);
    }

    [Theory]
    [InlineData(-1L, "01")]
    [InlineData(0L, "00")]
    [InlineData(1L, "02")]
    [InlineData(int.MaxValue, "FEFFFFFF0F")]
    [InlineData(int.MinValue, "FFFFFFFF0F")]
    public void ZigZag_matches_spec(long value, string hex)
    {
        var writer = new ArrayBufferWriter<byte>();
        VarInt.WriteSigned(writer, value);
        Assert.Equal(hex, Convert.ToHexString(writer.WrittenSpan));

        var pos = 0;
        Assert.True(VarInt.TryReadSigned(Hex(hex), ref pos, out var read));
        Assert.Equal(value, read);
    }

    [Fact]
    public void ZigZag_agrees_with_the_32_bit_formula_for_boundary_ints()
    {
        foreach (var n in new[] { 0, 1, -1, 2, -2, 1000, -1000, int.MaxValue, int.MinValue, int.MaxValue - 1, int.MinValue + 1 })
        {
            var expected = (ulong)(uint)((n << 1) ^ (n >> 31));
            var expectedWriter = new ArrayBufferWriter<byte>();
            VarInt.Write(expectedWriter, expected);
            var actualWriter = new ArrayBufferWriter<byte>();
            VarInt.WriteSigned(actualWriter, n);
            Assert.Equal(expectedWriter.WrittenSpan.ToArray(), actualWriter.WrittenSpan.ToArray());
        }
    }

    [Fact]
    public void Dates_encode_days_since_2000_01_01_and_reject_out_of_range()
    {
        var writer = new ArrayBufferWriter<byte>();
        LicenseDate.Write(writer, new DateOnly(2000, 1, 1));
        Assert.Equal("00", Convert.ToHexString(writer.WrittenSpan));

        var last = new DateOnly(9999, 12, 31);
        writer = new ArrayBufferWriter<byte>();
        LicenseDate.Write(writer, last);
        var pos = 0;
        Assert.True(LicenseDate.TryRead(writer.WrittenSpan, ref pos, out var date));
        Assert.Equal(last, date);

        var beyond = new ArrayBufferWriter<byte>();
        VarInt.Write(beyond, (ulong)(last.DayNumber - LicenseDate.Epoch.DayNumber + 1));
        pos = 0;
        Assert.False(LicenseDate.TryRead(beyond.WrittenSpan, ref pos, out _));

        Assert.True(LicenseDate.IsInRange(last));
        Assert.False(LicenseDate.IsInRange(new DateOnly(1999, 12, 31)));
        Assert.Throws<ArgumentOutOfRangeException>(() => LicenseDate.Write(new ArrayBufferWriter<byte>(), new DateOnly(1999, 12, 31)));
    }

    [Fact]
    public void Dates_reject_a_huge_varint()
    {
        var pos = 0;
        Assert.False(LicenseDate.TryRead(Hex("FFFFFFFFFFFFFFFFFF01"), ref pos, out _));
    }

    [Theory]
    [InlineData("ACME Ltd.", null)]
    [InlineData("", "empty")]
    [InlineData(" A", "surrounding-whitespace")]
    [InlineData("A ", "surrounding-whitespace")]
    [InlineData("A\u0007", "control-character")]
    [InlineData("A\u0085", "control-character")]
    [InlineData("A\u202E", "bidi-character")]
    [InlineData("A\u2066", "bidi-character")]
    [InlineData("Mu\u0308ller", "not-nfc")]
    public void Text_rules(string value, string? reason) => Assert.Equal(reason, TextRules.Check(value));

    [Fact]
    public void Text_rules_reject_lone_surrogates()
    {
        // Not an InlineData: the test framework would replace a lone surrogate in its serialized data.
        Assert.Equal("invalid-utf16", TextRules.Check("A\uD800"));
        Assert.Equal("invalid-utf16", TextRules.Check("\uDC00B"));
    }

    [Fact]
    public void Text_rules_limit_256_scalars()
    {
        var max = string.Concat(Enumerable.Repeat("\U0001F600", 256));
        Assert.Equal(1024, Encoding.UTF8.GetByteCount(max));
        Assert.Null(TextRules.Check(max));
        Assert.Equal("too-many-characters", TextRules.Check(new string('a', 257)));
    }

    [Fact]
    public void Signature_label_is_the_35_byte_ascii_label_and_a_zero_byte()
    {
        var expected = Encoding.ASCII.GetBytes("AlliedBits.LicenseKeyLib/LicenseV1").Append((byte)0).ToArray();
        Assert.Equal(35, FormatConstants.SignatureLabel.Length);
        Assert.Equal(expected, FormatConstants.SignatureLabel.ToArray());
    }

    [Fact]
    public void Magic_and_limits_match_the_spec()
    {
        Assert.Equal(Hex("52E6EF64"), FormatConstants.Magic.ToArray());
        Assert.Equal(1, FormatConstants.Version1);
        Assert.Equal(16384, FormatConstants.MaxKeyBytes);
        Assert.Equal(3, FormatConstants.MaxCertificates);
        Assert.Equal(4096, FormatConstants.MaxCertificateBytes);
        Assert.Equal(1024, FormatConstants.MaxFieldBytes);
        Assert.Equal(1023, FormatConstants.MaxFieldNumber);
        Assert.Equal(8, FormatConstants.ReferencedIdLength);
    }

    [Fact]
    public void Codec_error_carries_status_and_detail()
    {
        var error = new CodecError(LicenseValidationStatus.Malformed, "truncated");
        Assert.Equal(LicenseValidationStatus.Malformed, error.Status);
        Assert.Equal("truncated", error.Detail);
    }
}
