// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;
using System.Text;

namespace AlliedBits.LicenseKeyLib.Tests.Format;

public class BodyCodecTests
{
    private static readonly DateOnly Issue = new(2027, 1, 10);

    private static string DateHex(DateOnly date)
    {
        var writer = new ArrayBufferWriter<byte>();
        LicenseDate.Write(writer, date);
        return Convert.ToHexString(writer.WrittenSpan);
    }

    private static string CoreHex => "00 01 01 2A " + DateHex(Issue) + " 0A 00";

    private static string NameHex => "09 41434D45204C74642E";

    private static LicenseData Minimal() => new()
    {
        ProductId = 1,
        LicenseTypeId = 1,
        LicenseId = 42,
        IssueDate = Issue,
        Seats = 5,
        LicenseeName = "ACME Ltd.",
    };

    private static byte[] Write(LicenseData data)
    {
        var writer = new ArrayBufferWriter<byte>();
        BodyCodec.Write(data, writer);
        return writer.WrittenSpan.ToArray();
    }

    private static byte[] Hex(string hex) => Convert.FromHexString(hex.Replace(" ", string.Empty));

    private static LicenseData Full() => Minimal() with
    {
        IsEvaluation = true,
        Features = 0xFFFF_FFFF_FFFF_FFFFUL,
        ExpirationDate = new DateOnly(2028, 1, 10),
        CooldownDays = 30,
        UpdateEligibilityEndDate = new DateOnly(2027, 12, 31),
        EligibleReleaseDateLimit = new DateOnly(2027, 6, 1),
        MinimumMajorVersion = 2,
        MajorVersionLimit = 5,
        OrderInformation = "Order 17",
        CustomData = new byte[] { 1, 2, 3 },
        Extensions = [new LicenseExtension(9, 77UL), new LicenseExtension(1023, new byte[] { 9, 8 })],
    };

    [Fact]
    public void Minimal_body_has_the_exact_bytes()
    {
        Assert.Equal(9871, Issue.DayNumber - new DateOnly(2000, 1, 1).DayNumber);
        var expected = Hex(CoreHex + " " + NameHex);
        Assert.Equal("00 01 01 2A 8F4D 0A 00 09 41434D45204C74642E".Replace(" ", string.Empty), Convert.ToHexString(expected));
        Assert.Equal(expected, Write(Minimal()));

        Assert.True(BodyCodec.TryRead(expected, out var data, out _));
        Assert.Equal(Minimal(), data);
    }

    [Fact]
    public void All_optional_fields_round_trip_in_ascending_order()
    {
        var bytes = Write(Full());
        Assert.True(BodyCodec.TryRead(bytes, out var data, out var error), error.Detail);
        Assert.Equal(Full(), data);
        Assert.Equal(bytes, Write(data!));

        // Keys appear in ascending order after the core.
        var core = Write(Minimal() with { IsEvaluation = true, Features = 0xFFFF_FFFF_FFFF_FFFFUL }).Length;
        var keys = new List<int>();
        var pos = core;
        while (pos < bytes.Length)
        {
            Assert.True(VarInt.TryRead(bytes, ref pos, out var key));
            keys.Add((int)(key >> 2));
            if ((key & 1) == 0)
            {
                Assert.True(VarInt.TryRead(bytes, ref pos, out _));
            }
            else
            {
                Assert.True(VarInt.TryRead(bytes, ref pos, out var len));
                pos += (int)len;
            }
        }

        Assert.Equal([1, 2, 3, 4, 5, 6, 7, 8, 9, 1023], keys);
    }

    [Fact]
    public void Field_keys_match_the_spec()
    {
        var bytes = Write(Minimal() with { ExpirationDate = new DateOnly(2028, 1, 10), MajorVersionLimit = 3, OrderInformation = "x", CustomData = new byte[] { 1 } });
        var tail = Convert.ToHexString(bytes);
        Assert.Contains("06" + DateHex(new DateOnly(2028, 1, 10)), tail);
        Assert.Contains("1A03", tail);
        Assert.Contains("1D0178", tail);
        Assert.Contains("210101", tail);
    }

    [Fact]
    public void Unknown_non_critical_fields_are_kept_as_extensions()
    {
        // field 9 varint: key (9<<2)|1? no: wire 0, non-critical -> 0x24; field 1023 bytes: (1023<<2)|1 = 0xFFD? varint FD 1F
        var body = Hex(CoreHex + " " + NameHex + " 24 05 FD1F 02 AABB");
        Assert.True(BodyCodec.TryRead(body, out var data, out var error), error.Detail);
        Assert.Equal(2, data!.Extensions.Count);
        Assert.Equal(9, data.Extensions[0].FieldNumber);
        Assert.False(data.Extensions[0].IsBytes);
        Assert.Equal(5UL, data.Extensions[0].Value);
        Assert.Equal(1023, data.Extensions[1].FieldNumber);
        Assert.True(data.Extensions[1].IsBytes);
        Assert.Equal(new byte[] { 0xAA, 0xBB }, data.Extensions[1].Bytes.ToArray());
        Assert.Equal(body, Write(data));
    }

    [Fact]
    public void Unknown_bytes_extension_may_be_empty()
    {
        var body = Hex(CoreHex + " " + NameHex + " 25 00");
        Assert.True(BodyCodec.TryRead(body, out var data, out _));
        Assert.True(data!.Extensions[0].IsBytes);
        Assert.Equal(body, Write(data));
    }

    [Fact]
    public void Unknown_critical_field_is_unsupported()
    {
        var body = Hex(CoreHex + " " + NameHex + " 26 01");
        Assert.False(BodyCodec.TryRead(body, out var data, out var error));
        Assert.Null(data);
        Assert.Equal(LicenseValidationStatus.UnsupportedCriticalField, error.Status);
        Assert.Equal("field-9", error.Detail);
    }

    [Theory]
    [InlineData("02")]
    [InlineData("03")]
    [InlineData("FFFFFFFFFFFFFFFFFF01")]
    [InlineData("80808080808080808001")] // bit 63 alone: reserved, never assigned
    [InlineData("81808080808080808001")] // bit 63 with the evaluation bit
    public void Unknown_licence_flag_bit_is_unsupported(string flags)
    {
        var body = Hex(flags + " 01 01 2A " + DateHex(Issue) + " 0A 00 " + NameHex);
        Assert.False(BodyCodec.TryRead(body, out _, out var error));
        Assert.Equal(LicenseValidationStatus.UnsupportedCriticalField, error.Status);
        Assert.Equal("license-flags", error.Detail);
    }

    [Theory]
    [InlineData("{H} {N} 06 00 06 00", "field-order")]
    [InlineData("{H} {N} 0A 05 06 00", "field-order")]
    [InlineData("{H} {N} 24 01 24 01", "field-order")]
    [InlineData("{H} {N} 07 00", "wrong-field-type:1")]
    [InlineData("{H} {N} 1C 01 01", "wrong-field-type:7")]
    [InlineData("{H} {N} 1F 01 41", "wrong-field-type:7")]
    [InlineData("{H} {N} 22 01", "wrong-field-type:8")]
    [InlineData("{H} {N} 1D 00", "empty-field:7")]
    [InlineData("{H} {N} 21 00", "empty-field:8")]
    [InlineData("{H} {N} 1D 8108", "field-too-long")]
    [InlineData("{H} {N} 25 8108", "field-too-long")]
    [InlineData("{H} {N} 00 00", "field-number")]
    [InlineData("{H} {N} FCFF03 00", "field-number")]
    [InlineData("{H} {N} 1D 05 41", "truncated")]
    [InlineData("{H} {N} 1D", "truncated")]
    [InlineData("{H} {N} 80", "truncated")]
    [InlineData("{H} {N} 06", "truncated")]
    [InlineData("{H} {N} 8000 00", "non-canonical-varint")]
    [InlineData("00 8000 01 2A {D} 0A 00 {N}", "non-canonical-varint")]
    [InlineData("00 01 01 2A {D} 0A 00 09 41434D", "truncated")]
    [InlineData("00 01 01 2A {D} 0A 00 03 65CC81", "bad-text:licensee-name:not-nfc")]
    [InlineData("00 01 01 2A {D} 0A 00 00", "bad-text:licensee-name:empty")]
    [InlineData("00 01 01 2A {D} 0A 00 04 41EFBFBF", "bad-text:licensee-name:noncharacter")]
    [InlineData("00 01 01 2A {D} 0A 00 02 C328", "bad-text:licensee-name:invalid-utf8")]
    [InlineData("00 01 01 2A {D} 0A 00 8108", "field-too-long")]
    [InlineData("00 01 01 2A {D} 0A 00 01 20", "bad-text:licensee-name:surrounding-whitespace")]
    [InlineData("{H} {N} 1D 03 65CC81", "bad-text:order-information:not-nfc")]
    [InlineData("00 00 01 2A {D} 0A 00 {N}", "out-of-range:product-id")]
    [InlineData("00 80808080 08 01 2A {D} 0A 00 {N}", "out-of-range:product-id")]
    [InlineData("00 01 00 2A {D} 0A 00 {N}", "out-of-range:license-type-id")]
    [InlineData("00 01 01 00 {D} 0A 00 {N}", "out-of-range:license-id")]
    [InlineData("00 01 01 2A {D} 03 00 {N}", "out-of-range:seats")]
    [InlineData("00 01 01 2A FFFFFF0F 0A 00 {N}", "out-of-range:issue-date")]
    [InlineData("{H} {N} 06 FFFFFF0F", "out-of-range:expiration-date")]
    [InlineData("{H} {N} 0A 00", "out-of-range:cooldown-days")]
    [InlineData("{H} {N} 16 FFFFFFFF0F", "out-of-range:minimum-major-version")]
    [InlineData("{H} {N} 1A 00", "out-of-range:major-version-limit")]
    [InlineData("{H} {N} 1A 808080808010", "out-of-range:major-version-limit")]
    [InlineData("{H} {N} 0A 05", "cooldown-without-expiration")]
    public void Rejects_malformed_bodies(string template, string detail)
    {
        var hex = template
            .Replace("{H}", CoreHex)
            .Replace("{D}", DateHex(Issue))
            .Replace("{N}", NameHex);
        Assert.False(BodyCodec.TryRead(Hex(hex), out var data, out var error));
        Assert.Null(data);
        Assert.Equal(LicenseValidationStatus.Malformed, error.Status);
        Assert.Equal(detail, error.Detail);
    }

    [Fact]
    public void Every_truncation_of_a_full_body_fails_without_throwing()
    {
        var full = Write(Full());
        var coreLength = Write(Minimal() with { IsEvaluation = true, Features = 0xFFFF_FFFF_FFFF_FFFFUL }).Length;
        for (var length = 0; length < full.Length; length++)
        {
            var prefix = full.AsSpan(0, length).ToArray();
            var ok = BodyCodec.TryRead(prefix, out var data, out var error);
            if (length < coreLength)
            {
                Assert.False(ok, $"length {length}");
                Assert.Equal(LicenseValidationStatus.Malformed, error.Status);
            }
            else if (ok)
            {
                // A cut exactly between two fields is a shorter, valid body; it must re-encode to the same bytes.
                Assert.Equal(prefix, Write(data!));
            }
            else
            {
                Assert.Equal("truncated", error.Detail);
            }
        }
    }

    [Fact]
    public void Writer_uses_the_shortest_form_and_utf8()
    {
        var data = Minimal() with { LicenseeName = "Zoë Ünal", Seats = -1, LicenseId = ulong.MaxValue };
        var bytes = Write(data);
        Assert.True(BodyCodec.TryRead(bytes, out var read, out _));
        Assert.Equal(data, read);
        Assert.Contains(Convert.ToHexString(Encoding.UTF8.GetBytes("Zoë Ünal")), Convert.ToHexString(bytes));
    }
}
