// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;
using System.Text;
using AlliedBits.LicenseKeyLib.Tests.Support;
using CsCheck;

namespace AlliedBits.LicenseKeyLib.Tests.Properties;

/// <summary>Property-based tests (CsCheck) of the Base32 text form, the varint codec, the body codec and the validator's refusal of junk.</summary>
public sealed class PropertyTests : IClassFixture<PropertyTests.ValidatorFixture>
{
    private static readonly (int First, int Last)[] NameRanges =
    [
        (0x41, 0x5A),       // Latin capitals
        (0x61, 0x7A),       // Latin small letters
        (0x30, 0x39),       // digits
        (0xC0, 0xD6),       // precomposed Latin-1 letters
        (0xD8, 0xF6),
        (0xF8, 0xFF),
        (0x100, 0x17F),     // Latin Extended-A (precomposed)
        (0x400, 0x42F),     // Cyrillic
        (0x4E00, 0x4FFF),   // CJK unified ideographs
        (0xAC00, 0xAC7F),   // Hangul syllables
        (0x1F300, 0x1F5FF), // astral: symbols and pictographs
        (0x10400, 0x1044F), // astral: Deseret
    ];

    private readonly ValidatorFixture _fixture;

    public PropertyTests(ValidatorFixture fixture) => _fixture = fixture;

    [Fact]
    public void Base32_round_trips_every_length_and_format()
    {
        var formats = Gen.Int[0, 3].SelectMany(kind => Gen.Int[0, 100].Select(width => kind switch
        {
            0 => LicenseKeyTextFormat.SingleLine,
            1 => LicenseKeyTextFormat.Grouped,
            2 => new LicenseKeyTextFormat { LineWidth = width },
            _ => new LicenseKeyTextFormat { UseGroups = true, LineWidth = width < 5 ? 0 : width },
        }));

        Gen.Select(Gen.Byte.Array[0, 2048], formats).Sample(
            t =>
            {
                var text = LicenseKeyText.Encode(t.Item1, t.Item2);
                Assert.True(LicenseKeyText.TryDecode(text, out var decoded, out var error), error);
                Assert.Equal(t.Item1, decoded);
            },
            iter: 300);
    }

    [Fact]
    public void Varint_round_trips_every_ulong()
    {
        Gen.ULong.Sample(
            value =>
            {
                var buffer = new ArrayBufferWriter<byte>();
                VarInt.Write(buffer, value);
                var pos = 0;
                Assert.True(VarInt.TryRead(buffer.WrittenSpan, ref pos, out var read));
                Assert.Equal(value, read);
                Assert.Equal(buffer.WrittenCount, pos);
            },
            iter: 20000);
        foreach (var edge in new ulong[] { 0UL, 1, 127, 128, 16383, 16384, uint.MaxValue, ulong.MaxValue - 1, ulong.MaxValue })
        {
            var buffer = new ArrayBufferWriter<byte>();
            VarInt.Write(buffer, edge);
            var pos = 0;
            Assert.True(VarInt.TryRead(buffer.WrittenSpan, ref pos, out var read));
            Assert.Equal(edge, read);
        }
    }

    [Fact]
    public void ZigZag_round_trips_every_int_and_long()
    {
        Gen.Int.Sample(
            value =>
            {
                var buffer = new ArrayBufferWriter<byte>();
                VarInt.WriteSigned(buffer, value);
                var pos = 0;
                Assert.True(VarInt.TryReadSigned(buffer.WrittenSpan, ref pos, out var read));
                Assert.Equal((long)value, read);
            },
            iter: 20000);
        Gen.Long.Sample(
            value =>
            {
                var buffer = new ArrayBufferWriter<byte>();
                VarInt.WriteSigned(buffer, value);
                var pos = 0;
                Assert.True(VarInt.TryReadSigned(buffer.WrittenSpan, ref pos, out var read));
                Assert.Equal(value, read);
            },
            iter: 20000);
        foreach (var edge in new[] { 0, -1, 1, int.MinValue, int.MaxValue })
        {
            var buffer = new ArrayBufferWriter<byte>();
            VarInt.WriteSigned(buffer, edge);
            var pos = 0;
            Assert.True(VarInt.TryReadSigned(buffer.WrittenSpan, ref pos, out var read));
            Assert.Equal((long)edge, read);
        }
    }

    [Fact]
    public void Valid_license_data_round_trips_through_the_body_codec()
    {
        Gen.ULong.Array[48].Sample(
            random =>
            {
                var data = Build(random);
                Assert.True(LicenseDataRules.Check(data) is null, (LicenseDataRules.Check(data) ?? "") + " custom=" + data.CustomData?.Length);
                var buffer = new ArrayBufferWriter<byte>();
                BodyCodec.Write(data, buffer);
                Assert.True(BodyCodec.TryRead(buffer.WrittenSpan, out var read, out var error), error.ToString());
                Assert.Equal(data, read);
            },
            iter: 3000);
    }

    [Fact]
    public void Random_bytes_are_never_authentic_and_never_throw()
    {
        Gen.Byte.Array[0, 400].Sample(
            bytes =>
            {
                var result = _fixture.Validator.ValidateBinary(bytes);
                Assert.False(result.IsAuthentic);
                Assert.NotEqual(LicenseValidationStatus.Authentic, result.Status);
            },
            iter: 3000);
    }

    [Fact]
    public void Random_bytes_that_start_with_the_magic_are_never_authentic()
    {
        Gen.Byte.Array[0, 600].Sample(
            tail =>
            {
                var bytes = FormatConstants.Magic.ToArray().Concat(tail).ToArray();
                Assert.False(_fixture.Validator.ValidateBinary(bytes).IsAuthentic);
            },
            iter: 3000);
    }

    [Fact]
    public void Random_strings_are_never_authentic_and_never_throw()
    {
        Gen.Char.Array[0, 300].Select(chars => new string(chars)).Sample(
            text => Assert.False(_fixture.Validator.Validate(text).IsAuthentic),
            iter: 3000);
        Gen.Char.AlphaNumeric.Array[0, 300].Select(chars => new string(chars)).Sample(
            text => Assert.False(_fixture.Validator.Validate(text).IsAuthentic),
            iter: 3000);
    }

    [Fact]
    public void A_valid_key_is_authentic_and_any_single_byte_change_is_not()
    {
        Assert.True(_fixture.Validator.ValidateBinary(_fixture.ValidKey).IsAuthentic);
        Assert.True(_fixture.Validator.Validate(LicenseKeyText.Encode(_fixture.ValidKey)).IsAuthentic);

        Gen.Select(Gen.Int[0, _fixture.ValidKey.Length - 1], Gen.Int[1, 255]).Sample(
            t =>
            {
                var mutant = (byte[])_fixture.ValidKey.Clone();
                mutant[t.Item1] ^= (byte)t.Item2;
                Assert.False(_fixture.Validator.ValidateBinary(mutant).IsAuthentic);
            },
            iter: 200);
    }

    // Builds valid data from a stream of random numbers: every field within its range, optional fields independently present.
    private static LicenseData Build(ulong[] random)
    {
        var r = new Source(random);
        var evaluation = r.Bool();
        var productId = (int)r.Mixed(1, int.MaxValue);
        var typeId = (int)r.Mixed(1, int.MaxValue);
        var licenseId = r.Mixed(1, ulong.MaxValue);
        var issueDays = r.Mixed(0, LicenseDate.MaxDayNumber);
        var issue = LicenseDate.FromDays(issueDays);
        var seats = (int)r.Mixed(0, (ulong)int.MaxValue + 1) - 1;
        var features = r.Bool() ? r.Next() : 0UL;
        var name = r.Text(1, 256);

        DateOnly? expiration = null;
        int? cooldown = null;
        if (r.Bool())
        {
            expiration = LicenseDate.FromDays(r.Mixed(issueDays, LicenseDate.MaxDayNumber));
            if (r.Bool())
            {
                cooldown = (int)r.Mixed(1, 3650);
            }
        }

        DateOnly? updateEnd = r.Bool() ? LicenseDate.FromDays(r.Mixed(0, LicenseDate.MaxDayNumber)) : null;
        DateOnly? releaseLimit = r.Bool() ? LicenseDate.FromDays(r.Mixed(0, LicenseDate.MaxDayNumber)) : null;
        int? minimum = r.Bool() ? (int)r.Mixed(0, int.MaxValue - 1) : null;
        int? limit = null;
        if (r.Bool())
        {
            limit = (int)r.Mixed((ulong)(minimum ?? 0) + 1, int.MaxValue);
        }

        var order = r.Bool() ? r.Text(1, 256) : null;
        ReadOnlyMemory<byte>? custom = null;
        if (r.Bool())
        {
            custom = r.Bytes(1, 1024);
        }

        var extensions = new List<LicenseExtension>();
        var number = 9;
        var count = (int)r.Mixed(0, 6);
        for (var i = 0; i < count; i++)
        {
            number += (int)r.Mixed(0, 150);
            if (number > 999)
            {
                break;
            }

            extensions.Add(r.Bool() ? new LicenseExtension(number, r.Next()) : new LicenseExtension(number, r.Bytes(0, 1024)));
            number++;
        }

        return new LicenseData
        {
            IsEvaluation = evaluation,
            ProductId = productId,
            LicenseTypeId = typeId,
            LicenseId = licenseId,
            IssueDate = issue,
            Seats = seats,
            Features = features,
            LicenseeName = name,
            ExpirationDate = expiration,
            CooldownDays = cooldown,
            UpdateEligibilityEndDate = updateEnd,
            EligibleReleaseDateLimit = releaseLimit,
            MinimumMajorVersion = minimum,
            MajorVersionLimit = limit,
            OrderInformation = order,
            CustomData = custom,
            Extensions = extensions,
        };
    }

    /// <summary>A deterministic reader over an array of random numbers (wraps around when used up).</summary>
    private sealed class Source(ulong[] values)
    {
        private int _index;

        public ulong Next() => values[_index++ % values.Length];

        public bool Bool() => (Next() & 1) == 0;

        /// <summary>A value in [min, max], with the bounds and values next to them picked often.</summary>
        public ulong Mixed(ulong min, ulong max)
        {
            var span = max - min;
            var raw = Next();
            return (raw % 8) switch
            {
                0 => min,
                1 => max,
                2 => min + Math.Min(span, (raw >> 3) % 4),
                3 => max - Math.Min(span, (raw >> 3) % 4),
                _ => span == ulong.MaxValue ? raw : min + ((raw >> 3) % (span + 1)),
            };
        }

        public byte[] Bytes(int minLength, int maxLength)
        {
            var length = (int)Mixed((ulong)minLength, (ulong)maxLength);
            var bytes = new byte[length];
            for (var i = 0; i < length; i += 8)
            {
                var chunk = BitConverter.GetBytes(Next());
                Array.Copy(chunk, 0, bytes, i, Math.Min(8, length - i));
            }

            return bytes;
        }

        /// <summary>A valid NFC text of minScalars to maxScalars scalar values, with astral characters and inner spaces.</summary>
        public string Text(int minScalars, int maxScalars)
        {
            var count = (int)Mixed((ulong)minScalars, (ulong)maxScalars);
            var builder = new StringBuilder();
            for (var i = 0; i < count; i++)
            {
                var raw = Next();
                if (i > 0 && i < count - 1 && raw % 9 == 0)
                {
                    builder.Append(' ');
                    continue;
                }

                var (first, last) = NameRanges[(int)((raw >> 8) % (ulong)NameRanges.Length)];
                var scalar = first + (int)((raw >> 16) % (ulong)(last - first + 1));
                builder.Append(char.ConvertFromUtf32(scalar));
            }

            return builder.ToString();
        }
    }

    /// <summary>A policy built once from a throw-away PKI, and a valid key of it.</summary>
    public sealed class ValidatorFixture : IDisposable
    {
        private readonly TestPki _pki = TestPki.Create();

        public ValidatorFixture()
        {
            Validator = new LicenseKeyValidator(TestKeys.Policy(_pki));
            ValidKey = TestKeys.Sign(_pki, TestKeys.Sample());
        }

        public LicenseKeyValidator Validator { get; }

        public byte[] ValidKey { get; }

        public void Dispose() => _pki.Dispose();
    }
}
