// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Text;

namespace AlliedBits.LicenseKeyLib;

/// <summary>Strict single-pass reader and writer of the licence body (design §5.4).</summary>
internal static class BodyCodec
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly ulong MaxDay = (ulong)(new DateOnly(9999, 12, 31).DayNumber - LicenseDate.Epoch.DayNumber);

    /// <summary>Writes <paramref name="data"/>, which must already satisfy <see cref="LicenseDataRules.Check"/>.</summary>
    public static void Write(LicenseData data, IBufferWriter<byte> output)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(output);
        Debug.Assert(LicenseDataRules.Check(data) is null, "The data must be validated before it is written.");

        VarInt.Write(output, data.IsEvaluation ? 1UL : 0UL);
        VarInt.Write(output, (ulong)data.ProductId);
        VarInt.Write(output, (ulong)data.LicenseTypeId);
        VarInt.Write(output, data.LicenseId);
        LicenseDate.Write(output, data.IssueDate);
        VarInt.WriteSigned(output, data.Seats);
        VarInt.Write(output, data.Features);
        WriteBytes(output, Encoding.UTF8.GetBytes(data.LicenseeName));

        if (data.ExpirationDate is { } expiration)
        {
            VarInt.Write(output, Key(1, true, 0));
            LicenseDate.Write(output, expiration);
        }

        if (data.CooldownDays is { } cooldown)
        {
            VarInt.Write(output, Key(2, true, 0));
            VarInt.Write(output, (ulong)cooldown);
        }

        if (data.UpdateEligibilityEndDate is { } updateEnd)
        {
            VarInt.Write(output, Key(3, true, 0));
            LicenseDate.Write(output, updateEnd);
        }

        if (data.EligibleReleaseDateLimit is { } releaseLimit)
        {
            VarInt.Write(output, Key(4, true, 0));
            LicenseDate.Write(output, releaseLimit);
        }

        if (data.MinimumMajorVersion is { } minimum)
        {
            VarInt.Write(output, Key(5, true, 0));
            VarInt.Write(output, (ulong)minimum);
        }

        if (data.MajorVersionLimit is { } limit)
        {
            VarInt.Write(output, Key(6, true, 0));
            VarInt.Write(output, (ulong)limit);
        }

        if (data.OrderInformation is { } order)
        {
            VarInt.Write(output, Key(7, false, 1));
            WriteBytes(output, Encoding.UTF8.GetBytes(order));
        }

        if (data.CustomData is { } custom)
        {
            VarInt.Write(output, Key(8, false, 1));
            WriteBytes(output, custom.Span);
        }

        foreach (var extension in data.Extensions)
        {
            if (extension.IsBytes)
            {
                VarInt.Write(output, Key(extension.FieldNumber, false, 1));
                WriteBytes(output, extension.Bytes.Span);
            }
            else
            {
                VarInt.Write(output, Key(extension.FieldNumber, false, 0));
                VarInt.Write(output, extension.Value);
            }
        }
    }

    /// <summary>Reads a whole body; the first problem met in wire order wins, and trailing bytes are not allowed.</summary>
    public static bool TryRead(ReadOnlySpan<byte> body, [NotNullWhen(true)] out LicenseData? data, out CodecError error)
    {
        data = null;
        var pos = 0;

        if (!ReadVarint(body, ref pos, out var flags, out error))
        {
            return false;
        }

        if ((flags & ~1UL) != 0)
        {
            error = Fail(LicenseValidationStatus.UnsupportedCriticalField, "license-flags");
            return false;
        }

        if (!ReadVarint(body, ref pos, out var productId, out error)
            || !CheckRange(productId, 1, int.MaxValue, "product-id", out error)
            || !ReadVarint(body, ref pos, out var typeId, out error)
            || !CheckRange(typeId, 1, int.MaxValue, "license-type-id", out error)
            || !ReadVarint(body, ref pos, out var licenseId, out error)
            || !CheckRange(licenseId, 1, ulong.MaxValue, "license-id", out error)
            || !ReadDate(body, ref pos, "issue-date", out var issue, out error)
            || !ReadVarint(body, ref pos, out var seatsRaw, out error))
        {
            return false;
        }

        var seats = (long)(seatsRaw >> 1) ^ -(long)(seatsRaw & 1);
        if (seats < -1 || seats > int.MaxValue)
        {
            error = Fail(LicenseValidationStatus.Malformed, "out-of-range:seats");
            return false;
        }

        if (!ReadVarint(body, ref pos, out var features, out error)
            || !ReadLength(body, ref pos, out var nameLength, out error))
        {
            return false;
        }

        if (nameLength == 0)
        {
            error = Fail(LicenseValidationStatus.Malformed, "bad-text:licensee-name:empty");
            return false;
        }

        if (!ReadText(body, ref pos, nameLength, "licensee-name", out var name, out error))
        {
            return false;
        }

        DateOnly? expiration = null;
        DateOnly? updateEnd = null;
        DateOnly? releaseLimit = null;
        int? cooldown = null;
        int? minimum = null;
        int? limit = null;
        string? order = null;
        byte[]? custom = null;
        List<LicenseExtension>? extensions = null;
        var previous = 0UL;

        while (pos < body.Length)
        {
            if (!ReadVarint(body, ref pos, out var key, out error))
            {
                return false;
            }

            var number = key >> 2;
            var critical = (key & 2) != 0;
            var isBytes = (key & 1) != 0;
            if (number == 0 || number > (ulong)FormatConstants.MaxFieldNumber)
            {
                error = Fail(LicenseValidationStatus.Malformed, "field-number");
                return false;
            }

            if (number <= previous)
            {
                error = Fail(LicenseValidationStatus.Malformed, "field-order");
                return false;
            }

            previous = number;
            var n = (int)number;
            if (n <= 6 ? (!critical || isBytes) : (n <= 8 && (critical || !isBytes)))
            {
                error = Fail(LicenseValidationStatus.Malformed, "wrong-field-type:" + n);
                return false;
            }

            if (n >= 9 && critical)
            {
                error = Fail(LicenseValidationStatus.UnsupportedCriticalField, "field-" + n);
                return false;
            }

            switch (n)
            {
                case 1:
                    if (!ReadDate(body, ref pos, "expiration-date", out var d1, out error))
                    {
                        return false;
                    }

                    expiration = d1;
                    break;
                case 2:
                    if (!ReadVarint(body, ref pos, out var v2, out error) || !CheckRange(v2, 0, int.MaxValue, "cooldown-days", out error))
                    {
                        return false;
                    }

                    cooldown = (int)v2;
                    break;
                case 3:
                    if (!ReadDate(body, ref pos, "update-eligibility-end-date", out var d3, out error))
                    {
                        return false;
                    }

                    updateEnd = d3;
                    break;
                case 4:
                    if (!ReadDate(body, ref pos, "eligible-release-date-limit", out var d4, out error))
                    {
                        return false;
                    }

                    releaseLimit = d4;
                    break;
                case 5:
                    if (!ReadVarint(body, ref pos, out var v5, out error) || !CheckRange(v5, 0, int.MaxValue, "minimum-major-version", out error))
                    {
                        return false;
                    }

                    minimum = (int)v5;
                    break;
                case 6:
                    if (!ReadVarint(body, ref pos, out var v6, out error) || !CheckRange(v6, 0, int.MaxValue, "major-version-limit", out error))
                    {
                        return false;
                    }

                    limit = (int)v6;
                    break;
                case 7:
                case 8:
                    if (!ReadLength(body, ref pos, out var length, out error))
                    {
                        return false;
                    }

                    if (length == 0)
                    {
                        error = Fail(LicenseValidationStatus.Malformed, "empty-field:" + n);
                        return false;
                    }

                    if (n == 7)
                    {
                        if (!ReadText(body, ref pos, length, "order-information", out order, out error))
                        {
                            return false;
                        }
                    }
                    else
                    {
                        if (!Take(body, ref pos, length, out var slice, out error))
                        {
                            return false;
                        }

                        custom = slice.ToArray();
                    }

                    break;
                default:
                    extensions ??= [];
                    if (isBytes)
                    {
                        if (!ReadLength(body, ref pos, out var extLength, out error) || !Take(body, ref pos, extLength, out var extBytes, out error))
                        {
                            return false;
                        }

                        extensions.Add(new LicenseExtension(n, extBytes));
                    }
                    else
                    {
                        if (!ReadVarint(body, ref pos, out var extValue, out error))
                        {
                            return false;
                        }

                        extensions.Add(new LicenseExtension(n, extValue));
                    }

                    break;
            }
        }

        ReadOnlyMemory<byte>? customMemory = null;
        if (custom is not null)
        {
            customMemory = new ReadOnlyMemory<byte>(custom);
        }

        var result = new LicenseData
        {
            IsEvaluation = (flags & 1) != 0,
            ProductId = (int)productId,
            LicenseTypeId = (int)typeId,
            LicenseId = licenseId,
            IssueDate = issue,
            Seats = (int)seats,
            Features = features,
            LicenseeName = name,
            ExpirationDate = expiration,
            CooldownDays = cooldown,
            UpdateEligibilityEndDate = updateEnd,
            EligibleReleaseDateLimit = releaseLimit,
            MinimumMajorVersion = minimum,
            MajorVersionLimit = limit,
            OrderInformation = order,
            CustomData = customMemory,
            Extensions = extensions ?? [],
        };

        var problem = LicenseDataRules.Check(result);
        if (problem is not null)
        {
            error = Fail(LicenseValidationStatus.Malformed, problem);
            return false;
        }

        data = result;
        error = default;
        return true;
    }

    private static ulong Key(int fieldNumber, bool critical, int wireType) =>
        ((ulong)fieldNumber << 2) | (critical ? 2UL : 0UL) | (uint)wireType;

    private static void WriteBytes(IBufferWriter<byte> output, ReadOnlySpan<byte> bytes)
    {
        VarInt.Write(output, (ulong)bytes.Length);
        output.Write(bytes);
    }

    private static CodecError Fail(LicenseValidationStatus status, string detail) => new(status, detail);

    private static bool ReadVarint(ReadOnlySpan<byte> body, ref int pos, out ulong value, out CodecError error)
    {
        if (VarInt.TryRead(body, ref pos, out value, out var truncated))
        {
            error = default;
            return true;
        }

        error = Fail(LicenseValidationStatus.Malformed, truncated ? "truncated" : "non-canonical-varint");
        return false;
    }

    private static bool CheckRange(ulong value, ulong min, ulong max, string field, out CodecError error)
    {
        if (value < min || value > max)
        {
            error = Fail(LicenseValidationStatus.Malformed, "out-of-range:" + field);
            return false;
        }

        error = default;
        return true;
    }

    private static bool ReadDate(ReadOnlySpan<byte> body, ref int pos, string field, out DateOnly date, out CodecError error)
    {
        date = default;
        if (!ReadVarint(body, ref pos, out var days, out error) || !CheckRange(days, 0, MaxDay, field, out error))
        {
            return false;
        }

        date = DateOnly.FromDayNumber(LicenseDate.Epoch.DayNumber + (int)days);
        return true;
    }

    private static bool ReadLength(ReadOnlySpan<byte> body, ref int pos, out int length, out CodecError error)
    {
        length = 0;
        if (!ReadVarint(body, ref pos, out var raw, out error))
        {
            return false;
        }

        if (raw > (ulong)FormatConstants.MaxFieldBytes)
        {
            error = Fail(LicenseValidationStatus.Malformed, "field-too-long");
            return false;
        }

        length = (int)raw;
        return true;
    }

    private static bool Take(ReadOnlySpan<byte> body, ref int pos, int length, out ReadOnlySpan<byte> slice, out CodecError error)
    {
        if (body.Length - pos < length)
        {
            slice = default;
            error = Fail(LicenseValidationStatus.Malformed, "truncated");
            return false;
        }

        slice = body.Slice(pos, length);
        pos += length;
        error = default;
        return true;
    }

    private static bool ReadText(ReadOnlySpan<byte> body, ref int pos, int length, string field, out string text, out CodecError error)
    {
        text = string.Empty;
        if (!Take(body, ref pos, length, out var bytes, out error))
        {
            return false;
        }

        try
        {
            text = StrictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            error = Fail(LicenseValidationStatus.Malformed, $"bad-text:{field}:invalid-utf8");
            return false;
        }

        var problem = TextRules.Check(text);
        if (problem is not null)
        {
            error = Fail(LicenseValidationStatus.Malformed, $"bad-text:{field}:{problem}");
            return false;
        }

        return true;
    }
}
