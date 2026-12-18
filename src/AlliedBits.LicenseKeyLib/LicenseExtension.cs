// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Globalization;
using System.Text;

namespace AlliedBits.LicenseKeyLib;

/// <summary>
/// An optional field with a number from 9 to 1023 that this version of the library does not know. It is always
/// non-critical: a validator that does not know the number ignores it, but the field is part of the signed data.
/// </summary>
public sealed record LicenseExtension
{
    private readonly byte[] _bytes;

    /// <summary>Initializes a numeric extension (wire type 0, a varint).</summary>
    /// <param name="fieldNumber">The field number; the licence rules accept 9 to 1023.</param>
    /// <param name="value">The value.</param>
    public LicenseExtension(int fieldNumber, ulong value)
    {
        FieldNumber = fieldNumber;
        Value = value;
        _bytes = [];
    }

    /// <summary>Initializes a byte-string extension (wire type 1, a length-prefixed value). The bytes are copied.</summary>
    /// <param name="fieldNumber">The field number; the licence rules accept 9 to 1023.</param>
    /// <param name="value">The value; the licence rules accept up to 1024 bytes.</param>
    public LicenseExtension(int fieldNumber, ReadOnlySpan<byte> value)
    {
        FieldNumber = fieldNumber;
        IsBytes = true;
        _bytes = value.ToArray();
    }

    /// <summary>Gets the field number.</summary>
    public int FieldNumber { get; }

    /// <summary>Gets a value indicating whether the field holds bytes (wire type 1) rather than a number (wire type 0).</summary>
    public bool IsBytes { get; }

    /// <summary>Gets the numeric value; 0 when <see cref="IsBytes"/> is <see langword="true"/>.</summary>
    public ulong Value { get; }

    /// <summary>Gets the byte value; empty when <see cref="IsBytes"/> is <see langword="false"/>.</summary>
    public ReadOnlyMemory<byte> Bytes => _bytes;

    /// <inheritdoc/>
    public bool Equals(LicenseExtension? other) =>
        other is not null
        && FieldNumber == other.FieldNumber
        && IsBytes == other.IsBytes
        && Value == other.Value
        && _bytes.AsSpan().SequenceEqual(other._bytes);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(FieldNumber);
        hash.Add(IsBytes);
        hash.Add(Value);
        hash.AddBytes(_bytes);
        return hash.ToHashCode();
    }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("FieldNumber = ").Append(FieldNumber.ToString(CultureInfo.InvariantCulture));
        if (IsBytes)
        {
            builder.Append(", Bytes = ").Append(_bytes.Length.ToString(CultureInfo.InvariantCulture)).Append(" bytes");
        }
        else
        {
            builder.Append(", Value = ").Append(Value.ToString(CultureInfo.InvariantCulture));
        }

        return true;
    }
}
