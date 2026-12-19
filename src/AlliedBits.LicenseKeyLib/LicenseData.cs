// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Collections.Immutable;
using System.Globalization;
using System.Text;

namespace AlliedBits.LicenseKeyLib;

/// <summary>
/// The signed body of a licence key. All values are signed, none is secret: anyone who holds a key can read every
/// field. Dates are calendar dates between 2000-01-01 and 9999-12-31 with no time zone, and all limits are inclusive.
/// </summary>
public sealed record LicenseData
{
    private readonly byte[]? _customData;
    private readonly ImmutableArray<LicenseExtension> _extensions = [];

    /// <summary>
    /// Gets a value indicating whether this is an evaluation licence. The flag is informational: the library never
    /// treats an evaluation key differently, the product decides what it means.
    /// </summary>
    public bool IsEvaluation { get; init; }

    /// <summary>Gets the product ID, 1 to 2^31-1.</summary>
    public required int ProductId { get; init; }

    /// <summary>Gets the licence type ID (edition, tier), 1 to 2^31-1; its meaning belongs to the product.</summary>
    public required int LicenseTypeId { get; init; }

    /// <summary>Gets the licence ID, 1 to 2^64-1, unique per issued licence within the issuer.</summary>
    public required ulong LicenseId { get; init; }

    /// <summary>Gets the issue date (inclusive start of the licence).</summary>
    public required DateOnly IssueDate { get; init; }

    /// <summary>
    /// Gets the seat count: -1 is unlimited worldwide, 0 is unlimited within a country, 1 or more is a count.
    /// There is no default, so a caller who leaves it out gets a compile error rather than an unlimited licence.
    /// </summary>
    public required int Seats { get; init; }

    /// <summary>Gets the 64-bit feature mask; the meaning of each bit belongs to the product.</summary>
    public ulong Features { get; init; }

    /// <summary>
    /// Gets the licensee name: 1 to 1024 UTF-8 bytes and 1 to 256 scalar values, in Unicode normalization form C,
    /// with no control characters, no bidirectional overrides or isolates, and no leading or trailing white space.
    /// </summary>
    public required string LicenseeName { get; init; }

    /// <summary>Gets the last day on which the licence is valid (inclusive), or <see langword="null"/> for none; not before <see cref="IssueDate"/>.</summary>
    public DateOnly? ExpirationDate { get; init; }

    /// <summary>
    /// Gets the cooldown after expiration in days (1 to 3650), or <see langword="null"/>. It requires
    /// <see cref="ExpirationDate"/>.
    /// </summary>
    public int? CooldownDays { get; init; }

    /// <summary>Gets the last day (inclusive) on which the licence entitles its holder to updates, or <see langword="null"/>.</summary>
    public DateOnly? UpdateEligibilityEndDate { get; init; }

    /// <summary>Gets the last release date (inclusive) of a product version that the licence covers, or <see langword="null"/>.</summary>
    public DateOnly? EligibleReleaseDateLimit { get; init; }

    /// <summary>Gets the lowest major product version the licence covers (0 or more), or <see langword="null"/>.</summary>
    public int? MinimumMajorVersion { get; init; }

    /// <summary>
    /// Gets the highest major product version the licence covers (1 or more), or <see langword="null"/>. It must be
    /// above <see cref="MinimumMajorVersion"/> when both are set.
    /// </summary>
    public int? MajorVersionLimit { get; init; }

    /// <summary>
    /// Gets free text for the issuer (an order number, a reseller reference), or <see langword="null"/>. It follows
    /// the same text rules as <see cref="LicenseeName"/>. It is informational for the library and not secret: the
    /// library checks and exposes it and never interprets it.
    /// </summary>
    public string? OrderInformation { get; init; }

    /// <summary>
    /// Gets opaque product data of 1 to 1024 bytes, or <see langword="null"/> when not set. It is informational for
    /// the library and not secret; the product defines its layout and enforces it. Setting the property stores a
    /// private copy. No value and an empty value both mean "not set": a <see langword="null"/> array, an empty array
    /// and an empty memory all leave the property <see langword="null"/>, and such data is never encoded in a key.
    /// </summary>
    public ReadOnlyMemory<byte>? CustomData
    {
        get => _customData is null ? default(ReadOnlyMemory<byte>?) : new ReadOnlyMemory<byte>(_customData);

        // A null byte[] converts to an empty ReadOnlyMemory<byte>, not to null; both mean "not set".
        init => _customData = value is { IsEmpty: false } bytes ? bytes.ToArray() : null;
    }

    /// <summary>
    /// Gets the non-critical optional fields with numbers 9 to 1023 that the library does not know, in ascending
    /// order of number. Setting the property stores a copy; <see langword="null"/> means none.
    /// </summary>
    public IReadOnlyList<LicenseExtension> Extensions
    {
        get => _extensions.IsDefault ? [] : _extensions;
        init => _extensions = value is null ? [] : [.. value];
    }

    /// <inheritdoc/>
    public bool Equals(LicenseData? other)
    {
        if (other is null)
        {
            return false;
        }

        if (ReferenceEquals(this, other))
        {
            return true;
        }

        return IsEvaluation == other.IsEvaluation
            && ProductId == other.ProductId
            && LicenseTypeId == other.LicenseTypeId
            && LicenseId == other.LicenseId
            && IssueDate == other.IssueDate
            && Seats == other.Seats
            && Features == other.Features
            && string.Equals(LicenseeName, other.LicenseeName, StringComparison.Ordinal)
            && ExpirationDate == other.ExpirationDate
            && CooldownDays == other.CooldownDays
            && UpdateEligibilityEndDate == other.UpdateEligibilityEndDate
            && EligibleReleaseDateLimit == other.EligibleReleaseDateLimit
            && MinimumMajorVersion == other.MinimumMajorVersion
            && MajorVersionLimit == other.MajorVersionLimit
            && string.Equals(OrderInformation, other.OrderInformation, StringComparison.Ordinal)
            && SameBytes(_customData, other._customData)
            && Extensions.SequenceEqual(other.Extensions);
    }

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(IsEvaluation);
        hash.Add(ProductId);
        hash.Add(LicenseTypeId);
        hash.Add(LicenseId);
        hash.Add(IssueDate);
        hash.Add(Seats);
        hash.Add(Features);
        hash.Add(LicenseeName, StringComparer.Ordinal);
        hash.Add(ExpirationDate);
        hash.Add(CooldownDays);
        hash.Add(UpdateEligibilityEndDate);
        hash.Add(EligibleReleaseDateLimit);
        hash.Add(MinimumMajorVersion);
        hash.Add(MajorVersionLimit);
        hash.Add(OrderInformation, StringComparer.Ordinal);
        hash.Add(_customData is null);
        if (_customData is not null)
        {
            hash.AddBytes(_customData);
        }

        foreach (var extension in Extensions)
        {
            hash.Add(extension);
        }

        return hash.ToHashCode();
    }

    private static bool SameBytes(byte[]? a, byte[]? b) =>
        a is null ? b is null : b is not null && a.AsSpan().SequenceEqual(b);

    // For logs: identifiers, invariant ISO dates, counts and lengths only. The licensee name and the order information
    // are personal or commercial data, and byte contents may carry product data, so only their lengths are printed.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("IsEvaluation = ").Append(IsEvaluation);
        builder.Append(", ProductId = ").Append(Number(ProductId));
        builder.Append(", LicenseTypeId = ").Append(Number(LicenseTypeId));
        builder.Append(", LicenseId = ").Append(LicenseId.ToString(CultureInfo.InvariantCulture));
        builder.Append(", IssueDate = ").Append(Date(IssueDate));
        builder.Append(", Seats = ").Append(Number(Seats));
        builder.Append(", Features = ").Append(Features.ToString(CultureInfo.InvariantCulture));
        builder.Append(", LicenseeName = ").Append(Length(LicenseeName));
        builder.Append(", ExpirationDate = ").Append(Date(ExpirationDate));
        builder.Append(", CooldownDays = ").Append(Number(CooldownDays));
        builder.Append(", UpdateEligibilityEndDate = ").Append(Date(UpdateEligibilityEndDate));
        builder.Append(", EligibleReleaseDateLimit = ").Append(Date(EligibleReleaseDateLimit));
        builder.Append(", MinimumMajorVersion = ").Append(Number(MinimumMajorVersion));
        builder.Append(", MajorVersionLimit = ").Append(Number(MajorVersionLimit));
        builder.Append(", OrderInformation = ").Append(Length(OrderInformation));
        builder.Append(", CustomData = ");
        if (_customData is null)
        {
            builder.Append("(none)");
        }
        else
        {
            builder.Append(_customData.Length.ToString(CultureInfo.InvariantCulture)).Append(" bytes");
        }

        builder.Append(", Extensions = [");
        var first = true;
        foreach (var extension in Extensions)
        {
            if (!first)
            {
                builder.Append(", ");
            }

            first = false;
            builder.Append(extension);
        }

        builder.Append(']');
        return true;

        static string Number(int? value) => value is { } v ? v.ToString(CultureInfo.InvariantCulture) : "(none)";

        static string Date(DateOnly? value) => value is { } v ? v.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : "(none)";

        static string Length(string? value) => value is null ? "(none)" : value.Length.ToString(CultureInfo.InvariantCulture) + " chars";
    }
}
