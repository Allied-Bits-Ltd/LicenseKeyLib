// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>The range and combination rules for the body of a key; the parser and the generator both apply them.</summary>
internal static class LicenseDataRules
{
    /// <summary>The lowest field number available to extensions.</summary>
    public const int FirstExtensionFieldNumber = 9;

    private const int MaxCooldownDays = 3650;

    /// <summary>Returns <see langword="null"/> when the data is valid, else a short detail code (the first failure).</summary>
    public static string? Check(LicenseData data)
    {
        ArgumentNullException.ThrowIfNull(data);

        if (data.ProductId < 1)
        {
            return "out-of-range:product-id";
        }

        if (data.LicenseTypeId < 1)
        {
            return "out-of-range:license-type-id";
        }

        if (data.LicenseId < 1)
        {
            return "out-of-range:license-id";
        }

        if (!LicenseDate.IsInRange(data.IssueDate))
        {
            return "out-of-range:issue-date";
        }

        if (data.Seats < -1)
        {
            return "out-of-range:seats";
        }

        var nameProblem = CheckText(data.LicenseeName);
        if (nameProblem is not null)
        {
            return "bad-text:licensee-name:" + nameProblem;
        }

        if (data.ExpirationDate is { } expiration && !LicenseDate.IsInRange(expiration))
        {
            return "out-of-range:expiration-date";
        }

        if (data.CooldownDays is { } cooldown && (cooldown < 1 || cooldown > MaxCooldownDays))
        {
            return "out-of-range:cooldown-days";
        }

        if (data.UpdateEligibilityEndDate is { } updateEnd && !LicenseDate.IsInRange(updateEnd))
        {
            return "out-of-range:update-eligibility-end-date";
        }

        if (data.EligibleReleaseDateLimit is { } releaseLimit && !LicenseDate.IsInRange(releaseLimit))
        {
            return "out-of-range:eligible-release-date-limit";
        }

        if (data.MinimumMajorVersion is < 0)
        {
            return "out-of-range:minimum-major-version";
        }

        if (data.MajorVersionLimit is < 1)
        {
            return "out-of-range:major-version-limit";
        }

        if (data.OrderInformation is not null)
        {
            var orderProblem = TextRules.Check(data.OrderInformation);
            if (orderProblem is not null)
            {
                return "bad-text:order-information:" + orderProblem;
            }
        }

        // Empty custom data cannot occur: LicenseData stores it as not set.
        if (data.CustomData is { } custom && custom.Length > FormatConstants.MaxFieldBytes)
        {
            return "out-of-range:custom-data";
        }

        if (data.ExpirationDate is { } exp && exp < data.IssueDate)
        {
            return "expiration-before-issue";
        }

        if (data.CooldownDays is not null && data.ExpirationDate is null)
        {
            return "cooldown-without-expiration";
        }

        if (data.MinimumMajorVersion is { } min && data.MajorVersionLimit is { } limit && limit <= min)
        {
            return "limit-not-above-minimum";
        }

        var previous = FirstExtensionFieldNumber - 1;
        foreach (var extension in data.Extensions)
        {
            if (extension.FieldNumber < FirstExtensionFieldNumber || extension.FieldNumber > FormatConstants.MaxFieldNumber)
            {
                return "extension-number";
            }

            if (extension.FieldNumber <= previous)
            {
                return "extension-order";
            }

            if (extension.IsBytes && extension.Bytes.Length > FormatConstants.MaxFieldBytes)
            {
                return "extension-size";
            }

            previous = extension.FieldNumber;
        }

        return null;
    }

    private static string? CheckText(string? value) => value is null ? "empty" : TextRules.Check(value);
}
