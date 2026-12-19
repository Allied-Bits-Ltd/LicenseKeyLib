// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Globalization;

namespace AlliedBits.LicenseKeyLib.Tests.Model;

public class LicenseDataRulesTests
{
    private static LicenseData Baseline() => new()
    {
        ProductId = 1,
        LicenseTypeId = 1,
        LicenseId = 42,
        IssueDate = new DateOnly(2027, 1, 10),
        Seats = 5,
        LicenseeName = "ACME Ltd.",
    };

    public static TheoryData<string, Func<LicenseData, LicenseData>> Mutations() => new()
    {
        { "out-of-range:product-id", d => d with { ProductId = 0 } },
        { "out-of-range:product-id", d => d with { ProductId = -1 } },
        { "out-of-range:license-type-id", d => d with { LicenseTypeId = 0 } },
        { "out-of-range:license-id", d => d with { LicenseId = 0 } },
        { "out-of-range:issue-date", d => d with { IssueDate = new DateOnly(1999, 12, 31) } },
        { "out-of-range:seats", d => d with { Seats = -2 } },
        { "bad-text:licensee-name:empty", d => d with { LicenseeName = string.Empty } },
        { "bad-text:licensee-name:empty", d => d with { LicenseeName = null! } },
        { "bad-text:licensee-name:surrounding-whitespace", d => d with { LicenseeName = "x " } },
        { "out-of-range:expiration-date", d => d with { ExpirationDate = new DateOnly(1999, 12, 31) } },
        { "out-of-range:cooldown-days", d => d with { ExpirationDate = new DateOnly(2028, 1, 1), CooldownDays = 0 } },
        { "out-of-range:cooldown-days", d => d with { ExpirationDate = new DateOnly(2028, 1, 1), CooldownDays = 3651 } },
        { "cooldown-without-expiration", d => d with { CooldownDays = 30 } },
        { "expiration-before-issue", d => d with { ExpirationDate = new DateOnly(2027, 1, 9) } },
        { "out-of-range:update-eligibility-end-date", d => d with { UpdateEligibilityEndDate = new DateOnly(1990, 1, 1) } },
        { "out-of-range:eligible-release-date-limit", d => d with { EligibleReleaseDateLimit = new DateOnly(1990, 1, 1) } },
        { "out-of-range:minimum-major-version", d => d with { MinimumMajorVersion = -1 } },
        { "out-of-range:major-version-limit", d => d with { MajorVersionLimit = 0 } },
        { "limit-not-above-minimum", d => d with { MinimumMajorVersion = 3, MajorVersionLimit = 3 } },
        { "limit-not-above-minimum", d => d with { MinimumMajorVersion = 4, MajorVersionLimit = 3 } },
        { "out-of-range:custom-data", d => d with { CustomData = new byte[1025] } },
        { "bad-text:order-information:surrounding-whitespace", d => d with { OrderInformation = " x" } },
        { "bad-text:order-information:empty", d => d with { OrderInformation = string.Empty } },
        { "extension-number", d => d with { Extensions = [new LicenseExtension(8, 1UL)] } },
        { "extension-number", d => d with { Extensions = [new LicenseExtension(1024, 1UL)] } },
        { "extension-order", d => d with { Extensions = [new LicenseExtension(12, 1UL), new LicenseExtension(10, 1UL)] } },
        { "extension-order", d => d with { Extensions = [new LicenseExtension(10, 1UL), new LicenseExtension(10, 2UL)] } },
        { "extension-size", d => d with { Extensions = [new LicenseExtension(10, new byte[1025])] } },
    };

    [Fact]
    public void Baseline_is_valid() => Assert.Null(LicenseDataRules.Check(Baseline()));

    [Fact]
    public void Maximum_ids_are_valid()
    {
        Assert.Null(LicenseDataRules.Check(Baseline() with { ProductId = int.MaxValue, LicenseTypeId = int.MaxValue }));
    }

    [Fact]
    public void Boundary_values_are_valid()
    {
        var data = Baseline() with
        {
            Seats = -1,
            LicenseId = ulong.MaxValue,
            IssueDate = new DateOnly(2000, 1, 1),
            ExpirationDate = new DateOnly(9999, 12, 31),
            CooldownDays = 3650,
            MinimumMajorVersion = 0,
            MajorVersionLimit = 1,
            CustomData = new byte[1024],
            OrderInformation = "PO-1",
            Extensions = [new LicenseExtension(9, 7UL), new LicenseExtension(1023, new byte[1024])],
        };
        Assert.Null(LicenseDataRules.Check(data));
    }

    [Theory]
    [MemberData(nameof(Mutations))]
    public void Check_reports_the_rule_that_is_broken(string expected, Func<LicenseData, LicenseData> mutate)
    {
        Assert.Equal(expected, LicenseDataRules.Check(mutate(Baseline())));
    }

    [Fact]
    public void First_failure_wins_in_format_order()
    {
        var data = Baseline() with { LicenseId = 0, ProductId = 0 };
        Assert.Equal("out-of-range:product-id", LicenseDataRules.Check(data));
    }

    [Fact]
    public void CustomData_is_copied_on_init()
    {
        var source = new byte[] { 1, 2, 3 };
        var data = Baseline() with { CustomData = source };
        source[0] = 9;
        Assert.Equal(new byte[] { 1, 2, 3 }, data.CustomData!.Value.ToArray());
    }

    [Fact]
    public void CustomData_from_a_null_array_is_not_set()
    {
        byte[]? none = null;
        var data = Baseline() with { CustomData = none };
        Assert.Null(data.CustomData);
        Assert.Null(LicenseDataRules.Check(data));
    }

    [Fact]
    public void Empty_CustomData_is_not_set()
    {
        Assert.Null((Baseline() with { CustomData = Array.Empty<byte>() }).CustomData);
        Assert.Null((Baseline() with { CustomData = ReadOnlyMemory<byte>.Empty }).CustomData);
        Assert.Null((Baseline() with { CustomData = new byte[] { 1, 2 }.AsMemory(1, 0) }).CustomData);
        Assert.Null(LicenseDataRules.Check(Baseline() with { CustomData = Array.Empty<byte>() }));
        Assert.Contains("CustomData = (none)", (Baseline() with { CustomData = Array.Empty<byte>() }).ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void CustomData_set_to_null_with_with_clears_it()
    {
        var data = Baseline() with { CustomData = new byte[] { 1 } };
        Assert.NotNull(data.CustomData);
        Assert.Null((data with { CustomData = null }).CustomData);
        Assert.Equal(Baseline(), data with { CustomData = null });
    }

    [Fact]
    public void Extensions_are_copied_on_init_and_null_means_empty()
    {
        var source = new List<LicenseExtension> { new(9, 1UL) };
        var data = Baseline() with { Extensions = source };
        source.Add(new LicenseExtension(10, 1UL));
        Assert.Single(data.Extensions);
        Assert.Empty((Baseline() with { Extensions = null! }).Extensions);
    }

    [Fact]
    public void Extension_bytes_are_copied()
    {
        var source = new byte[] { 1, 2 };
        var ext = new LicenseExtension(9, source);
        source[0] = 7;
        Assert.True(ext.IsBytes);
        Assert.Equal(new byte[] { 1, 2 }, ext.Bytes.ToArray());
        Assert.Equal(0UL, ext.Value);
        var number = new LicenseExtension(9, 5UL);
        Assert.False(number.IsBytes);
        Assert.True(number.Bytes.IsEmpty);
    }

    [Fact]
    public void Equality_compares_custom_data_and_extensions_by_content()
    {
        var a = Baseline() with { CustomData = new byte[] { 1, 2 }, Extensions = [new LicenseExtension(9, 1UL), new LicenseExtension(10, new byte[] { 5 })] };
        var b = Baseline() with { CustomData = new byte[] { 1, 2 }, Extensions = [new LicenseExtension(9, 1UL), new LicenseExtension(10, new byte[] { 5 })] };
        Assert.Equal(a, b);
        Assert.Equal(a.GetHashCode(), b.GetHashCode());

        Assert.NotEqual(a, a with { CustomData = new byte[] { 1, 3 } });
        Assert.NotEqual(a, a with { CustomData = null });
        Assert.NotEqual(a, a with { Extensions = [new LicenseExtension(9, 1UL)] });
        Assert.NotEqual(a, a with { Extensions = [new LicenseExtension(9, 2UL), new LicenseExtension(10, new byte[] { 5 })] });
        Assert.NotEqual(a, a with { Seats = 6 });
        Assert.Equal(Baseline() with { CustomData = ReadOnlyMemory<byte>.Empty }, Baseline());
        Assert.Equal((Baseline() with { CustomData = ReadOnlyMemory<byte>.Empty }).GetHashCode(), Baseline().GetHashCode());
        Assert.Equal(Baseline() with { CustomData = (byte[]?)null }, Baseline());
        Assert.Equal((Baseline() with { CustomData = (byte[]?)null }).GetHashCode(), Baseline().GetHashCode());
        Assert.Equal(new LicenseExtension(9, new byte[] { 1 }), new LicenseExtension(9, new byte[] { 1 }));
        Assert.NotEqual(new LicenseExtension(9, 0UL), new LicenseExtension(9, ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void ToString_does_not_print_byte_contents()
    {
        var data = Baseline() with
        {
            CustomData = new byte[] { 0xAB, 0xCD, 0xEF },
            Extensions = [new LicenseExtension(9, new byte[] { 0x12, 0x34 })],
        };
        var text = data.ToString();
        Assert.Contains("CustomData = 3 bytes", text);
        Assert.DoesNotContain("171", text);
        Assert.DoesNotContain("ABCDEF", text, StringComparison.OrdinalIgnoreCase);
        var ext = new LicenseExtension(9, new byte[] { 0x12, 0x34 }).ToString();
        Assert.Contains("2 bytes", ext);
        Assert.DoesNotContain("52", ext);
    }

    [Fact]
    public void ToString_prints_no_licensee_name_or_order_information_and_formats_invariantly()
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            // A culture with its own calendar, digits and minus sign: nothing of it may show.
            CultureInfo.CurrentCulture = new CultureInfo("ar-SA");
            var data = Baseline() with
            {
                Seats = -1,
                LicenseeName = "Jane Example",
                OrderInformation = "Order 2026-0042 for Jane",
                ExpirationDate = new DateOnly(2036, 12, 31),
                CooldownDays = 30,
            };
            var text = data.ToString();
            Assert.DoesNotContain("Jane", text, StringComparison.Ordinal);
            Assert.DoesNotContain("Order 2026", text, StringComparison.Ordinal);
            Assert.Contains("LicenseeName = 12 chars", text, StringComparison.Ordinal);
            Assert.Contains("OrderInformation = 24 chars", text, StringComparison.Ordinal);
            Assert.Contains("IssueDate = 2027-01-10", text, StringComparison.Ordinal);
            Assert.Contains("ExpirationDate = 2036-12-31", text, StringComparison.Ordinal);
            Assert.Contains("Seats = -1,", text, StringComparison.Ordinal);
            Assert.Contains("LicenseId = 42,", text, StringComparison.Ordinal);
            Assert.Contains("CooldownDays = 30,", text, StringComparison.Ordinal);
            Assert.Contains("UpdateEligibilityEndDate = (none)", text, StringComparison.Ordinal);
            Assert.Contains("OrderInformation = (none)", (Baseline() with { }).ToString(), StringComparison.Ordinal);
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }
}
