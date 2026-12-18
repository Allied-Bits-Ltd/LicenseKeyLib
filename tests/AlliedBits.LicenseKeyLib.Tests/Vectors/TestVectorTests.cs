// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;
using Microsoft.Extensions.Time.Testing;

namespace AlliedBits.LicenseKeyLib.Tests.Vectors;

/// <summary>
/// Checks the frozen files in <c>testvectors/v1</c>. This class reads files only: no test PKI, no key generation.
/// A failure here means that keys issued earlier no longer validate, which breaks the long-term compatibility promise.
/// </summary>
public class TestVectorTests
{
    private static readonly VectorFile Vectors = VectorFolder.Load();

    public static TheoryData<string> KeyNames => [.. Vectors.Keys.Select(k => k.Name)];

    public static TheoryData<string> BodyNames => [.. Vectors.Bodies.Select(b => b.Name)];

    public static TheoryData<int> Base32Indexes => [.. Enumerable.Range(0, Vectors.Base32.Count)];

    private static KeyVector Key(string name) => Vectors.Keys.Single(k => k.Name == name);

    private static FakeTimeProvider Clock(DateTimeOffset utc)
    {
        var clock = new FakeTimeProvider(utc);
        clock.SetLocalTimeZone(TimeZoneInfo.Utc);
        return clock;
    }

    private static LicenseValidationResult Validate(KeyVector vector)
    {
        var folder = VectorFolder.V1();
        var policy = VectorPolicy.Build(folder, vector);
        return new LicenseKeyValidator(policy).Validate(File.ReadAllText(Path.Combine(folder, vector.File)));
    }

    private static LicenseEvaluation Evaluate(AuthenticLicense license, ContextVector context, DateTimeOffset now) =>
        LicenseEvaluator.Evaluate(license, new LicenseEvaluationContext
        {
            ProductId = context.ProductId,
            MajorVersion = context.MajorVersion,
            ReleaseDate = VectorDates.Parse(context.ReleaseDate),
            TimeProvider = Clock(now),
        });

    [Fact]
    public void The_file_is_format_version_1_and_covers_every_case()
    {
        Assert.Equal(1, Vectors.FormatVersion);
        var names = Vectors.Keys.Select(k => k.Name).ToList();
        Assert.Equal(names.Count, names.Distinct().Count());
        var statuses = Vectors.Keys.Select(k => k.Expected.Status).ToHashSet();
        foreach (var status in Enum.GetNames<LicenseValidationStatus>().Where(s => s is "Authentic" or "SignatureInvalid" or "UnsupportedCriticalField"
            or "UnsupportedFormatVersion" or "ChainUntrusted" or "SignerNotAuthorized" or "SignerDistrusted" or "Revoked"))
        {
            Assert.Contains(status, statuses);
        }

        foreach (var suite in new[] { "suite-1", "suite-2", "suite-3", "suite-4", "suite-5", "suite-6" })
        {
            Assert.Contains(names, n => n.StartsWith(suite, StringComparison.Ordinal));
        }

        Assert.Contains(Vectors.Keys, k => k.ReferencedSigners.Count > 0);
        Assert.Contains(Vectors.Keys, k => k.Expected.Data?.IsEvaluation == true);
        Assert.Contains(Vectors.Keys, k => k.Expected.Data?.Extensions is { Count: > 0 });
    }

    [Theory]
    [MemberData(nameof(KeyNames))]
    public void Key_validates_to_the_expected_result(string name)
    {
        var vector = Key(name);
        var result = Validate(vector);

        Assert.Equal(vector.Expected.Status, result.Status.ToString());
        Assert.Equal(vector.Expected.Detail, result.Detail);
        Assert.Equal(vector.Expected.LicenseId, result.LicenseId);
        if (vector.Expected.Data is { } expected)
        {
            Assert.True(result.IsAuthentic);
            Assert.Equal(expected.ToLicenseData(), result.License.Data);
        }
        else
        {
            Assert.Null(result.License);
        }
    }

    [Theory]
    [MemberData(nameof(KeyNames))]
    public void Key_evaluates_as_expected(string name)
    {
        var vector = Key(name);
        var result = Validate(vector);
        foreach (var evaluation in vector.Evaluations)
        {
            Assert.True(result.IsAuthentic);
            var actual = Evaluate(result.License, evaluation.Context, new DateTimeOffset(2027, 6, 1, 12, 0, 0, TimeSpan.Zero));
            var expected = evaluation.Expected;
            Assert.Equal(expected.Term, actual.Term.ToString());
            Assert.Equal(expected.DaysLeft, actual.DaysLeft);
            Assert.Equal(expected.IsVersionCovered, actual.IsVersionCovered);
            Assert.Equal(expected.VersionFailures, actual.VersionFailures.ToString());
            Assert.Equal(expected.IsUpdateEligible, actual.IsUpdateEligible);
            Assert.Equal(expected.CanRun, actual.CanRun);
            Assert.Equal(expected.ClockBehind, actual.ClockBehind);
        }
    }

    [Fact]
    public void Authentic_vectors_stay_authentic_long_after_the_test_certificates_expire()
    {
        var any = false;
        foreach (var vector in Vectors.Keys.Where(k => k.Expected.Status == "Authentic"))
        {
            // Validity is checked at the issue date, so the validator does not depend on the clock at all.
            var result = Validate(vector);
            Assert.True(result.IsAuthentic, vector.Name);
            any = true;

            foreach (var evaluation in vector.Evaluations)
            {
                var late = Evaluate(result.License, evaluation.Context, new DateTimeOffset(2040, 1, 1, 0, 0, 0, TimeSpan.Zero));
                Assert.Equal(LicenseTermStatus.Expired, late.Term);
                Assert.False(late.CanRun);
            }
        }

        Assert.True(any);
    }

    [Theory]
    [MemberData(nameof(BodyNames))]
    public void Body_serializes_to_the_exact_bytes(string name)
    {
        var vector = Vectors.Bodies.Single(b => b.Name == name);
        var writer = new ArrayBufferWriter<byte>();
        BodyCodec.Write(vector.Data.ToLicenseData(), writer);
        Assert.Equal(vector.BodyHex, Convert.ToHexStringLower(writer.WrittenSpan));

        Assert.True(BodyCodec.TryRead(Convert.FromHexString(vector.BodyHex), out var read, out _));
        Assert.Equal(vector.Data.ToLicenseData(), read);
    }

    [Theory]
    [MemberData(nameof(Base32Indexes))]
    public void Base32_pair_matches_in_both_directions(int index)
    {
        var pair = Vectors.Base32[index];
        var bytes = Convert.FromHexString(pair.Hex);
        Assert.Equal(pair.Text, LicenseKeyText.Encode(bytes));
        Assert.True(LicenseKeyText.TryDecode(pair.Text, out var decoded, out var error), error);
        Assert.Equal(bytes, decoded);
    }

    [Fact]
    public void Base32_has_the_reference_vectors()
    {
        var texts = Vectors.Base32.ToDictionary(p => p.Hex, p => p.Text);
        Assert.Equal("0", texts[string.Empty]);
        Assert.Equal("000", texts["00"]);
        Assert.Equal("ZWN", texts["ff"]);
        Assert.StartsWith("ABKEYS01", texts["52e6ef6401"], StringComparison.Ordinal);
        Assert.Contains(Vectors.Base32, p => p.Hex.Length == 2);
        Assert.Contains(Vectors.Base32, p => p.Hex.Length == 14);
        Assert.Contains(Vectors.Base32, p => p.Hex.Length == 80);
    }

    [Fact]
    public void The_folder_holds_public_material_only()
    {
        foreach (var file in Directory.EnumerateFiles(VectorFolder.V1()))
        {
            var bytes = File.ReadAllBytes(file);
            Assert.DoesNotContain("PRIVATE KEY", System.Text.Encoding.Latin1.GetString(bytes), StringComparison.Ordinal);
            Assert.DoesNotContain(".pfx", Path.GetExtension(file), StringComparison.OrdinalIgnoreCase);
        }
    }
}
