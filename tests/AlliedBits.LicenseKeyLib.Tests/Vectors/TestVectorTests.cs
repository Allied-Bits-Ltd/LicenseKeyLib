// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;
using System.Globalization;
using Microsoft.Extensions.Time.Testing;

namespace AlliedBits.LicenseKeyLib.Tests.Vectors;

/// <summary>
/// Checks the frozen files in every <c>testvectors/v*</c> folder. This class reads files only: no test PKI, no key generation.
/// A failure here means that keys issued earlier no longer validate, which breaks the long-term compatibility promise.
/// </summary>
public class TestVectorTests
{
    private static readonly IReadOnlyList<VectorSet> Sets = VectorFolder.LoadAll();

    public static TheoryData<string> SetNames => [.. Sets.Select(s => s.Name)];

    public static TheoryData<string> KeyIds => [.. Sets.SelectMany(s => s.File.Keys.Select(k => s.Name + "/" + k.Name))];

    public static TheoryData<string> BodyIds => [.. Sets.SelectMany(s => s.File.Bodies.Select(b => s.Name + "/" + b.Name))];

    public static TheoryData<string> Base32Ids => [.. Sets.SelectMany(s => Enumerable.Range(0, s.File.Base32.Count).Select(i => s.Name + "/" + i.ToString(CultureInfo.InvariantCulture)))];

    public static TheoryData<string> Base32TextIds => [.. Sets.SelectMany(s => s.File.Base32Text.Select(t => s.Name + "/" + t.Name))];

    private static (VectorSet Set, string Name) Split(string id)
    {
        var slash = id.IndexOf('/', StringComparison.Ordinal);
        return (Sets.Single(s => s.Name == id[..slash]), id[(slash + 1)..]);
    }

    private static FakeTimeProvider Clock(DateTimeOffset utc)
    {
        var clock = new FakeTimeProvider(utc);
        clock.SetLocalTimeZone(TimeZoneInfo.Utc);
        return clock;
    }

    private static DateTimeOffset NoonUtc(DateOnly date) => new(date.Year, date.Month, date.Day, 12, 0, 0, TimeSpan.Zero);

    private static LicenseValidationResult Validate(VectorSet set, KeyVector vector)
    {
        var policy = VectorPolicy.Build(set.Folder, vector);
        return new LicenseKeyValidator(policy).Validate(File.ReadAllText(Path.Combine(set.Folder, vector.File)));
    }

    private static LicenseEvaluation Evaluate(AuthenticLicense license, ContextVector context, DateOnly today) =>
        LicenseEvaluator.Evaluate(license, new LicenseEvaluationContext
        {
            ProductId = context.ProductId,
            MajorVersion = context.MajorVersion,
            ReleaseDate = VectorDates.Parse(context.ReleaseDate),
            TimeProvider = Clock(NoonUtc(today)),
        });

    [Fact]
    public void There_is_at_least_the_v1_set()
    {
        Assert.Contains(Sets, s => s.Name == "v1");
    }

    [Theory]
    [MemberData(nameof(SetNames))]
    public void The_format_version_matches_the_folder_and_names_are_unique(string name)
    {
        var set = Sets.Single(s => s.Name == name);
        Assert.Equal(name, "v" + set.File.FormatVersion.ToString(CultureInfo.InvariantCulture));
        var names = set.File.Keys.Select(k => k.Name).ToList();
        Assert.Equal(names.Count, names.Distinct().Count());
    }

    [Theory]
    [MemberData(nameof(SetNames))]
    public void Every_file_is_referenced_and_every_reference_exists(string name)
    {
        var set = Sets.Single(s => s.Name == name);
        var referenced = new HashSet<string>(StringComparer.Ordinal);
        foreach (var key in set.File.Keys)
        {
            referenced.Add(key.File);
            referenced.UnionWith(key.Roots);
            foreach (var signer in key.ReferencedSigners)
            {
                referenced.Add(signer.Signer);
                referenced.UnionWith(signer.Cas);
            }
        }

        var onDisk = Directory.EnumerateFiles(set.Folder).Select(Path.GetFileName).Where(f => f != "vectors.json").Cast<string>().ToHashSet(StringComparer.Ordinal);
        Assert.Empty(onDisk.Except(referenced));
        Assert.Empty(referenced.Except(onDisk));
    }

    [Fact]
    public void The_v1_set_covers_every_case()
    {
        var file = Sets.Single(s => s.Name == "v1").File;
        var names = file.Keys.Select(k => k.Name).ToList();
        var statuses = file.Keys.Select(k => k.Expected.Status).ToHashSet();
        foreach (var status in new[]
        {
            "Authentic", "Malformed", "UnsupportedFormatVersion", "UnsupportedAlgorithm", "SignatureInvalid", "UnsupportedCriticalField",
            "ChainUntrusted", "SignerNotAuthorized", "SignerDistrusted", "Revoked",
        })
        {
            Assert.Contains(status, statuses);
        }

        foreach (var suite in new[] { "suite-1", "suite-2", "suite-3", "suite-4", "suite-5", "suite-6" })
        {
            Assert.Contains(names, n => n.StartsWith(suite, StringComparison.Ordinal));
        }

        Assert.Contains(file.Keys, k => k.ReferencedSigners.Any(r => r.Cas.Count > 0));
        Assert.Contains(file.Keys, k => k.Expected.Data?.IsEvaluation == true);
        Assert.Contains(file.Keys, k => k.Expected.Data?.Extensions is { Count: > 0 });

        var evaluations = file.Keys.SelectMany(k => k.Evaluations).Select(e => e.Expected).ToList();
        foreach (var term in new[] { "Active", "GracePeriod", "Expired", "Perpetual" })
        {
            Assert.Contains(evaluations, e => e.Term == term);
        }

        Assert.Contains(evaluations, e => e.ClockBehind);
        Assert.Contains(evaluations, e => !e.IsUpdateEligible);
        Assert.Contains(evaluations, e => e.VersionFailures == "ReleasedAfterDateLimit");
        Assert.Contains(evaluations, e => e.VersionFailures == "BelowMinimumMajorVersion");
        Assert.Contains(evaluations, e => e.VersionFailures == "MajorVersionLimitReached");
        Assert.Contains(file.Bodies, b => b.Data.Seats == -1);
        Assert.Contains(file.Bodies, b => b.Data.IsEvaluation);
        Assert.Contains(file.Base32Text, t => t.Hex is not null);
        Assert.Contains(file.Base32Text, t => t.Error is not null);
    }

    [Theory]
    [MemberData(nameof(KeyIds))]
    public void Key_validates_to_the_expected_result(string id)
    {
        var (set, name) = Split(id);
        var vector = set.File.Keys.Single(k => k.Name == name);
        var result = Validate(set, vector);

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
    [MemberData(nameof(KeyIds))]
    public void Key_evaluates_as_expected(string id)
    {
        var (set, name) = Split(id);
        var vector = set.File.Keys.Single(k => k.Name == name);
        var result = Validate(set, vector);
        foreach (var evaluation in vector.Evaluations)
        {
            Assert.True(result.IsAuthentic);
            var actual = Evaluate(result.License, evaluation.Context, VectorDates.Parse(evaluation.Context.Today));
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

    /// <summary>
    /// The validator has no clock: certificate validity is checked at the key's issue date, never at "now". So this test
    /// proves that validating an old vector does not depend on the test certificates being unexpired (they expire in
    /// 2031 and later), and that only the evaluation, which does read the clock, changes with the date.
    /// </summary>
    [Fact]
    public void Authentic_vectors_do_not_depend_on_certificate_expiry_and_only_evaluation_follows_the_clock()
    {
        var any = false;
        var farFuture = new DateOnly(2040, 1, 1);
        foreach (var set in Sets)
        {
            foreach (var vector in set.File.Keys.Where(k => k.Expected.Status == "Authentic"))
            {
                var result = Validate(set, vector);
                Assert.True(result.IsAuthentic, vector.Name);
                any = true;

                foreach (var evaluation in vector.Evaluations)
                {
                    var late = Evaluate(result.License, evaluation.Context, farFuture);
                    if (result.License.Data.ExpirationDate is null)
                    {
                        Assert.Equal(LicenseTermStatus.Perpetual, late.Term);
                    }
                    else
                    {
                        Assert.Equal(LicenseTermStatus.Expired, late.Term);
                        Assert.False(late.CanRun);
                    }
                }
            }
        }

        Assert.True(any);
    }

    [Theory]
    [MemberData(nameof(BodyIds))]
    public void Body_serializes_to_the_exact_bytes(string id)
    {
        var (set, name) = Split(id);
        var vector = set.File.Bodies.Single(b => b.Name == name);
        var writer = new ArrayBufferWriter<byte>();
        BodyCodec.Write(vector.Data.ToLicenseData(), writer);
        Assert.Equal(vector.BodyHex, Convert.ToHexStringLower(writer.WrittenSpan));

        Assert.True(BodyCodec.TryRead(Convert.FromHexString(vector.BodyHex), out var read, out _));
        Assert.Equal(vector.Data.ToLicenseData(), read);
    }

    [Theory]
    [MemberData(nameof(Base32Ids))]
    public void Base32_pair_matches_in_both_directions(string id)
    {
        var (set, name) = Split(id);
        var pair = set.File.Base32[int.Parse(name, CultureInfo.InvariantCulture)];
        var bytes = Convert.FromHexString(pair.Hex);
        Assert.Equal(pair.Text, LicenseKeyText.Encode(bytes));
        Assert.True(LicenseKeyText.TryDecode(pair.Text, out var decoded, out var error), error);
        Assert.Equal(bytes, decoded);
    }

    [Theory]
    [MemberData(nameof(Base32TextIds))]
    public void Base32_text_is_accepted_or_refused_as_recorded(string id)
    {
        var (set, name) = Split(id);
        var vector = set.File.Base32Text.Single(t => t.Name == name);
        var ok = LicenseKeyText.TryDecode(vector.Text, out var data, out var error);
        if (vector.Hex is { } hex)
        {
            Assert.True(ok, error);
            Assert.Equal(Convert.FromHexString(hex), data);
        }
        else
        {
            Assert.False(ok);
            Assert.Equal(vector.Error, error);
        }
    }

    [Fact]
    public void Base32_has_the_reference_vectors()
    {
        var texts = Sets.Single(s => s.Name == "v1").File.Base32.ToDictionary(p => p.Hex, p => p.Text);
        Assert.Equal("0", texts[string.Empty]);
        Assert.Equal("000", texts["00"]);
        Assert.Equal("ZWN", texts["ff"]);
        Assert.StartsWith("ABKEYS01", texts["52e6ef6401"], StringComparison.Ordinal);
    }

    [Fact]
    public void The_folders_hold_public_material_only()
    {
        foreach (var set in Sets)
        {
            foreach (var file in Directory.EnumerateFiles(set.Folder))
            {
                Assert.DoesNotContain("PRIVATE KEY", System.Text.Encoding.Latin1.GetString(File.ReadAllBytes(file)), StringComparison.Ordinal);
                Assert.DoesNotContain(".pfx", Path.GetExtension(file), StringComparison.OrdinalIgnoreCase);
            }
        }
    }
}
