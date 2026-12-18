// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using AlliedBits.LicenseKeyLib.Tests.Support;
using Microsoft.Extensions.Time.Testing;

namespace AlliedBits.LicenseKeyLib.Tests.Evaluation;

public sealed class LicenseEvaluatorTests : IDisposable
{
    private static readonly DateOnly Issue = new(2027, 1, 10);

    private readonly TestPki _pki = TestPki.Create();
    private readonly LicenseKeyValidator _validator;

    public LicenseEvaluatorTests()
    {
        _validator = new LicenseKeyValidator(TestKeys.Policy(_pki));
    }

    public void Dispose() => _pki.Dispose();

    private AuthenticLicense Authentic(Func<LicenseData, LicenseData>? change = null)
    {
        var data = TestKeys.Sample();
        if (change is not null)
        {
            data = change(data);
        }

        var result = _validator.ValidateBinary(TestKeys.Sign(_pki, data));
        Assert.True(result.IsAuthentic, result.ToString());
        return result.License!;
    }

    private static FakeTimeProvider Clock(DateOnly localDate, TimeZoneInfo? zone = null)
    {
        var clock = new FakeTimeProvider();
        clock.SetLocalTimeZone(zone ?? TimeZoneInfo.Utc);
        clock.SetUtcNow(new DateTimeOffset(localDate.ToDateTime(new TimeOnly(12, 0)), TimeSpan.Zero));
        return clock;
    }

    private static LicenseEvaluationContext Context(
        DateOnly today,
        int productId = 1,
        int major = 1,
        DateOnly? release = null,
        TimeZoneInfo? zone = null) => new()
        {
            ProductId = productId,
            MajorVersion = major,
            ReleaseDate = release ?? Issue,
            TimeProvider = Clock(today, zone),
        };

    private static LicenseEvaluation At(AuthenticLicense license, DateOnly today, DateOnly? release = null, int major = 1, int productId = 1) =>
        LicenseEvaluator.Evaluate(license, Context(today, productId, major, release));

    // ----- term -----

    [Fact]
    public void NoExpirationIsPerpetual()
    {
        var e = At(Authentic(), new DateOnly(2090, 1, 1), release: Issue);

        Assert.Equal(LicenseTermStatus.Perpetual, e.Term);
        Assert.Null(e.DaysLeft);
        Assert.Null(e.GracePeriodLastDay);
        Assert.True(e.CanRun);
    }

    [Fact]
    public void TermWithoutCooldown()
    {
        var expiration = new DateOnly(2027, 12, 31);
        var license = Authentic(d => d with { ExpirationDate = expiration });

        var before = At(license, expiration.AddDays(-5));
        Assert.Equal(LicenseTermStatus.Active, before.Term);
        Assert.Equal(5, before.DaysLeft);

        var last = At(license, expiration);
        Assert.Equal(LicenseTermStatus.Active, last.Term);
        Assert.Equal(0, last.DaysLeft);
        Assert.Null(last.GracePeriodLastDay);

        var after = At(license, expiration.AddDays(1));
        Assert.Equal(LicenseTermStatus.Expired, after.Term);
        Assert.Null(after.DaysLeft);
        Assert.Null(after.GracePeriodLastDay);
        Assert.False(after.CanRun);
    }

    [Fact]
    public void TermWithCooldown()
    {
        var expiration = new DateOnly(2027, 12, 31);
        var license = Authentic(d => d with { ExpirationDate = expiration, CooldownDays = 30 });

        var first = At(license, expiration.AddDays(1));
        Assert.Equal(LicenseTermStatus.GracePeriod, first.Term);
        Assert.Equal(expiration.AddDays(30), first.GracePeriodLastDay);
        Assert.Null(first.DaysLeft);
        Assert.True(first.CanRun);

        var last = At(license, expiration.AddDays(30));
        Assert.Equal(LicenseTermStatus.GracePeriod, last.Term);
        Assert.Equal(expiration.AddDays(30), last.GracePeriodLastDay);

        var after = At(license, expiration.AddDays(31));
        Assert.Equal(LicenseTermStatus.Expired, after.Term);
        Assert.Null(after.GracePeriodLastDay);
        Assert.False(after.CanRun);
    }

    [Fact]
    public void ExpirationAtTheEndOfTheCalendarSaturatesTheGracePeriod()
    {
        var license = Authentic(d => d with { ExpirationDate = DateOnly.MaxValue, CooldownDays = 3650 });

        var onTheLastDay = At(license, DateOnly.MaxValue, release: DateOnly.MaxValue);
        Assert.Equal(LicenseTermStatus.Active, onTheLastDay.Term);
        Assert.Equal(0, onTheLastDay.DaysLeft);

        var early = At(license, new DateOnly(2030, 1, 1), release: Issue);
        Assert.Equal(LicenseTermStatus.Active, early.Term);
    }

    [Fact]
    public void GracePeriodLastDaySaturatesAtTheEndOfTheCalendar()
    {
        var expiration = DateOnly.MaxValue.AddDays(-2);
        var license = Authentic(d => d with { ExpirationDate = expiration, CooldownDays = 3650 });

        var e = At(license, expiration.AddDays(1), release: Issue);

        Assert.Equal(LicenseTermStatus.GracePeriod, e.Term);
        Assert.Equal(DateOnly.MaxValue, e.GracePeriodLastDay);
    }

    [Fact]
    public void TermFollowsTheLocalDate()
    {
        var utc = new DateTimeOffset(2027, 3, 1, 10, 0, 0, TimeSpan.Zero);
        var plus14 = TimeZoneInfo.CreateCustomTimeZone("UTC+14", TimeSpan.FromHours(14), "UTC+14", "UTC+14");
        var minus12 = TimeZoneInfo.CreateCustomTimeZone("UTC-12", TimeSpan.FromHours(-12), "UTC-12", "UTC-12");
        var license = Authentic(d => d with { ExpirationDate = new DateOnly(2027, 3, 1) });

        FakeTimeProvider At(TimeZoneInfo zone)
        {
            var clock = new FakeTimeProvider();
            clock.SetLocalTimeZone(zone);
            clock.SetUtcNow(utc);
            return clock;
        }

        var east = LicenseEvaluator.Evaluate(license, new LicenseEvaluationContext { ProductId = 1, MajorVersion = 1, ReleaseDate = Issue, TimeProvider = At(plus14) });
        var west = LicenseEvaluator.Evaluate(license, new LicenseEvaluationContext { ProductId = 1, MajorVersion = 1, ReleaseDate = Issue, TimeProvider = At(minus12) });
        var greenwich = LicenseEvaluator.Evaluate(license, new LicenseEvaluationContext { ProductId = 1, MajorVersion = 1, ReleaseDate = Issue, TimeProvider = At(TimeZoneInfo.Utc) });

        Assert.Equal(new DateOnly(2027, 3, 2), east.LocalToday);
        Assert.Equal(LicenseTermStatus.Expired, east.Term);
        Assert.Equal(new DateOnly(2027, 2, 28), west.LocalToday);
        Assert.Equal(LicenseTermStatus.Active, west.Term);
        Assert.Equal(1, west.DaysLeft);
        Assert.Equal(new DateOnly(2027, 3, 1), greenwich.LocalToday);
        Assert.Equal(LicenseTermStatus.Active, greenwich.Term);
        Assert.Equal(0, greenwich.DaysLeft);
    }

    // ----- clock -----

    [Fact]
    public void ClockOneDayBeforeIssueIsNotBehind()
    {
        var e = At(Authentic(), Issue.AddDays(-1));

        Assert.False(e.ClockBehind);
        Assert.Equal(Issue.AddDays(-1), e.EffectiveToday);
        Assert.Equal(Issue.AddDays(-1), e.LocalToday);
    }

    [Fact]
    public void ClockTwoDaysBeforeIssueIsBehind()
    {
        var license = Authentic(d => d with { ExpirationDate = Issue });

        var e = At(license, Issue.AddDays(-2));

        Assert.True(e.ClockBehind);
        Assert.Equal(Issue, e.EffectiveToday);
        Assert.Equal(Issue.AddDays(-2), e.LocalToday);
        Assert.Equal(LicenseTermStatus.Active, e.Term);
        Assert.Equal(0, e.DaysLeft);
    }

    [Fact]
    public void ClockBehindTheReleaseDateUsesTheReleaseDate()
    {
        var release = Issue.AddDays(100);
        var license = Authentic(d => d with { ExpirationDate = release.AddDays(10) });

        var tolerated = At(license, release.AddDays(-1), release);
        Assert.False(tolerated.ClockBehind);

        var e = At(license, release.AddDays(-2), release);

        Assert.True(e.ClockBehind);
        Assert.Equal(release, e.EffectiveToday);
        Assert.Equal(10, e.DaysLeft);
    }

    [Fact]
    public void ClockBehindEvaluatesTheTermAtTheLaterOfTheTwoDates()
    {
        var release = Issue.AddDays(100);
        var license = Authentic(d => d with { ExpirationDate = Issue.AddDays(50), CooldownDays = 10 });

        // At the issue date the licence is active, but at the release date (the later date) it is expired.
        var e = At(license, Issue.AddDays(-5), release);

        Assert.True(e.ClockBehind);
        Assert.Equal(release, e.EffectiveToday);
        Assert.Equal(LicenseTermStatus.Expired, e.Term);
    }

    [Fact]
    public void ReleaseDateAtTheStartOfTheCalendarDoesNotThrow()
    {
        var e = At(Authentic(), Issue, release: DateOnly.MinValue);

        Assert.False(e.ClockBehind);
        Assert.Equal(Issue, e.EffectiveToday);
    }

    [Fact]
    public void ReleaseDateAtTheEndOfTheCalendarMakesTheClockBehind()
    {
        var e = At(Authentic(), Issue, release: DateOnly.MaxValue);

        Assert.True(e.ClockBehind);
        Assert.Equal(DateOnly.MaxValue, e.EffectiveToday);
        Assert.Equal(LicenseTermStatus.Perpetual, e.Term);
    }

    // ----- version coverage -----

    private AuthenticLicense Versioned(Func<LicenseData, LicenseData>? more = null) =>
        Authentic(d =>
        {
            d = d with
            {
                MinimumMajorVersion = 2,
                MajorVersionLimit = 3,
                UpdateEligibilityEndDate = new DateOnly(2028, 1, 10),
            };
            return more is null ? d : more(d);
        });

    [Fact]
    public void VersionCoverageTable()
    {
        var license = Versioned();
        var today = new DateOnly(2027, 6, 1);

        var covered = At(license, today, new DateOnly(2027, 11, 1), major: 2);
        Assert.True(covered.IsVersionCovered);
        Assert.Equal(VersionCoverageFailures.None, covered.VersionFailures);

        var late = At(license, today, new DateOnly(2029, 3, 1), major: 2);
        Assert.False(late.IsVersionCovered);
        Assert.Equal(VersionCoverageFailures.ReleasedAfterDateLimit, late.VersionFailures);

        var limit = At(license, today, new DateOnly(2027, 9, 1), major: 3);
        Assert.Equal(VersionCoverageFailures.MajorVersionLimitReached, limit.VersionFailures);

        var below = At(license, today, new DateOnly(2026, 5, 1), major: 1);
        Assert.Equal(VersionCoverageFailures.BelowMinimumMajorVersion, below.VersionFailures);
    }

    [Fact]
    public void SeveralFailuresAreReportedTogether()
    {
        // Minimum 2, limit 3, release-date limit 2028-01-10. The licence rules require the limit to be above the
        // minimum, so the minimum and the limit can never fail together; each can fail together with the date.
        var license = Authentic(d => d with { MinimumMajorVersion = 2, MajorVersionLimit = 3, EligibleReleaseDateLimit = new DateOnly(2028, 1, 10) });
        var late = new DateOnly(2029, 3, 1);

        Assert.Equal(
            VersionCoverageFailures.BelowMinimumMajorVersion | VersionCoverageFailures.ReleasedAfterDateLimit,
            At(license, late, late, major: 1).VersionFailures);
        Assert.Equal(
            VersionCoverageFailures.MajorVersionLimitReached | VersionCoverageFailures.ReleasedAfterDateLimit,
            At(license, late, late, major: 3).VersionFailures);
        Assert.Equal(
            VersionCoverageFailures.BelowMinimumMajorVersion | VersionCoverageFailures.MajorVersionLimitReached | VersionCoverageFailures.ReleasedAfterDateLimit,
            (VersionCoverageFailures)7);
    }

    [Fact]
    public void EligibleReleaseDateLimitWinsOverTheUpdateEligibilityEndDate()
    {
        var license = Authentic(d => d with
        {
            EligibleReleaseDateLimit = new DateOnly(2030, 1, 1),
            UpdateEligibilityEndDate = new DateOnly(2028, 1, 10),
        });
        var release = new DateOnly(2029, 1, 1);

        var e = At(license, new DateOnly(2029, 1, 1), release);

        Assert.True(e.IsVersionCovered);
        Assert.False(e.IsUpdateEligible);
    }

    [Fact]
    public void ReleaseDateLimitIsInclusive()
    {
        var license = Authentic(d => d with { EligibleReleaseDateLimit = new DateOnly(2028, 1, 10) });

        Assert.True(At(license, Issue, new DateOnly(2028, 1, 10)).IsVersionCovered);
        Assert.Equal(VersionCoverageFailures.ReleasedAfterDateLimit, At(license, Issue, new DateOnly(2028, 1, 11)).VersionFailures);
    }

    [Fact]
    public void NoRestrictionCoversAnyVersion()
    {
        var license = Authentic();

        var e = At(license, new DateOnly(2040, 1, 1), new DateOnly(2040, 1, 1), major: 99);

        Assert.True(e.IsVersionCovered);
        Assert.Equal(VersionCoverageFailures.None, e.VersionFailures);
    }

    [Fact]
    public void VersionCoverageDoesNotDependOnTheClock()
    {
        var license = Versioned();
        var release = new DateOnly(2027, 11, 1);

        var early = At(license, new DateOnly(2020, 1, 1), release, major: 2);
        var late = At(license, new DateOnly(2090, 1, 1), release, major: 2);

        Assert.Equal(early.VersionFailures, late.VersionFailures);
        Assert.True(early.IsVersionCovered);
    }

    // ----- update eligibility -----

    [Fact]
    public void UpdateEligibilityIsInclusiveAndUsesTheLocalDate()
    {
        var end = new DateOnly(2028, 1, 10);
        var license = Authentic(d => d with { UpdateEligibilityEndDate = end });

        Assert.True(At(license, end.AddDays(-1)).IsUpdateEligible);
        Assert.True(At(license, end).IsUpdateEligible);
        Assert.False(At(license, end.AddDays(1)).IsUpdateEligible);
    }

    [Fact]
    public void UpdateEligibilityUsesTheLocalDateAlsoWhenTheClockIsBehind()
    {
        var end = new DateOnly(2027, 1, 5);
        var license = Authentic(d => d with { UpdateEligibilityEndDate = end });

        // The clock is behind the issue date, so the term would use another date; eligibility still uses LocalToday.
        var e = At(license, new DateOnly(2027, 1, 4), release: Issue.AddDays(-30));

        Assert.True(e.ClockBehind);
        Assert.True(e.IsUpdateEligible);
    }

    [Fact]
    public void NoUpdateEligibilityDateMeansEligible()
    {
        Assert.True(At(Authentic(), new DateOnly(2090, 1, 1), release: Issue).IsUpdateEligible);
    }

    // ----- CanRun -----

    [Fact]
    public void CanRunNeedsProductTermAndVersion()
    {
        var expiration = new DateOnly(2027, 12, 31);
        var license = Authentic(d => d with { ExpirationDate = expiration, CooldownDays = 30, MinimumMajorVersion = 2 });

        Assert.True(At(license, expiration, major: 2).CanRun);

        var other = At(license, expiration, major: 2, productId: 2);
        Assert.False(other.ProductMatches);
        Assert.False(other.CanRun);

        Assert.False(At(license, expiration.AddDays(31), major: 2).CanRun);
        Assert.False(At(license, expiration, major: 1).CanRun);
        Assert.True(At(license, expiration.AddDays(30), major: 2).CanRun);
    }

    // ----- ignored fields -----

    [Fact]
    public void OrderInformationCustomDataAndExtensionsChangeNothing()
    {
        Func<LicenseData, LicenseData> restrict = d => d with
        {
            ExpirationDate = new DateOnly(2027, 12, 31),
            CooldownDays = 10,
            MinimumMajorVersion = 2,
            MajorVersionLimit = 4,
            UpdateEligibilityEndDate = new DateOnly(2028, 1, 10),
        };
        var plain = Authentic(restrict);
        var extra = Authentic(d => restrict(d) with
        {
            OrderInformation = "PO 4711",
            CustomData = new byte[] { 1, 2, 3 },
            Extensions = [new LicenseExtension(9, 5UL), new LicenseExtension(10, new byte[] { 7 })],
        });

        foreach (var (today, major) in new[] { (new DateOnly(2027, 6, 1), 2), (new DateOnly(2028, 1, 5), 4), (new DateOnly(2028, 3, 1), 1) })
        {
            var a = At(plain, today, new DateOnly(2027, 11, 1), major);
            var b = At(extra, today, new DateOnly(2027, 11, 1), major);

            Assert.Equal(a.Term, b.Term);
            Assert.Equal(a.DaysLeft, b.DaysLeft);
            Assert.Equal(a.GracePeriodLastDay, b.GracePeriodLastDay);
            Assert.Equal(a.VersionFailures, b.VersionFailures);
            Assert.Equal(a.IsUpdateEligible, b.IsUpdateEligible);
            Assert.Equal(a.CanRun, b.CanRun);
            Assert.Equal(a.ClockBehind, b.ClockBehind);
        }
    }

    // ----- arguments -----

    [Fact]
    public void ArgumentsAreChecked()
    {
        var license = Authentic();
        var ok = Context(Issue);

        Assert.Throws<ArgumentNullException>(() => LicenseEvaluator.Evaluate(null!, ok));
        Assert.Throws<ArgumentNullException>(() => LicenseEvaluator.Evaluate(license, null!));
        Assert.Throws<ArgumentNullException>(() => LicenseEvaluator.Evaluate(license, new LicenseEvaluationContext { ProductId = 1, MajorVersion = 1, ReleaseDate = Issue, TimeProvider = null! }));
        Assert.Throws<ArgumentOutOfRangeException>(() => LicenseEvaluator.Evaluate(license, new LicenseEvaluationContext { ProductId = 0, MajorVersion = 1, ReleaseDate = Issue }));
        Assert.Throws<ArgumentOutOfRangeException>(() => LicenseEvaluator.Evaluate(license, new LicenseEvaluationContext { ProductId = 1, MajorVersion = -1, ReleaseDate = Issue }));
    }
}
