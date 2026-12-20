// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography.X509Certificates;
using System.Text;
using AlliedBits.LicenseKeyLib.Generation;
using AlliedBits.LicenseKeyLib.Tests.Support;
using Microsoft.Extensions.Time.Testing;

namespace AlliedBits.LicenseKeyLib.Tests.Generation;

public class LicenseKeyGeneratorTests
{
    // ArgumentException appends " (Parameter ...)" to the detail code; DetailCodes removes it for any culture.
    private static string Code(Exception ex) => DetailCodes.Of(ex);

    private static DateOnly Today => DateOnly.FromDateTime(DateTime.UtcNow);

    private static LicenseData Basic(string name = "ACME Ltd.") => new()
    {
        ProductId = 7,
        LicenseTypeId = 2,
        LicenseId = 1001,
        IssueDate = Today,
        Seats = 3,
        LicenseeName = name,
    };

    private static LicenseData Full() => Basic() with
    {
        IsEvaluation = true,
        Features = 0xF0F0_0000_0000_0001UL,
        ExpirationDate = Today.AddYears(1),
        CooldownDays = 30,
        UpdateEligibilityEndDate = Today.AddMonths(6),
        EligibleReleaseDateLimit = Today.AddMonths(3),
        MinimumMajorVersion = 2,
        MajorVersionLimit = 5,
        OrderInformation = "Order 2027-0815 / reseller R-9",
        CustomData = new byte[] { 1, 2, 3, 0, 255 },
        Extensions = [new LicenseExtension(20, 99UL), new LicenseExtension(21, new byte[] { 9, 8, 7 })],
    };

    private static CertificateLicenseSigner NewSigner(TestPki pki) =>
        CertificateLicenseSigner.FromCertificate(pki.Signer, pki.Intermediates);

    private static LicenseKeyGeneratorOptions Options(TestPki pki, SignerMode mode = SignerMode.Embedded) => new()
    {
        SignerEku = TestPki.Eku,
        SignerMode = mode,
        SelfCheckPolicy = Policy(pki),
    };

    private static LicenseTrustPolicy Policy(TestPki pki) => TestKeys.Policy(
        pki,
        b => b.AddReferencedSigner(pki.Signer, [.. pki.Intermediates]));

    [Theory]
    [InlineData(SignerMode.Embedded, false, false)]
    [InlineData(SignerMode.Embedded, true, false)]
    [InlineData(SignerMode.Embedded, true, true)]
    [InlineData(SignerMode.Referenced, false, false)]
    [InlineData(SignerMode.Referenced, true, false)]
    [InlineData(SignerMode.Referenced, true, true)]
    public void Round_trips_through_the_validator(SignerMode mode, bool allFields, bool grouped)
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, Options(pki, mode));
        var data = allFields ? Full() : Basic();
        var validator = new LicenseKeyValidator(Policy(pki));

        var binary = generator.GenerateBinary(data);
        var fromBinary = validator.ValidateBinary(binary);
        Assert.Equal(LicenseValidationStatus.Authentic, fromBinary.Status);
        Assert.Equal(data, fromBinary.License!.Data);
        Assert.Equal(mode, fromBinary.License.SignerMode);

        var text = generator.Generate(data, grouped ? LicenseKeyTextFormat.Grouped : null);
        if (grouped)
        {
            Assert.Contains('-', text);
        }

        var fromText = validator.Validate(text);
        Assert.Equal(LicenseValidationStatus.Authentic, fromText.Status);
        Assert.Equal(data, fromText.License!.Data);
    }

    [Fact]
    public void Works_without_a_self_check()
    {
        using var pki = TestPki.Create();
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions { SignerEku = TestPki.Eku });
        var result = new LicenseKeyValidator(Policy(pki)).ValidateBinary(generator.GenerateBinary(Basic()));
        Assert.Equal(LicenseValidationStatus.Authentic, result.Status);
    }

    [Fact]
    public void A_decomposed_name_is_generated_as_nfc_and_validates()
    {
        using var pki = TestPki.Create();
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, Options(pki));
        var data = Basic("Mu\u0308ller") with { OrderInformation = "Cafe\u0301" };

        var result = new LicenseKeyValidator(Policy(pki)).ValidateBinary(generator.GenerateBinary(data));

        Assert.Equal(LicenseValidationStatus.Authentic, result.Status);
        Assert.Equal("M\u00FCller", result.License!.Data.LicenseeName);
        Assert.Equal("Caf\u00E9", result.License.Data.OrderInformation);
    }

    [Fact]
    public void Normalize_returns_a_copy_and_leaves_the_input_untouched()
    {
        using var pki = TestPki.Create();
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, Options(pki));
        var data = Basic("Mu\u0308ller");

        var normalized = generator.Normalize(data);

        Assert.NotSame(data, normalized);
        Assert.Equal("Mu\u0308ller", data.LicenseeName);
        Assert.Equal("M\u00FCller", normalized.LicenseeName);
        Assert.Null(normalized.OrderInformation);
    }

    [Fact]
    public void Normalize_lets_ill_formed_text_through_and_the_data_rules_refuse_it()
    {
        using var pki = TestPki.Create();
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, Options(pki));
        var data = Basic("Bad\uD800name");

        Assert.Equal("Bad\uD800name", generator.Normalize(data).LicenseeName);
        var ex = Assert.Throws<ArgumentException>(() => generator.GenerateBinary(data));
        Assert.Equal("bad-text:licensee-name:invalid-utf16", Code(ex));
    }

    [Fact]
    public void Normalization_works_when_the_runtime_can_normalize()
    {
        using var pki = TestPki.Create();
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, Options(pki), canNormalize: true);
        Assert.Equal("M\u00FCller", generator.Normalize(Basic("Mu\u0308ller")).LicenseeName);
    }

    [Theory]
    [InlineData("M\u00FCller", null)]
    [InlineData("ACME", "Caf\u00E9")]
    public void Non_ascii_text_is_refused_when_the_runtime_cannot_normalize(string name, string? order)
    {
        using var pki = TestPki.Create();
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, Options(pki), canNormalize: false);
        var data = Basic(name) with { OrderInformation = order };

        var ex = Assert.Throws<ArgumentException>(() => generator.GenerateBinary(data));
        Assert.Equal("normalization-unavailable", Code(ex));
    }

    [Fact]
    public void Ascii_text_is_accepted_when_the_runtime_cannot_normalize()
    {
        using var pki = TestPki.Create();
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, Options(pki), canNormalize: false);
        var data = Basic() with { OrderInformation = "Order 1" };

        Assert.Equal(data, generator.Normalize(data));
        Assert.NotEmpty(generator.GenerateBinary(data));
    }

    [Fact]
    public void Today_is_the_local_date_of_the_time_provider()
    {
        using var pki = TestPki.Create();
        using var signer = NewSigner(pki);
        var time = new FakeTimeProvider(new DateTimeOffset(2027, 3, 4, 23, 30, 0, TimeSpan.Zero));
        time.SetLocalTimeZone(TimeZoneInfo.CreateCustomTimeZone("plus2", TimeSpan.FromHours(2), "plus2", "plus2"));
        var generator = new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions { SignerEku = TestPki.Eku, TimeProvider = time });

        Assert.Equal(new DateOnly(2027, 3, 5), generator.Today);
    }

    [Fact]
    public void Empty_order_information_is_refused()
    {
        var ex = Refuse(Basic() with { OrderInformation = string.Empty });
        Assert.Equal("bad-text:order-information:empty", Code(ex));
    }

    public static TheoryData<string> NoCustomData() => ["null-array", "empty-array", "empty-memory"];

    [Theory]
    [MemberData(nameof(NoCustomData))]
    public void Null_or_empty_custom_data_is_accepted_and_not_encoded(string kind)
    {
        byte[]? none = null;
        var data = kind switch
        {
            "null-array" => Basic() with { CustomData = none },
            "empty-array" => Basic() with { CustomData = Array.Empty<byte>() },
            _ => Basic() with { CustomData = ReadOnlyMemory<byte>.Empty },
        };

        using var pki = TestPki.Create();
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, Options(pki));
        var binary = generator.GenerateBinary(data);
        var plain = generator.GenerateBinary(Basic());

        // ECDSA P-256 signatures have a fixed size, so a key without field 8 is exactly as long as one with no custom data.
        Assert.Equal(plain.Length, binary.Length);
        var result = new LicenseKeyValidator(Policy(pki)).ValidateBinary(binary);
        Assert.Equal(LicenseValidationStatus.Authentic, result.Status);
        Assert.Null(result.License!.Data.CustomData);
        Assert.Equal(Basic(), result.License.Data);
        Assert.Equal(BodyOf(Basic()), BodyOf(data));
    }

    [Fact]
    public void Custom_data_over_1024_bytes_is_refused()
    {
        var ex = Refuse(Basic() with { CustomData = new byte[1025] });
        Assert.Equal("out-of-range:custom-data", Code(ex));
    }

    private static byte[] BodyOf(LicenseData data)
    {
        var writer = new System.Buffers.ArrayBufferWriter<byte>();
        BodyCodec.Write(data, writer);
        return writer.WrittenSpan.ToArray();
    }

    [Fact]
    public void Data_rule_violations_are_refused_with_their_code()
    {
        var ex = Refuse(Basic() with { Seats = -2 });
        Assert.Equal("out-of-range:seats", Code(ex));
    }

    private static ArgumentException Refuse(LicenseData data)
    {
        using var pki = TestPki.Create();
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, Options(pki));
        return Assert.Throws<ArgumentException>(() => generator.GenerateBinary(data));
    }

    [Fact]
    public void A_signer_without_the_eku_is_refused()
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerEku: false));
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, Options(pki));

        var ex = Assert.Throws<InvalidOperationException>(() => generator.GenerateBinary(Basic()));
        Assert.Equal("signer-missing-eku", Code(ex));
    }

    [Fact]
    public void A_signer_with_a_different_eku_is_refused()
    {
        using var pki = TestPki.Create();
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions { SignerEku = "1.3.6.1.5.5.7.3.3" });

        var ex = Assert.Throws<InvalidOperationException>(() => generator.GenerateBinary(Basic()));
        Assert.Equal("signer-missing-eku", Code(ex));
    }

    [Fact]
    public void An_issue_date_after_the_signers_not_after_is_refused()
    {
        var now = DateTimeOffset.UtcNow;
        using var pki = TestPki.Create(new TestPkiOptions(SignerNotAfter: now.AddDays(10)));
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, Options(pki));

        var ex = Assert.Throws<InvalidOperationException>(() => generator.GenerateBinary(Basic() with { IssueDate = Today.AddDays(12) }));
        Assert.Equal("signer-not-valid-at-issue-date", Code(ex));
    }

    [Fact]
    public void An_issue_date_before_the_signers_not_before_is_refused()
    {
        var now = DateTimeOffset.UtcNow;
        using var pki = TestPki.Create(new TestPkiOptions(SignerNotBefore: now.AddDays(-10)));
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, Options(pki));

        var ex = Assert.Throws<InvalidOperationException>(() => generator.GenerateBinary(Basic() with { IssueDate = Today.AddDays(-12) }));
        Assert.Equal("signer-not-valid-at-issue-date", Code(ex));
    }

    [Fact]
    public void The_signers_validity_dates_themselves_are_accepted()
    {
        var now = DateTimeOffset.UtcNow;
        using var pki = TestPki.Create(new TestPkiOptions(SignerNotBefore: now.AddDays(-10), SignerNotAfter: now.AddDays(10)));
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions { SignerEku = TestPki.Eku });
        var notBefore = DateOnly.FromDateTime(pki.Signer.NotBefore.ToUniversalTime());
        var notAfter = DateOnly.FromDateTime(pki.Signer.NotAfter.ToUniversalTime());

        Assert.NotEmpty(generator.GenerateBinary(Basic() with { IssueDate = notBefore }));
        Assert.NotEmpty(generator.GenerateBinary(Basic() with { IssueDate = notAfter }));
    }

    [Fact]
    public void The_validity_has_no_tolerance_on_either_side()
    {
        var now = DateTimeOffset.UtcNow;
        using var pki = TestPki.Create(new TestPkiOptions(SignerNotBefore: now.AddDays(-10), SignerNotAfter: now.AddDays(10)));
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions { SignerEku = TestPki.Eku });
        var notBefore = DateOnly.FromDateTime(pki.Signer.NotBefore.ToUniversalTime());
        var notAfter = DateOnly.FromDateTime(pki.Signer.NotAfter.ToUniversalTime());

        var late = Assert.Throws<InvalidOperationException>(() => generator.GenerateBinary(Basic() with { IssueDate = notAfter.AddDays(1) }));
        var early = Assert.Throws<InvalidOperationException>(() => generator.GenerateBinary(Basic() with { IssueDate = notBefore.AddDays(-1) }));
        Assert.Equal("signer-not-valid-at-issue-date", Code(late));
        Assert.Equal("signer-not-valid-at-issue-date", Code(early));
    }

    [Fact]
    public void No_signature_is_produced_for_a_refused_signer()
    {
        using var noEkuPki = TestPki.Create(new TestPkiOptions(SignerEku: false));
        using var noEku = new CountingSigner(NewSigner(noEkuPki));
        Assert.Throws<InvalidOperationException>(() => new LicenseKeyGenerator(noEku, Options(noEkuPki)).GenerateBinary(Basic()));
        Assert.Equal(0, noEku.SignCalls);

        using var expiredPki = TestPki.Create(new TestPkiOptions(SignerNotAfter: DateTimeOffset.UtcNow.AddDays(10)));
        using var expired = new CountingSigner(NewSigner(expiredPki));
        Assert.Throws<InvalidOperationException>(() => new LicenseKeyGenerator(expired, Options(expiredPki)).GenerateBinary(Basic() with { IssueDate = Today.AddDays(30) }));
        Assert.Equal(0, expired.SignCalls);

        using var okPki = TestPki.Create();
        using var ok = new CountingSigner(NewSigner(okPki));
        new LicenseKeyGenerator(ok, Options(okPki)).GenerateBinary(Basic());
        Assert.Equal(1, ok.SignCalls);
    }

    [Fact]
    public void Referenced_keys_carry_no_certificates()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        using var signer = NewSigner(pki);
        var embedded = new LicenseKeyGenerator(signer, Options(pki, SignerMode.Embedded)).GenerateBinary(Basic());
        var referenced = new LicenseKeyGenerator(signer, Options(pki, SignerMode.Referenced)).GenerateBinary(Basic());

        Assert.Equal((byte)SignerMode.Embedded, embedded[5]);
        Assert.Equal((byte)SignerMode.Referenced, referenced[5]);
        var certificates = pki.Intermediates[0].RawData.Length;
        Assert.True(embedded.Length - referenced.Length >= certificates);
        Assert.DoesNotContain(true, Enumerable.Range(0, referenced.Length - 8).Select(i => referenced.AsSpan(i, 8).SequenceEqual(pki.Intermediates[0].RawData.AsSpan(0, 8))));
    }

    private sealed class CountingSigner(ILicenseSigner inner) : ILicenseSigner, IDisposable
    {
        public int SignCalls { get; private set; }

        public X509Certificate2 Certificate => inner.Certificate;

        public IReadOnlyList<X509Certificate2> CaCertificates => inner.CaCertificates;

        public SignatureSuite Suite => inner.Suite;

        public byte[] Sign(ReadOnlySpan<byte> data)
        {
            SignCalls++;
            return inner.Sign(data);
        }

        public void Dispose() => (inner as IDisposable)?.Dispose();
    }

    [Fact]
    public void A_self_check_policy_that_does_not_pin_the_root_fails()
    {
        using var pki = TestPki.Create();
        using var other = TestPki.Create();
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions
        {
            SignerEku = TestPki.Eku,
            SelfCheckPolicy = TestKeys.Policy(other),
        });

        var ex = Assert.Throws<InvalidOperationException>(() => generator.GenerateBinary(Basic()));
        Assert.StartsWith("self-check-failed:ChainUntrusted:", ex.Message);
    }

    [Fact]
    public void Constructor_refuses_bad_arguments()
    {
        using var pki = TestPki.Create();
        using var signer = NewSigner(pki);
        var good = new LicenseKeyGeneratorOptions { SignerEku = TestPki.Eku };

        Assert.Throws<ArgumentNullException>(() => new LicenseKeyGenerator(null!, good));
        Assert.Throws<ArgumentNullException>(() => new LicenseKeyGenerator(signer, null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions { SignerEku = TestPki.Eku, SignerMode = (SignerMode)9 }));
        foreach (var bad in new[] { "", "1", "3.1", "1..2", "1.02", "1.a", "1.2.", ".1.2" })
        {
            var ex = Assert.Throws<ArgumentException>(() => new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions { SignerEku = bad }));
            Assert.Equal("bad-oid", Code(ex));
        }
    }

    [Fact]
    public void Generate_and_normalize_refuse_null_data()
    {
        using var pki = TestPki.Create();
        using var signer = NewSigner(pki);
        var generator = new LicenseKeyGenerator(signer, Options(pki));
        Assert.Throws<ArgumentNullException>(() => generator.Normalize(null!));
        Assert.Throws<ArgumentNullException>(() => generator.GenerateBinary(null!));
    }

    [Fact]
    public void Allied_bits_profile_keys_have_the_expected_size()
    {
        using var pki = TestPki.Create(); // P-384 root, P-256 signer, no intermediates
        using var signer = CertificateLicenseSigner.FromCertificate(pki.Signer);
        var generator = new LicenseKeyGenerator(signer, Options(pki));
        var data = Basic(new string('A', 24)) with
        {
            Features = ulong.MaxValue,
            ExpirationDate = Today.AddYears(1),
            CooldownDays = 3650,
            UpdateEligibilityEndDate = Today.AddYears(1),
            EligibleReleaseDateLimit = Today.AddYears(1),
            MinimumMajorVersion = 1,
            MajorVersionLimit = 9,
            OrderInformation = "Order 2027-0815",
        };

        var binary = generator.GenerateBinary(data);
        var text = generator.Generate(data);

        Assert.InRange(binary.Length, 600, 700);
        Assert.InRange(text.Length, 960, 1120);
        Assert.StartsWith("ABKEYS01", text, StringComparison.Ordinal);
    }
}
