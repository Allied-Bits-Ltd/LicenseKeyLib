// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography.X509Certificates;
using AlliedBits.LicenseKeyLib.Generation;
using AlliedBits.LicenseKeyLib.Tests.Support;

namespace AlliedBits.LicenseKeyLib.Tests.Generation;

public class LicenseKeyGeneratorValidateTests
{
    private static DateOnly Today => DateOnly.FromDateTime(DateTime.UtcNow);

    // One table for both entry points: GenerateBinary must throw the code, Validate must report exactly that code.
    private static readonly Dictionary<string, (Func<Scenario> Setup, Type Exception, string Code)> Refusals = new()
    {
        ["empty-order"] = (() => Scenario.Create(Basic() with { OrderInformation = string.Empty }), typeof(ArgumentException), "bad-text:order-information:empty"),
        ["ill-formed-name"] = (() => Scenario.Create(Basic("Bad\uD800name")), typeof(ArgumentException), "bad-text:licensee-name:invalid-utf16"),
        ["seats"] = (() => Scenario.Create(Basic() with { Seats = -2 }), typeof(ArgumentException), "out-of-range:seats"),
        ["custom-data"] = (() => Scenario.Create(Basic() with { CustomData = new byte[1025] }), typeof(ArgumentException), "out-of-range:custom-data"),
        ["expiration-before-issue"] = (() => Scenario.Create(Basic() with { ExpirationDate = Today.AddDays(-1) }), typeof(ArgumentException), "expiration-before-issue"),
        ["no-normalization-name"] = (() => Scenario.Create(Basic("M\u00FCller"), canNormalize: false), typeof(ArgumentException), "normalization-unavailable"),
        ["no-normalization-order"] = (() => Scenario.Create(Basic() with { OrderInformation = "Caf\u00E9" }, canNormalize: false), typeof(ArgumentException), "normalization-unavailable"),
        ["no-eku"] = (() => Scenario.Create(Basic(), new TestPkiOptions(SignerEku: false)), typeof(InvalidOperationException), "signer-missing-eku"),
        ["other-eku"] = (() => Scenario.Create(Basic(), eku: "1.3.6.1.5.5.7.3.3"), typeof(InvalidOperationException), "signer-missing-eku"),
        ["after-not-after"] = (() => Scenario.Create(Basic() with { IssueDate = Today.AddDays(12) }, new TestPkiOptions(SignerNotAfter: DateTimeOffset.UtcNow.AddDays(10))), typeof(InvalidOperationException), "signer-not-valid-at-issue-date"),
        ["before-not-before"] = (() => Scenario.Create(Basic() with { IssueDate = Today.AddDays(-12) }, new TestPkiOptions(SignerNotBefore: DateTimeOffset.UtcNow.AddDays(-10))), typeof(InvalidOperationException), "signer-not-valid-at-issue-date"),
        ["key-mismatch"] = (() => Scenario.Create(Basic(), suite: SignatureSuite.EcdsaP384Sha384), typeof(ArgumentException), "key-mismatch"),
        ["certificate-count"] = (() => Scenario.Create(Basic(), new TestPkiOptions(Intermediates: 3)), typeof(ArgumentException), "certificate-count"),
    };

    public static TheoryData<string> RefusalNames() => [.. Refusals.Keys];

    // ArgumentException appends " (Parameter ...)" to the detail code; DetailCodes removes it for any culture.
    private static string Code(Exception ex) => DetailCodes.Of(ex);

    private static LicenseData Basic(string name = "ACME Ltd.") => new()
    {
        ProductId = 7,
        LicenseTypeId = 2,
        LicenseId = 1001,
        IssueDate = Today,
        Seats = 3,
        LicenseeName = name,
    };

    [Theory]
    [MemberData(nameof(RefusalNames))]
    public void GenerateBinary_throws_the_refusal_code(string name)
    {
        var (setup, type, code) = Refusals[name];
        using var scenario = setup();

        var ex = Assert.Throws(type, () => scenario.Generator.GenerateBinary(scenario.Data));
        Assert.Equal(code, Code(ex));
        Assert.Equal(0, scenario.Signer.SignCalls);
    }

    [Theory]
    [MemberData(nameof(RefusalNames))]
    public void Validate_reports_the_same_code_without_signing(string name)
    {
        var (setup, _, code) = Refusals[name];
        using var scenario = setup();

        var result = scenario.Generator.Validate(scenario.Data);

        Assert.False(result.IsValid);
        Assert.Equal([code], result.Errors);
        Assert.Equal(0, scenario.Signer.SignCalls);
    }

    [Fact]
    public void Validate_accepts_valid_data_without_signing()
    {
        using var scenario = Scenario.Create(Basic("Mu\u0308ller") with { OrderInformation = "Order 1", CustomData = new byte[] { 1 } });

        var result = scenario.Generator.Validate(scenario.Data);

        Assert.True(result.IsValid);
        Assert.Empty(result.Errors);
        Assert.Equal(0, scenario.Signer.SignCalls);
    }

    [Fact]
    public void Validate_does_not_run_the_self_check()
    {
        // The self-check policy pins another root, so GenerateBinary fails after signing; Validate has nothing to check.
        using var scenario = Scenario.Create(Basic(), selfCheckWithOtherRoot: true);

        Assert.True(scenario.Generator.Validate(scenario.Data).IsValid);
        var ex = Assert.Throws<InvalidOperationException>(() => scenario.Generator.GenerateBinary(scenario.Data));
        Assert.StartsWith("self-check-failed:ChainUntrusted:", ex.Message);
    }

    [Fact]
    public void Validate_reports_every_failing_stage_in_order()
    {
        var notAfter = DateTimeOffset.UtcNow.AddDays(10);
        using var scenario = Scenario.Create(
            Basic() with { IssueDate = Today.AddDays(12), Seats = -2 },
            new TestPkiOptions(SignerEku: false, SignerNotAfter: notAfter));

        var result = scenario.Generator.Validate(scenario.Data);

        Assert.False(result.IsValid);
        Assert.Equal(["signer-missing-eku", "signer-not-valid-at-issue-date", "out-of-range:seats"], result.Errors);
        Assert.Equal(0, scenario.Signer.SignCalls);

        // GenerateBinary still stops at the first failure.
        var ex = Assert.Throws<InvalidOperationException>(() => scenario.Generator.GenerateBinary(scenario.Data));
        Assert.Equal("signer-missing-eku", ex.Message);
    }

    [Fact]
    public void Validate_reports_each_text_that_cannot_be_normalized_and_skips_the_data_rules()
    {
        // Without normalization the data rules would only report not-nfc or similar for the same texts, so they are skipped.
        using var scenario = Scenario.Create(
            Basic("Mu\u0308ller") with { OrderInformation = "Caf\u00E9", Seats = -2 },
            new TestPkiOptions(SignerEku: false),
            canNormalize: false);

        var result = scenario.Generator.Validate(scenario.Data);

        Assert.Equal(["normalization-unavailable", "normalization-unavailable", "signer-missing-eku"], result.Errors);
    }

    [Fact]
    public void Validate_returns_an_immutable_list()
    {
        using var scenario = Scenario.Create(Basic() with { Seats = -2 });

        var errors = scenario.Generator.Validate(scenario.Data).Errors;

        Assert.False(errors is List<string>);
        Assert.Throws<NotSupportedException>(() => ((IList<string>)errors).Add("x"));
    }

    [Fact]
    public void Validate_refuses_null_data()
    {
        using var scenario = Scenario.Create(Basic());
        var ex = Assert.Throws<ArgumentNullException>(() => scenario.Generator.Validate(null!));
        Assert.Equal("data", ex.ParamName);
    }

    [Fact]
    public void GenerateBinary_keeps_the_parameter_names_of_its_refusals()
    {
        using (var normalization = Scenario.Create(Basic("M\u00FCller"), canNormalize: false))
        {
            Assert.Equal("text", Assert.Throws<ArgumentException>(() => normalization.Generator.GenerateBinary(normalization.Data)).ParamName);
        }

        using (var rules = Scenario.Create(Basic() with { Seats = -2 }))
        {
            Assert.Equal("data", Assert.Throws<ArgumentException>(() => rules.Generator.GenerateBinary(rules.Data)).ParamName);
        }

        using var nullData = Scenario.Create(Basic());
        Assert.Equal("data", Assert.Throws<ArgumentNullException>(() => nullData.Generator.GenerateBinary(null!)).ParamName);
    }

    [Theory]
    [InlineData("certificate")]
    [InlineData("suite")]
    [InlineData("ca-certificates")]
    public void Validate_lets_a_failing_signer_getter_propagate_like_GenerateBinary(string getter)
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        using var inner = CertificateLicenseSigner.FromCertificate(pki.Signer, pki.Intermediates);
        var signer = new ThrowingSigner(inner, getter);
        var generator = new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions { SignerEku = TestPki.Eku }, canNormalize: true);

        var fromGenerate = Assert.Throws<ArgumentException>(() => generator.GenerateBinary(Basic()));
        var fromValidate = Assert.Throws<ArgumentException>(() => generator.Validate(Basic()));

        Assert.Equal(ThrowingSigner.Message, fromGenerate.Message);
        Assert.Equal(ThrowingSigner.Message, fromValidate.Message);
    }

    private sealed class ThrowingSigner(CertificateLicenseSigner inner, string getter) : ILicenseSigner
    {
        // A provider message that must never be reported as a detail code (it could carry a path).
        public const string Message = "C:\\secret\\path.pfx failed";

        public X509Certificate2 Certificate => getter == "certificate" ? throw new ArgumentException(Message) : inner.Certificate;

        public IReadOnlyList<X509Certificate2> CaCertificates => getter == "ca-certificates" ? throw new ArgumentException(Message) : inner.CaCertificates;

        public SignatureSuite Suite => getter == "suite" ? throw new ArgumentException(Message) : inner.Suite;

        public byte[] Sign(ReadOnlySpan<byte> data) => inner.Sign(data);
    }

    private sealed class Scenario : IDisposable
    {
        private readonly TestPki _pki;
        private readonly TestPki? _otherPki;

        private Scenario(TestPki pki, TestPki? otherPki, CountingSigner signer, LicenseKeyGenerator generator, LicenseData data)
        {
            _pki = pki;
            _otherPki = otherPki;
            Signer = signer;
            Generator = generator;
            Data = data;
        }

        public CountingSigner Signer { get; }

        public LicenseKeyGenerator Generator { get; }

        public LicenseData Data { get; }

        public static Scenario Create(
            LicenseData data,
            TestPkiOptions? pkiOptions = null,
            bool canNormalize = true,
            string eku = TestPki.Eku,
            SignatureSuite? suite = null,
            bool selfCheckWithOtherRoot = false)
        {
            var pki = TestPki.Create(pkiOptions ?? new TestPkiOptions());
            var other = selfCheckWithOtherRoot ? TestPki.Create() : null;
            var signer = new CountingSigner(CertificateLicenseSigner.FromCertificate(pki.Signer, pki.Intermediates), suite);
            var options = new LicenseKeyGeneratorOptions
            {
                SignerEku = eku,
                SelfCheckPolicy = other is null
                    ? TestKeys.Policy(pki, b => b.AddReferencedSigner(pki.Signer, [.. pki.Intermediates]))
                    : TestKeys.Policy(other),
            };
            return new Scenario(pki, other, signer, new LicenseKeyGenerator(signer, options, canNormalize), data);
        }

        public void Dispose()
        {
            Signer.Dispose();
            _otherPki?.Dispose();
            _pki.Dispose();
        }
    }

    private sealed class CountingSigner(CertificateLicenseSigner inner, SignatureSuite? suite) : ILicenseSigner, IDisposable
    {
        public int SignCalls { get; private set; }

        public X509Certificate2 Certificate => inner.Certificate;

        public IReadOnlyList<X509Certificate2> CaCertificates => inner.CaCertificates;

        public SignatureSuite Suite => suite ?? inner.Suite;

        public byte[] Sign(ReadOnlySpan<byte> data)
        {
            SignCalls++;
            return inner.Sign(data);
        }

        public void Dispose() => inner.Dispose();
    }
}
