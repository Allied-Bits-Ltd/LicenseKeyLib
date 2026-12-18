// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AlliedBits.LicenseKeyLib.Tests.Support;

namespace AlliedBits.LicenseKeyLib.Tests.Trust;

public sealed class ChainValidatorTests
{
    private const string CodeSigningEku = "1.3.6.1.5.5.7.3.3";
    private const string AnyEku = "2.5.29.37.0";

    private static DateOnly Today => DateOnly.FromDateTime(DateTime.UtcNow);

    private static LicenseTrustPolicy Policy(params X509Certificate2[] roots)
    {
        var builder = new LicenseTrustPolicyBuilder().RequireSignerEku(TestPki.Eku);
        foreach (var root in roots)
        {
            builder.AddRoot(root);
        }

        return builder.Build();
    }

    private static CodecError? Validate(
        X509Certificate2 signer,
        IReadOnlyList<X509Certificate2> extra,
        LicenseTrustPolicy policy,
        DateOnly issueDate,
        Action<ChainResult>? inspect = null)
    {
        var ok = ChainValidator.TryValidate(signer, extra, policy, issueDate, out var result, out var error);
        try
        {
            if (!ok)
            {
                Assert.Empty(result.Chain);
                Assert.Null(result.Root);
                return error;
            }

            inspect?.Invoke(result);
            return null;
        }
        finally
        {
            foreach (var cert in result.Chain)
            {
                cert.Dispose();
            }
        }
    }

    private static CodecError? Validate(TestPki pki, LicenseTrustPolicy? policy = null, DateOnly? issueDate = null, Action<ChainResult>? inspect = null) =>
        Validate(pki.Signer, pki.Intermediates, policy ?? Policy(pki.Root), issueDate ?? Today, inspect);

    private static void AssertRefused(CodecError? error, LicenseValidationStatus status, string detail)
    {
        Assert.NotNull(error);
        Assert.Equal(status, error.Value.Status);
        Assert.Equal(detail, error.Value.Detail);
    }

    [Fact]
    public void Signer_directly_under_the_root_is_accepted_and_the_chain_runs_signer_to_root()
    {
        using var pki = TestPki.Create();
        var error = Validate(pki, inspect: result =>
        {
            Assert.Equal(2, result.Chain.Count);
            Assert.True(result.Chain[0].RawData.AsSpan().SequenceEqual(pki.Signer.RawData));
            Assert.NotNull(result.Root);
            Assert.True(result.Root.RawData.AsSpan().SequenceEqual(pki.Root.RawData));
            Assert.Same(result.Chain[^1], result.Root);
            Assert.False(result.Chain[0].HasPrivateKey);
        });
        Assert.Null(error);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public void Chains_with_intermediates_are_accepted(int intermediates)
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: intermediates));
        var error = Validate(pki, inspect: result =>
        {
            Assert.Equal(intermediates + 2, result.Chain.Count);
            for (var i = 0; i < intermediates; i++)
            {
                Assert.True(result.Chain[i + 1].RawData.AsSpan().SequenceEqual(pki.Intermediates[i].RawData));
            }

            Assert.True(result.Root!.RawData.AsSpan().SequenceEqual(pki.Root.RawData));
        });
        Assert.Null(error);
    }

    [Fact]
    public void Five_certificates_are_too_long()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 3));
        AssertRefused(Validate(pki), LicenseValidationStatus.ChainUntrusted, "chain-too-long");
    }

    [Fact]
    public void Missing_intermediate_is_no_chain()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        AssertRefused(Validate(pki.Signer, [], Policy(pki.Root), Today), LicenseValidationStatus.ChainUntrusted, "no-chain");
    }

    [Fact]
    public void Signer_under_another_root_is_refused()
    {
        using var pinned = TestPki.Create();
        using var other = TestPki.Create();
        var error = Validate(other.Signer, [], Policy(pinned.Root), Today);
        Assert.NotNull(error);
        Assert.Equal(LicenseValidationStatus.ChainUntrusted, error.Value.Status);
        Assert.True(error.Value.Detail is "root-not-pinned" or "no-chain", error.Value.Detail);
    }

    [Fact]
    public void Unpinned_root_passed_as_an_extra_certificate_does_not_create_trust()
    {
        using var pinned = TestPki.Create();
        using var other = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        AssertRefused(
            Validate(other.Signer, [.. other.Intermediates, other.Root], Policy(pinned.Root), Today),
            LicenseValidationStatus.ChainUntrusted,
            "root-not-pinned");
    }

    [Fact]
    public void Two_pinned_roots_accept_a_key_signed_under_the_second()
    {
        using var first = TestPki.Create();
        using var second = TestPki.Create();
        var error = Validate(second, Policy(first.Root, second.Root), inspect: result =>
            Assert.True(result.Root!.RawData.AsSpan().SequenceEqual(second.Root.RawData)));
        Assert.Null(error);
    }

    [Fact]
    public void Signer_without_eku_is_not_authorized()
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerEku: false));
        AssertRefused(Validate(pki), LicenseValidationStatus.SignerNotAuthorized, "missing-eku");
    }

    [Fact]
    public void Signer_with_only_another_eku_is_not_authorized()
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerEku: false, OtherEku: CodeSigningEku));
        AssertRefused(Validate(pki), LicenseValidationStatus.SignerNotAuthorized, "missing-eku");
    }

    [Fact]
    public void Signer_with_only_any_extended_key_usage_is_not_authorized()
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerEku: false, OtherEku: AnyEku));
        AssertRefused(Validate(pki), LicenseValidationStatus.SignerNotAuthorized, "missing-eku");
    }

    [Fact]
    public void Signer_with_the_licence_eku_and_another_is_accepted()
    {
        using var pki = TestPki.Create(new TestPkiOptions(OtherEku: CodeSigningEku));
        Assert.Null(Validate(pki));
    }

    [Fact]
    public void Signer_that_is_a_ca_is_not_authorized()
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerIsCa: true));
        AssertRefused(Validate(pki), LicenseValidationStatus.SignerNotAuthorized, "signer-is-ca");
    }

    [Fact]
    public void Signer_key_usage_without_digital_signature_is_not_authorized()
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerKeyUsageDigitalSignature: false));
        AssertRefused(Validate(pki), LicenseValidationStatus.SignerNotAuthorized, "key-usage");
    }

    [Fact]
    public void Intermediate_without_ca_constraints_is_not_authorized()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1, IntermediateHasCaConstraints: false));
        AssertRefused(Validate(pki), LicenseValidationStatus.SignerNotAuthorized, "ca-constraints");
    }

    [Fact]
    public void Intermediate_whose_eku_excludes_the_licence_eku_is_not_authorized()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1, IntermediateEku: CodeSigningEku));
        AssertRefused(Validate(pki), LicenseValidationStatus.SignerNotAuthorized, "ca-eku");
    }

    [Theory]
    [InlineData(AnyEku)]
    [InlineData(TestPki.Eku)]
    public void Intermediate_with_any_or_the_licence_eku_is_accepted(string eku)
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1, IntermediateEku: eku));
        Assert.Null(Validate(pki));
    }

    [Fact]
    public void Intermediate_below_a_root_with_path_length_zero_is_not_authorized()
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = Crafted.Root(rootKey, pathLength: 0, X509KeyUsageFlags.KeyCertSign, eku: null);
        using var intermediate = Crafted.Ca(intermediateKey, root, rootKey);
        using var signer = Crafted.Signer(signerKey, intermediate, intermediateKey);
        AssertRefused(Validate(signer, [intermediate], Policy(root), Today), LicenseValidationStatus.SignerNotAuthorized, "ca-constraints");
    }

    [Fact]
    public void Intermediate_key_usage_without_key_cert_sign_is_not_authorized()
    {
        AssertRefused(ValidateUnderCraftedIntermediate(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.CrlSign), LicenseValidationStatus.SignerNotAuthorized, "ca-key-usage");
    }

    [Fact]
    public void Intermediate_without_key_usage_is_not_authorized()
    {
        AssertRefused(ValidateUnderCraftedIntermediate(intermediateUsage: null), LicenseValidationStatus.SignerNotAuthorized, "ca-key-usage");
    }

    [Fact]
    public void Crafted_intermediate_with_key_cert_sign_is_accepted()
    {
        Assert.Null(ValidateUnderCraftedIntermediate(X509KeyUsageFlags.KeyCertSign));
    }

    private static CodecError? ValidateUnderCraftedIntermediate(X509KeyUsageFlags? intermediateUsage)
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = Crafted.Root(rootKey, pathLength: null, X509KeyUsageFlags.KeyCertSign, eku: null);
        using var intermediate = Crafted.Ca(intermediateKey, root, rootKey, intermediateUsage);
        using var signer = Crafted.Signer(signerKey, intermediate, intermediateKey);
        return Validate(signer, [intermediate], Policy(root), Today);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Signer_with_two_eku_extensions_is_refused_in_either_order(bool licenceEkuFirst)
    {
        var licence = new X509EnhancedKeyUsageExtension([new Oid(TestPki.Eku)], true);
        var other = new X509EnhancedKeyUsageExtension([new Oid(CodeSigningEku)], true);
        var error = ValidateSignerWithDuplicate(licenceEkuFirst ? licence : other, licenceEkuFirst ? other : licence);
        AssertRefused(error, LicenseValidationStatus.SignerNotAuthorized, "duplicate-extension");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Signer_with_two_basic_constraints_is_refused_in_either_order(bool notCaFirst)
    {
        var notCa = new X509BasicConstraintsExtension(false, false, 0, true);
        var ca = new X509BasicConstraintsExtension(true, false, 0, true);
        var error = ValidateSignerWithDuplicate(notCaFirst ? notCa : ca, notCaFirst ? ca : notCa);
        AssertRefused(error, LicenseValidationStatus.SignerNotAuthorized, "duplicate-extension");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Intermediate_with_two_basic_constraints_is_refused_in_either_order(bool caFirst)
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = Crafted.Root(rootKey, pathLength: null, X509KeyUsageFlags.KeyCertSign, eku: null);
        var ca = new X509BasicConstraintsExtension(true, false, 0, true);
        var notCa = new X509BasicConstraintsExtension(false, false, 0, true);
        var request = new CertificateRequest("CN=Crafted Intermediate", intermediateKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        CertificateSurgery.AddDuplicate(request, caFirst ? ca : notCa, caFirst ? notCa : ca);
        using var issued = Crafted.Issue(request, root, rootKey);
        using var intermediate = CertificateSurgery.Finish(issued, ca.Oid!.Value!, rootKey, HashAlgorithmName.SHA256);
        using var signer = Crafted.Signer(signerKey, intermediate, intermediateKey);
        AssertRefused(Validate(signer, [intermediate], Policy(root), Today), LicenseValidationStatus.SignerNotAuthorized, "duplicate-extension");
    }

    // A signer directly under a crafted root, with digitalSignature and the given extension twice; the licence EKU and
    // non-CA basic constraints are added when they are not the repeated extension.
    private static CodecError? ValidateSignerWithDuplicate(X509Extension first, X509Extension second)
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = Crafted.Root(rootKey, pathLength: null, X509KeyUsageFlags.KeyCertSign, eku: null);
        var request = new CertificateRequest("CN=Crafted Signer", signerKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        if (first is not X509BasicConstraintsExtension)
        {
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        }

        if (first is not X509EnhancedKeyUsageExtension)
        {
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(TestPki.Eku)], true));
        }

        CertificateSurgery.AddDuplicate(request, first, second);
        using var issued = Crafted.Issue(request, root, rootKey);
        using var signer = CertificateSurgery.Finish(issued, first.Oid!.Value!, rootKey, HashAlgorithmName.SHA256);
        return Validate(signer, [], Policy(root), Today);
    }

    [Fact]
    public void Pinned_test_root_used_as_the_signer_is_refused()
    {
        using var pki = TestPki.Create();
        var error = Validate(pki.Root, [], Policy(pki.Root), Today);
        Assert.NotNull(error);
        Assert.NotEqual(LicenseValidationStatus.Authentic, error.Value.Status);
    }

    [Fact]
    public void Pinned_root_with_the_licence_eku_and_digital_signature_used_as_the_signer_is_a_ca()
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var root = Crafted.Root(rootKey, pathLength: null, X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.DigitalSignature, TestPki.Eku);
        var error = Validate(root, [], Policy(root), Today);
        Assert.NotNull(error);
        Assert.True(
            error.Value is { Status: LicenseValidationStatus.SignerNotAuthorized, Detail: "signer-is-ca" }
                or { Status: LicenseValidationStatus.ChainUntrusted, Detail: "no-chain" },
            error.Value.ToString());
    }

    [Fact]
    public void Signer_expired_before_the_issue_date_is_untrusted()
    {
        var now = DateTimeOffset.UtcNow;
        using var pki = TestPki.Create(new TestPkiOptions(SignerNotBefore: now.AddDays(-200), SignerNotAfter: now.AddDays(-100)));
        AssertRefused(Validate(pki), LicenseValidationStatus.ChainUntrusted, "not-valid-at-issue-date");
    }

    [Fact]
    public void Signer_valid_only_around_the_issue_date_is_accepted_although_expired_today()
    {
        var now = DateTimeOffset.UtcNow;
        using var pki = TestPki.Create(new TestPkiOptions(SignerNotBefore: now.AddDays(-100), SignerNotAfter: now.AddDays(-99)));
        Assert.Null(Validate(pki, issueDate: DateOnly.FromDateTime(now.AddDays(-100).UtcDateTime)));
    }

    [Fact]
    public void Root_not_yet_valid_on_the_issue_date_is_untrusted()
    {
        // The test root's NotBefore is a year ago; the signer is valid from 400 days ago.
        var now = DateTimeOffset.UtcNow;
        using var pki = TestPki.Create(new TestPkiOptions(SignerNotBefore: now.AddDays(-400)));
        AssertRefused(
            Validate(pki, issueDate: DateOnly.FromDateTime(now.AddDays(-380).UtcDateTime)),
            LicenseValidationStatus.ChainUntrusted,
            "not-valid-at-issue-date");
    }

    [Fact]
    public void UtcDate_converts_local_time_to_the_utc_date()
    {
        var utc = new DateTime(2027, 1, 10, 23, 30, 0, DateTimeKind.Utc);
        var local = utc.ToLocalTime();
        Assert.Equal(new DateOnly(2027, 1, 10), CertificateDates.UtcDate(local));
        Assert.Equal(new DateOnly(2027, 1, 10), CertificateDates.UtcDate(DateTime.SpecifyKind(local, DateTimeKind.Unspecified)));
        Assert.Equal(new DateOnly(2027, 1, 10), CertificateDates.UtcDate(utc));
    }

    [Fact]
    public void Validity_allows_one_day_on_each_side_in_utc_dates()
    {
        using var pki = TestPki.Create(new TestPkiOptions(
            SignerNotBefore: new DateTimeOffset(2026, 6, 10, 0, 30, 0, TimeSpan.Zero),
            SignerNotAfter: new DateTimeOffset(2027, 1, 10, 23, 30, 0, TimeSpan.Zero)));
        Assert.True(CertificateDates.ValidOn(pki.Signer, new DateOnly(2027, 1, 11)));
        Assert.False(CertificateDates.ValidOn(pki.Signer, new DateOnly(2027, 1, 12)));
        Assert.True(CertificateDates.ValidOn(pki.Signer, new DateOnly(2026, 6, 9)));
        Assert.False(CertificateDates.ValidOn(pki.Signer, new DateOnly(2026, 6, 8)));

        Assert.Null(Validate(pki, issueDate: new DateOnly(2027, 1, 11)));
        AssertRefused(Validate(pki, issueDate: new DateOnly(2027, 1, 12)), LicenseValidationStatus.ChainUntrusted, "not-valid-at-issue-date");
    }

    [Fact]
    public void Caller_certificates_are_not_disposed()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        Assert.Null(Validate(pki));
        Assert.NotEmpty(pki.Signer.RawData);
        Assert.True(pki.Signer.HasPrivateKey);
        Assert.NotEmpty(pki.Intermediates[0].RawData);
        Assert.Null(Validate(pki));
    }

    // Certificates TestPki cannot produce.
    private static class Crafted
    {
        public static X509Certificate2 Root(ECDsa key, int? pathLength, X509KeyUsageFlags usage, string? eku)
        {
            var request = new CertificateRequest("CN=Crafted Root", key, HashAlgorithmName.SHA384);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, pathLength is not null, pathLength ?? 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, true));
            if (eku is not null)
            {
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(eku)], true));
            }

            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            using var full = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddYears(1));
            return X509CertificateLoader.LoadCertificate(full.RawData);
        }

        // usage: the key usage extension's flags, or null for no key usage extension.
        public static X509Certificate2 Ca(ECDsa key, X509Certificate2 issuer, ECDsa issuerKey, X509KeyUsageFlags? usage = X509KeyUsageFlags.KeyCertSign)
        {
            var request = new CertificateRequest("CN=Crafted Intermediate", key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            if (usage is not null)
            {
                request.CertificateExtensions.Add(new X509KeyUsageExtension(usage.Value, true));
            }

            return Issue(request, issuer, issuerKey);
        }

        public static X509Certificate2 Signer(ECDsa key, X509Certificate2 issuer, ECDsa issuerKey)
        {
            var request = new CertificateRequest("CN=Crafted Signer", key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(TestPki.Eku)], true));
            return Issue(request, issuer, issuerKey);
        }

        public static X509Certificate2 Issue(CertificateRequest request, X509Certificate2 issuer, ECDsa issuerKey)
        {
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
            var serial = RandomNumberGenerator.GetBytes(16);
            serial[0] = (byte)((serial[0] & 0x7F) | 0x01);
            using var full = request.Create(
                issuer.SubjectName,
                X509SignatureGenerator.CreateForECDsa(issuerKey),
                DateTimeOffset.UtcNow.AddDays(-5),
                DateTimeOffset.UtcNow.AddMonths(6),
                serial);
            return X509CertificateLoader.LoadCertificate(full.RawData);
        }
    }
}
