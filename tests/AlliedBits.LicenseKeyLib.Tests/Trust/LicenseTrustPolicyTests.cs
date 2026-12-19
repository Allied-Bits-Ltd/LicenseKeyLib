// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AlliedBits.LicenseKeyLib.Tests.Support;

namespace AlliedBits.LicenseKeyLib.Tests.Trust;

public sealed class LicenseTrustPolicyTests
{
    private static LicenseTrustPolicyBuilder Valid(TestPki pki) =>
        new LicenseTrustPolicyBuilder().AddRoot(pki.Root).RequireSignerEku(TestPki.Eku);

    private static X509Certificate2 NonCaSelfSigned()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Not A CA", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var full = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        return X509CertificateLoader.LoadCertificate(full.RawData);
    }

    [Fact]
    public void Build_without_root_throws_no_root()
    {
        var ex = Assert.Throws<InvalidOperationException>(() => new LicenseTrustPolicyBuilder().RequireSignerEku(TestPki.Eku).Build());
        Assert.Equal("no-root", ex.Message);
    }

    [Fact]
    public void Build_without_eku_throws_no_signer_eku()
    {
        using var pki = TestPki.Create();
        var ex = Assert.Throws<InvalidOperationException>(() => new LicenseTrustPolicyBuilder().AddRoot(pki.Root).Build());
        Assert.Equal("no-signer-eku", ex.Message);
    }

    [Fact]
    public void Non_ca_root_is_refused()
    {
        using var cert = NonCaSelfSigned();
        var ex = Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRoot(cert));
        Assert.Contains("root-not-ca", ex.Message);
    }

    [Fact]
    public void Non_self_issued_root_is_refused()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        var ex = Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRoot(pki.Intermediates[0]));
        Assert.Contains("root-not-self-signed", ex.Message);
    }

    [Fact]
    public void Garbage_root_is_refused()
    {
        var ex = Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRoot(new byte[] { 1, 2, 3 }));
        Assert.Contains("bad-certificate", ex.Message);
        ex = Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRootPem("no certificate here"));
        Assert.Contains("bad-certificate", ex.Message);
    }

    [Fact]
    public void Root_can_be_added_as_der_certificate_and_pem_and_duplicates_collapse()
    {
        using var pki = TestPki.Create();
        var pem = pki.Root.ExportCertificatePem();
        var policy = new LicenseTrustPolicyBuilder()
            .AddRoot(pki.Root)
            .AddRoot(pki.Root.RawData)
            .AddRootPem("text before\n" + pem + "\n" + pem)
            .RequireSignerEku(TestPki.Eku)
            .Build();
        Assert.Single(policy.Roots);
        Assert.True(policy.Roots[0].Span.SequenceEqual(pki.Root.RawData));
    }

    [Theory]
    [InlineData("\uFEFF")]
    [InlineData("\uFEFF\r\n")]
    [InlineData("  \t")]
    [InlineData("\r\n\r\n  ")]
    [InlineData("\uFEFF  \n")]
    public void Root_pem_with_a_byte_order_mark_or_leading_whitespace_is_accepted(string prefix)
    {
        using var pki = TestPki.Create();
        var policy = new LicenseTrustPolicyBuilder()
            .AddRootPem(prefix + pki.Root.ExportCertificatePem())
            .RequireSignerEku(TestPki.Eku)
            .Build();
        Assert.Single(policy.Roots);
        Assert.True(policy.Roots[0].Span.SequenceEqual(pki.Root.RawData));
    }

    [Theory]
    [InlineData("label")]
    [InlineData("base64")]
    public void Byte_order_mark_inside_a_pem_block_is_refused(string where)
    {
        using var pki = TestPki.Create();
        var pem = pki.Root.ExportCertificatePem();
        var damaged = where == "label"
            ? pem.Replace("BEGIN CERTIFICATE", "BEGIN CERTI\uFEFFFICATE", StringComparison.Ordinal)
            : pem.Insert(pem.IndexOf('\n', StringComparison.Ordinal) + 10, "\uFEFF");
        var ex = Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRootPem(damaged));
        Assert.StartsWith("bad-certificate", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Concatenated_root_pem_files_with_byte_order_marks_are_accepted()
    {
        using var first = TestPki.Create();
        using var second = TestPki.Create();
        var policy = new LicenseTrustPolicyBuilder()
            .AddRootPem("\uFEFF" + first.Root.ExportCertificatePem() + "\n\uFEFF" + second.Root.ExportCertificatePem())
            .RequireSignerEku(TestPki.Eku)
            .Build();
        Assert.Equal(2, policy.Roots.Count);
    }

    [Fact]
    public void Root_pem_decoded_with_its_byte_order_mark_is_accepted()
    {
        // What Encoding.UTF8.GetString makes of a file saved as "UTF-8 with BOM".
        using var pki = TestPki.Create();
        var bytes = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(System.Text.Encoding.ASCII.GetBytes(pki.Root.ExportCertificatePem())).ToArray();
        var text = System.Text.Encoding.UTF8.GetString(bytes);
        Assert.Equal('\uFEFF', text[0]);
        var policy = new LicenseTrustPolicyBuilder().AddRootPem(text).RequireSignerEku(TestPki.Eku).Build();
        Assert.True(policy.Roots[0].Span.SequenceEqual(pki.Root.RawData));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Root_with_two_basic_constraints_is_refused(bool caFirst)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest("CN=Root With Two Basic Constraints", key, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        var ca = new X509BasicConstraintsExtension(true, false, 0, true);
        var notCa = new X509BasicConstraintsExtension(false, false, 0, true);
        CertificateSurgery.AddDuplicate(request, caFirst ? ca : notCa, caFirst ? notCa : ca);
        using var selfSigned = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        using var publicPart = X509CertificateLoader.LoadCertificate(selfSigned.RawData);
        using var root = CertificateSurgery.Finish(publicPart, ca.Oid!.Value!, key, HashAlgorithmName.SHA384);

        Assert.Contains("duplicate-extension", Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRoot(root)).Message);
        Assert.Contains("duplicate-extension", Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRoot(root.RawData)).Message);
        Assert.Contains("duplicate-extension", Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRootPem(root.ExportCertificatePem())).Message);
    }

    [Fact]
    public void Pem_bytes_passed_as_der_are_refused()
    {
        using var pki = TestPki.Create();
        var pemBytes = System.Text.Encoding.ASCII.GetBytes(pki.Root.ExportCertificatePem());
        var ex = Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRoot(pemBytes));
        Assert.Contains("bad-certificate", ex.Message);
    }

    [Fact]
    public void Der_with_trailing_bytes_is_refused()
    {
        using var pki = TestPki.Create();
        byte[] der = [.. pki.Root.RawData, 0x00];
        var ex = Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRoot(der));
        Assert.Contains("bad-certificate", ex.Message);
    }

    [Fact]
    public void Pem_block_whose_base64_carries_trailing_bytes_is_refused()
    {
        using var pki = TestPki.Create();
        var pem = new string(PemEncoding.Write("CERTIFICATE", [.. pki.Root.RawData, 0x00, 0x01]));
        var ex = Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRootPem(pem));
        Assert.Contains("bad-certificate", ex.Message);
    }

    [Fact]
    public void Plain_der_and_normal_pem_are_accepted_and_match_the_certificate()
    {
        using var pki = TestPki.Create();
        var fromDer = new LicenseTrustPolicyBuilder().AddRoot(pki.Root.RawData).RequireSignerEku(TestPki.Eku).Build();
        var fromPem = new LicenseTrustPolicyBuilder().AddRootPem(pki.Root.ExportCertificatePem()).RequireSignerEku(TestPki.Eku).Build();
        Assert.True(fromDer.Roots[0].Span.SequenceEqual(pki.Root.RawData));
        Assert.True(fromPem.Roots[0].Span.SequenceEqual(pki.Root.RawData));
    }

    [Theory]
    [InlineData("2.5.29.37")]
    [InlineData("0.0")]
    [InlineData("2.25.188026023633945711327794298033842712523")]
    public void Good_oids_are_accepted(string oid)
    {
        using var pki = TestPki.Create();
        Assert.Equal(oid, Valid(pki).RequireSignerEku(oid).Build().SignerEku);
    }

    [Theory]
    [InlineData("")]
    [InlineData("1")]
    [InlineData("3.1")]
    [InlineData("1..2")]
    [InlineData("1.2.")]
    [InlineData("1.02")]
    [InlineData("1.a")]
    [InlineData("1.2 .3")]
    public void Bad_oids_are_refused(string oid)
    {
        var ex = Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().RequireSignerEku(oid));
        Assert.Contains("bad-oid", ex.Message);
    }

    [Fact]
    public void Default_suites_are_one_to_five()
    {
        using var pki = TestPki.Create();
        var policy = Valid(pki).Build();
        Assert.Equal(
            [SignatureSuite.EcdsaP256Sha256, SignatureSuite.EcdsaP384Sha384, SignatureSuite.EcdsaP521Sha512, SignatureSuite.RsaPssSha256, SignatureSuite.RsaPssSha384],
            policy.AllowedSuites.OrderBy(s => s));
    }

    [Fact]
    public void AllowSuites_replaces_the_default_and_can_allow_suite_six()
    {
        using var pki = TestPki.Create();
        var policy = Valid(pki).AllowSuites(SignatureSuite.RsaPkcs1Sha256).Build();
        Assert.Equal([SignatureSuite.RsaPkcs1Sha256], policy.AllowedSuites);
    }

    [Fact]
    public void AllowSuites_refuses_empty_and_undefined()
    {
        var builder = new LicenseTrustPolicyBuilder();
        Assert.Contains("no-suites", Assert.Throws<ArgumentException>(() => builder.AllowSuites()).Message);
        Assert.Contains("unknown-suite", Assert.Throws<ArgumentException>(() => builder.AllowSuites((SignatureSuite)9)).Message);
    }

    [Fact]
    public void Mutating_the_builder_after_build_does_not_change_the_policy()
    {
        using var pki = TestPki.Create();
        using var other = TestPki.Create();
        var builder = Valid(pki).Revoke(5).Distrust(new byte[32]);
        var policy = builder.Build();
        builder.AddRoot(other.Root).RequireSignerEku("1.2.3").AllowSuites(SignatureSuite.RsaPkcs1Sha256).Revoke(6).Distrust(new byte[32], new DateOnly(2030, 1, 1));
        Assert.Single(policy.Roots);
        Assert.Equal(TestPki.Eku, policy.SignerEku);
        Assert.Equal(5, policy.AllowedSuites.Count);
        Assert.Equal([5UL], policy.RevokedLicenseIds);
        Assert.Single(policy.Distrusted);
        Assert.Equal(2, builder.Build().Roots.Count);
    }

    [Fact]
    public void Distrust_and_revoke_validate_their_arguments()
    {
        var builder = new LicenseTrustPolicyBuilder();
        Assert.Contains("spki-hash-length", Assert.Throws<ArgumentException>(() => builder.Distrust(new byte[31])).Message);
        Assert.Contains("out-of-range:license-id", Assert.Throws<ArgumentException>(() => builder.Distrust(new byte[32], null, [0UL])).Message);
        Assert.Contains("out-of-range:license-id", Assert.Throws<ArgumentException>(() => builder.Revoke(1, 0)).Message);
    }

    [Fact]
    public void Distrust_hash_is_copied()
    {
        using var pki = TestPki.Create();
        var hash = new byte[32];
        hash[0] = 7;
        var policy = Valid(pki).Distrust(hash).Build();
        hash[0] = 8;
        Assert.Equal(7, policy.Distrusted[0].SpkiSha256.Span[0]);
    }

    [Fact]
    public void Refuses_truth_table()
    {
        using var pki = TestPki.Create();
        var all = Valid(pki).Distrust(new byte[32]).Build().Distrusted[0];
        Assert.True(all.Refuses(new DateOnly(2000, 1, 1), 1));
        Assert.True(all.Refuses(new DateOnly(2999, 1, 1), 1));

        var cut = Valid(pki).Distrust(new byte[32], new DateOnly(2028, 1, 1), [7UL]).Build().Distrusted[0];
        Assert.True(cut.Refuses(new DateOnly(2028, 1, 1), 1));
        Assert.True(cut.Refuses(new DateOnly(2029, 1, 1), 1));
        Assert.False(cut.Refuses(new DateOnly(2027, 12, 31), 1));
        Assert.False(cut.Refuses(new DateOnly(2029, 1, 1), 7));
        Assert.Contains(7UL, cut.AllowedLicenseIds);
        Assert.Equal(new DateOnly(2028, 1, 1), cut.CutoffDate);

        var allowListedNoCutoff = Valid(pki).Distrust(new byte[32], null, [7UL]).Build().Distrusted[0];
        Assert.False(allowListedNoCutoff.Refuses(new DateOnly(2029, 1, 1), 7));
        Assert.True(allowListedNoCutoff.Refuses(new DateOnly(2029, 1, 1), 8));
    }

    [Fact]
    public void ComputeSpkiSha256_matches_export_and_independent_extraction()
    {
        using var pki = TestPki.Create();
        var expected = SHA256.HashData(pki.Signer.PublicKey.ExportSubjectPublicKeyInfo());
        var actual = LicenseTrustPolicy.ComputeSpkiSha256(pki.Signer);
        Assert.Equal(expected, actual);
        Assert.Equal(SHA256.HashData(Spki.Of(pki.Signer.RawData)), actual);
    }

    [Fact]
    public void FindReferencedSigners_returns_every_entry_with_the_prefix()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        using var other = TestPki.Create();
        var policy = Valid(pki)
            .AddReferencedSigner(pki.Signer, pki.Intermediates[0])
            .AddReferencedSigner(pki.Signer)
            .AddReferencedSigner(other.Signer)
            .Build();
        var hash = LicenseTrustPolicy.ComputeSpkiSha256(pki.Signer);

        var found = policy.FindReferencedSigners(hash.AsSpan(0, 8));
        Assert.Equal(2, found.Count);
        Assert.All(found, f => Assert.True(f.SignerDer.Span.SequenceEqual(pki.Signer.RawData)));
        Assert.Single(found[0].CaDers);
        Assert.True(found[0].CaDers[0].Span.SequenceEqual(pki.Intermediates[0].RawData));
        Assert.Empty(found[1].CaDers);

        Assert.Empty(policy.FindReferencedSigners(new byte[8]));
        Assert.Single(policy.FindReferencedSigners(LicenseTrustPolicy.ComputeSpkiSha256(other.Signer).AsSpan(0, 8)));
    }

    [Fact]
    public void Self_signed_referenced_signer_is_refused()
    {
        using var cert = NonCaSelfSigned();
        var ex = Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddReferencedSigner(cert));
        Assert.Contains("self-signed-in-key", ex.Message);
    }

    [Fact]
    public void Built_policy_is_safe_to_read_concurrently()
    {
        using var pki = TestPki.Create();
        var policy = Valid(pki).AddReferencedSigner(pki.Signer).Revoke(3).Build();
        var hash = LicenseTrustPolicy.ComputeSpkiSha256(pki.Signer);
        Parallel.For(0, 50, _ => Assert.Single(policy.FindReferencedSigners(hash.AsSpan(0, 8))));
    }
}
