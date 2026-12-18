// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;
using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AlliedBits.LicenseKeyLib.Tests.Support;

namespace AlliedBits.LicenseKeyLib.Tests.Validation;

public sealed class LicenseKeyValidatorTests
{
    private const string LicenseeName = "ACME Ltd.";

    public static TheoryData<SignatureSuite> AllSuites() =>
    [
        SignatureSuite.EcdsaP256Sha256,
        SignatureSuite.EcdsaP384Sha384,
        SignatureSuite.EcdsaP521Sha512,
        SignatureSuite.RsaPssSha256,
        SignatureSuite.RsaPssSha384,
        SignatureSuite.RsaPkcs1Sha256,
    ];

    private static string Thumbprint(X509Certificate2 certificate) => Convert.ToHexString(SHA256.HashData(certificate.RawData));

    private static byte[] SpkiHash(X509Certificate2 certificate) => SHA256.HashData(Spki.Of(certificate.RawData));

    private static void AssertRefused(LicenseValidationResult result, LicenseValidationStatus status, string detail)
    {
        Assert.Equal(status, result.Status);
        Assert.Equal(detail, result.Detail);
        AssertFailureShape(result);
    }

    private static void AssertFailureShape(LicenseValidationResult result)
    {
        Assert.NotEqual(LicenseValidationStatus.Authentic, result.Status);
        Assert.False(result.IsAuthentic);
        Assert.Null(result.License);
        Assert.NotEmpty(result.Detail);
        var text = result.ToString();
        Assert.StartsWith(result.Status + " " + result.Detail, text, StringComparison.Ordinal);
        Assert.DoesNotContain(LicenseeName, text, StringComparison.Ordinal);
    }

    private static void AssertAuthentic(LicenseValidationResult result)
    {
        Assert.True(result.IsAuthentic, result.ToString());
        Assert.Equal(LicenseValidationStatus.Authentic, result.Status);
        Assert.Equal(string.Empty, result.Detail);
        Assert.NotNull(result.License);
    }

    // A refusal before the signature verified: no thumbprint and no licence ID.
    private static void AssertRefusedEarly(LicenseValidationResult result, LicenseValidationStatus status, string detail)
    {
        AssertRefused(result, status, detail);
        Assert.Null(result.SignerThumbprint);
        Assert.Null(result.LicenseId);
    }

    // An embedded-mode key built by hand: header, the given certificate entries, the sample body and a zero signature.
    private static byte[] EmbeddedKey(params byte[][] certificates)
    {
        var writer = new ArrayBufferWriter<byte>();
        writer.Write(FormatConstants.Magic);
        writer.Write([FormatConstants.Version1, (byte)SignerMode.Embedded, (byte)SignatureSuite.EcdsaP256Sha256, (byte)certificates.Length]);
        foreach (var certificate in certificates)
        {
            VarInt.Write(writer, (ulong)certificate.Length);
            writer.Write(certificate);
        }

        BodyCodec.Write(TestKeys.Sample(), writer);
        writer.Write(new byte[64]);
        return writer.WrittenSpan.ToArray();
    }

    // The base policy with its referenced signers replaced by entries whose SPKI hash is given, not computed.
    private static LicenseTrustPolicy Forged(LicenseTrustPolicy basePolicy, params (X509Certificate2 Signer, byte[] SpkiSha256)[] entries) =>
        new(
            [.. basePolicy.Roots],
            basePolicy.SignerEku,
            basePolicy.AllowedSuites.ToFrozenSet(),
            [.. entries.Select(e => new LicenseTrustPolicy.ReferencedSigner(e.Signer.RawData, e.SpkiSha256, []))],
            [.. basePolicy.Distrusted],
            basePolicy.RevokedLicenseIds.ToFrozenSet());

    [Fact]
    public void Authentic_key_exposes_data_and_signer()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        var data = TestKeys.Sample() with { OrderInformation = "Order 17", CustomData = new byte[] { 1, 2, 3 } };
        var text = LicenseKeyText.Encode(TestKeys.Sign(pki, data), LicenseKeyTextFormat.Grouped);

        var result = new LicenseKeyValidator(TestKeys.Policy(pki)).Validate(text);

        AssertAuthentic(result);
        var license = result.License!;
        Assert.Equal(data, license.Data);
        Assert.Equal(SignatureSuite.EcdsaP256Sha256, license.Suite);
        Assert.Equal(SignerMode.Embedded, license.SignerMode);
        Assert.Equal(pki.Signer.Subject, license.SignerSubject);
        Assert.Equal("CN=Test Signer", license.SignerSubject);
        Assert.Equal(Thumbprint(pki.Signer), license.SignerThumbprint);
        Assert.Equal(Thumbprint(pki.Root), license.RootThumbprint);
        Assert.Equal(64, license.SignerThumbprint.Length);
        Assert.Equal(license.SignerThumbprint.ToUpperInvariant(), license.SignerThumbprint);
        Assert.Equal(42UL, result.LicenseId);
        Assert.Equal(license.SignerThumbprint, result.SignerThumbprint);
        Assert.Equal("Authentic licence 42", result.ToString());
        Assert.DoesNotContain(LicenseeName, result.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(AllSuites))]
    public void Every_suite_round_trips(SignatureSuite suite)
    {
        var signerKey = suite switch
        {
            SignatureSuite.EcdsaP256Sha256 => "P-256",
            SignatureSuite.EcdsaP384Sha384 => "P-384",
            SignatureSuite.EcdsaP521Sha512 => "P-521",
            _ => "RSA-2048",
        };
        using var pki = TestPki.Create(new TestPkiOptions(SignerKey: signerKey));
        var policy = TestKeys.Policy(pki, b =>
        {
            if (suite == SignatureSuite.RsaPkcs1Sha256)
            {
                b.AllowSuites(
                    SignatureSuite.EcdsaP256Sha256,
                    SignatureSuite.EcdsaP384Sha384,
                    SignatureSuite.EcdsaP521Sha512,
                    SignatureSuite.RsaPssSha256,
                    SignatureSuite.RsaPssSha384,
                    SignatureSuite.RsaPkcs1Sha256);
            }
        });
        var key = TestKeys.Sign(pki, TestKeys.Sample(), suite: suite);

        var validator = new LicenseKeyValidator(policy);
        var binary = validator.ValidateBinary(key);
        var text = validator.Validate(LicenseKeyText.Encode(key));

        AssertAuthentic(binary);
        AssertAuthentic(text);
        Assert.Equal(suite, binary.License!.Suite);
        Assert.Equal(TestKeys.Sample(), binary.License.Data);
        Assert.Equal(TestKeys.Sample(), text.License!.Data);
    }

    [Fact]
    public void Suite_6_is_refused_by_default()
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerKey: "RSA-2048"));
        var key = TestKeys.Sign(pki, TestKeys.Sample(), suite: SignatureSuite.RsaPkcs1Sha256);

        var result = new LicenseKeyValidator(TestKeys.Policy(pki)).ValidateBinary(key);

        AssertRefused(result, LicenseValidationStatus.UnsupportedAlgorithm, "suite-not-allowed-6");
        Assert.Null(result.LicenseId);
        Assert.Null(result.SignerThumbprint);
        Assert.Equal("UnsupportedAlgorithm suite-not-allowed-6", result.ToString());
    }

    [Fact]
    public void Referenced_mode_finds_the_policy_signer()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        using var other = TestPki.Create();
        var policy = TestKeys.Policy(pki, b => b
            .AddRoot(other.Root)
            .AddReferencedSigner(other.Signer)
            .AddReferencedSigner(pki.Signer, [.. pki.Intermediates]));
        var key = TestKeys.Sign(pki, TestKeys.Sample(), SignerMode.Referenced);

        var result = new LicenseKeyValidator(policy).ValidateBinary(key);

        AssertAuthentic(result);
        Assert.Equal(SignerMode.Referenced, result.License!.SignerMode);
        Assert.Equal(Thumbprint(pki.Signer), result.License.SignerThumbprint);
        Assert.Equal(Thumbprint(pki.Root), result.License.RootThumbprint);
        Assert.Equal(TestKeys.Sample(), result.License.Data);
    }

    [Fact]
    public void Referenced_mode_without_policy_signer_is_SignerNotFound()
    {
        using var pki = TestPki.Create();
        using var other = TestPki.Create();
        var key = TestKeys.Sign(pki, TestKeys.Sample(), SignerMode.Referenced);

        var none = new LicenseKeyValidator(TestKeys.Policy(pki)).ValidateBinary(key);
        var wrong = new LicenseKeyValidator(TestKeys.Policy(pki, b => b.AddReferencedSigner(other.Signer))).ValidateBinary(key);

        AssertRefused(none, LicenseValidationStatus.SignerNotFound, "referenced-signer-unknown");
        AssertRefused(wrong, LicenseValidationStatus.SignerNotFound, "referenced-signer-unknown");
        Assert.Null(none.LicenseId);
        Assert.Null(none.SignerThumbprint);
    }

    [Fact]
    public void Changing_any_single_byte_never_yields_Authentic()
    {
        using var pki = TestPki.Create();
        var key = TestKeys.Sign(pki, TestKeys.Sample());
        var validator = new LicenseKeyValidator(TestKeys.Policy(pki));
        AssertAuthentic(validator.ValidateBinary(key));

        var copy = new byte[key.Length];
        var runs = 0;
        for (var i = 0; i < key.Length; i++)
        {
            for (var bit = 0; bit < 8; bit++)
            {
                key.CopyTo(copy, 0);
                copy[i] ^= (byte)(1 << bit);
                var result = validator.ValidateBinary(copy);
                AssertFailureShape(result);
                runs++;
            }
        }

        Assert.Equal(key.Length * 8, runs);
    }

    [Fact]
    public void Suite_byte_substitution_is_refused()
    {
        using var pki = TestPki.Create();
        var key = TestKeys.Sign(pki, TestKeys.Sample());
        Assert.Equal(1, key[6]);
        key[6] = 2;

        var result = new LicenseKeyValidator(TestKeys.Policy(pki)).ValidateBinary(key);

        AssertRefused(result, LicenseValidationStatus.UnsupportedAlgorithm, "key-mismatch");
        Assert.Null(result.SignerThumbprint);
        Assert.Null(result.LicenseId);
    }

    [Fact]
    public void Swapped_embedded_signer_is_refused()
    {
        using var pki = TestPki.Create();
        using var other = TestPki.Create();
        var unsigned = UnsignedLicenseKey.Create(TestKeys.Sample(), SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, other.Signer);
        var key = unsigned.Complete(TestKeys.SignData(pki.Signer, SignatureSuite.EcdsaP256Sha256, unsigned.DataToSign.Span));
        var policy = TestKeys.Policy(pki, b => b.AddRoot(other.Root));

        var result = new LicenseKeyValidator(policy).ValidateBinary(key);

        AssertRefused(result, LicenseValidationStatus.SignatureInvalid, "signature");
        Assert.Null(result.SignerThumbprint);
        Assert.Null(result.LicenseId);
    }

    [Fact]
    public void Unloadable_embedded_certificates_are_bad_certificate()
    {
        using var pki = TestPki.Create();
        var validator = new LicenseKeyValidator(TestKeys.Policy(pki));
        var signer = pki.Signer.RawData;

        AssertRefusedEarly(validator.ValidateBinary(EmbeddedKey([0x01, 0x02, 0x03])), LicenseValidationStatus.Malformed, "bad-certificate");
        AssertRefusedEarly(validator.ValidateBinary(EmbeddedKey([0x30, 0x03, 0x02, 0x01, 0x01])), LicenseValidationStatus.Malformed, "bad-certificate");

        // A valid certificate followed by one more byte inside the declared length.
        AssertRefusedEarly(validator.ValidateBinary(EmbeddedKey([.. signer, 0x00])), LicenseValidationStatus.Malformed, "bad-certificate");

        // A bad CA certificate after a good signer.
        AssertRefusedEarly(validator.ValidateBinary(EmbeddedKey(signer, [0x30, 0x00])), LicenseValidationStatus.Malformed, "bad-certificate");
    }

    [Fact]
    public void Self_signed_certificate_in_the_key_is_refused()
    {
        using var pki = TestPki.Create();
        var validator = new LicenseKeyValidator(TestKeys.Policy(pki));

        AssertRefusedEarly(validator.ValidateBinary(EmbeddedKey(pki.Root.RawData)), LicenseValidationStatus.Malformed, "self-signed-in-key");
        AssertRefusedEarly(validator.ValidateBinary(EmbeddedKey(pki.Signer.RawData, pki.Root.RawData)), LicenseValidationStatus.Malformed, "self-signed-in-key");
    }

    [Fact]
    public void Key_too_short_for_its_signature_is_truncated()
    {
        using var pki = TestPki.Create();
        var validator = new LicenseKeyValidator(TestKeys.Policy(pki, b => b.AddReferencedSigner(pki.Signer)));

        foreach (var mode in new[] { SignerMode.Embedded, SignerMode.Referenced })
        {
            // An empty body: the key is the envelope plus the signature, so BodyStart + L is exactly its length.
            var full = UnsignedLicenseKey.FromBody([], SignatureSuite.EcdsaP256Sha256, mode, pki.Signer).Complete(new byte[64]);
            Assert.True(EnvelopeCodec.TryReadHeader(full, out var header, out _));
            Assert.Equal(full.Length, header.BodyStart + 64);

            AssertRefusedEarly(validator.ValidateBinary(full.AsSpan(0, full.Length - 1)), LicenseValidationStatus.Malformed, "truncated");
            AssertRefusedEarly(validator.ValidateBinary(full.AsSpan(0, header.BodyStart)), LicenseValidationStatus.Malformed, "truncated");
        }
    }

    [Fact]
    public void First_verified_referenced_candidate_decides()
    {
        var now = DateTimeOffset.UtcNow;
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var rootRequest = new CertificateRequest("CN=Shared Root", rootKey, HashAlgorithmName.SHA384);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var root = rootRequest.CreateSelfSigned(now.AddDays(-365), now.AddYears(10));
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        // Two certificates for one key: both match the referenced ID and both verify the signature.
        X509Certificate2 Issue(string subject, bool eku)
        {
            var request = new CertificateRequest(subject, signerKey, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            if (eku)
            {
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(TestPki.Eku)], true));
            }

            using var issued = request.Create(root, now.AddDays(-30), now.AddYears(5), RandomNumberGenerator.GetBytes(8));
            return X509CertificateLoader.LoadCertificate(issued.RawData);
        }

        using var good = Issue("CN=Shared Signer", eku: true);
        using var noEku = Issue("CN=Shared Signer Without EKU", eku: false);
        var unsigned = UnsignedLicenseKey.Create(TestKeys.Sample(), SignatureSuite.EcdsaP256Sha256, SignerMode.Referenced, good);
        var key = unsigned.Complete(signerKey.SignData(unsigned.DataToSign.Span, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        LicenseValidationResult Check(params X509Certificate2[] signers) =>
            new LicenseKeyValidator(new LicenseTrustPolicyBuilder().AddRoot(root).RequireSignerEku(TestPki.Eku).With(signers)).ValidateBinary(key);

        // The first entry verifies, so its chain failure is the result although the second entry would succeed.
        var refused = Check(noEku, good);
        AssertRefused(refused, LicenseValidationStatus.SignerNotAuthorized, "missing-eku");
        Assert.Equal(Thumbprint(noEku), refused.SignerThumbprint);
        Assert.Equal(42UL, refused.LicenseId);

        var accepted = Check(good, noEku);
        AssertAuthentic(accepted);
        Assert.Equal(Thumbprint(good), accepted.License!.SignerThumbprint);
        Assert.Equal("CN=Shared Signer", accepted.License.SignerSubject);
    }

    [Fact]
    public void Incompatible_referenced_candidates_are_skipped()
    {
        // Entries whose SPKI hash is set to the key's ID stand in for an 8-byte ID collision, which cannot be produced
        // with real keys; they are built through the policy's internal constructor.
        using var pki = TestPki.Create();
        using var rsa = TestPki.Create(new TestPkiOptions(SignerKey: "RSA-2048"));
        var key = TestKeys.Sign(pki, TestKeys.Sample(), SignerMode.Referenced);
        var id = SpkiHash(pki.Signer);

        var skipped = new LicenseKeyValidator(Forged(TestKeys.Policy(pki), (rsa.Signer, id), (pki.Signer, id))).ValidateBinary(key);
        AssertAuthentic(skipped);
        Assert.Equal(Thumbprint(pki.Signer), skipped.License!.SignerThumbprint);

        var only = new LicenseKeyValidator(Forged(TestKeys.Policy(pki), (rsa.Signer, id))).ValidateBinary(key);
        AssertRefusedEarly(only, LicenseValidationStatus.UnsupportedAlgorithm, "key-mismatch");
    }

    [Fact]
    public void All_incompatible_referenced_candidates_report_the_first_reason()
    {
        using var rsa = TestPki.Create(new TestPkiOptions(SignerKey: "RSA-2048"));
        using var small = TestPki.Create(new TestPkiOptions(SignerKey: "RSA-1024"));
        using var ec = TestPki.Create();
        var key = TestKeys.Sign(rsa, TestKeys.Sample(), SignerMode.Referenced, SignatureSuite.RsaPssSha256);
        var id = SpkiHash(rsa.Signer);

        var sizeFirst = new LicenseKeyValidator(Forged(TestKeys.Policy(rsa), (small.Signer, id), (ec.Signer, id))).ValidateBinary(key);
        AssertRefusedEarly(sizeFirst, LicenseValidationStatus.UnsupportedAlgorithm, "rsa-key-size");

        var mismatchFirst = new LicenseKeyValidator(Forged(TestKeys.Policy(rsa), (ec.Signer, id), (small.Signer, id))).ValidateBinary(key);
        AssertRefusedEarly(mismatchFirst, LicenseValidationStatus.UnsupportedAlgorithm, "key-mismatch");
    }

    [Fact]
    public void Untrusted_chain_and_missing_eku_are_reported()
    {
        using var pki = TestPki.Create();
        using var other = TestPki.Create();
        var key = TestKeys.Sign(pki, TestKeys.Sample());

        // The signer's issuer is nowhere to be found: no path at all.
        var untrusted = new LicenseKeyValidator(TestKeys.Policy(other)).ValidateBinary(key);
        AssertRefused(untrusted, LicenseValidationStatus.ChainUntrusted, "no-chain");
        Assert.Equal(42UL, untrusted.LicenseId);
        Assert.Equal(Thumbprint(pki.Signer), untrusted.SignerThumbprint);
        Assert.EndsWith(" licence 42", untrusted.ToString(), StringComparison.Ordinal);

        // A path to a root that the policy does not pin (the root comes in as a CA of a referenced signer).
        var referenced = TestKeys.Sign(pki, TestKeys.Sample(), SignerMode.Referenced);
        var unpinned = new LicenseKeyValidator(TestKeys.Policy(other, b => b.AddReferencedSigner(pki.Signer, pki.Root))).ValidateBinary(referenced);
        AssertRefused(unpinned, LicenseValidationStatus.ChainUntrusted, "root-not-pinned");
        Assert.Equal(42UL, unpinned.LicenseId);

        using var noEku = TestPki.Create(new TestPkiOptions(SignerEku: false, OtherEku: "1.3.6.1.5.5.7.3.3"));
        var unauthorized = new LicenseKeyValidator(TestKeys.Policy(noEku)).ValidateBinary(TestKeys.Sign(noEku, TestKeys.Sample()));
        AssertRefused(unauthorized, LicenseValidationStatus.SignerNotAuthorized, "missing-eku");
        Assert.Equal(42UL, unauthorized.LicenseId);
        Assert.Equal(Thumbprint(noEku.Signer), unauthorized.SignerThumbprint);
    }

    [Fact]
    public void Distrusted_signer_with_cutoff_and_allow_list()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        var key = TestKeys.Sign(pki, TestKeys.Sample());
        var issue = TestKeys.Sample().IssueDate;
        LicenseValidationResult Check(Action<LicenseTrustPolicyBuilder> configure) =>
            new LicenseKeyValidator(TestKeys.Policy(pki, configure)).ValidateBinary(key);

        var signer = SpkiHash(pki.Signer);
        var all = Check(b => b.Distrust(signer));
        AssertRefused(all, LicenseValidationStatus.SignerDistrusted, "distrusted");
        Assert.Equal(42UL, all.LicenseId);
        Assert.Equal(Thumbprint(pki.Signer), all.SignerThumbprint);

        AssertRefused(Check(b => b.Distrust(signer, issue)), LicenseValidationStatus.SignerDistrusted, "distrusted");
        AssertAuthentic(Check(b => b.Distrust(signer, issue.AddDays(1))));
        AssertAuthentic(Check(b => b.Distrust(signer, null, [42UL])));
        AssertRefused(Check(b => b.Distrust(signer, null, [43UL])), LicenseValidationStatus.SignerDistrusted, "distrusted");

        // Any certificate of the chain counts: the intermediate and the root.
        AssertRefused(Check(b => b.Distrust(SpkiHash(pki.Intermediates[0]))), LicenseValidationStatus.SignerDistrusted, "distrusted");
        AssertRefused(Check(b => b.Distrust(SpkiHash(pki.Root), issue)), LicenseValidationStatus.SignerDistrusted, "distrusted");

        // An unrelated entry changes nothing.
        AssertAuthentic(Check(b => b.Distrust(new byte[32])));
    }

    [Fact]
    public void Revoked_licence_id_is_reported_with_its_id()
    {
        using var pki = TestPki.Create();
        var key = TestKeys.Sign(pki, TestKeys.Sample());

        var revoked = new LicenseKeyValidator(TestKeys.Policy(pki, b => b.Revoke(42))).ValidateBinary(key);
        AssertRefused(revoked, LicenseValidationStatus.Revoked, "revoked");
        Assert.Equal(42UL, revoked.LicenseId);
        Assert.Equal("Revoked revoked licence 42", revoked.ToString());

        AssertAuthentic(new LicenseKeyValidator(TestKeys.Policy(pki, b => b.Revoke(43))).ValidateBinary(key));

        // Distrust is checked before revocation.
        var both = new LicenseKeyValidator(TestKeys.Policy(pki, b => b.Revoke(42).Distrust(SpkiHash(pki.Signer)))).ValidateBinary(key);
        AssertRefused(both, LicenseValidationStatus.SignerDistrusted, "distrusted");
    }

    [Fact]
    public void Unknown_critical_field_in_a_signed_key_is_unsupported()
    {
        using var pki = TestPki.Create();
        var writer = new ArrayBufferWriter<byte>();
        BodyCodec.Write(TestKeys.Sample(), writer);
        writer.Write(new byte[] { 0x26, 0x01 }); // field 9, critical, varint, value 1
        var key = TestKeys.SignBody(pki, writer.WrittenSpan);

        var result = new LicenseKeyValidator(TestKeys.Policy(pki)).ValidateBinary(key);

        AssertRefused(result, LicenseValidationStatus.UnsupportedCriticalField, "field-9");
        Assert.Equal(Thumbprint(pki.Signer), result.SignerThumbprint);
        Assert.Null(result.LicenseId);
    }

    [Fact]
    public void Oversized_text_and_binary_are_refused_before_decoding()
    {
        using var pki = TestPki.Create();
        var validator = new LicenseKeyValidator(TestKeys.Policy(pki));

        AssertRefused(validator.Validate(new string('0', LicenseKeyText.MaxTextLength + 1)), LicenseValidationStatus.Corrupted, "too-long");
        AssertRefused(validator.ValidateBinary(new byte[FormatConstants.MaxKeyBytes + 1]), LicenseValidationStatus.Malformed, "too-long");

        // At the limit the binary is decoded (and fails on its content, not its length).
        AssertRefused(validator.ValidateBinary(new byte[FormatConstants.MaxKeyBytes]), LicenseValidationStatus.Malformed, "bad-magic");
        AssertRefused(validator.Validate(string.Empty), LicenseValidationStatus.Corrupted, "empty");
        AssertRefused(validator.Validate("ABKEYS01!"), LicenseValidationStatus.Corrupted, "invalid-character");
    }

    [Fact]
    public void Random_input_never_throws()
    {
        using var pki = TestPki.Create();
        var validator = new LicenseKeyValidator(TestKeys.Policy(pki, b => b.AddReferencedSigner(pki.Signer)));
        var good = TestKeys.Sign(pki, TestKeys.Sample());
        var random = new Random(20261218);
        const string Symbols = "0123456789ABCDEFGHJKMNPQRSTVWXYZabcdefghjkmnpqrstvwxyzOIL*~$=U- \t\r\n!é€";

        for (var i = 0; i < 10_000; i++)
        {
            var bytes = new byte[random.Next(0, 1500)];
            random.NextBytes(bytes);
            if (bytes.Length >= 8 && i % 2 == 0)
            {
                // A valid header so that the signer section, certificates and signatures are reached.
                good.AsSpan(0, 5).CopyTo(bytes);
                bytes[5] = (byte)(i % 4 == 0 ? 0 : 1);
                bytes[6] = (byte)random.Next(1, 7);
                if (i % 8 == 0)
                {
                    var prefix = Math.Min(bytes.Length, random.Next(8, good.Length));
                    good.AsSpan(0, prefix).CopyTo(bytes);
                }
            }

            AssertFailureShape(validator.ValidateBinary(bytes));

            var chars = new char[random.Next(0, 2000)];
            for (var j = 0; j < chars.Length; j++)
            {
                chars[j] = Symbols[random.Next(Symbols.Length)];
            }

            var text = i % 3 == 0 ? LicenseKeyText.Encode(bytes) : new string(chars);
            AssertFailureShape(validator.Validate(text));
        }
    }

    [Fact]
    public async Task Concurrent_validation_is_consistent()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        using var other = TestPki.Create();
        var policy = TestKeys.Policy(pki, b => b.AddReferencedSigner(pki.Signer, [.. pki.Intermediates]).Revoke(99));
        var validator = new LicenseKeyValidator(policy);

        var good = TestKeys.Sign(pki, TestKeys.Sample());
        var tampered = (byte[])good.Clone();
        tampered[^70] ^= 0x01;
        var relabelled = (byte[])good.Clone();
        relabelled[6] = 3;
        var keys = new List<string>
        {
            LicenseKeyText.Encode(good),
            LicenseKeyText.Encode(TestKeys.Sign(pki, TestKeys.Sample() with { LicenseId = 7 }, SignerMode.Referenced)),
            LicenseKeyText.Encode(TestKeys.Sign(pki, TestKeys.Sample() with { LicenseId = 99 })),
            LicenseKeyText.Encode(tampered),
            LicenseKeyText.Encode(relabelled),
            LicenseKeyText.Encode(TestKeys.Sign(other, TestKeys.Sample())),
            LicenseKeyText.Encode(TestKeys.Sign(other, TestKeys.Sample(), SignerMode.Referenced)),
            "ABKEYS01-NOT-A-KEY",
        };

        var baseline = keys.Select(k => Snapshot(validator.Validate(k))).ToArray();
        Assert.Equal(LicenseValidationStatus.Authentic, baseline[0].Status);
        Assert.Equal(LicenseValidationStatus.Authentic, baseline[1].Status);
        Assert.Equal(LicenseValidationStatus.Revoked, baseline[2].Status);
        Assert.Equal(LicenseValidationStatus.SignatureInvalid, baseline[3].Status);
        Assert.Equal(LicenseValidationStatus.UnsupportedAlgorithm, baseline[4].Status);
        Assert.Equal(LicenseValidationStatus.ChainUntrusted, baseline[5].Status);
        Assert.Equal(LicenseValidationStatus.SignerNotFound, baseline[6].Status);
        Assert.Equal(LicenseValidationStatus.Corrupted, baseline[7].Status);

        var mismatches = 0;
        var runs = 0;
        await Parallel.ForEachAsync(
            Enumerable.Range(0, 16),
            new ParallelOptions { MaxDegreeOfParallelism = 16, CancellationToken = TestContext.Current.CancellationToken },
            (task, _) =>
            {
                for (var j = 0; j < 50; j++)
                {
                    var index = (task + j) % keys.Count;
                    if (Snapshot(validator.Validate(keys[index])) != baseline[index])
                    {
                        Interlocked.Increment(ref mismatches);
                    }

                    Interlocked.Increment(ref runs);
                }

                return ValueTask.CompletedTask;
            });

        Assert.Equal(16 * 50, runs);
        Assert.Equal(0, mismatches);
    }

    private static (LicenseValidationStatus Status, string Detail, ulong? LicenseId, string? Thumbprint, string? Root) Snapshot(LicenseValidationResult result) =>
        (result.Status, result.Detail, result.LicenseId, result.SignerThumbprint, result.License?.RootThumbprint);
}

internal static class ReferencedSignerBuilderExtensions
{
    // Registers referenced signers in the given order and builds the policy.
    public static LicenseTrustPolicy With(this LicenseTrustPolicyBuilder builder, params X509Certificate2[] signers)
    {
        foreach (var signer in signers)
        {
            builder.AddReferencedSigner(signer);
        }

        return builder.Build();
    }
}
