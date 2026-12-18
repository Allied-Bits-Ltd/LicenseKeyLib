// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;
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
    public void Untrusted_chain_and_missing_eku_are_reported()
    {
        using var pki = TestPki.Create();
        using var other = TestPki.Create();
        var key = TestKeys.Sign(pki, TestKeys.Sample());

        var untrusted = new LicenseKeyValidator(TestKeys.Policy(other)).ValidateBinary(key);
        Assert.Equal(LicenseValidationStatus.ChainUntrusted, untrusted.Status);
        AssertFailureShape(untrusted);
        Assert.Equal(42UL, untrusted.LicenseId);
        Assert.Equal(Thumbprint(pki.Signer), untrusted.SignerThumbprint);
        Assert.EndsWith(" licence 42", untrusted.ToString(), StringComparison.Ordinal);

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
            Enumerable.Range(0, 64),
            new ParallelOptions { MaxDegreeOfParallelism = 64, CancellationToken = TestContext.Current.CancellationToken },
            (task, _) =>
            {
                for (var j = 0; j < 200; j++)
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

        Assert.Equal(64 * 200, runs);
        Assert.Equal(0, mismatches);
    }

    private static (LicenseValidationStatus Status, string Detail, ulong? LicenseId, string? Thumbprint, string? Root) Snapshot(LicenseValidationResult result) =>
        (result.Status, result.Detail, result.LicenseId, result.SignerThumbprint, result.License?.RootThumbprint);
}
