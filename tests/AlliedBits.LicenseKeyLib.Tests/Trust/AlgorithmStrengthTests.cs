// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Collections.Frozen;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AlliedBits.LicenseKeyLib.Generation;
using AlliedBits.LicenseKeyLib.Tests.Support;

namespace AlliedBits.LicenseKeyLib.Tests.Trust;

/// <summary>The minimum strength of the algorithms in the certificate path (format.md section 11).</summary>
public sealed class AlgorithmStrengthTests
{
    private const string WeakAlgorithm = "weak-algorithm";
    private const string RsaPssOid = "1.2.840.113549.1.1.10";
    private const string Mgf1Oid = "1.2.840.113549.1.1.8";
    private const string Sha1Oid = "1.3.14.3.2.26";
    private const string Sha224Oid = "2.16.840.1.101.3.4.2.4";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    private const string Sha384Oid = "2.16.840.1.101.3.4.2.2";
    private const string Sha512Oid = "2.16.840.1.101.3.4.2.3";
    private const string Secp256k1Oid = "1.3.132.0.10";
    private const string BrainpoolP256r1Oid = "1.3.36.3.3.2.8.1.1.7";

    private static DateOnly Today => DateOnly.FromDateTime(DateTime.UtcNow);

    private static LicenseTrustPolicy Policy(X509Certificate2 root) =>
        new LicenseTrustPolicyBuilder().RequireSignerEku(TestPki.Eku).AddRoot(root).Build();

    // A policy that pins the root without the builder's checks, so that only the check of the built path can refuse it.
    private static LicenseTrustPolicy UncheckedPolicy(X509Certificate2 root) =>
        new(
            [new ReadOnlyMemory<byte>(root.RawData)],
            TestPki.Eku,
            new[] { SignatureSuite.EcdsaP256Sha256 }.ToFrozenSet(),
            [],
            [],
            FrozenSet<ulong>.Empty);

    private static CodecError? Validate(X509Certificate2 signer, IReadOnlyList<X509Certificate2> extra, LicenseTrustPolicy policy)
    {
        var ok = ChainValidator.TryValidate(signer, extra, policy, Today, out var result, out var error);
        foreach (var certificate in result.Chain)
        {
            certificate.Dispose();
        }

        return ok ? null : error;
    }

    private static void AssertWeak(CodecError? error)
    {
        Assert.NotNull(error);
        Assert.Equal(LicenseValidationStatus.SignerNotAuthorized, error.Value.Status);
        Assert.Equal(WeakAlgorithm, error.Value.Detail);
    }

    private static void AssertBuilderRefuses(X509Certificate2 root, string expected = WeakAlgorithm)
    {
        Assert.StartsWith(expected, Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRoot(root)).Message, StringComparison.Ordinal);
        Assert.StartsWith(expected, Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRoot(root.RawData)).Message, StringComparison.Ordinal);
        Assert.StartsWith(expected, Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddRootPem(root.ExportCertificatePem())).Message, StringComparison.Ordinal);
    }

    // Creates an EC key on a named curve, or skips the test when the platform cannot.
    private static ECDsa CreateOrSkip(string curveOid, string curveName)
    {
        try
        {
            var key = ECDsa.Create(ECCurve.CreateFromValue(curveOid));
            key.ExportParameters(false);
            return key;
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
        {
            Assert.Skip($"This platform cannot create ECDSA keys on {curveName}: {e.GetType().Name}.");
            throw;
        }
    }

    [Fact]
    public void Rsa_1024_signer_key_is_weak()
    {
        using var rootKey = RSA.Create(2048);
        using var signerKey = RSA.Create(1024);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA256);
        using var signer = WeakPki.Signer(signerKey, root, rootKey, HashAlgorithmName.SHA256);
        AssertWeak(Validate(signer, [], Policy(root)));
    }

    [Fact]
    public void Rsa_1024_intermediate_is_weak()
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var caKey = RSA.Create(1024);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA384);
        using var ca = WeakPki.Ca(caKey, root, rootKey, HashAlgorithmName.SHA384);
        using var signer = WeakPki.Signer(signerKey, ca, caKey, HashAlgorithmName.SHA256);
        AssertWeak(Validate(signer, [ca], Policy(root)));
    }

    [Fact]
    public void Rsa_1536_root_is_refused_by_the_policy_builder()
    {
        using var rootKey = RSA.Create(1536);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA256);
        AssertBuilderRefuses(root);
    }

    [Fact]
    public void Path_to_an_unpinned_rsa_1536_root_given_with_the_key_is_weak()
    {
        using var pinned = TestPki.Create();
        using var rootKey = RSA.Create(1536);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA256);
        using var signer = WeakPki.Signer(signerKey, root, rootKey, HashAlgorithmName.SHA256);
        AssertWeak(Validate(signer, [root], Policy(pinned.Root)));
    }

    [Fact]
    public void Weak_pinned_root_is_also_refused_on_the_built_path()
    {
        using var rootKey = RSA.Create(1536);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA256);
        using var signer = WeakPki.Signer(signerKey, root, rootKey, HashAlgorithmName.SHA256);
        AssertWeak(Validate(signer, [], UncheckedPolicy(root)));
    }

    [Fact]
    public void Sha1_signed_signer_is_weak()
    {
        using var rootKey = RSA.Create(2048);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA256);
        using var sha256Signer = WeakPki.Signer(signerKey, root, rootKey, HashAlgorithmName.SHA256);
        using var signer = WeakPki.Resign(sha256Signer, WeakPki.Sha1WithRsaOid, rootKey, HashAlgorithmName.SHA1);
        Assert.Equal((WeakPki.Sha1WithRsaOid, WeakPki.Sha1WithRsaOid), SignatureAlgorithmOids(signer));

        // Control: the SHA-256 original is accepted.
        Assert.Null(Validate(sha256Signer, [], Policy(root)));
        AssertWeak(Validate(signer, [], Policy(root)));
    }

    [Fact]
    public void Sha1_signed_intermediate_is_weak()
    {
        using var rootKey = RSA.Create(2048);
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA256);
        using var sha256Ca = WeakPki.Ca(caKey, root, rootKey, HashAlgorithmName.SHA256);
        using var ca = WeakPki.Resign(sha256Ca, WeakPki.Sha1WithRsaOid, rootKey, HashAlgorithmName.SHA1);
        using var signer = WeakPki.Signer(signerKey, ca, caKey, HashAlgorithmName.SHA256);
        AssertWeak(Validate(signer, [ca], Policy(root)));
    }

    [Theory]
    [InlineData(WeakPki.Md5WithRsaOid)]
    [InlineData(WeakPki.Sha224WithRsaOid)]
    [InlineData("1.2.840.113549.1.1.2")]
    [InlineData("1.2.840.113549.1.1.99")]
    public void Other_weak_or_unknown_signature_algorithms_are_weak(string oid)
    {
        // The old signature is kept; the algorithm is refused before any signature is checked.
        using var rootKey = RSA.Create(2048);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA256);
        using var sha256Signer = WeakPki.Signer(signerKey, root, rootKey, HashAlgorithmName.SHA256);
        using var signer = WeakPki.Resign(sha256Signer, oid, rootKey, hash: null);
        AssertWeak(Validate(signer, [], Policy(root)));
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void A_weak_algorithm_in_only_the_tbs_or_only_the_outer_certificate_is_weak(bool inner, bool outer)
    {
        using var rootKey = RSA.Create(2048);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA256);
        using var sha256Signer = WeakPki.Signer(signerKey, root, rootKey, HashAlgorithmName.SHA256);

        // Signed with the hash the outer algorithm names.
        using var signer = WeakPki.Resign(sha256Signer, WeakPki.Sha1WithRsaOid, rootKey, outer ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA256, inner, outer);
        // Read from the DER: platforms differ in which of the two X509Certificate2.SignatureAlgorithm reports.
        Assert.Equal(
            (outer ? WeakPki.Sha1WithRsaOid : WeakPki.Sha256WithRsaOid, inner ? WeakPki.Sha1WithRsaOid : WeakPki.Sha256WithRsaOid),
            SignatureAlgorithmOids(signer));
        AssertWeak(Validate(signer, [], Policy(root)));
    }

    [Fact]
    public void Weak_referenced_signer_or_ca_is_refused_at_registration()
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var weakKey = RSA.Create(1024);
        using var strongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA384);
        using var weakCa = WeakPki.Ca(weakKey, root, rootKey, HashAlgorithmName.SHA384);
        using var strongCa = WeakPki.Ca(strongKey, root, rootKey, HashAlgorithmName.SHA384);
        using var weakSigner = WeakPki.Signer(weakKey, root, rootKey, HashAlgorithmName.SHA384);
        using var signerUnderWeakCa = WeakPki.Signer(strongKey, weakCa, weakKey, HashAlgorithmName.SHA256);
        using var strongSigner = WeakPki.Signer(strongKey, strongCa, strongKey, HashAlgorithmName.SHA256);

        Assert.StartsWith(WeakAlgorithm, Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddReferencedSigner(weakSigner)).Message, StringComparison.Ordinal);
        Assert.StartsWith(WeakAlgorithm, Assert.Throws<ArgumentException>(() => new LicenseTrustPolicyBuilder().AddReferencedSigner(signerUnderWeakCa, weakCa)).Message, StringComparison.Ordinal);
        new LicenseTrustPolicyBuilder().AddReferencedSigner(strongSigner, strongCa);
    }

    [Fact]
    public void Self_signed_root_signed_with_sha1_is_refused_by_the_policy_builder()
    {
        using var rootKey = RSA.Create(2048);
        using var sha256Root = WeakPki.Root(rootKey, HashAlgorithmName.SHA256);
        using var root = WeakPki.Resign(sha256Root, WeakPki.Sha1WithRsaOid, rootKey, HashAlgorithmName.SHA1);
        AssertBuilderRefuses(root);
    }

    [Fact]
    public void Secp256k1_intermediate_is_weak()
    {
        using var caKey = CreateOrSkip(Secp256k1Oid, "secp256k1");
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA384);
        using var ca = WeakPki.Ca(caKey, root, rootKey, HashAlgorithmName.SHA384);
        using var signer = WeakPki.Signer(signerKey, ca, caKey, HashAlgorithmName.SHA256);
        AssertWeak(Validate(signer, [ca], Policy(root)));
    }

    [Fact]
    public void Brainpool_signer_key_is_weak()
    {
        using var signerKey = CreateOrSkip(BrainpoolP256r1Oid, "brainpoolP256r1");
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA384);
        using var signer = WeakPki.Signer(signerKey, root, rootKey, HashAlgorithmName.SHA256);
        AssertWeak(Validate(signer, [], Policy(root)));
    }

    [Fact]
    public void Brainpool_root_is_refused_by_the_policy_builder()
    {
        using var rootKey = CreateOrSkip(BrainpoolP256r1Oid, "brainpoolP256r1");
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA256);
        AssertBuilderRefuses(root);
    }

    [Fact]
    public void Rsa_2048_root_signed_with_pss_sha256_is_accepted_where_the_platform_accepts_it()
    {
        using var rootKey = RSA.Create(2048);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        using var signer = WeakPki.Signer(signerKey, root, rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        Assert.Equal((RsaPssOid, RsaPssOid), SignatureAlgorithmOids(root));
        Assert.Equal((RsaPssOid, RsaPssOid), SignatureAlgorithmOids(signer));

        // The library accepts RSA-PSS certificate signatures (the policy builder pins the root on every platform), but
        // Apple's chain engine refuses RSA-PSS-signed certificates while building the path (documented in validation.md).
        var error = Validate(signer, [], Policy(root));
        if (OperatingSystem.IsMacOS())
        {
            Assert.NotNull(error);
            Assert.Equal(LicenseValidationStatus.ChainUntrusted, error.Value.Status);
            Assert.Equal("no-chain", error.Value.Detail);
        }
        else
        {
            Assert.Null(error);
        }
    }

    [Theory]
    [InlineData(2048, "SHA256")]
    [InlineData(3072, "SHA384")]
    [InlineData(2048, "SHA512")]
    public void Rsa_chains_of_2048_bits_and_more_with_pkcs1_sha2_are_accepted(int bits, string hash)
    {
        var name = new HashAlgorithmName(hash);
        using var rootKey = RSA.Create(bits);
        using var caKey = RSA.Create(2048);
        using var signerKey = RSA.Create(2048);
        using var root = WeakPki.Root(rootKey, name);
        using var ca = WeakPki.Ca(caKey, root, rootKey, name);
        using var signer = WeakPki.Signer(signerKey, ca, caKey, name);
        Assert.Null(Validate(signer, [ca], Policy(root)));
    }

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-384")]
    [InlineData("P-521")]
    [InlineData("RSA-2048")]
    public void Test_pki_chains_are_still_accepted(string signerKey)
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerKey: signerKey, Intermediates: 1));
        Assert.Null(Validate(pki.Signer, pki.Intermediates, Policy(pki.Root)));
    }

    [Fact]
    public void Key_with_an_embedded_rsa_1024_intermediate_is_refused_by_the_validator()
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var caKey = RSA.Create(1024);
        using var signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = WeakPki.Root(rootKey, HashAlgorithmName.SHA384);
        using var ca = WeakPki.Ca(caKey, root, rootKey, HashAlgorithmName.SHA384);
        using var signerPublic = WeakPki.Signer(signerKey, ca, caKey, HashAlgorithmName.SHA256);
        using var signer = signerPublic.CopyWithPrivateKey(signerKey);
        using var licenseSigner = CertificateLicenseSigner.FromCertificate(signer, [ca]);
        var generator = new LicenseKeyGenerator(licenseSigner, new LicenseKeyGeneratorOptions { SignerEku = TestPki.Eku });
        var key = generator.Generate(TestKeys.Sample() with { IssueDate = Today });

        var result = new LicenseKeyValidator(Policy(root)).Validate(key);
        Assert.Equal(LicenseValidationStatus.SignerNotAuthorized, result.Status);
        Assert.Equal(WeakAlgorithm, result.Detail);
    }

    public static TheoryData<string, bool> SignatureAlgorithms() => new()
    {
        { Hex(WeakPki.RsaAlgorithmIdentifier(WeakPki.Sha256WithRsaOid)), true },
        { Hex(WeakPki.RsaAlgorithmIdentifier("1.2.840.113549.1.1.12")), true },
        { Hex(WeakPki.RsaAlgorithmIdentifier("1.2.840.113549.1.1.13")), true },
        { Hex(WeakPki.RsaAlgorithmIdentifier(WeakPki.Sha1WithRsaOid)), false },
        { Hex(WeakPki.RsaAlgorithmIdentifier(WeakPki.Md5WithRsaOid)), false },
        { Hex(WeakPki.RsaAlgorithmIdentifier(WeakPki.Sha224WithRsaOid)), false },
        { Hex(Ecdsa("1.2.840.10045.4.3.2")), true },
        { Hex(Ecdsa("1.2.840.10045.4.3.3")), true },
        { Hex(Ecdsa("1.2.840.10045.4.3.4")), true },
        { Hex(Ecdsa("1.2.840.10045.4.1")), false },
        { Hex(Ecdsa("1.2.840.10045.4.3.1")), false },
        { Hex(Ecdsa("1.3.101.112")), false },
        { Hex(Pss(Sha256Oid, Sha256Oid)), true },
        { Hex(Pss(Sha384Oid, Sha384Oid)), true },
        { Hex(Pss(Sha512Oid, Sha512Oid)), true },
        { Hex(Pss(Sha256Oid, mgfHash: null)), false },
        { Hex(Pss(hash: null, mgfHash: Sha256Oid)), false },
        { Hex(Pss(Sha1Oid, Sha256Oid)), false },
        { Hex(Pss(Sha224Oid, Sha224Oid)), false },
        { Hex(Pss(Sha256Oid, Sha1Oid)), false },
        { Hex(PssWithoutParameters()), false },
        { Hex(Pss(Sha256Oid, Sha256Oid, salt: NoField)), false },
        { Hex(Pss(Sha256Oid, Sha256Oid, trailer: 1)), true },
        { Hex(Pss(Sha384Oid, Sha384Oid, salt: NoField, trailer: 1)), false },
        { Hex(Pss(Sha512Oid, Sha512Oid, salt: NoField)), false },
        { Hex(Pss(Sha256Oid, Sha512Oid)), false },
        { Hex(Pss(Sha512Oid, Sha256Oid)), false },
        { Hex(Pss(Sha384Oid, Sha256Oid)), false },
        { Hex(Pss(Sha256Oid, Sha256Oid, salt: 20)), false },
        { Hex(Pss(Sha256Oid, Sha256Oid, salt: 0)), false },
        { Hex(Pss(Sha384Oid, Sha384Oid, salt: 32)), false },
        { Hex(Pss(Sha256Oid, Sha256Oid, salt: -1)), false },
        { Hex(Pss(Sha256Oid, Sha256Oid, trailer: 2)), false },
        { Hex(Pss(Sha256Oid, Sha256Oid, trailing: true)), false },
        { Hex(Pss(Sha256Oid, Sha256Oid, salt: -1, trailing: true)), false },
        { Hex(Pss(Sha256Oid, Sha256Oid, salt: NoField, trailing: true)), false },
        { Hex(Pss(Sha256Oid, Sha256Oid, trailer: 1, trailing: true)), false },
        { "300D06092A864886F70D01010A3000", false },
        { "3000", false },
        { "", false },
        { "FF", false },
    };

    [Theory]
    [MemberData(nameof(SignatureAlgorithms))]
    public void Signature_algorithm_identifiers_are_classified(string hex, bool strong)
    {
        Assert.Equal(strong, AlgorithmStrength.IsStrongSignatureAlgorithm(Convert.FromHexString(hex)));
    }

    private static string Hex(byte[] bytes) => Convert.ToHexString(bytes);

    // The OIDs of the outer signatureAlgorithm and of the signature field inside the TBSCertificate, read from the DER.
    private static (string Outer, string Inner) SignatureAlgorithmOids(X509Certificate2 certificate)
    {
        var sequence = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
        var tbs = sequence.ReadSequence();
        var outer = sequence.ReadSequence().ReadObjectIdentifier();
        if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
        {
            tbs.ReadEncodedValue();
        }

        tbs.ReadEncodedValue();
        var inner = tbs.ReadSequence().ReadObjectIdentifier();
        return (outer, inner);
    }

    private static byte[] Ecdsa(string oid)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
        }

        return writer.Encode();
    }

    // An RSASSA-PSS algorithm identifier; a null hash leaves the field out (its default is SHA-1). The salt length is
    // the hash length unless given (NoField leaves it out); the trailer field is written only when given; trailing
    // adds an OCTET STRING after the last field.
    private const int NoField = int.MinValue;

    private static byte[] Pss(string? hash, string? mgfHash, int? salt = null, int? trailer = null, bool trailing = false)
    {
        salt ??= hash switch
        {
            Sha384Oid => 48,
            Sha512Oid => 64,
            _ => 32,
        };

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(RsaPssOid);
            using (writer.PushSequence())
            {
                if (hash is not null)
                {
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
                    {
                        WriteHash(writer, hash);
                    }
                }

                if (mgfHash is not null)
                {
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1)))
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(Mgf1Oid);
                        WriteHash(writer, mgfHash);
                    }
                }

                if (salt != NoField)
                {
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2)))
                    {
                        writer.WriteInteger(salt.Value);
                    }
                }

                if (trailer is not null)
                {
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 3)))
                    {
                        writer.WriteInteger(trailer.Value);
                    }
                }

                if (trailing)
                {
                    writer.WriteOctetString([1, 2, 3]);
                }
            }
        }

        return writer.Encode();
    }

    private static byte[] PssWithoutParameters()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(RsaPssOid);
        }

        return writer.Encode();
    }

    private static void WriteHash(AsnWriter writer, string oid)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            writer.WriteNull();
        }
    }
}
