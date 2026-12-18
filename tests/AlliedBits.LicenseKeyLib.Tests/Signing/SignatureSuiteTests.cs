// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AlliedBits.LicenseKeyLib.Tests.Support;

namespace AlliedBits.LicenseKeyLib.Tests.Signing;

public class SignatureSuiteTests
{
    private static readonly byte[] Data = "data to be signed"u8.ToArray();

    private static TestPki Pki(string key) => TestPki.Create(new TestPkiOptions(SignerKey: key));

    [Theory]
    [InlineData("P-256", SignatureSuite.EcdsaP256Sha256)]
    [InlineData("P-384", SignatureSuite.EcdsaP384Sha384)]
    [InlineData("P-521", SignatureSuite.EcdsaP521Sha512)]
    [InlineData("RSA-2048", SignatureSuite.RsaPssSha256)]
    public void DefaultFor_picks_the_suite_for_the_key(string key, SignatureSuite expected)
    {
        using var pki = Pki(key);
        Assert.Equal(expected, SignatureSuites.DefaultFor(pki.Signer));
    }

    [Fact]
    public void DefaultFor_is_null_for_a_small_rsa_key()
    {
        using var pki = Pki("RSA-1024");
        Assert.Null(SignatureSuites.DefaultFor(pki.Signer));
    }

    [Fact]
    public void IsCompatible_accepts_matching_keys()
    {
        using var p256 = Pki("P-256");
        using var p384 = Pki("P-384");
        using var p521 = Pki("P-521");
        Assert.True(SignatureSuites.IsCompatible(SignatureSuite.EcdsaP256Sha256, p256.Signer, out _));
        Assert.True(SignatureSuites.IsCompatible(SignatureSuite.EcdsaP384Sha384, p384.Signer, out _));
        Assert.True(SignatureSuites.IsCompatible(SignatureSuite.EcdsaP521Sha512, p521.Signer, out _));
    }

    [Fact]
    public void IsCompatible_refuses_the_wrong_curve()
    {
        using var pki = Pki("P-256");
        Assert.False(SignatureSuites.IsCompatible(SignatureSuite.EcdsaP384Sha384, pki.Signer, out var reason));
        Assert.Equal("key-mismatch", reason);
    }

    [Fact]
    public void IsCompatible_refuses_rsa_for_an_ecdsa_suite_and_ecdsa_for_rsa_suites()
    {
        using var rsa = Pki("RSA-2048");
        using var ec = Pki("P-256");
        Assert.False(SignatureSuites.IsCompatible(SignatureSuite.EcdsaP256Sha256, rsa.Signer, out var reason));
        Assert.Equal("key-mismatch", reason);
        Assert.False(SignatureSuites.IsCompatible(SignatureSuite.RsaPkcs1Sha256, ec.Signer, out reason));
        Assert.Equal("key-mismatch", reason);
        Assert.False(SignatureSuites.IsCompatible(SignatureSuite.RsaPssSha256, ec.Signer, out reason));
        Assert.Equal("key-mismatch", reason);
    }

    [Fact]
    public void IsCompatible_refuses_an_undefined_suite()
    {
        using var pki = Pki("P-256");
        Assert.False(SignatureSuites.IsCompatible((SignatureSuite)99, pki.Signer, out var reason));
        Assert.Equal("key-mismatch", reason);
    }

    [Fact]
    public void IsCompatible_refuses_a_small_rsa_key()
    {
        using var pki = Pki("RSA-1024");
        Assert.False(SignatureSuites.IsCompatible(SignatureSuite.RsaPssSha256, pki.Signer, out var reason));
        Assert.Equal("rsa-key-size", reason);
    }

    [Fact]
    public void IsCompatible_accepts_rsa_2048_for_all_rsa_suites()
    {
        using var pki = Pki("RSA-2048");
        Assert.True(SignatureSuites.IsCompatible(SignatureSuite.RsaPssSha256, pki.Signer, out _));
        Assert.True(SignatureSuites.IsCompatible(SignatureSuite.RsaPssSha384, pki.Signer, out _));
        Assert.True(SignatureSuites.IsCompatible(SignatureSuite.RsaPkcs1Sha256, pki.Signer, out _));
    }

    [Theory]
    [InlineData("P-256", SignatureSuite.EcdsaP256Sha256, 64)]
    [InlineData("P-384", SignatureSuite.EcdsaP384Sha384, 96)]
    [InlineData("P-521", SignatureSuite.EcdsaP521Sha512, 132)]
    [InlineData("RSA-2048", SignatureSuite.RsaPssSha256, 256)]
    public void SignatureLength_matches_the_suite(string key, SignatureSuite suite, int expected)
    {
        using var pki = Pki(key);
        Assert.Equal(expected, SuiteAlgorithms.SignatureLength(suite, pki.Signer));
    }

    [Theory]
    [InlineData("P-256", SignatureSuite.EcdsaP256Sha256, "SHA256")]
    [InlineData("P-384", SignatureSuite.EcdsaP384Sha384, "SHA384")]
    [InlineData("P-521", SignatureSuite.EcdsaP521Sha512, "SHA512")]
    public void Verify_accepts_a_p1363_ecdsa_signature_and_refuses_changes(string key, SignatureSuite suite, string hash)
    {
        using var pki = Pki(key);
        using var ecdsa = pki.Signer.GetECDsaPrivateKey()!;
        var name = new HashAlgorithmName(hash);
        var signature = ecdsa.SignData(Data, name, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        Assert.True(SuiteAlgorithms.Verify(suite, pki.Signer, Data, signature));

        var flipped = (byte[])signature.Clone();
        flipped[3] ^= 1;
        Assert.False(SuiteAlgorithms.Verify(suite, pki.Signer, Data, flipped));
        Assert.False(SuiteAlgorithms.Verify(suite, pki.Signer, Data, signature.AsSpan(1)));

        var der = ecdsa.SignData(Data, name, DSASignatureFormat.Rfc3279DerSequence);
        Assert.False(SuiteAlgorithms.Verify(suite, pki.Signer, Data, der));
    }

    [Fact]
    public void Verify_accepts_rsa_pss_for_both_pss_suites()
    {
        using var pki = Pki("RSA-2048");
        using var rsa = pki.Signer.GetRSAPrivateKey()!;
        var s256 = rsa.SignData(Data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        var s384 = rsa.SignData(Data, HashAlgorithmName.SHA384, RSASignaturePadding.Pss);

        Assert.True(SuiteAlgorithms.Verify(SignatureSuite.RsaPssSha256, pki.Signer, Data, s256));
        Assert.True(SuiteAlgorithms.Verify(SignatureSuite.RsaPssSha384, pki.Signer, Data, s384));
        Assert.False(SuiteAlgorithms.Verify(SignatureSuite.RsaPssSha384, pki.Signer, Data, s256));

        var flipped = (byte[])s256.Clone();
        flipped[10] ^= 1;
        Assert.False(SuiteAlgorithms.Verify(SignatureSuite.RsaPssSha256, pki.Signer, Data, flipped));
        Assert.False(SuiteAlgorithms.Verify(SignatureSuite.RsaPssSha256, pki.Signer, Data, s256.AsSpan(1)));
    }

    [Fact]
    public void Verify_separates_pss_from_pkcs1()
    {
        using var pki = Pki("RSA-2048");
        using var rsa = pki.Signer.GetRSAPrivateKey()!;
        var pkcs1 = rsa.SignData(Data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var pss = rsa.SignData(Data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

        Assert.True(SuiteAlgorithms.Verify(SignatureSuite.RsaPkcs1Sha256, pki.Signer, Data, pkcs1));
        Assert.False(SuiteAlgorithms.Verify(SignatureSuite.RsaPssSha256, pki.Signer, Data, pkcs1));
        Assert.False(SuiteAlgorithms.Verify(SignatureSuite.RsaPkcs1Sha256, pki.Signer, Data, pss));
    }

    [Fact]
    public void Verify_never_throws_for_an_incompatible_key()
    {
        using var pki = Pki("P-256");
        Assert.False(SuiteAlgorithms.Verify(SignatureSuite.RsaPssSha256, pki.Signer, Data, new byte[256]));
        Assert.False(SuiteAlgorithms.Verify(SignatureSuite.EcdsaP384Sha384, pki.Signer, Data, new byte[96]));
    }

    [Fact]
    public void Suite_checks_do_not_throw_for_a_certificate_with_an_invalid_public_key()
    {
        using var pki = Pki("P-256");
        var der = pki.Signer.RawData.ToArray();
        var point = pki.Signer.PublicKey.EncodedKeyValue.RawData;
        var at = der.AsSpan().IndexOf(point);
        Assert.True(at >= 0);
        der[at + point.Length - 1] ^= 0x01; // the point is no longer on the curve
        using var broken = X509CertificateLoader.LoadCertificate(der);

        Assert.False(SignatureSuites.IsCompatible(SignatureSuite.EcdsaP256Sha256, broken, out var reason));
        Assert.Equal("key-mismatch", reason);
        Assert.Null(SignatureSuites.DefaultFor(broken));
    }

    [Fact]
    public void TestPki_builds_the_chain_of_the_spec_profile()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 2));

        Assert.True(pki.Root.GetNameInfo(X509NameType.SimpleName, false).Length > 0);
        Assert.False(pki.Root.HasPrivateKey);
        Assert.Equal(2, pki.Intermediates.Count);
        Assert.All(pki.Intermediates, c => Assert.False(c.HasPrivateKey));
        Assert.True(pki.Signer.HasPrivateKey);

        var rootBc = pki.Root.Extensions.OfType<X509BasicConstraintsExtension>().Single();
        Assert.True(rootBc.CertificateAuthority);
        Assert.Equal(2, rootBc.PathLengthConstraint);

        var signerBc = pki.Signer.Extensions.OfType<X509BasicConstraintsExtension>().Single();
        Assert.False(signerBc.CertificateAuthority);
        var eku = pki.Signer.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single();
        Assert.Contains(eku.EnhancedKeyUsages.Cast<Oid>(), o => o.Value == TestPki.Eku);

        // Ordered from the signer's issuer towards the root.
        Assert.Equal(pki.Signer.IssuerName.RawData, pki.Intermediates[0].SubjectName.RawData);
        Assert.Equal(pki.Intermediates[0].IssuerName.RawData, pki.Intermediates[1].SubjectName.RawData);
        Assert.Equal(pki.Intermediates[1].IssuerName.RawData, pki.Root.SubjectName.RawData);
        Assert.Equal(pki.Root.SubjectName.RawData, pki.Root.IssuerName.RawData);
    }
}
