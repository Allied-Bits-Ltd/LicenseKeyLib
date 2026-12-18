// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AlliedBits.LicenseKeyLib.Generation;
using AlliedBits.LicenseKeyLib.Tests.Support;

namespace AlliedBits.LicenseKeyLib.Tests.Generation;

public class CertificateLicenseSignerTests
{
    private static readonly byte[] Data = "data to be signed"u8.ToArray();

    private static string NewPassword() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(18));

    private static string NewFolder()
    {
        var folder = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        Directory.CreateDirectory(folder);
        return folder;
    }

    private static void WritePfx(string path, string password, params X509Certificate2[] certificates)
    {
        var collection = new X509Certificate2Collection();
        foreach (var c in certificates)
        {
            collection.Add(c);
        }

        File.WriteAllBytes(path, collection.Export(X509ContentType.Pkcs12, password)!);
    }

    private static bool Verify(SignatureSuite suite, X509Certificate2 cert, byte[] signature)
    {
        switch (suite)
        {
            case SignatureSuite.EcdsaP256Sha256:
            case SignatureSuite.EcdsaP384Sha384:
            case SignatureSuite.EcdsaP521Sha512:
                var hash = suite switch
                {
                    SignatureSuite.EcdsaP256Sha256 => HashAlgorithmName.SHA256,
                    SignatureSuite.EcdsaP384Sha384 => HashAlgorithmName.SHA384,
                    _ => HashAlgorithmName.SHA512,
                };
                using (var ec = cert.GetECDsaPublicKey()!)
                {
                    return ec.VerifyData(Data, signature, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                }

            default:
                using (var rsa = cert.GetRSAPublicKey()!)
                {
                    return suite switch
                    {
                        SignatureSuite.RsaPssSha256 => rsa.VerifyData(Data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
                        SignatureSuite.RsaPssSha384 => rsa.VerifyData(Data, signature, HashAlgorithmName.SHA384, RSASignaturePadding.Pss),
                        _ => rsa.VerifyData(Data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                    };
                }
        }
    }

    [Theory]
    [InlineData("P-256", SignatureSuite.EcdsaP256Sha256)]
    [InlineData("P-384", SignatureSuite.EcdsaP384Sha384)]
    [InlineData("P-521", SignatureSuite.EcdsaP521Sha512)]
    [InlineData("RSA-2048", SignatureSuite.RsaPssSha256)]
    [InlineData("RSA-2048", SignatureSuite.RsaPssSha384)]
    [InlineData("RSA-2048", SignatureSuite.RsaPkcs1Sha256)]
    public void Signs_and_the_signature_verifies(string key, SignatureSuite suite)
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerKey: key));
        using var signer = CertificateLicenseSigner.FromCertificate(pki.Signer, suite: suite);
        Assert.Equal(suite, signer.Suite);
        var signature = signer.Sign(Data);
        Assert.True(Verify(suite, pki.Signer, signature));
    }

    [Fact]
    public void FromCertificate_uses_the_default_suite_and_copies_the_ca_list()
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerKey: "P-384", Intermediates: 1));
        var list = new List<X509Certificate2>(pki.Intermediates);
        using var signer = CertificateLicenseSigner.FromCertificate(pki.Signer, list);
        list.Clear();
        Assert.Equal(SignatureSuite.EcdsaP384Sha384, signer.Suite);
        Assert.Single(signer.CaCertificates);
        Assert.Same(pki.Signer, signer.Certificate);
    }

    [Fact]
    public void FromCertificate_refuses_a_certificate_without_a_private_key()
    {
        using var pki = TestPki.Create();
        var ex = Assert.Throws<ArgumentException>(() => CertificateLicenseSigner.FromCertificate(pki.Root));
        Assert.StartsWith("no-private-key", ex.Message);
    }

    [Fact]
    public void FromCertificate_refuses_a_suite_that_does_not_fit_the_key()
    {
        using var pki = TestPki.Create();
        var ex = Assert.Throws<ArgumentException>(() => CertificateLicenseSigner.FromCertificate(pki.Signer, suite: SignatureSuite.EcdsaP384Sha384));
        Assert.StartsWith("key-mismatch", ex.Message);
    }

    [Fact]
    public void FromCertificate_refuses_a_key_without_a_default_suite()
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerKey: "RSA-1024"));
        var ex = Assert.Throws<ArgumentException>(() => CertificateLicenseSigner.FromCertificate(pki.Signer));
        Assert.StartsWith("no-default-suite", ex.Message);
    }

    [Fact]
    public void Dispose_leaves_the_callers_certificates_alone_and_Sign_then_throws()
    {
        using var pki = TestPki.Create();
        var signer = CertificateLicenseSigner.FromCertificate(pki.Signer);
        signer.Dispose();
        signer.Dispose();
        Assert.True(pki.Signer.HasPrivateKey);
        using (var key = pki.Signer.GetECDsaPrivateKey())
        {
            Assert.NotNull(key);
        }

        Assert.Throws<ObjectDisposedException>(() => signer.Sign(Data));
    }

    [Fact]
    public void Dispose_disposes_owned_certificates()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        var signerCopy = X509CertificateLoader.LoadCertificate(pki.Signer.RawData);
        using var withKey = pki.Signer.GetECDsaPrivateKey()!;
        var signerWithKey = signerCopy.CopyWithPrivateKey(withKey);
        signerCopy.Dispose();
        var ca = X509CertificateLoader.LoadCertificate(pki.Intermediates[0].RawData);
        var signer = CertificateLicenseSigner.FromCertificate(signerWithKey, [ca], ownsCertificates: true);
        signer.Dispose();
        Assert.Throws<CryptographicException>(() => signerWithKey.GetECDsaPrivateKey());
        Assert.Throws<CryptographicException>(() => ca.GetPublicKey());
    }

    [Fact]
    public void FromPkcs12File_with_a_chain_embeds_the_intermediates_but_never_the_root()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 2));
        var password = NewPassword();
        var folder = NewFolder();
        try
        {
            var path = Path.Combine(folder, "signer.pfx");
            // Mixed order on purpose; the root is in the file as openssl's -chain would write it.
            WritePfx(path, password, pki.Root, pki.Intermediates[1], pki.Signer, pki.Intermediates[0]);
            using var signer = CertificateLicenseSigner.FromPkcs12File(path, password);
            Assert.Equal(2, signer.CaCertificates.Count);
            Assert.Equal(pki.Intermediates[0].Thumbprint, signer.CaCertificates[0].Thumbprint);
            Assert.Equal(pki.Intermediates[1].Thumbprint, signer.CaCertificates[1].Thumbprint);
            Assert.DoesNotContain(signer.CaCertificates, c => c.Thumbprint == pki.Root.Thumbprint);
            Assert.Equal(pki.Signer.Thumbprint, signer.Certificate.Thumbprint);
            Assert.True(Verify(signer.Suite, signer.Certificate, signer.Sign(Data)));
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }

    [Fact]
    public void FromPkcs12File_with_one_intermediate_keeps_only_the_intermediate()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        var password = NewPassword();
        var folder = NewFolder();
        try
        {
            var path = Path.Combine(folder, "signer.pfx");
            WritePfx(path, password, pki.Signer, pki.Intermediates[0], pki.Root);
            using var signer = CertificateLicenseSigner.FromPkcs12File(path, password);
            var ca = Assert.Single(signer.CaCertificates);
            Assert.Equal(pki.Intermediates[0].Thumbprint, ca.Thumbprint);
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }

    [Fact]
    public void FromPkcs12File_with_two_private_keys_is_refused()
    {
        using var first = TestPki.Create();
        using var second = TestPki.Create();
        var password = NewPassword();
        var folder = NewFolder();
        try
        {
            var path = Path.Combine(folder, "two.pfx");
            WritePfx(path, password, first.Signer, second.Signer);
            var ex = Assert.Throws<InvalidOperationException>(() => CertificateLicenseSigner.FromPkcs12File(path, password));
            Assert.Equal("multiple-private-keys", ex.Message);
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }

    [Fact]
    public void FromPkcs12File_without_a_private_key_is_refused()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        var password = NewPassword();
        var folder = NewFolder();
        try
        {
            var path = Path.Combine(folder, "none.pfx");
            WritePfx(path, password, pki.Intermediates[0], pki.Root);
            var ex = Assert.Throws<InvalidOperationException>(() => CertificateLicenseSigner.FromPkcs12File(path, password));
            Assert.Equal("no-private-key", ex.Message);
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }

    [Fact]
    public void FromPkcs12File_with_a_wrong_password_does_not_leak_either_password()
    {
        using var pki = TestPki.Create();
        var right = NewPassword();
        var wrong = NewPassword();
        var folder = NewFolder();
        try
        {
            var path = Path.Combine(folder, "signer.pfx");
            WritePfx(path, right, pki.Signer);
            var ex = Assert.ThrowsAny<CryptographicException>(() => CertificateLicenseSigner.FromPkcs12File(path, wrong));
            Assert.DoesNotContain(wrong, ex.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(wrong, ex.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain(right, ex.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(right, ex.ToString(), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }

    [Fact]
    public void NormalizeThumbprint_keeps_hex_digits_only()
    {
        const string digits = "ABCDEF0123456789ABCDEF0123456789ABCDEF01";
        var messy = "\u200e" + string.Join(" ", Enumerable.Range(0, 20).Select(i => digits.Substring(i * 2, 2).ToLowerInvariant()));
        Assert.Equal(digits, CertificateLicenseSigner.NormalizeThumbprint(messy));
        Assert.Equal(digits, CertificateLicenseSigner.NormalizeThumbprint(string.Join(":", Enumerable.Range(0, 20).Select(i => digits.Substring(i * 2, 2)))));
        var sha256 = digits + digits[..24];
        Assert.Equal(sha256, CertificateLicenseSigner.NormalizeThumbprint(sha256.ToLowerInvariant()));
    }

    [Theory]
    [InlineData(39)]
    [InlineData(41)]
    [InlineData(0)]
    [InlineData(63)]
    public void NormalizeThumbprint_refuses_other_lengths(int length)
    {
        var ex = Assert.Throws<ArgumentException>(() => CertificateLicenseSigner.NormalizeThumbprint(new string('A', length)));
        Assert.StartsWith("thumbprint", ex.Message);
    }

    [Fact]
    public void FromCertificate_refuses_a_null_or_self_issued_ca_certificate_and_disposes_owned_ones()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        var ex = Assert.Throws<ArgumentException>(
            () => CertificateLicenseSigner.FromCertificate(pki.Signer, [pki.Intermediates[0], null!]));
        Assert.StartsWith("null-ca-certificate", ex.Message);
        Assert.Equal("caCertificates", ex.ParamName);

        ex = Assert.Throws<ArgumentException>(
            () => CertificateLicenseSigner.FromCertificate(pki.Signer, [pki.Intermediates[0], pki.Root]));
        Assert.StartsWith("root-in-ca-certificates", ex.Message);

        // Owned: the signer certificate and the CA certificates are disposed on the refusal path.
        var signerCopy = X509CertificateLoader.LoadCertificate(pki.Signer.RawData);
        using var key = pki.Signer.GetECDsaPrivateKey()!;
        var owned = signerCopy.CopyWithPrivateKey(key);
        signerCopy.Dispose();
        var ca = X509CertificateLoader.LoadCertificate(pki.Intermediates[0].RawData);
        var root = X509CertificateLoader.LoadCertificate(pki.Root.RawData);
        Assert.Throws<ArgumentException>(() => CertificateLicenseSigner.FromCertificate(owned, [ca, root], ownsCertificates: true));
        Assert.Throws<CryptographicException>(() => owned.GetECDsaPrivateKey());
        Assert.Throws<CryptographicException>(() => ca.GetPublicKey());
        Assert.Throws<CryptographicException>(() => root.GetPublicKey());
    }

    [Fact]
    public void FromStore_refuses_a_bad_ca_list_before_touching_the_store_and_disposes_it()
    {
        using var pki = TestPki.Create();
        var root = X509CertificateLoader.LoadCertificate(pki.Root.RawData);
        var ex = Assert.Throws<ArgumentException>(
            () => CertificateLicenseSigner.FromStore(StoreLocation.CurrentUser, new string('A', 40), [root]));
        Assert.StartsWith("root-in-ca-certificates", ex.Message);
        Assert.Throws<CryptographicException>(() => root.GetPublicKey());
        ex = Assert.Throws<ArgumentException>(
            () => CertificateLicenseSigner.FromStore(StoreLocation.CurrentUser, new string('A', 40), [null!]));
        Assert.StartsWith("null-ca-certificate", ex.Message);
    }

    [Fact]
    public void FromStore_reports_a_malformed_thumbprint_with_its_own_parameter_name()
    {
        var ex = Assert.Throws<ArgumentException>(() => CertificateLicenseSigner.FromStore(StoreLocation.CurrentUser, "12"));
        Assert.Equal("thumbprint", ex.ParamName);
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void FromStore_finds_signs_and_the_certificate_and_key_are_removed()
    {
        Assert.SkipUnless(
            OperatingSystem.IsWindows() && Environment.GetEnvironmentVariable("LICENSEKEYLIB_STORE_TESTS") == "1",
            "Set LICENSEKEYLIB_STORE_TESTS=1 on Windows to run the certificate store test.");

        var name = "LicenseKeyLib-test-" + Guid.NewGuid();
        var key = CngKey.Create(
            CngAlgorithm.ECDsaP256,
            name,
            new CngKeyCreationParameters { ExportPolicy = CngExportPolicies.None, KeyCreationOptions = CngKeyCreationOptions.None });
        try
        {
            using var ecdsa = new ECDsaCng(key);
            var request = new CertificateRequest("CN=LicenseKeyLib store test", ecdsa, HashAlgorithmName.SHA256);
            using var selfSigned = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            using var publicOnly = X509CertificateLoader.LoadCertificate(selfSigned.RawData);
            using var stored = publicOnly.CopyWithPrivateKey(ecdsa);
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            var added = false;
            try
            {
                store.Add(stored);
                added = true;

                var spaced = string.Join(" ", Enumerable.Range(0, 20).Select(i => stored.Thumbprint.Substring(i * 2, 2)));
                using (var signer = CertificateLicenseSigner.FromStore(StoreLocation.CurrentUser, spaced))
                {
                    Assert.True(Verify(signer.Suite, signer.Certificate, signer.Sign(Data)));
                }

                var missing = Assert.Throws<InvalidOperationException>(
                    () => CertificateLicenseSigner.FromStore(StoreLocation.CurrentUser, new string('0', 40)));
                Assert.Equal("certificate-not-found", missing.Message);
            }
            finally
            {
                if (added)
                {
                    store.Remove(stored);
                }
            }
        }
        finally
        {
            key.Delete();
            key.Dispose();
        }

        Assert.False(CngKey.Exists(name));
    }
}
