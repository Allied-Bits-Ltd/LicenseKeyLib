// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AlliedBits.LicenseKeyLib.Generation;
using AlliedBits.LicenseKeyLib.Tests.Support;

namespace AlliedBits.LicenseKeyLib.Tests.Generation;

public sealed class CertificateLicenseSignerPemTests : IDisposable
{
    private static readonly byte[] Data = "data to be signed"u8.ToArray();

    private readonly string _folder;

    public CertificateLicenseSignerPemTests()
    {
        _folder = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        Directory.CreateDirectory(_folder);
    }

    public enum KeyFormat
    {
        Pkcs8,
        EncryptedPkcs8,
        Traditional,
    }

    public void Dispose() => Directory.Delete(_folder, true);

    // ArgumentException appends " (Parameter ...)" to the detail code; DetailCodes removes it for any culture.
    private static string Code(Exception ex) => DetailCodes.Of(ex);

    private static string NewPassword() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(18));

    private static string CertificatesPem(params X509Certificate2[] certificates)
    {
        var text = new StringBuilder();
        foreach (var c in certificates)
        {
            text.Append(PemEncoding.Write("CERTIFICATE", c.RawData)).Append('\n');
        }

        return text.ToString();
    }

    private static string KeyPem(X509Certificate2 certificate, KeyFormat format, string? password = null)
    {
        using AsymmetricAlgorithm key = (AsymmetricAlgorithm?)certificate.GetECDsaPrivateKey() ?? certificate.GetRSAPrivateKey()!;
        return format switch
        {
            KeyFormat.Pkcs8 => key.ExportPkcs8PrivateKeyPem(),
            KeyFormat.EncryptedPkcs8 => key.ExportEncryptedPkcs8PrivateKeyPem(
                password,
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 10_000)),
            _ => key switch
            {
                ECDsa ec => ec.ExportECPrivateKeyPem(),
                RSA rsa => rsa.ExportRSAPrivateKeyPem(),
                _ => throw new InvalidOperationException(),
            },
        };
    }

    private static bool Verify(SignatureSuite suite, X509Certificate2 cert, byte[] signature)
    {
        var hash = suite switch
        {
            SignatureSuite.EcdsaP384Sha384 or SignatureSuite.RsaPssSha384 => HashAlgorithmName.SHA384,
            SignatureSuite.EcdsaP521Sha512 => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA256,
        };
        if (suite is SignatureSuite.EcdsaP256Sha256 or SignatureSuite.EcdsaP384Sha384 or SignatureSuite.EcdsaP521Sha512)
        {
            using var ec = cert.GetECDsaPublicKey()!;
            return ec.VerifyData(Data, signature, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        using var rsa = cert.GetRSAPublicKey()!;
        var padding = suite == SignatureSuite.RsaPkcs1Sha256 ? RSASignaturePadding.Pkcs1 : RSASignaturePadding.Pss;
        return rsa.VerifyData(Data, signature, hash, padding);
    }

    private string Write(string name, string text, bool bom = false)
    {
        var path = Path.Combine(_folder, name);
        File.WriteAllText(path, text, new UTF8Encoding(bom));
        return path;
    }

    [Theory]
    [InlineData("P-256", KeyFormat.Pkcs8)]
    [InlineData("P-256", KeyFormat.EncryptedPkcs8)]
    [InlineData("P-256", KeyFormat.Traditional)]
    [InlineData("RSA-2048", KeyFormat.Pkcs8)]
    [InlineData("RSA-2048", KeyFormat.EncryptedPkcs8)]
    [InlineData("RSA-2048", KeyFormat.Traditional)]
    public void Loads_each_key_format_and_signs(string keyName, KeyFormat format)
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerKey: keyName));
        var password = format == KeyFormat.EncryptedPkcs8 ? NewPassword() : null;
        var certPath = Write("signer.crt", CertificatesPem(pki.Signer));
        var keyPath = Write("signer.key", KeyPem(pki.Signer, format, password));

        using var signer = CertificateLicenseSigner.FromPemFiles(certPath, keyPath, password);
        Assert.Equal(pki.Signer.Thumbprint, signer.Certificate.Thumbprint);
        Assert.True(signer.Certificate.HasPrivateKey);
        Assert.Equal(SignatureSuites.DefaultFor(pki.Signer), signer.Suite);
        Assert.Empty(signer.CaCertificates);
        Assert.True(Verify(signer.Suite, pki.Signer, signer.Sign(Data)));
    }

    [Theory]
    [InlineData("P-256", SignatureSuite.EcdsaP256Sha256)]
    [InlineData("P-384", SignatureSuite.EcdsaP384Sha384)]
    [InlineData("P-521", SignatureSuite.EcdsaP521Sha512)]
    [InlineData("RSA-2048", SignatureSuite.RsaPssSha256)]
    [InlineData("RSA-2048", SignatureSuite.RsaPssSha384)]
    [InlineData("RSA-2048", SignatureSuite.RsaPkcs1Sha256)]
    public void Signs_with_every_suite(string keyName, SignatureSuite suite)
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerKey: keyName));
        var password = NewPassword();
        var certPath = Write("signer.crt", CertificatesPem(pki.Signer));
        var keyPath = Write("signer.key", KeyPem(pki.Signer, KeyFormat.EncryptedPkcs8, password));

        using var signer = CertificateLicenseSigner.FromPemFiles(certPath, keyPath, password, suite);
        Assert.Equal(suite, signer.Suite);
        Assert.True(Verify(suite, pki.Signer, signer.Sign(Data)));
        Assert.True(Verify(suite, pki.Signer, signer.Sign(Data)));
    }

    [Theory]
    [InlineData(0, 1, 2)]
    [InlineData(2, 1, 0)]
    [InlineData(1, 2, 0)]
    [InlineData(2, 0, 1)]
    public void Embeds_the_intermediate_but_never_the_root_in_any_order(int first, int second, int third)
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        X509Certificate2[] all = [pki.Signer, pki.Intermediates[0], pki.Root];
        var certPath = Write("chain.pem", CertificatesPem(all[first], all[second], all[third]));
        var keyPath = Write("signer.key", KeyPem(pki.Signer, KeyFormat.Pkcs8));

        var signer = CertificateLicenseSigner.FromPemFiles(certPath, keyPath);
        X509Certificate2 ca;
        try
        {
            Assert.Equal(pki.Signer.Thumbprint, signer.Certificate.Thumbprint);
            ca = Assert.Single(signer.CaCertificates);
            Assert.Equal(pki.Intermediates[0].Thumbprint, ca.Thumbprint);
            Assert.True(Verify(signer.Suite, pki.Signer, signer.Sign(Data)));
        }
        finally
        {
            signer.Dispose();
        }

        // The signer owns what it keeps.
        Assert.Throws<CryptographicException>(() => ca.GetPublicKey());
    }

    [Fact]
    public void Follows_two_intermediates_and_ignores_unrelated_certificates()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 2));
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var unrelated = new CertificateRequest("CN=Unrelated CA", otherKey, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var certPath = Write(
            "chain.pem",
            "Bag Attributes and other text\n" +
            CertificatesPem(unrelated, pki.Intermediates[1], pki.Root) +
            "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n" +
            CertificatesPem(pki.Signer, pki.Intermediates[0]));
        var keyPath = Write("signer.key", KeyPem(pki.Signer, KeyFormat.Pkcs8));

        using var signer = CertificateLicenseSigner.FromPemFiles(certPath, keyPath);
        Assert.Equal(2, signer.CaCertificates.Count);
        Assert.Equal(pki.Intermediates[0].Thumbprint, signer.CaCertificates[0].Thumbprint);
        Assert.Equal(pki.Intermediates[1].Thumbprint, signer.CaCertificates[1].Thumbprint);
    }

    [Fact]
    public void Accepts_files_with_a_byte_order_mark()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        var password = NewPassword();
        var certPath = Write("chain.pem", CertificatesPem(pki.Signer, pki.Intermediates[0]), bom: true);
        var keyPath = Write("signer.key", KeyPem(pki.Signer, KeyFormat.EncryptedPkcs8, password), bom: true);
        Assert.Equal(0xEF, File.ReadAllBytes(certPath)[0]);
        Assert.Equal(0xEF, File.ReadAllBytes(keyPath)[0]);

        using var signer = CertificateLicenseSigner.FromPemFiles(certPath, keyPath, password);
        Assert.Single(signer.CaCertificates);
        Assert.True(Verify(signer.Suite, pki.Signer, signer.Sign(Data)));
    }

    [Fact]
    public void Accepts_one_file_with_the_certificates_and_the_key()
    {
        using var pki = TestPki.Create();
        var path = Write("signer.pem", KeyPem(pki.Signer, KeyFormat.Traditional) + "\n" + CertificatesPem(pki.Signer, pki.Root));

        using var signer = CertificateLicenseSigner.FromPemFiles(path, path);
        Assert.Equal(pki.Signer.Thumbprint, signer.Certificate.Thumbprint);
        Assert.Empty(signer.CaCertificates);
    }

    [Fact]
    public void A_key_that_matches_no_certificate_is_refused()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        using var other = TestPki.Create();
        var certPath = Write("chain.pem", CertificatesPem(pki.Signer, pki.Intermediates[0], pki.Root));
        var keyPath = Write("other.key", KeyPem(other.Signer, KeyFormat.Pkcs8));

        var ex = Assert.Throws<InvalidOperationException>(() => CertificateLicenseSigner.FromPemFiles(certPath, keyPath));
        Assert.Equal("key-mismatch", ex.Message);
    }

    [Fact]
    public void An_rsa_key_with_only_ec_certificates_is_refused()
    {
        using var pki = TestPki.Create();
        using var rsa = TestPki.Create(new TestPkiOptions(SignerKey: "RSA-2048"));
        var certPath = Write("signer.crt", CertificatesPem(pki.Signer));
        var keyPath = Write("other.key", KeyPem(rsa.Signer, KeyFormat.Traditional));

        var ex = Assert.Throws<InvalidOperationException>(() => CertificateLicenseSigner.FromPemFiles(certPath, keyPath));
        Assert.Equal("key-mismatch", ex.Message);
    }

    [Fact]
    public void Two_key_blocks_are_refused()
    {
        using var pki = TestPki.Create();
        var certPath = Write("signer.crt", CertificatesPem(pki.Signer));
        var key = KeyPem(pki.Signer, KeyFormat.Pkcs8);
        var keyPath = Write("signer.key", key + "\n" + KeyPem(pki.Signer, KeyFormat.Traditional));

        var ex = Assert.Throws<InvalidOperationException>(() => CertificateLicenseSigner.FromPemFiles(certPath, keyPath));
        Assert.Equal("multiple-private-keys", ex.Message);
    }

    [Fact]
    public void A_key_file_without_a_key_block_is_refused()
    {
        using var pki = TestPki.Create();
        var certPath = Write("signer.crt", CertificatesPem(pki.Signer));

        var ex = Assert.Throws<InvalidOperationException>(() => CertificateLicenseSigner.FromPemFiles(certPath, certPath));
        Assert.Equal("no-private-key", ex.Message);
    }

    [Fact]
    public void A_certificate_file_without_a_certificate_is_refused()
    {
        using var pki = TestPki.Create();
        var keyPath = Write("signer.key", KeyPem(pki.Signer, KeyFormat.Pkcs8));

        var ex = Assert.Throws<InvalidOperationException>(() => CertificateLicenseSigner.FromPemFiles(keyPath, keyPath));
        Assert.Equal("certificate-not-found", ex.Message);
    }

    [Fact]
    public void An_encrypted_key_without_a_password_is_refused()
    {
        using var pki = TestPki.Create();
        var certPath = Write("signer.crt", CertificatesPem(pki.Signer));
        var keyPath = Write("signer.key", KeyPem(pki.Signer, KeyFormat.EncryptedPkcs8, NewPassword()));

        var ex = Assert.Throws<ArgumentException>(() => CertificateLicenseSigner.FromPemFiles(certPath, keyPath));
        Assert.Equal("password-required", Code(ex));
        Assert.Equal("password", ex.ParamName);
    }

    [Theory]
    [InlineData("P-256")]
    [InlineData("RSA-2048")]
    public void A_wrong_password_does_not_leak_either_password(string keyName)
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerKey: keyName));
        var right = NewPassword();
        var wrong = NewPassword();
        var certPath = Write("signer.crt", CertificatesPem(pki.Signer));
        var keyPath = Write("signer.key", KeyPem(pki.Signer, KeyFormat.EncryptedPkcs8, right));

        var ex = Assert.ThrowsAny<CryptographicException>(() => CertificateLicenseSigner.FromPemFiles(certPath, keyPath, wrong));
        Assert.DoesNotContain(wrong, ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(wrong, ex.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(right, ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(right, ex.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void A_legacy_encrypted_key_is_refused()
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerKey: "RSA-2048"));
        var certPath = Write("signer.crt", CertificatesPem(pki.Signer));
        const string Label = "RSA PRIVATE KEY";
        var keyPath = Write(
            "signer.key",
            $"-----BEGIN {Label}-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n" +
            Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)) + $"\n-----END {Label}-----\n");

        var ex = Assert.Throws<ArgumentException>(() => CertificateLicenseSigner.FromPemFiles(certPath, keyPath, NewPassword()));
        Assert.Equal("unsupported-key-format", Code(ex));
    }

    [Fact]
    public void Another_private_key_type_is_refused()
    {
        using var pki = TestPki.Create();
        var certPath = Write("signer.crt", CertificatesPem(pki.Signer));
        var keyPath = Write("signer.key", PemEncoding.WriteString("OPENSSH PRIVATE KEY", RandomNumberGenerator.GetBytes(64)));

        var ex = Assert.Throws<ArgumentException>(() => CertificateLicenseSigner.FromPemFiles(certPath, keyPath));
        Assert.Equal("unsupported-key-format", Code(ex));
    }

    [Fact]
    public void A_suite_that_does_not_fit_the_key_is_refused()
    {
        using var pki = TestPki.Create();
        var certPath = Write("signer.crt", CertificatesPem(pki.Signer));
        var keyPath = Write("signer.key", KeyPem(pki.Signer, KeyFormat.Pkcs8));

        var ex = Assert.Throws<ArgumentException>(
            () => CertificateLicenseSigner.FromPemFiles(certPath, keyPath, suite: SignatureSuite.EcdsaP384Sha384));
        Assert.Equal("key-mismatch", Code(ex));
    }

    [Fact]
    public void Null_or_empty_paths_are_refused()
    {
        Assert.ThrowsAny<ArgumentException>(() => CertificateLicenseSigner.FromPemFiles(null!, "k"));
        Assert.ThrowsAny<ArgumentException>(() => CertificateLicenseSigner.FromPemFiles("c", string.Empty));
    }

    [Fact]
    public void A_generated_key_validates_as_authentic()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        var password = NewPassword();
        var certPath = Write("chain.pem", CertificatesPem(pki.Root, pki.Signer, pki.Intermediates[0]));
        var keyPath = Write("signer.key", KeyPem(pki.Signer, KeyFormat.EncryptedPkcs8, password));
        var policy = TestKeys.Policy(pki);

        using var signer = CertificateLicenseSigner.FromPemFiles(certPath, keyPath, password);
        var generator = new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions
        {
            SignerEku = TestPki.Eku,
            SelfCheckPolicy = policy,
        });
        var data = new LicenseData
        {
            ProductId = 7,
            LicenseTypeId = 2,
            LicenseId = 1001,
            IssueDate = generator.Today,
            Seats = 3,
            LicenseeName = "ACME Ltd.",
        };

        var result = new LicenseKeyValidator(policy).Validate(generator.Generate(data));
        Assert.Equal(LicenseValidationStatus.Authentic, result.Status);
        Assert.Equal(data, result.License!.Data);
    }
    [Theory]
    [InlineData(KeyFormat.Pkcs8)]
    [InlineData(KeyFormat.EncryptedPkcs8)]
    public void Loads_an_rsa_signer_under_an_ec_root(KeyFormat format)
    {
        // The EC root makes the PKCS#8 import try ECDsa first and fall back to RSA.
        using var pki = TestPki.Create(new TestPkiOptions(SignerKey: "RSA-2048"));
        var password = format == KeyFormat.EncryptedPkcs8 ? NewPassword() : null;
        var certPath = Write("chain.pem", CertificatesPem(pki.Root, pki.Signer));
        var keyPath = Write("signer.key", KeyPem(pki.Signer, format, password));

        using var signer = CertificateLicenseSigner.FromPemFiles(certPath, keyPath, password);
        Assert.Equal(pki.Signer.Thumbprint, signer.Certificate.Thumbprint);
        Assert.Equal(SignatureSuite.RsaPssSha256, signer.Suite);
        Assert.Empty(signer.CaCertificates);
        Assert.True(Verify(signer.Suite, pki.Signer, signer.Sign(Data)));
    }

    [Fact]
    public void A_signer_listed_twice_is_taken_once()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        var certPath = Write("chain.pem", CertificatesPem(pki.Signer, pki.Signer, pki.Intermediates[0], pki.Root));
        var keyPath = Write("signer.key", KeyPem(pki.Signer, KeyFormat.Pkcs8));

        using var signer = CertificateLicenseSigner.FromPemFiles(certPath, keyPath);
        Assert.Equal(pki.Signer.Thumbprint, signer.Certificate.Thumbprint);
        var ca = Assert.Single(signer.CaCertificates);
        Assert.Equal(pki.Intermediates[0].Thumbprint, ca.Thumbprint);
    }

    [Fact]
    public void Two_different_certificates_for_the_key_are_refused()
    {
        using var pki = TestPki.Create();
        using var key = pki.Signer.GetECDsaPrivateKey()!;
        using var renewed = new CertificateRequest("CN=Test Signer renewed", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var certPath = Write("chain.pem", CertificatesPem(pki.Signer, renewed));
        var keyPath = Write("signer.key", KeyPem(pki.Signer, KeyFormat.Pkcs8));

        var ex = Assert.Throws<InvalidOperationException>(() => CertificateLicenseSigner.FromPemFiles(certPath, keyPath));
        Assert.Equal("multiple-certificates", ex.Message);
    }

    [Fact]
    public void A_byte_order_mark_before_a_later_block_is_ignored()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        var first = Write("signer.crt", CertificatesPem(pki.Signer), bom: true);
        var second = Write("ca.crt", CertificatesPem(pki.Intermediates[0]), bom: true);
        var certPath = Path.Combine(_folder, "chain.pem");
        File.WriteAllBytes(certPath, [.. File.ReadAllBytes(first), .. File.ReadAllBytes(second)]);
        var keyPath = Write("signer.key", KeyPem(pki.Signer, KeyFormat.Pkcs8));

        using var signer = CertificateLicenseSigner.FromPemFiles(certPath, keyPath);
        var ca = Assert.Single(signer.CaCertificates);
        Assert.Equal(pki.Intermediates[0].Thumbprint, ca.Thumbprint);
    }

    [Fact]
    public void A_password_for_an_unencrypted_key_is_ignored()
    {
        using var pki = TestPki.Create();
        var certPath = Write("signer.crt", CertificatesPem(pki.Signer));
        var keyPath = Write("signer.key", KeyPem(pki.Signer, KeyFormat.Pkcs8));

        using var signer = CertificateLicenseSigner.FromPemFiles(certPath, keyPath, NewPassword());
        Assert.True(Verify(signer.Suite, pki.Signer, signer.Sign(Data)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_utf16_file_is_refused(bool keyFile)
    {
        using var pki = TestPki.Create();
        var certText = CertificatesPem(pki.Signer);
        var keyText = KeyPem(pki.Signer, KeyFormat.Pkcs8);
        var certPath = Path.Combine(_folder, "signer.crt");
        var keyPath = Path.Combine(_folder, "signer.key");
        File.WriteAllText(certPath, certText, keyFile ? new UTF8Encoding(false) : Encoding.Unicode);
        File.WriteAllText(keyPath, keyText, keyFile ? Encoding.BigEndianUnicode : new UTF8Encoding(false));

        var ex = Assert.Throws<ArgumentException>(() => CertificateLicenseSigner.FromPemFiles(certPath, keyPath));
        Assert.Equal("unsupported-encoding", Code(ex));
        Assert.Equal(keyFile ? "privateKeyPath" : "certificatePath", ex.ParamName);
    }

    [Fact]
    public void A_proc_type_line_outside_the_key_block_is_ignored()
    {
        using var pki = TestPki.Create();
        var certPath = Write("signer.crt", CertificatesPem(pki.Signer));
        var keyPath = Write("signer.key", "Notes: Proc-Type: 4,ENCRYPTED is not used here.\n" + KeyPem(pki.Signer, KeyFormat.Pkcs8));

        using var signer = CertificateLicenseSigner.FromPemFiles(certPath, keyPath);
        Assert.True(Verify(signer.Suite, pki.Signer, signer.Sign(Data)));
    }

    [Fact]
    public void An_rsa_certificate_without_null_algorithm_parameters_matches_its_key()
    {
        // Equivalent public-key encodings must match: this certificate's AlgorithmIdentifier omits the NULL parameters.
        using var rsa = RSA.Create(2048);
        var standard = PublicKey.CreateFromSubjectPublicKeyInfo(rsa.ExportSubjectPublicKeyInfo(), out _);
        var withoutNull = new PublicKey(standard.Oid, null, standard.EncodedKeyValue);
        var request = new CertificateRequest(new X500DistinguishedName("CN=Test Signer"), withoutNull, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        using var certificate = request.Create(
            request.SubjectName,
            X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1),
            [1, 2, 3, 4]);
        Assert.False(certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(rsa.ExportSubjectPublicKeyInfo()));
        var certPath = Write("signer.crt", CertificatesPem(certificate));
        var keyPath = Write("signer.key", rsa.ExportPkcs8PrivateKeyPem());

        using var signer = CertificateLicenseSigner.FromPemFiles(certPath, keyPath);
        Assert.Equal(certificate.Thumbprint, signer.Certificate.Thumbprint);
        using var publicKey = RSA.Create();
        publicKey.ImportSubjectPublicKeyInfo(rsa.ExportSubjectPublicKeyInfo(), out _);
        Assert.True(publicKey.VerifyData(Data, signer.Sign(Data), HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
    }
}
