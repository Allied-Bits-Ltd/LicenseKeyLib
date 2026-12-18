// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AlliedBits.LicenseKeyLib.Tests.Support;

namespace AlliedBits.LicenseKeyLib.Tests.Format;

public class EnvelopeCodecTests
{
    private static readonly DateOnly Issue = new(2027, 1, 10);

    private static LicenseData Data() => new()
    {
        ProductId = 1,
        LicenseTypeId = 1,
        LicenseId = 42,
        IssueDate = Issue,
        Seats = 5,
        LicenseeName = "ACME Ltd.",
        OrderInformation = "Order 17",
        CustomData = new byte[] { 1, 2, 3 },
    };

    private static byte[] Label() => System.Text.Encoding.ASCII.GetBytes("AlliedBits.LicenseKeyLib/LicenseV1\0");

    // Extracts the raw encoded SubjectPublicKeyInfo from a certificate DER: Certificate -> tbsCertificate -> 7th element.
    private static byte[] SpkiOf(byte[] certificateDer)
    {
        var certificate = new System.Formats.Asn1.AsnReader(certificateDer, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
        var tbs = certificate.ReadSequence();
        if (tbs.PeekTag().HasSameClassAndValue(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0)))
        {
            tbs.ReadEncodedValue(); // version
        }

        for (var i = 0; i < 5; i++)
        {
            tbs.ReadEncodedValue(); // serial, signature algorithm, issuer, validity, subject
        }

        return tbs.ReadEncodedValue().ToArray();
    }

    private static byte[] Hex(string hex) => Convert.FromHexString(hex.Replace(" ", string.Empty));

    private static CodecError ReadError(byte[] bytes)
    {
        Assert.False(EnvelopeCodec.TryReadHeader(bytes, out _, out var error));
        return error;
    }

    private static ArgumentException Refused(Action action) => Assert.ThrowsAny<ArgumentException>(action);

    [Fact]
    public void Embedded_header_has_the_exact_bytes_and_the_label_comes_first()
    {
        using var pki = TestPki.Create();
        var key = UnsignedLicenseKey.Create(Data(), SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, pki.Signer);
        var der = pki.Signer.RawData;
        var signed = key.DataToSign.ToArray();

        Assert.True(signed.AsSpan(0, 35).SequenceEqual(Label()));
        Assert.Equal(35, Label().Length);
        Assert.Equal("52E6EF6401000101", Convert.ToHexString(signed.AsSpan(35, 8)));
        // Signer certificate length is a varint (2 bytes for a DER between 128 and 16383 bytes).
        var pos = 43;
        Assert.True(VarInt.TryRead(signed, ref pos, out var length));
        Assert.Equal((ulong)der.Length, length);
        Assert.True(signed.AsSpan(pos, der.Length).SequenceEqual(der));
    }

    [Fact]
    public void Referenced_header_carries_the_spki_hash_prefix()
    {
        using var pki = TestPki.Create();
        var key = UnsignedLicenseKey.Create(Data(), SignatureSuite.EcdsaP256Sha256, SignerMode.Referenced, pki.Signer);
        var signed = key.DataToSign.ToArray();
        var expected = SHA256.HashData(SpkiOf(pki.Signer.RawData))[..8];

        Assert.Equal("52E6EF64010101", Convert.ToHexString(signed.AsSpan(35, 7)));
        Assert.True(signed.AsSpan(42, 8).SequenceEqual(expected));
    }

    [Fact]
    public void Complete_appends_the_signature_without_the_label_and_refuses_a_wrong_length()
    {
        using var pki = TestPki.Create();
        var key = UnsignedLicenseKey.Create(Data(), SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, pki.Signer);
        Assert.Equal(64, key.SignatureLength);

        var signature = new byte[64];
        signature.AsSpan().Fill(0xAB);
        var complete = key.Complete(signature);

        Assert.True(complete.AsSpan(0, 4).SequenceEqual(FormatConstants.Magic));
        Assert.Equal(key.DataToSign.Length - 35 + 64, complete.Length);
        Assert.True(complete.AsSpan(complete.Length - 64).SequenceEqual(signature));
        Assert.True(complete.AsSpan(0, complete.Length - 64).SequenceEqual(key.DataToSign.Span[35..]));
        Assert.Equal(complete, key.Complete(signature));

        var ex = Assert.Throws<ArgumentException>(() => key.Complete(new byte[63]));
        Assert.StartsWith("signature-length", ex.Message);
        Assert.Throws<ArgumentException>(() => key.Complete(new byte[65]));
    }

    [Fact]
    public void Completed_key_text_starts_with_abkeys01()
    {
        using var pki = TestPki.Create();
        var key = UnsignedLicenseKey.Create(Data(), SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, pki.Signer);
        var text = LicenseKeyText.Encode(key.Complete(new byte[64]), LicenseKeyTextFormat.SingleLine);
        Assert.StartsWith("ABKEYS01", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(SignerMode.Embedded)]
    [InlineData(SignerMode.Referenced)]
    public void A_signed_key_round_trips_through_the_header_and_the_body_codec(SignerMode mode)
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        var data = Data();
        var unsigned = UnsignedLicenseKey.Create(
            data,
            SignatureSuite.EcdsaP256Sha256,
            mode,
            pki.Signer,
            mode == SignerMode.Embedded ? [pki.Intermediates[0]] : null);
        using var ecdsa = pki.Signer.GetECDsaPrivateKey()!;
        var signature = ecdsa.SignData(unsigned.DataToSign.Span, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var key = unsigned.Complete(signature);

        Assert.True(SuiteAlgorithms.Verify(SignatureSuite.EcdsaP256Sha256, pki.Signer, EnvelopeCodec.SignedData(key.AsSpan(0, key.Length - 64)), key.AsSpan(key.Length - 64)));
        Assert.True(EnvelopeCodec.TryReadHeader(key, out var header, out var error), error.Detail);
        Assert.Equal(mode, header.Mode);
        Assert.Equal(1, header.SuiteId);
        if (mode == SignerMode.Embedded)
        {
            Assert.Equal(2, header.Certificates.Count);
            Assert.True(header.Certificates[0].Span.SequenceEqual(pki.Signer.RawData));
            Assert.True(header.Certificates[1].Span.SequenceEqual(pki.Intermediates[0].RawData));
            Assert.True(header.ReferencedId.IsEmpty);
        }
        else
        {
            Assert.Empty(header.Certificates);
            Assert.Equal(8, header.ReferencedId.Length);
        }

        Assert.True(BodyCodec.TryRead(key.AsSpan(header.BodyStart, key.Length - 64 - header.BodyStart), out var read, out error), error.Detail);
        Assert.Equal(data, read);
    }

    [Fact]
    public void Header_certificates_are_slices_of_the_input()
    {
        using var pki = TestPki.Create();
        var key = UnsignedLicenseKey.Create(Data(), SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, pki.Signer).Complete(new byte[64]);
        Assert.True(EnvelopeCodec.TryReadHeader(key, out var header, out _));
        Assert.True(System.Runtime.InteropServices.MemoryMarshal.TryGetArray(header.Certificates[0], out var segment));
        Assert.Same(key, segment.Array);
    }

    [Fact]
    public void SignedData_is_the_label_followed_by_the_bytes()
    {
        var result = EnvelopeCodec.SignedData([1, 2, 3]);
        Assert.Equal(38, result.Length);
        Assert.True(result.AsSpan(0, 35).SequenceEqual(Label()));
        Assert.Equal(new byte[] { 1, 2, 3 }, result[35..]);
    }

    [Fact]
    public void Other_suites_and_signer_keys_give_their_signature_lengths()
    {
        using var pki = TestPki.Create(new TestPkiOptions(SignerKey: "P-384"));
        var key = UnsignedLicenseKey.Create(Data(), SignatureSuite.EcdsaP384Sha384, SignerMode.Embedded, pki.Signer);
        Assert.Equal(96, key.SignatureLength);
        using var rsa = TestPki.Create(new TestPkiOptions(SignerKey: "RSA-2048"));
        Assert.Equal(256, UnsignedLicenseKey.Create(Data(), SignatureSuite.RsaPssSha256, SignerMode.Embedded, rsa.Signer).SignatureLength);
    }

    [Fact]
    public void Create_refuses_a_self_signed_ca()
    {
        using var pki = TestPki.Create();
        var ex = Refused(() => UnsignedLicenseKey.Create(Data(), SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, pki.Signer, [pki.Root]));
        Assert.StartsWith("self-signed-in-key", ex.Message);
        Assert.Equal("caCertificates", ex.ParamName);
    }

    [Fact]
    public void Create_refuses_a_self_signed_signer_in_embedded_mode()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Self", key, HashAlgorithmName.SHA256);
        using var selfSigned = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var ex = Refused(() => UnsignedLicenseKey.Create(Data(), SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, selfSigned));
        Assert.StartsWith("self-signed-in-key", ex.Message);
        Assert.Equal("signerCertificate", ex.ParamName);
    }

    [Fact]
    public void Create_refuses_four_certificates()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 2));
        var ex = Refused(() => UnsignedLicenseKey.Create(
            Data(), SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, pki.Signer, [pki.Intermediates[0], pki.Intermediates[1], pki.Root]));
        Assert.StartsWith("certificate-count", ex.Message);
        Assert.Equal("caCertificates", ex.ParamName);

        // Three certificates are accepted.
        UnsignedLicenseKey.Create(Data(), SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, pki.Signer, [pki.Intermediates[0], pki.Intermediates[1]]);
    }

    [Fact]
    public void Create_refuses_a_key_that_does_not_fit_the_suite()
    {
        using var pki = TestPki.Create();
        var ex = Refused(() => UnsignedLicenseKey.Create(Data(), SignatureSuite.EcdsaP384Sha384, SignerMode.Embedded, pki.Signer));
        Assert.StartsWith("key-mismatch", ex.Message);
        Assert.Equal("signerCertificate", ex.ParamName);

        using var small = TestPki.Create(new TestPkiOptions(SignerKey: "RSA-1024"));
        ex = Refused(() => UnsignedLicenseKey.Create(Data(), SignatureSuite.RsaPssSha256, SignerMode.Embedded, small.Signer));
        Assert.StartsWith("rsa-key-size", ex.Message);
    }

    [Fact]
    public void Create_refuses_invalid_data_with_the_rule_code_only()
    {
        using var pki = TestPki.Create();
        var data = Data() with { ProductId = 0 };
        var ex = Refused(() => UnsignedLicenseKey.Create(data, SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, pki.Signer));
        Assert.StartsWith(LicenseDataRules.Check(data)!, ex.Message);
        Assert.Equal("data", ex.ParamName);
        Assert.DoesNotContain("ACME", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Create_refuses_certificates_in_referenced_mode()
    {
        using var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1));
        var ex = Refused(() => UnsignedLicenseKey.Create(
            Data(), SignatureSuite.EcdsaP256Sha256, SignerMode.Referenced, pki.Signer, [pki.Intermediates[0]]));
        Assert.StartsWith("referenced-with-certificates", ex.Message);
        Assert.Equal("caCertificates", ex.ParamName);
    }

    [Fact]
    public void Create_refuses_undefined_enum_values()
    {
        using var pki = TestPki.Create();
        Assert.Throws<ArgumentOutOfRangeException>(() => UnsignedLicenseKey.Create(Data(), (SignatureSuite)99, SignerMode.Embedded, pki.Signer));
        Assert.Throws<ArgumentOutOfRangeException>(() => UnsignedLicenseKey.Create(Data(), SignatureSuite.EcdsaP256Sha256, (SignerMode)2, pki.Signer));
    }

    [Fact]
    public void Create_refuses_a_certificate_longer_than_4096_bytes()
    {
        using var issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Big", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509Extension(new Oid("1.2.3.4.5"), new byte[5000], false));
        using var issued = request.Create(
            new X500DistinguishedName("CN=Issuer"),
            X509SignatureGenerator.CreateForECDsa(issuer),
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30),
            new byte[] { 1, 2, 3, 4 });
        Assert.True(issued.RawData.Length > 4096);

        var ex = Refused(() => UnsignedLicenseKey.Create(Data(), SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, issued));
        Assert.StartsWith("certificate-length", ex.Message);
    }

    [Fact]
    public void The_key_size_limit_is_exact()
    {
        using var pki = TestPki.Create();
        var overhead = UnsignedLicenseKey.FromBody([], SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, pki.Signer).DataToSign.Length - 35;
        var bodyLength = FormatConstants.MaxKeyBytes - 64 - overhead;

        var key = UnsignedLicenseKey.FromBody(new byte[bodyLength], SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, pki.Signer);
        Assert.Equal(16384, key.Complete(new byte[64]).Length);

        var ex = Assert.Throws<ArgumentException>(
            () => UnsignedLicenseKey.FromBody(new byte[bodyLength + 1], SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, pki.Signer));
        Assert.StartsWith("too-long", ex.Message);
        Assert.Equal("body", ex.ParamName);
    }

    [Fact]
    public void FromBody_skips_the_data_rules()
    {
        using var pki = TestPki.Create();
        var key = UnsignedLicenseKey.FromBody([0xFF, 0xFF], SignatureSuite.EcdsaP256Sha256, SignerMode.Embedded, pki.Signer);
        Assert.Equal(0xFF, key.DataToSign.Span[^1]);
        Assert.Throws<ArgumentException>(() => UnsignedLicenseKey.FromBody([1], SignatureSuite.EcdsaP384Sha384, SignerMode.Embedded, pki.Signer));
    }

    [Fact]
    public void TryReadHeader_reports_each_header_error()
    {
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "too-long"), ReadError(new byte[16385]));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "truncated"), ReadError([]));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "truncated"), ReadError(Hex("52 E6 EF 64 01 00")));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "bad-magic"), ReadError(Hex("52 E6 EF 65 01 00 01 01")));
        Assert.Equal(new CodecError(LicenseValidationStatus.UnsupportedFormatVersion, "version-2"), ReadError(Hex("52 E6 EF 64 02 00 01 01")));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "envelope-flags"), ReadError(Hex("52 E6 EF 64 01 02 01 01")));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "envelope-flags"), ReadError(Hex("52 E6 EF 64 01 04 01 01")));
        Assert.Equal(new CodecError(LicenseValidationStatus.UnsupportedAlgorithm, "unknown-suite-0"), ReadError(Hex("52 E6 EF 64 01 00 00 01")));
        Assert.Equal(new CodecError(LicenseValidationStatus.UnsupportedAlgorithm, "unknown-suite-7"), ReadError(Hex("52 E6 EF 64 01 00 07 01")));
        Assert.Equal(new CodecError(LicenseValidationStatus.UnsupportedAlgorithm, "unknown-suite-255"), ReadError(Hex("52 E6 EF 64 01 01 FF")));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "certificate-count"), ReadError(Hex("52 E6 EF 64 01 00 01 00")));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "certificate-count"), ReadError(Hex("52 E6 EF 64 01 00 01 04")));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "certificate-length"), ReadError(Hex("52 E6 EF 64 01 00 01 01 00")));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "certificate-length"), ReadError(Hex("52 E6 EF 64 01 00 01 01 81 20")));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "truncated"), ReadError(Hex("52 E6 EF 64 01 00 01")));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "truncated"), ReadError(Hex("52 E6 EF 64 01 00 01 01")));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "truncated"), ReadError(Hex("52 E6 EF 64 01 00 01 01 05 01 02")));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "non-canonical-varint"), ReadError(Hex("52 E6 EF 64 01 00 01 01 85 00 01 02 03 04 05")));
        Assert.Equal(new CodecError(LicenseValidationStatus.Malformed, "truncated"), ReadError(Hex("52 E6 EF 64 01 01 01 01 02 03")));
    }

    [Fact]
    public void TryReadHeader_accepts_a_hand_built_header_and_reports_the_body_start()
    {
        var bytes = Hex("52 E6 EF 64 01 00 06 02 02 AA BB 01 CC DD EE");
        Assert.True(EnvelopeCodec.TryReadHeader(bytes, out var header, out _));
        Assert.Equal(SignerMode.Embedded, header.Mode);
        Assert.Equal(6, header.SuiteId);
        Assert.Equal(2, header.Certificates.Count);
        Assert.Equal(new byte[] { 0xAA, 0xBB }, header.Certificates[0].ToArray());
        Assert.Equal(new byte[] { 0xCC }, header.Certificates[1].ToArray());
        Assert.Equal(13, header.BodyStart);
    }
}
