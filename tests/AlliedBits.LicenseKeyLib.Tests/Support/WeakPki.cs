// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib.Tests.Support;

/// <summary>
/// Builds certificates with a free choice of key and signature algorithm, including weak ones, for the tests of the
/// minimum algorithm strength. Every certificate is returned as a public-only copy.
/// </summary>
internal static class WeakPki
{
    /// <summary>The OID of sha256WithRSAEncryption.</summary>
    public const string Sha256WithRsaOid = "1.2.840.113549.1.1.11";

    /// <summary>The OID of sha1WithRSAEncryption.</summary>
    public const string Sha1WithRsaOid = "1.2.840.113549.1.1.5";

    /// <summary>The OID of md5WithRSAEncryption.</summary>
    public const string Md5WithRsaOid = "1.2.840.113549.1.1.4";

    /// <summary>The OID of sha224WithRSAEncryption.</summary>
    public const string Sha224WithRsaOid = "1.2.840.113549.1.1.14";

    /// <summary>A self-signed CA root.</summary>
    public static X509Certificate2 Root(AsymmetricAlgorithm key, HashAlgorithmName hash, RSASignaturePadding? padding = null, string name = "CN=Weak Test Root")
    {
        var request = Request(name, key, hash, padding);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using var full = request.Create(request.SubjectName, Generator(key, padding), DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddYears(1), Serial());
        return X509CertificateLoader.LoadCertificate(full.RawData);
    }

    /// <summary>An intermediate CA issued by <paramref name="issuer"/>.</summary>
    public static X509Certificate2 Ca(
        AsymmetricAlgorithm key,
        X509Certificate2 issuer,
        AsymmetricAlgorithm issuerKey,
        HashAlgorithmName hash,
        RSASignaturePadding? padding = null)
    {
        var request = Request("CN=Weak Test Intermediate", key, hash, padding);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        return Issue(request, issuer, issuerKey, padding);
    }

    /// <summary>A licence signer issued by <paramref name="issuer"/>, carrying the test EKU.</summary>
    public static X509Certificate2 Signer(
        AsymmetricAlgorithm key,
        X509Certificate2 issuer,
        AsymmetricAlgorithm issuerKey,
        HashAlgorithmName hash,
        RSASignaturePadding? padding = null)
    {
        var request = Request("CN=Weak Test Signer", key, hash, padding);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(TestPki.Eku)], true));
        return Issue(request, issuer, issuerKey, padding);
    }

    /// <summary>
    /// Signs an RSA PKCS#1 SHA-256 certificate again under another signature algorithm OID. The algorithm identifier is
    /// replaced in the TBSCertificate and in the outer certificate (both have the same encoded length), and the
    /// TBSCertificate is signed with PKCS#1 v1.5 and <paramref name="hash"/>; with no hash the old signature is kept,
    /// which then does not verify. <paramref name="inner"/> and <paramref name="outer"/> choose where the identifier is
    /// replaced.
    /// </summary>
    public static X509Certificate2 Resign(
        X509Certificate2 certificate,
        string signatureAlgorithmOid,
        RSA issuerKey,
        HashAlgorithmName? hash,
        bool inner = true,
        bool outer = true)
    {
        var sequence = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
        var tbs = sequence.ReadEncodedValue().ToArray();
        var algorithm = sequence.ReadEncodedValue().ToArray();
        var oldSignature = sequence.ReadBitString(out _);

        var expected = RsaAlgorithmIdentifier(Sha256WithRsaOid);
        Assert.True(algorithm.AsSpan().SequenceEqual(expected));
        var replacement = RsaAlgorithmIdentifier(signatureAlgorithmOid);
        Assert.Equal(expected.Length, replacement.Length);
        var at = tbs.AsSpan().IndexOf(expected);
        Assert.True(at >= 0);
        if (inner)
        {
            replacement.CopyTo(tbs, at);
        }

        var signature = hash is { } h ? issuerKey.SignData(tbs, h, RSASignaturePadding.Pkcs1) : oldSignature;
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(tbs);
            writer.WriteEncodedValue(outer ? replacement : expected);
            writer.WriteBitString(signature);
        }

        return X509CertificateLoader.LoadCertificate(writer.Encode());
    }

    /// <summary>An RSA algorithm identifier with NULL parameters.</summary>
    public static byte[] RsaAlgorithmIdentifier(string oid)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            writer.WriteNull();
        }

        return writer.Encode();
    }

    private static CertificateRequest Request(string name, AsymmetricAlgorithm key, HashAlgorithmName hash, RSASignaturePadding? padding) => key switch
    {
        ECDsa ec => new CertificateRequest(name, ec, hash),
        RSA rsa => new CertificateRequest(name, rsa, hash, padding ?? RSASignaturePadding.Pkcs1),
        _ => throw new ArgumentException("Unsupported key.", nameof(key)),
    };

    private static X509Certificate2 Issue(CertificateRequest request, X509Certificate2 issuer, AsymmetricAlgorithm issuerKey, RSASignaturePadding? padding)
    {
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        using var full = request.Create(issuer.SubjectName, Generator(issuerKey, padding), DateTimeOffset.UtcNow.AddDays(-5), DateTimeOffset.UtcNow.AddMonths(6), Serial());
        return X509CertificateLoader.LoadCertificate(full.RawData);
    }

    private static X509SignatureGenerator Generator(AsymmetricAlgorithm key, RSASignaturePadding? padding) => key switch
    {
        ECDsa ec => X509SignatureGenerator.CreateForECDsa(ec),
        RSA rsa => X509SignatureGenerator.CreateForRSA(rsa, padding ?? RSASignaturePadding.Pkcs1),
        _ => throw new ArgumentException("Unsupported key.", nameof(key)),
    };

    private static byte[] Serial()
    {
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] = (byte)((serial[0] & 0x7F) | 0x01);
        return serial;
    }
}
