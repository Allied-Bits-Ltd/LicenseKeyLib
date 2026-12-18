// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib.Tests.Support;

/// <summary>
/// Makes certificates that <see cref="CertificateRequest"/> refuses to make: ones that repeat an extension. The second
/// extension is added under a placeholder OID of the same encoded length, and the placeholder is then replaced in the
/// TBSCertificate, which is signed again with the issuer's key.
/// </summary>
internal static class CertificateSurgery
{
    // 2.5.29.99 encodes as 06 03 55 1D 63, the same length as every id-ce extension OID below 128.
    private const string PlaceholderOid = "2.5.29.99";

    /// <summary>Adds <paramref name="first"/> and then <paramref name="second"/>, which must have the same OID, to the request.</summary>
    public static void AddDuplicate(CertificateRequest request, X509Extension first, X509Extension second)
    {
        Assert.Equal(first.Oid!.Value, second.Oid!.Value);
        request.CertificateExtensions.Add(first);
        request.CertificateExtensions.Add(new X509Extension(PlaceholderOid, second.RawData, second.Critical));
    }

    /// <summary>Replaces the placeholder OID with <paramref name="oid"/> and signs the certificate again with ECDSA.</summary>
    public static X509Certificate2 Finish(X509Certificate2 certificate, string oid, ECDsa issuerKey, HashAlgorithmName hash)
    {
        var outer = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
        var tbs = outer.ReadEncodedValue().ToArray();
        var algorithm = outer.ReadEncodedValue().ToArray();

        var placeholder = EncodeOid(PlaceholderOid);
        var replacement = EncodeOid(oid);
        Assert.Equal(placeholder.Length, replacement.Length);
        var at = tbs.AsSpan().IndexOf(placeholder);
        Assert.True(at >= 0);
        Assert.Equal(-1, tbs.AsSpan(at + 1).IndexOf(placeholder));
        replacement.CopyTo(tbs, at);

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(tbs);
            writer.WriteEncodedValue(algorithm);
            writer.WriteBitString(issuerKey.SignData(tbs, hash, DSASignatureFormat.Rfc3279DerSequence));
        }

        return X509CertificateLoader.LoadCertificate(writer.Encode());
    }

    private static byte[] EncodeOid(string oid)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteObjectIdentifier(oid);
        return writer.Encode();
    }
}
