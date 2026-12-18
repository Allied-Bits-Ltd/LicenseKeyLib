// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Formats.Asn1;

namespace AlliedBits.LicenseKeyLib.Tests.Support;

/// <summary>Independent SubjectPublicKeyInfo extraction for tests.</summary>
internal static class Spki
{
    /// <summary>Extracts the raw encoded SubjectPublicKeyInfo from a certificate DER: Certificate, tbsCertificate, 7th element.</summary>
    public static byte[] Of(byte[] certificateDer)
    {
        var certificate = new AsnReader(certificateDer, AsnEncodingRules.DER).ReadSequence();
        var tbs = certificate.ReadSequence();
        if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
        {
            tbs.ReadEncodedValue(); // version
        }

        for (var i = 0; i < 5; i++)
        {
            tbs.ReadEncodedValue(); // serial, signature algorithm, issuer, validity, subject
        }

        return tbs.ReadEncodedValue().ToArray();
    }
}
