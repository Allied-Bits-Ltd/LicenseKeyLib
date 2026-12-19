// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib;

/// <summary>
/// The minimum strength of the algorithms in a certificate path, decided by the library so that it is the same on every
/// platform: a signature with SHA-256 or stronger (RSA PKCS#1 v1.5, RSA-PSS or ECDSA), an RSA key of at least 2048
/// bits, or an EC key on P-256, P-384 or P-521.
/// </summary>
internal static class AlgorithmStrength
{
    /// <summary>The detail code of a certificate below the minimum strength.</summary>
    public const string WeakAlgorithm = "weak-algorithm";

    private const int MinimumRsaKeySize = 2048;
    private const string RsaEncryptionOid = "1.2.840.113549.1.1.1";
    private const string EcPublicKeyOid = "1.2.840.10045.2.1";
    private const string RsaPssOid = "1.2.840.113549.1.1.10";
    private const string Mgf1Oid = "1.2.840.113549.1.1.8";

    private static readonly Asn1Tag HashTag = new(TagClass.ContextSpecific, 0);
    private static readonly Asn1Tag MaskGenTag = new(TagClass.ContextSpecific, 1);
    private static readonly Asn1Tag SaltLengthTag = new(TagClass.ContextSpecific, 2);
    private static readonly Asn1Tag TrailerFieldTag = new(TagClass.ContextSpecific, 3);

    /// <summary>Whether a certificate's signature algorithm and public key are strong enough. Never throws.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns><see langword="false"/> for a weak, unknown or unreadable algorithm or key.</returns>
    public static bool IsStrong(X509Certificate2 certificate)
    {
        try
        {
            return HasStrongSignatureAlgorithms(certificate.RawDataMemory) && HasStrongKey(certificate);
        }
        catch (Exception e) when (e is CryptographicException or AsnContentException or ArgumentException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    /// <summary>Whether every certificate of a list is strong enough. Never throws.</summary>
    /// <param name="certificates">The certificates.</param>
    /// <returns><see langword="false"/> when any certificate is weak.</returns>
    public static bool AreStrong(IEnumerable<X509Certificate2> certificates)
    {
        foreach (var certificate in certificates)
        {
            if (!IsStrong(certificate))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Whether a DER-encoded AlgorithmIdentifier names a signature algorithm with SHA-256 or stronger. Never throws.</summary>
    /// <param name="algorithmIdentifier">The DER encoding of the AlgorithmIdentifier.</param>
    /// <returns><see langword="true"/> for sha256/384/512 with RSA PKCS#1 v1.5, RSA-PSS (hash and MGF1 hash) or ECDSA.</returns>
    public static bool IsStrongSignatureAlgorithm(ReadOnlyMemory<byte> algorithmIdentifier)
    {
        try
        {
            var reader = new AsnReader(algorithmIdentifier, AsnEncodingRules.DER);
            var result = IsStrongSignatureAlgorithm(reader);
            return result && !reader.HasData;
        }
        catch (Exception e) when (e is AsnContentException or ArgumentException)
        {
            return false;
        }
    }

    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }. The algorithm inside the
    // TBSCertificate must be strong too: platforms differ in which of the two they use.
    private static bool HasStrongSignatureAlgorithms(ReadOnlyMemory<byte> der)
    {
        var reader = new AsnReader(der, AsnEncodingRules.DER);
        var certificate = reader.ReadSequence();
        var tbs = certificate.ReadSequence();
        if (!IsStrongSignatureAlgorithm(certificate))
        {
            return false;
        }

        var version = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
        if (tbs.PeekTag().HasSameClassAndValue(version))
        {
            tbs.ReadEncodedValue();
        }

        tbs.ReadEncodedValue(); // serialNumber
        return IsStrongSignatureAlgorithm(tbs);
    }

    // Reads one AlgorithmIdentifier.
    private static bool IsStrongSignatureAlgorithm(AsnReader reader)
    {
        var identifier = reader.ReadSequence();
        var oid = identifier.ReadObjectIdentifier();
        switch (oid)
        {
            case "1.2.840.113549.1.1.11": // sha256WithRSAEncryption
            case "1.2.840.113549.1.1.12": // sha384WithRSAEncryption
            case "1.2.840.113549.1.1.13": // sha512WithRSAEncryption
                // The parameters are NULL (RFC 4055); some encoders leave them out.
                if (identifier.HasData)
                {
                    identifier.ReadNull();
                }

                return !identifier.HasData;
            case "1.2.840.10045.4.3.2": // ecdsa-with-SHA256
            case "1.2.840.10045.4.3.3": // ecdsa-with-SHA384
            case "1.2.840.10045.4.3.4": // ecdsa-with-SHA512
                return !identifier.HasData;
            case RsaPssOid:
                return IsStrongPss(identifier);
            default:
                return false;
        }
    }

    // RSASSA-PSS-params ::= SEQUENCE { hashAlgorithm [0] DEFAULT sha1, maskGenAlgorithm [1] DEFAULT mgf1SHA1,
    // saltLength [2] DEFAULT 20, trailerField [3] DEFAULT 1 } (RFC 4055). The hash must be SHA-256 or stronger, so an
    // absent hash (the SHA-1 default) is weak; MGF1 must use the same hash, the salt length must be present (its default,
    // 20, never equals a permitted hash length) and equal the hash length, and the trailer field (when present) must be 1. Platforms disagree about other combinations, so they
    // are refused, as is anything after the last field.
    private static bool IsStrongPss(AsnReader identifier)
    {
        if (!identifier.HasData)
        {
            return false;
        }

        var parameters = identifier.ReadSequence();
        if (identifier.HasData || !parameters.HasData || !parameters.PeekTag().HasSameClassAndValue(HashTag))
        {
            return false;
        }

        var hashField = parameters.ReadSequence(HashTag);
        var hash = ReadHash(hashField);
        if (hashField.HasData || !IsStrongHash(hash))
        {
            return false;
        }

        if (!parameters.HasData || !parameters.PeekTag().HasSameClassAndValue(MaskGenTag))
        {
            return false;
        }

        var maskGenField = parameters.ReadSequence(MaskGenTag);
        var maskGen = maskGenField.ReadSequence();
        if (maskGenField.HasData || maskGen.ReadObjectIdentifier() != Mgf1Oid)
        {
            return false;
        }

        var mgfHash = ReadHash(maskGen);
        if (maskGen.HasData || !string.Equals(mgfHash, hash, StringComparison.Ordinal))
        {
            return false;
        }

        if (!parameters.HasData || !parameters.PeekTag().HasSameClassAndValue(SaltLengthTag))
        {
            return false;
        }

        var saltField = parameters.ReadSequence(SaltLengthTag);
        if (!saltField.TryReadInt32(out var salt) || saltField.HasData || salt != HashLength(hash))
        {
            return false;
        }

        if (parameters.HasData && parameters.PeekTag().HasSameClassAndValue(TrailerFieldTag))
        {
            var trailerField = parameters.ReadSequence(TrailerFieldTag);
            if (!trailerField.TryReadInt32(out var trailer) || trailerField.HasData || trailer != 1)
            {
                return false;
            }
        }

        return !parameters.HasData;
    }

    private static int HashLength(string oid) => oid switch
    {
        "2.16.840.1.101.3.4.2.1" => 32,
        "2.16.840.1.101.3.4.2.2" => 48,
        _ => 64,
    };

    // HashAlgorithm ::= AlgorithmIdentifier with absent or NULL parameters.
    private static string ReadHash(AsnReader reader)
    {
        var identifier = reader.ReadSequence();
        var oid = identifier.ReadObjectIdentifier();
        if (identifier.HasData)
        {
            identifier.ReadNull();
        }

        return identifier.HasData ? string.Empty : oid;
    }

    private static bool IsStrongHash(string oid) => oid is
        "2.16.840.1.101.3.4.2.1" // SHA-256
        or "2.16.840.1.101.3.4.2.2" // SHA-384
        or "2.16.840.1.101.3.4.2.3"; // SHA-512

    private static bool HasStrongKey(X509Certificate2 certificate) => certificate.PublicKey.Oid.Value switch
    {
        RsaEncryptionOid => SignatureSuites.RsaSizeOf(certificate) >= MinimumRsaKeySize,
        EcPublicKeyOid => SignatureSuites.CurveOf(certificate) != 0,
        _ => false,
    };
}
