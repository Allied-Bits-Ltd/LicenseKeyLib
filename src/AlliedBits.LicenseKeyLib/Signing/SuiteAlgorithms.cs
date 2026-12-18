// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib;

/// <summary>The cryptographic operations behind each <see cref="SignatureSuite"/>.</summary>
internal static class SuiteAlgorithms
{
    /// <summary>Gets the signature length in bytes; call after <see cref="SignatureSuites.IsCompatible"/> succeeded.</summary>
    public static int SignatureLength(SignatureSuite suite, X509Certificate2 certificate) => suite switch
    {
        SignatureSuite.EcdsaP256Sha256 => 64,
        SignatureSuite.EcdsaP384Sha384 => 96,
        SignatureSuite.EcdsaP521Sha512 => 132,
        _ => SignatureSuites.RsaSizeOf(certificate) / 8,
    };

    /// <summary>Verifies a signature; never throws.</summary>
    public static bool Verify(SignatureSuite suite, X509Certificate2 certificate, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        try
        {
            if (!SignatureSuites.IsCompatible(suite, certificate, out _) || signature.Length != SignatureLength(suite, certificate))
            {
                return false;
            }

            switch (suite)
            {
                case SignatureSuite.EcdsaP256Sha256:
                case SignatureSuite.EcdsaP384Sha384:
                case SignatureSuite.EcdsaP521Sha512:
                    using (var ecdsa = certificate.GetECDsaPublicKey())
                    {
                        return ecdsa is not null
                            && ecdsa.VerifyData(data, signature, HashOf(suite), DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                    }

                default:
                    using (var rsa = certificate.GetRSAPublicKey())
                    {
                        var padding = suite == SignatureSuite.RsaPkcs1Sha256 ? RSASignaturePadding.Pkcs1 : RSASignaturePadding.Pss;
                        return rsa is not null && rsa.VerifyData(data, signature, HashOf(suite), padding);
                    }
            }
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static HashAlgorithmName HashOf(SignatureSuite suite) => suite switch
    {
        SignatureSuite.EcdsaP256Sha256 or SignatureSuite.RsaPssSha256 or SignatureSuite.RsaPkcs1Sha256 => HashAlgorithmName.SHA256,
        SignatureSuite.EcdsaP384Sha384 or SignatureSuite.RsaPssSha384 => HashAlgorithmName.SHA384,
        _ => HashAlgorithmName.SHA512,
    };
}
