// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib.Tests.Support;

/// <summary>Signed test keys built with <see cref="UnsignedLicenseKey"/> and the test signer's private key.</summary>
internal static class TestKeys
{
    /// <summary>The model baseline: product 1, type 1, licence 42, issued 2027-01-10, 5 seats, "ACME Ltd.".</summary>
    public static LicenseData Sample() => new()
    {
        ProductId = 1,
        LicenseTypeId = 1,
        LicenseId = 42,
        IssueDate = new DateOnly(2027, 1, 10),
        Seats = 5,
        LicenseeName = "ACME Ltd.",
    };

    /// <summary>Builds and signs a binary key; embedded keys carry the PKI's intermediates.</summary>
    public static byte[] Sign(TestPki pki, LicenseData data, SignerMode mode = SignerMode.Embedded, SignatureSuite? suite = null)
    {
        var s = suite ?? SignatureSuites.DefaultFor(pki.Signer) ?? throw new InvalidOperationException("no-default-suite");
        var unsigned = UnsignedLicenseKey.Create(data, s, mode, pki.Signer, mode == SignerMode.Embedded ? pki.Intermediates : null);
        return unsigned.Complete(SignData(pki.Signer, s, unsigned.DataToSign.Span));
    }

    /// <summary>Builds and signs a key around a raw body, without the data rules.</summary>
    public static byte[] SignBody(TestPki pki, ReadOnlySpan<byte> body, SignatureSuite suite = SignatureSuite.EcdsaP256Sha256)
    {
        var unsigned = UnsignedLicenseKey.FromBody(body, suite, SignerMode.Embedded, pki.Signer, pki.Intermediates);
        return unsigned.Complete(SignData(pki.Signer, suite, unsigned.DataToSign.Span));
    }

    /// <summary>A policy that pins the PKI's root and requires the test EKU.</summary>
    public static LicenseTrustPolicy Policy(TestPki pki, Action<LicenseTrustPolicyBuilder>? configure = null)
    {
        var builder = new LicenseTrustPolicyBuilder().AddRoot(pki.Root).RequireSignerEku(TestPki.Eku);
        configure?.Invoke(builder);
        return builder.Build();
    }

    /// <summary>Signs data with a certificate's private key in the suite's format.</summary>
    public static byte[] SignData(X509Certificate2 signer, SignatureSuite suite, ReadOnlySpan<byte> data)
    {
        switch (suite)
        {
            case SignatureSuite.EcdsaP256Sha256:
            case SignatureSuite.EcdsaP384Sha384:
            case SignatureSuite.EcdsaP521Sha512:
                using (var ecdsa = signer.GetECDsaPrivateKey() ?? throw new InvalidOperationException("no-ecdsa-key"))
                {
                    var hash = suite switch
                    {
                        SignatureSuite.EcdsaP256Sha256 => HashAlgorithmName.SHA256,
                        SignatureSuite.EcdsaP384Sha384 => HashAlgorithmName.SHA384,
                        _ => HashAlgorithmName.SHA512,
                    };
                    return ecdsa.SignData(data, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                }

            default:
                using (var rsa = signer.GetRSAPrivateKey() ?? throw new InvalidOperationException("no-rsa-key"))
                {
                    return suite switch
                    {
                        SignatureSuite.RsaPssSha256 => rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
                        SignatureSuite.RsaPssSha384 => rsa.SignData(data, HashAlgorithmName.SHA384, RSASignaturePadding.Pss),
                        _ => rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                    };
                }
        }
    }
}
