// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib;

/// <summary>Checks of signer keys against <see cref="SignatureSuite"/> values.</summary>
public static class SignatureSuites
{
    private const string P256Oid = "1.2.840.10045.3.1.7";
    private const string P384Oid = "1.3.132.0.34";
    private const string P521Oid = "1.3.132.0.35";

    /// <summary>Tells whether the public key of a certificate fits a suite (type, curve, RSA size).</summary>
    /// <param name="suite">The suite.</param>
    /// <param name="certificate">The signer certificate; only its public key is read.</param>
    /// <param name="reason"><c>key-mismatch</c> or <c>rsa-key-size</c> when the key does not fit.</param>
    /// <returns><see langword="true"/> when the key fits the suite.</returns>
    public static bool IsCompatible(SignatureSuite suite, X509Certificate2 certificate, [NotNullWhen(false)] out string? reason)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        reason = null;
        switch (suite)
        {
            case SignatureSuite.EcdsaP256Sha256:
            case SignatureSuite.EcdsaP384Sha384:
            case SignatureSuite.EcdsaP521Sha512:
                if (CurveOf(certificate) == ExpectedCurve(suite))
                {
                    return true;
                }

                reason = "key-mismatch";
                return false;
            case SignatureSuite.RsaPssSha256:
            case SignatureSuite.RsaPssSha384:
            case SignatureSuite.RsaPkcs1Sha256:
                var size = RsaSizeOf(certificate);
                if (size == 0)
                {
                    reason = "key-mismatch";
                    return false;
                }

                if (!IsValidRsaSize(size))
                {
                    reason = "rsa-key-size";
                    return false;
                }

                return true;
            default:
                reason = "key-mismatch";
                return false;
        }
    }

    /// <summary>Picks the default suite for a certificate key.</summary>
    /// <param name="certificate">The signer certificate.</param>
    /// <returns>P-256 gives 1, P-384 gives 2, P-521 gives 3, RSA of 2048 to 8192 bits gives 4; otherwise <see langword="null"/>.</returns>
    public static SignatureSuite? DefaultFor(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        switch (CurveOf(certificate))
        {
            case 256: return SignatureSuite.EcdsaP256Sha256;
            case 384: return SignatureSuite.EcdsaP384Sha384;
            case 521: return SignatureSuite.EcdsaP521Sha512;
        }

        var size = RsaSizeOf(certificate);
        return size != 0 && IsValidRsaSize(size) ? SignatureSuite.RsaPssSha256 : null;
    }

    internal static int RsaSizeOf(X509Certificate2 certificate)
    {
        try
        {
            using var rsa = certificate.GetRSAPublicKey();
            return rsa?.KeySize ?? 0;
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
        {
            // A key the platform cannot load (PlatformNotSupportedException on macOS) is treated as no RSA key.
            return 0;
        }
    }

    private static bool IsValidRsaSize(int size) => size is >= 2048 and <= 8192 && size % 8 == 0;

    private static int ExpectedCurve(SignatureSuite suite) => suite switch
    {
        SignatureSuite.EcdsaP256Sha256 => 256,
        SignatureSuite.EcdsaP384Sha384 => 384,
        _ => 521,
    };

    // Returns the curve size (256, 384, 521) of an ECDSA key on a named NIST curve, otherwise 0.
    internal static int CurveOf(X509Certificate2 certificate)
    {
        ECParameters parameters;
        try
        {
            using var ecdsa = certificate.GetECDsaPublicKey();
            if (ecdsa is null)
            {
                return 0;
            }

            parameters = ecdsa.ExportParameters(false);
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
        {
            // A key the platform cannot load (PlatformNotSupportedException on macOS) is treated as no known curve.
            return 0;
        }

        var curve = parameters.Curve;
        if (!curve.IsNamed)
        {
            return 0;
        }

        var oid = curve.Oid.Value;
        if (!string.IsNullOrEmpty(oid))
        {
            return oid switch
            {
                P256Oid => 256,
                P384Oid => 384,
                P521Oid => 521,
                _ => 0,
            };
        }

        return curve.Oid.FriendlyName switch
        {
            "nistP256" or "ECDSA_P256" or "secp256r1" or "prime256v1" => 256,
            "nistP384" or "ECDSA_P384" or "secp384r1" => 384,
            "nistP521" or "ECDSA_P521" or "secp521r1" => 521,
            _ => 0,
        };
    }
}
