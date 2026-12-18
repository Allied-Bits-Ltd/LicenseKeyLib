// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>The closed list of signature algorithms of format version 1.</summary>
public enum SignatureSuite : byte
{
    /// <summary>ECDSA P-256, SHA-256, IEEE P1363 signature (64 bytes).</summary>
    EcdsaP256Sha256 = 1,

    /// <summary>ECDSA P-384, SHA-384, IEEE P1363 signature (96 bytes).</summary>
    EcdsaP384Sha384 = 2,

    /// <summary>ECDSA P-521, SHA-512, IEEE P1363 signature (132 bytes).</summary>
    EcdsaP521Sha512 = 3,

    /// <summary>RSA-PSS, SHA-256, MGF1-SHA-256, salt length 32.</summary>
    RsaPssSha256 = 4,

    /// <summary>RSA-PSS, SHA-384, MGF1-SHA-384, salt length 48.</summary>
    RsaPssSha384 = 5,

    /// <summary>RSA PKCS#1 v1.5, SHA-256; refused unless the policy allows it.</summary>
    RsaPkcs1Sha256 = 6,
}
