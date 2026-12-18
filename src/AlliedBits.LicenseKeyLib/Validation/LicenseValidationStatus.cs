// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>The outcome of validating a licence key. Only <see cref="Authentic"/> means the key's data can be trusted.</summary>
public enum LicenseValidationStatus
{
    /// <summary>The key is genuine: the signature verifies and the signer chains to a pinned root.</summary>
    Authentic,

    /// <summary>The text could not be decoded: bad characters, impossible length, non-zero padding or a check-symbol mismatch (a typing or copying error).</summary>
    Corrupted,

    /// <summary>The binary structure breaks a format rule: truncation, bad lengths, reserved bits, invalid values or text.</summary>
    Malformed,

    /// <summary>The key uses a format version this library does not support.</summary>
    UnsupportedFormatVersion,

    /// <summary>The signature suite is unknown or not allowed by the policy, or the signer key does not match the suite.</summary>
    UnsupportedAlgorithm,

    /// <summary>The key refers to a signer certificate by ID and the policy does not contain it.</summary>
    SignerNotFound,

    /// <summary>The signature does not verify for the signer's key: the key was altered or signed by someone else.</summary>
    SignatureInvalid,

    /// <summary>The key contains a critical field that this library does not understand.</summary>
    UnsupportedCriticalField,

    /// <summary>The signer certificate does not chain to a pinned root, a certificate signature is bad, or a certificate was not valid on the issue date.</summary>
    ChainUntrusted,

    /// <summary>The signer or an intermediate certificate lacks the required extended key usage, key usage or basic constraints.</summary>
    SignerNotAuthorized,

    /// <summary>A certificate in the chain is on the policy's distrust list.</summary>
    SignerDistrusted,

    /// <summary>The licence ID is on the policy's revocation list.</summary>
    Revoked,
}
