// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>Fixed values of the binary key format.</summary>
internal static class FormatConstants
{
    /// <summary>Gets the four magic bytes at the start of every key.</summary>
    public static ReadOnlySpan<byte> Magic => [0x52, 0xE6, 0xEF, 0x64];

    /// <summary>The format version written and accepted by this library.</summary>
    public const byte Version1 = 1;

    /// <summary>Gets the signature domain label: the ASCII text <c>AlliedBits.LicenseKeyLib/LicenseV1</c> followed by one zero byte (35 bytes).</summary>
    public static ReadOnlySpan<byte> SignatureLabel =>
    [
        0x41, 0x6C, 0x6C, 0x69, 0x65, 0x64, 0x42, 0x69, 0x74, 0x73, 0x2E, // AlliedBits.
        0x4C, 0x69, 0x63, 0x65, 0x6E, 0x73, 0x65, 0x4B, 0x65, 0x79, 0x4C, 0x69, 0x62, // LicenseKeyLib
        0x2F, 0x4C, 0x69, 0x63, 0x65, 0x6E, 0x73, 0x65, 0x56, 0x31, // /LicenseV1
        0x00,
    ];

    /// <summary>The largest binary key, in bytes.</summary>
    public const int MaxKeyBytes = 16384;

    /// <summary>The largest number of embedded certificates.</summary>
    public const int MaxCertificates = 3;

    /// <summary>The largest size of one embedded certificate, in bytes.</summary>
    public const int MaxCertificateBytes = 4096;

    /// <summary>The largest size of a length-prefixed field value, in bytes.</summary>
    public const int MaxFieldBytes = 1024;

    /// <summary>The largest field number.</summary>
    public const int MaxFieldNumber = 1023;

    /// <summary>The length of a referenced signer ID, in bytes.</summary>
    public const int ReferencedIdLength = 8;
}
