// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>
/// Licence data whose signature verified and whose signer chains to a pinned root. Only
/// <see cref="LicenseKeyValidator"/> creates instances. Immutable and thread-safe.
/// </summary>
public sealed class AuthenticLicense
{
    internal AuthenticLicense(
        LicenseData data,
        SignatureSuite suite,
        SignerMode signerMode,
        string signerSubject,
        string signerThumbprint,
        string rootThumbprint)
    {
        Data = data;
        Suite = suite;
        SignerMode = signerMode;
        SignerSubject = signerSubject;
        SignerThumbprint = signerThumbprint;
        RootThumbprint = rootThumbprint;
    }

    /// <summary>Gets the signed licence contents.</summary>
    public LicenseData Data { get; }

    /// <summary>Gets the signature suite the key was signed with.</summary>
    public SignatureSuite Suite { get; }

    /// <summary>Gets a value indicating whether the signer certificate was embedded in the key or referenced from the policy.</summary>
    public SignerMode SignerMode { get; }

    /// <summary>Gets the subject distinguished name of the signer certificate.</summary>
    public string SignerSubject { get; }

    /// <summary>Gets the SHA-256 hash of the signer certificate, as upper-case hexadecimal.</summary>
    public string SignerThumbprint { get; }

    /// <summary>Gets the SHA-256 hash of the pinned root certificate the signer chains to, as upper-case hexadecimal.</summary>
    public string RootThumbprint { get; }
}
