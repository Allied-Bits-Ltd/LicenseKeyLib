// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib.Generation;

/// <summary>Settings of a <see cref="LicenseKeyGenerator"/>.</summary>
public sealed class LicenseKeyGeneratorOptions
{
    /// <summary>Gets the extended key usage OID (dotted decimal) that the signer certificate must carry.</summary>
    public required string SignerEku { get; init; }

    /// <summary>Gets how generated keys name their signer; the default embeds the signer and its CA certificates.</summary>
    public SignerMode SignerMode { get; init; } = SignerMode.Embedded;

    /// <summary>Gets the time source for <see cref="LicenseKeyGenerator.Today"/>; the default is the system clock.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>
    /// Gets a policy to validate every generated key against before it is returned, or <see langword="null"/> for no
    /// self-check. A key that does not validate as authentic with exactly the data given is never returned.
    /// </summary>
    public LicenseTrustPolicy? SelfCheckPolicy { get; init; }
}
