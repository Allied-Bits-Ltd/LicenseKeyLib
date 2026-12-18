// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>How a key names its signer certificate.</summary>
public enum SignerMode : byte
{
    /// <summary>The certificate and its CA chain are embedded in the key.</summary>
    Embedded = 0,

    /// <summary>The key only references a signer known to the validation policy.</summary>
    Referenced = 1,
}
