// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib.Generation;

/// <summary>Signs licence data with a private key that stays inside its provider.</summary>
public interface ILicenseSigner
{
    /// <summary>Gets the signer certificate; its public part is used for the key.</summary>
    X509Certificate2 Certificate { get; }

    /// <summary>Gets the CA certificates to embed, ordered towards the root; never a root.</summary>
    IReadOnlyList<X509Certificate2> CaCertificates { get; }

    /// <summary>Gets the signature suite this signer produces.</summary>
    SignatureSuite Suite { get; }

    /// <summary>Signs data.</summary>
    /// <param name="data">The bytes to sign.</param>
    /// <returns>The signature in the format of <see cref="Suite"/> (IEEE P1363 for ECDSA).</returns>
    byte[] Sign(ReadOnlySpan<byte> data);
}
