// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace AlliedBits.LicenseKeyLib;

/// <summary>
/// The outcome of <see cref="LicenseKeyValidator"/>: a status, a short reason code and the identifiers known when
/// validation stopped. It never carries licence contents unless the key is authentic.
/// </summary>
public sealed class LicenseValidationResult
{
    internal LicenseValidationResult(
        LicenseValidationStatus status,
        string detail,
        AuthenticLicense? license,
        ulong? licenseId,
        string? signerThumbprint)
    {
        Status = status;
        Detail = detail;
        License = license;
        LicenseId = licenseId;
        SignerThumbprint = signerThumbprint;
    }

    /// <summary>Gets the validation status.</summary>
    public LicenseValidationStatus Status { get; }

    /// <summary>Gets a value indicating whether the key is authentic; then <see cref="License"/> is set.</summary>
    [MemberNotNullWhen(true, nameof(License))]
    public bool IsAuthentic => Status == LicenseValidationStatus.Authentic;

    /// <summary>Gets a short kebab-case reason code for a failure (never secret data); empty when the key is authentic.</summary>
    public string Detail { get; }

    /// <summary>Gets the authentic licence; <see langword="null"/> unless <see cref="Status"/> is <see cref="LicenseValidationStatus.Authentic"/>.</summary>
    public AuthenticLicense? License { get; }

    /// <summary>
    /// Gets the licence ID once the body of a key with a valid signature was parsed (also for chain, distrust and
    /// revocation failures); otherwise <see langword="null"/>.
    /// </summary>
    /// <remarks>
    /// The body of a key signed by an untrusted embedded certificate is parsed too (by the same strict parser) before
    /// its chain is checked, so the value may be chosen by whoever made the key. It identifies a licence issued under a
    /// pinned root only when <see cref="Status"/> is <see cref="LicenseValidationStatus.Authentic"/>,
    /// <see cref="LicenseValidationStatus.Revoked"/> or <see cref="LicenseValidationStatus.SignerDistrusted"/>;
    /// products must not trust it otherwise.
    /// </remarks>
    public ulong? LicenseId { get; }

    /// <summary>
    /// Gets the SHA-256 hash of the signer certificate as upper-case hexadecimal, once the key's signature verified
    /// with it; otherwise <see langword="null"/>.
    /// </summary>
    public string? SignerThumbprint { get; }

    /// <summary>Returns the status, the detail code and the licence ID when known; never licence contents.</summary>
    /// <returns>A short text for logs.</returns>
    public override string ToString()
    {
        var text = Detail.Length == 0 ? Status.ToString() : Status + " " + Detail;
        return LicenseId is { } id ? text + " licence " + id.ToString(CultureInfo.InvariantCulture) : text;
    }

    internal static LicenseValidationResult Failure(LicenseValidationStatus status, string detail, ulong? licenseId = null, string? signerThumbprint = null) =>
        new(status, detail, null, licenseId, signerThumbprint);

    internal static LicenseValidationResult Failure(CodecError error, ulong? licenseId = null, string? signerThumbprint = null) =>
        new(error.Status, error.Detail, null, licenseId, signerThumbprint);

    internal static LicenseValidationResult Authentic(AuthenticLicense license) =>
        new(LicenseValidationStatus.Authentic, string.Empty, license, license.Data.LicenseId, license.SignerThumbprint);
}
