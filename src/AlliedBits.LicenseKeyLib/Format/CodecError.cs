// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib;

/// <summary>A failure of the binary codec: the status to report and a short kebab-case detail code (never secret data).</summary>
/// <param name="Status">The validation status the failure maps to.</param>
/// <param name="Detail">The short detail code.</param>
internal readonly record struct CodecError(LicenseValidationStatus Status, string Detail);
