# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/).

## 1.0.0 – Unreleased

### Added

- Builds for .NET 10 (`net10.0`) and .NET 11 (`net11.0`).
- Licence key format version 1 ([docs/format.md](docs/format.md)): a compact binary envelope with a signed body of
  core fields (product, licence type, licence ID, issue date, seats, features, licensee name), optional critical
  restrictions (expiration, cooldown, update eligibility end, eligible release date limit, minimum and maximum major
  version) and optional informational fields (order information, custom data), with critical and non-critical
  extension rules for long-term compatibility.
- Crockford Base32 text encoding with a check symbol, tolerant parsing (case, `O`/`I`/`L` aliases, white space,
  hyphens) and grouped or wrapped layouts.
- Six signature suites: ECDSA P-256, P-384 and P-521, RSA-PSS with SHA-256 and SHA-384, and RSA PKCS#1 v1.5 (refused
  unless the policy allows it).
- `LicenseKeyValidator`: strict validation against a compiled-in `LicenseTrustPolicy` with pinned roots, a required
  signer EKU, allowed suites, referenced signers, distrusted certificates (with cut-off date and allow-list) and
  revoked licence IDs. Results carry a status and a detail code, never secret data; validation never throws.
- `LicenseEvaluator`: term, grace period, version coverage, update eligibility and clock-behind detection for a
  product build.
- `AlliedBits.LicenseKeyLib.Generation`: `LicenseKeyGenerator` with Unicode normalization, full input checks and an
  optional self-check; `CertificateLicenseSigner` for certificates from code, operating-system stores (including
  hardware-backed keys) and PFX files; `ILicenseSigner` for custom signers.
- Frozen compatibility vectors (`testvectors/v1`), property-based tests and a mutation fuzzer.
- Sample issuing tool and checker, and documentation: format specification, validation, generation, certificates,
  integration, trust model, cryptographic design, threat model, OpenSSL PKI, rotation, identifiers and building.
- Strong-named, deterministic assemblies; NuGet packages with symbol packages and package validation.
