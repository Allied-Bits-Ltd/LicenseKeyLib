# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-20

### Added

- `CertificateLicenseSigner.FromPemFiles`: loads the signer from a PEM certificate file (the signer and, optionally,
  its CA certificates in any order) and a PEM private-key file (PKCS#8, encrypted PKCS#8, or an unencrypted
  traditional EC or RSA key). The signer is the certificate whose public key matches the key; the CA certificates are
  taken from the issuer path as for PFX files, without the root. New detail codes: `password-required` and
  `unsupported-key-format`; a key that matches no certificate is `key-mismatch`.
- The `LicenseKeyGen` sample accepts `--cert <file> --key <file>` as an alternative to `--pfx`; the password is asked
  for only when the key is encrypted.
- `LicenseKeyGenerator.Validate(data)`: runs the checks of `GenerateBinary` (normalization, the signer's EKU and
  validity on the issue date, the data and structure rules) without signing, and returns a
  `LicenseGenerationValidation` with `IsValid` and the detail codes of every failing step instead of throwing.
  `GenerateBinary` is unchanged and still refuses with the first problem.
- The `LicenseKeyGen` sample accepts `--check` instead of `--out`: it prints the detail codes from `Validate` and
  writes no key.

### Changed

- Nothing in `AlliedBits.LicenseKeyLib`: it has no API or behaviour changes in 1.1.0 and is versioned together with
  `AlliedBits.LicenseKeyLib.Generation`.
- Both packages are checked against the published 1.0.0 for compatibility when they are packed.

## [1.0.0] - 2026-12-19

### Added

- Builds for .NET 10 (`net10.0`) and .NET 11 (`net11.0`).
- Licence key format version 1 ([docs/format.md](docs/format.md)): a compact binary envelope with a signed body of
  core fields (product, licence type, licence ID, issue date, seats, features, licensee name), optional critical
  restrictions (expiration, cooldown, update eligibility end, eligible release date limit, minimum and maximum major
  version) and optional informational fields (order information, custom data; empty custom data means not set),
  with critical and non-critical extension rules for long-term compatibility.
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
- A minimum algorithm strength for every certificate in the path, the pinned root included, enforced by the library
  so that it is the same on every platform: signatures with SHA-256 or stronger (RSA PKCS#1 v1.5, RSA-PSS or ECDSA),
  RSA keys of at least 2048 bits, EC keys on P-256, P-384 or P-521. Weaker chains are refused with
  `SignerNotAuthorized` `weak-algorithm`, and `LicenseTrustPolicyBuilder` refuses such a root or referenced signer.
- Frozen compatibility vectors (`testvectors/v1`), property-based tests and a mutation fuzzer.
- Sample issuing tool and checker (both accept PEM root files saved with a UTF-8 byte-order mark, as
  `LicenseTrustPolicyBuilder.AddRootPem` does), and documentation: format specification, validation, generation, certificates,
  integration, trust model, cryptographic design, threat model, OpenSSL PKI, rotation, identifiers and building.
- Strong-named, deterministic assemblies; NuGet packages with symbol packages and package validation.
- Release scripts in `build/` ([docs/building.md](docs/building.md#releasing)): `release.ps1` tests, builds with the
  private strong-name key (checked against the committed public key), signs and packs both packages from a clean
  `main`; `verify-package.ps1` checks contents, metadata, dependencies, strong-name signature, source link and the
  absence of local paths; `sign.ps1` calls the owner's private signing commands; `publish.ps1` uploads to nuget.org
  after an explicit confirmation, with the API key stored in NuGet, from the environment or from a prompt; `push-release.ps1` pushes the
  release tag and branch to the public repository. SourceLink is bound to the GitHub remote, whatever `origin` is.
