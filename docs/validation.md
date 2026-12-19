# Validating licence keys

This guide is for products that check licence keys. They reference only the `AlliedBits.LicenseKeyLib` package.
Validation answers "is this key genuine?"; evaluation answers "what does it allow this build today?". The binary
format and the exact rules are in [format.md](format.md); how trust is decided is in [trust-model.md](trust-model.md).

## Overview

```csharp
using AlliedBits.LicenseKeyLib;

// Compiled into the product: the public root and the signer EKU. Never loaded from a file.
var policy = new LicenseTrustPolicyBuilder()
    .AddRootPem(LicensingTrust.RootPem)
    .RequireSignerEku(LicensingTrust.SignerEku)
    .Build();
var validator = new LicenseKeyValidator(policy);

LicenseValidationResult result = validator.Validate(keyText);
if (result.IsAuthentic)
{
    LicenseEvaluation evaluation = LicenseEvaluator.Evaluate(result.License, new LicenseEvaluationContext
    {
        ProductId = 1,
        MajorVersion = 2,
        ReleaseDate = new DateOnly(2027, 3, 1),
    });
}
```

`LicensingTrust` stands for a class of constants in the product, and `keyText` for the key as the product stored it;
[integration.md](integration.md) shows a complete example.

- `Validate(ReadOnlySpan<char>)` takes the key text as typed or pasted (white space, hyphens and lower case are fine).
  `ValidateBinary(ReadOnlySpan<byte>)` takes a binary key.
- Neither method throws for any input. Every problem is a `LicenseValidationResult` with a status and a detail code.
  Exceptions mean programming errors: a null policy, or a policy builder misused (see below).
- Only an authentic result exposes licence data. `LicenseEvaluator.Evaluate` accepts only an `AuthenticLicense`,
  which only the validator creates.

### Building the policy

`LicenseTrustPolicyBuilder` collects the settings and `Build()` returns an immutable `LicenseTrustPolicy`.

| Method | Effect | Refusals (`ArgumentException` message starts with) |
|---|---|---|
| `AddRoot(X509Certificate2)`, `AddRoot(ReadOnlySpan<byte> der)` | Pins a root. Duplicates are ignored. The bytes must be exactly one DER certificate: PEM text or trailing bytes are `bad-certificate` (use `AddRootPem` for PEM). | `root-not-self-signed`, `duplicate-extension` (an extension included twice), `root-not-ca`, `weak-algorithm` (below the [minimum algorithm strength](#minimum-algorithm-strength), its self-signature included), `bad-certificate` |
| `AddRootPem(string)` | Pins every `CERTIFICATE` block of the PEM text; if one block is refused, none is pinned. Each block must decode to exactly one DER certificate. Text around the blocks, leading white space and a byte-order mark (U+FEFF, as editors save "UTF-8 with BOM") at the start of the text or directly before `-----BEGIN` are ignored; a U+FEFF inside a block makes it unreadable. | `bad-certificate` (also when there is no block), `root-not-self-signed`, `duplicate-extension`, `root-not-ca`, `weak-algorithm` |
| `RequireSignerEku(string oid)` | Sets the required signer EKU; a later call replaces it. | `bad-oid` |
| `AllowSuites(params SignatureSuite[])` | Replaces the allowed suites (default 1–5). | `no-suites`, `unknown-suite` |
| `AddReferencedSigner(signer, params caCertificates)` | Registers a signer for referenced keys. The signer and every CA certificate must meet the [minimum algorithm strength](#minimum-algorithm-strength). | `self-signed-in-key`, `weak-algorithm` |
| `Distrust(spkiSha256, cutoffDate, allowedLicenseIds)` | Distrusts a certificate by SPKI hash. | `spki-hash-length`, `out-of-range:license-id` |
| `Revoke(params ulong[])` | Revokes licence IDs. | `out-of-range:license-id` |
| `Build()` | Snapshots the settings. | `InvalidOperationException`: `no-root`, `no-signer-eku` |

Build the policy and the validator once, at start-up, and keep them: both are immutable and thread-safe.

## The validation pipeline

The validator stops at the first failure. The order decides which status a key with several problems gets, and which
identifiers the result carries.

| Step | What is checked | Failure status | Result fields set on failure |
|---|---|---|---|
| 1 | Text decoding (`Validate` only): length, characters, check symbol, padding. `ValidateBinary`: size ≤ 16384. | `Corrupted` / `Malformed` | `Status`, `Detail` |
| 2 | Envelope: size, magic, version, flags, known suite, structure of the signer section. | `Malformed`, `UnsupportedFormatVersion`, `UnsupportedAlgorithm` | `Status`, `Detail` |
| 3 | The policy allows the suite. | `UnsupportedAlgorithm` | `Status`, `Detail` |
| 4 | Signer: embedded certificates load and none is self-issued; or the referenced ID matches a policy signer. The signer's key fits the suite. | `Malformed`, `SignerNotFound`, `UnsupportedAlgorithm` | `Status`, `Detail` |
| 5 | The signature verifies over the signed data. | `SignatureInvalid` (or `Malformed` `truncated`) | `Status`, `Detail` |
| 6 | Strict body parsing. | `Malformed`, `UnsupportedCriticalField` | + `SignerThumbprint` |
| 7 | No signer or CA certificate of the key that includes an extension twice (`duplicate-extension`) or is below the minimum algorithm strength (`weak-algorithm`), both checked before the path is built; then chain to a pinned root, validity at the issue date, the same two checks on the built path, signer and CA authorization. | `ChainUntrusted`, `SignerNotAuthorized` | + `LicenseId` |
| 8 | Distrust list, then revoked licence IDs. | `SignerDistrusted`, `Revoked` | + `LicenseId` |
| 9 | All checks passed. | `Authentic` | + `License`; `Detail` is empty |

`SignerThumbprint` is set once the signature verified with a signer's key (from step 6 on), and `LicenseId` once the
body parsed (from step 7 on). Before that, the key's contents are untrusted and the result says nothing about them.
An embedded signer may be any certificate until step 7 has checked its chain, so with `ChainUntrusted` or
`SignerNotAuthorized` the `LicenseId` (and `SignerThumbprint`) may be chosen by whoever made the key. Trust `LicenseId`
only when the status is `Authentic`, `Revoked` or `SignerDistrusted`; otherwise use it, at most, as log text.

**Referenced keys** (the signer is named by an 8-byte ID instead of embedded) select candidate signers from the policy
by the ID. The candidates are tried in the order the policy registered them; one whose key does not fit the suite or
whose signature does not verify is skipped. The first candidate whose signature verifies decides the rest of the
validation, even if its chain then fails and a later candidate would have succeeded. Register the preferred
certificate first, and remove certificates that should no longer be used.

The complete list of statuses and detail codes is in [format.md, section 12](format.md#12-status-and-detail-codes).

### Minimum algorithm strength

Every certificate in the path, the pinned root included, and every CA certificate that comes with the key must meet
the same minimum on every platform ([format.md, section 11](format.md#11-validation)); otherwise the key is refused
with `SignerNotAuthorized` `weak-algorithm`, and the policy builder refuses such a root with `weak-algorithm`:

- **Certificate signatures:** SHA-256, SHA-384 or SHA-512 with RSA PKCS#1 v1.5, RSA-PSS (MGF1 with the same hash,
  salt length present and equal to the hash length) or ECDSA. MD5, SHA-1, SHA-224 and unknown algorithms are
  refused; the self-signature of a root counts too.
- **Keys:** RSA of at least 2048 bits, or EC on P-256, P-384 or P-521. Other curves (secp256k1, Brainpool) and other
  key types are refused.

Platforms and their configuration differ in what they accept, so the library decides.

## The result

`LicenseValidationResult`:

| Member | Meaning |
|---|---|
| `Status` | A `LicenseValidationStatus`. Only `Authentic` means the key's data can be trusted. |
| `IsAuthentic` | `Status == Authentic`; when true, `License` is not null (the compiler knows it). |
| `Detail` | A short kebab-case code for a failure, such as `check-symbol-mismatch` or `missing-eku`; empty when authentic. Never key contents or secrets. |
| `License` | The `AuthenticLicense`, or null. |
| `LicenseId` | The licence ID once the body of a key with a valid signature was parsed (also for chain, distrust and revocation failures); otherwise null. Attacker-chosen unless the status is `Authentic`, `Revoked` or `SignerDistrusted`: do not trust it otherwise. |
| `SignerThumbprint` | SHA-256 of the signer certificate, upper-case hex, once the signature verified; otherwise null. |
| `ToString()` | Status, detail and licence ID when known, for logs. Never licence contents. |

`AuthenticLicense`:

| Member | Meaning |
|---|---|
| `Data` | The `LicenseData`: every field of the key. |
| `Suite` | The `SignatureSuite` of the key. |
| `SignerMode` | `Embedded` or `Referenced`. |
| `SignerSubject` | The signer certificate's subject distinguished name. |
| `SignerThumbprint` | SHA-256 of the signer certificate, upper-case hex. |
| `RootThumbprint` | SHA-256 of the pinned root the signer chains to, upper-case hex. |

`LicenseData` holds the fields of [format.md, section 6](format.md#6-body): `IsEvaluation`, `ProductId`,
`LicenseTypeId`, `LicenseId`, `IssueDate`, `Seats`, `Features`, `LicenseeName`, `ExpirationDate`, `CooldownDays`,
`UpdateEligibilityEndDate`, `EligibleReleaseDateLimit`, `MinimumMajorVersion`, `MajorVersionLimit`,
`OrderInformation`, `CustomData` and `Extensions` (non-critical fields 9–1023 the library does not know). Optional
fields are null when absent.

What the library does not judge, and the product must:

- **Licence type.** The validator does not know which types a product has. A product must refuse a licence type it does
  not know.
- **Seats.** The format defines what the value means (−1 unlimited worldwide, 0 unlimited within one country, 1 or
  more a count); the library exposes it and the product enforces it.
- **Evaluation flag, features, custom data.** The library exposes them; the product decides what they mean and
  enforces them. Feature bits only grant: a product ignores bits it does not know.

## Logging and localization

The library does not log and has no logging dependency. Products log through their own logging:

- Log the `Status`, the `Detail` code and, when present, the `LicenseId` and `SignerThumbprint`
  (`result.ToString()` gives the first three). These are identifiers and codes; they are safe in logs.
- Never log the key text, the binary key, or a part, prefix or hash of it. A key is a bearer credential: whoever holds
  the text can use the licence.
- Do not log licence contents of a key that is not authentic; there are none in the result, and the key's bytes are
  untrusted.
- Licensee names and order information are personal or commercial data: log them only where the product's privacy
  rules allow it. `LicenseData.ToString()` leaves them out: it prints identifiers, dates as `yyyy-MM-dd`, counts and
  lengths only (`LicenseeName = 12 chars`), the same in every culture.

Products localize by **status**, not by detail code: map each `LicenseValidationStatus` to a message in the product's
translation system, and show the detail code, if at all, as a diagnostic value (for support staff). Detail codes are
stable identifiers, but new ones may appear in later versions; treat an unknown code as text. Suggested messages:

| Status | Message for the user |
|---|---|
| `Corrupted` | The licence key was not copied correctly. Copy it again from the original file or e-mail. |
| `Malformed`, `UnsupportedCriticalField`, `UnsupportedFormatVersion`, `UnsupportedAlgorithm` | This licence key cannot be used with this version of the product. A newer version may accept it; otherwise contact the vendor. |
| `SignatureInvalid`, `ChainUntrusted`, `SignerNotAuthorized`, `SignerNotFound` | This licence key is not valid for this product. |
| `SignerDistrusted`, `Revoked` | This licence key has been withdrawn. Contact the vendor. |

## Thread safety

- `LicenseTrustPolicy`, `LicenseKeyValidator`, `AuthenticLicense`, `LicenseValidationResult`, `LicenseData` and
  `LicenseEvaluation` are immutable and thread-safe. Share one validator across threads.
- `LicenseEvaluator` and `LicenseKeyText` are static and keep no state.
- `LicenseTrustPolicyBuilder` is not thread-safe; use it on one thread and keep only what `Build()` returns.

## Evaluation

`LicenseEvaluator.Evaluate(license, context)` applies the commercial meaning of an authentic licence to one product
build at one moment. The context says what the product knows about itself:

| `LicenseEvaluationContext` | Meaning |
|---|---|
| `ProductId` | The running product's ID (1 or more). |
| `MajorVersion` | The running build's major version (0 or more). |
| `ReleaseDate` | The running build's release date: a constant of the build, not the clock. |
| `TimeProvider` | The clock; default `TimeProvider.System`. "Today" is the date of `GetLocalNow()`: the user's local date, or for a server the server's time zone. |

`Evaluate` throws only for programming errors: a null argument or time provider (`ArgumentNullException`), a product ID
below 1 or a negative major version (`ArgumentOutOfRangeException`).

All dates are inclusive calendar dates. Let L be today's local date.

### Term

| Condition | `Term` | Also set |
|---|---|---|
| no expiration date | `Perpetual` | |
| L ≤ expiration | `Active` | `DaysLeft` = expiration − L (0 on the last day) |
| expiration < L ≤ expiration + cooldown days | `GracePeriod` | `GracePeriodLastDay` = expiration + cooldown |
| otherwise | `Expired` | |

Without cooldown days there is no grace period: the day after expiration is `Expired`.

### Version coverage

With m = `MajorVersion`, r = `ReleaseDate`, and D = the eligible release date limit if set, otherwise the update
eligibility end date if set, the build is covered when every restriction that is set holds:

| Restriction | Holds when | Failure flag |
|---|---|---|
| minimum major version | m ≥ minimum | `BelowMinimumMajorVersion` |
| major version limit | m < limit | `MajorVersionLimitReached` |
| D | r ≤ D | `ReleasedAfterDateLimit` |

`VersionFailures` holds every failing flag; `IsVersionCovered` is true when it is `None`. Version coverage never looks
at the clock: a build is covered or not for its whole life.

### Update eligibility

`IsUpdateEligible` is true when the licence has no update eligibility end date, or L ≤ that date. Installers and
download services use it to decide whether a newer build may be installed; running software never stops because of it.

### Clock

`ClockBehind` is set when L is more than one day before the licence's issue date or before the build's release date
(one day of tolerance for time zones). The term is then evaluated at `EffectiveToday`, the later of those two dates,
instead of L. Setting the clock back therefore cannot move the evaluated date before max(issue date, release date) − 1
day (the one day of tolerance); within that limit it can still extend a term, for example for a build released before
the licence expired ([threat-model.md](threat-model.md)). Version coverage does not depend on the clock;
`IsUpdateEligible` uses L. A product that wants more (a persisted high-water mark of dates seen) adds it itself.

### CanRun

`CanRun` = `ProductMatches` and `Term` is not `Expired` (a grace period counts) and `IsVersionCovered`. It is a
convenience; products remain free to apply stricter or product-specific rules: refuse unknown licence types, treat
evaluation licences differently, require features.

### Reading a `LicenseEvaluation`

| Member | Use it for |
|---|---|
| `CanRun` | The one-line verdict for start-up. |
| `ProductMatches` | A key for another product: tell the user which product the key is for. |
| `Term`, `DaysLeft`, `GracePeriodLastDay` | Expiry warnings ("expires in 12 days", "grace period until 2028-01-14"). |
| `VersionFailures` | Why a build is not covered: an upgrade beyond the licence (`MajorVersionLimitReached`), an older major than licensed (`BelowMinimumMajorVersion`), or a build released after the update period (`ReleasedAfterDateLimit`). |
| `IsUpdateEligible` | Installers and update checks only. |
| `ClockBehind`, `LocalToday`, `EffectiveToday` | Warn about a wrong clock; log both dates. |

### Worked examples

A version-2 licence bought on 2027-01-10 with minimum major version 2, major version limit 3 and D = 2028-01-10:

| Build | Released | Covered | Why |
|---|---|---|---|
| 2.5 | 2027-11 (after 3.0) | yes | m = 2 ≥ 2, 2 < 3, released before D |
| 2.9 | 2029 | no | `ReleasedAfterDateLimit` |
| 3.0 | 2027-09 | no | `MajorVersionLimitReached`; the vendor issues a new key on request |
| 1.x | any | no | `BelowMinimumMajorVersion` |

A subscription has no major version limit and D = the end of the term.

The vector `testvectors/v1/allied-bits-profile` (issued 2026-12-15, expires 2027-12-15 with 30 cooldown days, update
eligibility end 2027-12-15, eligible release date limit 2027-09-01, major versions 2 to 3, product 1) evaluates as
follows:

| Today | Build | Term | Covered | Update eligible | `CanRun` | `ClockBehind` |
|---|---|---|---|---|---|---|
| 2027-06-01 | 2, released 2027-03-01 | `Active`, 197 days left | yes | yes | yes | no |
| 2027-06-01 | 3, released 2027-03-01 | `Active`, 197 days left | no: `MajorVersionLimitReached` | yes | no | no |
| 2027-06-01 | 1, released 2027-03-01 | `Active`, 197 days left | no: `BelowMinimumMajorVersion` | yes | no | no |
| 2027-11-01 | 2, released 2027-10-01 | `Active`, 44 days left | no: `ReleasedAfterDateLimit` (the release date limit, not the update end, applies) | yes | no | no |
| 2027-12-20 | 2, released 2027-03-01 | `GracePeriod` until 2028-01-14 | yes | no | yes | no |
| 2028-02-01 | 2, released 2027-03-01 | `Expired` | yes | no | no | no |
| 2026-12-10 | 2, released 2027-03-01 | `Active`, 289 days left (evaluated at 2027-03-01) | yes | yes | yes | yes |

## Platforms

- Windows is tested. macOS and Linux must give the same results by design: every trust decision is made by the
  library, and the platform's chain engine only builds the path and checks signatures. Run the test suite on the
  target platform before a release, the trust and validator tests in particular.
- On Windows, the chain engine may also take intermediate certificates from the operating system's stores. This can
  never create trust (the path must end at a pinned root, compared byte for byte), but a certificate in the Windows
  Disallowed store could make a valid key fail with `ChainUntrusted` `no-chain` on that machine. The minimum algorithm
  strength is checked on the built path too, so such a certificate cannot bring a weak algorithm into it.
- In invariant globalization mode .NET cannot test Unicode normalization. The validator then skips only the NFC check
  of the licensee name and order information; every other rule still applies.
- Certificates signed with RSA-PSS pass the library's checks and validate on Windows and Linux, but macOS's chain
  engine refuses them while building the path (`ChainUntrusted` `no-chain`). Sign certificates with ECDSA
  (recommended) or RSA PKCS#1 v1.5 with SHA-256 or stronger ([pki-openssl.md](pki-openssl.md)). Licence key
  signatures with RSA-PSS (suites 4 and 5) are not affected.
