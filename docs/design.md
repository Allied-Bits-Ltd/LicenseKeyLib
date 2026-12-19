# AlliedBits.LicenseKeyLib: design

Status: approved 2026-12-18 and implemented. This document records the design as approved. The normative specification of the format and the validation rules is [format.md](format.md); where the two differ, format.md wins.

## 1. Intent

Allied Bits needs signed licence keys for KeysGateway and KeyLord, and later for other products. A licence key states who
may use which product, how many seats, which modules, until when, and which versions and updates are covered. Licence
keys are issued offline and validated offline by the product.

The library has two parts:

- **validation**, which every licensed application ships;
- **generation**, which only the issuer uses.

The library is generic, published as open source (Apache-2.0) on GitHub and NuGet, and must stay usable for many years:
keys issued today must validate with library versions released a decade from now.

### Goals

- Keys whose contents and restrictions cannot be changed or forged without the signing key.
- Signing with an X.509 certificate's private key; trust anchored in pinned private roots; a chain must be built.
- A compact, deterministic, strictly specified binary format with long-term compatibility rules.
- Crockford Base32 text, suitable for files and copy-and-paste.
- Validation results that separate authenticity from what the licence allows (running, versions, updates).
- Hardened handling of untrusted input.
- Certificates and keys from the caller, the system store (including hardware-backed keys where .NET supports them)
  and PFX files.

### Non-goals

- Licence management, a generator UI, a licensing database, online activation, machine binding.
- Enforcing seat counts or modules in the product (the library exposes them; the product enforces them).
- Copy protection. A key cannot stop someone from patching the application or replacing its trust configuration; for
  KeysGateway, which is source-available, removing the check is trivial. The key proves what was purchased.
- CRL, OCSP or trusted timestamps.
- Integration into KeysGateway and KeyLord (their compiled-in trust policies, storing and loading the key file,
  enforcement, UI, logging), creating the production root and signer certificates, and an issuing tool beyond the
  sample generator. These are separate work after the library is done; the library's docs include the OpenSSL
  commands for the PKI.
- Installer tooling. Installers that cannot call .NET (Inno Setup, shell and deb/rpm scripts) will need a
  product-side helper, such as a subcommand of the product's own binary, that runs the update-eligibility evaluation
  (§6.4) with the product's trust policy. That helper is product work.

### Anti-goals (would make this a failure even if it works)

- A key accepted by a validator that does not understand all of its restrictions.
- Trust decided by the operating system's root store, or configurable by the end user or server operator.
- Algorithm choice controlled by the key.
- Any private key, password or production credential in the repository, packages, logs or exception messages.

## 2. Decisions taken with the product owner

| Topic | Decision |
|---|---|
| Packages | Two: `AlliedBits.LicenseKeyLib` (model, codec, Base32, validation, evaluation) and `AlliedBits.LicenseKeyLib.Generation` (signing, certificate loading). Validating apps never ship the generator. |
| Publication | Everything public on GitHub and NuGet under Apache-2.0. The GitHub repository is a manually pushed mirror of the private main repository. Nothing is published without explicit authorization. |
| Envelope | Custom binary envelope (not CMS, not COSE). |
| Signer | The key embeds the signer certificate and any non-root CA certificates by default. A "referenced" mode (signer certificate supplied by the application) is also in the format. A chain is always built to a pinned root; roots are never in the key. |
| PKI (Allied Bits) | A dedicated licensing root and signer certificates issued directly by it. Other users of the library may have intermediates. Certificates are made with OpenSSL. No hardware is planned; other users may use it. |
| Signing-time rule | Certificates are checked at the licence's signed issue date. Licences stay valid after the signer or root certificate expires. Accepted limitation: a stolen signing key can backdate. |
| Revocation | No CRL/OCSP. The trust policy lists distrusted signers (with an optional cut-off date and an allow-list of licence IDs) and revoked licence IDs. |
| Licence ID, issue date | Mandatory. |
| Evaluation flag | Mandatory flags field; bit 0 = evaluation licence. Informational; nothing enforced. |
| Seats | Signed: −1 unlimited worldwide, 0 unlimited within a country, ≥1 a count; other negatives invalid. |
| Dates | Inclusive. "Today" is the user's local date (for a server: the server's time zone). |
| Cooldown | Not set means no grace period; 0 is never encoded; cooldown without expiration is invalid. |
| Version coverage | Every restriction that is set must hold (AND); see §6.3. New majors within the first year are handled by issuing new keys on request, as is the "whichever comes last" clause of the KeysGateway licence. |
| Update eligibility date | Release-date bound for version coverage when no eligible-release-date limit is set; also an installation-time check for installers ("update" mode) and, later, downloads. Never stops installed software. |
| Licensee name | 1–256 Unicode scalar values, at most 1024 UTF-8 bytes. |
| Order information, custom data | Optional fields 7 (text, same rules as the licensee name) and 8 (opaque bytes, at most 1024), after the major version limit. Informational for the library; the product interprets custom data. |
| Text | Keys are distributed in files or pasted, not typed. No product prefix. One check symbol. |
| Product and licence-type IDs | Plain `int` in the library; each product declares its own; the master list is a table in the docs. |

## 3. Approaches considered

| Envelope | Size (P-256, signer referenced / signer embedded) | Trade-off |
|---|---|---|
| **Custom binary (chosen)** | 116 B / ~620 B | No dependencies; strict and small to parse; we specify and test everything ourselves. |
| COSE_Sign1 | ~133 B / ~640 B | Standard structure and domain separation; needs `System.Security.Cryptography.Cose` and `System.Formats.Cbor`; payload, trust and algorithm restrictions still ours. |
| CMS (`SignedCms`) | 235 B / 744 B | Verifiable with `openssl cms`; much optional structure to refuse; its chain check uses OS trust, so only `verifySignatureOnly` is usable; needs `System.Security.Cryptography.Pkcs`. |

Measured with .NET 10 and real certificates; the 52-byte payload carries a 24-character name and all optional
restrictions.

## 4. Architecture

```
AlliedBits.LicenseKeyLib                       (net10.0, no dependencies outside the shared framework)
  LicenseData             unauthenticated licence contents (generator input, parser output)
  AuthenticLicense        LicenseData + signer details; created only by the validator
  LicenseKeyText          Crockford Base32 encode/decode, check symbol, formatting
  LicenseKeyFormat        binary reader/writer for the envelope and body (internal), constants, limits
  SignatureSuite          the closed list of algorithm suites
  LicenseTrustPolicy      pinned roots, signer EKU, allowed suites, referenced signers, distrust and revocation lists
  LicenseKeyValidator     text/binary → LicenseValidationResult
  LicenseEvaluator        AuthenticLicense + LicenseEvaluationContext → LicenseEvaluation

AlliedBits.LicenseKeyLib.Generation            (references the above)
  ILicenseSigner          signer certificate, CA certificates to embed, suite, Sign(data)
  CertificateLicenseSigner  ILicenseSigner over an X509Certificate2 with a private key
                          factories: FromCertificate, FromStore, FromPkcs12File
  LicenseKeyGenerator     validates LicenseData, serializes, signs, encodes; optional self-check against a policy
```

The library does not log and has no `ILogger` dependency. Results carry a status code, a short reason
(`Detail`, never secret data) and identifiers (licence ID, signer thumbprint) that products log through their own
logging and localize through their own translation systems. Exceptions are only for programming errors (null
arguments, invalid generator input, provider failures during signing); `Validate` never throws on bad input.

Thread safety: `LicenseTrustPolicy`, `LicenseKeyValidator` and `AuthenticLicense` are immutable and thread-safe.
`CertificateLicenseSigner` is not required to be thread-safe (signing providers may not be).

## 5. Binary format, version 1

### 5.1 Conventions

- **varint:** unsigned LEB128. The shortest encoding is required (a final byte of 0x00 after a continuation byte is
  invalid). At most 10 bytes; values above the field's range are invalid.
- **svarint:** ZigZag-mapped signed value encoded as varint (`(n << 1) ^ (n >> 31)`).
- **date:** varint number of days since 2000-01-01 (day 0). Valid range 2000-01-01 to 9999-12-31.
- **Byte order:** fixed-size integers are big-endian (only the magic uses one).
- Every rule below is a MUST. A key that breaks any rule is invalid; there is no lenient mode.

### 5.2 Envelope

| Offset | Size | Field | Rules |
|---|---|---|---|
| 0 | 4 | magic | `52 E6 EF 64`. In text the key then starts with `ABKEYS0`, and with `ABKEYS01` for format version 1. |
| 4 | 1 | format version | `01`. Any other value: `UnsupportedFormatVersion`. The value `FF` is reserved and will never be assigned to a format version. |
| 5 | 1 | envelope flags | bits 0–1: signer mode, 0 = embedded, 1 = referenced (values 2 and 3 are invalid). Bits 2–7 MUST be 0. |
| 6 | 1 | suite | §5.5. Unknown or not allowed by the policy: `UnsupportedAlgorithm`. |
| 7 | … | signer section | §5.3 |
| … | … | body | §5.4 |
| end − L | L | signature | L is fixed by the suite and the signer key (§5.5). |

The signature covers `label ‖ bytes[0 .. end − L)`, where `label` is the ASCII string
`AlliedBits.LicenseKeyLib/LicenseV1` followed by one 0x00 byte (35 bytes). The label is not transmitted; it keeps licence
signatures distinct from anything else signed with the same key.

### 5.3 Signer section

- **Embedded (mode 0):** a count byte `n` (1–3), then `n` certificates, each a varint length (1–4096) and DER bytes.
  The first is the signer; the rest are CA certificates in order towards the root, never a root (a self-signed
  certificate here is invalid).
- **Referenced (mode 1):** 8 bytes: the first 8 bytes of SHA-256 over the signer certificate's
  SubjectPublicKeyInfo DER. The validator looks the signer up among the policy's referenced signers; a match only
  selects a candidate, verification decides.

### 5.4 Body

Fixed core, in this order:

| Field | Encoding | Range |
|---|---|---|
| licence flags | varint | bit 0 = evaluation. Any other bit set: `UnsupportedCriticalField`. Bit 63 is reserved, never assigned and always refused. |
| product ID | varint | 1 … 2³¹−1 |
| licence type ID | varint | 1 … 2³¹−1 |
| licence ID | varint | 1 … 2⁶⁴−1 |
| issue date | date | |
| seats | svarint | −1 … 2³¹−1 |
| features | varint | 0 … 2⁶⁴−1 (64-bit mask) |
| licensee name | varint byte length + UTF-8 | 1–1024 bytes, 1–256 scalar values, well-formed UTF-8, NFC, no C0/C1 controls, no bidi overrides or isolates (U+202A–202E, U+2066–2069), no leading or trailing white space |

Then optional fields until the signature. Each is a varint key followed by a value:

- key = `fieldNumber << 2 | critical << 1 | wireType`; field number 1–1023, of which 1000–1023 are reserved for private and test use and will never be assigned by the format; wire type 0 = varint, 1 = varint byte
  length (0–1024) + bytes.
- Field numbers strictly ascending (no duplicates, canonical order).
- A known field with the wrong wire type or critical bit: `Malformed`.
- An unknown critical field: `UnsupportedCriticalField`.
- An unknown non-critical field: kept and exposed as a raw extension (number, wire type, value).

| No. | Field | Critical | Type | Rules |
|---|---|---|---|---|
| 1 | expiration date | yes | date | ≥ issue date |
| 2 | cooldown days | yes | varint | 1–3650; requires field 1 |
| 3 | update eligibility end date | yes | date | |
| 4 | eligible release date limit | yes | date | |
| 5 | minimum major version | yes | varint | 0 … 2³¹−1 |
| 6 | major version limit | yes | varint | 1 … 2³¹−1; > field 5 when both are set |
| 7 | order information | no | bytes (UTF-8) | same text rules as the licensee name: 1–1024 bytes, 1–256 scalar values, NFC, no controls, no bidi characters, no leading or trailing white space |
| 8 | custom data | no | bytes | 1–1024 bytes, opaque |

Fields 7 and 8 are informational for the library: it checks their encoding and limits, exposes them, and never
interprets or enforces them. Order information is free text for the issuer (an order number, a reseller reference).
Custom data belongs to the product, which defines its layout (a leading layout-version byte is recommended). If a
product makes custom data restrict anything, the product enforces it; the library's term, version and `CanRun`
results ignore it. Neither field is ever encoded empty: an absent value means "not set". Both are signed, but not
secret: anyone holding a key can read every field, so they must not carry secrets or personal data beyond what the
key's holder may see.

Future restrictions get new critical fields; future information (customer ID, product-specific structured data)
gets non-critical fields. Neither needs a new format version. A new format version is needed only to change the
envelope or the core, and old validators refuse it.

### 5.5 Signature suites

| ID | Algorithm | Signature | Default |
|---|---|---|---|
| 1 | ECDSA P-256, SHA-256, IEEE P1363 `r‖s` | 64 B | allowed |
| 2 | ECDSA P-384, SHA-384, IEEE P1363 | 96 B | allowed |
| 3 | ECDSA P-521, SHA-512, IEEE P1363 | 132 B | allowed |
| 4 | RSA-PSS, SHA-256, MGF1-SHA-256, salt 32 | modulus size | allowed (2048–8192-bit) |
| 5 | RSA-PSS, SHA-384, MGF1-SHA-384, salt 48 | modulus size | allowed (2048–8192-bit) |
| 6 | RSA PKCS#1 v1.5, SHA-256 | modulus size | **refused unless the policy allows it**; for hardware that cannot do PSS |

The signer key's type, curve and size must match the suite, or the key is refused. Ed25519 and ML-DSA are reserved
for later suites (Ed25519 is not in .NET 10; an ML-DSA-44 signature is 2420 bytes).

### 5.6 Limits

Binary key ≤ 16 KiB; text input ≤ 32 Ki characters including white space; certificates ≤ 4096 bytes each, at most 3.
Parsing is single-pass, without recursion, and allocates no more than proportional to the input.

## 6. Semantics

### 6.1 Identifiers and features

- Product and licence-type IDs are global numbers registered in the docs table:
  products `1` KeysGateway, `2` KeyLord; licence types `1` InternalServer, `2` PublicServer, `3` EndUserPro.
- The validator does not judge the licence type. A product must refuse types it does not know.
- Feature bits only grant. A restriction is never a feature bit. Unknown bits are kept and ignored by products.

### 6.2 Term

With L = local today (from the context's `TimeProvider`):

- no expiration date: `Perpetual`;
- L ≤ expiration: `Active` (days left reported);
- expiration < L ≤ expiration + cooldown: `GracePeriod` (last day reported);
- otherwise `Expired`.

### 6.3 Version coverage

For the running build, m = major version and r = release date (both supplied by the product in the context).
D = eligible release date limit if set, otherwise the update eligibility end date if set.

The build is covered when every set restriction holds:

- minimum major version set → m ≥ minimum;
- major version limit set → m < limit;
- D set → r ≤ D.

The result names each restriction that fails. Examples for a v2 licence bought 2027-01-10 with minimum 2, limit 3 and
D = 2028-01-10: 2.5 released 2027-11 (after 3.0) is covered; 2.9 released 2029 is not (date); 3.0 released 2027-09 is
not (limit; a new key is issued on request); 1.x is not (minimum). A subscription has no limit and D = term end.

### 6.4 Update eligibility

Update eligibility end date set → eligible while L ≤ that date; not set → not restricted. Installers and download
services use this; running software does not.

### 6.5 Clock

The release-date rules do not depend on the clock. For the term, the evaluator reports `ClockBehind` when
L < issue date − 1 day or L < build release date − 1 day (one day of tolerance for time zones) and then evaluates the
term with the later of those dates instead of L. Products may add their own persisted high-water mark.

### 6.6 Convenience

`LicenseEvaluation.CanRun` = product matches ∧ term is not `Expired` ∧ version covered. Products remain free to apply
stricter or product-specific rules (licence type, evaluation flag, features).

## 7. Trust and validation

### 7.1 Policy (supplied by the product, compiled in)

- pinned root certificates (one or more);
- required signer EKU OID (Allied Bits: `2.25.188026023633945711327794298033842712523`);
- allowed suites (default 1–5);
- referenced signers with their CA certificates (for referenced mode);
- distrusted certificates: SHA-256 of SubjectPublicKeyInfo, optional cut-off date (licences issued on or after it are
  refused; no date = all), optional allow-list of licence IDs;
- revoked licence IDs.

The policy must never come from a configuration file the user or operator controls; products compile it in.

### 7.2 Validation steps

1. Decode the text (§8). Failure: `Corrupted` (bad characters, impossible length, non-zero padding, check symbol
   mismatch).
2. Read the envelope header and signer section, within the limits. Failure: `Malformed`,
   `UnsupportedFormatVersion`, `UnsupportedAlgorithm`.
3. Obtain the signer certificate (embedded, or from the policy by the referenced ID: `SignerNotFound`). Check that its
   key matches the suite: `UnsupportedAlgorithm`.
4. Verify the signature over label ‖ signed bytes: `SignatureInvalid`.
5. Parse the body strictly: `Malformed`, `UnsupportedCriticalField`.
6. Build the chain with `X509Chain`: `CustomRootTrust` with the pinned roots, the key's and the policy's CA
   certificates in `ExtraStore`, `RevocationMode.NoCheck`, downloads disabled, time-validity flags ignored. Then check
   manually and identically on every platform:
   - the chain ends at a pinned root (compared by DER bytes), at most 4 certificates;
   - every certificate was valid on the issue date (UTC dates of NotBefore/NotAfter, ±1 day);
   - no certificate includes an extension more than once (RFC 5280 §4.2; `duplicate-extension`);
   - every certificate, root included, is signed with SHA-256 or stronger and has an RSA key of at least 2048 bits or
     an EC key on P-256, P-384 or P-521 (`weak-algorithm`; checked before the path is built as well);
   - the signer has the required EKU, digitalSignature key usage when Key Usage is present, and is not a CA;
   - every CA certificate below the root has CA basic constraints, keyCertSign, and either no EKU extension or one that
     includes the required EKU or anyExtendedKeyUsage.
   Failures: `ChainUntrusted` (no chain to a pinned root, bad signatures, validity), `SignerNotAuthorized` (EKU, key
   usage, constraints, repeated extensions, weak algorithms).
7. Distrust list (any certificate in the chain) and revoked licence IDs: `SignerDistrusted`, `Revoked`.
8. `Authentic`: the result carries the `AuthenticLicense` (data, signer subject and thumbprint, root thumbprint,
   embedded or referenced).

Only an `Authentic` result exposes licence data. The evaluator accepts only `AuthenticLicense`.

### 7.3 PKI recommendation for Allied Bits

- Root: ECDSA P-384, SHA-384, 30 years, kept offline, basicConstraints critical CA:TRUE (pathlen 0 without
  intermediates), keyUsage critical keyCertSign, cRLSign.
- Signer: ECDSA P-256 (suite 1), signed by the root, 5 years, basicConstraints critical CA:FALSE, keyUsage critical
  digitalSignature, extendedKeyUsage critical = the licence EKU, SKI and AKI.
- Avoid RSA-PSS in certificate signatures: macOS refuses such chains.
- The docs include OpenSSL configuration and commands for both, and the rotation procedure: issue the next signer
  before the current one expires; with embedded certificates, no application update is needed. Root rotation: ship the
  new root alongside the old one in application updates well before signing with it.

Typical Allied Bits key (embedded P-256 signer, P-384 root): about 650 bytes, about 1,040 Crockford characters.

## 8. Text encoding

- Alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. Bytes are read as one big-endian bit stream, 5 bits per symbol; the
  last symbol is padded with zero bits on the right. Leading and trailing zero bytes are preserved.
- One check symbol is appended: c = 0; for each data symbol value v: c = (c·32 + v) mod 37; alphabet for 32–36:
  `* ~ $ = U`. It detects any single wrong symbol and any swap of two adjacent symbols. It is not a security measure.
- Output is uppercase. `Format` options: single line (default), or groups of 5 separated by `-`, with an optional line
  width.
- Parsing ignores ASCII white space and `-`, accepts lowercase, maps `O`→0 and `I`/`L`→1, accepts `U` and
  `* ~ $ =` only as the final (check) symbol, and rejects any other character, a symbol count that no byte length
  produces, and non-zero padding bits.

## 9. Generation

- `LicenseKeyGenerator.Generate(LicenseData, options)` returns the text (also a binary variant). It validates every
  field and combination in §5.4–§6 and refuses what the validator would refuse. It NFC-normalizes the name and the
  order information before checking them, and refuses an empty order information or custom data value (`null` means
  not set). `LicenseData.CustomData` holds its own copy of the bytes and exposes them read-only. The issue date defaults to the local date from the generator's `TimeProvider`.
- It refuses a signer certificate without the EKU, not valid on the issue date, or whose key does not match the suite.
- Optional self-check: given a `LicenseTrustPolicy`, it validates the produced key before returning it (recommended in
  issuing tools).
- `CertificateLicenseSigner`:
  - `FromCertificate(cert, caCertificates, ownsCertificate)`: the caller keeps ownership unless it passes ownership.
  - `FromStore(location, thumbprint)`: exactly one certificate with a private key; the key stays in its provider
    (CNG/KSP on Windows, including smart cards; PIN prompts come from the provider). On macOS only the default
    keychain is searched; on Linux `X509Store` has no hardware support (an OpenSSL provider key can be wrapped by the
    caller and passed to `FromCertificate`).
  - `FromPkcs12File(path, password)`: `X509CertificateLoader.LoadPkcs12CollectionFromFile` with default loader limits
    and `EphemeralKeySet` (not on macOS, where the default is used); the certificate with the private key is the
    signer, and the CA certificates embedded are those on the issuer path from the signer, up to but excluding the
    self-signed root (other certificates in the file are ignored).
  - Disposable; it disposes what it owns.
- Passwords and keys never appear in exceptions, logs or test output.
- Signing is synchronous. `ILicenseSigner` lets later HSM or cloud KMS signers plug in without format changes.

## 10. Repository and packaging

- A new git repository: `src/`, `tests/`, `samples/` (a console generator and a console
  validator), `docs/`, `testvectors/`.
- Conventions of other Allied Bits libraries: .NET 10 SDK pinned in `global.json`, central package management, analyzers,
  `TreatWarningsAsErrors`, nullable, deterministic builds, SourceLink, strong naming with a committed public key
  (the private key stays with Allied Bits), XML docs for all public APIs.
- Tests: xUnit v3 on Microsoft.Testing.Platform; a property-based testing library in tests only.
- Leak-check git hooks (no private material or local tool files in the public tree).
- Docs: README, architecture, format specification (normative), cryptographic design, trust model, threat model,
  generation and validation guides, certificate stores and PFX, OpenSSL PKI guide, rotation and compromise procedures,
  integration examples, identifier registry, build and test.
- NuGet metadata: Apache-2.0 expression, Allied Bits authorship, repository URL, package README and icon to be
  provided.

## 11. Testing

All categories of the request: round trips and every field and option combination; boundaries; Unicode names and order information; custom
data at 1 and 1024 bytes, refused when empty or longer; maximum sizes; deterministic serialization (byte-exact for given data; signatures are randomized for ECDSA and PSS, so vectors
are verify-only); Crockford reference vectors and every formatting variation; malformed, truncated, trailing, oversized,
non-canonical and random input; every suite; chains (good, wrong root, multiple roots, intermediates, missing EKU,
CA as signer, expired at issue date, valid only at issue date); referenced mode; distrust with and without cut-off and
allow-list; revoked IDs; tampering with every field, the signature and the embedded certificates; suite substitution;
term, cooldown, update and version boundaries with a fake `TimeProvider`; clock behind. Test certificates are generated
in code; persistent compatibility vectors (public material only) live in `testvectors/`. A fuzzing harness for the
decoder and parser is provided separately from the normal test run. Hardware-token tests are manual and documented.

## 12. Threat model (summary; full document in docs)

| Threat | Handling |
|---|---|
| Changing contents, product, restrictions, flags | Signature over everything but the signature. |
| Forged signature, wrong key | Signature verification with the chain-validated signer key. |
| Substituted signer certificate | Chain to a pinned root plus required EKU; the key's certificates are untrusted input. |
| Substituted root | Roots are compiled into the product; never from the key, OS store or configuration. Patching the product is out of scope. |
| Algorithm substitution or downgrade | Closed suite list, policy allow-list, suite must match the signer key; suite byte is signed. |
| Cross-protocol reuse of signatures | Domain label, dedicated EKU, dedicated keys. |
| Malformed, truncated, oversized, non-canonical, duplicate fields, overflow | Strict canonical single-pass parser, explicit limits, range checks. |
| Unknown restrictions in newer keys | Critical fields and format version refusal. |
| Denial of service | Input size limits before decoding; at most 3 certificates of bounded size; no network access. |
| Clock manipulation | Release-date rules are clock-independent; `ClockBehind` detection; products may add more. Cannot be fully solved offline. |
| Signing key compromise | Distrust with cut-off and allow-list; needs an application update; backdated keys cannot be told apart. |
| Copying and redistribution | Not prevented; the licensee name identifies the source. |
| Modified application or trust policy | Not prevented by any offline key format. |
| Reading what a key contains | Not prevented: keys are signed, not encrypted. Order information and custom data must not carry secrets. |

## 13. Left to the builder

Exact public type and member names; internal structure of the reader and writer; the property-based and fuzzing
libraries; sample application details; the format of the persisted test vectors; documentation layout.
