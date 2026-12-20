# Generating licence keys

This guide is for issuing tools. Generation lives in the `AlliedBits.LicenseKeyLib.Generation` package, which only
the issuer uses; products ship only `AlliedBits.LicenseKeyLib`. The sample `samples/LicenseKeyGen` is a complete
issuing tool built on what this page describes.

## Example

```csharp
using AlliedBits.LicenseKeyLib;
using AlliedBits.LicenseKeyLib.Generation;

const string SignerEku = "2.25.188026023633945711327794298033842712523";

// The PFX password comes from the environment or a prompt, never from source code or the command line.
using var signer = CertificateLicenseSigner.FromPkcs12File("signer.pfx", Environment.GetEnvironmentVariable("PFX_PASS"));
// Or from PEM files, a certificate chain and an encrypted PKCS#8 key (since 1.1.0):
// using var signer = CertificateLicenseSigner.FromPemFiles(
//     "signer-chain.pem", "signer.p8", Environment.GetEnvironmentVariable("SIGNER_P8_PASS"));
var selfCheck = new LicenseTrustPolicyBuilder()
    .AddRoot(File.ReadAllBytes("root.cer")) // DER; for PEM text use AddRootPem(File.ReadAllText("root.crt"))
    .RequireSignerEku(SignerEku)
    .Build();
var generator = new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions
{
    SignerEku = SignerEku,
    SelfCheckPolicy = selfCheck,
});

var data = new LicenseData
{
    ProductId = 1,
    LicenseTypeId = 2,
    LicenseId = 100001,
    IssueDate = generator.Today,
    Seats = 5,
    LicenseeName = "Example Corporation",
    Features = 0b11,
    ExpirationDate = new DateOnly(2036, 12, 31),
    CooldownDays = 30,
    UpdateEligibilityEndDate = new DateOnly(2028, 12, 31),
    MinimumMajorVersion = 1,
    MajorVersionLimit = 5,
    OrderInformation = "Order 2026-0042",
    CustomData = new byte[] { 0x01, 0x0A, 0x0B },
};

string key = generator.Generate(data, LicenseKeyTextFormat.Grouped);
```

## The signer

The generator signs through an `ILicenseSigner`. `CertificateLicenseSigner` covers certificates with a private key
from four sources; [certificates.md](certificates.md) describes each, with its errors:

| Factory | Source |
|---|---|
| `FromPkcs12File(path, password, suite)` | A PKCS#12 (PFX) file with the signer, its key and, optionally, the CA certificates |
| `FromPemFiles(certificatePath, privateKeyPath, password, suite)` | A PEM file with the signer and, optionally, the CA certificates in any order, and a PEM key file: PKCS#8 (`PRIVATE KEY`), encrypted PKCS#8 (`ENCRYPTED PRIVATE KEY`, password required), or an unencrypted traditional `EC PRIVATE KEY` or `RSA PRIVATE KEY` |
| `FromStore(location, thumbprint, caCertificates, suite)` | The operating system's personal store, including hardware-backed keys |
| `FromCertificate(certificate, caCertificates, ownsCertificates, suite)` | An `X509Certificate2` with a private key from anywhere |

`FromPemFiles` takes as signer the certificate whose public key matches the key, and embeds the certificates on the
issuer path from it, never the root. The files must be ASCII or UTF-8. Its own detail codes: `unsupported-encoding` (a UTF-16 file),
`password-required` (an encrypted key and a null password)
and `unsupported-key-format` (a legacy `Proc-Type: 4,ENCRYPTED` key or another key type) as `ArgumentException`;
`certificate-not-found`, `no-private-key`, `multiple-private-keys`, `key-mismatch` (no certificate has the key's
public key) and `multiple-certificates` (two different certificates for the key, such as a renewed one) as
`InvalidOperationException`. A wrong password is the platform's
`CryptographicException`; no message contains the password or key material.

## The licence data

`LicenseData` is an immutable record. The fields and their rules are specified in
[format.md, section 6](format.md#6-body); in short:

| Property | Required | Rules |
|---|---|---|
| `ProductId` | yes | 1 … 2³¹−1, from [identifiers.md](identifiers.md) |
| `LicenseTypeId` | yes | 1 … 2³¹−1, defined by the product |
| `LicenseId` | yes | 1 … 2⁶⁴−1, unique per issued licence; revocation and logs use it |
| `IssueDate` | yes | Use `generator.Today` (the local date of the generator's clock) unless you have a reason not to. Certificates are checked at this date. |
| `Seats` | yes | −1 unlimited worldwide, 0 unlimited within one country, 1 or more a count |
| `LicenseeName` | yes | 1–256 characters, at most 1024 UTF-8 bytes; see the text rules below |
| `IsEvaluation` | no | Informational; the product decides what it means |
| `Features` | no | 64-bit mask; bits only grant, their meaning belongs to the product |
| `ExpirationDate` | no | Not before `IssueDate`; null means perpetual |
| `CooldownDays` | no | 1–3650; needs `ExpirationDate` |
| `UpdateEligibilityEndDate` | no | Last day of update eligibility; also the release-date bound when `EligibleReleaseDateLimit` is not set |
| `EligibleReleaseDateLimit` | no | Last covered release date |
| `MinimumMajorVersion` | no | 0 or more |
| `MajorVersionLimit` | no | 1 or more; above `MinimumMajorVersion` |
| `OrderInformation` | no | Free text for the issuer, same rules as the name; never empty (null means not set) |
| `CustomData` | no | 1–1024 bytes, the product's own layout. Null, a null `byte[]` and empty bytes all mean "not set": the property reads as null and the key has no field 8. The record keeps a private copy. |
| `Extensions` | no | Non-critical fields 9–1023, ascending; for fields this version does not know |

`IssueDate` and `Seats` have no defaults on purpose: a caller who forgets them gets a compile error, not a licence
issued for year 1 or for unlimited seats. Everything in a key is readable by its holder; never put secrets into order
information or custom data.

**Text.** The generator puts the licensee name and the order information into Unicode Normalization Form C before it
checks them (`generator.Normalize(data)` does only this step). The texts must then have no control characters, no
bidirectional overrides or isolates, no noncharacters and no leading or trailing white space. If the runtime cannot
normalize (.NET in invariant globalization mode), the generator refuses non-ASCII text with
`normalization-unavailable`; an issuing tool that issues non-ASCII names must run with ICU enabled.

## Options

| `LicenseKeyGeneratorOptions` | Meaning |
|---|---|
| `SignerEku` (required) | The licence EKU OID; the signer certificate must carry it. |
| `SignerMode` | `Embedded` (default): the key carries the signer and its CA certificates. `Referenced`: the key names the signer by ID, and products must register the signer in their policy. |
| `TimeProvider` | The clock behind `generator.Today`; default the system clock. |
| `SelfCheckPolicy` | A trust policy to validate every key against before it is returned. Recommended. |

## What the generator checks

`Generate(data, format)` returns the key text; `GenerateBinary(data)` returns the binary key, which
`LicenseKeyText.Encode(binary, format)` turns into text. Both:

1. normalize the texts (above);
2. check that the signer certificate lists the EKU of the options;
3. check that the signer certificate is valid on the issue date, **exactly**: the UTC calendar dates of NotBefore and
   NotAfter must enclose the issue date, with no tolerance (the validator allows one day on each side, and also
   checks the CA certificates and the root at that date);
4. check every field and combination, as the validator would, and that the signer's key fits its suite;
5. sign through the `ILicenseSigner`;
6. with a `SelfCheckPolicy`, validate the result and compare the data read back with the data given.

**A fresh signer and the issue date.** OpenSSL sets a new certificate's NotBefore to the current UTC time, while the
issue date is the generator's local date. West of UTC, a signer issued today may therefore be refused with
`signer-not-valid-at-issue-date` until the next local day. Back-date the certificate's start or wait a day
([pki-openssl.md](pki-openssl.md#2-signer)).

**The self-check** is the only guard against a signer that produces a bad signature (a faulty provider or token) and
catches a signer that is not authorized under the products' policy (wrong root, missing key usage, a CA as signer). Use
the same roots and EKU as the products.

## Checking without generating

`generator.Validate(data)` (since 1.1.0) runs steps 1 to 4 above without signing and reports the problems instead of
throwing. It suits an issuing form that wants to show every problem at once, or a dry run before a batch:

```csharp
LicenseGenerationValidation check = generator.Validate(data);
if (!check.IsValid)
{
    foreach (string code in check.Errors)
    {
        Console.Error.WriteLine(code); // for example "signer-not-valid-at-issue-date" or "out-of-range:seats"
    }
}
```

- `Errors` holds the detail codes that `GenerateBinary` would throw (see [Errors](#errors)), without the parameter
  name, in check order: each text that cannot be normalized (`normalization-unavailable`), `signer-missing-eku`,
  `signer-not-valid-at-issue-date`, then the first problem of the data and structure rules (step 4 reports one code,
  as `GenerateBinary` does). `GenerateBinary` stops at the first of them.
- Every step that can run is reported. When a text cannot be normalized, step 4 is skipped: it reports only its first
  problem, which on the unnormalized text could be one that normalization would remove. Its other problems (such as
  `certificate-count` or `key-mismatch`) then appear only once the texts can be normalized.
- Nothing is signed: the signer's `Sign` is not called, so the self-check (step 6) and the signature length do not
  run. A valid result therefore does not promise that `GenerateBinary` succeeds; the signing provider or the
  self-check can still refuse.
- `Validate` throws `ArgumentNullException` for null data, and lets exceptions from the signer's members and the
  provider pass through, as `GenerateBinary` does; it does not throw for problems with the data or the signer
  certificate.

## Text layout

| `LicenseKeyTextFormat` | Output |
|---|---|
| `SingleLine` (default, or null) | One line of upper-case symbols |
| `Grouped` | Groups of 5 separated by `-`, on one line |
| `new LicenseKeyTextFormat { UseGroups = true, LineWidth = 59 }` | Groups, with line breaks (`\n`) so that a line has at most 59 characters (10 groups) |
| `new LicenseKeyTextFormat { LineWidth = 64 }` | Lines of 64 symbols |

All layouts decode to the same key. A width below 5 with groups, or a negative width, throws
`ArgumentOutOfRangeException`.

## Errors

The generator never puts values from the data into an exception. Messages start with a short detail code.

| Exception | Detail code | Cause |
|---|---|---|
| `ArgumentException` | `out-of-range:<field>` | A value outside its range (`product-id`, `license-type-id`, `license-id`, `issue-date`, `seats`, `expiration-date`, `cooldown-days`, `update-eligibility-end-date`, `eligible-release-date-limit`, `minimum-major-version`, `major-version-limit`, `custom-data` (over 1024 bytes)). |
| | `bad-text:<field>:<reason>` | The name or order information breaks a text rule: `empty`, `invalid-utf16`, `too-many-characters`, `control-character`, `bidi-character`, `noncharacter`, `surrounding-whitespace`, `not-nfc`. |
| | `expiration-before-issue`, `cooldown-without-expiration`, `limit-not-above-minimum` | A combination rule. |
| | `extension-number`, `extension-order`, `extension-size` | An extension below 9 or above 1023, out of order, or over 1024 bytes. |
| | `normalization-unavailable` | Non-ASCII text on a runtime that cannot normalize. |
| | `key-mismatch`, `rsa-key-size` | The signer's key does not fit its suite (only with a custom `ILicenseSigner`). |
| | `certificate-count`, `certificate-length`, `self-signed-in-key`, `too-long` | The signer's certificates do not fit into a key: more than 2 CA certificates, a certificate over 4096 bytes, a self-issued certificate among them, or a key over 16384 bytes. |
| | `signature-length` | A custom `ILicenseSigner` returned a signature of the wrong length. |
| | `bad-oid` | (constructor) `SignerEku` is not a dotted-decimal OID. |
| `InvalidOperationException` | `signer-missing-eku` | The signer certificate lacks the EKU. |
| | `signer-not-valid-at-issue-date` | The signer certificate is not valid on the issue date. |
| | `self-check-failed:<Status>:<Detail>` | The self-check refused the key, for example `self-check-failed:ChainUntrusted:no-chain`. |
| `ArgumentNullException`, `ArgumentOutOfRangeException` | | Null arguments; an undefined `SignerMode`. |

Exceptions from the signing provider (a removed token, a cancelled PIN prompt) pass through unchanged, usually as
`CryptographicException`.

## Thread safety and ownership

- A `LicenseKeyGenerator` is not thread-safe, because signers may not be. Use one generator per thread, or serialize
  the calls.
- The generator does not own the signer and never disposes it.
- `CertificateLicenseSigner` is not required to be thread-safe either; see [certificates.md](certificates.md).
- The policy used for the self-check is immutable and thread-safe.

## Custom signers

`ILicenseSigner` lets a key in a hardware security module or a cloud key management service sign without a format
change. It supplies the signer certificate, the CA certificates to embed (towards the root, never the root), the
suite, and a `Sign` method that returns the signature in the suite's format (IEEE P1363 for ECDSA):

```csharp
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AlliedBits.LicenseKeyLib;
using AlliedBits.LicenseKeyLib.Generation;

/// <summary>Signs with an ECDSA P-256 key held by an external service (represented here by an ECDsa instance).</summary>
public sealed class ExternalLicenseSigner(X509Certificate2 certificate, ECDsa key) : ILicenseSigner
{
    public X509Certificate2 Certificate { get; } = certificate;

    public IReadOnlyList<X509Certificate2> CaCertificates { get; } = [];

    public SignatureSuite Suite => SignatureSuite.EcdsaP256Sha256;

    public byte[] Sign(ReadOnlySpan<byte> data) =>
        key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
}
```

A service that signs a digest rather than the data receives the hash of the data: SHA-256 for suites 1, 4 and 6,
SHA-384 for suites 2 and 5, SHA-512 for suite 3. The generator checks the signature's length, and the self-check verifies it.

## Keeping records

Record every issued licence ID with its data in the issuer's own database. The library keeps nothing; revocation
works by licence ID, and the IDs must stay unique.
