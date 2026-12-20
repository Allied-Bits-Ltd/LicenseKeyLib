# AlliedBits.LicenseKeyLib

Signed licence keys for .NET: compact keys that state who may use which product, how many seats, which features,
until when, and which versions and updates are covered, and that nobody can change or forge without the issuer's
signing key. Keys are issued offline, signed with an X.509 certificate's private key, and validated offline against
root certificates that the product pins. The key format is fully specified, so that keys issued today validate with
library versions released years from now.

**Status:** version 1.0.0 is published on nuget.org:
[AlliedBits.LicenseKeyLib](https://www.nuget.org/packages/AlliedBits.LicenseKeyLib) and
[AlliedBits.LicenseKeyLib.Generation](https://www.nuget.org/packages/AlliedBits.LicenseKeyLib.Generation).

## Packages

| Package | Who uses it | What it does |
|---|---|---|
| `AlliedBits.LicenseKeyLib` | Every licensed product | Decodes and validates keys against a compiled-in trust policy, and evaluates the licence for the running build (term, versions, update eligibility). |
| `AlliedBits.LicenseKeyLib.Generation` | Only the issuer's tools | Signs keys with a certificate from a PFX file, PEM files, the operating-system store (including hardware tokens) or your own signer. |

A product ships only `AlliedBits.LicenseKeyLib`; it never contains the generator or a private key. Both packages target
.NET 10 and .NET 11. `AlliedBits.LicenseKeyLib` depends on nothing outside the shared framework; `AlliedBits.LicenseKeyLib.Generation`
depends on the `AlliedBits.LicenseKeyLib` package and nothing else outside the shared framework.

## Quick start: validate a key

```csharp
using AlliedBits.LicenseKeyLib;

const string RootPem = "-----BEGIN CERTIFICATE-----\n<your root certificate>\n-----END CERTIFICATE-----";
const string SignerEku = "2.25.188026023633945711327794298033842712523";

var policy = new LicenseTrustPolicyBuilder().AddRootPem(RootPem).RequireSignerEku(SignerEku).Build();
var result = new LicenseKeyValidator(policy).Validate(File.ReadAllText("license.key"));
if (!result.IsAuthentic)
{
    Console.WriteLine($"Licence key refused: {result.Status} {result.Detail}");
    return;
}

var evaluation = LicenseEvaluator.Evaluate(result.License, new LicenseEvaluationContext
{
    ProductId = 1, MajorVersion = 2, ReleaseDate = new DateOnly(2027, 3, 1),
});
Console.WriteLine($"{result.License.Data.LicenseeName}: can run {evaluation.CanRun}, term {evaluation.Term}");
```

The root and the EKU are compiled into the product; never load them from a file that someone could replace.

## Quick start: generate a key

```csharp
using AlliedBits.LicenseKeyLib;
using AlliedBits.LicenseKeyLib.Generation;

const string SignerEku = "2.25.188026023633945711327794298033842712523";
using var signer = CertificateLicenseSigner.FromPkcs12File("signer.pfx", Environment.GetEnvironmentVariable("PFX_PASS"));
var generator = new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions
{
    SignerEku = SignerEku,
    // root.cer is DER; AddRoot refuses PEM text, which goes to AddRootPem.
    SelfCheckPolicy = new LicenseTrustPolicyBuilder().AddRoot(File.ReadAllBytes("root.cer")).RequireSignerEku(SignerEku).Build(),
});
// Or from PEM files: CertificateLicenseSigner.FromPemFiles("signer-chain.pem", "signer.p8", <key password>).
string key = generator.Generate(new LicenseData
{
    ProductId = 1, LicenseTypeId = 2, LicenseId = 100001, IssueDate = generator.Today, Seats = 5,
    LicenseeName = "Example Corporation", ExpirationDate = new DateOnly(2027, 12, 31),
});
File.WriteAllText("license.key", key);
```

The EKU `2.25.188026023633945711327794298033842712523` belongs to Allied Bits; use your own OID for your own keys
([identifiers.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/identifiers.md)). [pki-openssl.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/pki-openssl.md) shows how to make the root, the signer
and the PFX, and [samples/](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/samples/README.md) has a complete issuing tool and checker.

## Documentation

| Document | Content |
|---|---|
| [docs/format.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/format.md) | The key format, version 1: normative specification, status and detail codes, worked example |
| [docs/validation.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/validation.md) | Validating and evaluating keys in a product; logging and localization |
| [docs/generation.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/generation.md) | Generating keys in an issuing tool |
| [docs/certificates.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/certificates.md) | Signers from code, stores, PFX and PEM files, and hardware tokens |
| [docs/integration.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/integration.md) | A complete product integration, including an installer helper |
| [docs/trust-model.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/trust-model.md) | How trust is decided: pinned roots, EKU, chains, distrust and revocation |
| [docs/crypto.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/crypto.md) | Cryptographic design: suites, signed data, identifiers |
| [docs/threat-model.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/threat-model.md) | What keys protect against and what they do not |
| [docs/pki-openssl.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/pki-openssl.md) | Making the root, signer and PFX (or PEM files) with OpenSSL |
| [docs/rotation.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/rotation.md) | Signer and root rotation, and what to do after a compromise |
| [docs/identifiers.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/identifiers.md) | Product IDs, licence types and the signer EKU |
| [docs/building.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/building.md) | Building, testing, strong naming, packaging, fuzzing |
| [docs/design.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/design.md) | The approved design and its rationale |
| [testvectors/README.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/testvectors/README.md) | The frozen compatibility vectors |
| [CHANGELOG.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/CHANGELOG.md) | Changes by version |

## Building

```sh
dotnet build AlliedBits.LicenseKeyLib.slnx
dotnet test --solution AlliedBits.LicenseKeyLib.slnx
```

See [docs/building.md](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/docs/building.md) for strong naming, release builds, packaging and the leak-check hooks.

## Licence

Apache License 2.0; see [LICENSE](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/LICENSE) and [NOTICE](https://github.com/Allied-Bits-Ltd/LicenseKeyLib/blob/main/NOTICE). Copyright (c) Allied Bits Ltd.
