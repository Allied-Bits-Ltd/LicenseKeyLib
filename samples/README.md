# Samples

Two console programs show the intended use of the libraries. They are samples: they depend only on the two library
projects, are not packed, and are part of the solution so that they build with it.

| Sample | Library | What it shows |
|---|---|---|
| `LicenseKeyGen` | `AlliedBits.LicenseKeyLib.Generation` | An issuing tool: loads a signer from a PFX file, PEM files or the operating-system store, reads a licence description (`license-example.json`), generates a key, and checks it before writing it. |
| `LicenseKeyCheck` | `AlliedBits.LicenseKeyLib` | A product-side check: pins root certificates, validates a key, prints the licence fields and, with a product context, the evaluation. |

## Build

```sh
dotnet build AlliedBits.LicenseKeyLib.slnx
```

## Make the certificates

`docs/pki-openssl.md` has the OpenSSL commands for a root, a signer, the root as `root.cer`, and the signer as a PFX
or as PEM files (an encrypted PKCS#8 key and a certificate chain file).
Keep those files in a folder outside the repository.

## Generate a key

```sh
dotnet run --project samples/LicenseKeyGen -- \
    --pfx signer.pfx --password-env PFX_PASS \
    --eku 2.25.188026023633945711327794298033842712523 \
    --in samples/license-example.json --out key.txt --self-check-root root.cer
```

- `--pfx`, `--cert` with `--key`, and `--store` exclude each other.
- The PFX password comes from the environment variable named by `--password-env`; without it the tool asks on the
  terminal without echo. A password is never accepted as an argument.
- `--cert <file> --key <file>` loads the signer from PEM files instead of a PFX: the signer certificate with its CA
  certificates, and the private key (PKCS#8, encrypted PKCS#8, or an unencrypted traditional EC or RSA key). The
  password is asked for, or read from `--password-env`, only when the key is encrypted:

  ```sh
  dotnet run --project samples/LicenseKeyGen -- \
      --cert signer-chain.pem --key signer.p8 --password-env SIGNER_P8_PASS \
      --eku 2.25.188026023633945711327794298033842712523 \
      --in samples/license-example.json --out key.txt --self-check-root root.cer
  ```

- `--store CurrentUser|LocalMachine --thumbprint <hex>` uses a certificate in the operating-system store instead; its
  key stays in its provider.
- `--out` may not be the same file as `--in`, `--pfx`, `--cert` or `--key` (compared without regard to case on Windows and macOS), nor a
  `.pfx`, `.p12`, `.key`, `.pem` or `.json` file.
- `--grouped` writes the key in groups of five characters; `--referenced` names the signer instead of embedding it
  (the checker then needs `--signer`); `--force` overwrites an existing output file.
- The licence file uses camelCase `LicenseData` property names, dates as `yyyy-MM-dd` and `customData` as hex.
  `issueDate` is optional and defaults to today. `seats` is required (-1 unlimited worldwide, 0 unlimited within a
  country, or a count): a file without it is refused rather than read as 0.
- `--self-check-root` takes the root as DER or PEM.
- `--check` replaces `--out`: the tool runs the generator's checks (`LicenseKeyGenerator.Validate`) on the licence
  file and the signer, prints the detail code of every problem found and writes no key. Nothing is signed, so it
  takes no `--self-check-root` (nor `--force` or `--grouped`). Exit code 0 means no problem was found.
- The tool prints only the output path, the key size and the licence ID (with `--check`, only the detail codes).

## Check a key

```sh
dotnet run --project samples/LicenseKeyCheck -- \
    --root root.cer --eku 2.25.188026023633945711327794298033842712523 \
    --key key.txt --product 1 --major 2 --release 2026-12-18
```

> Loading the root from a file is a convenience of this sample. A real product compiles the root in (`AddRoot` or
> `AddRootPem` with a constant) and never loads it from a file that an operator or an attacker could replace
> (design section 7.1).

`--root` takes a root as DER or PEM (PEM text goes to `AddRootPem`, anything else to `AddRoot` as DER); a PEM file
saved with a UTF-8 byte-order mark is accepted. The exit code
is 0 for an authentic key and 1 for anything else. Without `--product`, `--major` and `--release` the
tool only validates; with them it also evaluates the licence for that product, version and release date.

Both programs print their usage with `--help`, and exit with 2 on bad arguments.
