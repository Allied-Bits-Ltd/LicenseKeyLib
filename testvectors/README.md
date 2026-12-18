# Compatibility vectors

Frozen keys, certificates and expected results that the test suite checks on every run. Keys issued today must
validate with library versions released years from now; these files are the proof.

## Rules

- **Existing files never change once committed.** A fix to a vector hides the regression the vector exists to catch.
  Later additions (new cases, a new format version) go into a new folder (`v2/`, `v3/`, ...). The test suite finds every
  `testvectors/v*/` folder with a `vectors.json` automatically and runs it; the old folders must keep passing.
- **Public material only:** certificates (public parts), licence keys and expected results. No private keys, no PFX
  files, no passwords. The signing keys of the test certificates were discarded after the keys were issued.
- The files are binary-exact (`.gitattributes` marks `testvectors/**` as `-text`): no line-end conversion, and the key
  `.txt` files have no trailing newline.
- Signatures of ECDSA and RSA-PSS are randomized, so the vectors are **verify-only**: they cannot be regenerated
  byte-for-byte, and the tests never try to.

## Layout of `v1/`

| File | Content |
|---|---|
| `vectors.json` | The index: `formatVersion`, `base32` pairs, `bodies`, and `keys` with their policy and expected result. |
| `<name>.txt` | A licence key as one line of Crockford Base32 text. |
| `<name>.root.cer` | The root certificate (DER) the vector's policy pins. |
| `<name>.signer.cer`, `<name>.ca<N>.cer` | Signer and CA certificates (DER), for referenced-mode vectors. |
| `wrong-root.other-root.cer` | A root that did not issue the key. |

`vectors.json` is camelCase JSON:

- `base32`: `{ hex, text }`. The text includes the check symbol.
- `bodies`: `{ name, data, bodyHex }`. The data serializes to exactly `bodyHex` (the key body, without envelope or
  signature).
- `keys`: `{ name, file, roots, signerEku, allowedSuites, referencedSigners, distrusted, revoked, expected, evaluations }`.
  `expected` holds `status`, `detail`, `licenseId` and, for authentic keys, every licence field in `data` (dates as
  `yyyy-MM-dd`, custom data and extension bytes as lower-case hex, absent optional fields omitted). `evaluations` list
  an evaluation context (product, major version, release date) and the expected term, days left, version coverage,
  update eligibility, `canRun` and `clockBehind`. Each context carries its own clock: `today` is the local date (the
  clock shows 12:00 UTC, the local zone is UTC).
- `base32Text`: `{ name, text, hex | error }`: text a decoder must accept (lowercase, `O`/`I`/`L` aliases, hyphens, white
  space) or must refuse with the given error code.

## Fixed values

- Every key was issued on 2026-12-15.
- Evaluations use the `today` of their context (12:00 UTC, local zone UTC).
- Field numbers 1000-1023, licence-flag bit 63 and format version `FF` are reserved and never assigned, so the
  vectors that use them as "unknown" stay unknown forever.
- The validity of certificates is checked at the issue date, so the keys keep validating after the test certificates
  expire.

## How they were made

By the `TestVectorWriter` test (explicit; it runs only with `LICENSEKEYLIB_WRITE_VECTORS=1` and refuses to overwrite
an existing `vectors.json`). The `TestVectorTests` class reads the files only, with no key generation.
