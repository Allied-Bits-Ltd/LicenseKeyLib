# Licence key format, version 1

Status: **normative**. This document specifies the binary format, the text encoding and the validation rules of
format version 1 completely enough to write an independent, compatible validator. Where it differs from
[design.md](design.md), this document wins.

The words MUST, MUST NOT and SHOULD are used as in RFC 2119. Every MUST is a hard rule: a key that breaks any of
them is invalid, and there is no lenient mode.

Contents:

1. [Overview](#1-overview)
2. [Primitive encodings](#2-primitive-encodings)
3. [Envelope](#3-envelope)
4. [Signed data and signature](#4-signed-data-and-signature)
5. [Signature suites](#5-signature-suites)
6. [Body](#6-body)
7. [Text values](#7-text-values)
8. [Text encoding of a key](#8-text-encoding-of-a-key)
9. [Limits](#9-limits)
10. [Reserved values](#10-reserved-values)
11. [Validation](#11-validation)
12. [Status and detail codes](#12-status-and-detail-codes)
13. [Compatibility rules](#13-compatibility-rules)
14. [Worked example](#14-worked-example)

## 1. Overview

A licence key is a byte string (the **binary key**), usually distributed as Crockford Base32 text with one check
symbol (the **key text**, section 8).

```
+--------+---------+-------+-------+----------------+------------------+-----------+
| magic  | version | flags | suite | signer section | body             | signature |
| 4 B    | 1 B     | 1 B   | 1 B   | section 3.2    | section 6        | L bytes   |
+--------+---------+-------+-------+----------------+------------------+-----------+
|<------------------------- signed (after the label) ----------------->|
```

The signature covers a fixed label followed by every byte before the signature (section 4). The signature length L
is not stored: it follows from the suite and the signer's public key, so a reader must know the signer certificate
before it can tell where the body ends.

The format has no encryption. Anyone who holds a key can read every field.

## 2. Primitive encodings

### 2.1 varint

An unsigned integer of up to 64 bits as unsigned LEB128: 7 bits per byte, least significant group first; the high
bit (0x80) of a byte is set when another byte follows.

- The encoding MUST be the shortest one: a final byte 0x00 after at least one byte is invalid (`80 00` for 0 is
  invalid; `00` is the only encoding of 0).
- At most 10 bytes. The 10th byte, when present, MUST be 0x00 or 0x01 (anything larger overflows 64 bits); since it
  is final and non-zero after a continuation byte, it is in practice 0x01.
- Each field has its own range (section 6). A value outside it is invalid.

| Value | Bytes |
|---|---|
| 0 | `00` |
| 1 | `01` |
| 127 | `7F` |
| 128 | `80 01` |
| 300 | `AC 02` |
| 2⁶⁴−1 | `FF FF FF FF FF FF FF FF FF 01` |

### 2.2 svarint

A signed integer, ZigZag-mapped to an unsigned one and written as a varint:
`u = (n << 1) ^ (n >> 63)` with an arithmetic shift, so 0 → 0, −1 → 1, 1 → 2, −2 → 3, 2 → 4. Decoding:
`n = (u >> 1) ^ −(u & 1)`. The only svarint field (seats) has the range −1 … 2³¹−1, so the 32-bit and 64-bit
mappings give the same bytes.

### 2.3 date

A calendar date with no time and no time zone, written as a varint: the number of days since 2000-01-01, which is
day 0. Valid dates are 2000-01-01 (0) to 9999-12-31 (2921939). A larger day number is invalid.

| Date | Day number | Bytes |
|---|---|---|
| 2000-01-01 | 0 | `00` |
| 2026-12-15 | 9845 | `F5 4C` |
| 2027-12-15 | 10210 | `E2 4F` |
| 9999-12-31 | 2921939 | `D3 AB B2 01` |

### 2.4 Length-prefixed bytes

A varint byte length followed by that many bytes. Where a length limit applies, a larger length is invalid even if
the bytes are present. A length that runs past the end of the body is invalid.

### 2.5 Byte order

The only fixed-size multi-byte integer is the magic, written big-endian. Everything else is a varint.

## 3. Envelope

### 3.1 Header

| Offset | Size | Field | Rules |
|---|---|---|---|
| 0 | 4 | magic | `52 E6 EF 64`. Chosen so that the key text of format version 1 starts with `ABKEYS01`. |
| 4 | 1 | format version | `01`. Any other value: the key is refused as `UnsupportedFormatVersion`. `FF` is reserved and will never be assigned. |
| 5 | 1 | envelope flags | Bits 0–1: signer mode, `0` embedded, `1` referenced. Values 2 and 3 are invalid. Bits 2–7 MUST be 0. In practice the byte is `00` or `01`. |
| 6 | 1 | suite | The signature suite, 1–6 (section 5). 0 and 7–255 are unknown. |
| 7 | … | signer section | Section 3.2. |
| … | … | body | Section 6. |
| end − L | L | signature | Section 4. |

### 3.2 Signer section

**Embedded (mode 0).**

| Size | Field | Rules |
|---|---|---|
| 1 | certificate count n | 1–3. |
| varint | length of certificate 1 | 1–4096. |
| length | certificate 1 | The signer certificate, DER. |
| … | certificates 2 … n | Each a varint length (1–4096) and DER bytes: CA certificates in order from the signer's issuer towards the root. |

- Every certificate MUST be a well-formed X.509 certificate in DER whose encoding is exactly the bytes in the key:
  no trailing bytes, no PEM, nothing a parser would re-encode. (This library loads the certificate and compares its
  encoding with the embedded bytes.)
- No certificate in the key may be self-issued: a certificate whose encoded subject name equals its encoded issuer
  name (compared byte for byte) is invalid. Roots never travel in a key; the validator has its own.
- The order of the CA certificates is the recommended one; the validator builds the path itself and does not depend
  on it.

**Referenced (mode 1).**

| Size | Field | Rules |
|---|---|---|
| 8 | signer ID | The first 8 bytes of SHA-256 over the signer certificate's SubjectPublicKeyInfo (DER). |

The ID only selects candidate certificates from the validator's policy; it is not a security measure. The signature
decides (section 11, step 4).

### 3.3 Body and signature

The body starts right after the signer section and ends L bytes before the end of the key, where L is the signature
length (section 5). If fewer than L bytes follow the signer section, the key is invalid (`truncated`).

## 4. Signed data and signature

The signature is computed over

```
signed data = label ‖ key[0 .. end − L)
```

where `key[0 .. end − L)` is every byte of the binary key before the signature (header, signer section and body), and
`label` is the ASCII text `AlliedBits.LicenseKeyLib/LicenseV1` followed by one zero byte, 35 bytes in all:

```
41 6C 6C 69 65 64 42 69 74 73 2E 4C 69 63 65 6E 73 65 4B 65
79 4C 69 62 2F 4C 69 63 65 6E 73 65 56 31 00
```

The label is not part of the key. It keeps licence signatures distinct from anything else that might be signed with
the same private key. Everything that affects the meaning of a key, including the suite byte, the signer mode and the
embedded certificates, is inside the signed data.

## 5. Signature suites

| ID | Algorithm | Signer key | Signature (L) | Default policy |
|---|---|---|---|---|
| 1 | ECDSA, SHA-256 | EC P-256 | 64 bytes, IEEE P1363 `r ‖ s` | allowed |
| 2 | ECDSA, SHA-384 | EC P-384 | 96 bytes, IEEE P1363 | allowed |
| 3 | ECDSA, SHA-512 | EC P-521 | 132 bytes, IEEE P1363 | allowed |
| 4 | RSA-PSS, SHA-256, MGF1 with SHA-256, salt 32 bytes | RSA 2048–8192 bits | modulus size in bytes | allowed |
| 5 | RSA-PSS, SHA-384, MGF1 with SHA-384, salt 48 bytes | RSA 2048–8192 bits | modulus size in bytes | allowed |
| 6 | RSA PKCS#1 v1.5, SHA-256 | RSA 2048–8192 bits | modulus size in bytes | refused unless the policy allows it |

- The signer's public key MUST fit the suite: an EC key on exactly the named curve of the suite, or an RSA key whose
  modulus is 2048 to 8192 bits and a multiple of 8 bits. Anything else is refused (`key-mismatch`, `rsa-key-size`),
  even if the signature would verify.
- ECDSA signatures are the fixed-size concatenation of r and s, each left-padded with zeros to the curve size
  (32, 48 or 66 bytes). DER-encoded ECDSA signatures are not used.
- The suite is chosen by the issuer, but the validator decides which suites it accepts. Suite 6 exists for hardware
  that cannot produce RSA-PSS.
- Ed25519 and ML-DSA are candidates for later suites; they would get new suite numbers.

## 6. Body

### 6.1 Core fields

The body starts with these fields, always present, in this order:

| # | Field | Encoding | Range and rules |
|---|---|---|---|
| 1 | licence flags | varint | Bit 0 = evaluation licence. Any other bit set: `UnsupportedCriticalField` (a later version may define new flags that restrict). Bit 63 is reserved: it will never be assigned and a key with it set is always refused. |
| 2 | product ID | varint | 1 … 2³¹−1 |
| 3 | licence type ID | varint | 1 … 2³¹−1 |
| 4 | licence ID | varint | 1 … 2⁶⁴−1 |
| 5 | issue date | date | 2000-01-01 … 9999-12-31 |
| 6 | seats | svarint | −1 (unlimited worldwide), 0 (unlimited within one country), 1 … 2³¹−1 (a count). Other values are invalid. |
| 7 | features | varint | 0 … 2⁶⁴−1, a 64-bit mask. |
| 8 | licensee name | length-prefixed UTF-8 | 1–1024 bytes; the text rules of section 7. |

### 6.2 Optional fields

After the licensee name come optional fields until the signature. Each is a **key** (a varint) followed by a value:

```
key = (field number << 2) | (critical << 1) | wire type
```

| Bits of the key | Meaning |
|---|---|
| bit 0 | wire type: `0` = the value is a varint, `1` = the value is length-prefixed bytes (length 0–1024). There are no other wire types. |
| bit 1 | critical flag: `1` = a validator that does not know the field MUST refuse the key. |
| bits 2 and up | field number, 1–1023. |

Rules:

- Field number 0 and numbers above 1023 are invalid.
- Field numbers MUST be strictly ascending: no duplicates, canonical order.
- A known field (1–8) MUST have the wire type and critical flag of the table below; otherwise the key is invalid.
- An unknown field (9–1023) with the critical flag set: `UnsupportedCriticalField`.
- An unknown field without the critical flag is kept and exposed as a raw extension: number, wire type, value.
  Its varint value has the full 0 … 2⁶⁴−1 range; its bytes value may have 0–1024 bytes.
- A body that ends exactly at a field boundary (after the licensee name or after any complete field) is a valid,
  shorter body. Removing trailing fields changes the signed data, so the signature protects against truncation.
- Bytes after the last field that do not form a complete, valid field make the key invalid: they are read as a key
  and fail one of the rules above.

| No. | Field | Key byte | Critical | Wire type | Value |
|---|---|---|---|---|---|
| 1 | expiration date | `06` | yes | 0 | date, not before the issue date |
| 2 | cooldown days | `0A` | yes | 0 | 1–3650; requires field 1 |
| 3 | update eligibility end date | `0E` | yes | 0 | date |
| 4 | eligible release date limit | `12` | yes | 0 | date |
| 5 | minimum major version | `16` | yes | 0 | 0 … 2³¹−1 |
| 6 | major version limit | `1A` | yes | 0 | 1 … 2³¹−1; greater than field 5 when both are set |
| 7 | order information | `1D` | no | 1 | UTF-8 text, 1–1024 bytes, text rules of section 7 |
| 8 | custom data | `21` | no | 1 | 1–1024 opaque bytes |

Fields 7 and 8 MUST NOT be encoded with an empty value: an absent field means "not set". The library checks their
encoding and limits, exposes them and never interprets them. Custom data belongs to the product, which defines its
layout (a leading layout-version byte is recommended) and enforces whatever it means.

The meaning of fields 1–6 for a product build is specified in [validation.md](validation.md#evaluation).

### 6.3 Combination rules

- Expiration date (field 1) ≥ issue date.
- Cooldown days (field 2) requires an expiration date (field 1).
- Major version limit (field 6) > minimum major version (field 5) when both are set.

## 7. Text values

The licensee name and the order information follow the same rules. After decoding, the text MUST:

1. be well-formed UTF-8 (no overlong forms, no surrogates, no truncated sequences);
2. hold 1–256 Unicode scalar values (and 1–1024 bytes, from the length prefix);
3. contain no C0 or C1 control characters (U+0000–U+001F, U+007F–U+009F);
4. contain no bidirectional overrides or isolates (U+202A–U+202E, U+2066–U+2069);
5. contain no Unicode noncharacters (U+FDD0–U+FDEF, and every code point whose low 16 bits are FFFE or FFFF);
6. not start or end with white space (characters with the Unicode White_Space property);
7. be in Unicode Normalization Form C.

The checks are listed in the order in which this library reports the first failure. A runtime that cannot normalize
Unicode (.NET in invariant globalization mode) cannot check rule 7; this library then skips that rule only, when
validating. A generator in that situation refuses non-ASCII text rather than write a key it cannot check.

## 8. Text encoding of a key

### 8.1 Encoding

- Alphabet (values 0–31): `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (Crockford Base32: no I, L, O, U).
- The bytes are read as one big-endian bit stream: the most significant bit of the first byte comes first. Each
  group of 5 bits is one symbol. The last group is padded with zero bits on the right. A key of n bytes therefore has
  ⌈8n/5⌉ data symbols; leading and trailing zero bytes are preserved.
- One check symbol follows the data symbols:

  ```
  c = 0
  for each data symbol value v, in order:  c = (c * 32 + v) mod 37
  ```

  The check symbol is the character for c in the extended alphabet, where 32–36 are `*`, `~`, `$`, `=` and `U`.
  It detects any single wrong symbol and any swap of two adjacent different symbols. It is not a security measure.
- The output is upper case. Layouts: one line (the default); groups of 5 symbols separated by `-`; either one with
  line breaks (`\n`) at a maximum width. With groups, a line holds whole groups.

Examples (from `testvectors/v1/vectors.json`):

| Bytes (hex) | Text |
|---|---|
| (none) | `0` |
| `00` | `000` |
| `FF` | `ZWN` |
| `52 E6 EF 64 01` | `ABKEYS01V` |
| `72 47 57 CA F1 44 CF` | `E93NFJQH8K7G3` |

For `FF`: the bits `11111111` become `11111` (31, `Z`) and `111` padded to `11100` (28, `W`); the check value is
((0·32 + 31) mod 37 · 32 + 28) mod 37 = 1020 mod 37 = 21, `N`.

### 8.2 Parsing

A parser MUST:

1. refuse text longer than 32768 characters (white space included) before doing anything else;
2. ignore ASCII white space (space, tab, line feed, vertical tab, form feed, carriage return) and `-` anywhere;
3. accept lower case, map `O`/`o` to 0 and `I`/`i`/`L`/`l` to 1;
4. accept `*`, `~`, `$`, `=` and `U`/`u` only as the last symbol (the check symbol), and refuse any other character;
5. refuse text with no symbols;
6. refuse a symbol count that no byte length produces: with d data symbols (all symbols but the last), the byte
   length is ⌊5d/8⌋, and ⌈8 · ⌊5d/8⌋ / 5⌉ MUST equal d;
7. refuse a check symbol that does not match;
8. refuse non-zero padding bits.

This library reports the first failure in the order: too long; invalid character or misplaced check symbol (in text
order); no symbols; invalid length; check symbol mismatch; non-zero padding. Text accepted by the parser decodes to
exactly one byte string; the encoder's output for those bytes is the canonical text.

## 9. Limits

| Item | Limit |
|---|---|
| binary key | ≤ 16384 bytes |
| key text | ≤ 32768 characters, white space and hyphens included |
| embedded certificates | 1–3, each 1–4096 bytes |
| certificate path | ≤ 4 certificates including the root |
| length-prefixed value (name, order information, custom data, byte extensions) | ≤ 1024 bytes |
| text values | 1–256 scalar values |
| field numbers | 1–1023 |
| RSA keys | 2048–8192 bits, a multiple of 8 |

A parser checks the size limits before decoding. Parsing is a single pass with no recursion and allocates no more
than in proportion to the input.

## 10. Reserved values

| Value | Status |
|---|---|
| format version `FF` | Reserved; will never be assigned. Usable as a guaranteed-unknown version in tests. |
| field numbers 1000–1023 | Reserved for private and test use; will never be assigned by the format. A private field in this range is still subject to the critical-flag rules: a validator that does not know it refuses it when critical and keeps it when not. |
| field numbers 9–999 | Unassigned; future versions of this document may assign them. |
| licence flag bits 1–62 | Unassigned; a key with any of them set is refused by this version. |
| licence flag bit 63 | Reserved; will never be assigned. A key with it set is always refused (`UnsupportedCriticalField` `license-flags`), by every version. Usable as a guaranteed-unknown flag in tests. |
| suite IDs 0 and 7–255 | Unassigned. |
| envelope flag bits 2–7 | Must be 0. |

## 11. Validation

A validator is configured with a **trust policy**: one or more pinned root certificates, the required signer
extended key usage (EKU) OID, the allowed suites (default 1–5), optional referenced signers with their CA
certificates, distrusted certificates and revoked licence IDs ([trust-model.md](trust-model.md)). A pinned root MUST
be self-issued (its encoded subject name equals its encoded issuer name), MUST have a basic constraints extension
with cA true, MUST NOT include any extension more than once (RFC 5280 section 4.2) and MUST meet the minimum
algorithm strength of rule 6 below, its own self-signature included; a policy refuses any other certificate as a root
when it is built. Its key usage and EKU are not
checked. The validator processes a key in this order and stops at the first failure:

1. **Text.** Decode the key text (section 8.2). Failure: `Corrupted`.
2. **Envelope.** Check the binary size (more than 16384 bytes: `Malformed` `too-long`; fewer than 7 bytes:
   `Malformed` `truncated`, before the magic or the version is examined), then the magic, version, flags and suite
   (section 3.1), then the structure of the signer section (section 3.2: count, lengths, presence of the bytes).
   Failures: `Malformed`, `UnsupportedFormatVersion`, `UnsupportedAlgorithm` (unknown suite).
3. **Suite.** The suite MUST be allowed by the policy: `UnsupportedAlgorithm`.
4. **Signer and signature.**
   - Embedded: load every embedded certificate (section 3.2 rules: `Malformed`), take the first as the signer,
     check that its key fits the suite (`UnsupportedAlgorithm`), check that L bytes remain after the signer section
     (`Malformed`), and verify the signature over the signed data (section 4): `SignatureInvalid`.
   - Referenced: find the policy's referenced signers whose SPKI SHA-256 starts with the 8-byte ID
     (none: `SignerNotFound`). Try them **in the order the policy registered them**; skip one whose key does not fit
     the suite or whose signature does not verify. The first candidate whose signature verifies is the signer and
     decides the rest of validation, even if its chain then fails and a later candidate would have succeeded. If no
     candidate fits the suite: `UnsupportedAlgorithm`; if signatures were checked and none verified:
     `SignatureInvalid`; if every candidate that fits the suite needs a longer signature than the bytes after the
     signer section hold, so that no signature could be checked: `Malformed` `truncated`.
5. **Body.** Parse the body strictly (sections 6 and 7): `Malformed` or `UnsupportedCriticalField`. The body is only
   parsed once the signature verified. In embedded mode that proves only that the key was signed with the key of its
   own embedded certificate, which anyone can make, so the body of a key signed by an untrusted embedded certificate
   is parsed too, by the same strict parser, before the chain is checked. Its contents are never exposed as licence
   data; a licence ID that a validator reports with a refusal is attacker-chosen unless the status is `Revoked` or
   `SignerDistrusted` (the signer then chained to a pinned root) and MUST NOT be trusted otherwise. Precedence: the body is
   read in wire order, and every problem found while reading is reported as it is met: varint and length errors,
   truncation, the licence flags, the ranges of the core fields, the text rules, field number range and order, wrong
   wire types, unknown critical fields, the date range, and values that do not fit 0 … 2³¹−1. Only after the whole
   body has been read are the tighter ranges of cooldown days (1–3650) and of the major version limit (≥ 1) and the
   combination rules of section 6.3 checked. So a body with an unknown critical field after a cooldown of 0 reports
   `UnsupportedCriticalField`, not `out-of-range:cooldown-days`.
6. **Chain.** Before building the path, check that neither the signer's certificate nor any CA certificate of the key
   (or of the candidate, in referenced mode) includes an extension more than once (rule 5 below), and then that each of
   them meets the minimum algorithm strength (rule 6 below): `SignerNotAuthorized`. This comes first, so that a
   platform that refuses such a certificate while building the path gives the same result as one that does not. Then build a certification path from the signer to a pinned root. A conforming validator MUST be able to
   build the path from the key's embedded CA certificates (or, in referenced mode, the candidate's CA certificates
   from the policy) alone, and MUST NOT require any other certificate. Then check, the same way on every platform:
   1. the path is sound: every certificate's signature verifies with its issuer's key, every certificate's issuer
      name matches the subject name of the next certificate, the path has no cycle, no certificate has a critical
      extension the path validation does not handle, and the path ends at a pinned root; otherwise
      `ChainUntrusted`;
   2. the last certificate is one of the pinned roots, compared by DER bytes: `ChainUntrusted`;
   3. the path has at most 4 certificates, root included: `ChainUntrusted`;
   4. every certificate in the path, root included, was valid on the licence's issue date, with one day of
      tolerance: NotBefore − 1 day ≤ issue date ≤ NotAfter + 1 day, comparing the UTC calendar dates of NotBefore and
      NotAfter: `ChainUntrusted`;
   5. no certificate in the path, root included, includes an extension more than once (two extensions with the same
      OID, which RFC 5280 section 4.2 forbids): `SignerNotAuthorized`. Which instance a check would see differs between
      implementations, so such a certificate is refused whatever the instances say;
   6. every certificate in the path, root included, meets the minimum algorithm strength: `SignerNotAuthorized`
      `weak-algorithm`. Its signature algorithm (both the one in the certificate and the one inside the
      TBSCertificate) MUST be sha256WithRSAEncryption, sha384WithRSAEncryption, sha512WithRSAEncryption, RSASSA-PSS
      whose hash is SHA-256, SHA-384 or SHA-512 and whose MGF1 uses the same hash, with a salt length that is present
      (its default, 20, is refused) and equal to the hash length, a trailer field (when present) of 1 and nothing else in the parameters (absent PSS
      parameters mean SHA-1 and are refused), or ecdsa-with-SHA256, -SHA384 or -SHA512. MD5, SHA-1, SHA-224 and every other or unknown signature
      algorithm are refused. Its public key MUST be an RSA key (rsaEncryption) of at least 2048 bits or an EC key on
      P-256, P-384 or P-521; every other key type and curve is refused. The self-signature of a pinned root counts too.
      Platforms disagree about which algorithms are too weak, so the library decides it;
   7. the signer has an EKU extension that lists the required OID (anyExtendedKeyUsage does not count), has
      digitalSignature in its key usage when a key usage extension is present, and is not a CA (basic constraints
      absent or cA false): `SignerNotAuthorized`;
   8. every CA certificate between the signer and the root has basic constraints with cA true, a path length
      constraint (when present) of at least the number of CA certificates between it and the signer, a key usage
      extension with keyCertSign, and either no EKU extension or one that lists the required OID or
      anyExtendedKeyUsage: `SignerNotAuthorized`;
   9. the root's path length constraint, when present, is at least the number of CA certificates below it:
      `SignerNotAuthorized`.

   Certificates are checked at the issue date, not at the current time: a licence stays valid after its signer or
   root certificate expires. No revocation lists or online checks are used.

   Note on this library: on Windows, the operating system's chain engine may additionally obtain intermediate
   certificates from the operating system's stores. That can never create trust, because the last element of the
   path must still equal a pinned root byte for byte and pass the checks above; but an entry in the Windows Disallowed
   store may make a valid key fail with `ChainUntrusted` `no-chain` on that machine. Because some platform chain
   engines (OpenSSL) refuse a certificate with a repeated extension while building the path, this library checks
   the signer certificate and the CA certificates it was given for a repeated extension (rule 5) and for the minimum
   algorithm strength (rule 6) before it builds the path, and again on the built path, which also covers certificates
   taken from the operating system's stores.
7. **Distrust and revocation.** If any certificate in the path (signer, CA or root) has a SubjectPublicKeyInfo whose
   SHA-256 is on the policy's distrust list, and the entry refuses this licence (no cut-off date, or issue date on or
   after the cut-off, and the licence ID is not on the entry's allow-list): `SignerDistrusted`. If the licence ID is
   on the revocation list: `Revoked`.
8. **Authentic.** Only now may the licence data be used.

A compatible validator MUST refuse every key that this document makes invalid and SHOULD report the same status. The
status of a key with several problems follows from the order above. The detail codes are those of this library;
another implementation may use its own.

## 12. Status and detail codes

Every refused key has one status and one short detail code (kebab-case ASCII, never key contents). An authentic key
has the status `Authentic` and an empty detail.

| Status | Detail code | Meaning |
|---|---|---|
| `Corrupted` | `too-long` | The text has more than 32768 characters. |
| | `empty` | The text has no symbols. |
| | `invalid-character` | A character outside the alphabet, the aliases, white space and `-`. |
| | `misplaced-check-symbol` | `*`, `~`, `$`, `=` or `U` before the last symbol. |
| | `invalid-length` | No byte length produces this number of symbols. |
| | `check-symbol-mismatch` | The check symbol is wrong: a typing or copying error. |
| | `non-zero-padding` | The padding bits of the last data symbol are not zero. |
| `Malformed` | `too-long` | The binary key has more than 16384 bytes. |
| | `truncated` | The key ends inside the header, the signer section, a value, or before a full signature. |
| | `bad-magic` | The first four bytes are not `52 E6 EF 64`. |
| | `envelope-flags` | The envelope flags byte is not `00` or `01`. |
| | `certificate-count` | The embedded certificate count is 0 or more than 3. |
| | `certificate-length` | An embedded certificate length is 0 or more than 4096. |
| | `non-canonical-varint` | A varint is not in shortest form, is longer than 10 bytes, or overflows 64 bits. |
| | `bad-certificate` | An embedded certificate is not exactly a DER-encoded X.509 certificate. |
| | `self-signed-in-key` | An embedded certificate is self-issued. |
| | `out-of-range:<field>` | A value outside its range. `<field>` is one of `product-id`, `license-type-id`, `license-id`, `issue-date`, `seats`, `expiration-date`, `cooldown-days`, `update-eligibility-end-date`, `eligible-release-date-limit`, `minimum-major-version`, `major-version-limit`. |
| | `field-too-long` | A length prefix above 1024. |
| | `bad-text:<field>:<reason>` | A text value breaks section 7. `<field>` is `licensee-name` or `order-information`; `<reason>` is `empty`, `invalid-utf8`, `too-many-characters`, `control-character`, `bidi-character`, `noncharacter`, `surrounding-whitespace` or `not-nfc`. |
| | `field-number` | An optional field number of 0 or above 1023 (also what trailing garbage usually produces). |
| | `field-order` | Optional fields not in strictly ascending order. |
| | `wrong-field-type:<n>` | Known field n (1–8) with the wrong wire type or critical flag. |
| | `empty-field:7`, `empty-field:8` | Order information or custom data encoded with length 0. |
| | `expiration-before-issue` | Field 1 is before the issue date. |
| | `cooldown-without-expiration` | Field 2 without field 1. |
| | `limit-not-above-minimum` | Field 6 is not greater than field 5. |
| `UnsupportedFormatVersion` | `version-<n>` | The format version byte, in decimal (for example `version-255`). |
| `UnsupportedAlgorithm` | `unknown-suite-<n>` | The suite byte is 0 or above 6. |
| | `suite-not-allowed-<n>` | The policy does not allow the suite. |
| | `key-mismatch` | The signer's key is not of the suite's type or curve. |
| | `rsa-key-size` | The signer's RSA key is outside 2048–8192 bits or not a multiple of 8. |
| `SignerNotFound` | `referenced-signer-unknown` | No referenced signer in the policy matches the 8-byte ID. |
| `SignatureInvalid` | `signature` | The signature does not verify: the key was changed or signed with another key. |
| `UnsupportedCriticalField` | `license-flags` | A licence flag other than bit 0 is set. |
| | `field-<n>` | Unknown optional field n carries the critical flag. |
| `ChainUntrusted` | `no-chain` | No complete path, a bad certificate signature or another path problem. |
| | `root-not-pinned` | The path ends at a self-signed certificate that is not pinned. |
| | `chain-too-long` | More than 4 certificates. |
| | `not-valid-at-issue-date` | A certificate was not valid on the issue date (±1 day). |
| `SignerNotAuthorized` | `missing-eku` | The signer lacks the required EKU. |
| | `key-usage` | The signer has a key usage without digitalSignature. |
| | `signer-is-ca` | The signer is a CA. |
| | `ca-constraints` | A CA lacks CA basic constraints, or a path length constraint is exceeded. |
| | `ca-key-usage` | A CA lacks keyCertSign. |
| | `ca-eku` | A CA has an EKU extension without the required OID or anyExtendedKeyUsage. |
| | `duplicate-extension` | A certificate in the path includes an extension more than once. |
| | `weak-algorithm` | A certificate in the path, or one given with the key, is signed with a hash weaker than SHA-256 or an unknown algorithm, or has an RSA key under 2048 bits or a key that is neither RSA nor EC on P-256, P-384 or P-521. |
| `SignerDistrusted` | `distrusted` | A certificate in the path is distrusted for this licence. |
| `Revoked` | `revoked` | The licence ID is revoked. |

New detail codes may be added in later library versions. Products SHOULD map statuses to messages and treat detail
codes as diagnostic text for logs ([validation.md](validation.md#logging-and-localization)).

## 13. Compatibility rules

- **Unknown critical field → refuse.** A validator MUST refuse a key with a critical field it does not know, and with a
  licence flag it does not know. A key is never accepted by a validator that does not understand all of its
  restrictions.
- **Unknown non-critical field → keep.** A validator MUST accept a key with a non-critical field it does not know
  (all other rules permitting) and SHOULD expose the field unchanged.
- **New restrictions are new critical fields.** Anything that can make a licence allow less (a new limit, a new
  condition) gets a new field number with the critical flag, so older validators refuse keys that carry it.
- **New information is a new non-critical field.** Data that restricts nothing (a customer ID, product-specific
  structured data) gets a non-critical field, so older validators keep accepting the keys.
- **New format version only for envelope or core changes.** A change to the header, the signer section, the signed
  data, the core fields or the encodings needs a new format version. Old validators refuse it as
  `UnsupportedFormatVersion`.
- **New suites** get new suite IDs; old validators refuse them as `UnsupportedAlgorithm`.
- **Frozen vectors.** Keys issued under this document validate with every later library version. The vectors in
  `testvectors/v1/` are never changed; they are checked by the test suite.

## 14. Worked example

The key `testvectors/v1/allied-bits-profile.txt` carries every field 1–8. Its text is 1032 characters; it starts
with `ABKEYS01000G3MG3621…` and ends with `…KTCSTY990V`. Decoded (section 8), it is a binary key of 644 bytes:
5152 bits make 1031 data symbols with 3 zero padding bits, and the check symbol `V` (27) matches.

The policy of the vector pins `allied-bits-profile.root.cer` (a P-384 root, `CN=Test Root`, `pathlen:0`) and requires
the EKU `2.25.188026023633945711327794298033842712523`.

### Header and signer section

| Offset | Bytes | Field | Value |
|---|---|---|---|
| 0 | `52 E6 EF 64` | magic | |
| 4 | `01` | format version | 1 |
| 5 | `00` | envelope flags | embedded signer |
| 6 | `01` | suite | 1: ECDSA P-256, SHA-256; L = 64 |
| 7 | `01` | certificate count | 1 (the signer only; no intermediates) |
| 8 | `D2 03` | certificate length | 0x52 + 0x03·128 = 466 |
| 10 | `30 82 01 CE …` | signer certificate | 466 bytes of DER: `CN=Test Signer`, issued by `CN=Test Root`, EC P-256, basicConstraints critical CA:FALSE, keyUsage critical digitalSignature, extendedKeyUsage critical with the EKU above. |
| 476 | | body | 104 bytes, offsets 476–579 |
| 580 | `6E DD 78 … E4 A4` | signature | 64 bytes, P1363 `r ‖ s` |

The suite fits the signer's key (P-256). The signed data is the 35-byte label followed by bytes 0–579 of the key
(615 bytes), and the signature verifies with the signer's public key.

### Body

| Offset | Bytes | Field | Value |
|---|---|---|---|
| 476 | `00` | licence flags | 0: not an evaluation licence |
| 477 | `01` | product ID | 1 |
| 478 | `02` | licence type ID | 2 |
| 479 | `CB 89 EC 8F F7 23` | licence ID | 1234567890123 |
| 485 | `F5 4C` | issue date | day 9845 = 2026-12-15 |
| 487 | `32` | seats | ZigZag 50 = 25 |
| 488 | `FF FF FF FF FF FF FF FF FF 01` | features | 2⁶⁴−1 (all bits) |
| 498 | `15` | licensee name length | 21 |
| 499 | `4D C3 BC 6C 6C 65 72 20 26 20 53 C3 B6 68 6E 65 20 47 6D 62 48` | licensee name | `Müller & Söhne GmbH` (19 scalar values, NFC) |
| 520 | `06` | key: field 1, critical, varint | |
| 521 | `E2 4F` | expiration date | day 10210 = 2027-12-15 |
| 523 | `0A` | key: field 2, critical, varint | |
| 524 | `1E` | cooldown days | 30 |
| 525 | `0E` | key: field 3, critical, varint | |
| 526 | `E2 4F` | update eligibility end date | 2027-12-15 |
| 528 | `12` | key: field 4, critical, varint | |
| 529 | `F9 4E` | eligible release date limit | day 10105 = 2027-09-01 |
| 531 | `16` | key: field 5, critical, varint | |
| 532 | `02` | minimum major version | 2 |
| 533 | `1A` | key: field 6, critical, varint | |
| 534 | `03` | major version limit | 3 |
| 535 | `1D` | key: field 7, non-critical, bytes | |
| 536 | `21` | length | 33 |
| 537 | `4F 52 44 2D … 72 69 63 68` | order information | `ORD-2026-00017 / Reseller Zürich` |
| 570 | `21` | key: field 8, non-critical, bytes | |
| 571 | `08` | length | 8 |
| 572 | `01 02 03 04 05 06 07 08` | custom data | 8 bytes |

The body ends at offset 580, exactly at a field boundary where the signature starts.

### Chain and result

The signer chains directly to the pinned root (a path of 2 certificates). Both were valid on 2026-12-15, the signer
has the EKU and digitalSignature and is not a CA, and the root's `pathlen:0` allows no CA below it, which holds.
Nothing is distrusted or revoked, so the key is `Authentic` with the licence ID 1234567890123.

`vectors.json` lists the expected evaluations of this key; for example, on 2027-06-01 a build of major version 2
released on 2027-03-01 gets the term `Active` with 197 days left, is covered, and can run, while a build of major
version 3 fails with `MajorVersionLimitReached` ([validation.md](validation.md#worked-examples)).

### A referenced key

`testvectors/v1/referenced.txt` is a 97-byte key: `52 E6 EF 64 01 01 01` (version 1, referenced, suite 1),
then the 8-byte signer ID `8C 7B 21 EE 35 36 F9 DA`, which are the first bytes of SHA-256 over the SubjectPublicKeyInfo
of `referenced.signer.cer`, then the body and a 64-byte signature. The validator finds that certificate among the
policy's referenced signers and verifies with it.
