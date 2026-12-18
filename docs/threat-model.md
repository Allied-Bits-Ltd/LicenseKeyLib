# Threat model

What licence keys protect against, how, and what they deliberately do not protect against.

## Assets and actors

| Asset | Why it matters |
|---|---|
| The signer's private key | Whoever holds it can issue licences. |
| The root's private key | Whoever holds it can create signers. |
| The product's compiled-in trust policy | It decides which keys are genuine. |
| A licence key | It is a bearer credential: whoever holds the text can use the licence. |

Actors: the licensee (may try to stretch a licence), third parties who obtain a key (may try to reuse or alter it),
someone who obtains a signing key, and anyone who can feed input to a product (keys are untrusted input).

## Threats and handling

| Threat | Handling |
|---|---|
| Changing the contents of a key: product, licence type, seats, features, dates, versions, flags | The signature covers everything but itself, after a domain label. Any change fails with `SignatureInvalid` (or `Corrupted`, when the change breaks the check symbol of the text). |
| Removing optional fields to drop restrictions | The fields are part of the signed data; a shorter body is a different message, and its signature fails. |
| Forging a signature, signing with another key | The signature is verified with the public key of a signer that must chain to a pinned root. |
| Substituting the signer certificate | The key's certificates are untrusted input. The signer must chain to a pinned root, carry the licence EKU, be allowed to sign and not be a CA. |
| Substituting the root | Roots are compiled into the product. They never come from the key, the operating system's store or a configuration file. |
| Using a certificate issued for another purpose (TLS, code signing) | The dedicated licence EKU is required; anyExtendedKeyUsage is not enough for a signer. |
| Algorithm substitution or downgrade | A closed list of suites, an allow-list in the policy, the signer's key must fit the suite, and the suite byte is signed. RSA PKCS#1 v1.5 is refused unless the product allows it. |
| Cross-protocol reuse of signatures | A domain label (`AlliedBits.LicenseKeyLib/LicenseV1` and a zero byte) is prepended to the signed data; signers have a dedicated EKU and dedicated keys. |
| Malformed, truncated, oversized, non-canonical or duplicate fields; integer overflow | A strict single-pass parser with canonical encodings (shortest varints, ascending field numbers, exact DER), explicit limits and range checks. Every rule is a MUST; there is no lenient mode. A fuzzer exercises the decoder. |
| Keys from a newer issuer with restrictions an older product does not know | Critical fields and unknown licence flags are refused; a new format version is refused. A key is never accepted by a validator that does not understand all of its restrictions. |
| Denial of service through large or complex input | Size limits are checked before decoding (32768 characters, 16384 bytes, 3 certificates of 4096 bytes, 1024-byte values); the parser is linear with no recursion; the body is only parsed after the signature verified (with the key's own signer, which in embedded mode may be any certificate); no network access (no certificate downloads, no revocation checks). |
| Interpreting a forged key's contents | The body is parsed only after the signature verified, but in embedded mode the signer is whatever certificate the key carries, so the body of a key signed by an untrusted certificate is parsed too, by the same hardened parser (strict rules, limits, no recursion, fuzzed). Only an authentic result exposes licence data. The `LicenseId` of a refused result may be attacker-chosen unless the status is `Revoked` or `SignerDistrusted`; products must not trust it otherwise (for example, not use it to look up or revoke a customer). |
| Clock manipulation to extend a term | Version coverage uses release dates, never the clock. The evaluator reports `ClockBehind` when the local date is more than a day before the issue date or the build's release date, and then evaluates the term at the later of those dates. Setting the clock back therefore moves the evaluated date back to max(issue date, release date) − 1 day at most, and no further. Products may add a persisted high-water mark. This cannot be fully solved offline. |
| Signing key compromise | Distrust the signer by its public key, with a cut-off date and an allow-list of known-good licence IDs, and revoke known bad licence IDs ([rotation.md](rotation.md#compromise)). Needs a product update. Keys backdated before the cut-off cannot be told apart from genuine ones. |
| Faulty signer (hardware or provider bug) producing bad signatures | The generator's optional self-check validates every key before returning it; it is the only guard and is recommended in issuing tools. |
| Copying and redistributing a key | Not prevented. The licensee name inside the key identifies the source; a licence ID can be revoked in a later product version. |
| Modifying the product or its trust policy | Not prevented by any offline key format. A key proves what was bought; it is not copy protection. For source-available products removing the check is trivial. |
| Reading what a key contains | Not prevented: keys are signed, not encrypted. Anyone with a key can read every field. |

## Notes

- **Keys are readable.** Every field, including order information (field 7) and custom data (field 8), can be read by
  anyone who has the key. Fields 7 and 8 must not carry secrets, passwords, tokens or personal data beyond what the
  key's holder may see.
- **ECDSA signatures are malleable.** From a valid ECDSA signature (r, s), anyone can compute a second valid signature
  (r, n − s) for the same data, and so a second, different key text with the same contents. This is harmless here:
  the licence ID, not the key's bytes, identifies a licence, and revocation works by licence ID. Never use the key text
  or its bytes (or a hash of them) as a database key or to detect reuse; use the licence ID.
- **The check symbol is not a security measure.** It catches typing and copying errors only.
- **Text is checked to prevent spoofing.** Licensee names and order information may not contain control characters,
  bidirectional overrides or isolates, noncharacters or surrounding white space, and must be in NFC, so that a name
  displayed by a product shows what was signed.
- **Secrets never appear in output.** The library does not log; exception messages and detail codes are short codes
  without values; `ToString()` of the licence data prints custom data and byte extensions only as lengths. Products
  must not log key texts ([validation.md](validation.md#logging-and-localization)).
- **The issuing side.** The signer's private key lives in a PFX file protected by a password, in an operating-system
  store, or on a hardware token; the root's private key stays offline. See [certificates.md](certificates.md) and
  [pki-openssl.md](pki-openssl.md).
