# Trust model

This page explains who is trusted to issue licence keys, how a validator decides it, and what the trust policy holds.
The normative rules are in [format.md, section 11](format.md#11-validation).

## Principles

- **Trust is pinned, never inherited.** A key is authentic only if its signer chains to a root certificate that the
  product itself pins. The operating system's root store, the end user and the server operator have no say.
- **The policy is compiled in.** Products build the trust policy from constants in their own code: the roots as PEM
  text or DER bytes, the signer EKU, and any distrust or revocation entries. A policy must never come from a
  configuration file, a registry value, an environment variable or any other place that an operator, a user or an
  attacker can replace. (The samples load roots from files only as a convenience.)
- **Everything in a key is untrusted input** until the signature verified and the chain was checked: the embedded
  certificates, the suite byte, the referenced signer ID and the body.
- **The key does not choose the algorithm.** The suite list is closed, the policy decides which suites it accepts, the
  signer's key must fit the suite, and the suite byte is signed.
- **Dedicated keys and a dedicated EKU.** Licence signers carry an extended key usage that means "may sign licence
  keys" and nothing else, and the signature covers a domain label. A certificate issued for TLS or code signing under
  the same root cannot sign licences, and a licence signature is not valid for anything else.

## The hierarchy

```
root (pinned in the product, private key offline)
 └── [intermediate CA (optional, at most 2)]
      └── signer (licence EKU, private key in the issuing tool)
           └── licence keys
```

- A **root** is self-issued and a CA. It is pinned by its exact DER bytes; several roots can be pinned at once (for a
  root rotation).
- **Every certificate** in the hierarchy, the root included, is signed with SHA-256 or stronger and has an RSA key of
  at least 2048 bits or an EC key on P-256, P-384 or P-521 ([validation.md](validation.md#minimum-algorithm-strength)).
- **Intermediate CAs** are optional. Allied Bits issues signers directly from its root; other issuers may use up to two
  intermediates (a path holds at most 4 certificates, root included).
- A **signer** carries the licence EKU, may sign (digitalSignature, when key usage is present) and is not a CA.

[pki-openssl.md](pki-openssl.md) has the OpenSSL commands for such a hierarchy.

## The trust policy

`LicenseTrustPolicy` (built with `LicenseTrustPolicyBuilder`) holds:

| Setting | Purpose |
|---|---|
| Pinned roots | One or more root certificates. Each must be self-issued and a CA, must not include an extension twice, and must meet the minimum algorithm strength. |
| Signer EKU | The OID every signer must list in its extended key usage. Allied Bits uses `2.25.188026023633945711327794298033842712523` ([identifiers.md](identifiers.md)); every other issuer must use its own OID. |
| Allowed suites | Default 1–5. Suite 6 (RSA PKCS#1 v1.5) only when the product allows it explicitly. |
| Referenced signers | Signer certificates, with their CA certificates, that keys may name by ID instead of embedding them. |
| Distrusted certificates | SHA-256 of a SubjectPublicKeyInfo, with an optional cut-off date and an allow-list of licence IDs. |
| Revoked licence IDs | Individual licences that are withdrawn. |

The policy is immutable, holds only DER bytes and hashes, and is thread-safe.

## How a chain is checked

`X509Chain` is used only to build the path and to check the certificate signatures, with:

- a custom root trust store holding only the pinned roots;
- the key's embedded CA certificates and, for referenced keys, the policy's CA certificates as extra certificates;
- no revocation checking and no certificate downloads;
- time validity, basic constraints, usage and policy problems ignored, because the library decides those itself.

Then the library checks, identically on every platform:

1. the path starts with the signer and ends at a pinned root, compared by DER bytes;
2. the path has at most 4 certificates;
3. every certificate, root included, was valid on the licence's **issue date** with one day of tolerance on each side
   (UTC calendar dates of NotBefore and NotAfter), so time zones cannot make a key fail;
4. no certificate in the path includes an extension more than once (RFC 5280 section 4.2), because which instance a
   check would see differs between platforms;
5. every certificate in the path, root included, is signed with SHA-256 or stronger (RSA PKCS#1 v1.5, RSA-PSS or
   ECDSA) and has an RSA key of at least 2048 bits or an EC key on P-256, P-384 or P-521 (`weak-algorithm`), because
   the platforms disagree about which algorithms are too weak. Certificates signed with RSA-PSS meet the minimum and
   validate on Windows and Linux, but macOS's chain engine refuses them (`ChainUntrusted` `no-chain`); sign
   certificates with ECDSA (recommended) or RSA PKCS#1 v1.5 with SHA-256 or stronger. Licence key signatures with
   RSA-PSS (suites 4 and 5) are not affected;
6. the signer lists the required EKU (anyExtendedKeyUsage does not count), has digitalSignature when a key usage
   extension is present, and is not a CA;
7. every CA certificate below the root has CA basic constraints, keyCertSign, and either no EKU extension or one with
   the required EKU or anyExtendedKeyUsage;
8. every path length constraint, the root's included, is respected.

The repeated-extension and algorithm-strength checks also run on the key's own certificates before the path is built,
so that a platform that refuses such a certificate while building gives the same result as one that does not.

Path length constraints are enforced by the library itself, the same way on every platform; the platform's own
handling of them is switched off so that it cannot differ between Windows, macOS and Linux.

On Windows the chain engine may also take intermediate certificates from the operating system's stores. That cannot
create trust: the path must still end at a pinned root and pass the checks above. It may, however, make a valid key
fail on one machine: a certificate of the key's chain placed in the Windows Disallowed store is expected to make the
chain engine refuse the path (`ChainUntrusted`, `no-chain`). This Windows behaviour follows from how the platform
builds chains; it has not been verified by the test suite.

## Why the issue date

Certificates are checked at the licence's signed issue date, not at the current time. A licence therefore stays
valid after its signer or root certificate expires, which is what a buyer of a perpetual licence expects, and the
validation does not depend on the clock of the machine.

The price: whoever steals a signer's private key can sign keys with any issue date inside the signer's validity,
including dates before the theft. Such backdated keys cannot be told apart from genuine ones. The defence is the
distrust list with a cut-off date and an allow-list ([rotation.md](rotation.md#compromise)).

## Distrust and revocation

There are no CRLs and no OCSP: a product works offline, and its trust policy is all it knows. Withdrawing trust is
done in the policy and reaches users with an application update.

- **Distrusted certificate.** Identified by the SHA-256 of its SubjectPublicKeyInfo, so that every certificate issued
  for the same key pair is covered. A key is refused when any certificate in its path (signer, intermediate or root)
  matches an entry that refuses it:
  - no cut-off date: every licence under that certificate is refused;
  - with a cut-off date: licences issued on or after it are refused, earlier ones stay valid;
  - licence IDs on the entry's allow-list stay valid either way (for customers whose keys are known to be genuine).
- **Revoked licence ID.** A single licence is refused, whoever signed it.

Compute the hash with `LicenseTrustPolicy.ComputeSpkiSha256(certificate)` or with OpenSSL
([pki-openssl.md](pki-openssl.md#spki-hashes-for-the-distrust-list)).

## Embedded and referenced signers

- **Embedded** (the default): the key carries the signer certificate and any intermediates. A new signer needs no
  product update, as long as it chains to a pinned root. Keys are about 650 bytes with a P-256 signer.
- **Referenced**: the key carries only an 8-byte ID (the start of the SHA-256 of the signer's SubjectPublicKeyInfo),
  and the product's policy holds the signer and its CA certificates. Keys are about 100 bytes, but every new signer
  needs a product update.

The ID is not a security measure: it only selects candidate signers, and the signature decides. Candidates are tried
in registration order, and the first whose signature verifies decides the result, even when its chain then fails
([validation.md](validation.md#the-validation-pipeline)).

## What the trust model does not cover

- A modified product. Whoever can change the product's code or its compiled-in policy can accept any key; no offline
  key format prevents that. Licence keys prove what was bought; they are not copy protection.
- The current time. Expiry and grace periods depend on the local clock; see [validation.md](validation.md#clock) and
  [threat-model.md](threat-model.md).
- Confidentiality. Keys are signed, not encrypted.
