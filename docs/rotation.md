# Rotation and compromise

Certificates expire and keys can leak. This page describes how to replace a signer or a root without breaking
licences already issued, and what to do when a private key is compromised. The OpenSSL commands are in
[pki-openssl.md](pki-openssl.md).

Two properties make rotation simple:

- **Keys are checked at their issue date.** A licence stays valid after its signer or root certificate expires.
  Rotating only affects keys issued after the switch.
- **Embedded keys carry their signer.** A product pins roots, not signers, so a new signer under a pinned root needs
  no product update.

## Signer rotation

Recommended signer validity: 5 years. Rotate well before the end, for example after 4 years.

1. Create a new signer key and certificate from the offline root (pki-openssl.md, section 2), with a new subject name
   (for example the year).
2. Build the new issuing PFX (section 4) and test it: generate a key with the self-check and validate it with
   `LicenseKeyCheck`.
3. Switch the issuing tool to the new PFX. Keys issued from now on carry the new signer.
4. Keep the old PFX until you are sure the new one works, then destroy it (delete the file and its backups, or retire
   the token). Keys issued with it stay valid.

**Referenced keys** are different: the product's policy holds the signer, so before step 3 ship a product update that
registers the new signer with `AddReferencedSigner`, and keep the old one registered for keys already issued.

The generator refuses a signer that is not yet valid on the issue date with no tolerance; issue the new certificate
with a start date of yesterday or switch a day later (pki-openssl.md, the note in section 2).

## Root rotation

Recommended root validity: 30 years. A root is replaced when it nears its end, when its algorithm must change, or
after a compromise.

1. Create the new root (pki-openssl.md, section 1), offline.
2. Pin it **in addition to** the old one in product updates: call `AddRoot` (or `AddRootPem`) for both.
3. Wait until the products in use carry the new root. Ship it years before you need it, not months: users who do not
   update keep refusing keys under the new root.
4. Issue a signer from the new root and switch the issuing tool to it.
5. Keep the old root pinned for as long as keys issued under it should validate; for perpetual licences, that is
   forever. Remove it only together with a decision to stop honouring those keys, or after a compromise.

## Compromise

### A signer's private key

Whoever holds it can sign keys with any data, and with any issue date inside the signer's validity: backdated keys
cannot be told apart from genuine ones. Act as follows:

1. Stop using the signer. Create a new signer (signer rotation above) and reissue keys with it from now on.
2. Pick a **cut-off date**: the earliest date on which the key may have been exposed. Keys with an issue date on or
   after it will be refused.
3. Collect the **licence IDs** of genuine keys issued with that signer on or after the cut-off date (from the issuer's
   records). They go on the entry's allow-list, so those customers keep working. Customers with genuine keys issued
   before the cut-off date are not affected.
4. Compute the SHA-256 of the signer's SubjectPublicKeyInfo (pki-openssl.md, "SPKI hashes for the distrust list", or
   `LicenseTrustPolicy.ComputeSpkiSha256`).
5. Ship a product update whose compiled-in policy distrusts it:

   ```csharp
   builder.Distrust(
       Convert.FromHexString("53D9782313865194F200824ABA2924579221DD91CCE40D322068D4B151B6EDD1"),
       cutoffDate: new DateOnly(2027, 5, 1),
       allowedLicenseIds: [100417, 100422]);
   ```

6. Revoke individual licence IDs known to be abused with `Revoke`.
7. Offer affected customers new keys from the new signer.

Without a cut-off date, every key from that signer is refused, except those on the allow-list. Use that when the
signer's whole history is in doubt.

The distrust entry covers every certificate with the same public key, so a re-issued certificate for the compromised
key is refused too.

### A root's private key

Whoever holds it can create signers and sign anything. Create a new root, pin it in a product update together with a
distrust entry for the old root's SubjectPublicKeyInfo, with a cut-off date and an allow-list as above, and reissue
keys under the new root. Keys under the old root issued before the cut-off date keep working. Because every key
under the old root is affected, the allow-list may be long; consider reissuing all keys instead.

### A single key

A key shared publicly or used beyond its licence is not a compromise of the PKI. Revoke its licence ID with `Revoke` in
the next product update and issue the customer a new key with a new licence ID.

### Limits

- Distrust and revocation reach users only through product updates; an installation that is never updated keeps
  accepting what it accepted before.
- Backdated keys signed with a stolen key before the cut-off date validate. That is the accepted cost of checking
  certificates at the issue date.
- Keep the root's private key offline, so that a root compromise stays unlikely.
