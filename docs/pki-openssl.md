# A private CA for licence keys, with OpenSSL

This page shows how to build the certificate hierarchy that the library recommends (design section 7.3) with OpenSSL 3,
how to export what a product and an issuing tool need, and how to protect the keys. The commands are the ones the
sample tools in `samples/` are tested with. Run them in a bash shell (Git for Windows bash works); every command works
the same on Linux and macOS with a current OpenSSL 3.

| Certificate | Key | Signature | Validity | Purpose |
|---|---|---|---|---|
| Root | ECDSA P-384 | SHA-384 | 30 years | Trust anchor, compiled into products. Its private key stays offline. |
| Signer | ECDSA P-256 | SHA-384 (by the root) | 5 years | Signs licence keys. Its private key is in the issuing tool. |

The root is `basicConstraints critical CA:TRUE, pathlen:0` with `keyUsage critical keyCertSign, cRLSign`. The signer is
`basicConstraints critical CA:FALSE`, `keyUsage critical digitalSignature`, and a **critical** `extendedKeyUsage` that
holds the licence EKU, plus subject and authority key identifiers. The Allied Bits licence EKU is
`2.25.188026023633945711327794298033842712523`; an issuer of its own keys uses its own OID, the same one in the
generator and in the checker (`--eku`). Do not sign certificates with RSA-PSS: such certificates validate on Windows
and Linux, but macOS's chain engine refuses them. Use ECDSA (recommended) or RSA PKCS#1 v1.5 with SHA-256 or stronger
for certificates; licence key signatures with RSA-PSS (suites 4 and 5) are not affected.

The library enforces a minimum strength on every certificate of the chain, the root included: signatures with
SHA-256, SHA-384 or SHA-512 (never `-sha1` or `-md5`), and RSA keys of at least 2048 bits or EC keys on P-256
(`prime256v1`), P-384 (`secp384r1`) or P-521 (`secp521r1`). A root below it is refused when the policy is built, and
a key whose chain falls below it is refused with `SignerNotAuthorized` `weak-algorithm`. Other curves, such as
`secp256k1` or the Brainpool curves, are refused too.

## Passwords and key protection

- Private keys are encrypted at rest (`-aes256`). Passwords reach OpenSSL through environment variables
  (`-passout env:NAME`, `-passin env:NAME`), never on the command line, where other users of the machine can see them.
- Set the variables without echo and without leaving the value in the shell history, and unset them when done:

  ```sh
  read -rs ROOT_PASS;   export ROOT_PASS      # protects root.key
  read -rs SIGNER_PASS; export SIGNER_PASS    # protects signer.key
  read -rs PFX_PASS;    export PFX_PASS       # protects signer.pfx
  ```

  In PowerShell: `$env:ROOT_PASS = Read-Host -MaskInput 'Root key password'`. Use three different strong passwords;
  the examples below never contain a password: they read each one from the environment variable set here, and
  `<password>` stands for whatever you typed.
- Keep `root.key` offline (an encrypted volume or a hardware token on a machine that is not connected), and bring it out
  only to issue or renew a signer. The issuing tool needs only the PFX.
- Never commit keys, PFX files or passwords, and never put them in a product. A product contains only `root.cer` or
  `root.crt` (public).
- Create the files in a folder only you can read (`umask 077` on Unix).

## 1. Root

`root.cnf`:

```ini
[req]
distinguished_name = dn
x509_extensions    = v3_root
prompt             = no

[dn]
O  = Example Software Ltd.
CN = Example Licence Root CA

[v3_root]
basicConstraints       = critical,CA:TRUE,pathlen:0
keyUsage               = critical,keyCertSign,cRLSign
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always
```

```sh
umask 077

# Root key: ECDSA P-384, encrypted
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve \
    -aes256 -pass env:ROOT_PASS -out root.key

# Self-signed root certificate: SHA-384, 30 years (10958 days)
openssl req -new -x509 -key root.key -passin env:ROOT_PASS -sha384 -days 10958 \
    -config root.cnf -out root.crt
```

With an intermediate CA between the root and the signer, use `pathlen:1` on the root and put the intermediate into the PFX chain (section 4); see [An intermediate CA](#an-intermediate-ca).

## 2. Signer

`signer.cnf` (the request):

```ini
[req]
distinguished_name = dn
prompt             = no

[dn]
O  = Example Software Ltd.
CN = Example Licence Signer 2026
```

`signer-ext.cnf` (what the root puts into the certificate):

```ini
[v3_signer]
basicConstraints       = critical,CA:FALSE
keyUsage               = critical,digitalSignature
extendedKeyUsage       = critical,2.25.188026023633945711327794298033842712523
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer
```

```sh
# Signer key: ECDSA P-256, encrypted
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve \
    -aes256 -pass env:SIGNER_PASS -out signer.key

# Certificate request
openssl req -new -key signer.key -passin env:SIGNER_PASS -sha256 -config signer.cnf -out signer.csr

# The root issues the signer: SHA-384 signature, 5 years (1826 days)
openssl x509 -req -in signer.csr -CA root.crt -CAkey root.key -passin env:ROOT_PASS -CAcreateserial \
    -sha384 -days 1826 -extfile signer-ext.cnf -extensions v3_signer -out signer.crt
```

> **Validity start.** `openssl x509 -req` sets notBefore to the current UTC time, while the generator checks the signer
> against the local issue date with no tolerance. West of UTC, a freshly issued signer can therefore be refused until the
> next local day. Either wait a day, or back-date the certificate: with OpenSSL 3.4 or later add `-not_before` to the
> command above (for example `-not_before 20261217000000Z`, a day before today), or issue with `openssl ca -startdate
> <YYMMDDHHMMSSZ>` and a CA configuration.

`openssl x509 -in signer.crt -noout -text` shows the result; check the extensions and that the signature algorithm is
`ecdsa-with-SHA384`.

## 3. The root for products

A product pins the root. Either form works with `LicenseTrustPolicyBuilder` (`AddRoot(bytes)` takes exactly one DER
certificate and refuses PEM text, `AddRootPem(text)` takes PEM):

```sh
# DER, for embedding as a resource or a byte array, and for LicenseKeyCheck --root
openssl x509 -in root.crt -outform DER -out root.cer

# PEM: root.crt is already PEM; this just shows the form to paste into source
openssl x509 -in root.crt -outform PEM
```

The root is public: it is safe to commit, to compile into every product and to publish.

## 4. The issuing PFX

The issuing tool loads the signer from a PFX. `-certfile` adds the CA certificates, and the library takes them from
there to embed them in keys. It leaves the root itself out of a key either way (a product has its own copy of the root),
so both forms below produce the same keys.

```sh
# With the root as the extra certificate
openssl pkcs12 -export -inkey signer.key -passin env:SIGNER_PASS -in signer.crt -certfile root.crt \
    -name "Example Licence Signer" -passout env:PFX_PASS -out signer.pfx

# With a chain file: the intermediates (none in this hierarchy) followed by the root, in this order
cat root.crt > chain.pem
openssl pkcs12 -export -inkey signer.key -passin env:SIGNER_PASS -in signer.crt -certfile chain.pem \
    -name "Example Licence Signer" -passout env:PFX_PASS -out signer-chain.pfx
```

OpenSSL 3 writes PBES2 with AES-256 and an HMAC-SHA-256 MAC by default, which .NET reads. Do not add `-legacy`, and do
not use `-keypbe`/`-certpbe` with old ciphers.

After this, move `root.key` offline. Delete `signer.key` and `signer.csr` from the machine once the PFX is in its
place, or keep `signer.key` only where the PFX is kept, with the same care.

### PEM files instead of a PFX

The issuing tool can also load the signer from two PEM files with `FromPemFiles`
([certificates.md](certificates.md#pem-files-frompemfiles)): the signer's key as encrypted PKCS#8, and a certificate
chain file. `openssl genpkey -aes256` above already writes encrypted PKCS#8 (`ENCRYPTED PRIVATE KEY`); to give the
issuing copy its own password, or to convert a key from elsewhere (a traditional `EC PRIVATE KEY` or
`RSA PRIVATE KEY`, also one with a `Proc-Type: 4,ENCRYPTED` header, which the library refuses), write it again:

```sh
read -rs SIGNER_P8_PASS; export SIGNER_P8_PASS    # protects signer.p8

# The signer key as encrypted PKCS#8: PBES2 with AES-256-CBC
openssl pkcs8 -topk8 -v2 aes-256-cbc -in signer.key -passin env:SIGNER_PASS \
    -passout env:SIGNER_P8_PASS -out signer.p8

# The chain file: the signer, then the intermediates (none in this hierarchy), then the root
cat signer.crt root.crt > signer-chain.pem
```

The order in the chain file does not matter, and the root may be left out: the library takes the signer by its key
and embeds only the certificates between the signer and the root. Keep `signer.p8` with the same care as a PFX.

## 5. Use it

The samples in `samples/` read these files. From the repository root (the issuing tool reads the PFX password from the
variable named by `--password-env`):

```sh
dotnet run --project samples/LicenseKeyGen -- \
    --pfx signer.pfx --password-env PFX_PASS --eku 2.25.188026023633945711327794298033842712523 \
    --in samples/license-example.json --out key.txt --self-check-root root.cer

dotnet run --project samples/LicenseKeyCheck -- \
    --root root.cer --eku 2.25.188026023633945711327794298033842712523 --key key.txt \
    --product 1 --major 2 --release 2026-12-18
```

With the PEM files of section 4 instead of the PFX, replace `--pfx signer.pfx --password-env PFX_PASS` with
`--cert signer-chain.pem --key signer.p8 --password-env SIGNER_P8_PASS`.

The checker exits with 0 for an authentic key and 1 for anything else. A key checked against a different root reports
`ChainUntrusted`; a key with a changed character reports `Corrupted` or `SignatureInvalid`.

## An intermediate CA

Allied Bits issues signers directly from the root. An issuer who prefers an intermediate CA (for example to keep the
root offline for decades while the intermediate issues signers) creates the root with `pathlen:1` in `root.cnf`, and
then:

`ca.cnf` (the request):

```ini
[req]
distinguished_name = dn
prompt             = no

[dn]
O  = Example Software Ltd.
CN = Example Licence Issuing CA 2026
```

`ca-ext.cnf` (what the root puts into the certificate):

```ini
[v3_ca]
basicConstraints       = critical,CA:TRUE,pathlen:0
keyUsage               = critical,keyCertSign,cRLSign
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer
```

```sh
read -rs CA_PASS; export CA_PASS              # protects ca.key

# Intermediate key: ECDSA P-384, encrypted
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve \
    -aes256 -pass env:CA_PASS -out ca.key
openssl req -new -key ca.key -passin env:CA_PASS -sha384 -config ca.cnf -out ca.csr

# The root issues the intermediate: 10 years (3653 days)
openssl x509 -req -in ca.csr -CA root.crt -CAkey root.key -passin env:ROOT_PASS -CAcreateserial \
    -sha384 -days 3653 -extfile ca-ext.cnf -extensions v3_ca -out ca.crt
```

Then issue the signer as in section 2, with `-CA ca.crt -CAkey ca.key -passin env:CA_PASS` instead of the root, and
build the PFX with a chain file that holds the intermediate followed by the root:

```sh
cat ca.crt root.crt > chain.pem
openssl pkcs12 -export -inkey signer.key -passin env:SIGNER_PASS -in signer.crt -certfile chain.pem \
    -name "Example Licence Signer" -passout env:PFX_PASS -out signer.pfx
```

For PEM files, the chain file holds the intermediate too: `cat signer.crt ca.crt root.crt > signer-chain.pem`.

Keys then embed the signer and the intermediate (not the root). An intermediate CA needs no EKU extension; if it has
one, it must include the licence EKU or anyExtendedKeyUsage. A path holds at most 4 certificates, so at most two
intermediates. Check a chain with:

```sh
openssl verify -CAfile root.crt -untrusted ca.crt signer.crt
```

## SPKI hashes for the distrust list

A product distrusts a compromised signer, intermediate or root by the SHA-256 of its SubjectPublicKeyInfo
([rotation.md](rotation.md#compromise)). Compute it from the certificate:

```sh
openssl x509 -in signer.crt -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

The 64 hex digits are the value for `Distrust(Convert.FromHexString("<hex>"), ...)`. In .NET,
`LicenseTrustPolicy.ComputeSpkiSha256(certificate)` gives the same bytes.

## Rotation

Issue the next signer from the offline root before the current one expires, and switch the PFX. With embedded
certificates, keys carry their own signer, so products need no update. To rotate the root, ship the new root next to the
old one in product updates well before the first key is signed with it (`AddRoot` can be called twice). The full
procedures, including what to do after a key is compromised, are in [rotation.md](rotation.md).
