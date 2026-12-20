# Signer certificates: stores, PFX and PEM files, and hardware

`CertificateLicenseSigner` (package `AlliedBits.LicenseKeyLib.Generation`) signs with the private key of an X.509
certificate. It gets the key once from its provider and never exports it. There are four factories.

| Factory | Source | Owns the certificates |
|---|---|---|
| `FromCertificate(certificate, caCertificates, ownsCertificates, suite)` | An `X509Certificate2` with a private key, from anywhere | only when `ownsCertificates` is true |
| `FromStore(location, thumbprint, caCertificates, suite)` | The operating system's personal certificate store (`My`) | yes, including the CA certificates passed |
| `FromPkcs12File(path, password, suite)` | A PKCS#12 (PFX) file | yes |
| `FromPemFiles(certificatePath, privateKeyPath, password, suite)` | A PEM certificate file and a PEM private-key file (since 1.1.0) | yes |

The signer is `IDisposable`: dispose it when done. It disposes the private-key objects and the certificates it owns.
It is not required to be thread-safe, because signing providers may not be.

**Suite.** Without a `suite` argument the signer picks the default for its key: P-256 → suite 1, P-384 → suite 2,
P-521 → suite 3, RSA of 2048–8192 bits → suite 4 (RSA-PSS with SHA-256). Pass a suite to choose another one that fits
the key, for example `SignatureSuite.RsaPkcs1Sha256` for a token that cannot sign with PSS (products must then allow
suite 6).

**CA certificates.** The CA certificates to embed are ordered from the signer's issuer towards the root, and never
include the root: a product has its own copy of the root. A null element (`null-ca-certificate`) or a self-issued
certificate (`root-in-ca-certificates`) in a caller's list is refused. With no intermediates, the list is empty.

## Errors

The rule: a problem with an argument the caller passed is an `ArgumentException`; a problem with what a store or file
contains is an `InvalidOperationException`. Messages are short codes and never contain passwords or key material.

| Factory | `ArgumentException` | `InvalidOperationException` | Other |
|---|---|---|---|
| `FromCertificate` | `no-private-key`, `no-default-suite`, `key-mismatch`, `rsa-key-size`, `null-ca-certificate`, `root-in-ca-certificates` | | `ArgumentNullException` |
| `FromStore` | malformed thumbprint (parameter `thumbprint`), `key-mismatch`, `rsa-key-size`, `null-ca-certificate`, `root-in-ca-certificates` | `certificate-not-found`, `multiple-certificates`, `no-private-key`, `no-default-suite` | `CryptographicException` when the store cannot be opened |
| `FromPkcs12File` | `key-mismatch`, `rsa-key-size`; an empty path | `no-private-key`, `multiple-private-keys`, `no-default-suite` | `CryptographicException` when the file cannot be read, for example with a wrong password |
| `FromPemFiles` | `unsupported-encoding` (parameter of the file), `password-required` (parameter `password`), `unsupported-key-format` (parameter `privateKeyPath`), `key-mismatch`, `rsa-key-size`; an empty path | `certificate-not-found`, `no-private-key`, `multiple-private-keys`, `key-mismatch`, `multiple-certificates`, `no-default-suite` | `CryptographicException` when a block cannot be decoded, for example with a wrong password; `IOException` and `UnauthorizedAccessException` when a file cannot be read |

Arguments are checked before the signer takes ownership of anything. When `FromCertificate` with
`ownsCertificates: true` or `FromStore` refuses, it disposes the certificates it would have owned.

## Certificates from code: `FromCertificate`

Use it for a certificate the issuing tool already has, for example one combined with a key from another source:

```csharp
// signer.key: the encrypted PKCS#8 key that OpenSSL wrote; the password comes from the environment.
using var certificate = X509CertificateLoader.LoadCertificateFromFile("signer.crt");
using var key = ECDsa.Create();
key.ImportFromEncryptedPem(File.ReadAllText("signer.key"), Environment.GetEnvironmentVariable("SIGNER_PASS"));
using var withKey = certificate.CopyWithPrivateKey(key);
using var signer = CertificateLicenseSigner.FromCertificate(withKey);
```

The caller keeps ownership unless it passes `ownsCertificates: true`. For OpenSSL's PEM files, `FromPemFiles` (below)
does the same in one call and also finds the CA certificates. A PFX file or a store keeps the key better protected
than a loose key file; this form suits keys that come from elsewhere.

## Operating-system stores: `FromStore`

```csharp
using var signer = CertificateLicenseSigner.FromStore(StoreLocation.CurrentUser, "<SHA-1 or SHA-256 thumbprint>");
```

- The store is `My` (personal) of the current user or the local machine, opened read-only.
- The thumbprint is the SHA-1 (40 hex digits) or SHA-256 (64 hex digits) hash of the certificate; spaces, colons and
  other separators are ignored, case does not matter.
- Exactly one certificate must match, and it must have a private key.
- The key stays in its provider. PIN prompts and other confirmation come from the provider, not from the library.

Platform notes:

| Platform | What `FromStore` reaches |
|---|---|
| Windows | The CNG key storage providers and legacy CSPs behind the store; this is expected to include smart cards and USB tokens whose minidriver or KSP registers the certificate in the user's store (see the manual test procedure below). |
| macOS | Only the default keychain (usually the login keychain). A certificate whose key is elsewhere is not found. |
| Linux | `X509Store` is a directory of files managed by .NET, with no hardware support. For a key in an OpenSSL provider (a PKCS#11 token, a TPM), wrap the key yourself and use `FromCertificate` (below). |

## PFX files: `FromPkcs12File`

```csharp
using var signer = CertificateLicenseSigner.FromPkcs12File("signer.pfx", Environment.GetEnvironmentVariable("PFX_PASS"));
```

- The file is read with `X509CertificateLoader.LoadPkcs12CollectionFromFile` and the default loader limits (which
  refuse oversized or overly expensive files).
- The private key is loaded as an ephemeral key set (never written to a key container), except on macOS, where the
  platform requires the default key set.
- Exactly one certificate in the file must have a private key: it is the signer.
- The CA certificates embedded in keys are those on the **issuer path** from the signer: the certificate whose subject
  is the signer's issuer, then that certificate's issuer, and so on, up to but excluding the self-signed root. Other
  certificates in the file are ignored. A PFX made with the root, or with the intermediates and the root, therefore
  produces the same keys ([pki-openssl.md](pki-openssl.md#4-the-issuing-pfx)).
- The password is a parameter; read it from an environment variable or a prompt without echo, never from source code,
  a command-line argument or a log. Pass `null` for a file without a password.

## PEM files: `FromPemFiles`

```csharp
// The key password comes from the environment or a prompt; pass null (or leave it out) for an unencrypted key.
using var signer = CertificateLicenseSigner.FromPemFiles(
    "signer-chain.pem", "signer.p8", Environment.GetEnvironmentVariable("SIGNER_P8_PASS"));
```

- **Both files** are ASCII or UTF-8 text. A UTF-8 byte-order mark is ignored, also before a later block (files
  concatenated from editor-saved parts); a UTF-16 file (byte-order mark `FF FE` or `FE FF`) is refused with
  `unsupported-encoding`.
- **The certificate file** holds one or more `CERTIFICATE` blocks: the signer and, optionally, its CA certificates, in
  any order. Text around the blocks (such as OpenSSL's `Bag Attributes`) and other block types are ignored.
- **The key file** holds exactly one private-key block, in one of these forms:

  | Block | Form | Password |
  |---|---|---|
  | `ENCRYPTED PRIVATE KEY` | Encrypted PKCS#8 (recommended; [pki-openssl.md](pki-openssl.md#pem-files-instead-of-a-pfx)) | required |
  | `PRIVATE KEY` | PKCS#8 | ignored |
  | `EC PRIVATE KEY` | Traditional (SEC 1) EC key | ignored |
  | `RSA PRIVATE KEY` | Traditional (PKCS#1) RSA key | ignored |

  A legacy OpenSSL-encrypted traditional key (with a `Proc-Type: 4,ENCRYPTED` header) and other private-key types (for
  example `OPENSSH PRIVATE KEY`) are refused with `unsupported-key-format`; convert them to encrypted PKCS#8 with
  `openssl pkcs8 -topk8`. No key block is `no-private-key`, two or more are `multiple-private-keys`. Other block types
  are ignored, so one file with the certificates and the key may be passed as both paths.
- An encrypted key without a password is refused with `password-required` before any decryption; a wrong password
  surfaces as the platform's `CryptographicException`, which never contains the password.
- **The signer** is the certificate whose public key matches the private key. The public parameters are compared
  (RSA modulus and exponent, EC curve and point), so equivalent encodings of the same key match. None is
  `key-mismatch`. The same certificate listed twice counts once; two different certificates for the key (typically a
  renewed certificate next to the old one) are `multiple-certificates`: keep only the one to sign with in the file.
- The key is attached to a copy of that certificate with `CopyWithPrivateKey`. On Windows and Linux it stays in memory
  and is never written to a key container (on Windows it is an ephemeral CNG key). On macOS, .NET attaches a key that
  does not come from a keychain through a temporary keychain file, which it removes when the certificate is
  disposed; as with PFX files, macOS needs a keychain.
- **The CA certificates** are found on the issuer path from the signer, exactly as for PFX files above; the root and
  unrelated certificates are ignored.
- The library clears the bytes and characters it read from the key file once the key is imported. The password string
  belongs to the caller.

## Hardware tokens

The library does nothing token-specific: it signs through whatever `ECDsa` or `RSA` object the platform returns for
the certificate's key. Hardware is therefore expected to work wherever .NET exposes the key. None of the following has
been verified beyond the manual test procedure below; run it for every token before relying on it.

- **Windows:** use `FromStore`. Smart cards and tokens with a CNG key storage provider are expected to work; the
  provider asks for the PIN.
- **macOS:** use `FromStore` with a certificate in the default keychain.
- **Linux:** load the key through an OpenSSL provider and pass it to `FromCertificate`:

```csharp
if (OperatingSystem.IsLinux())
{
    using var handle = SafeEvpPKeyHandle.OpenKeyFromProvider("pkcs11", "pkcs11:token=Licensing;object=signer");
    using var key = new ECDsaOpenSsl(handle);
    using var certificate = X509CertificateLoader.LoadCertificateFromFile("signer.cer");
    using var withKey = certificate.CopyWithPrivateKey(key);
    using var signer = CertificateLicenseSigner.FromCertificate(withKey);
    // ... generate keys with this signer ...
}
```

The provider name and the key URI depend on the provider installed (for example a PKCS#11 provider for OpenSSL 3);
they are examples here.

Many tokens support ECDSA P-256 (suite 1). An RSA token that cannot sign with PSS needs suite 6, which products must
allow explicitly.

### Manual test procedure for a hardware token

Hardware is not part of the automated tests. Before relying on a token, run this procedure on the machine that will
issue keys. Use a test root and a test EKU, never the production ones.

1. **Prepare a test PKI.** Create a test root with [pki-openssl.md](pki-openssl.md), section 1, and use a test OID as
   the EKU (for example one generated under `2.25` from a fresh UUID).
2. **Create the key on the token.** Generate an ECDSA P-256 key pair on the token (or RSA 2048 when the token has no
   EC support) with the token's own tool, and export a certificate signing request for it.
3. **Issue the signer.** Sign the request with the test root as in [pki-openssl.md](pki-openssl.md), section 2
   (`openssl x509 -req ... -extfile signer-ext.cnf`), with the test EKU in `signer-ext.cnf` and a start date of
   yesterday.
4. **Install the certificate** so that the platform links it to the key on the token:
   - Windows: import it with the token's tool or `certreq -accept signer.crt`; then
     `certutil -user -store My` must list it with the token's provider and a private key.
   - macOS: import it into the default keychain and check that Keychain Access shows it with its private key.
   - Linux: keep `signer.crt` next to the issuing tool; the key stays in the provider.
5. **Generate a key with the self-check.**
   - Windows and macOS: `dotnet run --project samples/LicenseKeyGen -- --store CurrentUser --thumbprint <hex>
     --eku <test OID> --in samples/license-example.json --out key.txt --self-check-root root.cer`
   - Linux: a small tool with the `FromCertificate` code above and the same options.

   Expected: the provider asks for the PIN; the tool writes `key.txt` and prints its size and licence ID.
6. **Validate it.** `dotnet run --project samples/LicenseKeyCheck -- --root root.cer --eku <test OID> --key key.txt`
   must report `Authentic`.
7. **Failure cases.** Repeat step 5 with a wrong PIN, with the PIN prompt cancelled, and with the token removed. Each
   time the tool must fail without writing a key, and its output must not contain the PIN.
8. **Suite.** If an RSA token cannot sign with PSS (step 5 fails with a provider error), repeat steps 5 and 6 with a
   small tool that passes `suite: SignatureSuite.RsaPkcs1Sha256` to `FromStore` and validates with a policy that
   calls `AllowSuites` with suite 6 (the samples have no option for it).
9. **Clean up.** Remove the test certificate from the store and delete the test key on the token.

Record the token model, firmware, driver version, operating system and the result.
