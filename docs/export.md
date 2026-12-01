# Export PEM Encoded Files

## Usage

```
certifactory export <certificatePfx> <certificatePassword> <exportDirectory>
```

## Parameters

| Parameter | Description |
|---|---|
| `certificatePfx` | The absolute path to a password-protected PFX certificate bundle. |
| `certificatePassword` | The password used to secure the PFX certificate bundle. |
| `exportDirectory` | The file path to a directory where the resulting PEM files will be exported. The directory will be created if it does not exist. |

## Details

Extracts and exports the public certificate and private key from a PFX bundle into PEM-encoded files suitable for use on Linux systems. Works for every algorithm Certifactory generates (`rsa-4096`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-256s`, `hybrid`). The files generated are:

- `<name>.cer` — Public certificate in PEM format
- `<name>.crt.pem` — Public certificate in PEM format
- `<name>.fullchain.pem` — The certificate followed by its issuing intermediate CA, in chain order. This is what nginx (`ssl_certificate`), HAProxy and most Linux TLS servers expect, so clients that only trust the root can still build the chain. For a certificate issued directly by a root it contains just the certificate; roots are never included.
- `<name>.key.pem` — The private key in PEM format (unencrypted):
  - **RSA** (`rsa-4096`, and the primary key of `hybrid`): PKCS#1, `-----BEGIN RSA PRIVATE KEY-----`, the same format as earlier Certifactory versions.
  - **Post-quantum** (`ml-dsa-65`, `ml-dsa-87`, `slh-dsa-256s`) and any other key type: PKCS#8, `-----BEGIN PRIVATE KEY-----`, the standard container OpenSSL 3.5+ reads for ML-DSA and SLH-DSA.
- `<name>.alt.key.pem` — **Hybrid certificates only.** The post-quantum (ML-DSA-65) alt private key, as PKCS#8. Its public half is the certificate's `subjectAltPublicKeyInfo` extension.

Where `<name>` is the filename of the input PFX file (without extension).

The full chain comes from the certificates bundled inside the PFX: when `server`, `smime` or `codesign` issue from an [intermediate CA](intermediate.md), the intermediate's certificate is bundled into the leaf's PFX automatically.
