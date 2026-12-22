# Generate Root CA Certificate

## Usage

```
certifactory ca <certificateName> <certificatePassword> <exportDirectory> [--algorithm <name>] [--force]
```

## Parameters

| Parameter | Description |
|---|---|
| `certificateName` | The certificate name for the root certificate authority, i.e. `"encryption.soverance.com"`. |
| `certificatePassword` | The password used to secure the resulting PFX certificate bundle. Accepts `-` (prompt), `file:PATH` and `env:NAME`; see [Passwords](../README.md#passwords). |
| `exportDirectory` | The file path to a directory where the resulting PFX file will be exported. The directory will be created if it does not exist. |
| `--algorithm` | (Optional) Signing algorithm: `hybrid` (default), `ml-dsa-87`, `ml-dsa-65`, `slh-dsa-256s`, `rsa-4096` or `ecdsa-p384`. See [Algorithm selection](#algorithm-selection) below. |
| `--force` | (Optional) Overwrite an existing PFX of the same name. Without it, the command stops before generating anything, so a CA key can't be lost by accident. |

## Details

Creates a self-signed root certificate authority with a 20-year validity period. The root CA can then be used to sign server certificates and S/MIME certificates using the `server` and `smime` commands.

The certificate is exported as a password-protected PFX bundle. For `hybrid` certs, the PFX contains BOTH the classical RSA private key and the post-quantum ML-DSA private key under separate aliases — both are needed when the CA is later reloaded to issue more leaves.

The file is named after the certificate. Characters that file names can't hold become `_`, and a leading `*.` becomes `_wildcard.`; the certificate itself keeps the exact name.

## Algorithm selection

Pass `--algorithm` to choose the signing algorithm. See the README for the full comparison table.

Example — generate a hybrid root CA (RSA-4096 primary + ML-DSA-87 alt-signature), which is also what you get without `--algorithm`:

```
certifactory ca my-org-root MyPass /etc/certs --algorithm hybrid
```

Example — generate an ML-DSA-87 root (NIST category 5, the strongest ML-DSA parameter set, and the one in NSA's CNSA 2.0; see [cnsa.md](cnsa.md)):

```
certifactory ca my-org-root MyPass /etc/certs --algorithm ml-dsa-87
```

Example — generate an SLH-DSA root for an air-gapped offline signing facility (conservative hash-based PQC):

```
certifactory ca offline-root MyPass /secure/certs --algorithm slh-dsa-256s
```

Certificates issued from this CA get an algorithm that suits it unless you pass `--algorithm` (see [Algorithm options](../README.md#algorithm-options)). A certificate is only as strong as the CA that signs it, so an `rsa-4096` or `ecdsa-p384` root can't issue anything quantum-safe.

## Post-Generation

On Windows, these certificates should be installed in the **Trusted Root Certification Authority** certificate store.
