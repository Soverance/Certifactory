# Generate S/MIME Certificate

## Usage

```
certifactory smime <certificateName> <certificatePassword> <userEmail> <rootCA> <rootCAPassword> <exportDirectory> [--algorithm <name>] [--org <name>] [--force]
```

## Parameters

| Parameter | Description |
|---|---|
| `certificateName` | The certificate name. For ease of use, you should specify an email address, i.e. `"scott@soverance.com"`. |
| `certificatePassword` | The password used to secure the resulting PFX certificate bundle. Accepts `-` (prompt), `file:PATH` and `env:NAME`; see [Passwords](../README.md#passwords). |
| `userEmail` | The email address of the user account for which you wish to generate the certificate. |
| `rootCA` | The absolute path of the issuing CA PFX that will sign this certificate: a root from `ca`, or an intermediate from `intermediate` (whose certificate is then bundled into this PFX so the full chain can be presented). |
| `rootCAPassword` | The password used to secure the Root CA PFX file. Accepts `-` (prompt), `file:PATH` and `env:NAME`; see [Passwords](../README.md#passwords). |
| `exportDirectory` | The file path to a directory where the resulting PFX file will be exported. The directory will be created if it does not exist. |
| `--algorithm` | (Optional) Algorithm for the certificate's own key: `hybrid`, `ml-dsa-87`, `ml-dsa-65`, `slh-dsa-256s`, `rsa-4096`, `ecdsa-p384`. Default: whatever suits the issuing CA. See [Algorithm selection](#algorithm-selection) below. |
| `--org` | (Optional) Organization (`O=`) to add to the subject. When omitted, the subject is the certificate name (`CN=`) only. |
| `--force` | (Optional) Overwrite an existing PFX of the same name. Without it, an existing file is an error. |

## Details

Creates an S/MIME certificate signed by the specified root CA with a 10-year validity period. The certificate includes Document Signing and Secure Email extended key usages, and embeds the email address in the SubjectAlternativeName extension as an `rfc822Name`.

Key usage is `digitalSignature` and `nonRepudiation`, plus `keyEncipherment` and `dataEncipherment` for `rsa-4096` and `hybrid`, or `keyAgreement` for `ecdsa-p384`. ML-DSA and SLH-DSA keys can only sign (RFC 9881, RFC 9909), so certificates with those keys can sign mail but can't be used to encrypt it; the command prints a note when that applies.

The certificate is exported as a password-protected PFX bundle.

The file is named after the certificate. Characters that file names can't hold become `_`, and a leading `*.` becomes `_wildcard.`; the certificate itself keeps the exact name.

## Algorithm selection

Pass `--algorithm` to choose the leaf's signing algorithm. The CA's algorithm is auto-detected from the loaded PFX. See the README for the full comparison table.

Example — issue a hybrid S/MIME cert from a hybrid CA:

```
certifactory smime alice@example.com Pass alice@example.com /etc/certs/my-org-root.pfx MyPass /etc/certs --algorithm hybrid
```

Without `--algorithm` the leaf suits its CA: `hybrid` from a hybrid CA, `ml-dsa-87` from an ML-DSA or SLH-DSA CA, and the CA's own algorithm from an `rsa-4096` or `ecdsa-p384` CA, with a note that such a CA can't issue a quantum-safe certificate. Mixing is supported, but an RSA leaf from a hybrid CA has only a classical signature, which defeats the purpose of the hybrid CA.

## Post-Generation

On Windows, these certificates should be installed in the **Trusted People** certificate store, as well as in the user's **Personal** certificate store.

> **Note:** S/MIME configuration is complicated, and you would ideally use a public CA (such as DigiCert) to ensure maximum compatibility with all recipients. Self-signed S/MIME certificates work best when sending email within your organization, where recipients have the private CA certificate installed as a trusted root CA.
