# Generate Server Certificate

## Usage

```
certifactory server <certificateName> <certificatePassword> <serverIP> <rootCA> <rootCAPassword> <exportDirectory> [--algorithm <name>] [--san <name>]... [--force]
```

## Parameters

| Parameter | Description |
|---|---|
| `certificateName` | The certificate name for the server application, i.e. `"soverance.com"`. |
| `certificatePassword` | The password used to secure the resulting PFX certificate bundle. Accepts `-` (prompt), `file:PATH` and `env:NAME`; see [Passwords](../README.md#passwords). |
| `serverIP` | The IP address of the server where this certificate will be installed. Pass `""` for none. |
| `rootCA` | The absolute path of the issuing CA PFX that will sign this certificate: a root from `ca`, or an intermediate from `intermediate` (whose certificate is then bundled into this PFX so the full chain can be presented). |
| `rootCAPassword` | The password used to secure the Root CA PFX file. Accepts `-` (prompt), `file:PATH` and `env:NAME`; see [Passwords](../README.md#passwords). |
| `exportDirectory` | The file path to a directory where the resulting PFX file will be exported. The directory will be created if it does not exist. |
| `--algorithm` | (Optional) Algorithm for the certificate's own key: `hybrid`, `ml-dsa-87`, `ml-dsa-65`, `slh-dsa-256s`, `rsa-4096`, `ecdsa-p384`. Default: whatever suits the issuing CA. See [Algorithm selection](#algorithm-selection) below. |
| `--san` | (Optional, repeatable) An extra DNS name (wildcards allowed) or IP address the certificate is valid for. |
| `--force` | (Optional) Overwrite an existing PFX of the same name. Without it, an existing file is an error. |

## Details

Creates a server certificate signed by the specified root CA with a 396-day validity period (within the iOS trust limit). The certificate includes both Server Authentication and Client Authentication extended key usages, and adds the certificate name as a DNS SAN (or an IP SAN when it is an IP address) and the server IP as an IP SAN, plus every `--san` value. International names are added in their ASCII form (`müller.example` becomes `xn--mller-kva.example`). A certificate name that is neither a DNS name nor an IP address stays in the subject only, and then an IP or a `--san` is required.

Key usage is `digitalSignature`, plus `keyEncipherment` and `dataEncipherment` for `rsa-4096` and `hybrid`. `ecdsa-p384` keys sign only here: TLS uses them that way. ML-DSA and SLH-DSA keys can only sign, and RFC 9881 and RFC 9909 forbid the encipherment usages for them.

The certificate is exported as a password-protected PFX bundle.

The file is named after the certificate. Characters that file names can't hold become `_`, and a leading `*.` becomes `_wildcard.`; the certificate itself keeps the exact name.

Example — a wildcard certificate that also covers the bare domain and a second address (written to `_wildcard.example.com.pfx`):

```
certifactory server "*.example.com" - 10.0.0.7 /etc/certs/my-org-root.pfx - /etc/certs --san example.com --san 10.0.0.8
```

## Algorithm selection

Pass `--algorithm` to choose the leaf's signing algorithm. The CA signs with its own algorithm, detected from the PFX; a hybrid CA signs a hybrid leaf twice, as X.509:2019 describes. See the README for the full comparison table.

Example — issue a hybrid leaf from a hybrid CA:

```
certifactory server srv.example.com SrvPass "" /etc/certs/my-org-root.pfx MyPass /etc/certs --algorithm hybrid
```

Example — issue an ML-DSA-only leaf from an ML-DSA CA:

```
certifactory server srv.example.com SrvPass "" /etc/certs/ml-dsa-root.pfx Pass /etc/certs --algorithm ml-dsa-87
```

Without `--algorithm` the leaf suits its CA: `hybrid` from a hybrid CA, `ml-dsa-87` from an ML-DSA or SLH-DSA CA, and the CA's own algorithm from an `rsa-4096` or `ecdsa-p384` CA, with a note that such a CA can't issue a quantum-safe certificate. Mixing is supported, but an RSA leaf from a hybrid CA has only a classical signature, which defeats the purpose of the hybrid CA.

The issuing PFX must be a CA certificate that is currently valid; a leaf PFX is refused. The new certificate can't have the same name as its CA, and never overwrites the CA's PFX, even with `--force`. Issuing a hybrid leaf from a non-hybrid CA fails — the CA needs both a classical and a PQ private key to produce the two-pass alt-signature.
