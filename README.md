<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/certifactory-horizontal-dark.png">
    <img src="docs/images/certifactory-horizontal.png" alt="Certifactory: post-quantum certificate generator and CBOM scanner" width="640">
  </picture>
</p>

# Certifactory: Post-Quantum Certificate Generator and CBOM Scanner

**Certifactory** is an open-source command-line tool for **post-quantum cryptography (PQC) migration**. It generates quantum-safe and hybrid **X.509 certificates**: **ML-DSA** (FIPS 204), **SLH-DSA** (FIPS 205), and dual-signature **RSA + ML-DSA hybrid** certificates for root CAs, intermediate CAs, TLS servers, S/MIME and code signing. It also finds the quantum-vulnerable cryptography you already depend on. It inventories certificates, keystores and TLS endpoints into a **CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)**, scores post-quantum risk, and prints the commands to reissue what you control.

[![Latest release](https://img.shields.io/github/v/release/Soverance/Certifactory)](https://github.com/Soverance/Certifactory/releases/latest)
[![License: MIT](https://img.shields.io/github/license/Soverance/Certifactory)](LICENSE)
[![.NET 10](https://img.shields.io/badge/.NET-10-512BD4)](https://dotnet.microsoft.com/download/dotnet/10.0)

- **Post-quantum certificates:** ML-DSA-65 and ML-DSA-87 (FIPS 204, the standardized form of CRYSTALS-Dilithium) and SLH-DSA-SHA2-256s (FIPS 205, the standardized form of SPHINCS+).
- **Hybrid certificates:** RSA-4096 + ML-DSA-65 dual-signature certificates built with the ITU-T X.509 alternative-signature extensions, sometimes called "Catalyst" certificates. Legacy clients validate the RSA signature and ignore the rest; PQ-aware clients can validate both.
- **A complete private PKI:** root CA → intermediate (issuing) CA → TLS server, S/MIME and code-signing certificates, including Authenticode. Leaf bundles carry their intermediate, so servers can present the full chain.
- **Cryptographic inventory (CBOM):** `scan` covers files, keystores and OS certificate stores. `tls-scan` covers live TLS endpoints and detects hybrid post-quantum key exchange (X25519MLKEM768, i.e. ML-KEM). Every algorithm is classified as quantum-vulnerable, hybrid or quantum-safe, and tagged with the hardness assumption it relies on.
- **Risk scoring and remediation:** an A–F grade per asset and for the whole inventory, weighted toward harvest-now-decrypt-later exposure, with an optional Mosca time horizon and a CI gate. `remediate` turns the findings into reissue commands.

## Quickstart

```bash
# A post-quantum PKI: ML-DSA-87 root -> ML-DSA-65 issuing CA -> TLS server certificate
certifactory ca "Example Root CA" RootPass ./pki --algorithm ml-dsa-87
certifactory intermediate "Example Issuing CA" IssuingPass "./pki/Example Root CA.pfx" RootPass ./pki --algorithm ml-dsa-65
certifactory server www.example.com ServerPass 10.0.0.10 "./pki/Example Issuing CA.pfx" IssuingPass ./pki --algorithm ml-dsa-65

# A hybrid RSA-4096 + ML-DSA-65 root CA that legacy clients still accept
certifactory ca "Hybrid Root CA" RootPass ./pki --algorithm hybrid

# PEM files for nginx / Linux: certificate, full chain and private key
certifactory export ./pki/www.example.com.pfx ServerPass ./pem

# Find the quantum-vulnerable certificates on this machine, then get a fix-it plan
certifactory scan --system-stores --summary --output cbom.json
certifactory scan --system-stores | certifactory remediate

# Check whether a TLS endpoint already negotiates post-quantum key exchange
certifactory tls-scan example.com:443 --summary --output tls-cbom.json
```

`tls-scan` connects to the endpoints you name, so only scan systems you are authorized to test.

## Install

**Windows (x64):** download `certifactory.exe` from the [latest release](https://github.com/Soverance/Certifactory/releases/latest). It requires the [.NET 10 runtime](https://dotnet.microsoft.com/download/dotnet/10.0).

**Linux, or build from source:** install the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0), then:

```bash
git clone https://github.com/Soverance/Certifactory.git
cd Certifactory
dotnet publish Certifactory.csproj -c Release -r linux-x64 --self-contained false -o ./out
./out/certifactory --help
```

The full test suite runs on Windows x64 and Linux x64. Other platforms supported by .NET 10 are untested.

## Why Certifactory?

- **Both halves of a PQC migration in one tool.** Find what is quantum-vulnerable, prioritize it, and reissue it as post-quantum. `remediate` prints the exact `certifactory` command for each certificate whose private key you hold.
- **Hybrid certificates without hand-built ASN.1.** Creating ITU-T X.509 alternative-signature certificates normally means assembling the extensions yourself with a cryptography library. Here it is `--algorithm hybrid`.
- **Pure managed code.** All cryptography runs through [Bouncy Castle for C#](https://www.bouncycastle.org/). Generating certificates needs no OpenSSL, liboqs or provider configuration. To verify ML-DSA or SLH-DSA certificates with OpenSSL itself, use OpenSSL 3.5 or newer.
- **Safe to run on production hosts.** `scan` is read-only and offline. It never prompts for passwords and never writes private keys into a CBOM.
- **Standards-based output.** CBOMs are CycloneDX 1.6 (ECMA-424), validated against the official schema in the test suite. PFX bundles are encrypted with AES-256 (PBES2). PEM keys use PKCS#1 (RSA) and PKCS#8 (ML-DSA, SLH-DSA).
- **Open source** under the MIT license.

## Common questions

**How do I generate an ML-DSA certificate?**
`certifactory ca "My Root CA" <password> ./out --algorithm ml-dsa-65` (or `ml-dsa-87`) creates an ML-DSA root CA. Issue certificates from it with `intermediate`, `server`, `smime` or `codesign`, each of which takes `--algorithm` for the new certificate's key.

**How do I create a hybrid RSA + ML-DSA certificate?**
Use `--algorithm hybrid` on `ca`. Certificates issued from a hybrid CA with `--algorithm hybrid` carry both an RSA and an ML-DSA signature. Hybrid certificates require a hybrid issuer.

**Are these the same as IETF composite signatures?**
No. Certifactory's hybrid certificates use the ITU-T X.509 (10/2019) alternative-signature extensions: `subjectAltPublicKeyInfo` (2.5.29.72), `altSignatureAlgorithm` (2.5.29.73) and `altSignatureValue` (2.5.29.74). The classical signature stays in the standard fields, and the post-quantum signature rides in non-critical extensions. IETF composite signatures instead combine both keys and signatures into a single composite algorithm, and Certifactory does not produce them.

**How do I generate a CBOM (cryptographic bill of materials)?**
`certifactory scan <paths> --output cbom.json` for certificate files and keystores (add `--system-stores` for the OS certificate stores), or `certifactory tls-scan host:443 --output cbom.json` for live endpoints. The output is a CycloneDX 1.6 CBOM.

**How do I assess post-quantum readiness?**
`certifactory scan --system-stores | certifactory risk --report pqc-risk.md` writes a shareable Markdown risk report with an A–F grade. `certifactory scan --system-stores | certifactory remediate` lists what to fix first and how.

**Does Certifactory support ML-KEM?**
Certifactory detects ML-KEM in TLS key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and pure `MLKEM768` / `MLKEM1024`). The certificates it generates use signature algorithms (ML-DSA, SLH-DSA), because certificate signatures are where post-quantum algorithms apply in X.509 PKI.

**Can OpenSSL read Certifactory's certificates and keys?**
Yes. OpenSSL 3.5+ verifies ML-DSA and SLH-DSA certificate chains and reads the exported PKCS#8 keys. Certifactory PFX bundles use PBES2 / AES-256, so OpenSSL 3 opens them without `-legacy`.

## Output formats

- **PFX:** every generated certificate is written as a password-protected PFX bundle, ready to import into Windows certificate stores. Both the private key and the certificates inside are encrypted with PBES2 / AES-256-CBC (PBKDF2-HMAC-SHA256); the legacy RC2 / 3DES PKCS#12 schemes are not used.
- **PEM:** `export` converts a PFX into PEM files for Linux: the certificate, a full chain for nginx-style `ssl_certificate`, and the private key (for hybrid certificates, also the ML-DSA alt key).
- **CBOM:** `scan` and `tls-scan` emit CycloneDX 1.6 JSON to standard output or `--output`.

All commands that accept an `exportDirectory` parameter create the directory if it does not exist.

## Algorithm options

The `ca`, `intermediate`, `server`, `smime`, and `codesign` commands accept an `--algorithm` flag that selects the signing algorithm for the generated certificate:

| Value | Description | When to use |
|---|---|---|
| `rsa-4096` (default) | Classical RSA-4096 with SHA-256 | Maximum compatibility — every existing client trusts it |
| `ml-dsa-65` | FIPS 204 ML-DSA-65 (formerly CRYSTALS-Dilithium; lattice-based, NIST category 3) | Internal-only deployments where you control all clients and want pure PQC |
| `ml-dsa-87` | FIPS 204 ML-DSA-87 (lattice-based, NIST category 5 — the highest) | Long-lived root CAs: the strongest ML-DSA parameter set for ~1.3 KB more per signature (4,627 vs 3,309 bytes) |
| `slh-dsa-256s` | FIPS 205 SLH-DSA-SHA2-256s (formerly SPHINCS+; hash-based) | Long-lived offline root CAs where signature size (29,792 bytes on every cert it signs) doesn't matter and conservative, lattice-free security assumptions are paramount |
| `hybrid` | RSA-4096 primary + ML-DSA-65 alternative signature (ITU-T X.509 alt-signature extensions, a.k.a. "Catalyst") | Production deployments — legacy clients see classical RSA, PQ-aware clients can validate the alt chain |

**Hybrid certificates** use non-critical X.509 extensions (`subjectAltPublicKeyInfo` 2.5.29.72, `altSignatureAlgorithm` 2.5.29.73, `altSignatureValue` 2.5.29.74) to embed a second signature alongside the classical one. Verifiers that don't understand these extensions ignore them and validate the cert as a normal RSA chain. Verifiers that do understand them can additionally validate the post-quantum alt chain.

When issuing a certificate from a CA (`intermediate`, `server`, `smime`, `codesign`), the new certificate's own key algorithm is determined by `--algorithm`. The CA's algorithm is auto-detected from the loaded CA PFX's key, and the CA signs with it. Pass a hybrid CA and the certificate will be signed with hybrid two-pass TBS construction. Algorithms may differ between tiers, e.g. an `ml-dsa-87` root signing an `ml-dsa-65` intermediate.

## Commands

<details>
<summary><strong>ca</strong> — Generate Root CA Certificate</summary>

```
certifactory ca <certificateName> <certificatePassword> <exportDirectory> [--algorithm <name>]
```

| Parameter | Description |
|---|---|
| `certificateName` | The certificate name for the root CA, i.e. `"encryption.soverance.com"`. |
| `certificatePassword` | The password used to secure the resulting PFX bundle. |
| `exportDirectory` | The directory where the resulting PFX file will be exported. |
| `--algorithm` | (Optional) Signing algorithm: `rsa-4096` (default), `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-256s`, `hybrid`. See [Algorithm options](#algorithm-options). |

On Windows, install in the **Trusted Root Certification Authority** certificate store.

[Full documentation](docs/ca.md)

</details>

<details>
<summary><strong>intermediate</strong> — Generate Intermediate CA Certificate</summary>

```
certifactory intermediate <certificateName> <certificatePassword> <rootCA> <rootCAPassword> <exportDirectory> [--algorithm <name>]
```

| Parameter | Description |
|---|---|
| `certificateName` | The common name for the intermediate (issuing) CA, i.e. `"Soverance Issuing CA"`. |
| `certificatePassword` | The password used to secure the resulting PFX bundle. |
| `rootCA` | The path of the root CA PFX that will sign this intermediate. |
| `rootCAPassword` | The password for the root CA PFX. |
| `exportDirectory` | The directory where the resulting PFX file will be exported. |
| `--algorithm` | (Optional) Algorithm for the intermediate's own key: `rsa-4096` (default), `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-256s`, `hybrid`. The root's algorithm is auto-detected from its PFX. |

Two-tier only: the intermediate gets path length 0, so it issues `server` / `smime` / `codesign` certificates but not further CAs. It's valid for 10 years, never past its root. Leaves issued from an intermediate carry its certificate in their PFX, so servers can present the full chain.

On Windows, install in the **Intermediate Certification Authorities** certificate store.

[Full documentation](docs/intermediate.md)

</details>

<details>
<summary><strong>server</strong> — Generate Server Certificate</summary>

```
certifactory server <certificateName> <certificatePassword> <serverIP> <rootCA> <rootCAPassword> <exportDirectory> [--algorithm <name>]
```

| Parameter | Description |
|---|---|
| `certificateName` | The certificate name for the server application, i.e. `"soverance.com"`. |
| `certificatePassword` | The password used to secure the resulting PFX bundle. |
| `serverIP` | The IP address of the server where this certificate will be installed. |
| `rootCA` | The absolute path of the issuing CA PFX that will sign this certificate: a root from `ca`, or an intermediate from `intermediate` (whose certificate is then bundled into this PFX). |
| `rootCAPassword` | The password used to secure the Root CA PFX file. |
| `exportDirectory` | The directory where the resulting PFX file will be exported. |
| `--algorithm` | (Optional) Signing algorithm for the leaf cert: `rsa-4096` (default), `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-256s`, `hybrid`. The CA's algorithm is auto-detected from the loaded PFX. See [Algorithm options](#algorithm-options). |

[Full documentation](docs/server.md)

</details>

<details>
<summary><strong>smime</strong> — Generate S/MIME Certificate</summary>

```
certifactory smime <certificateName> <certificatePassword> <userEmail> <rootCA> <rootCAPassword> <exportDirectory> [--algorithm <name>]
```

| Parameter | Description |
|---|---|
| `certificateName` | The certificate name, i.e. `"scott@soverance.com"`. |
| `certificatePassword` | The password used to secure the resulting PFX bundle. |
| `userEmail` | The email address of the user account. |
| `rootCA` | The absolute path of the issuing CA PFX that will sign this certificate: a root from `ca`, or an intermediate from `intermediate` (whose certificate is then bundled into this PFX). |
| `rootCAPassword` | The password used to secure the Root CA PFX file. |
| `exportDirectory` | The directory where the resulting PFX file will be exported. |
| `--algorithm` | (Optional) Signing algorithm for the leaf cert: `rsa-4096` (default), `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-256s`, `hybrid`. The CA's algorithm is auto-detected from the loaded PFX. See [Algorithm options](#algorithm-options). |

On Windows, install in the **Trusted People** and user's **Personal** certificate stores.

[Full documentation](docs/smime.md)

</details>

<details>
<summary><strong>testpfx</strong> — Test PFX Password</summary>

```
certifactory testpfx <certificatePfx> <certificatePassword>
```

| Parameter | Description |
|---|---|
| `certificatePfx` | The absolute path to a password-protected PFX certificate bundle. |
| `certificatePassword` | The password you wish to test against the PFX file. |

Displays certificate details (subject, thumbprint, issuer, validity dates) if the password is correct, or an error message and exit code `1` if incorrect.

[Full documentation](docs/testpfx.md)

</details>

<details>
<summary><strong>export</strong> — Export PEM Encoded Files</summary>

```
certifactory export <certificatePfx> <certificatePassword> <exportDirectory>
```

| Parameter | Description |
|---|---|
| `certificatePfx` | The absolute path to a password-protected PFX certificate bundle. |
| `certificatePassword` | The password used to secure the PFX certificate bundle. |
| `exportDirectory` | The directory where the resulting PEM files will be exported. |

Exports `.cer`, `.crt.pem`, `.fullchain.pem` (certificate + issuing intermediate, in chain order, for nginx-style `ssl_certificate`), and `.key.pem` files for use on Linux systems. Works for every algorithm Certifactory generates. RSA keys are written as PKCS#1 (same format as before); ML-DSA / SLH-DSA keys as PKCS#8. Hybrid certificates also get `.alt.key.pem`, the ML-DSA alt key.

[Full documentation](docs/export.md)

</details>

<details>
<summary><strong>scan</strong> — Inventory Certificates as a CycloneDX 1.6 CBOM</summary>

```
certifactory scan [paths...] [--output <file>] [--pfx-password-file <file>] [--system-stores] [--summary]
```

Walks the given files/directories (and, with `--system-stores`, OS certificate stores) and emits a CycloneDX 1.6 (ECMA-424) Cryptographic Bill of Materials (CBOM) describing every certificate, algorithm, and public key found — each classified by post-quantum readiness. Read-only and fully offline; never prompts for or emits private-key material.

| Parameter | Description |
|---|---|
| `paths...` | (Optional) One or more files or directories to scan. Recognizes `.pem`, `.crt`, `.cer`, `.der`, `.pfx`, `.p12`; directories are walked recursively. |
| `--output` | (Optional) Write the CBOM JSON to this file instead of standard output. |
| `--pfx-password-file` | (Optional) Path to a file holding the password for encrypted PFX/P12 keystores. Without it, encrypted keystores are skipped with a warning (never a prompt). |
| `--system-stores` | (Optional) Also scan OS certificate stores — the Windows certificate stores (CurrentUser + LocalMachine: Personal, Trusted Root, Intermediate, Trusted People) or, on non-Windows systems, the well-known PEM directories. |
| `--summary` | (Optional) Print a post-quantum readiness summary table to stderr (stdout stays pure CBOM JSON), including how many certificates depend on each [algorithm family](#algorithm-families). |

The emitted CBOM validates against the CycloneDX 1.6 schema and is consumable by any CycloneDX 1.6-aware tool. Every algorithm in it is tagged with the hardness assumption it rests on — see [Algorithm families](#algorithm-families).

[Full documentation](docs/scan.md)

</details>

<details>
<summary><strong>tls-scan</strong> — Probe TLS Endpoints and Emit a CycloneDX 1.6 CBOM</summary>

```
certifactory tls-scan [targets...] [--targets-file <file>] [--output <file>] [--summary] [--timeout <seconds>] [--concurrency <n>] [--connect-to <rule>...]
```

Probes TLS endpoints over the network to inventory negotiated protocol parameters, certificate chains, and key-exchange groups. Emits a CycloneDX 1.6 (ECMA-424) Cryptographic Bill of Materials (CBOM) describing each asset and classifying it by post-quantum readiness. **Authorization required:** You must be authorized to scan the endpoints you specify. The tool makes outbound connections only to the named targets (or the addresses `--connect-to` gives them) and never modifies the remote server.

| Parameter | Description |
|---|---|
| `targets...` | (Optional) TLS endpoints as `host:port` pairs (e.g., `example.com:443`, `api.example.com:8443`). Zero or more may be provided; if none (and no `--targets-file`), the command emits an empty CBOM rather than erroring. |
| `--targets-file` | (Optional) Path to a file with one `host:port` target per line. Empty lines and lines starting with `#` (comments) are ignored. |
| `--output` | (Optional) Write the CBOM JSON to this file instead of standard output. |
| `--summary` | (Optional) Print a post-quantum readiness summary table to stderr (stdout stays pure CBOM JSON), including how many certificates and endpoints depend on each [algorithm family](#algorithm-families). |
| `--timeout` | (Optional) Per-target handshake timeout in seconds (default 10). |
| `--concurrency` | (Optional) Maximum concurrent handshakes (default 8). |
| `--connect-to` | (Optional, repeatable) `HOST:PORT:CONNECT_HOST:CONNECT_PORT`, as in curl: dial a different address for matching targets while still sending `HOST` as SNI. Use it to scan an origin server behind a CDN, e.g. through an ssh port-forward. Redirected endpoints get their own CBOM identity (`…@CONNECT_HOST:CONNECT_PORT`). |

[Full documentation](docs/tls-scan.md)

</details>

<details>
<summary><strong>risk</strong> — Score a CBOM for Post-Quantum Risk</summary>

```
certifactory risk [--input <cbom.json>] [--format table|json] [--report <path.md>] [--top <N>] [--quantum-year <YYYY>] [--data-shelf-life <years>] [--migration-time <years>] [--fail-over <score>]
```

Consumes a CycloneDX 1.6 CBOM (from `scan`, `tls-scan`, or any other CycloneDX-1.6-conformant source) and produces a prioritized post-quantum risk assessment: a 0–100 score per certificate/TLS endpoint that rolls up into an A–F inventory grade. Reads stdin by default, so `certifactory scan ./certs | certifactory risk` works out of the box.

| Parameter | Description |
|---|---|
| `--input` | (Optional) Read the CBOM from this file instead of stdin. |
| `--format` | (Optional) Console output: `table` (default) or `json`. |
| `--report` | (Optional) Also write a shareable Markdown risk report to this path. |
| `--top` | (Optional) Limit the prioritized asset list to the N highest-risk assets. Default: 20. |
| `--quantum-year`, `--data-shelf-life`, `--migration-time` | (Optional) Mosca time-horizon override for the validity factor. See [Post-quantum risk scoring](#post-quantum-risk-scoring). |
| `--fail-over` | (Optional) CI gate: exit code 2 if the inventory score exceeds this value. |

Exit codes: `0` success, `1` CBOM could not be parsed, `2` `--fail-over` threshold exceeded.

See [Post-quantum risk scoring](#post-quantum-risk-scoring) below for the complete scoring ruleset.

[Full documentation](docs/risk.md)

</details>

<details>
<summary><strong>ssh</strong> — Generate SSH Keypair</summary>

```
certifactory ssh <keyName> <comment> <exportDirectory>
```

| Parameter | Description |
|---|---|
| `keyName` | The name for the output key files (`keyName` and `keyName.pub`). |
| `comment` | A comment embedded in the public key, typically `user@hostname`. |
| `exportDirectory` | The directory where the resulting key files will be exported. |

Generates a 4096-bit RSA SSH keypair in PKCS#1 PEM (private) and OpenSSH (public) formats. On Linux, remember to `chmod 600` the private key.

[Full documentation](docs/ssh.md)

</details>

<details>
<summary><strong>gpg</strong> — Generate GPG Keypair</summary>

```
certifactory gpg <keyName> <userName> <email> <passphrase> <exportDirectory>
```

| Parameter | Description |
|---|---|
| `keyName` | The name for the output key files (`keyName.gpg.pub` and `keyName.gpg.sec`). |
| `userName` | The real name for the GPG User ID. Should match your GitHub display name. |
| `email` | The email for the GPG User ID. Must match your GitHub account email. |
| `passphrase` | The passphrase used to protect the private key. |
| `exportDirectory` | The directory where the resulting key files will be exported. |

Generates a 4096-bit RSA GPG keypair for GitHub commit signing. If `gpg` is found in PATH, Certifactory will automatically import the key, configure gpg-agent for passphrase caching, and set up git for commit signing.

[Full documentation](docs/gpg.md)

</details>

## Algorithm families

`scan` and `tls-scan` tag every algorithm in the CBOM with the mathematical problem its security rests on, as the property `certifactory:algorithm:family`:

| Family | Algorithms |
|---|---|
| `integer-factorization` | RSA |
| `elliptic-curve-discrete-log` | ECDSA, EC keys, X25519 / P-curve key exchange |
| `finite-field-discrete-log` | FFDHE key exchange |
| `module-lattice` | ML-DSA, ML-KEM |
| `hash-based` | SLH-DSA |
| `unknown` | Unrecognized OIDs / groups |

This is for **crypto-agility**: when cryptanalysis of one family advances, the CBOM answers "where do I depend on that?" in one query. Post-quantum schemes are not all alike. ML-DSA and ML-KEM both rest on module lattices, so a hybrid that pairs classical crypto with one lattice scheme protects against a quantum attacker only through that one assumption. The tag is **informational only**: it does not change the readiness buckets or the `risk` score.

A hybrid key-exchange group such as `X25519MLKEM768` rests on two assumptions, so it carries the property once per family (CycloneDX permits duplicate property names). `--summary` rolls the tags up. A hybrid asset counts once in each of its families. A TLS endpoint counts toward its key-exchange group's families and those of the leaf certificate it served. For example, `tls-scan` of two endpoints that both serve RSA certificates, one negotiating `X25519MLKEM768` and the other plain `x25519`, shows:

```
Algorithm families (certificates / endpoints)
  integer-factorization          2 / 2
  elliptic-curve-discrete-log    0 / 2
  module-lattice                 0 / 1
```

[docs/scan.md](docs/scan.md#algorithm-families) has a `jq` query that lists every certificate depending on a given family. Families reserved for future classifier support: `ntru-lattice` (Falcon / FN-DSA), `unstructured-lattice` (FrodoKEM), `code-based` (HQC, Classic McEliece).

## Post-quantum risk scoring

The `risk` command (see above; full reference in [docs/risk.md](docs/risk.md)) turns a CBOM into a prioritized post-quantum risk assessment using a documented, zero-config heuristic. This section is the **complete ruleset** — every number the scorer uses — so a score is defensible and citable.

### Scoring model

**Per-asset score = `100 × readinessFactor × exposure`**, clamped to `0–100`. An "asset" is a certificate or a TLS endpoint (protocol) component in the CBOM.

#### `readinessFactor` — the gate

Post-quantum readiness gates the score: no vulnerability, no risk.

| Readiness | Factor |
|---|---|
| Vulnerable (RSA / ECDSA / DH) | 1.00 |
| Unknown / unclassified | 0.85 |
| Hybrid certificate (transitional) | 0.35 |
| Hybrid key exchange on a TLS endpoint (e.g. X25519MLKEM768) | 0.00 |
| Quantum-safe (ML-DSA / SLH-DSA / ML-KEM) | 0.00 |

A quantum-safe asset always scores **0** — the gate zeroes out anything already migrated, no matter how exposed it would otherwise be.

**Why hybrid key exchange scores 0 but a hybrid certificate doesn't:** to decrypt recorded traffic from a hybrid key exchange, an attacker must break *both* the classical group and ML-KEM, so it is at least as strong against harvest-now-decrypt-later as pure ML-KEM, which already scores 0. Its readiness is still reported as hybrid, with the driver "hybrid key exchange (ML-KEM protects recorded traffic)", and `remediate` lists it as already hybrid. A hybrid *certificate* keeps 0.35 because a verifier may check only its classical signature, so its post-quantum half can be bypassed. For a **certificate** (which references both a signature algorithm and a subject-key algorithm), readiness is the **worst** (most vulnerable) of the two — pessimistic, matching the existing `scan`/`tls-scan` classification.

#### `exposure` — the amplifier

`exposure` is the weighted average of four factors, each in `[0, 1]`, answering "how urgent is it that this particular asset is vulnerable":

`exposure = 0.40 × usage + 0.25 × role + 0.20 × validity + 0.15 × keyStrength`

| Factor | Weight | Scoring |
|---|---|---|
| **HNDL usage** | 0.40 | key-establishment / both / unknown = **1.0** · signature-only = **0.3** |
| **Asset role** (blast radius) | 0.25 | root CA = **1.0** · intermediate CA = **0.7** · TLS endpoint = **0.5** · leaf / unknown = **0.3** |
| **Validity window** | 0.20 | >10 yr remaining = **1.0** · 5–10 yr = **0.7** · 1–5 yr = **0.4** · <1 yr = **0.15** |
| **Key strength** | 0.15 | <2048-bit = **1.0** · 2048–<4096-bit = **0.5** · ≥4096-bit = **0.2** · unknown = **0.5** |

**Why HNDL usage is weighted highest:** encryption / key-exchange keys are the ones an adversary can *harvest today and decrypt after Q-day* (harvest-now-decrypt-later) — genuinely urgent regardless of when Q-day actually arrives. Signatures only become forgeable *after* Q-day, so a signature-only certificate that expires before then is far less pressing. For a certificate, usage is read from the **subject key's** KeyUsage extension (the key that protects data). A TLS endpoint has no certificate expiry of its own — it is always treated as key-establishment usage, its role is always `tls-endpoint`, and its readiness comes from the negotiated key-exchange group's classification rather than a certificate's signature/key algorithms.

#### Grade bands

Applied to both per-asset scores and the inventory roll-up:

| Score | Grade | Label |
|---|---|---|
| ≤ 20 | A | Low |
| ≤ 40 | B | Guarded |
| ≤ 60 | C | Elevated |
| ≤ 80 | D | High |
| > 80 | F | Critical |

#### Inventory roll-up

Inventory score = the **mean** of per-asset scores; the grade is derived from the bands above. Reports always surface per-band counts and the full worst-first ranking, so a small number of Critical assets is never hidden by averaging.

#### Mosca time-horizon override

By default, the validity factor uses each asset's raw remaining certificate lifetime (a TLS endpoint uses the maximum, `1.0`, absent an override — a live session has no expiry date of its own). Supplying **both** `--quantum-year <YYYY>` and `--data-shelf-life <years>` (plus optional `--migration-time <years>`, default **1**) *reinterprets* the validity factor using Mosca's inequality instead:

- `yearsToQ` = `quantum-year` − the current (fractional) year.
- `horizon` = `data-shelf-life` + `migration-time`.
- If Q-day has already passed, or `horizon ≥ yearsToQ` (the protected data would still need to be secret when the CRQC arrives), the validity factor **saturates to 1.0**.
- Otherwise the factor scales proportionally, `horizon / yearsToQ`, clamped to **[0.15, 1.0]**.

All other factors (usage, role, key strength) are unaffected by the override.

#### Graceful degradation on un-enriched CBOMs

`risk` degrades conservatively when scoring a CBOM that lacks Certifactory's enrichment properties (`certifactory:certificate:role`, `certifactory:key:usage`) — an older Certifactory CBOM, or a third-party one:

- Missing usage → assumed worst case, **usage factor 1.0** (as if key-establishment).
- Missing role → treated as **leaf** (role factor 0.3).
- Missing/unparseable validity date → **mid-exposure, 0.4** (only relevant absent a Mosca override).

Whenever no component in the CBOM carries the `certifactory:certificate:role` property, both the console output and the Markdown report print a one-line note — *"input CBOM lacked certifactory enrichment (cert role / key usage); scores use conservative worst-case defaults"* — so a degraded score is never mistaken for a fully-informed one.

#### Worked examples

- **Vulnerable root-CA key-establishment cert** (RSA-4096, 15 yr remaining): `exposure = 0.40·1.0 + 0.25·1.0 + 0.20·1.0 + 0.15·0.2 = 0.88` → `100 × 1.00 × 0.88 = 88` → **F, Critical**.
- **Vulnerable leaf signature-only cert** (RSA-4096, expires in 6 mo): `exposure = 0.40·0.3 + 0.25·0.3 + 0.20·0.15 + 0.15·0.2 = 0.255` → `100 × 1.00 × 0.255 = 25.5` → **B, Guarded**.
- **Any quantum-safe asset**: **0**, always (the gate).

Full command reference (flags, exit codes, examples): [docs/risk.md](docs/risk.md).

## Post-quantum remediation playbook

The `remediate` command (full reference in [docs/remediate.md](docs/remediate.md)) consumes a CBOM and turns it into an actionable playbook: it reuses the `risk` scorer above for worst-first ordering, then joins each vulnerable asset against its recorded key custody to split the inventory into **controllable** assets (you hold the private key — `remediate` recommends a concrete PQC target and prints a copy-pasteable reissue command) versus **vendor-dependent** trust anchors (a third-party root you don't control — no direct action, you're waiting on the vendor). This is advisory slice A of the remediate loop: it never reissues anything on your behalf and never mutates its input CBOM.

```bash
certifactory scan ./certs | certifactory remediate
```

For every controllable asset, the recommended target algorithm follows a fixed precedence (first match wins):

| Precedence | Condition | Target |
|---|---|---|
| 1 | Role is `root-ca` | `ml-dsa-87` |
| 2 | Role is `intermediate-ca` | `ml-dsa-65` |
| 3 | Non-CA, validity span ≥ **10 years**, and usage is `signature` | `slh-dsa-256s` |
| 4 | Everything else (leaf / TLS endpoint, or shorter-lived / key-establishment) | `hybrid` |

Root CAs get ML-DSA-87, the highest NIST category, because they live longest (typically 20+ years) and losing one compromises everything under it. The extra ~1.3 KB per signature is cheap insurance against future cryptanalysis of module lattices. Intermediates are shorter-lived and rotated more often, so they stay on ML-DSA-65.

Each controllable asset gets the command that re-issues its role: `ca` for a root, `intermediate` for an intermediate (signed by its existing root; `ca` would mint a new root instead), and `server` for a leaf (signed by whichever CA issued it).

Full command reference (flags, exit codes, examples): [docs/remediate.md](docs/remediate.md).
