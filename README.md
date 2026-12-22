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

- **Post-quantum certificates:** ML-DSA-87 and ML-DSA-65 (FIPS 204, the standardized form of CRYSTALS-Dilithium) and SLH-DSA-SHA2-256s (FIPS 205, the standardized form of SPHINCS+).
- **Hybrid certificates:** RSA-4096 + ML-DSA-87 dual-signature certificates built with the ITU-T X.509 alternative-signature extensions, sometimes called "Catalyst" certificates. Legacy clients validate the RSA signature and ignore the rest; PQ-aware clients can validate both.
- **A complete private PKI:** root CA → intermediate (issuing) CA → TLS server, S/MIME and code-signing certificates, including Authenticode. Leaf bundles carry their intermediate, so servers can present the full chain.
- **Cryptographic inventory (CBOM):** `scan` covers files, keystores and OS certificate stores. `tls-scan` covers live TLS endpoints and detects post-quantum key exchange (ML-KEM, on its own or in a hybrid such as X25519MLKEM768). Every algorithm is classified as quantum-vulnerable, hybrid or quantum-safe, and tagged with the hardness assumption it relies on.
- **Risk scoring and remediation:** an A–F grade per asset and for the whole inventory, weighted toward harvest-now-decrypt-later exposure, with an optional Mosca time horizon and a CI gate. `remediate` turns the findings into reissue commands.
- **Compared with NSA's CNSA suites:** every certificate and endpoint is rated against CNSA 2.0 and 1.0, the algorithm lists in NSA's December 2026 post-quantum advisory. See [docs/cnsa.md](docs/cnsa.md).

## Quickstart

```bash
# A post-quantum PKI: ML-DSA-87 root -> issuing CA -> TLS server certificate (each follows its CA)
certifactory ca "Example Root CA" RootPass ./pki --algorithm ml-dsa-87
certifactory intermediate "Example Issuing CA" IssuingPass "./pki/Example Root CA.pfx" RootPass ./pki
certifactory server www.example.com ServerPass 10.0.0.10 "./pki/Example Issuing CA.pfx" IssuingPass ./pki

# The default: a hybrid RSA-4096 + ML-DSA-87 root CA that legacy clients still accept
certifactory ca "Hybrid Root CA" RootPass ./pki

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
- **Standards-based output.** CBOMs are CycloneDX 1.6 (ECMA-424), validated against the official schema in the test suite. PFX bundles are encrypted with AES-256 (PBES2). PEM keys use PKCS#1 (RSA) and PKCS#8 (everything else).
- **Open source** under the MIT license.

## Common questions

**How do I generate an ML-DSA certificate?**
`certifactory ca "My Root CA" <password> ./out --algorithm ml-dsa-87` creates an ML-DSA root CA. Certificates you issue from it with `intermediate`, `server`, `smime` or `codesign` are ML-DSA-87 too, unless `--algorithm` says otherwise.

**How do I create a hybrid RSA + ML-DSA certificate?**
Run `ca` without `--algorithm`, or with `--algorithm hybrid`. Certificates issued from a hybrid CA are hybrid by default and carry both an RSA and an ML-DSA signature. Hybrid certificates require a hybrid issuer.

**Are these the same as IETF composite signatures?**
No. Certifactory's hybrid certificates use the ITU-T X.509 (10/2019) alternative-signature extensions: `subjectAltPublicKeyInfo` (2.5.29.72), `altSignatureAlgorithm` (2.5.29.73) and `altSignatureValue` (2.5.29.74). The classical signature stays in the standard fields, and the post-quantum signature rides in non-critical extensions. IETF composite signatures instead combine both keys and signatures into a single composite algorithm, and Certifactory does not produce them.

**Does Certifactory follow NSA's CNSA 2.0?**
`--algorithm ml-dsa-87` uses its signature algorithm at every level. The default, `hybrid`, pairs ML-DSA-87 with classical RSA for clients that aren't ready. `certifactory scan ./certs | certifactory risk --require-cnsa 2.0` fails if anything falls short. This compares algorithms; it isn't an NSA approval or a compliance statement. Details: [docs/cnsa.md](docs/cnsa.md).

**How do I generate a CBOM (cryptographic bill of materials)?**
`certifactory scan <paths> --output cbom.json` for certificate files and keystores (add `--system-stores` for the OS certificate stores), or `certifactory tls-scan host:443 --output cbom.json` for live endpoints. The output is a CycloneDX 1.6 CBOM.

**How do I assess post-quantum readiness?**
`certifactory scan --system-stores | certifactory risk --report pqc-risk.md` writes a shareable Markdown risk report with an A–F grade. `certifactory scan --system-stores | certifactory remediate` lists what to fix first and how.

**Does Certifactory support ML-KEM?**
Certifactory detects ML-KEM in TLS key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and pure `MLKEM768` / `MLKEM1024`). The certificates it generates use signature algorithms (ML-DSA, SLH-DSA), because certificate signatures are where post-quantum algorithms apply in X.509 PKI.

**Can OpenSSL read Certifactory's certificates and keys?**
Yes. OpenSSL 3.5+ verifies ML-DSA and SLH-DSA certificate chains and reads the exported PKCS#8 keys. Certifactory PFX bundles use PBES2 / AES-256, so OpenSSL 3 opens them without `-legacy`.

## Output formats

- **PFX:** every generated certificate is written as a password-protected PFX bundle, ready to import into Windows certificate stores. Both the private key and the certificates inside are encrypted with PBES2 / AES-256-CBC (PBKDF2-HMAC-SHA384, 100,000 rounds), and the password check uses SHA-384 with as many rounds; the legacy RC2 / 3DES PKCS#12 schemes are not used.
- **PEM:** `export` converts a PFX into PEM files for Linux: the certificate, a full chain for nginx-style `ssl_certificate`, and the private key (for hybrid certificates, also the ML-DSA alt key).
- **CBOM:** `scan` and `tls-scan` emit CycloneDX 1.6 JSON to standard output or `--output`.

All commands that accept an `exportDirectory` parameter create the directory if it does not exist.

## Passwords

A password typed on the command line ends up in shell history and is visible in process listings. Every password argument therefore also accepts:

| Value | Meaning |
|---|---|
| `-` | Ask for it without echoing (twice for a new password). If input is piped, read one line of standard input (UTF-8) per password, in argument order. |
| `file:PATH` | Read it from a file. Only the line ending at the end is ignored. |
| `env:NAME` | Read it from an environment variable. |
| `pass:TEXT` | Use `TEXT` as it is, for a password that is `-` or starts with one of these prefixes. |

Anything else is taken as the password itself. New files must have a non-empty password.

```bash
certifactory server web.example.com - 10.0.0.7 ./pki/root.pfx file:/run/secrets/root-pw ./pki
```

## Algorithm options

The `ca`, `intermediate`, `server`, `smime`, and `codesign` commands accept an `--algorithm` flag that selects the signing algorithm for the generated certificate:

| Value | Description | When to use |
|---|---|---|
| `hybrid` | RSA-4096 primary (SHA-384) + ML-DSA-87 alternative signature (ITU-T X.509 alt-signature extensions, a.k.a. "Catalyst") | Production deployments — legacy clients see classical RSA, PQ-aware clients can validate the alt chain |
| `ml-dsa-87` | FIPS 204 ML-DSA-87 (formerly CRYSTALS-Dilithium; lattice-based, NIST category 5 — the highest) | Deployments where you control all clients and want pure PQC. The only general-purpose signature in NSA's CNSA 2.0 |
| `ml-dsa-65` | FIPS 204 ML-DSA-65 (lattice-based, NIST category 3) | As above where ~1.3 KB less per signature matters (3,309 vs 4,627 bytes) and CNSA 2.0 doesn't |
| `slh-dsa-256s` | FIPS 205 SLH-DSA-SHA2-256s (formerly SPHINCS+; hash-based) | Long-lived offline root CAs where signature size (29,792 bytes on every cert it signs) doesn't matter and conservative, lattice-free security assumptions are paramount |
| `rsa-4096` | Classical RSA-4096 with SHA-384 | Clients that can't handle anything else. Not quantum-safe |
| `ecdsa-p384` | Classical ECDSA on P-384 with SHA-384 | As `rsa-4096`, with much smaller keys and signatures. Not quantum-safe |

**Without `--algorithm`,** `ca` creates a `hybrid` root, and the other commands use what suits the issuing CA:

| Issuing CA | Default |
|---|---|
| `hybrid` | `hybrid` |
| `ml-dsa-87`, `ml-dsa-65`, `slh-dsa-256s` | `ml-dsa-87` |
| `rsa-4096` | `rsa-4096`, with a note that a classical CA can't issue a quantum-safe certificate |
| `ecdsa-p384` | `ecdsa-p384`, with the same note |

The command prints the algorithm it used. Earlier versions always defaulted to `rsa-4096`; scripts that depend on it should pass `--algorithm rsa-4096`.

**Hybrid certificates** use non-critical X.509 extensions (`subjectAltPublicKeyInfo` 2.5.29.72, `altSignatureAlgorithm` 2.5.29.73, `altSignatureValue` 2.5.29.74) to embed a second signature alongside the classical one. Verifiers that don't understand these extensions ignore them and validate the cert as a normal RSA chain. Verifiers that do understand them can additionally validate the post-quantum alt chain.

When issuing a certificate from a CA (`intermediate`, `server`, `smime`, `codesign`), the new certificate's own key algorithm is determined by `--algorithm` (or the default above). The CA's algorithm is auto-detected from the loaded CA PFX's key, and the CA signs with it. Pass a hybrid CA and the certificate will be signed with hybrid two-pass TBS construction. Algorithms may differ between tiers, e.g. an `ml-dsa-87` root signing an `ml-dsa-65` intermediate.

## Commands

<details>
<summary><strong>ca</strong> — Generate Root CA Certificate</summary>

```
certifactory ca <certificateName> <certificatePassword> <exportDirectory> [--algorithm <name>] [--force]
```

| Parameter | Description |
|---|---|
| `certificateName` | The certificate name for the root CA, i.e. `"encryption.soverance.com"`. |
| `certificatePassword` | The password used to secure the resulting PFX bundle. |
| `exportDirectory` | The directory where the resulting PFX file will be exported. |
| `--algorithm` | (Optional) Signing algorithm: `hybrid` (default), `ml-dsa-87`, `ml-dsa-65`, `slh-dsa-256s`, `rsa-4096`, `ecdsa-p384`. See [Algorithm options](#algorithm-options). |
| `--force` | (Optional) Overwrite an existing PFX of the same name. Without it, an existing file is an error. |

On Windows, install in the **Trusted Root Certification Authority** certificate store.

[Full documentation](docs/ca.md)

</details>

<details>
<summary><strong>intermediate</strong> — Generate Intermediate CA Certificate</summary>

```
certifactory intermediate <certificateName> <certificatePassword> <rootCA> <rootCAPassword> <exportDirectory> [--algorithm <name>] [--force]
```

| Parameter | Description |
|---|---|
| `certificateName` | The common name for the intermediate (issuing) CA, i.e. `"Soverance Issuing CA"`. |
| `certificatePassword` | The password used to secure the resulting PFX bundle. |
| `rootCA` | The path of the root CA PFX that will sign this intermediate. |
| `rootCAPassword` | The password for the root CA PFX. |
| `exportDirectory` | The directory where the resulting PFX file will be exported. |
| `--algorithm` | (Optional) Algorithm for the intermediate's own key: `hybrid`, `ml-dsa-87`, `ml-dsa-65`, `slh-dsa-256s`, `rsa-4096`, `ecdsa-p384`. Default: whatever suits the issuing CA; see [Algorithm options](#algorithm-options). |
| `--force` | (Optional) Overwrite an existing PFX of the same name. Without it, an existing file is an error. |

Two-tier only: the intermediate gets path length 0, so it issues `server` / `smime` / `codesign` certificates but not further CAs. It's valid for 10 years, never past its root. Leaves issued from an intermediate carry its certificate in their PFX, so servers can present the full chain.

On Windows, install in the **Intermediate Certification Authorities** certificate store.

[Full documentation](docs/intermediate.md)

</details>

<details>
<summary><strong>server</strong> — Generate Server Certificate</summary>

```
certifactory server <certificateName> <certificatePassword> <serverIP> <rootCA> <rootCAPassword> <exportDirectory> [--algorithm <name>] [--san <name>]... [--force]
```

| Parameter | Description |
|---|---|
| `certificateName` | The certificate name for the server application, i.e. `"soverance.com"`. |
| `certificatePassword` | The password used to secure the resulting PFX bundle. |
| `serverIP` | The IP address of the server where this certificate will be installed. Pass `""` for none. |
| `rootCA` | The absolute path of the issuing CA PFX that will sign this certificate: a root from `ca`, or an intermediate from `intermediate` (whose certificate is then bundled into this PFX). |
| `rootCAPassword` | The password used to secure the Root CA PFX file. |
| `exportDirectory` | The directory where the resulting PFX file will be exported. |
| `--algorithm` | (Optional) Algorithm for the certificate's own key: `hybrid`, `ml-dsa-87`, `ml-dsa-65`, `slh-dsa-256s`, `rsa-4096`, `ecdsa-p384`. Default: whatever suits the issuing CA. See [Algorithm options](#algorithm-options). |
| `--san` | (Optional, repeatable) An extra DNS name (wildcards allowed) or IP address the certificate is valid for. |
| `--force` | (Optional) Overwrite an existing PFX of the same name. Without it, an existing file is an error. |

[Full documentation](docs/server.md)

</details>

<details>
<summary><strong>smime</strong> — Generate S/MIME Certificate</summary>

```
certifactory smime <certificateName> <certificatePassword> <userEmail> <rootCA> <rootCAPassword> <exportDirectory> [--algorithm <name>] [--org <name>] [--force]
```

| Parameter | Description |
|---|---|
| `certificateName` | The certificate name, i.e. `"scott@soverance.com"`. |
| `certificatePassword` | The password used to secure the resulting PFX bundle. |
| `userEmail` | The email address of the user account. |
| `rootCA` | The absolute path of the issuing CA PFX that will sign this certificate: a root from `ca`, or an intermediate from `intermediate` (whose certificate is then bundled into this PFX). |
| `rootCAPassword` | The password used to secure the Root CA PFX file. |
| `exportDirectory` | The directory where the resulting PFX file will be exported. |
| `--algorithm` | (Optional) Algorithm for the certificate's own key: `hybrid`, `ml-dsa-87`, `ml-dsa-65`, `slh-dsa-256s`, `rsa-4096`, `ecdsa-p384`. Default: whatever suits the issuing CA. See [Algorithm options](#algorithm-options). |
| `--org` | (Optional) Organization (`O=`) to add to the subject. When omitted, the subject is the certificate name only. |
| `--force` | (Optional) Overwrite an existing PFX of the same name. Without it, an existing file is an error. |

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
certifactory export <certificatePfx> <certificatePassword> <exportDirectory> [--force]
```

| Parameter | Description |
|---|---|
| `certificatePfx` | The absolute path to a password-protected PFX certificate bundle. |
| `certificatePassword` | The password used to secure the PFX certificate bundle. |
| `exportDirectory` | The directory where the resulting PEM files will be exported. |
| `--force` | (Optional) Overwrite existing files. Without it, if any output file exists, nothing is written. |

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
| `paths...` | (Optional) One or more files or directories to scan. Recognizes `.pem`, `.crt`, `.cer`, `.der`, `.p7b`, `.p7c`, `.pfx`, `.p12`; directories are walked recursively, and unreadable ones are skipped with a warning. Required unless `--system-stores` is given. |
| `--output` | (Optional) Write the CBOM JSON to this file instead of standard output. |
| `--pfx-password-file` | (Optional) Path to a file holding the password for encrypted PFX/P12 keystores. Without it, encrypted keystores are skipped with a warning (never a prompt). |
| `--system-stores` | (Optional) Also scan OS certificate stores — the Windows certificate stores (CurrentUser + LocalMachine: Personal, Trusted Root, Intermediate, Trusted People) or, on non-Windows systems, the well-known PEM directories. |
| `--summary` | (Optional) Print a post-quantum readiness summary table to stderr (stdout stays pure CBOM JSON), including how many certificates depend on each [algorithm family](#algorithm-families). |

Exit codes: `0` success (warnings included), `1` nothing to scan, or no certificate found because inputs were missing or unreadable.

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
| `targets...` | (Optional) TLS endpoints as `host:port` pairs (e.g., `example.com:443`, `api.example.com:8443`). Required unless `--targets-file` is given. |
| `--targets-file` | (Optional) Path to a file with one `host:port` target per line. Empty lines and lines starting with `#` (comments) are ignored. |
| `--output` | (Optional) Write the CBOM JSON to this file instead of standard output. |
| `--summary` | (Optional) Print a post-quantum readiness summary table to stderr (stdout stays pure CBOM JSON), including how many certificates and endpoints depend on each [algorithm family](#algorithm-families). |
| `--timeout` | (Optional) Time limit in seconds for each connection attempt, TCP connect and TLS handshake together (default 10). A target gets up to four attempts. |
| `--concurrency` | (Optional) Maximum number of targets probed at the same time (default 8). |
| `--connect-to` | (Optional, repeatable) `HOST:PORT:CONNECT_HOST:CONNECT_PORT`, as in curl: dial a different address for matching targets while still sending `HOST` as SNI. Use it to scan an origin server behind a CDN, e.g. through an ssh port-forward. Redirected endpoints get their own CBOM identity (`…@CONNECT_HOST:CONNECT_PORT`). |

Exit codes: `0` at least one target scanned (failures are warnings), `1` no targets given or none could be scanned.

[Full documentation](docs/tls-scan.md)

</details>

<details>
<summary><strong>risk</strong> — Score a CBOM for Post-Quantum Risk</summary>

```
certifactory risk [--input <cbom.json>] [--format table|json] [--report <path.md>] [--top <N>] [--quantum-year <YYYY>] [--data-shelf-life <years>] [--migration-time <years>] [--fail-over <score>] [--require-cnsa 1.0|2.0]
```

Consumes a CycloneDX 1.6 CBOM (from `scan`, `tls-scan`, or any other CycloneDX-1.6-conformant source) and produces a prioritized post-quantum risk assessment: a 0–100 score per certificate/TLS endpoint that rolls up into an A–F inventory grade. Reads stdin by default, so `certifactory scan ./certs | certifactory risk` works out of the box.

| Parameter | Description |
|---|---|
| `--input` | (Optional) Read the CBOM from this file instead of stdin. |
| `--format` | (Optional) Console output: `table` (default) or `json`. |
| `--report` | (Optional) Also write a shareable Markdown risk report to this path. |
| `--top` | (Optional) Limit the prioritized asset list to the N highest-risk assets. At least 1. Default: 20. |
| `--quantum-year`, `--data-shelf-life`, `--migration-time` | (Optional) Mosca time-horizon override for the validity factor. See [Post-quantum risk scoring](#post-quantum-risk-scoring). |
| `--fail-over` | (Optional) CI gate: exit code 2 if the inventory score exceeds this value. |
| `--require-cnsa` | (Optional) CI gate: exit code 2 if any asset falls short of NSA's CNSA `1.0` or `2.0` suite, or if there is nothing to check. See [docs/cnsa.md](docs/cnsa.md). |

Exit codes: `0` success, `1` no usable CBOM input or an invalid option, `2` a `--fail-over` or `--require-cnsa` gate failed.

See [Post-quantum risk scoring](#post-quantum-risk-scoring) below for the complete scoring ruleset.

[Full documentation](docs/risk.md)

</details>

<details>
<summary><strong>ssh</strong> — Generate SSH Keypair</summary>

```
certifactory ssh <keyName> <comment> <exportDirectory> [--type rsa|ecdsa-p384|ed25519] [--force]
```

| Parameter | Description |
|---|---|
| `keyName` | The name for the output key files (`keyName` and `keyName.pub`). |
| `comment` | A comment embedded in the public key, typically `user@hostname`. |
| `exportDirectory` | The directory where the resulting key files will be exported. |
| `--type` | (Optional) `rsa` (4096-bit, default), `ecdsa-p384` or `ed25519`. |
| `--force` | (Optional) Overwrite existing key files instead of stopping. |

Generates an SSH keypair without a passphrase. RSA private keys are PKCS#1 PEM, the others OpenSSH format; public keys are always OpenSSH format. On Linux and macOS the private key is created readable by its owner only.

[Full documentation](docs/ssh.md)

</details>

<details>
<summary><strong>gpg</strong> — Generate GPG Keypair</summary>

```
certifactory gpg <keyName> <userName> <email> <passphrase> <exportDirectory> [--no-git-config] [--force]
```

| Parameter | Description |
|---|---|
| `keyName` | The name for the output key files (`keyName.gpg.pub` and `keyName.gpg.sec`). |
| `userName` | The real name for the GPG User ID. Should match your GitHub display name. |
| `email` | The email for the GPG User ID. Must match your GitHub account email. |
| `passphrase` | The passphrase used to protect the private key. Use `-` to be prompted, `file:PATH` or `env:NAME` to keep it off the command line. |
| `exportDirectory` | The directory where the resulting key files will be exported. |
| `--no-git-config` | (Optional) Leave the global git configuration alone and print the commit-signing commands instead. |
| `--force` | (Optional) Overwrite existing key files instead of stopping. |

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
| `hash-based` | SLH-DSA, LMS / HSS, XMSS / XMSS^MT |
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
| Vulnerable (RSA / ECDSA / DH, and any TLS version before 1.3) | 1.00 |
| Unknown / unclassified | 0.85 |
| Hybrid certificate (transitional) | 0.35 |
| Hybrid key exchange on a TLS endpoint (e.g. X25519MLKEM768) | 0.00 |
| Quantum-safe (ML-DSA / SLH-DSA / ML-KEM) | 0.00 |

A quantum-safe asset always scores **0** — the gate zeroes out anything already migrated, no matter how exposed it would otherwise be.

**Why hybrid key exchange scores 0 but a hybrid certificate doesn't:** to decrypt recorded traffic from a hybrid key exchange, an attacker must break *both* the classical group and ML-KEM, so it is at least as strong against harvest-now-decrypt-later as pure ML-KEM, which already scores 0. Its readiness is still reported as hybrid, with the driver "hybrid key exchange (ML-KEM protects recorded traffic)", and `remediate` lists it as already hybrid. A hybrid *certificate* keeps 0.35 because a verifier may check only its classical signature, so its post-quantum half can be bypassed. For a **certificate** (which references both a signature algorithm and a subject-key algorithm), readiness is the **worst** (most vulnerable) of the two — pessimistic, matching the `scan`/`tls-scan` classification. So an RSA key issued by an ML-DSA CA is vulnerable, not hybrid: only a certificate that carries its own post-quantum alternative signature or key is hybrid.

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
| 1 | Issued under a hybrid CA (any hybrid CA above it in the CBOM) | `hybrid` |
| 2 | Everything else, roots included | `ml-dsa-87` |

ML-DSA-87 has the highest NIST category and is the only general-purpose signature in NSA's CNSA 2.0 suite; it costs ~1.3 KB more per signature than ML-DSA-65. Certificates that are already quantum-safe with another algorithm count as safe, and a note says how many are outside the CNSA suites.

Each controllable asset gets the command that re-issues its role: `ca` for a root, `intermediate` for an intermediate (signed by its root; `ca` would mint a new root instead), and for a leaf the command for its purpose, `server`, `smime` or `codesign` (`server` when the CBOM doesn't record one).

Reissue CAs first, then issue the certificates beneath them from the new CA: a certificate is only as strong as the CA that signs it. Some clients can't use ML-DSA certificates yet. For those, create a hybrid root (`ca --algorithm hybrid`) and issue hybrid certificates from it.

Full command reference (flags, exit codes, examples): [docs/remediate.md](docs/remediate.md).
