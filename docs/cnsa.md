# NSA's CNSA Suites and Certifactory

In December 2026 NSA published *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956). It asks owners of US national security systems (NSS) to stop leaving non-post-quantum defaults in place, and lists the algorithms to use: **CNSA 2.0**, the post-quantum suite, and **CNSA 1.0**, the classical suite it accepts in the meantime.

The advisory binds only those systems. Certifactory follows its algorithm choices because they are a sound, published baseline for anyone, and compares what it finds with them. That comparison is Certifactory's own. NSA has not reviewed or endorsed Certifactory, its algorithm code has no FIPS 140 validation, and a rating is not evidence of compliance.

## The suites

| Purpose | CNSA 2.0 | CNSA 1.0 (interim) |
|---|---|---|
| Signatures and certificates | ML-DSA-87 | ECDSA with P-384, RSA of 3072 bits or more |
| Signing software and firmware | ML-DSA-87, or LMS / XMSS | as above |
| Key exchange | ML-KEM-1024 | ECDH with P-384, DH or RSA of 3072 bits or more |
| Encryption | AES-256 | AES-256 |
| Hashing | SHA-384 or SHA-512 | SHA-384 |
| TLS | 1.3 | 1.3, or 1.2 where 1.3 isn't possible |

## What Certifactory issues

| `--algorithm` | Suite | Why |
|---|---|---|
| `ml-dsa-87` | CNSA 2.0 | The only general-purpose signature in it. |
| `hybrid` (default for a root) | CNSA 1.0 | RSA-4096 with SHA-384, plus an ML-DSA-87 signature. Rated by the RSA half, which is the one an ordinary client checks. |
| `rsa-4096`, `ecdsa-p384` | CNSA 1.0 | Classical, with SHA-384. Not quantum-safe. |
| `ml-dsa-65`, `slh-dsa-256s` | Neither | Quantum-safe NIST standards, but not in the suite. |

**For CNSA 2.0 throughout, pass `--algorithm ml-dsa-87` when you create the root.** Certificates issued from it default to ML-DSA-87 too:

```bash
certifactory ca "Example Root CA" - ./pki --algorithm ml-dsa-87
certifactory intermediate "Example Issuing CA" - "./pki/Example Root CA.pfx" - ./pki
certifactory server www.example.com - 10.0.0.10 "./pki/Example Issuing CA.pfx" - ./pki
```

The default root is hybrid because many clients can't use ML-DSA certificates yet. They see ordinary RSA, and clients that know the alternative-signature extensions can check ML-DSA-87 as well.

ML-DSA keys can't decrypt, so an ML-DSA S/MIME certificate signs mail but can't receive encrypted mail. Certifactory doesn't issue ML-KEM certificates.

PFX files use AES-256 encryption, with SHA-384 for deriving the key and checking the password. (A few passwords with an emoji are checked with SHA-256 instead, because .NET rejects them with SHA-384.)

Certifactory doesn't make post-quantum SSH or GPG keys, because support for them in common tools and services is still limited. `ssh --type rsa` (4096-bit) and `--type ecdsa-p384` are in CNSA 1.0. Ed25519 is in neither suite. GPG keys are RSA-4096 with SHA-384 signatures.

## Checking what you have

`scan` and `tls-scan` rate every certificate and TLS endpoint, and `--summary` counts them. `risk` shows the counts, lists in its Markdown report what falls outside the suites and why, and can fail a build:

```bash
certifactory scan ./certs | certifactory risk --require-cnsa 2.0
```

The exit code is `2` if any asset falls short, or if there was nothing to check. `--require-cnsa 1.0` accepts either suite.

| Rating | Meaning |
|---|---|
| `cnsa-2.0` | Everything seen is in CNSA 2.0. |
| `cnsa-1.0` | Everything seen is in one of the suites, and at least one part is classical. |
| `not-listed` | At least one part is in neither suite. It can still be quantum-safe, like ML-DSA-65. |
| `unknown` | The CBOM doesn't say enough, for example an RSA key without a size, or an endpoint whose certificate couldn't be read. It doesn't pass `--require-cnsa`. |

The weakest part decides. In the CBOM the rating is the property `certifactory:cnsa`, with one `certifactory:cnsa:reason` for each part that keeps it from a higher one. A CBOM from another tool is rated by `risk` as it is read.

**The rating is not a risk score.** `X25519MLKEM768` protects recorded traffic from a quantum computer, so `risk` scores it 0, yet both its parts are outside the suites. Fix what `risk` puts first, then use the rating if you need these particular algorithms.

What the rating covers:

- **Certificates:** the signature, its hash, and the subject's key and size or curve. The CA's own certificate is rated separately.
- **TLS endpoints:** version, cipher suite and key-exchange group. `tls-scan` reports what the server chose from what was offered, not everything it would accept. If the CBOM comes from a tool that lists every accepted cipher suite, the weakest one counts. The signature the server makes during the handshake isn't rated, because `tls-scan` doesn't record it.
- P-521 counts as CNSA 1.0: the advisory's first action names it next to P-384, although its table lists only P-384.
- LMS and XMSS count only on code-signing certificates.

## Where Certifactory goes further

- **A new root is post-quantum unless you ask otherwise,** and a note tells you when an issuing CA is too weak to make a certificate quantum-safe.
- **`tls-scan` asks each endpoint about ML-KEM directly** instead of reporting only what one client happened to negotiate. If the server picks anything but ML-KEM-1024 on its own, it asks again for that. It also finds servers that offer only ML-KEM without a classical partner, or only TLS 1.0 and 1.1.
- **`remediate` turns findings into commands** that lead to ML-DSA-87, or to hybrid under a hybrid CA.
- **PFX passwords are much harder to guess offline:** 100,000 rounds of SHA-384, where earlier versions used 1,024 rounds of SHA-1 for the password check.
- **More than NSA's list:** the CBOM names the [mathematical problem](../README.md#algorithm-families) each algorithm rests on. ML-DSA and ML-KEM both rest on module lattices; `slh-dsa-256s` doesn't, which is why it stays available for an offline root.

## Files from earlier versions

- Existing PFX files still open, and existing CAs still issue. A hybrid CA made earlier signs with the keys it has, RSA-4096 and ML-DSA-65. Create a new root to move to ML-DSA-87.
- .NET on Windows couldn't open hybrid PFX files made by earlier versions. New ones open; reissue the old ones if you need that.

## Sources

- NSA, *Immediate Actions to Push Toward Post-Quantum*, PP-26-4956, December 2026
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST SP 800-208 (LMS and XMSS)
