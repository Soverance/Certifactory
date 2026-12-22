# Generate SSH Keypair

## Usage

```
certifactory ssh <keyName> <comment> <exportDirectory> [--type rsa|ecdsa-p384|ed25519] [--force]
```

## Parameters

| Parameter | Description |
|---|---|
| `keyName` | The name used for the output key files. The private key will be saved as `keyName` (no extension) and the public key as `keyName.pub`. |
| `comment` | A comment embedded in the public key, typically in `user@hostname` format. |
| `exportDirectory` | The file path to a directory where the resulting key files will be exported. The directory will be created if it does not exist. |
| `--type` | (Optional) `rsa` (4096-bit, default), `ecdsa-p384` or `ed25519`. |
| `--force` | (Optional) Overwrite existing key files. Without it, the command stops if either file already exists. |

## Details

Generates an SSH keypair without a passphrase. The public key is always in OpenSSH format.

| Type | Private key format | Public key |
|---|---|---|
| `rsa` | PKCS#1 PEM | `ssh-rsa`, 4096-bit |
| `ecdsa-p384` | OpenSSH | `ecdsa-sha2-nistp384` |
| `ed25519` | OpenSSH | `ssh-ed25519` |

All three work with all major Linux distributions and services like GitHub. None is post-quantum. `rsa` and `ecdsa-p384` are in NSA's interim CNSA 1.0 suite; `ed25519` is not (see [cnsa.md](cnsa.md)).

This is about the key that identifies you. The connection's key exchange is separate, and current OpenSSH already makes that post-quantum by default.

Characters that are not allowed in file names are replaced with `_` in the output file names.

## Post-Generation

On Linux and macOS the private key is created readable by its owner only, which OpenSSH requires. If you generate it on Windows and copy it to one of those systems, set the permissions there:

```
chmod 600 <keyName>
```
