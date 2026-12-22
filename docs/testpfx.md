# Test PFX Password

## Usage

```
certifactory testpfx <certificatePfx> <certificatePassword>
```

## Parameters

| Parameter | Description |
|---|---|
| `certificatePfx` | The absolute path to a password-protected PFX certificate bundle. |
| `certificatePassword` | The password you wish to test against the PFX file. Accepts `-` (prompt), `file:PATH` and `env:NAME`; see [Passwords](../README.md#passwords). |

## Details

Attempts to open the specified PFX file with the given password.

If the password is correct, certificate details will be displayed:
- Subject
- Thumbprint
- Issuer
- Not Before (validity start date)
- Not After (validity end date)

If the password is incorrect or the PFX file is invalid, an error message will be displayed instead.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | The password is correct. |
| `1` | The password is incorrect, or the PFX file is missing or invalid. |
