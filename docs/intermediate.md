# Generate Intermediate CA Certificate

## Usage

```
certifactory intermediate <certificateName> <certificatePassword> <rootCA> <rootCAPassword> <exportDirectory> [--algorithm <name>]
```

## Parameters

| Parameter | Description |
|---|---|
| `certificateName` | The common name for the intermediate (issuing) CA, i.e. `"Soverance Issuing CA"`. |
| `certificatePassword` | The password used to secure the resulting PFX certificate bundle. |
| `rootCA` | The path of the root CA PFX (from `certifactory ca`) that will sign this intermediate. |
| `rootCAPassword` | The password for the root CA PFX. |
| `exportDirectory` | The file path to a directory where the resulting PFX file will be exported. The directory will be created if it does not exist. |
| `--algorithm` | (Optional) Algorithm for the intermediate's own key: `rsa-4096` (default), `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-256s`, or `hybrid`. The root's algorithm is auto-detected from its PFX and signs the intermediate. |

## Details

Creates an intermediate (issuing) CA signed by an existing root, so the root can stay offline while day-to-day issuance happens from the intermediate. Pass the intermediate's PFX to `server`, `smime` or `codesign` in place of the root.

Certifactory builds **two-tier** hierarchies: root → intermediate → leaf certificates.

- **Path length 0.** The intermediate carries `basicConstraints: CA:TRUE, pathlen:0` (critical), so it can issue end-entity certificates but not further CAs. Asking an intermediate to sign another intermediate is refused.
- **Issuer checks.** The issuing PFX must be a CA certificate; a leaf PFX is refused.
- **Validity.** 10 years, never past the root's own expiry. More generally, no certificate Certifactory issues outlives its issuer.
- **Extensions.** Key usage `keyCertSign` + `cRLSign` (critical), subject and authority key identifiers, and the same extended-key-usage set as a Certifactory root. Windows treats a CA's EKUs as a limit on everything beneath it, so that set covers every EKU a Certifactory leaf can carry, including Microsoft Individual Code Signing for `codesign --authenticode`.
- **Hybrid.** A `hybrid` intermediate must be signed by a `hybrid` root (both keys sign), and leaves under it may be `hybrid` too.
- **Mixed algorithms are fine.** e.g. an `ml-dsa-87` root signing an `ml-dsa-65` intermediate. When the intermediate later issues leaves, it signs with its own key's algorithm.

### Chain bundling

A TLS server must send its intermediate along with its own certificate; clients trust only the root. So when `server`, `smime` or `codesign` issue from an intermediate, the leaf's PFX also contains the **intermediate's certificate** after the leaf's. Self-signed roots are never bundled; installing a root is the relying party's trust decision. Leaves issued directly from a root are unchanged and contain only the leaf.

The intermediate's own PFX contains only the intermediate (its issuer is the root).

For Linux servers, [`export`](export.md) writes `<name>.fullchain.pem` (leaf + intermediate, in order) from a leaf's PFX — point nginx's `ssl_certificate` at it.

## Examples

A post-quantum two-tier hierarchy, matching what `remediate` recommends (root on ML-DSA-87, intermediate on ML-DSA-65):

```
certifactory ca "Soverance Root" RootPass /secure/ca --algorithm ml-dsa-87
certifactory intermediate "Soverance Issuing CA" IssuingPass "/secure/ca/Soverance Root.pfx" RootPass /etc/certs --algorithm ml-dsa-65
certifactory server web.example.com WebPass 10.0.0.7 "/etc/certs/Soverance Issuing CA.pfx" IssuingPass /etc/certs --algorithm ml-dsa-65
```

A hybrid hierarchy for mixed classical / PQ-aware clients:

```
certifactory ca "Hybrid Root" RootPass /secure/ca --algorithm hybrid
certifactory intermediate "Hybrid Issuing CA" IssuingPass "/secure/ca/Hybrid Root.pfx" RootPass /etc/certs --algorithm hybrid
```

On Windows, install the intermediate in the **Intermediate Certification Authorities** certificate store (the root goes in **Trusted Root Certification Authorities**).
