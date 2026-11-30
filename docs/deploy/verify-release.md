# Verify a release offline

The `provenance` job in [`.depot/workflows/ci.yml`](../../.depot/workflows/ci.yml) builds `enki-server` twice from the locked tree, requires the two binaries to be byte-identical, and writes `enki-server.sha256`. It then attests SLSA build provenance, writes an SPDX SBOM, and attests that SBOM with keyless cosign. On a tag named `v*` it uploads those files as the `enki-server-release` artifact.

The job refuses to run when `COSIGN_KEY` or `COSIGN_PASSWORD` is set. It has no signing key. Provenance and the SBOM attestation are keyless Sigstore statements from GitHub Actions OIDC. They are not an agent trust root. The agent does not treat them as a TUF update. TUF keys stay with the holders in [the key ceremony](../security/key-ceremony-runbook.md).

User-facing product strings are not in this file. They come from [`proto/src/brand.rs`](../../proto/src/brand.rs).

Carry the artifact set to the air-gapped host. Verification on that host does not dial Rekor, Fulcio, or GitHub. Do the connected download on a different machine, then move the files.

## Files

| File | What it is |
| --- | --- |
| `enki-server` | The release binary. The workflow path is `target/release/enki-server`. |
| `enki-server.sha256` | `sha256sum` line: hex digest, two spaces, the name `enki-server`. |
| `sbom.spdx.json` | SPDX JSON SBOM of the source tree. |
| `enki-server.pem` | Fulcio certificate for the keyless SBOM attestation. |
| `enki-server.att` | Cosign attestation signature over the binary, with the SBOM as the predicate. |
| SLSA bundle | Sigstore bundle from `actions/attest-build-provenance` (`steps.slsa.outputs.bundle-path`). Predicate type `https://slsa.dev/provenance/v1`. |

Depot CI on this Origin repository runs [`.depot/workflows/ci.yml`](../../.depot/workflows/ci.yml). It does not mint a GitHub Actions OIDC certificate. The SHA-256 check below always applies. The certificate identity commands apply only when `enki-server.pem` was issued by `https://token.actions.githubusercontent.com` for this workflow URL:

The GitHub Actions workflow identity, when that issuer is present, is the `ci.yml` workflow on the tag:

```text
https://github.com/OWNER/REPO/.github/workflows/ci.yml@refs/tags/vX.Y.Z
```

Replace `OWNER/REPO` and the tag with the repository and tag that produced the artifact. The issuer is `https://token.actions.githubusercontent.com`.

## 1. SHA-256

Put `enki-server` and `enki-server.sha256` in the same directory.

```bash
sha256sum -c enki-server.sha256
```

A mismatch means the binary is not the one the double build hashed. Stop. Do not install it.

This check needs no network and no key.

## 2. SBOM and the cosign attestation

Confirm the predicate file is the SBOM you are reading, then verify the attestation against the binary. `--insecure-ignore-tlog` is the air-gap switch: Rekor is an external service, and this check does not contact it. The certificate chain is checked against the Fulcio root already bundled in the cosign binary you carried in. Do not pass a private key.

```bash
cosign verify-blob-attestation \
  --certificate enki-server.pem \
  --signature enki-server.att \
  --type spdxjson \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/OWNER/REPO/.github/workflows/ci.yml@refs/tags/vX.Y.Z" \
  --insecure-ignore-tlog \
  enki-server
```

Then confirm the predicate bytes you trust are the SBOM file from the same artifact set. The attestation binds the predicate digest to the binary. Reject the set if the certificate identity is any workflow other than `.github/workflows/ci.yml` on that tag, or if the issuer is not `https://token.actions.githubusercontent.com`.

The in-toto predicate type for this file is SPDX JSON (`spdxjson`). It is not an agent update signature.

## 3. SLSA provenance

On a machine that can reach GitHub, download the bundle once:

```bash
gh attestation download enki-server \
  --repo OWNER/REPO \
  --digest-alg sha256 \
  -d slsa-bundle
```

Or take the bundle file the workflow uploaded. Move `enki-server` and that bundle together. On the air-gapped host:

```bash
gh attestation verify enki-server \
  --bundle slsa-bundle/*.jsonl \
  --repo OWNER/REPO \
  --signer-workflow OWNER/REPO/.github/workflows/ci.yml
```

`--bundle` verifies the carried statement. It does not download a new one. If the `gh` build you carried still tries to reach GitHub, verify the same bundle with cosign and do not give it a network route:

```bash
cosign verify-blob-attestation \
  --bundle slsa-bundle/*.jsonl \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/OWNER/REPO/.github/workflows/ci.yml@refs/tags/v' \
  --insecure-ignore-tlog \
  --new-bundle-format \
  enki-server
```

Open the bundle and confirm:

- the subject digest equals the hex in `enki-server.sha256`
- the predicate type is `https://slsa.dev/provenance/v1`
- the subject name is the `enki-server` binary, not a second artifact

A provenance statement does not authorize the agent to install the binary. Installation stays an operator action. A device still requires an org-bound enrollment token and a lease the local verifier accepts.
