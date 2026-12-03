# Verify a release offline

The `provenance` job in [`.depot/workflows/ci.yml`](../../.depot/workflows/ci.yml) builds `enki-server` twice from the locked tree, requires the two binaries to be byte-identical, and writes `enki-server.sha256`. It then writes an in-toto Statement v1 with predicate type `https://slsa.dev/provenance/v1` and an SPDX JSON SBOM from `Cargo.lock`. On every run it uploads those files as the `enki-server-provenance` artifact. On a tag named `v*` it also uploads them, with the binary, as `enki-server-release`.

When Depot secrets `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD` are both set, the job signs the binary and attests the statement and the SBOM with `cosign sign-blob` and `cosign attest-blob`. The signing config has no Fulcio, Rekor, or timestamp service. If either secret is absent, the signature bundles are absent and the job says so. The digest, the statement, and the SBOM are still produced.

Those signatures are not an agent trust root. The agent does not treat them as a TUF update. TUF keys stay with the holders in [the key ceremony](../security/key-ceremony-runbook.md). The Depot decision is [ADR-003](../adr/ADR-003-depot-provenance.md).

User-facing product strings are not in this file. They come from [`proto/src/brand.rs`](../../proto/src/brand.rs).

Carry the artifact set and `cosign.pub` to the air-gapped host. `cosign.pub` is the public half of the Depot key pair. It is not in git. Verification on that host does not dial Rekor, Fulcio, or GitHub. Do the connected download on a different machine, then move the files.

## Files

| File | What it is |
| --- | --- |
| `enki-server` | The release binary. The workflow path is `target/release/enki-server`. |
| `enki-server.sha256` | `sha256sum` line: hex digest, two spaces, the name `enki-server`. |
| `enki-server.provenance.json` | In-toto Statement v1. Predicate type `https://slsa.dev/provenance/v1`. |
| `sbom.spdx.json` | SPDX 2.3 JSON SBOM of the locked crates. |
| `enki-server.bundle` | Cosign bundle for `sign-blob` over the binary. Present only when the Depot secrets were set. |
| `enki-server.provenance.bundle` | Cosign bundle for the SLSA statement. |
| `enki-server.sbom.bundle` | Cosign bundle for the SBOM predicate (`spdxjson`). |
| `cosign.pub` | Public key matching `COSIGN_PRIVATE_KEY`. Held by the operator, not by the repository. |

## 1. SHA-256

Put `enki-server` and `enki-server.sha256` in the same directory.

```bash
sha256sum -c enki-server.sha256
```

A mismatch means the binary is not the one the double build hashed. Stop. Do not install it.

This check needs no network and no key.

## 2. Read the statement and the SBOM

Open `enki-server.provenance.json` and confirm:

- `_type` is `https://in-toto.io/Statement/v1`
- `predicateType` is `https://slsa.dev/provenance/v1`
- the subject name is `enki-server`
- the subject `sha256` equals the hex in `enki-server.sha256`

Open `sbom.spdx.json` and confirm `spdxVersion` is `SPDX-2.3` and the package `SPDXRef-Binary-enki-server` carries that same digest.

A provenance statement does not authorize the agent to install the binary. Installation stays an operator action. A device still requires an org-bound enrollment token and a lease the local verifier accepts.

## 3. Cosign bundles

Skip this section when the bundles are absent. The job log then says the Depot secrets were not set. The SHA-256 check still applies.

`--insecure-ignore-tlog` is the air-gap switch. This signing config does not upload to Rekor, so there is no transparency-log entry to fetch. Do not pass a private key.

```bash
cosign verify-blob \
  --key cosign.pub \
  --bundle enki-server.bundle \
  --insecure-ignore-tlog \
  enki-server

cosign verify-blob-attestation \
  --key cosign.pub \
  --bundle enki-server.provenance.bundle \
  --type slsaprovenance1 \
  --insecure-ignore-tlog \
  enki-server

cosign verify-blob-attestation \
  --key cosign.pub \
  --bundle enki-server.sbom.bundle \
  --type spdxjson \
  --insecure-ignore-tlog \
  enki-server
```

Reject the set if any of those commands fails, or if `cosign.pub` is not the public key that matches the Depot secret named in [docs/ci/depot.md](../ci/depot.md).
