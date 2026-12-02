# ADR-003: Depot provenance without GitHub attestations

- **Status:** Proposed
- **Date:** 2026-12-02
- **Decider:** Chadwick, repository owner
- **Supersedes:** the keyless-only CI sentence in ADR-001 section 4, for this Depot workflow
- **Superseded by:** none

## Context

The first Depot run of `.depot/workflows/ci.yml` (commit `06514e2`) failed `provenance` in `actions/attest-build-provenance`:

```text
Error: Invalid server URL: https://origin.cursor.com
This job requests permissions Depot CI does not support, so they are not granted to GITHUB_TOKEN: attestations
```

That action publishes a statement through the GitHub attestations API. This repository has no GitHub mirror, and Depot does not grant `attestations`.

Depot CI does mint an OIDC token when a job sets `id-token: write`. [Depot's OIDC documentation](https://depot.dev/docs/ci/oidc) names the issuer `https://identity.depot.dev`. The audience is chosen by the workload. The documented example is `sts.amazonaws.com`, for a cloud role the operator configures to trust Depot. Public Fulcio issues a keyless certificate only when `aud` is `sigstore` and `iss` is an issuer in its configuration, such as `https://token.actions.githubusercontent.com`. `https://identity.depot.dev` is not one of those issuers. Cosign's ambient providers are GitHub Actions, Google, SPIFFE, Buildkite, and the filesystem. A Depot token is not a Sigstore identity, so keyless signing is not available here.

## Decision

`provenance` still builds `enki-server` twice from the locked tree and requires the binaries to match. It then writes, in the job and without a GitHub API call:

- `enki-server.sha256`
- an in-toto Statement v1 (`enki-server.provenance.json`) whose predicate type is `https://slsa.dev/provenance/v1`
- an SPDX 2.3 SBOM (`sbom.spdx.json`) read from `Cargo.lock`

Signing uses `cosign sign-blob` and `cosign attest-blob` with Depot secrets `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD`. Neither value is committed. If either secret is absent, the job prints a notice and still uploads the digest, the statement, and the SBOM. `deploy/cosign-signing-config.json` names no Fulcio, Rekor, or timestamp service. Cosign 3.1.5, the release pinned by `sigstore/cosign-installer`, rejects `--tlog-upload=false` while its default signing config is selected, so the empty config is what keeps signing off Sigstore.

The cosign key is not an agent trust root. It does not sign TUF metadata. Guardian does not read it. ADR-002's rule stands: CI must not hold a key the agent trusts.

`postgres-restart` sets `timeout-minutes: 30`. The service health retries stop after 60 seconds, the step waits at most 60 seconds for TCP on `127.0.0.1:5432`, and the Postgres handshake times out after 10 seconds.

Guardian did not require `actions/attest-build-provenance` by name. Its egress check treated every `https://` host as a dial, which would reject the statement and predicate type URIs. The check now allows `slsa.dev` and `in-toto.io` as identifiers and still rejects a fetch of those hosts. The workflow must call the in-job script and `cosign attest-blob`, and it must not contain the GitHub attestation action or `attestations: write`.

## Consequences

A tagged release is verified with the public half of the Depot cosign key. That public key stays with the operators. It is not in git. Until both secrets exist, the uploaded artifacts have no signature. Setting the secrets also requires allowing `release-assets.githubusercontent.com`. The pinned installer downloads the cosign binary from a GitHub release, and that URL redirects there. The job skips the installer when the secrets are absent.

The first run denied `depot-gx-packs-us-east-1-live.s3.us-east-1.amazonaws.com`. That is Depot's action-pack cache. The jobs that passed did not need it, and this change does not add it to the allowlist.
