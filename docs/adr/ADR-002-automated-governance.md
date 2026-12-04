# ADR-002: Automated governance

- **Status:** Proposed
- **Date:** 2026-11-30
- **Decider:** Chadwick, repository owner
- **Supersedes ADR-001 E8 and E12**
- **Superseded by:** none

## Context

ADR-001 made Chadwick the sole Origin ratifier under E8. A pull request landed only after a human click. E12, the production-connectivity rule, kept real network dials and real device wiring (screen capture, input injection) out of the tree. Guardian enforced that ban as loopback-only sockets and headless device backends. The air-gap path (E4) is a separate decision and stays.

The owner has accepted the risk of removing the human merge click so ENKI development can run without a person in the loop. This ADR records that accepted risk, the gates that replace the click, and the compensating controls. It does not change clean-room licensing (E10), offline TUF signing, or the rule that Guardian itself cannot merge, sign, or read secrets.

## Decision

### E8 replacement: merge when the gates pass

A pull request merges automatically, with no human click, once every gate below is true.

1. These required CI jobs are green on the head commit: `test`, `clippy` (`cargo clippy --workspace --all-targets -- -D warnings`), `guardian` (`cargo run -p guardian -- audit`), `postgres-restart`, `smoke-airgap`, and `provenance`.
2. The pull request has no unresolved `BLOCK` verdict.
3. The pull request has a recorded council `PASS` or `PASS WITH NOTES` verdict from at least two reviewers who did not author it. The record is a file `governance/verdicts/pr-<n>.json` or a check run named `council-verdict` whose output is the same JSON. The document schema is `enki.council-verdict/v1`. `head_sha` and `pull_request` must match the head being merged. A reviewer's id must be the Origin actor id of someone other than the author. `PASS WITH NOTES` counts as a pass. `BLOCK` blocks the merge until that verdict sets `block_resolved` to true. One reviewer cannot supply both of the required passes.
4. The pull request is not a draft, and the head SHA that was evaluated is still the head SHA.
5. Stacked pull requests merge in base-first order. The job merges a pull request only when it has no parent or its parent is already merged. It does not ask Origin to land an open stack prefix in one call.

The repository keeps both merge methods. `governance/merge-settings.json` records the settings copied from Origin on 2026-11-30: `allow_merge_commit` true, `allow_squash_merge` true, `linear_history` false. When both methods are allowed and the base branch does not require linear history, automerge sends `mergeMethod` `merge` (a merge commit). It sends `squash` when the base branch requires linear history, or when merge commits are turned off and squash remains allowed. Changing those Origin settings means changing this file in the same pull request.

#### Emergency stop

Either of these halts automerge:

- a file at `governance/AUTOMERGE_PAUSED` on the pull request head or on the base branch
- a pull request label `governance/AUTOMERGE_PAUSED` or `AUTOMERGE_PAUSED`

The stop also halts the automatic revert path. Removing the file and the label resumes automation. The file is not committed in this change.

#### Automatic revert

When a required job fails on a push to `main`, the revert job creates a commit whose subject starts with `enki-automerge-revert:`, pushes `governance/revert-<sha>`, opens a pull request with that title, and merges it through the same Merge Pull Request API. The revert does not wait for a council verdict: its purpose is to restore the previous main after post-merge CI failed. A commit that already carries `enki-automerge-revert:` is not reverted again, so a failing revert does not chain. The revert uses a squash when `allow_squash_merge` is true so the marker stays on the landed subject.

#### Where the merge call goes

Origin has two relevant operations.

- Native auto-merge is `PUT /v1/origin/repos/{owner}/{repo}/pulls/{number}/auto_merge`. Origin merges later as the principal that armed it. Installation user tokens and service accounts receive HTTP 403. The request also has no `expectedHeadSha`, so a later push can land without a fresh council verdict. The automerge job does not call it.
- Merge Pull Request is `POST /v1/origin/repos/{owner}/{repo}/pulls/{number}/merge`. An installation access token (`oit_…`) with `repository:contents:write` may call it. The automerge job calls this endpoint after the gates pass, with `expectedHeadSha` set to the head it evaluated.

The job mints that token inside the run. The owner configures three values and never commits them:

| Name | Kind | Purpose |
| --- | --- | --- |
| `ORIGIN_APP_PRIVATE_KEY` | Depot secret | Ed25519 PKCS#8 PEM. The JWT uses `alg` `EdDSA`. This is the secret. |
| `ORIGIN_APP_ID` | Depot variable | App id, used as the JWT `iss` and `kid`. |
| `ORIGIN_INSTALLATION_ID` | Depot variable | Installation id that mints the short-lived token. |

The installation must be limited to `chadwick-code/enki-private` and must grant `repository:checks:read`, `repository:contents:read`, `repository:contents:write`, `repository:pull_requests:read`, and `repository:pull_requests:write`. The job requests those scopes and no others. The app JWT is Ed25519 (`alg` `EdDSA`, `aud` `origin-apps`) and expires about five minutes after `iat`. The minted token starts with the installation prefix, never outlives that JWT, and is masked in the log. If the secret or either variable is unset, the automerge job waits and exits 0 so the absence of the credential does not turn the required jobs red. A merge call that Origin rejects exits non-zero. The Depot values are in [docs/ci/depot.md](../ci/depot.md).

Origin rulesets that still require a human approval will reject the merge call with `FailedPrecondition`. The owner removes that human-approval rule. The council record and the CI jobs are the review control. A ruleset bypass is not requested.

This repository is an Origin repository with no GitHub mirror (`mirrorStatus: no-mirror`). Depot CI runs `.depot/workflows/ci.yml` when the Depot app is installed on the repository. Actions stay pinned by commit SHA. Jobs run on `depot-ubuntu-latest`. The `postgres-restart` job uses the service image `postgres:16.6-bookworm` and does not install packages with a network package manager. Until Depot is attached, the gate evaluator still runs in `guardian gates` and the shell entrypoints `scripts/origin-automerge.sh` and `scripts/origin-revert.sh`.

CI egress from those scripts is an allowlist: `api.cursor.com` for the Origin API and `origin.cursor.com` for the revert push. SHA-pinned actions, the locked Cargo fetch, and the version-pinned `postgres:16.6-bookworm` image are the allowed dependency fetches. Ungated package installs and any other host are failures. Depot enforces the same boundary with a default-deny network profile, documented in [docs/ci/depot.md](../ci/depot.md).

Provenance does not call the GitHub attestations API. [ADR-003](ADR-003-depot-provenance.md) records the in-job SLSA statement, the SBOM, and cosign signing with a Depot secret. That secret is not a key the agent trusts.

### E12 replacement: production connectivity through the policy engine

Production may make real network connections and may wire real devices (screen capture, input injection) only through the policy engine and leases. The policy-engine files are `agent/src/policy_engine.rs`, `server/src/policy_engine.rs`, and `relay/src/policy_engine.rs`. A file on that list may leave loopback, use a non-loopback client, or call a device API only when the same file names every control: `lease`, `pinned` identity, `audit`, `kill_switch`, `egress`, `mtls`, and `canary`.

That path means all of the following:

- mTLS with pinned identities. There is still no insecure-mode flag and no installer-planted trust root.
- Every session is audited to the append-only log (`audit_records`, migration `0003`).
- A per-org kill switch can stop sessions for that org without deleting the audit history.
- A staged rollout runs dev, then canary, then prod, and each stage has an automated health gate that stops the rollout when health fails.
- Egress is a least-privilege allowlist. A production process does not get a default route to the public internet.

Loopback mutual TLS remains the air-gap path. E4 is unchanged. The air-gap bundle in `deploy/` stays on an internal network.

These hard prohibitions stay:

- No secrets and no signing keys in the repository. CI still must not hold a key the agent trusts. Humans still threshold-sign the TUF root and targets offline.
- No unaudited device access. A screen or input backend that does not go through the policy engine and a lease is a guardian failure.
- No ungated outbound connection from CI, except pinned dependency fetches (SHA-pinned actions, `Cargo.lock`, and the version-pinned Postgres image named above).

Guardian still cannot merge, sign, or read secrets. `guardian gates` reads a snapshot and prints `decision: merge` or `decision: wait`. The shell script performs the merge.

### Council verdict file

`governance/verdicts/pr-<n>.json`:

```json
{
  "schema": "enki.council-verdict/v1",
  "pull_request": 8,
  "head_sha": "0123456789abcdef0123456789abcdef01234567",
  "verdicts": [
    {"reviewer": "user_reviewer_a", "result": "PASS"},
    {"reviewer": "user_reviewer_b", "result": "PASS WITH NOTES"},
    {"reviewer": "user_reviewer_c", "result": "BLOCK", "block_resolved": false}
  ]
}
```

A check run named `council-verdict` carries the same object in its output summary. A `BLOCK` with `block_resolved` false or absent is unresolved. The author of the pull request cannot be one of the two passing reviewers.

The automerge job builds that file in the workspace from rostered reviews. It does not commit the file. A commit cannot name its own SHA, and the gate requires `head_sha` to be the pull request head. [ADR-004](ADR-004-council-verdicts.md) records the roster and the message format. The quorum in this ADR stays two non-author passes and no unresolved `BLOCK`.

## Accepted risk

This is the accepted risk. Removing the human click means two non-author council verdicts plus green CI can land code that no person has read. A compromised reviewer pair, or two automated reviewers that share a blind spot, can merge a bad change. That is the accepted risk.

Opening production network and real devices moves the blast radius from loopback test sockets to org machines, screens, and input devices. A mistake in the policy engine can capture a display or inject input on a machine that is not the developer's laptop. That is the accepted risk of retiring the E12 ban.

## Compensating controls

The compensating controls are:

- Two non-author `PASS` or `PASS WITH NOTES` verdicts, bound to the head SHA, and no unresolved `BLOCK`.
- The six required CI jobs, including guardian audit, clippy `-D warnings`, the Postgres restart test, the air-gap smoke test, and SLSA provenance.
- `expectedHeadSha`, so a push that lands after evaluation is not merged.
- Base-first stack merges, so a child cannot land ahead of its parent.
- The emergency stop file and label.
- Automatic revert of a main commit whose required CI fails, with a one-shot marker so the revert does not chain.
- mTLS with pinned identities, an append-only audit log, a per-org kill switch, dev then canary then prod with health gates, and least-privilege egress allowlists.
- The hard prohibitions above: no secrets or signing keys in the repo, no unaudited device access, no ungated CI egress.
- A short-lived installation token scoped to this repository. The private key is an Actions secret, not a file in git.
- Guardian remains unable to merge. The merge credential is the Origin App installation, not the Guardian service account.

## Consequences

- ADR-001's E8 and E12 notes point here. The rest of ADR-001 stands, including E4 and E10.
- A pull request cannot automerge until Depot is running `.depot/workflows/ci.yml`, the Depot secret and variables are set, and the head has two non-author council verdicts. Until then it needs a one-time human merge. A ruleset that still requires a human approval must be removed.
- Production code that dials a non-loopback address or opens a real device fails `guardian audit` until it lives in a policy-engine file that names the controls. The current crates stay on loopback and headless backends.
