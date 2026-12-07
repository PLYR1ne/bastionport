# Depot CI

Depot CI runs this repository's workflows. The repository is Origin-hosted and has no GitHub mirror, so Origin sends push and pull request events to Depot. Job results show up on the Origin pull request. The workflow file is [`.depot/workflows/ci.yml`](../../.depot/workflows/ci.yml), which is where `depot ci migrate --forge=origin` writes a migrated workflow.

`depot ci migrate` copies `.github/workflows/` to `.depot/workflows/` and rewrites `ubuntu-latest` to `depot-ubuntu-latest`. This tree keeps only the Depot copy, so automerge cannot run a second time from a GitHub Actions file.

## Jobs

These six jobs are required before automerge, and they stay SHA-pinned:

| Job | What it runs |
| --- | --- |
| `test` | `cargo test --workspace` |
| `clippy` | `cargo clippy --workspace --all-targets -- -D warnings` |
| `guardian` | `cargo run -p guardian -- audit` |
| `postgres-restart` | Loopback Postgres service image `postgres:16.6-bookworm`. The test applies migrations. The job does not install packages from the network. |
| `smoke-airgap` | `bash deploy/smoke-airgap.sh` |
| `provenance` | Locked double release build, SHA-256, in-toto SLSA v1 statement, SPDX SBOM, and cosign signatures when the Depot cosign secrets are set. |

`automerge_for_pr` and `revert-main` run after those six. They are not themselves required gates. A `pull_request` run starts `automerge_for_pr` only when the six jobs succeeded. A `workflow_dispatch` run starts that same job without rebuilding them. [`.depot/workflows/automerge.yml`](../../.depot/workflows/automerge.yml) is a separate 30-minute schedule. It runs `scripts/origin-automerge-sweep.sh` for open non-draft pull requests and does not run the six jobs. The re-run contract and the sweep's `unmerged-with-quorum` line are in [the council verdict doc](../governance/council-verdicts.md).

## Connect Depot

1. In Origin, install the Depot app on `chadwick-code/enki-private`.
2. In Depot, confirm the organization is connected to that Origin repository.
3. Merge `.depot/workflows/ci.yml` and `.depot/workflows/automerge.yml` to `main`. Depot registers the `push`, `pull_request`, and `workflow_dispatch` triggers from `ci.yml`, and the 30-minute `schedule` from `automerge.yml`. Scheduled workflows run from the default branch. No webhook is configured by hand. `repository_dispatch` is not registered: Depot delivers that event through the GitHub API, and this repository has no GitHub mirror.

## Secrets and variables

Set these in Depot, not in git. `depot ci secrets` and `depot ci vars` accept `--repo chadwick-code/enki-private` so the values apply only to this repository. Workflows read them as `${{ secrets.ORIGIN_APP_PRIVATE_KEY }}`, `${{ vars.ORIGIN_APP_ID }}`, `${{ vars.ORIGIN_INSTALLATION_ID }}`, `${{ secrets.COSIGN_PRIVATE_KEY }}`, `${{ secrets.COSIGN_PASSWORD }}`, and `${{ secrets.SLACK_BOT_TOKEN }}`.

| Name | Kind | Value |
| --- | --- | --- |
| `ORIGIN_APP_PRIVATE_KEY` | Depot secret | Ed25519 PKCS#8 PEM for the Origin App. Never commit it. |
| `ORIGIN_APP_ID` | Depot variable | `app_01m8njn8ehebb884mdb3qb042d` |
| `ORIGIN_INSTALLATION_ID` | Depot variable | `i_01m8njp8tne9wrsx39vbeq7zh6` |
| `COSIGN_PRIVATE_KEY` | Depot secret | Encrypted cosign private key PEM from `cosign generate-key-pair`. Never commit it. |
| `COSIGN_PASSWORD` | Depot secret | Password for that PEM. Never commit it. |
| `SLACK_BOT_TOKEN` | Depot secret | Bot token that can read `#enki-build` (`conversations.history` on channel `C0CNLR02Q0Y`). Never commit it. Without it, Slack verdicts are ignored and the job still reads Origin comments. |

The automerge script checks that the PEM is Ed25519. It signs an app JWT with `alg` `EdDSA`, `kid` and `iss` set to the app id, and `aud` `origin-apps`. `exp` is about five minutes after `iat`. It then calls `POST /v1/origin/app/installations/{installationId}/access_tokens`. The installation token never outlives that JWT.

From a shell that already has the PEM and is authenticated to the Depot organization:

```bash
printf '%s' "$ORIGIN_APP_PRIVATE_KEY" | depot ci secrets add ORIGIN_APP_PRIVATE_KEY --repo chadwick-code/enki-private
depot ci vars add ORIGIN_APP_ID --repo chadwick-code/enki-private --value app_01m8njn8ehebb884mdb3qb042d
depot ci vars add ORIGIN_INSTALLATION_ID --repo chadwick-code/enki-private --value i_01m8njp8tne9wrsx39vbeq7zh6
```

The provenance job signs with cosign only when both `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD` are set. If either is absent it prints a notice and still uploads the digest, the in-toto statement, and the SBOM. Generate the key pair outside the repository and do not commit `cosign.key` or `cosign.pub`:

```bash
cosign generate-key-pair
printf '%s' "$(cat cosign.key)" | depot ci secrets add COSIGN_PRIVATE_KEY --repo chadwick-code/enki-private
printf '%s' "$COSIGN_PASSWORD" | depot ci secrets add COSIGN_PASSWORD --repo chadwick-code/enki-private
```

`cosign generate-key-pair` reads the password from `COSIGN_PASSWORD` when that variable is set. Keep `cosign.pub` with the operators who verify a release. It is not an agent trust root. Before adding the secrets, allow `release-assets.githubusercontent.com` in the network profile. The pinned cosign installer downloads its binary from a GitHub release, and that URL redirects there. Without the secrets the job does not run the installer.

## Egress allowlist

ADR-002 E12 forbids ungated outbound CI connections. Pinned dependency fetches and the Origin control-plane hosts are the exception. Depot does not enforce that by itself until an organization owner assigns a network profile. Without a profile, Depot allows all outbound traffic.

Create the profile under Settings > Network policies:

1. Name it `enki-ci`.
2. Set When no rule matches to Deny.
3. Add Allow rules for the destinations below. Enter hostnames with no scheme, port, or path.
4. Under Assignments > CI workflows, add a workflow override for repository `chadwick-code/enki-private` and workflow `ci.yml`. Add a second override for workflow `automerge.yml` with the same allow rules. The fast path stays in `ci.yml`. The sweep is the other file, and it calls `api.cursor.com` and `slack.com`.

Depot always allows its own managed hosts. Loopback is not an egress destination. Do not allow a default route.

| Destination | Why it is on the list |
| --- | --- |
| `api.cursor.com` | Origin API, including the installation-token exchange, Merge Pull Request, and council comment reads. |
| `slack.com` | `#enki-build` history for council verdicts. The automerge job calls it only when `SLACK_BOT_TOKEN` is set. |
| `origin.cursor.com` | Git push of an automatic revert. |
| `crates.io` | Locked Cargo index metadata. |
| `index.crates.io` | Locked crate index. |
| `static.crates.io` | Locked crate downloads. |
| `static.rust-lang.org` | Rust 1.83 toolchain fetched by the pinned toolchain action. |
| `github.com` | SHA-pinned action repositories. |
| `api.github.com` | Action metadata for those pinned commits. |
| `codeload.github.com` | Action source archives at those commits. |
| `objects.githubusercontent.com` | Action and toolchain release blobs. |
| `registry-1.docker.io` | `postgres:16.6-bookworm` service image. |
| `auth.docker.io` | Registry authentication for that image. |
| `docker-images-prod.s3.dualstack.us-east-1.amazonaws.com` | Docker Hub registry blob storage for the `postgres:16.6-bookworm` service image. Depot's pull failed until this host was allowed. |
| `production.cloudflare.docker.com` | Not used by Depot's pull of `postgres:16.6-bookworm`. |
| `release-assets.githubusercontent.com` | Blob host for the pinned cosign binary. GitHub release downloads redirect here. The provenance job downloads it only when both cosign secrets are set. |

After the first Depot run, open the job's Network tab. If a SHA-pinned action dials a host that is not in this table, add that host only when the action cannot be pinned without it. Do not add an Ubuntu package mirror. This workflow does not install packages from the network.

The provenance job does not contact Fulcio, Rekor, the Sigstore OIDC issuer, or the Sigstore TUF CDN. `deploy/cosign-signing-config.json` lists no transparency-log or certificate service, and cosign 3.1.5 will not honor `--tlog-upload=false` while its default signing config is selected. Those hosts are not on this list.

The first run's network log denied `depot-gx-packs-us-east-1-live.s3.us-east-1.amazonaws.com`. That host is Depot's managed action-pack cache. `test`, `clippy`, `guardian`, and `smoke-airgap` passed without it, so the denial did not block those jobs. This workflow does not pin that bucket and does not add it. If a later job fails because an action cannot be fetched from the GitHub hosts above, that denial is the place to look. It is not a provenance input.
