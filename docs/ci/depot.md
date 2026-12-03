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
| `provenance` | Locked double release build, SHA-256, SLSA provenance, SBOM, and keyless cosign. |

`automerge` and `revert-main` run after those six. They are not themselves required gates.

## Connect Depot

1. In Origin, install the Depot app on `chadwick-code/enki-private`.
2. In Depot, confirm the organization is connected to that Origin repository.
3. Merge `.depot/workflows/ci.yml` to `main`. Depot registers the `push` and `pull_request` triggers from that file. No webhook is configured by hand.

## Secrets and variables

Set these in Depot, not in git. `depot ci secrets` and `depot ci vars` accept `--repo chadwick-code/enki-private` so the values apply only to this repository. Workflows read them as `${{ secrets.ORIGIN_APP_PRIVATE_KEY }}`, `${{ vars.ORIGIN_APP_ID }}`, `${{ vars.ORIGIN_INSTALLATION_ID }}`, and `${{ secrets.SLACK_BOT_TOKEN }}`.

| Name | Kind | Value |
| --- | --- | --- |
| `ORIGIN_APP_PRIVATE_KEY` | Depot secret | Ed25519 PKCS#8 PEM for the Origin App. Never commit it. |
| `ORIGIN_APP_ID` | Depot variable | `app_01m8njn8ehebb884mdb3qb042d` |
| `ORIGIN_INSTALLATION_ID` | Depot variable | `i_01m8njp8tne9wrsx39vbeq7zh6` |
| `SLACK_BOT_TOKEN` | Depot secret | Bot token that can read `#enki-build`. Never commit it. Optional until Slack verdicts should count. |

The automerge script checks that the PEM is Ed25519. It signs an app JWT with `alg` `EdDSA`, `kid` and `iss` set to the app id, and `aud` `origin-apps`. `exp` is about five minutes after `iat`. It then calls `POST /v1/origin/app/installations/{installationId}/access_tokens`. The installation token never outlives that JWT.

From a shell that already has the PEM and is authenticated to the Depot organization:

```bash
printf '%s' "$ORIGIN_APP_PRIVATE_KEY" | depot ci secrets add ORIGIN_APP_PRIVATE_KEY --repo chadwick-code/enki-private
depot ci vars add ORIGIN_APP_ID --repo chadwick-code/enki-private --value app_01m8njn8ehebb884mdb3qb042d
depot ci vars add ORIGIN_INSTALLATION_ID --repo chadwick-code/enki-private --value i_01m8njp8tne9wrsx39vbeq7zh6
```

## Egress allowlist

ADR-002 E12 forbids ungated outbound CI connections. Pinned dependency fetches and the Origin control-plane hosts are the exception. Depot does not enforce that by itself until an organization owner assigns a network profile. Without a profile, Depot allows all outbound traffic.

Create the profile under Settings > Network policies:

1. Name it `enki-ci`.
2. Set When no rule matches to Deny.
3. Add Allow rules for the destinations below. Enter hostnames with no scheme, port, or path.
4. Under Assignments > CI workflows, add a workflow override for repository `chadwick-code/enki-private` and workflow `ci.yml`.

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
| `production.cloudflare.docker.com` | Registry blob host used by that image pull. |
| `fulcio.sigstore.dev` | Keyless certificate for the provenance and SBOM attestations. |
| `rekor.sigstore.dev` | Transparency log for those attestations. |
| `tuf-repo-cdn.sigstore.dev` | Sigstore trust root used by the pinned cosign installer. |
| `oauth2.sigstore.dev` | Sigstore token exchange used by keyless attestations. |

After the first Depot run, open the job's Network tab. If a SHA-pinned action dials a host that is not in this table, add that host only when the action cannot be pinned without it. Do not add an Ubuntu package mirror. This workflow does not install packages from the network.
