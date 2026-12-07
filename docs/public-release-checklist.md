# Public release checklist

Bastionport is the public product name. ENKI is the internal codename. The owner decided the name on 2026-12-06 on the council's consensus. The record is the addendum to [ADR-001](adr/0001-architecture.md). Do this list before any public repository, crates.io publish, or container push. The earlier shortlist (Orcavane, Shoalward, Orcatide) was not selected.

The public repository is https://github.com/PLYR1ne/bastionport. The contact is [dp@darkport.one](mailto:dp@darkport.one).

v0.1 is the loopback and air-gap demo only. The scope is [docs/launch/v0.1-scope.md](launch/v0.1-scope.md). The public mirror flip gate is [docs/launch/public-mirror.md](launch/public-mirror.md).

## 1. Clear the name

- [ ] Trademark search for every candidate, in the classes that cover remote-access software. A full class search is still open. The preliminary finding is recorded on the clearance item below.
- [ ] Domain availability for the chosen name, including the hostname that serves `HOMEPAGE_URL`.
- [ ] Handle availability for the source host, the container registry, and the social accounts that will speak for the product.
- [x] Written clearance recorded by the maintainer. Decided 2026-12-06 by the owner on the council's consensus (Build and Grok backed Bastionport; Bastionward was the runner-up). Preliminary search: Bastion collides with Azure Bastion, while bastionport had no blocking conflict found. The record is the 2026-12-06 addendum to [ADR-001](adr/0001-architecture.md). [`proto/src/brand.rs`](../proto/src/brand.rs) now uses the public name. `HOMEPAGE_URL` is `https://darkport.one/#bastionport`.

## 2. Swap the brand in one file

The swap has landed in [`proto/src/brand.rs`](../proto/src/brand.rs):

| Constant | Pre-release value | Cleared value |
| --- | --- | --- |
| `CODENAME` | `ENKI` | `ENKI` (internal codename) |
| `DISPLAY_NAME` | `ENKI` | `Bastionport` |
| `CLI_PREFIX` | `enki` | `bastionport` |
| `CONFIG_DIR_NAME` | `enki` | `bastionport` |
| `USER_AGENT_PREFIX` | `ENKI` | `Bastionport` |
| `HOMEPAGE_URL` | `TBD` | `https://darkport.one/#bastionport` |

`cargo test -p enki-proto --lib brand` must pass. The unit test allowlist accepts that exact homepage URL and rejects every other URL, plus the same secret markers as before.

Crates, tray labels, and CLI banners read these constants. A rename does not require an edit under `agent/src`, `relay/src`, `server/src`, or `guardian/src`.

These identifiers are not the brand. Leave them unless a separate schema decision says otherwise:

- Crate names (`enki-proto`, `enki-agent`, `enki-relay`, `enki-server`). ADR-001 keeps the workspace together until a real publish boundary. `publish` stays false.
- Installed binaries (`enki-agent`, `enki-relay`, `enki-server`). Banners print the `bastionport-` label from `CLI_PREFIX`. The binary names do not change.
- Wire domains (`enki-lease-v1`, `enki-enrollment-v1`, `enki-tuf-root-v1`) and frame magic `ENK1`. Changing them updates `proto/schema.snapshot` and is a compatibility break.
- The Unix service account in the Dockerfiles stays `enki`. The default Postgres user and database stay `enki`. They do not follow `CLI_PREFIX`.

## 3. Discovery metadata

Today `publish = false` on the workspace. Flip it only after the remaining items in this list are done. Do not flip it in the name-clearance change.

- [ ] GitHub (or the public forge) description matches the README lead, and topics include the product area: remote desktop, mutual TLS, air-gap, local-first. The public repository URL is https://github.com/PLYR1ne/bastionport. Do not tag the uncleared shortlist names.
- [ ] crates.io package descriptions, `repository`, `homepage`, and `license = "Apache-2.0"` match `proto/src/brand.rs` and [LICENSE](../LICENSE). Leave `publish = false` until that metadata is ready.
- [x] Container labels in [`deploy/Dockerfile.server`](../deploy/Dockerfile.server) and [`deploy/Dockerfile.relay`](../deploy/Dockerfile.relay): `org.opencontainers.image.title=Bastionport`, `licenses=Apache-2.0`, `source=https://github.com/PLYR1ne/bastionport`, and `vendor=The Dark Port Stewardship`.
- [x] `deploy/docker-compose.airgap.yml` default Postgres user and database stay `enki`. They do not follow `CLI_PREFIX`. The Unix service account stays `enki`.
- [x] README, SECURITY.md, and this checklist use Bastionport where a reader sees a product name, and they keep a sentence that ENKI is the internal codename. The contact stays [dp@darkport.one](mailto:dp@darkport.one).

## 4. ADR-001 pre-MVP launch gates

All three gates are required before a trusted update channel ships. Re-verify them on the release commit. Do not weaken them to make a demo pass.

1. **Session recordings.** The agent encrypts to an org-held public key before upload. The relay and the control plane store ciphertext only. The private key stays with the org. Confirm `agent/tests/launch_gates.rs` and `server/tests/airgap_lifecycle.rs`.
2. **Relay abuse protection.** Per-org limits apply to rendezvous metadata and connection attempts before any frame is forwarded. Frame contents are not inspected. Confirm `relay/tests/rate_limit.rs` and `enki-relay check`.
3. **Key hierarchy and revocation.** [docs/security/key-hierarchy-and-revocation.md](security/key-hierarchy-and-revocation.md) is present and guardian checks its required sections. The offline M-of-N ceremony is [docs/security/key-ceremony-runbook.md](security/key-ceremony-runbook.md). The agent verifies TUF metadata locally. No fetch path ships in the default binaries.

## 5. Final verification

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p guardian -- audit
```

Confirm in the same run:

- [ ] `MAX_CLOCK_SKEW_SECS` is `30` in `agent/src/lease.rs`.
- [ ] `telemetry` is an empty, non-default feature.
- [ ] `bridges.yaml` has `file_enabled: false`.
- [ ] `guardian audit` exits 0.
- [ ] A tagged release verifies with [docs/deploy/verify-release.md](deploy/verify-release.md): SHA-256, SBOM attestation, and SLSA provenance. The Depot cosign key is not an agent trust root and is not in git.
- [ ] Help and version banners show `Bastionport` and the cleared homepage `https://darkport.one/#bastionport`, and no other production URL.
