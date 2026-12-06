# Public release checklist

ENKI is the internal codename. The public name, domain, and homepage are not chosen. Do this list before any public repository, crates.io publish, or container push. The shortlist in [ADR-001](adr/0001-architecture.md) (Orcavane, Shoalward, Orcatide) is a set of names to clear, not a winner.

v0.1 is the loopback and air-gap demo only. The scope is [docs/launch/v0.1-scope.md](launch/v0.1-scope.md). The public mirror flip gate is [docs/launch/public-mirror.md](launch/public-mirror.md).

## 1. Clear the name

- [ ] Trademark search for every candidate, in the classes that cover remote-access software.
- [ ] Domain availability for the chosen name, including the hostname that will replace `HOMEPAGE_URL`.
- [ ] Handle availability for the source host, the container registry, and the social accounts that will speak for the product.
- [ ] Written clearance recorded by the maintainer. Until that record exists, leave [`proto/src/brand.rs`](../proto/src/brand.rs) on the codename and keep `HOMEPAGE_URL` as `TBD`.

## 2. Swap the brand in one file

Edit only [`proto/src/brand.rs`](../proto/src/brand.rs):

| Constant | Pre-release value | At launch |
| --- | --- | --- |
| `CODENAME` | `ENKI` | Stays the internal codename |
| `DISPLAY_NAME` | `ENKI` | Cleared public name |
| `CLI_PREFIX` | `enki` | Lowercase public token |
| `CONFIG_DIR_NAME` | `enki` | Same token as `CLI_PREFIX` |
| `USER_AGENT_PREFIX` | `ENKI` | Public token used in the user-agent |
| `HOMEPAGE_URL` | `TBD` | The cleared HTTPS homepage |

`cargo test -p enki-proto --lib brand` must pass. The unit test rejects secrets and production URLs while the homepage is still the placeholder. Update that test in the same file when `HOMEPAGE_URL` becomes the real homepage, so the allowlist for the URL lives next to the constant.

Crates, tray labels, and CLI banners read these constants. A rename does not require an edit under `agent/src`, `relay/src`, `server/src`, or `guardian/src`.

These identifiers are not the brand. Leave them unless a separate schema decision says otherwise:

- Crate names (`enki-proto`, `enki-agent`, `enki-relay`, `enki-server`). ADR-001 keeps the workspace together until a real publish boundary.
- Wire domains (`enki-lease-v1`, `enki-enrollment-v1`, `enki-tuf-root-v1`) and frame magic `ENK1`. Changing them updates `proto/schema.snapshot` and is a compatibility break.
- The Unix account in the Dockerfiles and the OCI titles. Those packaging strings are listed in the next section so they are updated deliberately, not discovered later.

## 3. Discovery metadata

Today `publish = false` on the workspace. Flip it only after the brand swap.

- [ ] GitHub (or the public forge) description matches the README lead, and topics include the product area: remote desktop, mutual TLS, air-gap, local-first. Do not tag the uncleared shortlist names.
- [ ] crates.io package descriptions, `repository`, `homepage`, and `license = "Apache-2.0"` match `proto/src/brand.rs` and [LICENSE](../LICENSE).
- [ ] Container labels in [`deploy/Dockerfile.server`](../deploy/Dockerfile.server) and [`deploy/Dockerfile.relay`](../deploy/Dockerfile.relay): `org.opencontainers.image.title`, `description`, `licenses=Apache-2.0`, `source`, and `vendor`. `source` is `TBD` until the public repository URL exists.
- [ ] `deploy/docker-compose.airgap.yml` default Postgres user and database names, if they should follow `CLI_PREFIX`.
- [ ] README, SECURITY.md, and this checklist use the public name where a reader sees a product name, and they keep one sentence that ENKI was the pre-release codename.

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
- [ ] Help and version banners show the new `DISPLAY_NAME` and do not contain a leftover production URL.
