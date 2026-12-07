# Local-first remote desktop

An organization runs its own control plane, holds its own keys, and can boot with no SaaS identity provider. Device agents dial out over mutual TLS. A metadata-only relay forwards opaque frames. Session keys stay end to end. The device, not a tray or a console, decides what an active lease allows.

**Bastionport** is the public product name. ENKI is the internal codename. The owner decided the name on 2026-12-06 on the council's consensus. Display strings, the CLI prefix, the config directory, the user-agent token, and the homepage all come from [`proto/src/brand.rs`](proto/src/brand.rs). The public repository is [github.com/PLYR1ne/bastionport](https://github.com/PLYR1ne/bastionport). Installed binaries and the Unix service account stay `enki`. See [the public-release checklist](docs/public-release-checklist.md).

The license is [Apache-2.0](LICENSE). Design prior art is credited in [CREDITS.md](CREDITS.md). No RustDesk or MeshCentral code is in this tree.

**Mission and stewardship.** Bastionport is stewarded by The Dark Port Stewardship and built by PLYR1. The Dark Port Stewardship is a Wyoming unincorporated nonprofit association organized for social welfare and public benefit under section 501(c)(4) of the Internal Revenue Code. It has applied for federal tax-exempt recognition; that recognition has not yet been granted. Contributions to The Dark Port Stewardship are not tax-deductible as charitable donations. See [docs/MISSION.md](docs/MISSION.md) for why it exists, how it is governed, and how it plans to sustain itself, or write to [dp@darkport.one](mailto:dp@darkport.one).

## Why this shape

- **Local-first.** The sovereign identity issuer is a single binary. Google, Microsoft Entra, and Keycloak are OIDC bridges in [`bridges.yaml`](bridges.yaml). They ship disabled (`file_enabled: false`) and they are never the system of record.
- **Air-gap.** An operator can boot the stack with no path to the public internet. The air-gap commands bind `127.0.0.1`. Production may dial real networks and wire real devices only through the policy engine and leases in [ADR-002](docs/adr/ADR-002-automated-governance.md). The relay and the control plane do not phone home.
- **Deterministic leases.** The control plane signs a lease. The agent checks the signature, the expiry, the tier, and the scope locally. Expiry is deny. A backward clock jump is deny. There is no offline grace and no auto-chaining. Clock skew is the code constant `MAX_CLOCK_SKEW_SECS = 30`, not a configuration flag.
- **Enrollment is not login.** A device joins with an org-bound token tied to the device key. That token does not travel through the identity provider. An identity-provider compromise does not become a device-enrollment compromise.

## Architecture

```mermaid
flowchart LR
  subgraph org [Operator site]
    Agent[Device agent]
    Server[Local control plane]
    Relay[Metadata relay]
    Postgres[(Postgres on loopback)]
    Agent -->|outbound mutual TLS| Server
    Agent -->|outbound mutual TLS| Relay
    Server --> Postgres
  end
  Server -.->|OIDC bridges disabled| IdP[External identity providers]
```

Agents dial out. The relay stores routing metadata and rate-limits rendezvous and connection attempts before it forwards a frame. It does not store payloads and it does not learn session keys. The control plane issues enrollment tokens, leases, and revocations. Postgres is the system of record for those records when the operator applies the embedded migrations. The default process keeps Postgres out of the binary and can still boot the in-memory issuer for a local check.

Screen capture and input injection stay unreachable while the agent is in enrollment-only mode. A visible tray shows the product name, the enrolled org, and the active lease. The tray cannot approve a lease.

## Quickstart

Requirements: Rust 1.83 and a working Cargo lockfile. No network is required at runtime.

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p guardian -- audit
cargo run -p enki-agent -- status
cargo run -p enki-relay -- check
cargo run -p enki-server -- check --bridges bridges.yaml
```

`enki-agent status` prints the enrollment-only boot state and an empty tray snapshot. `enki-relay check` validates the per-org rate limits and the loopback listen address. `enki-server check` validates `bridges.yaml` and the embedded migrations. `guardian audit` is read-only and exits 0 only when the workspace policy is clean.

`enki-relay serve` and `enki-server serve` bind `127.0.0.1` and refuse to listen without mutual-TLS material. The server persists identity, enrollment, leases, revocations, and audit rows through Postgres when `--postgres-dsn` names `127.0.0.1`. `--in-memory` is an explicit test mode and does not survive a restart. The air-gapped bundle is in [`deploy/`](deploy/README.md).

## Security guarantees

- Transport is mutual TLS with an explicit SPKI pin. There is no insecure-mode flag.
- Telemetry is a non-default Cargo feature with an empty dependency list. The default build does not compile a sink.
- The agent may cache only the last accepted lease, the key pin, and a generation counter. It never mints a lease or raises a tier while offline.
- Session recordings are sealed to an org-held public key before upload. The relay and the control plane store ciphertext only.
- Updates are TUF-style and opt-in. The agent verifies metadata it already has. It does not fetch. A missed rotation overlap forces re-enrollment.
- CI produces an SBOM, an in-toto SLSA v1 statement, and a cosign signature when the Depot cosign secrets are set. It does not hold a key the agent trusts. Verification is [docs/deploy/verify-release.md](docs/deploy/verify-release.md).
- Guardian can read the tree and report on a branch or pull request. It cannot merge, sign, or read secrets. Pull requests merge through the ADR-002 automerge job when its gates pass, with no separate human click.

The reporting process and the explicit non-goals are in [SECURITY.md](SECURITY.md). The key hierarchy and revocation runbook is [docs/security/key-hierarchy-and-revocation.md](docs/security/key-hierarchy-and-revocation.md). The offline TUF ceremony is [docs/security/key-ceremony-runbook.md](docs/security/key-ceremony-runbook.md). The ratified architecture is [ADR-001](docs/adr/0001-architecture.md).

## Layout

| Path | Role |
| --- | --- |
| `proto/` | Shared types, wire schema, and [`brand.rs`](proto/src/brand.rs) |
| `agent/` | Enrollment gate, lease verification, tray snapshot |
| `relay/` | Metadata broker and per-org limits |
| `server/` | Local identity, enrollment, and lease issuance |
| `guardian/` | Read-only policy audit |
| `deploy/` | Air-gapped compose bundle |

## License

Apache License 2.0. See [LICENSE](LICENSE) and [CREDITS.md](CREDITS.md).
