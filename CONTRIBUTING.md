# Contributing

This is a clean-room Rust workspace. Read [ADR-001](docs/adr/0001-architecture.md) before changing protocol types, lease rules, or identity boundaries.

## Clean-room rule (E10)

MeshCentral and RustDesk are design prior art. Credit them in [CREDITS.md](CREDITS.md). Do not copy, translate, or vendor their source. Do not add an AGPL-3.0 or GPL dependency. Direct dependencies stay inside Apache-2.0, MIT, BSD, and ISC. Guardian's allowlist in `guardian/src/check.rs` is the machine-checked list. A new crate belongs on that list only after its license is confirmed, and the lockfile must stay free of forbidden packages.

## Permissive-dependency policy

- Pin direct crates in the workspace `Cargo.toml` and commit `Cargo.lock`.
- Keep the default feature set of `enki-agent` empty. The `telemetry` feature stays empty.
- Do not add an ungated outbound client. Loopback mutual TLS in `proto` remains the air-gap path. Production sockets and real device backends (screen capture, input injection) are allowed only in `agent/src/policy_engine.rs`, `server/src/policy_engine.rs`, or `relay/src/policy_engine.rs`, and only when that file names the lease, pinned identity, audit log, kill switch, egress allowlist, mTLS, and canary controls from [ADR-002](docs/adr/ADR-002-automated-governance.md).
- `rcgen` is a development dependency for ephemeral test certificates. It is not part of the runtime binaries.

## Guardian boundaries

Guardian is read-only. It reports on a branch or pull request. It cannot merge, sign, or read secrets. That boundary is repository RBAC, a separate service account, and branch protection. It is not a prompt convention. A human does not click merge. The automerge job in [ADR-002](docs/adr/ADR-002-automated-governance.md) merges when the gates pass. `guardian gates` only evaluates a snapshot.

`guardian audit` checks the Apache-2.0 license, the workspace members, the permissive dependency allowlist, `MAX_CLOCK_SKEW_SECS = 30`, `bridges.yaml`, [docs/security/key-hierarchy-and-revocation.md](docs/security/key-hierarchy-and-revocation.md), the absence of insecure TLS bypasses, and `proto/schema.snapshot`.

The agent library must not read process environment variables. Clock skew stays a code constant. `agent/src/main.rs` may read argv for the CLI and still may not read the environment.

## Local verification

From the repository root, with Rust 1.83:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p guardian -- audit
```

All three must pass with no warnings before a change is ready for review. `guardian audit` exits 0 on a clean tree and non-zero when policy fails.

Useful binary checks:

```bash
cargo run -p enki-agent -- --help
cargo run -p enki-agent -- status
cargo run -p enki-relay -- check
cargo run -p enki-server -- check --bridges bridges.yaml
cargo run -p guardian -- --version
```

## Names

The public product name is Bastionport. ENKI is the internal codename. User-facing names live in [`proto/src/brand.rs`](proto/src/brand.rs): display name and user-agent prefix `Bastionport`, CLI prefix and config directory `bastionport`, homepage `https://darkport.one/#bastionport`. Do not sprinkle a second product name through the crates. Crate names, installed binaries (`enki-agent`, `enki-relay`, `enki-server`), and the Unix service account stay `enki`. `publish` stays false. Wire domains (`enki-lease-v1`, frame magic `ENK1`) are protocol identifiers. Changing them is a schema change and updates `proto/schema.snapshot` in the same commit. A brand rename does not change those domains. The contact is [dp@darkport.one](mailto:dp@darkport.one). The public repository is https://github.com/PLYR1ne/bastionport.
