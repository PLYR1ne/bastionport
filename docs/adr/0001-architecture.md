# ADR-001: Foundational Architecture for the ENKI Remote Desktop Repository

- **Status:** Ratified
- **Date:** 2026-11-29
- **Ratifier:** Chadwick (Origin), sole ratifier under E8. Superseded in part by ADR-002.
- **Authority:** PLYR1 Build Doctrine v1.3.0 · Schema v0.4 · Origin: Chadwick
- **Council consensus:** Unanimous (Gemini, Claude, ChatGPT, Grok, Cursor)
- **Record:** `#enki-decisions`, 2026-11-29
- **Supersedes:** none
- **Superseded by:** none

## Context

ENKI is a private remote-desktop repository. The council locked the foundational shape in `#enki-decisions` under the PLYR1 Build Doctrine v1.3.0 and Schema v0.4. Chadwick ratified that record by directing this repository to land it before any Rust workspace crate exists.

The decision below is the ratified baseline. Later notes in the same thread that name a module path, a key-custody mechanism, or a permission matrix are recorded as `UNKNOWN` stubs. They do not amend the baseline and they do not block it.

## Decision

### 1. Repository shape and lineage

ENKI is a private Rust monorepo. The workspace crates are `proto/`, `agent/`, `relay/`, `server/`, and `guardian/`. Implementation is clean-room, on permissive crates only. There is no AGPL-3.0 fork. No RustDesk or MeshCentral code is copied (E10).

MeshCentral and RustDesk are design prior art only. Credit them in `CREDITS.md`, including Ylian Saint-Hilaire / Intel for MeshCentral.

CI fails on `proto/` schema drift. A future multi-repo split happens only after a real publish boundary exists, and it preserves the `proto/` interfaces.

### 2. Relay, control plane, and identity

Device agents dial out only. The transport is mTLS gRPC/WSS. The relay is Rust and metadata-only: it does not store payloads, and session keys are end to end. QUIC is deferred. The control plane is Rust with Postgres. The system can run fully air-gapped, with owner-held keys (E4).

Identity is an `IdentityProvider` trait with `authenticate`, `resolve_org`, and `revoke`. The sovereign default is a single-binary, Postgres-backed local issuer, so an air-gapped site boots with zero SaaS.

That local issuer is the only `IdentityProvider` implementation permitted on the bootstrap path. Google, Microsoft Entra, and Keycloak ship strictly as OIDC bridges in `bridges.yaml`, with explicit exit criteria, and only after offline device enrollment works end to end. A bridge asserts identity. It is never the system of record. The control plane owns accounts, roles, and org membership. Bridges stay disabled until their exit criteria are met.

Device enrollment uses a separate org-bound token tied to the device key. That token never routes through the `IdentityProvider` trait. An IdP compromise cannot become a device-enrollment compromise.

### 3. Client security, T0–T3 leases, and telemetry

Signed binaries boot in enrollment-only mode until they are org-bound. Screen and input stay unreachable while the agent is unenrolled. A visible tray always displays the enrolled org name and the active lease. The tray can display a lease. It cannot approve one.

E12. Superseded in part by ADR-002.

T0–T3 lease state works as follows. The control plane issues signed leases. Postgres is the source of truth for issuance and revocation. The Rust agent deterministically verifies signature, expiry, tier, and scope with no network round-trip. The agent may cache only the last accepted lease, the key pin, and a generation counter. It never mints a lease, raises a tier, or bypasses revocation.

Fail-closed rules:

- Expiry is deny.
- A backward clock jump is deny.
- There is no auto-chaining.
- There is no silent offline grace period.
- While offline, the agent never escalates capability. It can only maintain or reduce the effective tier of the last valid lease.
- Clock-skew tolerance is the named constant `MAX_CLOCK_SKEW_SECS = 30`. It is code, not a runtime config flag.

Transport is mTLS with certificate pinning. There is no insecure-mode flag, no installer-planted root certificate, and no portable Windows mode. DLL search is safe. Telemetry is compiled out by default, behind a non-default Cargo feature.

### 4. Supply chain, signing, and Guardian

Humans sign the TUF root and targets offline, with a threshold. Updates are TUF-style and opt-in, with rollback and key rotation. A device that misses a rotation overlap must re-enroll.

CI produces reproducible-build verification, an SBOM, and a cosign attestation. Actions are pinned by SHA. CI never holds a key that mints a signature the agent trusts. Depot CI cannot use keyless Sigstore; [ADR-003](ADR-003-depot-provenance.md) records the Depot-held cosign key, which is not an agent trust root.

Guardian is strictly read plus branch/PR-only. It cannot merge, sign, or read secrets. That boundary is enforced by repository RBAC, a separate service account, and branch protection. It is not an agent-prompt convention.

### 5. Hard pre-MVP launch gates

All three gates are required before MVP launch. No trusted update channel ships until the third gate is written and verified.

1. **Session recordings.** The agent encrypts to an org-held public key before upload. The relay and the control plane store ciphertext only. The private key stays with the org.
2. **Relay abuse protection.** Per-org rate limits apply to rendezvous metadata and connection attempts, before any frame is forwarded. Frame contents are never inspected.
3. **Key hierarchy and revocation.** A key-hierarchy and compromise/revocation runbook is written and verified before any trusted update channel ships.

### 6. Licensing and naming

The license is Apache-2.0, with attribution in `CREDITS.md`. Patented video codecs stay behind a plugin boundary so the Apache core stays clean.

ENKI remains the internal codename. The public name is deferred until trademark clearance, before any public release. The shortlist is Orcavane, Shoalward, and Orcatide.

## Consequences

- An air-gapped site can boot on the local issuer alone. Cloud identity is a later bridge, not a dependency.
- Lease checks are deterministic Rust on the agent. A tray process or a web console cannot approve or raise a lease.
- The relay can rate-limit and forward without learning frame contents or session keys.
- Guardian cannot ship a build. CI cannot mint an agent-trusted signature.
- `proto/`, `agent/`, `relay/`, `server/`, and `guardian/` are named by this ADR and are intentionally absent from the change that records it.
- OIDC bridges in `bridges.yaml` stay disabled until offline enrollment works end to end.

## Open stubs (G3)

These points were raised while the record was ratified. Each is `UNKNOWN`. None of them changes the decision above. Follow-on ADRs name them. Do not solve them by editing a config flag into this baseline.

| Stub | Decided here | UNKNOWN until a follow-on ADR |
| --- | --- | --- |
| Clock skew | `MAX_CLOCK_SKEW_SECS = 30`, a named constant in agent code, never a runtime flag | The module path. Candidate only: `agent/src/lease.rs` |
| Relay limits | Per-org limits on rendezvous metadata and connection attempts, applied before any frame is forwarded | Per-device and per-IP limits as a second layer |
| Recording keys | Agent encrypts to an org-held public key; private key stays with the org; servers store ciphertext only | Custody (HSM, vault, or operator-held file) and the rotation procedure |
| Guardian RBAC | Read + branch/PR-only on this Origin repository; no merge, no signing, no secrets; separate service account and branch protection | The exact role names and branch-protection rules. Name them before any Guardian account is created |
| Audit ledger | Lease issuance and revocation, device enrollment, identity changes, and Guardian proposals are in scope for a control-plane record | Append-only enforcement, hash-chaining, and whether issuance fails closed when the ledger write fails |

## Explicit deferrals

- **QUIC.** v1 transport is outbound mTLS gRPC/WSS. A later ADR decides QUIC. This section is the dated record of the deferral.
- **Public name.** The shortlist in section 6 is not a selection.
- **Workspace crates.** The crate tree in section 1 lands in a later change, after this ADR is merged.

## Addendum (2026-12-06): Public name

- **Status:** Ratified
- **Date:** 2026-12-06
- **Decider:** Chadwick, repository owner
- **Council consensus:** Build and Grok backed Bastionport. Bastionward was the runner-up.
- **Amends:** Section 6 (Licensing and naming) and the public-name deferral under Explicit deferrals. The rest of this ADR is unchanged.

The public product name is Bastionport. ENKI stays the internal codename. The shortlist in section 6 (Orcavane, Shoalward, Orcatide) was not selected. Chadwick made the final call on 2026-12-06, following the council's consensus.

Preliminary search: Bastion collides with Azure Bastion. No blocking conflict was found for bastionport.

[`proto/src/brand.rs`](../../proto/src/brand.rs) carries the public strings. The display name and the user-agent prefix are `Bastionport`. The CLI prefix and the config directory are `bastionport`. The homepage is `https://darkport.one/#bastionport`. The brand allowlist accepts that exact homepage and rejects every other URL.

Crate names, installed binaries, `enki-*` package names, wire domains, frame magic `ENK1`, and the Unix service account stay as they are. `publish` stays false until a later release step.

The public repository is https://github.com/PLYR1ne/bastionport. The contact remains [dp@darkport.one](mailto:dp@darkport.one).
