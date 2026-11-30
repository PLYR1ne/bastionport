# Security

## Reporting a vulnerability

Report a suspected vulnerability privately to the repository maintainers. Do not open a public issue, pull request, or commit for an unfixed vulnerability.

This repository is still private and the public brand is not launched, so there is no public security mailbox yet. Use the private channel the maintainers already operate. After the public repository exists, use its private security-advisory flow. The homepage in [`proto/src/brand.rs`](proto/src/brand.rs) stays `TBD` until that launch, and it is not a place to send reports.

Give the affected component, the version or commit, and enough detail to reproduce the issue on loopback. Do not include live customer data, private keys, or session recordings.

## Coordinated disclosure

The coordinated disclosure window is **TBD** (ADR-001 open stub G3). Maintainers will name the number of days between a fix and any public discussion when the public security contact exists. Until that number is set, reporters wait for the maintainers' private reply before discussing the issue anywhere else.

## Threat model

The system assumes a hostile network between sites and a hostile process on any machine that is not the enrolled device or the operator's control plane.

- Device agents dial out. They do not accept inbound session setup from the open internet.
- The relay is metadata-only. It rate-limits rendezvous and connection attempts before forwarding a frame, and it does not inspect frame contents or hold session keys.
- Lease authority sits on the device. A tray, a web console, or a stolen identity session cannot mint or raise a lease.
- Identity, device enrollment, and lease signing use different keys. Enrollment tokens are org-bound and tied to the device key.
- Mutual TLS pins the peer's SubjectPublicKeyInfo. A custom certificate authority planted by an installer is not a trust path.
- Update metadata is threshold-signed offline. A device that misses a rotation overlap re-enrolls. CI attestation, including SLSA provenance, is not an agent trust root. The ceremony is [docs/security/key-ceremony-runbook.md](docs/security/key-ceremony-runbook.md).
- Session recordings are ciphertext to an org-held key. The private key stays with the org.

The full key classes, the overlap rule, and the compromise procedure are in [docs/security/key-hierarchy-and-revocation.md](docs/security/key-hierarchy-and-revocation.md). The architecture decision is [ADR-001](docs/adr/0001-architecture.md).

## What the default build refuses

- Insecure TLS verification, skipped client certificates, and an "insecure mode" flag.
- Telemetry. The `telemetry` feature is empty and is not in the default feature set.
- OIDC bridges. `bridges.yaml` keeps `file_enabled: false` until every exit criterion is met, and `server check` fails if that flag is turned on early.
- A configurable clock-skew window. `MAX_CLOCK_SKEW_SECS` is `30` in `agent/src/lease.rs`.
- Guardian merge, release signing, and secret access. Those powers are absent from the guardian crate and are enforced by repository RBAC, a separate service account, and branch protection.
- Ungated production network connections and unaudited device access. ADR-002 allows both only through the policy engine and a lease. Secrets and signing keys stay out of the repository. CI does not open an outbound connection except SHA-pinned actions, the locked Cargo fetch, the version-pinned Postgres image, and the Origin hosts named in ADR-002.

Pull requests do not wait on a human merge click. The automerge job merges when ADR-002's gates pass. Guardian still cannot merge.

## Non-goals

- A compatibility mode that disables certificate checks.
- A default telemetry sink, crash uploader, or phone-home channel.
- Treating Google, Microsoft Entra, or Keycloak as the system of record.
- Enrolling a device through an identity-provider session.
- Offline grace, auto-chaining, or an agent that mints a lease when the control plane is unreachable.
- A relay that terminates session keys or inspects frames to enforce policy.
- Shipping a trusted update channel before the key-hierarchy runbook and the offline verifier agree.
- Publishing under the ENKI codename. The public name lands through [`proto/src/brand.rs`](proto/src/brand.rs) after trademark clearance.
