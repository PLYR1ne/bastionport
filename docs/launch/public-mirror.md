# Public mirror

Recorded from the council consensus in `#enki-build` on 2026-12-06.

Origin stays the private write repository. The public mirror is a one-way GitHub repository. Commits move from Origin to GitHub. GitHub is not a write remote. The mirror keeps the full history. Do not squash it.

## Flip gate

Flip the mirror only when every item below is true.

- [x] Chadwick has recorded name clearance (2026-12-06, [ADR-001 addendum](../adr/0001-architecture.md)).
- [ ] A full-history secret scan with trufflehog or gitleaks is clean. If the scan finds a secret, stop for Chadwick. Do not publish the mirror, and do not rewrite history in this step.
- [ ] `LICENSE` is Apache-2.0 and `CREDITS.md` is present.
- [ ] `SECURITY.md` states the coordinated disclosure window: 90 days from maintainer acknowledgment, contact `dp@darkport.one`, maintainers may shorten the window for active exploitation, and a reporter may request one 14-day extension.
- [ ] [ADR-001](../adr/0001-architecture.md) is merged.
- [ ] The three pre-MVP gates are verified: session recordings, relay abuse limits, and the key hierarchy. Re-check them with [the public release checklist](../public-release-checklist.md).

Files a reviewer opens for the last four items:

- License: [LICENSE](../../LICENSE). Credits: [CREDITS.md](../../CREDITS.md).
- Disclosure window: [SECURITY.md](../../SECURITY.md).
- Recordings: `agent/tests/launch_gates.rs` and `server/tests/airgap_lifecycle.rs`.
- Relay abuse limits: `relay/tests/rate_limit.rs`.
- Key hierarchy: [docs/security/key-hierarchy-and-revocation.md](../security/key-hierarchy-and-revocation.md) and [docs/security/key-ceremony-runbook.md](../security/key-ceremony-runbook.md).
