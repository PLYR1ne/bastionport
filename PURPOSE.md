# PURPOSE

Bastionport is a clean-room, local-first remote desktop. ENKI is the internal codename. An organization runs its own control plane, holds its own keys, and can boot with no SaaS identity provider. Device agents dial out over mutual TLS. A metadata-only relay forwards opaque frames. Session keys stay end to end. The device, not a tray or a console, enforces what an active lease allows.

## Doctrine anchor

- **Authority:** PLYR1 Build Doctrine v1.3.0
- **Schema:** v0.4
- **Origin:** Chadwick
- **Public repository:** https://github.com/PLYR1ne/bastionport
- **Codename:** ENKI (internal)
- **Foundational decision:** [ADR-001](docs/adr/0001-architecture.md), ratified 2026-11-29

Chadwick owns the repository. E8's human merge click and E12's outright ban on production connectivity are superseded in part by [ADR-002](docs/adr/ADR-002-automated-governance.md). This file states the mission those decisions serve. The architecture lives in ADR-001, except those two items.

## Mission

Give an organization a remote-desktop path it can run air-gapped, with owner-held keys, deterministic lease enforcement on the device, and no hidden control channel.

## Non-goals

- Forking MeshCentral, RustDesk, or any other AGPL-3.0 tree, or copying their code (E10). Design prior art is credited in [CREDITS.md](CREDITS.md).
- Making Google, Microsoft Entra, or Keycloak the identity system of record. They are OIDC bridges in [`bridges.yaml`](bridges.yaml), disabled until offline device enrollment works end to end.
- Enrolling a device through the identity provider. Enrollment is a separate org-bound token tied to the device key.
- Offline grace, auto-chaining, or an agent that mints or raises a lease. Expiry or a backward clock jump is deny. Clock skew is `MAX_CLOCK_SKEW_SECS = 30` in code, not a config flag.
- A relay that stores payloads, inspects frames, or terminates session keys. QUIC is deferred.
- Guardian merging, signing, holding secrets, or pushing a protected branch. A human click is not the merge path. The automerge workflow in ADR-002 merges a pull request after the gates pass, and that workflow is not Guardian.
- CI minting a signature the agent trusts. Humans threshold-sign TUF root and targets offline.
- Telemetry in the default build, an insecure-mode flag, installer-planted root certificates, or patented video codecs inside the Apache-2.0 core.
- Treating ENKI as the public product name. Bastionport is the public name, decided 2026-12-06 by the owner on the council's consensus. ENKI stays the internal codename. Crate names, binaries, and the Unix service account stay `enki`.

## License

Apache-2.0, as ratified in ADR-001. The license text lands with the first code change. Attribution for design prior art is in [CREDITS.md](CREDITS.md).
