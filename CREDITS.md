# CREDITS

ENKI is licensed under the Apache License, Version 2.0, as ratified in [ADR-001](docs/adr/0001-architecture.md). The license text lands with the first code change.

This repository is a clean-room implementation. The projects below are design prior art only. No source from either project is copied into this tree, and neither project is a dependency. Similarity of ideas (an outbound agent, a rendezvous relay, org enrollment, signed updates) is acknowledged here so the lineage stays explicit (E10).

## MeshCentral

- **Project:** [MeshCentral](https://github.com/Ylianst/MeshCentral)
- **Author:** Ylian Saint-Hilaire
- **Copyright holder named on the upstream license:** Intel Corporation
- **Upstream license:** Apache License 2.0
- **Role in ENKI:** design prior art only
- **Not taken:** source code, trademarks, installer behavior, or certificates

## RustDesk

- **Project:** [RustDesk](https://github.com/rustdesk/rustdesk)
- **Upstream license:** GNU Affero General Public License v3.0
- **Role in ENKI:** design prior art only
- **Not taken:** source code. ADR-001 rejects an AGPL-3.0 fork. RustDesk is not linked, vendored, or translated into this repository.

## Statement

Nothing in this repository is a derivative work of MeshCentral or RustDesk. Permissive third-party crates, when they arrive, will be credited with their own notices. Patented video codecs stay behind a plugin boundary and are not part of the Apache-2.0 core.
