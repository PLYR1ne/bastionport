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

Nothing in this repository is a derivative work of MeshCentral or RustDesk. Patented video codecs stay behind a plugin boundary and are not part of the Apache-2.0 core.

## Cryptographic crates

These are linked dependencies, not copied source. Each one is Apache-2.0, MIT, or BSD-3-Clause.

- `ed25519-dalek` and `x25519-dalek` (BSD-3-Clause), with `curve25519-dalek` and `zeroize` (BSD-3-Clause, and Apache-2.0 OR MIT).
- `chacha20poly1305` and `sha2` (Apache-2.0 OR MIT).
- `serde` and `thiserror` (Apache-2.0 OR MIT).
- `rustls` (Apache-2.0 OR ISC OR MIT) and `tokio-rustls` (Apache-2.0 OR MIT), with `ring` (ISC AND MIT AND OpenSSL) for the TLS handshake. The OpenSSL license is the permissive BSD-style license, not GPL.
- `tokio` (MIT) for the loopback runtime.
- `tokio-postgres` (Apache-2.0 OR MIT) for the local control-plane repository.
- `rcgen` (Apache-2.0 OR MIT), development only, for ephemeral test certificates.

`Cargo.lock` pins `zeroize_derive` to 1.4.3 so the workspace builds on the Rust 1.83 toolchain. Version 1.5.0 requires Rust 1.85. It also pins `time` 0.3.41 and `backtrace` 0.3.74 so transitive crates stay below the Rust 1.85 edition2024 break.
