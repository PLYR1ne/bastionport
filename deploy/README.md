# Air-gapped deployment

This bundle runs Bastionport: Postgres, the local control plane, and the metadata relay on a Docker network with `internal: true`. ENKI is the internal codename. The public repository is https://github.com/PLYR1ne/bastionport. Questions go to [dp@darkport.one](mailto:dp@darkport.one). Containers on that network have no route off the host. The Postgres port is published on `127.0.0.1` only. No password, seed, or certificate is committed.

Before carrying the bundle, run [`deploy/smoke-airgap.sh`](smoke-airgap.sh). It reads this compose file, the Dockerfiles, and `CLI_PREFIX` in [`proto/src/brand.rs`](../proto/src/brand.rs). It checks the internal network, the non-root `USER`, the loopback publish, and the named Postgres volume that keeps data across a container restart. It does not start Docker and it does not open a socket.

The Unix service account and the default database name stay `enki`. They do not follow `CLI_PREFIX` (`bastionport`) in [`proto/src/brand.rs`](../proto/src/brand.rs). Bastionport is the product name. ENKI is the internal codename.

## 1. Produce images where the network is allowed

The Dockerfiles are multi-stage. The build stage uses the Rust 1.83 toolchain and `cargo build --locked --release`. The runtime stage is Debian bookworm-slim and runs as the unprivileged `enki` user.

On a machine that can pull base images and crates.io:

```bash
docker compose -f deploy/docker-compose.airgap.yml build
docker save postgres:16.6-bookworm enki-airgap-server enki-airgap-relay -o enki-airgap-images.tar
```

Carry `enki-airgap-images.tar` to the air-gapped site and load it:

```bash
docker load -i enki-airgap-images.tar
```

The running containers do not need a registry.

## 2. Set the database password

Export a password in the operator environment. Do not write it into the compose file or into git.

```bash
export ENKI_POSTGRES_PASSWORD='replace-with-an-operator-secret'
export ENKI_POSTGRES_USER=enki
export ENKI_POSTGRES_DB=enki
```

## 3. Boot the stack and confirm the checks

```bash
docker compose -f deploy/docker-compose.airgap.yml up
```

Postgres stays up and answers only on `127.0.0.1:5432`. The server container runs `check` against the baked-in `bridges.yaml` (`file_enabled: false`) and exits 0. The relay container then runs `check`, prints the loopback listen address and the per-org limits, and exits 0. A non-zero exit means the bundle is not safe to enroll against.

Apply the embedded schema from the operator host, still on loopback:

```bash
psql "host=127.0.0.1 user=enki dbname=enki" -f server/migrations/0001_init.sql
psql "host=127.0.0.1 user=enki dbname=enki" -f server/migrations/0002_recordings.sql
psql "host=127.0.0.1 user=enki dbname=enki" -f server/migrations/0003_audit.sql
```

`enki-server serve` then opens that database when `--postgres-dsn` names `127.0.0.1`. Identity, enrollment, leases, revocations, and audit rows survive a restart. A DSN whose host is not `127.0.0.1` is rejected. `--in-memory` is a test mode and is not the air-gap deployment.

## 4. Hold the keys outside the image

Generate two different 32-byte seeds on the operator machine. The control plane refuses to boot when they match. Keep them in a directory that is not part of the git tree and not copied into the image.

```bash
mkdir -p /var/lib/enki/keys
head -c 32 /dev/urandom > /var/lib/enki/keys/lease.seed
head -c 32 /dev/urandom > /var/lib/enki/keys/enrollment.seed
```

Mutual TLS material is also operator-held:

| File | Contents |
| --- | --- |
| `server.der` | Server certificate, DER |
| `server.pkcs8` | Server private key, PKCS#8 DER |
| `client.pin` | One line, hex SHA-256 of the client certificate SubjectPublicKeyInfo |

The listener accepts only a client certificate whose SPKI pin matches `client.pin`. There is no mode that skips verification.

Start the long-running control plane by overriding the compose command and mounting those files read-only:

```bash
docker compose -f deploy/docker-compose.airgap.yml run --rm \
  -v /var/lib/enki/keys:/run/keys:ro \
  server \
  serve \
  --cert /run/keys/server.der \
  --key /run/keys/server.pkcs8 \
  --client-pin /run/keys/client.pin \
  --lease-seed /run/keys/lease.seed \
  --enrollment-seed /run/keys/enrollment.seed \
  --postgres-dsn "host=127.0.0.1 user=enki dbname=enki password=${ENKI_POSTGRES_PASSWORD}" \
  --port 7444
```

The process binds `127.0.0.1:7444` inside the network namespace. From the host, publish that port on `127.0.0.1` only if an operator on the same machine must reach it. Do not publish it on every interface.

The relay uses [`deploy/relay.config`](relay.config). `serve` fails closed until `identity_cert`, `identity_key`, and `client_pin` point at local files. The listen host in that file must stay `127.0.0.1`.

## 5. Enroll a device

Enrollment is a separate command from identity login. An authenticated session cannot be presented as a device token. A pinned certificate is not an operator.

On the mutual-TLS channel, the control plane accepts short text commands in the frame body. Issuance time comes from the server clock. A client `now` field is ignored.

1. `create-org` once, with `org`, `display_name`, `username`, and `password`. The org and the first admin are written in one transaction. If that write fails, no org remains and bootstrap can be retried. A later `create-org` returns `SetupClosed`.
2. `authenticate` with the admin username and password. This returns a random session id. It does not return an enrollment token.
3. `create-account`, `enroll`, `lease`, `revoke`, and `revoke-leases` include `operator` set to a live admin session id. A missing session returns `Unauthenticated`. A member session returns `Forbidden`.
4. `enroll` also carries `org`, `device`, `device_public_key` (hex, 32 bytes), `ttl_secs`, and `generation`. The token is bound to that device key.
5. `lease` also carries `org`, `device`, `tier`, `scope`, `ttl_secs`, and `generation`. `revoke-leases` carries `org`, `device`, and `through`. A later lease whose generation is at or below that floor is refused, including after `enki-server serve` restarts against the same Postgres database.

The device agent starts in enrollment-only mode. Screen and input stay unreachable until `enki-agent` holds a verified org-bound token and a lease the local verifier accepts. Check a lease file offline with:

```bash
cargo run -p enki-agent -- verify-lease --file lease.txt
```

The file carries `now`. The agent does not fetch the lease and does not read a skew override. `MAX_CLOCK_SKEW_SECS` stays 30.

## 6. Key custody

Follow [docs/security/key-hierarchy-and-revocation.md](../docs/security/key-hierarchy-and-revocation.md).

- The lease seed and the enrollment seed stay on the control plane and must differ.
- The org recording private key never goes into the relay image, the server image, or Postgres. Agents seal to the public key. Servers store ciphertext.
- TUF root and targets keys stay with human holders, offline. This bundle does not ship a trusted update channel.
- CI does not hold any of these keys. Guardian does not read them.

Destroy a seed by deleting the operator file after the replacement overlap described in the runbook. Do not commit a replacement into git.
