# Key hierarchy and revocation

Status: pre-MVP launch gate 3, written against [ADR-001](../adr/0001-architecture.md).
This runbook is the hierarchy, the rotation overlap rule, and the compromise procedure for every key the agent can trust. Custody of the org recording private key (HSM, vault, or an operator-held file) stays the ADR-001 `UNKNOWN` stub. The rule below does not depend on which of those holds the bytes.

No trusted update channel ships until this document and the offline verifier agree. The verifier lives in `proto/` and `agent/`. It does not fetch metadata. The caller presents bytes the device already has.

## Hierarchy

Each class has one job. A signature or ciphertext from one class is not accepted as another.

| Class | Algorithm | Where the private key lives | What it authorizes |
| --- | --- | --- | --- |
| offline threshold TUF root and targets | Ed25519, M-of-N | Human holders, offline. Root and targets use the same threshold set in this gate. | Opt-in root rotations and targets metadata. The agent trusts no other update signature. |
| Org recording key | X25519 | Public key on enrolled agents. Private key stays with the org. | Decrypting session-recording envelopes. Relay and control plane store ciphertext only. |
| Control-plane lease signing key | Ed25519 | Control plane only. Distinct from the enrollment key. | T0–T3 leases and revocation notices. The agent pins the verifying key and never mints a lease. |
| Org-bound device enrollment key | Ed25519 | Control plane only. Not an `IdentityProvider` credential. | Enrollment tokens bound to an org id and a device public key. |
| Per-device mTLS identity key | Ed25519 | On that device. The enrollment token names the public key. | Device identity on the outbound mTLS channel, and the key the enrollment token is bound to. |

An identity session is not a key in this table. `IdentityProvider::authenticate` proves a person. It cannot mint an enrollment token, a lease, a recording seal, or a TUF signature.

## CI separation

CI produces reproducible-build verification, an SBOM, and a cosign attestation over an in-toto SLSA v1 statement. Actions are pinned by SHA. On Depot CI the attestation key is the `COSIGN_PRIVATE_KEY` secret, not an OIDC certificate. The offline ceremony for the TUF shares is [key-ceremony-runbook.md](key-ceremony-runbook.md). Operators check a tagged binary with [../deploy/verify-release.md](../deploy/verify-release.md). The Depot choice is [ADR-003](../adr/ADR-003-depot-provenance.md).

CI never holds a key that mints an agent-trusted signature. That forbids the CI environment from holding any of the following:

- a share of the offline threshold TUF root or targets keys
- the org recording private key
- the lease signing private key
- the device enrollment private key
- a per-device mTLS private key

A cosign attestation is not an agent trust root. The agent does not verify CI attestations as updates. Guardian does not sign and does not read these keys.

## Rotation overlap

Every rotation publishes the new key while the previous key still verifies. The window is the overlap. A device that does not observe the overlap is outside the chain of trust and must re-enroll. Re-enrollment is a new org-bound device token plus a fresh pin of the current TUF root. It is not an automatic update and it is not an identity-provider login.

The TUF verifier enforces the overlap in code. Root metadata carries `overlap_floor`. A device whose pinned root version `v` is offered root version `n` is accepted only when `overlap_floor <= v < n`, the new root is inside its validity window, and both thresholds sign it: M-of-N of the pinned keys and M-of-N of the new keys. Versions are strictly increasing. `n <= v` is a rollback and is rejected. `v < overlap_floor` returns `MustReenroll` and does not move the pin. Expiry is `now >= expires_at`. There is no grace and no clock-skew allowance on update metadata. Lease skew (`MAX_CLOCK_SKEW_SECS = 30`) does not apply here.

The same overlap rule applies to the other classes, as an operator procedure:

- **Recording key.** During the overlap, agents seal to the new public key and the org keeps the previous private key until every archived envelope from that key has aged out. A device that never receives the new public key must re-enroll. The relay still cannot decrypt either generation.
- **Lease signing key.** The control plane signs with the new key while agents that still hold the previous pin can be given a signed pin update inside the overlap. A device that misses that window must re-enroll. The agent never raises a tier to paper over a stale pin.
- **Device enrollment key.** New tokens are signed by the new key. Tokens already issued by the previous key stay valid until they expire or are revoked. A device that misses the overlap must re-enroll. An identity session is not a substitute.
- **Per-device mTLS key.** Rotating the device key is re-enrollment. The new public key is bound into a new org-bound token. The previous device key is retired with that token.

A missed overlap is never repaired by widening expiry, by a grace period, or by copying a key into CI.

## Compromise and revocation

Do these in order. Do not skip the "stop trusting" step because a replacement key already exists. Record each step in the control-plane audit scope from ADR-001 (issuance, revocation, enrollment, identity). The audit ledger's hash-chain is still an `UNKNOWN` stub; the actions below are not optional because of that.

### Offline threshold TUF root and targets keys

1. Confirm which shares are exposed. One share below the threshold is a containment event. A threshold of shares, or a signed metadata file the holders did not produce, is a compromise.
2. Stop publishing targets. Devices keep enforcing the last valid root; they do not fetch.
3. Holders who still control a threshold of the current keys sign a successor root whose `overlap_floor` is the oldest version still in the live overlap, with a new key set. The successor is signed by both thresholds.
4. If a threshold of the current keys is gone, no device can authenticate a successor. Publish the successor only as an enrollment artifact. Every device must re-enroll and pin that root. Do not lower the threshold to make the lost shares sufficient.
5. Retire the exposed shares. A share that missed the ceremony is destroyed, not kept "just in case."
6. Re-issue targets under the new root. A targets file signed only by the retired keys must fail verification.

### Org recording key

1. Treat every envelope sealed to the exposed private key as readable by the holder of that key. The relay and the control plane already store only ciphertext; they have nothing further to delete to "unencrypt" a leak.
2. Generate a new org recording key offline. Distribute only the public key, through the same path agents use for enrollment configuration.
3. Keep the exposed private key only as long as the org still needs to decrypt envelopes sealed before the cut, and only on the org side. Do not import it into the relay or the control plane to "help" decryption.
4. After the archive window, destroy the exposed private key. Devices that never installed the new public key must re-enroll.
5. A lease-key rotation does not rotate this key. A TUF rotation does not rotate this key.

### Lease signing key

1. Stop issuing leases with the exposed key. Raise revocation floors for leases that key signed and the org no longer accepts. The agent applies a signed revocation only when the pin it still trusts verifies that revocation.
2. If the agent pin still matches the exposed key, the control plane cannot revoke those devices with that same key and expect the revocation to mean "this key is dead." Move the trust pin.
3. Sign a replacement lease key inside the overlap for devices that can take the pin update. Devices outside the overlap must re-enroll. Issue their next lease only under the new key, after the new enrollment token is in place.
4. Destroy the exposed private key after the overlap closes. Do not leave it on the control plane as a second active signer.
5. Confirm the replacement public key is not the enrollment public key. The control plane refuses to boot when those seeds match.

### Device enrollment key

1. Stop issuing enrollment tokens with the exposed key. Tokens already in the store stay subject to expiry and to an explicit revocation of that token record.
2. An identity compromise is not this event, and this event is not fixed by revoking identity sessions. Check that no enrollment token was minted from a session id.
3. Stand up a new enrollment key, different from the lease key. Devices that present a token the new key does not verify must re-enroll. Do not accept the old signature "for a grace period."
4. Destroy the exposed private key once replacement tokens exist for the devices the org still wants enrolled.

### Per-device mTLS identity key

1. Revoke that device's enrollment token and raise the lease revocation floor for that device. Screen and input on that agent fail closed without a live lease.
2. The device generates a new mTLS key locally. The org issues a new enrollment token bound to the new public key. The old public key does not satisfy the new token.
3. If the device cannot prove it still holds an unexposed key, the org does not reuse the old token. Re-enrollment is the whole procedure.
4. A stolen device that misses this exchange is just unenrolled. Do not push a lease to the old device key to "keep the session up."

## What the code checks

- Recording envelopes authenticate the header and the ciphertext. The wrong org key fails. A flipped ciphertext byte or a flipped header byte fails AEAD verification. `open_recording` is the org-side helper.
- Root and targets verification is M-of-N Ed25519, offline, with a monotonic version check and a hard expiry.
- A pinned root version outside the rotation overlap returns `MustReenroll`.
- CI is not a signer in any of these checks.
