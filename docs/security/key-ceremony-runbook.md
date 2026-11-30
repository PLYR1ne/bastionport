# Offline M-of-N Ed25519 key ceremony

Status: operator runbook for the TUF root and targets keys in [the key hierarchy](key-hierarchy-and-revocation.md).
This ceremony is offline. The machine that sees a private key has no route to a network. CI does not attend, and it does not hold a share.

There is no ceremony binary in this repository. Holders call the same functions the verifier uses. The regression drill is `server/tests/airgap_lifecycle.rs`, test `air_gapped_lifecycle_covers_enrollment_lease_relay_recording_and_updates`. That test does not open a socket.

## Roles and types

| What | Where |
| --- | --- |
| Root metadata | `enki_proto::RootMetadata` — `version`, `issued_at`, `expires_at`, `overlap_floor`, `threshold`, `keys` |
| Signed root | `enki_proto::SignedRoot` and `enki_proto::ThresholdSignature` |
| Canonical root bytes | `enki_proto::root_signing_bytes`. Domain string `enki_proto::UPDATE_ROOT_DOMAIN` (`enki-tuf-root-v1`) |
| Quorum check | `enki_proto::verify_threshold` against `enki_proto::sorted_root_keys` |
| Sign | `enki_proto::sign_root` for a root, `enki_proto::sign_targets` for targets |
| Targets bytes | `enki_proto::targets_signing_bytes`. Domain `enki_proto::UPDATE_TARGETS_DOMAIN` (`enki-tuf-targets-v1`) |
| Device pin | `enki_agent::UpdateVerifier::pin_initial`, reached from `Agent::pin_update_root` |
| Rotation | `UpdateVerifier::verify_root`, reached from `Agent::verify_root_update` |
| Refusal | `enki_agent::UpdateError`. `Rollback`, `MustReenroll`, `Expired`, and `ThresholdNotMet` do not move the pin |

`threshold` is M. `keys` has N distinct Ed25519 public keys. M is at least 1 and at most N. N is at most `enki_proto::MAX_THRESHOLD_KEYS` (16). The lifecycle test uses M = 2 and N = 3.

A signature counts only when its public key is in the set being checked and the Ed25519 signature verifies. A key that is not in that set is ignored, so one signature list can carry both the previous quorum and the new one. A bad signature from a key that is in the set fails closed (`UpdateSignError::BadSignature`). A repeated public key in the list is `UpdateSignError::DuplicateSignature`. Fewer than M valid signatures is `UpdateSignError::ThresholdNotMet`.

Key order does not change the signed bytes. `root_signing_bytes` sorts the public keys before encoding.

## 1. Generate the root keys

Do this on the air-gapped machine. Each holder generates their own key. The 32-byte seed is the private key. It stays on that holder's media.

1. Draw 32 bytes from the local CSPRNG. Do not use a seed from CI, from the control-plane lease seed, or from the enrollment seed.
2. Load it as an Ed25519 key (`ed25519_dalek::SigningKey::from_bytes`, re-exported as `enki_proto::SigningKey`).
3. Record `verifying_key().to_bytes()` (32 bytes). That public key is the only byte that leaves the holder's media.
4. Repeat until N public keys are on the ceremony sheet. Reject a duplicate. The lifecycle fixture uses seeds `[41u8; 32]`, `[42u8; 32]`, and `[43u8; 32]` as stand-ins. A real ceremony does not use those seeds.

Agree M before anyone signs. The lifecycle test sets `threshold: 2`.

## 2. Sign the initial root

Build a `RootMetadata`:

- `version` = 1
- `overlap_floor` = 1
- `issued_at` < `expires_at`. Both are unix seconds. Expiry is `now >= expires_at` on the device. There is no grace and no clock-skew allowance. `MAX_CLOCK_SKEW_SECS` does not apply to update metadata.
- `threshold` = M
- `keys` = the N public keys

`sorted_root_keys` rejects version 0, an `overlap_floor` of 0, an `overlap_floor` above `version`, an expiry at or before `issued_at`, a threshold of 0, and a threshold above the key count.

At least M holders sign. Call `sign_root(&metadata, &signers)` with those M secret keys present on the air-gapped machine one at a time, or collect detached signatures over `root_signing_bytes` and assemble a `SignedRoot`. `sign_root` sorts signatures by public key and drops a duplicate key.

Check the result before it leaves the room:

```text
verify_threshold(root_signing_bytes(&root), &signatures, &keys, threshold) == Ok
```

One signature against a threshold of 2 returns `ThresholdNotMet`. The unit test `two_of_three_verifies_and_one_of_three_does_not` in `proto/src/update.rs` is that check.

A device installs this root once, with `Agent::pin_update_root` (`UpdateVerifier::pin_initial`). A second pin on the same agent returns `UpdateError::AlreadyPinned`. The initial root is self-signed by its own keys. It is the enrollment pin, not a rotation.

## 3. Quorum-sign a rotation inside the overlap

The overlap is the window in which the previous key set and the new key set both sign the successor. Generate the next N keys the same way as step 1. Do not destroy the previous shares until the overlap closes.

Build the successor `RootMetadata`:

- `version` = n, with n strictly greater than the pinned version v
- `overlap_floor` = the oldest pinned version still allowed to move forward
- `threshold` and `keys` describe the **new** set
- `issued_at` < `expires_at`, and the document is already valid at the devices that will accept it

A device on pin v accepts n only when `overlap_floor <= v < n`, the new root is inside its validity window, and the signature list satisfies both quorums:

1. M signatures from the **pinned** keys (`self.pin.threshold` against `self.pin.keys`)
2. M signatures from the **new** keys (`threshold` against the new `keys`)

`Agent::verify_root_update` runs those two `verify_threshold` calls on the same signature list. Put both quorums in that list. The lifecycle test does it by extending the signer slice: the first two keys of the pinned set, then the first two keys of the new set, then one `sign_root` call.

The lifecycle rotation is version 1 → version 2 with `overlap_floor` 1. Pinned seeds are 41, 42, 43. Successor seeds are 51, 52, 53. Two of the old keys and two of the new keys sign version 2. After `verify_root_update`, `pinned_root_version` is 2.

Targets are not a root rotation. `TargetsMetadata.root_version` must equal the pinned root version. `sign_targets` uses `UPDATE_TARGETS_DOMAIN`, so a root signature does not verify as targets. The lifecycle test then signs a targets document at version 1 with two of the version-2 keys. `target_matches` checks length and SHA-256.

## 4. Reject rollback

`verify_root` returns `UpdateError::Rollback` when `version <= pinned version`. The pin does not move. The lifecycle test re-offers version 1 and version 2 after the pin is already 2, and both return `Rollback`.

`verify_targets` returns `Rollback` when the targets version is less than or equal to the targets version already accepted. The lifecycle test offers the same targets document twice. The second offer is `Rollback`.

Do not repair a rollback by rewinding `overlap_floor` or by reusing an old version number. Publish a higher version, signed by the current quorum.

Expiry is also a refusal, not a rollback of the pin. `now >= expires_at` is `UpdateError::Expired`. `now < issued_at` is `UpdateError::NotYetValid`.

## 5. MustReenroll recovery drill

Raising `overlap_floor` above a device's pin strands that device on purpose. The lifecycle test pins version 2, then offers version 4 with `overlap_floor` 3, signed by two version-2 keys and two new keys (seeds 81, 82, 83). `verify_root_update` returns `UpdateError::MustReenroll`. `pinned_root_version` stays 2.

Run that test on the air-gapped build machine when you rehearse the drill:

```bash
cargo test -p enki-server --test airgap_lifecycle -- --nocapture
```

Recovery is re-enrollment. It is not an identity login, not a grace period, and not a call to `verify_root_update` from the stale pin.

1. Confirm the pin did not move.
2. Stop offering the skipped root as an automatic update. Devices do not fetch metadata.
3. On the device, start a new agent boot. `pin_update_root` refuses a second pin on an agent that already has one (`AlreadyPinned`). The stale pin is discarded by reinstalling the agent state, not by forcing the verifier forward.
4. Issue a new org-bound enrollment token (`EnrollmentRequest` through the control plane). An identity session is not that token. The lifecycle test checks that a session id does not verify as an enrollment token.
5. `pin_update_root` the **current** root (the successor the holders published for enrollment) with `UpdateVerifier::pin_initial`. That root is self-signed by its own quorum. The device is not rotating from the missed version. It is pinning the current version as a new enrollment.
6. Issue the next lease only after that token and that pin are in place.

If a threshold of the current shares is gone, no device can authenticate a successor. The hierarchy runbook covers that case: publish the successor only as an enrollment artifact, and do not lower M to make the lost shares sufficient.

Destroy a share that missed the ceremony. Do not keep it "just in case." Do not copy a share into CI. A cosign or SLSA attestation is not this root.
