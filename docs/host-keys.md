# Owner confirmation of SSH host keys

**English** · [简体中文](host-keys.zh-CN.md) · [Core V1](https://github.com/Digital-Network-7/DN7-Core/blob/00cd1a5065a03ba2d239b822fb4b5f70b7d96e6e94cf2848f78c0d706016b8fd/contracts/host-keys/v1/README.md)

An operator supplies an SSH host key fingerprint for an approved host. The owner compares the entire fingerprint with a trusted independent source before confirming it. The Server authorizes only the enrolled profile. Relay independently checks the actual SSH key before requesting the signing identity. The endpoint returns an operator proposal. No online discovery or credential forwarding is performed by this API.

## Enable a review

1. Prepare a [terminal assignment](terminals.md), a [file assignment](transfers.md) or both. Use the same owner, device, identity, asset versions, destination, key and budget in both. Keep file permissions and limits separate.
2. Set `"require_owner_confirmation": true` on each relevant member of `bindings` in the Server's `relay.json` and `transfer.json`. Use a canonical SSH Ed25519 fingerprint. This is a Server option. Leave Relay admission files unchanged. An inconsistent pair fails startup.
3. Start with a copy of the private data directory. [Migration 13](../migrations/0013_host_keys.sql) preserves owner lookup order and adds a composite foreign key. It creates no approvals. The first matching enrollment writes a pending review in the startup transaction or the inventory transaction that first matches it. Only the device owner can act on it. The reviewed profile survives restart.
4. Check the profile over an independent channel. If anything differs, cancel. Coordinate changes to the operator assignment and the separate Relay policy. Confirmation does not start a connection. The user must request fresh access.

Older assignments with no review record and no opt-in keep their existing operator approval. Once enrolled, omitting the flag cannot clear the requirement. The database retains the current decision and, for a changed proposal, the previous approved target for comparison. Deleting the device removes its review. The new device needs a new operator assignment. Never restore an old snapshot to reverse a withdrawal.

## Same-origin API

Use [account authentication](api.md#account), CSRF for writes and the original JSON bytes. [Read and write examples](https://github.com/Digital-Network-7/DN7-Core/tree/00cd1a5065a03ba2d239b822fb4b5f70b7d96e6e94cf2848f78c0d706016b8fd/contracts/host-keys/v1/fixtures/valid) specify all fields. Both operations return 200 with `Cache-Control: no-store` and an ETag matching the quoted review version.

| Request | Requirements |
| --- | --- |
| GET `/api/v1/host-keys/{device_id}` | Match the authenticated owner, current inventory and active operator policy. Another owner, a stale association and an absent review all return 404. |
| PUT on the same path | Send a single strong `If-Match` for the displayed review, such as `"1"`. The body contains just `action` and the entire displayed `target`. The limit is 4096 UTF-8 bytes. |

Confirm only a pending, changed or revoked profile. Revoke only a trusted one. Invalid transitions return 409, missing preconditions 428 and stale versions or targets 412. Reload on conflicts or an uncertain reply. Do not replay a decision automatically. A change of device or identity version, host, port or fingerprint requires a fresh review. A return to an earlier profile never revives the withdrawn authority.

The [serialized store](../src/store.rs) retires matching active and pending permissions in the same transaction as withdrawal. Delivery to each authenticated role begins after commit. File publication already in progress may remain uncertain. Revocation cannot undo data already written, and must not start a new connection to delete temporary files. The owner can still query the recorded outcome.

Run `cargo test --frozen host_keys`. [Terminal tests](../tests/terminal/host_keys.rs) cover concurrent decisions, upgrades, stale profiles, rotation and withdrawal. [File tests](../tests/transfer/host_keys.rs) also cover both sides of the publication boundary and independently restricted operations.
