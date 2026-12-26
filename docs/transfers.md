# File authorization

**English** · [简体中文](transfers.zh-CN.md) · [Browser API](api.md) · [Transfer V1](https://github.com/Digital-Network-7/DN7-Core/blob/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9/contracts/transfer/v1/README.md)

Each list, download or upload receives an independent authorization. Closing a terminal leaves file operations alone. Logout, login rotation, account suspension and inventory changes retire affected tasks. File bytes go directly between the browser and the assigned Relay.

## Local setup

1. Create a test account, a saved SSH identity and a linked device. Record both inventory versions. The current integration admits `127.0.0.1`, private-key authentication and a verified Ed25519 host key. Use an isolated test destination and a restricted account. Keep SSH signing keys, target paths and CA keys outside the Server.
2. Prepare a new `0700` directory with `transfer.json`, `control-ca.der`, `control.der`, `control.key` and `instance.der`. Use a dedicated CA, a Server certificate with the listener IP SAN and only server authentication usage, its matching `0600` PKCS#8 DER key, and a public client-only Relay leaf. Keep the client private key with the file Relay. Use distinct keys for every role. The file and terminal instances may share a logical `relay_id`. They require distinct `instance_id` values, addresses, CAs and credentials.
3. Replace the example values below. Use one opaque budget reference per owner across terminal and file bindings. Confirm the target, identity, host fingerprint, approved root, operation set and ceiling independently on each side. A binding can allow any nonempty subset of the three operations. The size ceiling is a decimal string in bytes.
4. Start Server with an HTTPS browser origin on a different host from the data service. The file Relay connects to `wss://127.0.0.1:18445/relay/v1/transfers`. Configure the browser's independent HTTPS destination list. The Server never forwards account credentials to the Relay.

Generate `root_ref` with [Core file enrollment](https://github.com/Digital-Network-7/DN7-Core/blob/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9/crates/dn7-protocol/src/transfer/enrollment.rs) in the trusted provisioning tool. Use the exact approved absolute root and SSH public-key line. Server verifies the common fields at startup. Relay independently derives and compares the reference, including its local values, before using a grant. A changed endpoint, browser origin, target, version, budget or operation set requires a fresh approval. Operation order can change. Treat the reference as a public configuration identifier. Protect and review the original approvals separately.

```json
{
  "control": "127.0.0.1:18445",
  "data": "127.0.0.1:17445",
  "relay_id": "8b2bb7d9-cd36-4ef9-ae42-f676d15b354b",
  "instance_id": "0fafb7a0-79ed-4524-bc65-8becbf92a96a",
  "bindings": [
    {
      "owner_id": "b38a2dab-d85b-4460-8623-48f4708c8d4c",
      "device_id": "60dfd436-537c-4c5a-9656-b7565b816ed6",
      "device_version": 1,
      "identity_id": "a138f1bf-da39-46d4-bcc7-004f97b114a0",
      "identity_version": 1,
      "host": "127.0.0.1",
      "port": 2222,
      "username": "operator",
      "kind": "private_key",
      "algorithm": "ssh-ed25519",
      "fingerprint": "SHA256:<independently verified fingerprint>",
      "budget_ref": "local-test-budget",
      "root_ref": "<reference from trusted file enrollment>",
      "operations": [
        "list",
        "download",
        "upload"
      ],
      "max_bytes": "10485760"
    }
  ]
}
```

```sh
cargo run --frozen -- --data-dir .local --origin https://localhost:5173 --transfer-dir /path/to/private/file-control
```

The file control connection negotiates [Relay admission](terminals.md) independently of terminal control. With `X-DN7-Admission: 1`, a `stopped` signal or 15 seconds without a fresh signal hides file capabilities and blocks ticket creation and redemption for list, download and upload. An explicit stop lasts for that control generation. Status, reconciliation, cancellation and previously redeemed tasks retain their usual authorization, metering and completion rules. Older peers continue without these signals.

## Browser API

Use [same-origin authentication](api.md#account) and CSRF protection for writes. All paths are relative to `/api/v1/transfers`. Use one canonical UUIDv4 `Idempotency-Key` per creation. Keep it with the original request until the outcome is known.

| Request | Result |
| --- | --- |
| GET `/capabilities` | 200 with `items`. Each has `device_id`, `device_version`, `identity_id`, `identity_version`, `relay_origin`, `operations` and `max_bytes`. No active approval yields an empty array. |
| POST at base path | 201 [Issued](https://github.com/Digital-Network-7/DN7-Core/blob/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9/contracts/transfer/v1/fixtures/valid/issued.json) for a valid [Create](https://github.com/Digital-Network-7/DN7-Core/blob/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9/contracts/transfer/v1/fixtures/valid/create.json). |
| POST `/status` | 200 [Status](https://github.com/Digital-Network-7/DN7-Core/blob/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9/contracts/transfer/v1/fixtures/valid/status.json) for the same login, idempotency key and canonical Create. The ticket cannot be recovered. |
| POST `/reconcile` | Explicitly close a missing creation or read the existing status. Use the same login, CSRF protection, idempotency key and canonical Create as above. |
| GET `/{id}` | 200 with the owner's current status, including after a fresh login. |
| DELETE `/{id}` | Send no body. Returns 200 with the current status. Cancelling a stopped task leaves the result intact. |

Creation may fail with 403 `transfer_denied`, 409 `operation_conflict` or 503 `relay_unavailable`. Unknown or inaccessible status queries return 404. After a lost response, check status first. Never automatically repeat an upload or follow redirects. Send the ticket in one Bearer header to the exact approved operation URL without browser cookies.

A 404 from `/status` is a point-in-time read. If no ticket arrived, the user can choose to prevent a late creation with `/reconcile`. In one transaction, the Server returns HTTP 200 with either `{"created":true,"status":…}` for a matching task, or `{"created":false}` after reserving that key against subsequent creation. Neither outcome issues a ticket, sends bytes or cancels a task. Preserve uncertainty on conflicts, timeouts, invalid replies and older services that lack this endpoint. Never resubmit an upload automatically.

A negative decision stores digests scoped to the owner and login. An identical retry is safe. Other logins or a different request with that key conflict. The login can hold up to 256 negative decisions, released only when it is retired. Existing status reads and repeated decisions remain available at capacity. A later explicit transfer uses a new key.

## Persistence and interruption

Tickets last up to 30 seconds and leases up to 60 seconds. Login and certificate expiry cap both clocks. One redemption consumes the ticket. Renewal uses an independent contiguous sequence. Replaying the latest renewal with the same request ID only returns the remaining milliseconds.

The private SQLite journal retains the canonical create body, including its relative name, assignment metadata and task outcome. Tickets, file contents and SSH secrets stay outside the journal. Protect the directory and backups. This local build retains task records for review. A retention policy and cross-node budget accounting remain pending.

Progress and publication intent are committed before acknowledgment. Only a fully accepted control connection starts a new generation. Disconnects, restarts or a failed durable commit close prior authorizations. An authenticated `failed` report can follow `committing` if publication could not start or was explicitly refused. Confirmed staging bytes still count. A lost confirmation after `committing` remains `uncertain`. Preserve the task ID, inspect `cleanup_pending` and obtain independent evidence at the destination. Never automatically publish again, delete a destination or assume a temporary file is yours.

Run `cargo test --frozen --test api -- transfer::` for [local mTLS and SQLite recovery tests](../tests/transfer/mod.rs).

## SSH host key review

For a new owner-reviewed enrollment, include `"require_owner_confirmation": true` in each matching Server binding. Apply the same value to both roles. Read the [review procedure](host-keys.md) before enabling it.
