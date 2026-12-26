# Local terminal authorization

**English** · [简体中文](terminals.zh-CN.md) · [Browser API](api.md) · [Core V1](https://github.com/Digital-Network-7/DN7-Core/blob/v0.1.0-rc.1/contracts/v1/protocol.md)

The login and inventory service starts independently. With no Relay policy, capability discovery returns an empty list and terminal creation fails closed. One configured Controller exclusively owns a data directory. It serves a single pinned Relay instance on loopback for integration testing.

## Operator setup

1. [Start the Server](../README.md#run). Create a test account, an identity and a device linked to it. Record the account, device and identity IDs and both inventory versions. Stop the Server.
2. Arrange a dedicated control CA and distinct leaf identities. Put the following in a private `0700` directory. Do not share that directory with the Relay.

| File | Contents |
| --- | --- |
| `control-ca.der` | Control trust root |
| `control.der`, `control.key` | Server leaf with IP SAN and server authentication usage, and its PKCS#8 DER private key with mode `0600` |
| `instance.der` | Approved Relay client leaf for this boot. Keep its private key with the Relay. |
| `relay.json` | The exact operator-approved inventory mapping below |

3. Replace the example values. Consult a trusted source to obtain the SSH host key algorithm and SHA-256 fingerprint. The placeholder is deliberately invalid. Use a fresh UUIDv4 and client certificate for each instance. The two socket addresses must be distinct loopback endpoints. Keep the Web App on a different host from the terminal to prevent host cookies reaching the Relay.
4. Start the Server with the mapping and start the matching Relay. The Relay connects to `wss://127.0.0.1:18443/relay/v1/control`. The process checks mutual TLS and the exact enrolled leaf before accepting messages. Only the Relay connects to the SSH target. Supplying a grant does not provision a private key. The Relay must have a matching approved external identity and independently enforce host key and destination policy.

```json
{
  "control": "127.0.0.1:18443",
  "terminal": "127.0.0.1:17443",
  "relay_id": "8b2bb7d9-cd36-4ef9-ae42-f676d15b354b",
  "instance_id": "692ebac0-9cea-4965-8b6a-2221f2baa73f",
  "bindings": [
    {
      "owner_id": "b38a2dab-d85b-4460-8623-48f4708c8d4c",
      "device_id": "60dfd436-537c-4c5a-9656-b7565b816ed6",
      "device_version": 1,
      "identity_id": "a138f1bf-da39-46d4-bcc7-004f97b114a0",
      "identity_version": 1,
      "host": "gateway.example.invalid",
      "port": 22,
      "username": "operator",
      "kind": "private_key",
      "algorithm": "ssh-ed25519",
      "fingerprint": "SHA256:<independently verified fingerprint>",
      "budget_ref": "local-test-budget"
    }
  ]
}
```

```sh
cargo run --frozen -- --data-dir .local --relay-dir .local/node --origin http://localhost:5173
```

Each entry matches the current owner, linked IDs, versions, target and identity metadata. Changing these records invalidates affected grants. Review the new configuration and restart with an updated mapping before admitting further sessions. A process restart ends all pending grants and sessions. Switching the control socket also fences the earlier generation. The service never silently transfers a lease.

When both peers negotiate `X-DN7-Admission: 1` on the terminal control connection, Relay sends an initial status, refreshes readiness every 5 seconds and reports a stop immediately. A `stopped` signal or 15 seconds without a fresh signal hides terminal capabilities and blocks ticket creation, replacement and redemption. A fresh `ready` can end a timeout. An explicit stop lasts for that control generation. Status, cancellation and previously redeemed sessions retain their existing checks and deadlines. Older peers continue without these signals, so the Server may still issue tickets during a local Relay drain.

## Browser requests

Use the [same-origin login and CSRF headers](api.md#account). These paths are relative to `/api/v1/sessions`. The three POSTs use an identical [Core create body](https://github.com/Digital-Network-7/DN7-Core/blob/v0.1.0-rc.1/contracts/v1/fixtures/valid/request/create.json) and a fresh canonical UUIDv4 `Idempotency-Key` per user action. Keep the key for status and recovery.

| Request | Result |
| --- | --- |
| GET `/capabilities` | 200 with `{items:[{device_id,identity_id,device_version,identity_version,relay_url}]}`. A hint only. Clients must independently approve the exact WSS destination before dialing or sending a ticket. |
| POST at the base path | 201 with a V1 assignment. Attach once with the ticket. |
| POST `/status` | 200 with `{session_id,state,generation}`. Generation is a decimal string. There is no secret in this response. |
| POST `/replace` | 200 with a replacement assignment. Also send `X-Ticket-Generation: 1`. Only one replacement of an unexpired, unredeemed first ticket is allowed. |
| DELETE `/{session_id}` | 204 with no body. Revokes a pending or active grant for the same login. Never place a ticket in the path. |

The API can return `session_denied` (403), `not_found` (404), `operation_conflict` (409) and `relay_unavailable` (503) alongside the [common errors](api.md#errors). After a lost response, query status first. A new operation must be an explicit action. Never replay keyboard input.

## Storage and time limits

SQLite journals the canonical request, owner and assignment metadata, progress, final status, and digests of the login and operation key. The process holds only a keyed ticket verifier and volatile lease state. Completed rows become eligible for pruning on a new issuance after 24 hours. A failed commit closes the affected control generation. Logout and login rotation invalidate the previous browser's authority. Only authorized inventory edits succeed.

The first ticket lasts up to 30 seconds. Setup has a 20-second deadline after redemption, leases last up to 60 seconds and cleanup has 5 seconds. Login and certificate deadlines also apply. Revocations are published after a successful commit. A blocked authorization write is abandoned and the socket closed if permission ends during that write. Duplicate renewal acknowledgements carry only the remaining duration. An individual control denial is nonfatal. Known disconnects close grants promptly. Inventory and browser login changes are checked in the same serialized database operation.

Run `cargo test --frozen --test api -- terminal::` for the [control tests](../tests/terminal/mod.rs). They generate private certificates and exercise real loopback mTLS and WebSocket traffic. They do not contact SSH hosts. [Online metering](metering.md) requires its own control role. Dynamic scheduling, credential delivery, policy distribution and public deployment remain separate tasks.

## SSH host key review

For a new owner-reviewed enrollment, include `"require_owner_confirmation": true` in each matching Server binding. Apply the same value to both roles. Read the [review procedure](host-keys.md) before enabling it.
