# Agent standby on loopback

**English** · [简体中文](routes.zh-CN.md) · [Agent pairing](agents.md) · [Route V1](https://github.com/Digital-Network-7/DN7-Core/blob/da2a7755dfe41e9ff8b3ecaaab4f2d6018ce80e47526023ae3501bd47d46d83e/contracts/route/v1/README.md)

Server can verify that a paired Agent reached an approved local Relay. A confirmed standby carries liveness checks only. It grants no SSH connection, port forwarding, file operation or data forwarding. Ordinary Agent presence remains independent of Relay availability.

## Device placement and retirement

Use [placement V1](https://github.com/Digital-Network-7/DN7-Core/blob/2d01779f8bf4a9b5fdf5caefab937c5265062c0201f015a2fe2486b76b39d257/contracts/placement/v1/README.md) on the registered control channel before requesting a route. Server compares the complete device, boot and control identities with the authenticated installation. It returns a correlated snapshot with server time. An unassigned device, unapproved installation or temporary outage returns an explicit null binding. After retirement, an authorized device with no successor receives its expired binding as a warning, even after the old listener is removed. This observation cannot be offered or redeemed. A new eligible successor still requires a fresh check and both proofs. The existing allocation operation checks the same decision again, including for older clients.

Add an optional positive UTC second `expires_at` to the Server’s `routes.json` to schedule retirement. Omit the field on a new indefinite node. The persisted deadline can move earlier only. Removing it from a previous configuration cannot prolong a node, and an observed retirement seals that Relay ID. Provision a fresh ID for a replacement. A new installation still needs independent approval, even for a previously assigned device.

Migration 0020 preserves the logical device ID, monotonically increasing binding revision, Relay identifiers and retirement times. Repeat reads and process restarts keep the same revision. Credentials and lease epochs follow the separate Route V1 protocol. The control link, tickets and renewals expire no later than the retirement boundary. A missing successor leaves a warning window for the last 48 hours and stops standby at expiry. Enrollment and heartbeat remain independent.

Server also honors deadlines for removed listeners. Startup and authority recovery seal overdue IDs in the same SQLite transaction as the route reset. The writer remembers the next absent listener's deadline. Either UTC or the original monotonic limit can trigger maintenance, even with no Agent or Relay online. An aborted transaction leaves the schedule due for another check. Routine writes need no scan of past retirements. Removing a profile alone cannot retire an indefinite node or shorten a future schedule.

## Same-region standby handover

In an isolated standby authority, set `region` to `mainland` or `overseas` and list approved Relay UUIDs in `alternates` on the primary Server profile. Place each additional profile in a private child directory named exactly after its UUID, with the same five files below, a matching `relay_id`, an explicit region and separate keys, listener, standby address, instance and peer IDs. One installation can only be approved in one partition. Each node ID retains its operator partition across restarts. This designation does not establish the Agent’s private network egress location.

Multi-node standby requires a placement-aware client. Every listener authenticates its Relay independently. A failure or reconnect invalidates only the grants issued to that exact generation. The first eligible node stays bound to the device. For mainland profiles, designate Beijing as the root. An alternative must have lower comparable latency to displace an eligible Beijing node at first selection. Optionally include a trusted operator `path` object on a peer with `rtt_us`, `observed_ms` and `valid_until_ms`. Use the same measurement method across peers. Samples expire in at most five minutes. Unknown or expired measurements confer no speed advantage.

A connected, authorized replacement must outlive the retiring node. At 48 hours remaining, the Agent reads its plan and initiates a new standby. Server checks the live control generation and the offered revision again. Only a successful challenge confirmation commits the new binding and advances the route journal in the same database transaction. An interrupted proof cannot publish the replacement. After restart, the new assignment remains in force. A disconnected Relay before cutover can suspend new grants. This path does not implement emergency failover.

Multi-node operation currently covers **standby only**. Server refuses this configuration together with terminal, transfer, metering or single physical budget listeners. Their data-plane policies still refer to one physical Relay. No bytes from a terminal, file or private network can traverse standby. Use `cargo test --frozen --test api agent::routes` for proof, rollback, partition and isolation checks.

## Configure the three peers

Start with the [local Agent setup](agents.md). Leave `--routes-dir` unset to retain the original Agent V1 decoder. Enabling standby also requires `--agent-dir`. Keep each role's directory outside the repository with mode `0700`. Server reads the following files from its own standby directory.

| File | Material |
| --- | --- |
| `control-ca.der` | Dedicated CA for the Relay control connection |
| `control.der` and `control.key` | Server leaf certificate with ServerAuth and listener IP SAN, plus a private PKCS#8 DER key with mode `0600` |
| `instance.der` | Exact ClientAuth leaf certificate of the approved Relay instance |
| `routes.json` | Local addresses, UUIDv4 identifiers and the approved one-to-one installation mapping |

Provision separate trust roots, key pairs and endpoints for Agent registration, Relay control and standby. Enroll the standby Agent certificate and its `peer_id` at Relay. Server holds the reference only. Keep private issuer keys and other peers' keys out of the runtime directory. Give the standby Relay a fresh instance ID even if its logical Relay ID also serves another role. Each approved installation must already appear in `agent.json`.

```json
{
  "control": "127.0.0.1:18446",
  "standby": "127.0.0.1:17446",
  "relay_id": "7bb9f7c1-6032-4947-9ed7-000000000101",
  "instance_id": "7bb9f7c1-6032-4947-9ed7-000000000102",
  "peers": [
    {
      "installation_id": "7bb9f7c1-6032-4947-9ed7-000000000015",
      "peer_id": "7bb9f7c1-6032-4947-9ed7-000000000104"
    }
  ]
}
```

```sh
cargo run --frozen -- --data-dir .local \
  --agent-dir /path/to/private/server \
  --routes-dir /path/to/private/server-routes
```

The Relay authenticates at `/relay/v1/routes`. The assigned standby URL uses WSS on literal loopback, an explicit port and exactly `/agent/v1/standby`. Use exact HTTP/1.1 upgrades without browser credentials, Origin, extensions, subprotocols or query strings. Control messages are UTF-8 text up to 16 KiB. Keep the Relay control connection active with pings under the 30-second idle limit. Never log ticket values, challenges or raw frames.

## Browser status

This endpoint follows the same [owner paging rules](agents.md) as the device list. Pass the same selector to both endpoints. Match both IDs even when the two responses have different page boundaries.

Use the current [same-origin account session](api.md#account) to request `GET /api/v1/agent/routes`. A successful HTTP 200 response lists the owner's active bindings.

```json
{
  "items": [
    {
      "device_id": "7bb9f7c1-6032-4947-9ed7-000000000010",
      "agent_id": "7bb9f7c1-6032-4947-9ed7-000000000011",
      "ready": true
    }
  ]
}
```

Combine with `GET /api/v1/agent/devices` by both identifiers. Require a fresh online device and a matching positive status. Treat offline, missing, failed and stale reads as unavailable. Disabled standby returns `ready: false` for existing bindings. An installation replacement retains only the device ID. Refresh both views after any change and discard snapshots when login changes. The browser cannot select a Relay or redeem a ticket.

## Authorization and failure handling

1. On each start the Agent registers with Server before requesting an allocation on its authenticated control connection. Server checks the exact live binding, current account, operator mapping and Relay control generation. At most one allocation per installation is active. A refusal asks the Agent to wait five seconds.
2. The exclusive SQLite owner commits a new route ID and a strictly increasing unsigned 64-bit epoch for that installation. The Relay redeems the matching ten-second ticket once after verifying the standby peer. The Agent must confirm the resulting ten-second challenge on its original registration connection before Server reports readiness.
3. Each side renews a separate lease of at most 60 seconds, starting its own sequence at one. A renewal cannot extend the opposite side or replace Agent heartbeats. Server enforces both certificate lifetimes, monotonic deadlines and UTC bounds. A canceled reply that has not started writing becomes a denial for its own request. A canceled partial write closes the socket.
4. Disconnects, replacements, expiry, owner revocation and account suspension invalidate the affected standby. Explicit release or lost notifications also stop the matching generation. A new Relay control connection retires every allocation of the preceding generation. Restart closes all routes and preserves the last issued epochs. A failed transaction closes live authorizations. Stored rows contain no tickets, challenges or resumable credentials.

Run `cargo test --frozen routes` after [Core setup](../README.md#run) for identity isolation, replay, expiry, rollback, reconnection and blocked-write checks. All test endpoints are local.
