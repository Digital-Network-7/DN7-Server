# Agent control for a local test environment

**English** · [简体中文](agents.zh-CN.md) · [Browser API](api.md) · [Agent V1 and fixtures](https://github.com/Digital-Network-7/DN7-Core/blob/b3310a670f03ea0d3e3880190c32f097838a3177526867d751cb9a85af41bfd3/contracts/agent/v1/README.md)

Start with a test account and test devices. Registration lets an owner see liveness and optional metrics. SSH host records, Relay routing, terminal grants and billing remain independent. This setup uses pre-provisioned local certificates. The optional [standby listener](routes.md) can verify a local assignment. Remote enrollment, credential issuance and data transport still require separate work.

## Operator setup

Agent control is off by default. Create a dedicated directory with mode `0700` outside the repository. Keep browser, Server, Relay and Agent secrets in separate locations. Each slot identifies one installation, with a fresh canonical UUIDv4. A control listener accepts 1–128 distinct slots. Example `agent.json` follows.

```json
{
  "listen": "127.0.0.1:18444",
  "installations": ["7bb9f7c1-6032-4947-9ed7-000000000015"]
}
```

| File | Purpose |
| --- | --- |
| `agent-ca.der` | Dedicated trust root for Agent clients |
| `server.der`, `server.key` | Server certificate with a loopback IP SAN and the matching PKCS#8 DER private key, mode `0600` |
| `<slot>.enrollment.der` | Public client leaf for the enrollment socket |
| `<slot>.control.der` | Public client leaf for the control socket |

Issue distinct keys for every role, slot and listener. Use independent trust roots for Relay and Agent. Only the Agent holds the two client private keys. Keep the issuer private key out of both runtime directories. Run the [setup commands](../README.md#run) first, then start Server with its own directory.

```sh
cargo run --frozen -- --data-dir .local --agent-dir /path/to/private/server
```

Both endpoints use mTLS and an exact HTTP/1.1 WebSocket upgrade on the configured loopback authority. Use `/agent/v1/enrollment` and `/agent/v1/control` with their respective pinned leaf certificates. Omit browser credentials, Origin, query strings, extensions and subprotocols. The handshake and first request each have five seconds. Use UTF-8 text messages up to 16 KiB including reassembled fragments.

## Browser API

All paths below are relative to `/api/v1/agent`. Use the [authenticated same-origin session](api.md#account), including its CSRF header for POST. POST bodies and responses use complete [Agent V1 owner envelopes](https://github.com/Digital-Network-7/DN7-Core/blob/b3310a670f03ea0d3e3880190c32f097838a3177526867d751cb9a85af41bfd3/contracts/agent/v1/README.md) with a fresh request ID and the expected response type. Keep pairing codes, preview IDs and payloads out of logs.

| Request | Behavior |
| --- | --- |
| `GET /devices` | Returns `enabled` and `items`. Each owned installation has `device_id`, `agent_id`, `device_name`, `online` and optional `metrics`. |
| `GET /routes` | Returns [standby status](routes.md#browser-status) for the current owner’s bindings. |
| `POST /pairing/preview` | Send `pairing.preview` with an eight-digit string. For replacement, include the current pair of device and installation IDs in `replace`. |
| `POST /pairing/confirm` | Send `pairing.confirm` with both reviewed IDs and `confirm: true`. Consume the challenge once in the same browser login. |
| `POST /revoke` | Send `agent.revoke` with the exact `device_id` and `agent_id`. Revocation stays available even if the Agent listener is disabled. |

A listener's 128 trusted slots limit concurrent provisioning on that listener. The enabled flag reports availability of the control service. Pairing separately requires valid enrollment and control certificates for the same slot. An account may retain any number of bindings, including installations from earlier configurations. Suspension revokes all of them in one transaction.

Both GETs return up to 128 bindings ordered by canonical device ID. Only a nonfinal page adds `next_cursor`, the last device ID on that page. Pass the same `?after=<device_id>` to both calls. The anchor can disappear without breaking pagination. Use `?from=<device_id>` for an inclusive starting point after pairing. Restart from the first page to see earlier changes. The views are independent observations. Match both IDs and never infer readiness for missing or replaced rows.

For a bounded list of active controls across pages, use `?online=1` on both GETs. Recheck readiness and authorization at the time of a request. Each GET accepts at most one selector. Use lowercase hyphenated UUIDv4 values. Older clients with a strict single-page decoder must update before managing a larger directory.

On the device, send `pairing.start` and keep that socket open. A code lasts at most five minutes and a preview at most 90 seconds. Each minute allows eight lookups per account and 120 globally. Compare the full pairing ID and displayed device name on both screens. Show any existing installation that will be replaced and require a separate confirmation.

HTTP 200 indicates success. An owner denial, conflict or rate limit returns `owner.error` with 403, 409 or 429. Honor `retry_after_ms` on busy responses. Malformed or mismatched envelopes, authentication failures, CSRF failures and service errors use the [ordinary HTTP error body](api.md). After an interrupted confirmation, refresh the device list before taking another action.

## Guarantees and recovery

- Confirmation, replacement and revocation share the authorization transaction. Server sends `pairing.bound` and `agent.revoked` after commit. Replacement retains the logical device ID and creates a new Agent ID. A retired slot and either of its keys cannot enroll again.
- Send `agent.register` on a fresh control connection for each boot or reconnect. A new registration supersedes the old connection. Only fresh, increasing heartbeat sequences on the current channel extend presence. A disconnect or three missed 30-second intervals makes the device offline. Server also caps the connection by the client, Server and CA certificate lifetimes using wall and monotonic clocks. A restart clears online state and live readings.
- Server stores bindings, credential fingerprints, internal login generations and rate counters. Codes and previews expire in memory. Recording history requires the separate consent below. If the device misses the committed binding notice, revoke the abandoned installation and provision a fresh slot. Production recovery automation remains open.

## History and alerts

The owner opens `GET /monitoring/{agent_id}`. Use the installation ID, even after replacing an Agent on the same logical device. A missing, retired or foreign installation returns 404. The response includes both IDs, a policy revision, capability, live presence, last recorded heartbeat and sample times, history and alert episodes. Times are Server Unix seconds. A null reading means unknown.

History starts disabled. The owner must enable local sampling on the Agent and connect it before consenting on Server. Use `PUT /monitoring/{agent_id}` with the session CSRF header and a quoted `If-Match` revision. The initial revision is 1. A stale write returns 412. A first activation without an online, metrics-capable Agent returns 409. This resource uses ordinary JSON.

```json
{"enabled":true,"cpu_percent":90,"memory_percent":90,"disk_percent":90,"confirm":true}
```

- Thresholds are whole percentages from 1 through 100. Three consecutive readings at or above a threshold open an alert. Two below resolve it. Missing values and connection changes break confirmation runs. Rule changes close outstanding resource episodes with a separate outcome.
- After 90 seconds without recorded heartbeats the installation has an offline alert. Heartbeats without readings have a separate no-data alert. Live presence can go offline earlier. Disconnecting alone does not prove a resource recovered.
- `period=hour|day|week` selects 60 one-minute, 96 fifteen-minute or 168 one-hour buckets ending at the observation time. Values are floored sample means in basis points or bits per second. Gaps are null. Byte counts and rates use decimal strings. Traffic totals include only comparable, consecutive 20–60 second intervals on one connection within the selected window. Check `traffic.seconds` for coverage. These totals measure the host independently of subscription usage or Relay billing.
- Open episodes accompany each page of up to 20 closed episodes. Pass the returned `alerts.next` as `before` to read older records. Cursors belong to one installation. A PUT returns the first hour view. Read again after an interrupted write.
- Disabling stops recording, closes alerts and preserves existing history until expiry. Repeating the same disabled policy is idempotent. Changing thresholds while keeping recording off returns 409. Samples and completed episodes have a seven-day query window and bounded database cleanup. Revocation removes visibility immediately. Replacement requires new consent. History uses authenticated Agent reports only. No SSH probing, external notifications or production monitoring are enabled here.

### Monitoring time and retention

[Migration 0027](../migrations/0027_monitor_retention.sql) tracks retention separately for samples and closed alerts. Cleanup requires more than seven days on both UTC and an independently checked elapsed clock. Alert retention starts at closure. One batch removes at most 512 samples and 256 closed episodes. The clock checkpoints at one-minute intervals and cleanup adds one minute of margin. Downtime, gaps over a minute and inconsistent clock readings earn no credit. Existing rows start accumulating time at upgrade. Physical retention can exceed the query window.

A sudden UTC departure from monotonic time suspends historical recording, alert evaluation and cleanup. Monitoring requests can return 503. A permanent five-second step in either direction can keep that protection active for hours. Repeated observations cannot prove the new time correct. An equal jump of both clocks across a VM pause may advance alert deadlines but earns no retention credit for a gap over one minute.

1. Watch stderr for `DN7 Agent history paused` or `DN7 metering dates paused`. A corresponding `UTC checks passed` message indicates local recovery after a pause. These fixed messages are best effort on transitions. A full eight-entry diagnostic queue can drop messages without blocking SQLite.
2. Verify UTC against an independent trusted source and check the host, hypervisor and time synchronization logs. Correct a wrong clock. Return to the original UTC trajectory allows automatic recovery. Browser login, membership and metering still enforce their own time limits and recorded high-water marks.
3. If the new offset is correct and permanent, verify it before a controlled restart in a maintenance window. Restart closes live controls and can leave unsettled credit frozen. A boot within 90 seconds of the last recorded monitoring time may resume immediately. A larger gap requires 20 seconds consistent with the boot reference unless UTC moves close to the previous observation earlier. Local checks alone cannot distinguish a long outage from a persistently incorrect date at boot.
4. Check monitoring access, fresh authenticated heartbeats, samples and outstanding alerts. No missing samples are synthesized. Only a separate backup can restore records deleted by older builds. Follow the independent [metering clock checks](metering-retention.md) for undated traffic.

Run `cargo test --frozen --test api -- agent::` for [real local mTLS, recovery and rollback tests](../tests/agent/mod.rs).
