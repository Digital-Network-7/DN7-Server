# Private operator interface

**English** · [简体中文](admin.zh-CN.md) · [Server](../README.md) · [DN7 Admin](https://github.com/Digital-Network-7/DN7-Admin)

This local control interface is disabled by default. A regular user, including an Ultra subscriber, has no operator rights. The control service accepts administrator traffic only on its separate loopback listener. Keep the local machine trusted. Do not publish this upstream.

## Provision and start

1. Stop the authority process. Run the [initial setup](../README.md#run). Provision each operator offline. Supply a unique 16–128 byte password via a private pipe or protected stdin file outside the repository. Avoid command arguments, environment variables, terminal input and logs. The first operator needed to start the service must have the administrator role. Use a lowercase ASCII name of 3–32 characters starting with a letter, with optional digits, dots, underscores or hyphens.

```sh
cargo build --frozen
target/debug/dn7-server provision-admin --data-dir .local --username lead --role administrator < /path/to/private-password-input
```

2. Create a dedicated `0700` directory outside the repository and add `admin.json` with the exact management origin and a loopback bind address. Use a dedicated HTTPS hostname, separate from the public browser host. The listener refuses startup without an active administrator.

```json
{
  "listen": "127.0.0.1:18701",
  "origin": "https://admin.localhost:5174"
}
```

3. Run the server and the separately configured [local HTTPS proxy](https://github.com/Digital-Network-7/DN7-Admin). Only the operator proxy forwards `/admin/v1/` to this listener. Preserve the original Host and Origin, suppress body and cookie logging, and deny cross-origin requests.

```sh
target/debug/dn7-server --data-dir .local --admin-dir /path/to/private/admin
```

## Authorization

| Role | Access |
| --- | --- |
| `observer` | Aggregate account, Relay control/session and Agent counts, [node budget](node-budget.md) |
| `support` | Overview, masked accounts, suspension and restoration |
| `auditor` | Overview and audit events |
| `administrator` | All views, account operations and access changes for other operators |

The operator cookie `__Host-dn7_admin` expires after 30 minutes, 15 minutes of inactivity, a privilege change or process restart. A session is checked against the current operator version on every access. Login attempts are limited to eight per name and 60 globally per minute.

## HTTP contract

Use paths relative to `/admin/v1`. UTF-8 JSON bodies are limited to 16 KiB. Login requires the configured Origin. Other writes also require `X-CSRF-Token` from that operator login. The server uses the [standard error envelope](api.md#errors), including 403 `forbidden` for insufficient access, 409 for a state conflict, 412 for a stale revision and 428 for a missing precondition.

| Request | Successful result |
| --- | --- |
| `POST /auth/login` with `username` and `password` | 200 with `operator`, `csrf_token`, `expires_at` (Unix seconds) |
| `GET /auth/me`, `POST /auth/logout` | Current login or 204 after logout |
| `GET /overview` | Counts and control connectivity at the observation time |
| `GET /overview/placements` | Relay connectivity, ready standby count, device assignment states and earliest scheduled handover |
| `GET /overview/networks` | Regional eligibility totals and delivery receipt counts |
| `GET /node-budget`, `PUT /node-budget/snapshot`, `PUT /node-budget/mode` | [Provider limits and node admission](node-budget.md), administrator-only writes |
| `GET /accounts`, `GET /operators`, `GET /audit` | `items` with up to 40 results and `next_cursor` or null. Use `after` for accounts and operators, `before` for descending audit sequences. |
| `PUT /accounts/{id}/state` | 204. Send a boolean `suspended`. |
| `PUT /operators/{id}/access` | 204. Send `role` and a boolean `enabled`. |

Account and operator access PUTs require the listed version in a quoted `If-Match` header, `confirm: true` and a `reason` of `review`, `security` or `request`. Requesting operators cannot change their own roles or disable themselves. Refresh before retrying an interrupted action.

On the private operator origin, send `X-DN7-Overview-Services: 1` with `GET /overview` for additional service observations. Forward this header through the private proxy. Omitting it preserves the original response. Older servers or proxies can return the original shape, where the additional states are unknown. All overview formats use the same operator authorization and `no-store` policy.

Forward both this header and `X-DN7-Overview-Health: 1` to request `health`. Each supplied option must occur once with value `1`. If either header is missing, the corresponding older format omits `health`. Missing observations are unknown.

- `terminal_admission` and `file_admission` are null when disconnected. A connected service reports `legacy` when status was never negotiated, `ready` for a fresh positive report, `stale` after 15 seconds without one, or `stopped` until a new authenticated connection. Other authorization, capacity and budget checks still apply.
- `agent_history` and `metering_dates` report `active` or `paused` for their respective time checks. The latter reports `disabled` without metering. A pause calls for checking Server UTC and clock synchronization. Confirmed bytes remain accounted for. These fields say nothing about backup freshness or whether an Agent is sampling.

`relay` describes terminal control. The extended `file_relay` reports its own `configured` and `connected` flags. Connectivity alone does not grant admission. `agents.configured` describes control credential availability and `online` counts live, authenticated controls. The extended `agents.pairing_available` requires an unused installation with valid control and enrollment credentials and no pending pairing. This is a point-in-time check for a new pairing start. Existing confirmations and controls have independent lifetimes.

**Suspension ends every browser session, invalidates terminal and file access and permanently retires existing Agent bindings.** Restoring access preserves saved hosts but requires a new login and fresh Agent enrollment. Old installation credentials stay revoked.

Account and access changes commit with their audit entries. Audit records include a server timestamp, actor and subject IDs, operation, outcome and bounded change metadata. Audit writes exclude credentials, emails, hosts, file names and terminal content. The local database rejects direct updates or deletions of audit rows. Protect the entire directory independently from privileged local writers. External audit retention, MFA, automatic provider reconciliation, payment processing, orders and network billing remain future work.

Only an administrator can [review and change personal membership](membership.md). Each operation requires its own entitlement revision, reason, confirmation and idempotency key.

Run `cargo test --frozen` for [operator isolation and rollback](../tests/admin/mod.rs), [process startup](../tests/process.rs), [terminal revocation](../tests/terminal/mod.rs) and [Agent retirement](../tests/agent/mod.rs).

### Standby counts

Each authorized, unsuspended installation belongs to one category. An unassigned installation has no durable decision. A stable assignment has no retirement deadline. Scheduled and awaiting confirmation require a live, approved successor and fall before and after the 48-hour boundary respectively. Missing replacement includes future retirements without a usable, published successor. Expired takes precedence once the current node reaches retirement. A confirmed retirement still counts after a clock rollback, restart or removal of the old listener. Ready is a separate observation of live, mutually confirmed standbys. Totals never contain contact details, device names, installation IDs, node addresses or session contents. All overview reports require a private operator session. Successful overview reads do not append audit events.
