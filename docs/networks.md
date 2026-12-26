# Private network configuration

[简体中文](networks.zh-CN.md) · [Server](../README.md)

The same-origin integration API stores configurations only. The hosted WebApp API does not expose these routes. Run the controller alongside the HTTP service to advance deadlines with no clients connected. The stand-alone binary does this automatically.

## Owner API

Use the browser session and exact origin. Every write also requires the session CSRF header and a quoted `If-Match` with the **inventory** revision. Success returns the whole updated snapshot with status 200. Refetch on 412 or uncertain delivery before asking the user to try again.

| Method and path | Body or effect |
| --- | --- |
| GET `/api/v1/networks` | Read the inventory in creation order |
| POST `/api/v1/networks` | `{"name":"Home","region":"mainland"}` or `overseas`. Trimmed names have 1–48 characters and are unique per account ignoring case |
| PUT `/api/v1/networks/order` | `{"network_ids":["<uuid>"]}`. A unique, ordered subset of the owner's networks. An empty list resets preferences |
| DELETE `/api/v1/networks/{id}` | Remove the configuration and retain a withdrawal record |

The snapshot reports `revision`, `plan`, `limit`, `remaining`, `ends_at`, `observed_at`, `notice_days`, `items` and `forwarding`. Times are UTC seconds. Each item has `id`, `name`, immutable `region`, `created_at`, its own `revision`, optional one-based `keep_rank`, `state` and `on_expiry`. A missing deadline, rank, forecast or reminder is JSON null.

Free retains one mainland network. Pro and Ultra retain two and five across both regions. The Server first excludes incompatible regions, then ranks preferred networks and fills any remaining slots by creation time. Frozen configurations stay visible without taking a slot. An order change can switch eligibility immediately. Quotas count networks, never devices. Invalid regions for a tier return 403 `network_region`. Exhausted capacity and duplicate names return 409 `network_limit` or `network_name_taken`.

## Expiry and isolation

The same policy computes current eligibility and the Free forecast. The writer records the nearest applicable reminder at 7, 3 and 1 days when a currently eligible network is affected. Missed intervals coalesce. Renewal supersedes previous reminders. Expiry, suspension, eligibility changes and intended Relay revisions share the database transaction. The clock cannot roll an expired subscription back into service. A changed network supersedes previous deliveries without invalidating unrelated networks.

`GET /admin/v1/overview/networks` is available on the separate operator listener to roles allowed to read the overview. It reports disjoint eligibility, frozen and suspended counts by partition and aggregate Relay receipts. Pending withdrawals survive deletion. It omits names, owner identifiers, addresses and device material.

`eligible` means a plan slot is available to the configuration. `forwarding` remains false. No enrollment, traffic authorization or live Relay receipt is inferred from this inventory. Independent source-region checks, peer-key verification and authenticated encrypted transit are required before carrying traffic. There is no fallback to SSH or another partition.
