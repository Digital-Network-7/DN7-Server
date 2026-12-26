# Private network configuration

[简体中文](networks.zh-CN.md) · [Server](../README.md)

The same-origin integration API stores configurations and owner requests. It can notify a separately authorized local Relay. The hosted WebApp API does not expose these routes. Run the controller alongside the HTTP service to advance deadlines with no clients connected. The stand-alone binary does this automatically.

## Owner API

Use the browser session and exact origin. Every write also requires the session CSRF header and a quoted `If-Match` with the **inventory** revision. The following four actions return the whole updated snapshot with status 200. Refetch on 412 or uncertain delivery before asking the user to try again.

| Method and path | Body or effect |
| --- | --- |
| GET `/api/v1/networks` | Read the inventory in creation order |
| POST `/api/v1/networks` | `{"name":"Home","region":"mainland"}` or `overseas`. Trimmed names have 1–48 characters and are unique per account ignoring case |
| PUT `/api/v1/networks/order` | `{"network_ids":["<uuid>"]}`. A unique, ordered subset of the owner's networks. An empty list resets preferences |
| DELETE `/api/v1/networks/{id}` | Remove the configuration and retain a withdrawal record |

The snapshot reports `revision`, `plan`, `limit`, `remaining`, `ends_at`, `observed_at`, `notice_days`, `items` and `forwarding`. Times are UTC seconds. Each item has `id`, `name`, immutable `region`, `created_at`, its own `revision`, optional one-based `keep_rank`, `state` and `on_expiry`. A missing deadline, rank, forecast or reminder is JSON null.

Free retains one mainland network. Pro and Ultra retain two and five across both regions. The Server first excludes incompatible regions, then ranks preferred networks and fills any remaining slots by creation time. Frozen configurations stay visible without taking a slot. An order change can switch eligibility immediately. Quotas count networks, never devices. Invalid regions for a tier return 403 `network_region`. Exhausted capacity and duplicate names return 409 `network_limit` or `network_name_taken`.

## Expiry and isolation

The same policy computes current eligibility and the Free forecast. The writer records the nearest applicable reminder at 7, 3 and 1 days when a currently eligible network is affected. Missed intervals coalesce. A backward clock change cannot erase a receipt. The API displays a receipt only when it was issued by the snapshot time and its remaining time fits the recorded milestone. A second downgrade can unfreeze a mainland configuration as overseas configurations lose eligibility. The forecast covers every row, including currently frozen ones. Renewal supersedes previous reminders. Expiry, suspension, eligibility changes and intended Relay revisions share the database transaction. The clock cannot roll an expired subscription back into service. A changed network supersedes previous deliveries without invalidating unrelated networks.

`GET /admin/v1/overview/networks` is available on the separate operator listener to roles allowed to read the overview. It reports disjoint eligibility, frozen and suspended counts by partition and aggregate Relay receipts. Pending withdrawals survive deletion. It omits names, owner identifiers, addresses and device material.

`eligible` means a plan slot is available to the configuration. `forwarding` remains false. No enrollment, traffic authorization or live Relay receipt is inferred from this inventory. Independent source-region checks, peer-key verification and authenticated encrypted transit are required before carrying traffic. There is no fallback to SSH or another partition.

## Pending devices and carrier receipts

Use the same session and origin at `/api/v1/networks/{id}/requests`. The network must belong to the caller. An installation replacement never inherits an earlier request.

- GET returns `network_id`, inventory `revision`, `forwarding: false`, `items` and `next`. Each item contains `device_id`, `agent_id`, `device_name`, `requested_at` and `delivery`. Pages hold up to 64 requests in ascending Agent ID order. Continue with `?after=<next>` until null. If the inventory version changes, start a fresh read. A page size never sets a membership quota.
- GET `/api/v1/networks/{id}/requests/candidates` lists the owner’s online `(device_id, agent_id)` pairs without a request anywhere in the network. It returns `network_id`, `revision`, `forwarding: false` and `items` sorted by Agent ID. A frozen network yields an empty set. Only the bounded live directory is inspected, up to 128 installations. Intersect these pairs with current standby proofs before presenting choices across pages. This read grants no permission. On an older server, keep withdrawal available and avoid guessing from one page.
- PUT requires CSRF, the inventory version and exactly `{"device_id":"<uuid>","agent_id":"<uuid>","requested":true,"confirm":true}`. Set `requested` to false to withdraw. The result contains both IDs, `network_id`, `requested`, the resulting `revision` and `forwarding: false`. Reapplying the same intent at the current revision is idempotent. A new request requires eligibility, the exact owner binding and a proven standby on an approved carrier in the same partition. The service chooses that carrier. A frozen network returns 409, a partition mismatch 403 and a missing usable route 503. Withdrawal also works offline or while frozen.
- `unassigned` means no matching carrier. `pending` awaits its current revision. `acknowledged` records the invalidation receipt, without implying live connectivity or device approval. Deletion and removal can leave an outstanding withdrawal until its own matching receipt.

If an offline device's [scheduled carrier retires](routes.md), its request becomes `unassigned` even when the server was stopped at expiry and the old listener has since been removed. This preserves the original request time, any membership freeze and the old delivery evidence. A matching authenticated route in the same partition must complete its proof before the request moves to a new carrier. That carrier must acknowledge its own revision. Neither step enables forwarding.

## Optional local carrier

Add `region` and `network_control` (for example `127.0.0.1:18448`) to the matching standby's `routes.json`. Under that standby directory create a private `network/` with an independent `control-ca.der`, `control.der`, `control.key` and the pinned `instance.der` named `<instance_id>.network`. Use a dedicated unprivileged IPv4 loopback port and distinct keys across roles. Configuration without this listener remains supported. The [Network V1 contract](https://github.com/Digital-Network-7/DN7-Core/tree/c4cedec89ec1b681db1669b82f848b64cf39d2a493cec149c220996aa72e95e7/contracts/network/v1) carries only invalidations.

Only one verified TLS 1.3 connection per configured carrier can receive updates. The four-step sequence is replay, drain newer revisions, synchronize, then await changes or a refresh. A receipt must echo the exact carrier, request ID and change on the same connection within five seconds. Retries wait 1, 2 and up to 4 seconds, with a fresh request ID each time. State changes supersede pending work. A missed receipt does not prevent the local downgrade. No new device, address, key or forwarding lease can be provisioned on this channel.
