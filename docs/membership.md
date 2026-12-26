# Personal membership

**English** · [简体中文](membership.zh-CN.md) · [Browser API](api.md) · [Operator access](admin.md)

A new account starts on Free. An administrator can grant time-limited personal access for testing. No payment, order, team role, lifetime plan or automatic renewal is involved. Paid access never confers operator privileges.

| Tier | Monthly CNY | Yearly CNY | Bandwidth | Scheduling |
| --- | --- | --- | --- | --- |
| Free | 0 | 0 | High speed (10 Mbps) | Standard (third) |
| Pro | 2.99 | 29.90 | Ultra speed (30 Mbps) | Priority (second) |
| Ultra | 9.90 | 99.00 | Ultra speed (30 Mbps) | Priority (first) |

Pro costs **CNY 0.99 per month or CNY 9.90 per year** through June 30, 2027, Beijing time. At 00:00 on July 1, 2027 (UTC+8), the regular prices above take effect. The annual price is ten times the monthly price. Server returns the effective prices in `monthly_fen` and `yearly_fen` on each request. Once the membership clock passes the cutoff, rolling back the system clock cannot restore the discount.

Clients display only the labels. The values in parentheses give the combined upload and download limit and the actual scheduling order. Pro and Ultra both show “Priority”. Server assigns `priority` 1 to Ultra, 2 to Pro and 3 to Free.

The optional [local Relay metering service](metering.md) uses this catalog to authorize aggregate rates and priority. It requires explicit monthly allowances. Terminal status and file progress cannot establish measured usage.

## Browser API

`GET /api/v1/account/membership` uses the current user login. It accepts no user selector. The response is private and uncached.

| Fields | Meaning |
| --- | --- |
| `plan`, `revision` | Effective `free`, `pro` or `ultra` and a monotonically increasing personal entitlement revision |
| `starts_at`, `ends_at` | Unix seconds, start included and end excluded. Free has no end. |
| `period` | UTC calendar month as `{starts_at,ends_at}`. A clock rollback makes this field null until time catches up. |
| `usage` | Null until a verified accounting snapshot exists. It conveys neither zero consumption nor unlimited access. |
| `plans` | One entry per tier. Prices use integer `monthly_fen` and `yearly_fen`. Other fields are `plan`, `speed_mbps`, numeric `priority` from one to three, `monthly_high_speed_bytes` and `overage_kbps`. |

The optional `membership.json` lives in the private data directory. Restart to load changes. Without a file, traffic limits remain unset. With a file, specify all three tiers. Each field may be absent or null. A monthly amount is a canonical unsigned 64-bit decimal string. The string `"0"` means no high-speed allowance. A reduced speed is a positive integer in decimal kilobits per second below that tier's high-speed rate.

```json
{
  "free": {"monthly_high_speed_bytes": null, "overage_kbps": null},
  "pro": {"monthly_high_speed_bytes": null, "overage_kbps": null},
  "ultra": {"monthly_high_speed_bytes": null, "overage_kbps": null}
}
```

## Administrator workflow

Use the separate [management listener](admin.md) as an administrator. `GET /admin/v1/accounts/{id}/membership` returns just the current entitlement and revision. Send a PUT to the same path with a fresh canonical UUIDv4 `Idempotency-Key`, `X-CSRF-Token`, and the entitlement revision in quoted `If-Match`. Account suspension uses a different version.

- `grant` starts Pro or Ultra while the current tier is Free.
- `replace` explicitly ends an existing paid tier and starts the other paid tier immediately. A replacement does not add remaining time.
- `end` immediately returns a paid account to Free. The example below is a complete end request.

```json
{
  "command": "end",
  "plan": "free",
  "ends_at": null,
  "reason": "review",
  "confirm": true
}
```

Every request requires confirmation and a reason from `request`, `review` or `security`. Paid decisions require an explicit future `ends_at` no more than one UTC calendar year away. A leap-day anniversary clips to February 28. Suspended accounts cannot be changed. Decisions, idempotency records and audit events commit together. A stale revision returns 412. A reused key with a different actor, subject, revision or input returns 409. An exact retry returns the original 200 result and records a replay. Read again for the current state.

The service checks expiries at startup and on account and management access. It records expiry at the agreed end, increments the revision and returns the account to continuous Free. The persisted latest observation prevents a backward clock from restoring expired access. New decisions freeze during clock rollback. Existing accounts created by earlier builds migrate to Free with their original creation time. A manually inserted paid account without an end time blocks migration for review. Preserve the private directory when investigating a failed upgrade.

## Usage history

`GET /api/v1/account/usage?limit=2` returns an uncached, read-only snapshot for the current login. The optional `limit` is a single decimal integer from 1 to 12 and defaults to 6. Other parameters, duplicate keys, leading zeros and user selectors are rejected. This endpoint shares no task, host, credential or Relay identifiers.

```json
{
  "metering_enabled": true,
  "as_of": 1796742000,
  "periods": [
    {
      "starts_at": 1796083200,
      "ends_at": 1798761600,
      "usage": {
        "uploaded_bytes": "100",
        "downloaded_bytes": "50",
        "high_speed_bytes": "140",
        "reserved_bytes": "10",
        "frozen_bytes": "6"
      }
    },
    {
      "starts_at": 1793491200,
      "ends_at": 1796083200,
      "usage": null
    }
  ]
}
```

- `as_of` is the UTC Unix second of the account read. The first interval contains that second. Earlier months follow in descending order with no gaps. Each interval includes its start and excludes its end. During a clock rollback, `as_of` is null and `periods` is empty.
- `metering_enabled` describes the current Server configuration. Previously recorded evidence remains readable during account-only maintenance. A month with no evidence has `usage: null`. A verified task with zero bytes can produce explicit zero counters.
- All five byte counters are exact unsigned 64-bit decimal strings. Use integer arithmetic. Confirmed traffic is uploaded plus downloaded. Confirmed high-speed bytes are a subset. Late confirmations update the task's original month.
- `reserved_bytes` covers all outstanding high-speed credit. Its `frozen_bytes` subset covers uncertain high-speed writes and the unreturned balance of stopped or disconnected shares. In the example, six of ten reserved bytes are frozen. Four remain available to active work. Confirmed traffic remains 150 bytes.
- The membership endpoint keeps its existing fields. Only this history endpoint exposes the frozen subset. A tier change cannot erase earlier use. Avoid comparing past months with the current tier as if it applied to those months.

[HTTP history tests](../tests/membership/mod.rs) · [Reservation and restart tests](../tests/terminal/traffic.rs) · [Read indexes](../migrations/0011_traffic_history.sql)

## Accounting rules

- Keep traffic months independent of membership intervals. A tier change cannot reset already confirmed usage. Late reports belong to the original period.
- At each authority, distribute combined upload and download rate, burst and remaining high-speed bytes across **all** processes and nodes. File and terminal instances share the account ceiling through separate bounded allocations. Expired rate capacity may be reassigned. Unconfirmed high-speed bytes stay reserved until reconciled.
- Bind each approved allocation to its period, Relay, process, control generation and budget lease. Account for confirmed client payload only once. Exclude control frames, protocol overhead and duplicated Agent traffic. Send cumulative counters every 15 seconds and on close. In one transaction, validate the task and sequence, record only deltas, ignore stale or exact duplicate reports and flag conflicting counters.
- A verified usage snapshot contains `uploaded_bytes`, `downloaded_bytes`, `high_speed_bytes`, `reserved_bytes` as decimal strings and `as_of` as Unix seconds. Reservations represent outstanding high-speed grants. Exclude them from confirmed usage.
- Metering priority does not select a Relay or region. The [placement policy for new requests](node-budget.md#placement-for-new-requests) compares eligible paths by measured latency.

[Catalog tests](../tests/membership/mod.rs) · [Authorization tests](../tests/admin/membership.rs) · [Migration](../migrations/0006_memberships.sql)
