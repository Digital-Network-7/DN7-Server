# Relay provider spending limit

**English** · [简体中文](node-budget.zh-CN.md) · [Operator access](admin.md) · [Personal metering](metering.md)

One optional guard protects one approved Relay and its terminal, file and standby roles. Only the separate operator listener can record observations or change admission. All business roles using the same physical budget must have the same Relay ID and the same SQLite authority. The account ledger cannot measure provider traffic. A provider may count both directions, two network legs, encrypted framing, other services and idle control traffic.

**Local validation only.** The operator must verify the billing period, units, directions, inclusion of overhead and a total upper rate externally. No automatic provider feed or hard network shaper is included. An inaccurate sample, a restored older database, unbounded background traffic or an underestimated link can exceed the intended cap. Keep provider-side spending alerts and limits independent.

## Configure one authority

Create a private `0700` directory and write `node-budget.json`. Add `--node-budget-dir DIR` alongside at least one forwarding role, plus [operator access](admin.md) to manage it. The following decimal-GB example uses synthetic values only.

```json
{
  "relay_id": "8f7cb82a-bd87-443d-bfc3-baa7f7752267",
  "limit_bytes": "800000000000",
  "safety_bytes": "3000000000",
  "min_admission_bytes": "1000000000",
  "max_billed_bps": 60000000,
  "sample_ttl_secs": 120,
  "drain_seconds": 45
}
```

- All byte counts are canonical unsigned 64-bit decimal strings. For example, 800 GB is 800000000000 bytes, while 800 GiB is 858993459200. Set the operational stop line independently of the plan's full allowance.
- `max_billed_bps` is a positive integer through 9007199254740991. Use the worst aggregate billable bits per second across the roles, directions and services. Include bursts and delayed shutdown in the margins. Never substitute a personal bandwidth tier.
- `sample_ttl_secs` is 1–3600. The admission threshold must cover at least the full interval at that upper rate. The safety reserve must cover at least 65 seconds at that rate for shutdown and in-flight authority. Increase it when overhead or billing delays require more. Their sum cannot exceed the limit. `drain_seconds` is 1–300.
- After the first guarded boot, starting business roles with the policy missing or a different Relay ID fails. Offline provisioning without a forwarding role remains available. Replacing a policy or restarting the authority leaves the node locked. Verify a new sample after startup and explicitly resume.

The authority persists the highest observed wall time in milliseconds in `node_budget_clock`. A newer observation updates one row without changing the admission version. If the clock rolls back across a restart, the new sample must be later than the previous high-water mark. Losing this row prevents a guarded node from starting. Restore the entire database and its transaction log together.

## Record the provider sample

Observers and administrators can use `GET /admin/v1/node-budget`. A disabled authority returns `{"enabled":false}`. The enabled result contains the policy, `enabled`, `version`, `mode`, `reason`, `remaining_bytes`, `valid_until_ms`, `drain_until_ms`, `resume_allowed` and `snapshot`. The sample and its remaining budget and expiry can be null. The drain deadline is null outside a drain. Use the mode and version for decisions. A retained historical sample alone never authorizes traffic.

Only administrators can write. Use the [operator session and CSRF token](admin.md), a quoted `If-Match` version, a fresh canonical lowercase UUIDv4 `Idempotency-Key`, and the exact JSON object. Allowed operator reasons are `security`, `review` and `request`. The dates below illustrate the shape. Replace all values with current verified evidence.

`PUT /admin/v1/node-budget/snapshot`

```json
{
  "snapshot": {
    "period_start_ms": 1775001600000,
    "period_end_ms": 1777593600000,
    "covered_until_ms": 1775252700000,
    "observed_at_ms": 1775253600000,
    "confirmed_bytes": "790000000000",
    "unreported_upper_bytes": "4000000000",
    "outstanding_bytes": "3000000000"
  },
  "reason": "review",
  "confirm": true
}
```

Use UTC Unix milliseconds for the provider's actual period, including its time zone. The start is inclusive, the end exclusive. Require positive start ≤ coverage cutoff ≤ observation ≤ Server time < both the period end and observation plus TTL. The observation must be strictly newer than the last one and any restart or stop. In a period, the cutoff and confirmed bytes cannot decrease. A new period cannot overlap an earlier period. Reconciliation must account for any prior in-flight use across the boundary.

Count each component once, aligned to the same observation.

| Component | Meaning |
| --- | --- |
| `confirmed_bytes` | Cumulative provider usage through the coverage cutoff |
| `unreported_upper_bytes` | Conservative upper bound on uncovered usage from cutoff through observation |
| `outstanding_bytes` | Physical bytes already allocated but still spendable after the observation |
| `safety_bytes` | Extra control, stop and uncertainty reserve |

The available admission budget at observation is the limit less those four values, floored at zero. The example yields 800 − 790 − 4 − 3 − 3 = 0 GB. An open node enters drain. Existing work can spend at most the time supported by the physical margin excluding safety, bounded by the original drain deadline and the sample's own validity. If committed spending alone exceeds that margin, the guard locks immediately.

## Change admission

`PUT /admin/v1/node-budget/mode`

```json
{"mode":"stop","reason":"security","confirm":true}
```

| Mode or command | Result |
| --- | --- |
| `resume` | Only from locked with a newer, healthy sample and `resume_allowed`. A new period requires explicit confirmation. |
| `drain` | Only from open. Refuse new grants and redemptions, retire standby and unfinished setup. Eligible in-flight work has a bounded deadline. Later samples cannot extend or cancel that drain. |
| `stop` | Lock from any state and invalidate earlier recovery evidence. Revoke business access while retaining management access. |

Running out of margin, stale observations, period end, a backwards clock step or a drain deadline also close admission. A separate monotonic clock prevents a stalled wall clock from extending authority. No automatic restart, reopening or replay of traffic occurs.

Successful writes return the **current** status. An identical retry by the same operator with the original headers and body returns the latest status without executing again. A key reused for a different command, revision, reason or actor returns 409. A competing update returns 412. Re-read before making a new decision. Each transition is recorded in the append-only `node_budget_events` table in the same database transaction as the operator change. Operator audit rows contain bounded action and mode metadata. They exclude raw readings and request keys.

Run `cargo test --frozen --lib capacity::` and `cargo test --frozen --test api admin::capacity::` for deterministic clock, restart, authorization, idempotency and concurrency coverage.

## What happens to connected clients

During a drain, capabilities disappear and new tickets, replacements, redemptions and traffic allocations are refused. The controller retires every Agent standby, including a proved route. The Agent's registration and heartbeat can stay online. Reassignment after recovery uses a fresh route and a higher epoch. Ready terminals and streaming or committing transfers may finish within the earlier of the original lease and the drain deadline. A metered file must have received its allocation. Neither new renewals nor retries can extend these limits.

Locking revokes forwarding authority and stops active allocations. An interrupted transfer is recorded as `failed`. An upload at commit is `uncertain`, and an upload past its pending phase may need cleanup. Check the recorded result before retrying. Login, administration and authenticated control connections remain available. The original meter may submit final evidence and return an allocation. A new connection cannot settle a previous generation's unconfirmed bytes.

For a local Admin UI test, run `cargo run --frozen --example admin_budget -- NEW_DIRECTORY` with an unused path. Pass `--relay-dir NEW_DIRECTORY/relay --node-budget-dir NEW_DIRECTORY/node-budget` alongside the normal test data and Admin directories. The example selects loopback ports and generates a private, empty role. It retains no client signing key and approves no SSH destination.

## Placement for new requests

The [Rust selector](../src/scheduler/mod.rs) is a library policy. The running controller still has one static local Relay per role. It does not collect fleet telemetry, discover a client's region or dispatch across nodes. Run `cargo test --frozen --lib scheduler::` for synthetic cases.

To integrate `scheduler::select_new`, map Beijing `r01` to its approved Relay UUID in trusted inventory. Determine the client's region at a trusted ingress. Never accept a browser's choice of Relay, location, utilization or latency.

1. Build one snapshot per Relay for the requested operation and destination. Require valid permissions, host and Agent bindings where applicable, a live authenticated control connection, reachability, open provider budget and capacity after reservations. Intersect their validity windows with the load sample's on the local monotonic clock. Omit missing evidence. Expired or future snapshots are ineligible.
2. Use the highest monitored utilization in basis points (for example CPU, memory, link and session slots). At **90% or higher** a node takes no new assignments. This does not trigger a provider drain or move active sessions. Existing security, lease and budget cutoffs still apply.
3. Compare fresh positive round trips from this client through each Relay to the same destination. For mainland China, choose eligible Beijing `r01` unless a comparable route measures strictly faster. A tie or missing Beijing measurement keeps Beijing. If Beijing is ineligible or the client is elsewhere or unknown, choose the lowest measured latency. Unmeasured paths rank last. Break remaining ties by lower utilization, then UUID. Plan priority never enters this comparison.
4. If no candidate qualifies, defer admission. Recheck authorization, generation, budget and capacity and reserve atomically on the chosen authority before granting. Renewals and active traffic stay on their existing authority.
