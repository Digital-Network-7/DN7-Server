# Metering under concurrent file progress

[简体中文](metering-pressure.zh-CN.md) · [Relay metering](metering.md)

The SQLite owner checks live grants before and after a file progress update. Each check now queries the existing `one_meter_share` partial index once per control generation represented in memory. Each returned allocation must belong to that exact generation. A missing grant, expiry, operator drain, revocation or conflict still stops the affected share. Stops are published after commit. There is no shared cache across transactions.

The SQL statement count falls from two per share to two per live generation per write. The work per check still grows with the active shares in those generations. A test adds 4,096 orphaned shares and 128 unrelated active generations and checks that the lookup returns only the requested generation with zero SQLite full-scan steps.

## Reproduce

Use a non-privileged account with the pinned Core and locked dependencies prepared. Each run creates private synthetic data. The network test uses dynamic loopback ports.

```sh
sh scripts/core.sh check
cargo test --release --frozen --lib active_scan
cargo test --release --frozen --lib active_share_probes -- --nocapture
DN7_METERING_PRESSURE=1 cargo test --release --frozen --test api file_progress_with_live_terminal -- --nocapture
cargo test --frozen --test api short_writer_pressure
```

The tables show medians of 15 alternating pairs of optimized test binaries on macOS arm64 with Rust 1.100.1. Each pair compares the per-share query on revision `0d4d528` with the indexed lookup using the same fixtures. Timings include local scheduling variation. CI checks correctness and query counts without asserting timing thresholds.

## Short bursts on the writer queue

The single SQLite writer has 64 FIFO slots. With a private control listener enabled, ordinary requests can occupy up to 56 of them. The remaining eight allow concurrent file, terminal, meter and Agent renewals plus room for standby and background work. They share that space, with no reservation per connection. HTTP-only instances can use all 64 slots for ordinary traffic. An ordinary request that cannot enter immediately receives 503.

A queued request holds its ordinary permit until the writer takes the job, even if the caller disconnects. Failed submissions return their permit immediately. The writer still processes accepted jobs in order. Authenticated terminal, file, meter, Agent, route and private network controls can wait up to 250 ms for an available slot if other work fills the FIFO. The connection limits bound waiting workers, with one outstanding request per link. Expired or cancelled waits cannot enqueue a later write. The deadline controls admission only. Existing RPC, certificate, lease and shutdown deadlines still apply. An uncertain commit or a lost reply never causes automatic replay.

The integration tests lock a private database, launch 72 authenticated browser reads and require a 503 before polling the control action. A separate worker releases the lock after a requested delay of 40 or 350 ms. Scheduling delays and SQLite lock retries can extend the observed wait. The slow case exceeds the admission deadline and proves that ordinary traffic alone cannot exclude the original controls. The tests check simultaneous renewals, metering registration and retirement, Agent heartbeat identity, standby release and the next route epoch, plus private network notices and matching receipts. [Storage tests](../src/store/tests/background.rs) also cover full queues, cancellation, revocation, expiry, rollback and real storage faults.

## Disconnect and restart with settled history

[Migration 0030](../migrations/0030_metering_recovery.sql) indexes only `active` and `draining` allocations by control ID. Disconnect seeks one control. Recovery after startup or a writer failure scans that partial index across all controls. Both updates require the index because statistics from a small ledger can otherwise cause a full table scan as history grows. Work still increases with the number of shares requiring recovery.

```sh
DN7_RECOVERY_PRESSURE=1 cargo test --frozen --lib orphaning_work -- --nocapture
DN7_RECOVERY_PRESSURE=1 cargo test --frozen --lib recovery_burst -- --nocapture
```

The [ledger test](../src/metering/ledger/tests/recovery.rs) profiles the two production updates with bundled SQLite. Each changed one row. With 10,000 and 100,000 settled shares under the same control, schema 29 used 60,117 and 600,117 VM steps on disconnect and 40,106 and 400,106 on recovery. Both plans scanned the table. With schema 30 the counts were 116–117 and 108, including a run with stale statistics. The separate generation update used the existing `meter_open_generations` index and 77 steps with 512 retired controls.

The [writer test](../src/metering/registry/pressure/recovery.rs) queues 16 concurrent control operations ahead of maintenance. Each generation has one active and one draining share. Eight disconnect then reconnect and eight are replaced directly. All receive a late release for the old generation. With 100,000 unrelated settled rows, median time from submission through maintenance was 88.82 ms on schema 29 and 4.38 ms on schema 30 in seven local debug runs per build. Neither crossed the five-second watchdog. These synthetic channels exercise SQLite and the production writer queue. They exclude the network and cannot establish a safe deployment size.

See the [storage measurements](metering-retention.md) for write costs, startup checks and the distinction between recovery and retention.

## SQLite writer

The [writer test](../src/store/tests/pressure.rs) reserves a separate upload share for each owner under one control. It validates the delivered upload gate and writes one synthetic row per owner through the normal queue, with up to 32 requests in flight. Test-only SQLite tracing measures submission to first BEGIN, each BEGIN through COMMIT, and statement counts excluding trigger subprograms. Trace overhead applies to both builds. The queue has 64 slots. At 100 owners its median peak occupancy just before submission was 30 → 31.

| Owners | Active checks | All SQL | Wait P95 µs | Transaction P95 µs | WAL frames |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 200 → 20 | 434 → 254 | 1,363 → 1,141 | 123 → 106 | 13 → 13 |
| 32 | 2,048 → 64 | 2,794 → 806 | 7,064 → 3,249 | 176 → 90 | 41 → 37 |
| 64 | 8,192 → 128 | 9,691 → 1,611 | 11,882 → 3,930 | 254 → 113 | 90 → 74 |
| 100 | 20,000 → 200 | 22,357 → 2,517 | 17,583 → 4,639 | 344 → 116 | 156 → 116 |

WAL counts come from passive checkpoints around each batch. They reflect logical SQLite writes, including time-dependent updates to the persisted clock. The OS block counters reported zero on this host, so physical disk throughput remains unmeasured. User plus system CPU time for the entire four-size writer test fell from 0.18 to 0.12 seconds.

## File, terminal and Agent controls

The [integration test](../tests/transfer/pressure.rs) runs real mTLS WebSocket controls, one paired Agent, one terminal and independently authorized uploads. It sends eight rounds of ordered progress through the same file connection. Every tenth file starting with the first in each round overlaps a terminal renewal and an Agent heartbeat. Each report advances by 64 KiB. The test verifies progress acknowledgments, records final confirmed traffic and settles each upload. Without the environment variable, the same path runs with two owners for one round.

| Uploads | Reports | Reports/s | File mean µs | File P95 µs | File P99 µs | Renewal P95 µs | Heartbeat P95 µs |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 80 | 3,579 → 4,101 | 265 → 230 | 354 → 307 | 470 → 426 | 509 → 431 | 566 → 430 |
| 32 | 256 | 2,460 → 3,486 | 371 → 264 | 486 → 333 | 642 → 505 | 725 → 444 | 822 → 512 |
| 64 | 512 | 1,606 → 2,615 | 568 → 354 | 703 → 422 | 887 → 541 | 1,126 → 650 | 1,261 → 768 |
| 100 | 800 | 1,076 → 2,046 | 855 → 450 | 1,000 → 561 | 1,242 → 651 | 1,597 → 860 | 1,825 → 970 |

At 100 uploads, median per-run P99 fell from 2,087 to 1,030 µs for terminal renewals and 2,462 to 1,196 µs for Agent heartbeats. With 80 samples per control per run these are per-run maxima and varied with host contention. CPU time for the whole integration process, including account creation, setup and teardown, was 2.94 → 2.35 seconds. This measures control acknowledgments. Payload sizes are simulated, and SSH, SFTP and public-network throughput require separate tests.
