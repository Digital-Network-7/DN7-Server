# Metering storage and recovery design

[简体中文](metering-retention.zh-CN.md) · [Metering rules](metering.md)

[Migration 0028](../migrations/0028_metering_archive.sql) adds local event groups, permanent control identities, settlement observations, daily totals and an independent clock under the existing single writer. Core V1 and monthly accounting stay intact. Online decisions have no dependency on a worker or S3. Backup and recovery requirements are described separately. **This migration does not delete business data.**

## Capacity model

Run `python3 -B scripts/measure-metering.py` from DN7-Server with Python 3.9+ and SQLite supporting STRICT, JSON, dbstat and the existing constraints under `trusted_schema=OFF`. The script applies migrations listed in `src/store.rs` in order. It creates and closes one synthetic in-memory database at a time, capped at 16,384 pages. It checks row counts, foreign keys, integrity, guard trigger names and renewal timing. It opens no business database, reads no credentials and makes no network requests.

The reference run used Python 3.9.6, SQLite 3.51.0, 4 KiB pages and migrations 0001 through 0031. Each long-running sample interleaves 128 terminal tasks over 1,024 rounds. dbstat measures all table and index pages for 131,072 receipts, up to 65,536 renewals and their local event groups. The groups column includes both indexes. Totals use unrounded values, decimal GB and 365 days.

| Scenario | Open tasks | Renewing shares | Receipt GB/year | Renewal GB/year | Groups GB/year | Total GB/year | GB written in 72 hours |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| No outstanding or new work | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| One role | 128 | 128 | 14.62 | 36.77 | 3.28 | 54.67 | 0.449 |
| Both roles | 256 | 256 | 29.25 | 73.53 | 6.56 | 109.34 | 0.899 |
| Both roles, eight tasks per share | 256 | 32 | 29.25 | 9.18 | 1.33 | 39.76 | 0.327 |
| Scale reference, independent shares | 1,000 | 1,000 | 114.25 | 287.24 | 25.62 | 427.12 | 3.511 |
| Scale reference, eight tasks per share | 1,000 | 125 | 114.25 | 35.87 | 5.19 | 155.31 | 1.277 |
| Independent shares, task row IDs above 100 million | 1,000 | 1,000 | 121.68 | 287.24 | 26.21 | 435.13 | 3.576 |

- Relay's `src/metering/account.rs` waits 15 seconds after each nonfinal acknowledgment. Open tasks with zero new bytes still report. Closing produces a final report. A held final report repeats only when evidence changes. An idle share normally waits 500 ms before attempted return. Directory listings need no content credit.
- Server's `src/metering/ledger/admission.rs` and migration 0009 share one active grant per owner and control. Terminal and file roles use separate controls. Core V1 permits at most 60 seconds. Relay normally renews halfway through the remaining lease and waits for expiry when at most two seconds remain. Month, membership, budget, certificate and drain deadlines may shorten it. A successful non-extending renewal consumes one row, then Relay waits for expiry. Duplicate requests add no rows. Each registry in `src/{terminal,transfer}/mod.rs` caps active business entries at 128. Configuration and demand may reduce this. The 1,000-task rows model a larger deployment.
- Divide open task-seconds by 15 and renewing share-seconds by 30. At 1,000 independent shares this yields 2,102,400,000 periodic receipts and 1,051,200,000 renewals yearly. Receipt rows average 54.34 or 57.88 bytes depending on integer key width and page occupancy. Renewal rows average 273.25 bytes including 132.13 for `meter_open_renewals`. The original 120 + 286 GB estimate is plausible for independent shares. Adjust for acknowledgments, duty cycle, churn, final corrections, deadlines and reconnects.
- A separate sample used 4,096 five-second tasks, each settled with one final report. Receipts, tasks, settled shares, event groups and settlement observations averaged 56, 701, 1,196, 59 and 54 bytes per row respectively. At 10,000 such starts per day, allow about 7.54 GB/year plus actual controls, owner-days and owner-months. This sample used 153 bytes per owner-day and 164 bytes per owner-month. Count a shared allocation once and exclude starts already in the steady-state model. Active samples grow binary key lists in place. Partial groups, date changes, restarts and reconnects can alter page occupancy.
- These synthetic rows measure space. No Rust workload, production sampling or throughput test ran. Budget separately for WAL, free pages, other business data, staging and snapshots. The 72-hour column measures generation alone. Long controls, unresolved writes, settlement delays and remote outages can keep data indefinitely. Before deployment, calibrate with hourly anonymous task-seconds, share-seconds, insertion counts, control lifetimes, unresolved backlog and database and WAL sizes.

## Recovery index and upgrade cost

[Migration 0030](../migrations/0030_metering_recovery.sql) adds only a partial index. The [disconnect and restart measurements](metering-pressure.md) cover updates of `active` and `draining` allocations. Other phases leave this index. All allocation rows, including unsettled or disputed reservations, remain local. The proposed 72-hour minimum for eligible receipt and renewal details grants no expiry to allocations, monthly totals, settlement proofs or replay keys. An uploaded backup changes none of these rules.

With 100,000 synthetic settled rows in a separate SQLite 3.51.0 file, the new index took 4 KiB for two recoverable rows, 12 KiB for 128 and 52–56 KiB for 1,024. Page occupancy varies. SQLite progress counters for one allocation insert, drain and settlement went from 130, 108 and 113 steps to 139, 123 and 124. These counts cover individual SQL statements with small JSON fixtures. Report and renewal journals have no new index.

The first upgrade reads all existing allocations once to build the index. With two recoverable rows and 10,000 or 100,000 settled rows the isolated index build took 0.94 or 5.77 ms (seven-run medians, warm cache). End-to-end local release startup at 100,000 rows took 137 ms on schema 29, 250 ms while upgrading and 134 ms after restart (five-run medians). Startup still checks foreign keys and database integrity, both before and after migration for an older schema. Rehearse on a stopped copy with realistic data volumes and allow a maintenance window. Older binaries reject schema 30.

## Migration, accounting and verified time

- Take a consistent snapshot and rehearse upgrades on a copy. The appended migration preserves earlier checksums, foreign keys, catalog verification and receipt protections. `meter_generations` binds each control ID to a Relay and instance. Registration, disconnect, replacement and startup fencing commit with the corresponding ledger changes. A closed ID cannot reopen. Exact replays remain available to the original live control. Orphans keep their reserved credit. A local proof that the first send was never polled still permits withdrawal.
- `meter_settlements` commits with settlement and the monthly account. A missing observation on an old settlement leaves its time unknown. `meter_daily` aggregates confirmed deltas by owner, original billing period and trusted UTC acceptance day. Late confirmations stay in the original period. `utc_day` holds Unix seconds at UTC midnight. Old confirmed monthly totals and new deltas with uncertain dates use a `NULL` day. A storage failure rolls back the task watermark, receipt, group and daily and monthly totals together. Rust checks unsigned 64-bit arithmetic. `snapshot.rs` retains the distinction between missing evidence, real zeroes and outstanding credit.
- `meter_retention_clock` is independent of authorization and the seven-day Agent policy. It counts only intervals up to 60 seconds within a process when wall and monotonic deltas agree and a longer baseline remains consistent. Progress is checkpointed about once a minute. Anomalies suspend accrual immediately. Restarts earn no downtime. A long shutdown or previous anomaly requires at least a minute of stable observations. Leave unwitnessed settlement and closure dates unknown. Expiry, UUIDs, sequence values and billing periods cannot establish age.

### Handling a clock alert

`DN7 metering dates paused` on stderr covers a failed clock check or restart warmup. Follow the [UTC verification procedure](agents.md) before restarting. A failed write, lock conflict or notification overflow still fences the link. It preserves the last committed clock reference and discards pending elapsed time. A return to the original UTC trajectory also needs an agreeing adjacent interval. A long pause can therefore take another reading to clear. `DN7 metering UTC checks passed` indicates recovery after a pause. The clock still requires an observation at or above its stored high-water mark.

Check new dated confirmations after recovery. Undated daily totals and archive events remain undated, including after restart. Never backfill from the new clock. Monthly accounting retains the allocation's original period. The monotonic epoch limit can still seal a batch during an anomaly. Sealing or uploading a batch proves no date or retention age. Keep metering retention cleanup disabled while time is uncertain.

## Read-only incremental scans

The 16-byte `source_id` in `meter_archive_source` identifies a database and contains no key material. Readers use short transactions to capture this ID and three independent upper bounds. Resume from the last verified position. After restoring an older snapshot, reconcile source identity, stream ranges, published batches and the local tail first.

- Read legacy receipts by `(task,sequence)` up to `legacy_task`. Scan old controls by `meter_generations.generation` up to `legacy_control`, then page by each control's `request_id`. Upgrade seeks distinct renewal key prefixes to preserve even a control missing from its allocation. Reject mismatched allocations, controls or keys and retain the original evidence. Both legacy streams have unknown dates.
- Read new groups from `meter_archive_events` by increasing `event_id` up to `sealed_through`. Each group covers at most 64 records. Find a task's receipts by inclusive eight-byte big-endian sequence bounds and actual count. Allow gaps and read each original 32-byte digest. Only the task holds its last report. Each share's renewal group appends 16-byte request UUIDs in admission order. Look up the original control and request key to retrieve its expiry cap. Retries add no records. A first successful renewal counts even if expiry did not advance.
- The controller seals the prefix at a trusted UTC day change, on recovery or after 24 monotonic hours. Maintenance runs even with no live connection. Unsettled evidence is included. A consistent full snapshot covers the open tail. Verify endpoints, counts, control and share before advancing. Resume an interrupted group at the same group and position. Neither a global maximum task sequence nor random UUID order tracks new admissions.

[Migration 0031](../migrations/0031_metering_seals.sql) creates an immutable row in `meter_archive_seals` in the same transaction as each advance of `sealed_through`. An upgrade assigns one fresh identity to any already sealed prefix and leaves open groups untouched. A rollback undoes both changes. The worker uses the primary key to locate the first seal covering the last archived event, including batches split inside a single seal. See [archive compatibility](backup.md#resuming-after-a-database-upgrade-or-restore) before reusing an old queue. Earlier Server builds reject schema 31.

The capacity script separately advances the boundary once per short-task group. With event IDs starting at 1, the seal table took 4, 16 and 112 KiB for 1, 365 and 4,096 seals. These totals are separate from the table above. Larger IDs and page fill can change them. The number of seals depends on nonempty closures, including recovery after interruptions.

## Read-only retention report

Run the [age scan](../scripts/report-metering-retention.py) on a **closed, isolated schema 31 full restore** before starting Server. It scans all rows and checks schema history, integrity, final receipts and monthly reservations. Use the canonical absolute path of a private directory containing only the restored `control.sqlite3`. The command rejects links, sidecars and WAL format. A failed check returns an error instead of partial counts. Run it away from the live database.

```sh
python3 -B scripts/report-metering-retention.py "$RESTORED_DIRECTORY/control.sqlite3" --hours 72
```

The minimum is 72 hours and can only increase. `receipts` and `renewals` count actual detail rows. For each stream the following groups add up to `total`.

| Group | Why a row belongs here |
| --- | --- |
| `conflict_or_orphaned`, `unknown_writes`, `unsettled` | A dispute, unresolved delivery or incomplete settlement still applies. |
| `control_open` | The original control can still present a receipt. |
| `time_unproven` | The restored clock cannot yet establish age. A close just after the last persisted clock reading can produce this result. |
| `within_window` | At least one clock falls short of the required interval. |
| `age_met_only` | Both recorded clocks meet the age window plus the 60-second checkpoint margin and any remaining lease or cooldown. |

A result of `age_met_only` is useful for sizing. It cannot authorize deletion. `archive_coverage_checked` and `automatic_deletion` stay false. A [separate index check](backup.md#verify-a-complete-indexed-metering-prefix) verifies only the chosen prefix. Comparing totals alone cannot link these rows to individual verified batches.

Run `python3 -B scripts/test-metering-retention.py` for synthetic snapshots. Use `DN7_TEST_RETENTION_REPORT=1 cargo test --frozen --features backup --lib restored_ledger_preserves` for the Rust writer and Python report on restored data. Both need Python 3.9+ with SQLite support for the migrations and JSON functions under `trusted_schema=OFF`.

## Future retention requirements

Keep one year of daily totals by default and monthly totals permanently. Retain task and allocation bindings, final reports, file limits, withdrawals, return proofs and cooldowns.
1. Original controls can replay old reports after settlement. Check exact `(task, sequence, digest)` proofs. Multiple shares on a control share the `(control_id, request_id)` namespace. Preserve the original allocation and expiry cap. A maximum sequence alone cannot verify earlier reports. Conservatively retain both journals for **at least 259,200 seconds after the latest of settlement, grant termination, permanent control retirement and resolution of holds**. Allow longer configuration. Block cleanup for live controls, unfinished work, unknown bytes, conflicts, orphans, outstanding share credit and missing time evidence. Reconcile other monthly reservations independently.
2. Stage 4 requires a separate review of a guarded migration. Keep updates forbidden. The existing writer must match each exact key and content to a verified batch in a short transaction, rechecking retired control, lifecycle, age, digest and restore evidence. Reject unrestricted deletion, replacement and bypass. Retain control tombstones, task and allocation bindings, batch ranges and digests. Reject stale generations before accounting and prevent a new control from replaying old authority. Online decisions use local state only.

## Backup and recovery requirements

The [optional worker](backup.md) implements local capture, journaled publication, readback and isolated restoration. The following requirements also cover later deployment, operational integration and expiry.

- Gate incremental archiving, full backups, S3 upload, local cleanup and remote expiry separately. Default all off. A daily low-load run may archive committed rows under 72 hours old. Archive only the evidence that survives for legacy reports.
- Group by environment, UTC day, type and batch. Version records and preserve original keys, scope, period, canonical counts and lossless binary encoding. Compress before authenticated chunk encryption with reviewed Rust libraries, separate key management and unique nonces. Authenticate a manifest binding database generation, batch, schema and data versions, ranges, counts, time coverage, chunk order and lengths, key ID and SHA-256. Keep keys and S3 credentials out of code, logs and backups.
- Persist preparation, sealing, upload, remote verification, recoverability, failures and multipart progress. Retry identical ciphertext only and reject divergent content. Use a separate rate-limited worker. Upload data, retrieve and verify bytes, decrypt, decompress and parse, then publish and reread the authenticated manifest. HTTP success and ETags alone never authorize deletion. Reconcile on restart. Retain local data, back off and alert on interruption, corruption, low disk or service outage. Evaluate the existing Admin UI for last success, redacted failure, backlog, candidate count, free space and WAL. Default remote detail retention to one configurable year, preserving objects referenced by restores or unresolved cases.
- Local HTTPS fixtures exercise the S3 operations. Revalidate against a disposable OpenList target before use. Use HTTPS, region `us-east-1`, path-style addressing, SigV4, checksums when required in both directions, classic transfer, a 16 MB threshold, 8 MB parts, concurrency one and standard retries with three attempts. Bucket `server-backups` and prefix `test-server/` are test references only. Separate production configuration. Reported 17 MB transfer, merge and download times of 1.8, 53 and 122 seconds call for separate deadlines with measured headroom. No service was contacted here.
- Periodically copy the full database in bounded steps through SQLite's online backup API with a separate reader, time limits and WAL monitoring. Existing offline procedures require complete shutdown. Keep migration metadata, event watermark and batch catalog from the same snapshot. Restore in isolation. Verify integrity, foreign keys, account state, session revocations, control generations, totals, frozen balances and idempotence. Digests cannot recreate unbacked transactions. Reconcile gaps since the snapshot and prohibit reopening or releasing credit if the tail is uncertain.
- Any future expiry must check lifecycle, reliable UTC and witnessed age with at least one extra minute for checkpoint lag. Suspend local and remote expiry during clock anomalies or uncertain recovery. Bound rows, bytes and time in each short transaction. Monitor WAL, checkpoints and page reuse. Schedule full compaction separately.

## Acceptance gates

With locked dependencies prepared, run `cargo test --frozen --lib metering` and `cargo test --frozen --test api traffic`. Tests cover upgrades from 13, 27 and 29, repeated startup, control replacement, month and year changes, delayed corrections, exact and contradictory replay, cross-share renewal IDs, open groups, transaction failure and clock jumps. `scripts/test-upgrade.py` also exercises stopped-snapshot recovery and downgrade refusal. Before enabling cleanup, verify the 72-hour boundary, interrupted multipart uploads, merge timeout, remote corruption, prolonged outage, disk exhaustion, duplicate batches and full restoration. Review enablement only after restored accounting and permissions match, every failure blocks cleanup and the coordinated eight-project checks pass.
