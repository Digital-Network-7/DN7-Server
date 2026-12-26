# Encrypted backups and isolated recovery

[简体中文](backup.zh-CN.md) · [Retention and ledger evidence](metering-retention.md)

`dn7-backup` is an optional local process. Server never starts it, connects to S3 or reads its credentials. A **full snapshot** restores one consistent database view. **Metering archives** preserve sealed receipts and renewal evidence for audit. They cannot recreate every transaction after a snapshot. Automatic deletion is off. No command in this worker purges ledger rows, completed objects or local backup pairs.

## Rehearse first

Use the existing [Core preparation steps](../README.md#verify), then run these checks from the repository root with dependencies cached.

```sh
cargo build --frozen --bin dn7-server
cargo build --frozen --features backup --bin dn7-backup
cargo test --frozen --lib --features backup
python3 -B scripts/test-backup.py --bin-dir target/debug
```

The exercise keeps a WAL reader open during writes. It starts fresh worker processes, moves the stopped test source aside, restores two distinct snapshots into new directories and checks account isolation through real local logins. It also checks damaged data, key mismatch, restart deduplication and destination reuse. Unit tests run a local HTTPS S3 fixture, interrupted multipart transfers and a ledger rehearsal covering settlements, open reservations, disputed and unknown writes. No provider account is needed. A successful rehearsal does not qualify an external OpenList instance.

## Provision a separate scope

Use a dedicated service account with read access to its own live database and exclusive access to its backup area. Use absolute canonical paths, private directories (0700) and single-link regular files (0600) owned by the operator. Do not use symlinks, writable shared parents, a repository, a public mount or a synced folder. Keep the configuration, backup key and object-store credential file outside both data directories. Pre-create an **empty** spool. Keep the spool and restoration staging area on protected storage. Temporary files can contain plaintext.

1. Run `dn7-backup identity /srv/dn7-test/data` against a migrated database. Replace the illustrative dataset below with the returned UUID.
2. Provision a dedicated random 32-byte binary key without encoding or a trailing newline. Keep an independently protected recovery copy away from the storage credentials and backups. Never pass secrets as arguments. Rotation requires a separate scope with a tested recovery path for the old key.
3. Start with remote access disabled. For S3, supply a private JSON file with exactly the string fields `access_key` and `secret_key`. Use a dedicated prefix with read, write and multipart rights. This worker needs no delete rights. Test and production must use separate datasets, directories, credentials, keys and prefixes. The values below are for a disposable test. No address or credential is included for a live service.

```json
{
  "environment": "test",
  "dataset": "11111111-1111-4111-8111-111111111111",
  "source": "/srv/dn7-test/data",
  "state": "/srv/dn7-test/spool",
  "key_file": "/srv/dn7-test/keys/backup.bin",
  "daily_archive": true,
  "full_interval_days": 7,
  "utc_minute": 1110,
  "max_mib": 8192,
  "reserve_mib": 1024,
  "wal_growth_mib": 256,
  "s3": {
    "enabled": false,
    "endpoint": "https://storage.example.invalid",
    "region": "us-east-1",
    "bucket": "server-backups",
    "prefix": "test-server/",
    "credentials_file": "/srv/dn7-test/keys/storage.json"
  }
}
```

Omit `s3` for local-only use. The environment is `test` or `production`. A queue is tied to its environment, dataset and key. Enabling S3 binds the target to its exact endpoint, region, bucket and prefix. Credential rotation at that target is supported. A target change requires a fresh queue and separate reconciliation of outstanding work.

## Operate

Each command takes a private configuration path as its next argument. Output is JSON with no request bodies, cookies, storage headers, keys or raw errors. Writers are mutually exclusive. The read-only status command can run while a transfer is in progress.

| Command | Effect |
| --- | --- |
| `snapshot` | Capture a full database, including committed WAL changes. |
| `archive` | Export the next non-empty bounded batch of sealed metering evidence. |
| `sync` | Try one queued remote publication per stream. The remote must be enabled. |
| `run` | Execute one due cycle and make bounded progress on both upload queues. |
| `daemon` | Repeat cycles in this foreground worker. Start it only under explicit operator control. |
| `status` | Read stream counts, recent batch IDs, health, verification times and free space. |

`utc_minute` is a UTC minute of day, so 1110 corresponds to 02:30 in Beijing. The daily archive can span multiple cycles. `full_interval_days` accepts 1–365 or may be omitted to disable scheduled full snapshots. Shorten the interval to match the maximum tolerable data loss. The foreground worker starts with a 60-second wait between cycles and backs off after errors to at most 15 minutes. Multiple invocations use the same durable journal.

Watch `attention`, `health`, `disk_low`, `overdue_full`, per-stream `awaiting_remote`, `waiting_bytes` and the last **verified** time. A nonzero exit or missing heartbeat from the worker also needs attention. Status requires an initialized queue and its key. It performs no network access. A local artifact alone cannot establish remote durability. A persistent failure blocks that stream's oldest unverified batch. Preserve local artifacts, fix the cause and retry. Keep incomplete multipart uploads under operator review.

Sizes use MiB. The example caps one plaintext backup at 8192, reserves 1024 of free space and stops a read if the WAL grows by more than 256. Allow space for the active database, WAL, plaintext staging, encrypted artifacts, readback and backlog. The worker uses the [SQLite online backup API](https://www.sqlite.org/backup.html) in roughly 1 MiB steps with yields and a ten-minute read limit. Each incremental batch is capped at 256 MiB, one million records and a 90-second capture window. Each read burst covers at most 64 groups. Timeout or failed validation preserves the original data and the last committed cursor.

### Changing the size limit

Check `building` and `awaiting_remote` before reducing `max_mib`. Finish pending work where possible. Stored byte counts describe encrypted files and cannot tell you the required plaintext limit.

The worker can continue from a larger committed metering batch using only its authenticated manifest, capped at 4 KiB with a declared plaintext size of at most 256 MiB. New batches must fit the current limit. They split between groups and return `limit` if even one group cannot fit. Restores, interrupted local publication and retries that process the older payload still enforce the current limit. An oversized pending batch can hold up later uploads in its queue. Keep its files and journal, check disk space, and temporarily restore the required limit before retrying.

## Resuming after a database upgrade or restore

Upgrade Server and the worker together. [Schema 31](../migrations/0031_metering_seals.sql) assigns a random identity whenever the writer seals additional metering groups. An older snapshot can contain the same last event but lack updates to earlier open groups. A matching dataset and last event alone cannot establish a common history.

New metering JSONL headers use format 2. For batches ending at an event, the authenticated manifest records the first seal covering that event in `inventory.range.seal`, including its `through_event` and `id`. Multiple batches can share one seal. Before extending the archive, the worker checks that identity in the source and verifies the last frame. A mismatch stops incremental capture with `integrity`. Keep both histories isolated and reconcile the missing records. A seal proves neither settlement nor eligibility for deletion.

The encrypted container and queue schema remain unchanged. Keep the original queue, keys and destination for status checks, uploads of existing artifacts and recovery. The worker can still restore format 1 archives from schemas 28–30. If the last archived cursor already reached events without a seal, further incremental capture returns `schema`. Start a separate queue in an empty private directory with a new remote prefix and export from the beginning. Reconcile overlapping evidence before using it. An upgrade cannot retroactively establish which database branch produced an old batch.

## Verification and recovery

Objects use `PREFIX/ENVIRONMENT/DATASET/UTC-DATE/KIND/CREATED_MS-UUID` with `.blob` and `.manifest` suffixes. Retain batch identifiers separately from the source system. The UTC date is the batch creation date. A batch can contain earlier days and undated evidence.

- Gzip compression feeds an authenticated Orion stream. A separate sealed manifest binds the dataset, environment, batch, schema, counts, time bounds where available, sizes and SHA-256 digests of both representations. Incremental archives also bind the previous artifact and cursor. Local publication requires a verified round trip.
- HTTPS uses system trust, path-style SigV4, one request at a time, no HTTP redirects or ambient proxies. Stored data at or above 16 MiB uses 8 MiB parts. Connect, upload, merge and range timeouts are 15, 180, 300 and 300 seconds respectively. Retryable reads and writes get at most three attempts per retry loop. An uncertain [multipart completion](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html) requires reconciliation. The queue records part progress. HTTP success and ETags alone cannot mark a batch verified.
- After upload the worker downloads the entire object in bounded ranges, checks and restores it, then publishes the sealed manifest last and reads it back. Database validation checks migration checksums, schema, integrity and foreign keys. Archive validation checks framing, record order, counts and bounds.

Use the original environment, dataset, key, batch creation time and ID. The remote path also needs access to the original target. Remote recovery can start from a fresh private spool without the source database. Select a new directory outside the source and spool, under an existing private parent. Existing paths are refused.

```sh
dn7-backup restore-local "$CONFIG" full "$CREATED_MS" "$BATCH_ID" "$NEW_DIRECTORY"
dn7-backup restore-remote "$CONFIG" metering "$ARCHIVE_MS" "$ARCHIVE_ID" "$OTHER_DIRECTORY"
```

Both commands accept either kind. A full restore produces `control.sqlite3`. A metering restore produces `metering.jsonl` for reconciliation. The worker never merges rows or starts Server. With different filesystems the private target parent holds the temporary plaintext. Inspect it after an interrupted restore. Never run broad wildcard cleanup.

**Keep the restored authority isolated.** Backups preserve access as of capture. Reconcile later revocations, password and key changes, session state, accounting corrections, frozen reservations and upload history. Preserve separate copies of installation material, mail keys, configuration, the backup catalog and any other required files. The database backup excludes those files. Verify the restored dataset against the exact release and reconcile missing transactions before considering service cutover. Never run two authorities for the same live dataset.
