# Relay metering

[简体中文](metering.zh-CN.md) · [Personal membership](membership.md) · [Terminal grants](terminals.md) · [File transfers](transfers.md) · [Storage estimates and retention](metering-retention.md) · [Control load tests](metering-pressure.md)

The optional local authority approves bounded traffic shares for authenticated terminal and file processes. The Relay measures successful writes. Server verifies the authorized task, limits and cumulative evidence, then saves the account totals. An authenticated process remains a trusted source of those measurements. This service has no payment, refund or production billing interface.

## Enable for a local integration

Start with a private data directory, explicit [per-tier traffic limits](membership.md) and at least one approved Relay role. Keep private keys in their owning process directories.

```sh
cargo run --frozen -- --data-dir "$DN7_DATA" --origin https://localhost:5173 \
  --relay-dir "$DN7_TERMINAL" --metering-dir "$DN7_METERING"
```

1. Use a new `0700` metering directory and a separate CA. Provision `control-ca.der`, `control.der`, a matching `0600` PKCS#8 DER `control.key` and one public `<instance_id>.der` per process. Every file contains a single object. The server leaf has the listener IP SAN and only ServerAuth. Each pinned client leaf has only ClientAuth and the single common name `<instance_id>.meter`. Keys must be distinct from every other configured control role.
2. Add `metering.json` to that directory. Use a loopback address on `127.0.0.1` with a dedicated port of at least 1024. Include exactly one entry for every configured business process. Each owner and budget reference must exactly match its approved devices, including entries shared by multiple devices. Terminal and file instances have distinct instance IDs. They may share one logical Relay ID.
3. Enable the matching independent online metering role on Relay. It authenticates over TLS 1.3 at `/relay/v1/metering`, sends `meter.open` and receives a new control ID. Business connections require this step. The first successful metered boot permanently marks the data directory. A later boot without metering may serve account or operator maintenance only. A business listener would fail startup.

The numbers and IDs here illustrate one terminal process. Set an explicit future UTC deadline and real approved bindings. These values never supply default product entitlements.

```json
{
  "control": "127.0.0.1:18447",
  "instances": [
    {
      "relay_id": "d289462d-863e-4881-aac5-b30e452d6787",
      "instance_id": "640666f7-7de9-477b-a641-218cbb9b13a2",
      "budgets": [
        {
          "owner_id": "2d9de13a-0ca7-4c62-a12c-b51b469c27a1",
          "budget_ref": "example-owner",
          "bps": 5000000,
          "burst_bytes": "156250",
          "high_bytes": "10485760",
          "overage": {
            "bps": 100000,
            "burst_bytes": "3125"
          },
          "expires_at": "2027-01-01T00:00:00.000Z"
        }
      ]
    }
  ]
}
```

Rates are combined upload and download in bits per second. Byte counts are canonical unsigned decimal strings. For each speed class the account's concurrent processes share the plan ceiling and a burst of at most `floor(bps / 32)` bytes per rate. One quarter-second of cooldown prevents an immediate burst refill after a return or deadline. The optional `overage` object requires an explicit reduced rate in the tier catalog. Omit the object to forbid excess traffic. A missing monthly high-speed policy prevents issuance.

## Transaction and evidence boundaries

- Request a share after the terminal reaches Connecting or the transfer reaches Streaming. The authenticated control, current business connection, owner, budget, task ID and direction must agree. Upload limits use the declared length. Download limits use the approved maximum. Listing metadata does not use a byte allowance. The business listener independently checks the published task grant before terminal Ready, continuing file progress, upload commit and renewal. Another task sharing the allocation cannot supply that permission. A late final result or zero-byte failure can still close the task after its last authorized write.
- Within one UTC calendar month, additional tasks on the same control and owner share one allowance. An additional acquisition returns the remaining validity. A renewal changes only time, up to 60 seconds, constrained by the month, tier, approval and certificate. Repeating a renewal ID cannot extend it. A rollback of the observed clock prevents new permissions.
- Report confirmed logical bytes per task every 15 seconds and on close. Count writes accepted by SSH, uploads confirmed by the SFTP server, and downloads written to client transport. Exclude framing and control metadata. Confirmed high-speed bytes are a subset of confirmed upload plus download. The database records only deltas and commits before acknowledging.
- The original control can submit final evidence after revocation. An identical old receipt is safe to replay. A contradictory receipt freezes the share. Unknown final bytes can only narrow. A return must match the full task count, directional totals, confirmed high-speed use and remaining credit with every task final and every unknown resolved.
- If a fresh task loses permission before its first socket write is polled, Server withdraws the insertion with an audit trace. A retry, partial write, timeout or interrupted response cannot prove non-delivery. Interrupted shares retain their outstanding high-speed reservation. Losing the metering link also closes its business channel. A restart or replacement never authorizes another control to settle that old credit.
- `GET /api/v1/account/membership` exposes committed totals and outstanding high-speed reservations for the signed-in owner. [Monthly history](membership.md#usage-history) identifies the frozen portion of a reservation without double counting it. No browser or operator endpoint can write a counter. The original month keeps late evidence even if membership has changed.

## Verification and operational limits

```sh
cargo test --frozen --lib metering
cargo test --frozen --test api traffic
```

The [ledger tests](../src/metering/ledger/tests.rs), [send guards](../src/metering/link/tests.rs), [terminal tests](../tests/terminal/traffic.rs) and [file tests](../tests/transfer/traffic.rs) exercise both private channels and the local SQLite owner. No production hosts or credentials are required.

Keep the entire SQLite data directory and journal for recovery. Receipts and renewal IDs are currently retained. Review retention, audited reconciliation of stranded reservations and coordinated provider budgets before wider use. The current architecture has one SQLite authority with static local approvals. It does not perform dynamic global scheduling.
