"""Run from DN7-Server. Synthetic SQLite pages only. No database or network input."""

import datetime
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from contextlib import closing
import uuid

PERIOD = 1796083200  # 2026-12-01 00:00:00 UTC
CREDIT = 1 << 30
TICK = 15
LEASE = 60
YEAR = 365 * 86400
GROUP = 64
TABLES = ("traffic_receipts", "traffic_renewals", "traffic_tasks",
          "traffic_allocations", "traffic_periods", "meter_archive_events",
          "meter_daily", "meter_generations", "meter_settlements")


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def schema():
    # Read the source tree only. Never accept the name of an existing database.
    source = Path("src/store.rs").read_text(encoding="utf8")
    block = source.split("const MIGRATIONS:", 1)[1].split("];", 1)[0]
    names = re.findall(r'include_str!\("\.\./migrations/(\d{4}_[a-z_0-9]+\.sql)"\)', block)
    require(len(names) >= 11 and len(names) == block.count("include_str!")
            and all(name.startswith(f"{i:04}_") for i, name in enumerate(names, 1)),
            "check migration order in src/store.rs")
    print(f"SQLite {sqlite3.sqlite_version} | {len(names)} migrations | 4096 B/page")
    return "\n".join((Path("migrations") / name).read_text(encoding="utf8") for name in names)


def initialize(db, sql):
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("PRAGMA page_size=4096")
    db.execute("PRAGMA auto_vacuum=NONE")
    db.execute("PRAGMA max_page_count=16384")  # 64 MiB per in-memory database
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.set_authorizer(lambda op, *_: sqlite3.SQLITE_DENY if op in
                      (sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH) else sqlite3.SQLITE_OK)
    db.executescript(sql)
    require(db.execute("PRAGMA page_size").fetchone() == (4096,), "unsupported page size")
    guards = {"meter_receipts_no_update", "meter_receipts_no_delete", "meter_task_binding",
              "meter_task_withdrawal", "meter_mode_guard", "meter_generation_no_reuse",
              "meter_renewals_no_delete", "meter_renewals_no_update", "meter_group_append_only",
              "meter_seal_prefix", "meter_seal_append", "meter_seal_no_update", "meter_seal_no_delete"}
    require(guards <= {name for name, in db.execute("SELECT name FROM sqlite_schema "
                                                    "WHERE type='trigger'")}, "check protections")
    db.execute("SELECT 1 FROM dbstat LIMIT 1").fetchone()


def uid(label):
    raw = hashlib.sha256(label.encode()).digest()[:16]
    return str(uuid.UUID(bytes=raw, version=4))


def encode(value):
    return json.dumps(value, separators=(",", ":"))


def timestamp(second):
    return datetime.datetime.fromtimestamp(PERIOD + second, datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.000Z")


def renewal_expiries(elapsed_s, cap_s):
    # A successful constrained renewal consumes a fresh request ID even
    # when the grant cannot extend the prior expiry. Assume instantaneous RPCs.
    now, end = 0, min(LEASE, cap_s)
    while end - now > 2:
        now += (end - now) / 2
        if now > elapsed_s:
            break
        grant = min(now + LEASE, cap_s)
        yield grant
        if grant <= end:
            break
        end = grant


def index_groups(db, tasks, scopes, rounds, base, renewals):
    # Exercise the growth of interleaved UUID blobs. Pre-sizing every group
    # would hide page splits. Use the same deterministic keys as the raw rows.
    receipt = [None] * tasks
    renewal = [None] * len(scopes)
    for seq in range(1, rounds + 1):
        raw = seq.to_bytes(8, "big")
        for i in range(tasks):
            if (seq - 1) % GROUP == 0:
                receipt[i] = db.execute(
                    "INSERT INTO meter_archive_events(kind,utc_day,task,first_sequence,"
                    "last_sequence,records) VALUES('receipt',?,?,?,?,1)",
                    (PERIOD, base + i + 1, raw, raw)).lastrowid
            else:
                db.execute("UPDATE meter_archive_events SET last_sequence=?,records=records+1 "
                           "WHERE event_id=?", (raw, receipt[i]))
        if seq % 2 or seq // 2 > renewals:
            continue
        n = seq // 2
        for i, scope in enumerate(scopes):
            key = uuid.UUID(uid(f"request-{n}-{i}")).bytes
            if (n - 1) % GROUP == 0:
                renewal[i] = db.execute(
                    "INSERT INTO meter_archive_events(kind,utc_day,allocation_id,request_ids,"
                    "records) VALUES('renewal',?,?,?,1)",
                    (PERIOD, scope["allocation_id"], key)).lastrowid
            else:
                db.execute("UPDATE meter_archive_events SET request_ids=CAST(request_ids||? AS BLOB),"
                           "records=records+1 WHERE event_id=?", (key, renewal[i]))
    count = db.execute("SELECT sum(records) FROM meter_archive_events").fetchone()[0]
    require(count == tasks * rounds + len(scopes) * renewals, "archive group coverage")
    return tasks * ((rounds + GROUP - 1) // GROUP) + len(scopes) * ((renewals + GROUP - 1) // GROUP)


def populate(db, tasks, per_share, rounds, step, base, closed):
    # Synthetic end states. The samples do not run the Rust authorization code.
    shares = tasks // per_share
    duration = 5 if closed else rounds * TICK
    expiries = list(renewal_expiries(duration, 31 * 86400))
    latest = int(expiries[-1]) - LEASE if expiries else 0
    expires_ms = (PERIOD + latest + LEASE) * 1000
    used = rounds * step * per_share
    require(tasks % per_share == 0 and used <= CREDIT, "bad synthetic scenario")
    known = dict(up=used, down=0, high=used)
    totals = encode(dict(known=known, unknown=dict(up=0, down=0, high=0)))
    month = encode(dict(known=known, reserved=0 if closed else CREDIT - used))
    scopes = []
    for i in range(shares):
        owner = uid(f"owner-{i}")
        scope = dict(allocation_id=uid(f"allocation-{i}"), relay_id=uid("relay"),
                     instance_id=uid("instance"), control_id=uid(f"control-{i // 128}"),
                     period=str(PERIOD))
        scopes.append(scope)
        if i % 128 == 0:
            db.execute("INSERT INTO meter_generations(control_id,relay_id,instance_id,closed) "
                       "VALUES(?,?,?,0)", (scope["control_id"], scope["relay_id"], scope["instance_id"]))
        grant = dict(scope=scope, budget_ref=f"sample-{i}", plan_revision="1", priority=3,
                     bps=5_000_000, burst_bytes="156250", high_bytes=str(CREDIT),
                     issued_at=timestamp(latest), expires_at=timestamp(latest + LEASE),
                     ttl_ms=LEASE * 1000)
        receipt = None
        if closed:
            receipt = encode(dict(scope=scope, task_count=per_share, up=str(used), down="0",
                                  high=str(used), unused_high=str(CREDIT - used)))
        db.execute("INSERT INTO accounts(id,email,password_hash,created_at) VALUES(?,?,?,?)",
                   (owner, f"s{i}@example.invalid", "synthetic", PERIOD))
        db.execute("INSERT INTO traffic_periods VALUES(?,?,?)", (owner, PERIOD, month))
        db.execute("INSERT INTO meter_daily VALUES(?,?,?,?)", (owner, PERIOD, PERIOD, encode(known)))
        db.execute("INSERT INTO traffic_allocations(allocation_id,owner_id,period,control_id,"
                   "phase,permission,totals,expires_ms,rate_until_ms,receipt) VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (scope["allocation_id"], owner, PERIOD, scope["control_id"],
                    "settled" if closed else "active", encode(grant), totals, expires_ms,
                    (PERIOD + 5) * 1000 + 250 if closed else expires_ms + 250, receipt))
        if closed:
            db.execute("INSERT INTO meter_settlements VALUES(?,?,0)", (scope["allocation_id"], PERIOD + 5))
    keys = [dict(scope=scopes[i // per_share], kind="terminal", task_id=uid(f"task-{i}"))
            for i in range(tasks)]

    def report(key, seq):
        up = str(seq * step)
        return encode({"task": key, "sequence": str(seq), "up": up, "down": "0", "high": up,
                       "final": closed, "unknown_up": "0", "unknown_down": "0", "unknown_high": "0"})

    db.executemany("INSERT INTO traffic_tasks(id,allocation_id,kind,task_id,last_report,complete) "
                   "VALUES(?,?,'terminal',?,?,?)",
                   ((base + i, key["scope"]["allocation_id"], key["task_id"],
                     report(key, rounds), closed) for i, key in enumerate(keys, 1)))
    # Interleave tasks by report interval. Renewal keys vary like UUIDv4s.
    db.executemany("INSERT INTO traffic_receipts(task,sequence,digest) VALUES(?,?,?)",
                   ((base + i, seq.to_bytes(8, "big"), hashlib.sha256(report(key, seq).encode()).digest())
                    for seq in range(1, rounds + 1) for i, key in enumerate(keys, 1)))
    db.executemany("INSERT INTO traffic_renewals(control_id,request_id,allocation_id,expires_ms) "
                   "VALUES(?,?,?,?)",
                   ((scope["control_id"], uid(f"request-{seq}-{i}"), scope["allocation_id"],
                     int((PERIOD + end) * 1000))
                    for seq, end in enumerate(expiries, 1) for i, scope in enumerate(scopes)))
    groups = index_groups(db, tasks, scopes, rounds, base, len(expiries))
    db.commit()
    return (tasks * rounds, shares * len(expiries), tasks, shares, shares,
            groups, shares, (shares + 127) // 128, shares if closed else 0)


def measure_seals(db, tasks):
    # Reuse the short-task groups. Advance the prefix once per group to
    # isolate seal storage from the per-task and per-receipt measurements.
    prior = 0
    for count in (1, 365, tasks):
        db.executemany("UPDATE meter_archive_source SET sealed_through=? WHERE singleton=1",
                       ((end,) for end in range(prior + 1, count + 1)))
        require(db.execute("SELECT count(*) FROM meter_archive_seals").fetchone() == (count,),
                "one identity per non-empty seal")
        size = db.execute("SELECT sum(pgsize) FROM dbstat "
                          "WHERE name='meter_archive_seals'").fetchone()[0]
        print(f"seal identities {count:5d} | {size:8d} B total")
        prior = count


def measure(sql, label, per_share=1, step=1024, base=0, closed=False):
    # Short tasks end at five seconds with only a final report and no renewal.
    tasks, rounds = (4096, 1) if closed else (128, 1024)
    with closing(sqlite3.connect(":memory:")) as db:
        initialize(db, sql)
        expected = populate(db, tasks, per_share, rounds, step, base, closed)
        require(db.execute("PRAGMA foreign_key_check").fetchone() is None, "foreign keys")
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "integrity")
        groups = db.execute("SELECT s.tbl_name, sum(d.pgsize), "
                            "sum(CASE WHEN s.type='index' THEN d.pgsize ELSE 0 END) "
                            "FROM sqlite_schema s JOIN dbstat d ON d.name=s.name "
                            "WHERE s.tbl_name GLOB 'traffic_*' OR s.tbl_name GLOB 'meter_*' "
                            "GROUP BY s.tbl_name")
        sizes = {table: (size, indexes) for table, size, indexes in groups}
        print(f"\n{label:18s}  table                      rows      tree B     index B    B/row")
        rates = []
        for table, count in zip(TABLES, expected):
            require(db.execute(f"SELECT count(*) FROM {table}").fetchone() == (count,), table)
            size, indexes = sizes[table]
            rates.append(size / count if count else 0)
            print(f"{'':18s}  {table:21s} {count:9d} {size - indexes:11d} {indexes:11d}"
                  f" {rates[-1]:8.2f}" if count else f"{'':18s}  {table:21s} {0:9d}  (empty)")
        if closed:
            measure_seals(db, tasks)
        # Mixed group sizes differ by task sharing. Keep both event types
        # together and normalize over all task reports in this scenario.
        return rates + [sizes["meter_archive_events"][0] / (tasks * rounds)]


def main():
    require(list(renewal_expiries(2, 2)) == [], "two-second cutoff")
    require(list(renewal_expiries(45, 45)) == [45], "capped lease")
    require(list(renewal_expiries(72, 72)) == [72, 72], "single non-extending renewal")
    require(list(renewal_expiries(60, 600)) == [90, 120], "steady renewal")
    sql = schema()
    live = measure(sql, "open")
    idle = measure(sql, "open-zero-byte", step=0)
    shared = measure(sql, "eight-per-share", per_share=8)
    late = measure(sql, "large-task-id", base=100_000_000)
    short = measure(sql, "settled-5s", closed=True)
    require(live[:2] == idle[:2] and live[-1] == idle[-1], "check zero-byte report costs")
    print("\nSteady-state detail and group indexes | 365 days | decimal GB | zero RPC latency")
    print("scenario               tasks shares  receipts  renewals   groups      sum   72h generated")
    for label, tasks, shares, rates in (
            ("no tasks", 0, 0, live), ("one role", 128, 128, live),
            ("two roles", 256, 256, live), ("two roles shared", 256, 32, shared),
            ("scale reference", 1000, 1000, live), ("scale open zero bytes", 1000, 1000, idle),
            ("scale shared", 1000, 125, shared), ("scale large task id", 1000, 1000, late)):
        receipts = tasks * YEAR / TICK * rates[0] / 1e9
        renewals = shares * YEAR / (LEASE / 2) * rates[1] / 1e9
        groups = tasks * YEAR / TICK * rates[-1] / 1e9
        total = receipts + renewals + groups
        print(f"{label:22s} {tasks:5d} {shares:6d} {receipts:9.2f} {renewals:9.2f}"
              f" {groups:8.2f} {total:8.2f} {total * 3 / 365:15.3f}")
    short_bytes = sum(short[:4]) + short[-1] + short[TABLES.index("meter_settlements")]
    print(f"10,000 short one-task shares/day, excluding controls, days and periods: "
          f"{short_bytes * 10_000 * 365 / 1e9:.2f} GB/year")


if __name__ == "__main__":
    main()
