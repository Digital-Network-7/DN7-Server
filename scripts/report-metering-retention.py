"""Read an isolated, stopped full snapshot. Report detail ages, never deletion decisions."""

import argparse
import calendar
from contextlib import closing
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 31
MIN_HOURS = 72
CHECKPOINT = 60
MAX = 2**64 - 1
FIELDS = ("up", "down", "high")
REASONS = ("conflict_or_orphaned", "unknown_writes", "unsettled", "control_open",
           "time_unproven", "within_window", "age_met_only")


class Rejected(Exception):
    """Only report a fixed category. Paths, identifiers and rows are private."""


def require(condition, category="ledger"):
    if not condition:
        raise Rejected(category)


def catalog(db):
    return db.execute("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL "
                      "AND name NOT GLOB 'sqlite_*' ORDER BY type,name").fetchall()


def reference():
    # Mirror store.rs verify_schema. Migrations execute only in a fresh memory DB.
    source = (ROOT / "src/store.rs").read_text(encoding="utf8")
    log = source.split('const MIGRATION_LOG: &str = "', 1)[1].split('";', 1)[0]
    block = source.split("const MIGRATIONS:", 1)[1].split("];", 1)[0]
    names = re.findall(r'include_str!\("\.\./migrations/(\d{4}_[a-z_0-9]+\.sql)"\)', block)
    require(len(names) == block.count("include_str!") == SCHEMA, "schema")
    migrations = []
    for version, name in enumerate(names, 1):
        require(name.startswith(f"{version:04}_"), "schema")
        migrations.append((ROOT / "migrations" / name).read_bytes())
    return log, migrations


def verify(db):
    require(db.execute("PRAGMA application_id").fetchone() == (0x444E3701,), "schema")
    log, migrations = reference()
    with closing(sqlite3.connect(":memory:")) as model:
        model.execute("PRAGMA trusted_schema=OFF")
        model.execute(log)
        for sql in migrations:
            model.executescript(sql.decode("utf8"))
        require(catalog(db) == catalog(model), "schema")
    history = [(n, hashlib.sha256(sql).digest()) for n, sql in enumerate(migrations, 1)]
    require(db.execute("SELECT version,checksum FROM schema_migrations ORDER BY version")
            .fetchall() == history, "schema")
    require(db.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",)
            and db.execute("PRAGMA foreign_key_check").fetchone() is None, "integrity")


def snapshot(path):
    # DN7 full restores use journal_mode=DELETE. Reject WAL even when the
    # sidecars are missing. Never hide an outstanding transaction with immutable.
    require(path.is_absolute() and path.name == "control.sqlite3" and path.resolve() == path,
            "snapshot")
    directory = path.parent.stat()
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_uid == directory.st_uid == os.geteuid()
            and directory.st_mode & 0o077 == info.st_mode & 0o077 == 0
            and all(entry == path for entry in path.parent.iterdir()), "snapshot")
    with path.open("rb") as file:
        header = file.read(20)
    require(header.startswith(b"SQLite format 3\0") and header[18:] == b"\1\1", "snapshot")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def decode(text):
    value = json.loads(text, object_pairs_hook=unique)
    require(isinstance(value, dict))
    return value


def number(value):
    # Ledger totals are integers, protocol byte counts are canonical strings.
    require(type(value) is int and 0 <= value <= MAX)
    return value


def decimal(value):
    require(isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", value))
    return number(int(value))


def counts(obj):
    require(set(obj) == set(FIELDS))
    values = [number(obj[k]) for k in FIELDS]
    require(values[2] <= values[0] + values[1] <= MAX)
    return values


def details(db, share, scope):
    # Count actual proofs, not the latest sequence or the archive group count.
    # Primary-key range scans also handle sparse sequences and shared grants.
    rows = db.execute("""
        SELECT t.*, (SELECT count(*) FROM traffic_receipts WHERE task=t.id) AS proofs
        FROM traffic_tasks t WHERE allocation_id=?""", (share["allocation_id"],))
    total = tasks = 0
    confirmed = [0, 0, 0]
    for task in rows:
        if task["withdrawn_ms"] is not None:
            require(task["proofs"] == 0)
            continue
        total += task["proofs"]
        tasks += 1
        if share["phase"] != "settled":
            continue
        require(task["complete"] and task["proofs"])
        report = decode(task["last_report"])
        require(report["task"] == dict(scope=scope, kind=task["kind"], task_id=task["task_id"])
                and report["final"] is True and all(report["unknown_" + k] == "0" for k in FIELDS))
        last = db.execute("SELECT sequence,digest FROM traffic_receipts "
                          "WHERE task=? ORDER BY sequence DESC LIMIT 1", (task["id"],)).fetchone()
        seq = decimal(report["sequence"])
        require(seq > 0 and last[0] == seq.to_bytes(8, "big")
                and last[1] == hashlib.sha256(task["last_report"].encode()).digest())
        final = counts({key: decimal(report[key]) for key in FIELDS})
        confirmed = [a + b for a, b in zip(confirmed, final)]
    renewals, mismatch, latest = db.execute("""
        SELECT count(*),max(control_id<>?),max(expires_ms)
        FROM traffic_renewals WHERE allocation_id=?""",
        (share["control_id"], share["allocation_id"])).fetchone()
    require(not mismatch and (latest or 0) <= share["expires_ms"])
    return total, renewals, tasks, confirmed


def age(share, clock, window):
    if not share["closed"]:
        return "control_open"
    wall, elapsed, trusted = clock
    start, end = share["observed_wall"], share["closed_wall"]
    first, last = share["observed_elapsed"], share["closed_elapsed"]
    if (not trusted or share["relay_id"] is None or None in (start, end, first, last)
            or not share["period"] <= start <= end <= wall or not 0 <= first <= last <= elapsed):
        return "time_unproven"
    # A lease or rate cooldown extending beyond closure can only add delay.
    # No age is inferred from a deadline, host clock, backup time or UTC day.
    deadline = (max(share["expires_ms"], share["rate_until_ms"]) + 999) // 1000
    wait = window + CHECKPOINT + max(0, deadline - end)
    if min(wall - end, elapsed - last) < wait:
        return "within_window"
    return "age_met_only"


def classify(share, unknown, clock, window):
    if share["phase"] in ("conflict", "orphaned"):
        return "conflict_or_orphaned"
    if any(unknown):
        return "unknown_writes"
    if share["phase"] != "settled":
        return "unsettled"
    return age(share, clock, window)


def inspect(db, hours):
    verify(db)
    db.row_factory = sqlite3.Row
    clock = db.execute("SELECT last_wall,elapsed,trusted FROM meter_retention_clock "
                       "WHERE singleton=1").fetchone()
    require(clock is not None)
    result = dict(schema=SCHEMA, retention_seconds=hours * 3600, checkpoint_margin_seconds=CHECKPOINT,
                  clock_trusted=bool(clock[2]), archive_coverage_checked=False, automatic_deletion=False,
                  receipts=dict.fromkeys(REASONS, 0), renewals=dict.fromkeys(REASONS, 0))
    for month in db.execute("SELECT owner_id,period,totals FROM traffic_periods"):
        period = decode(month["totals"])
        known, reserved = [0, 0, 0], 0
        shares = db.execute("""
            SELECT a.*,g.closed,g.closed_wall,g.closed_elapsed,g.relay_id,g.instance_id,
                   s.observed_wall,s.observed_elapsed
            FROM traffic_allocations a LEFT JOIN meter_generations g USING(control_id)
            LEFT JOIN meter_settlements s USING(allocation_id)
            WHERE a.owner_id=? AND a.period=? AND a.withdrawn_ms IS NULL""",
            (month["owner_id"], month["period"]))
        for share in shares:
            grant = decode(share["permission"])
            scope = grant["scope"]
            require(share["closed"] is not None and scope["control_id"] == share["control_id"]
                    and scope["allocation_id"] == share["allocation_id"]
                    and scope["period"] == str(share["period"]))
            if share["relay_id"] is not None:
                require(scope["relay_id"] == share["relay_id"] and scope["instance_id"] == share["instance_id"])
            expiry = datetime.datetime.strptime(grant["expires_at"], "%Y-%m-%dT%H:%M:%S.%fZ")
            require(expiry.microsecond % 1000 == 0 and calendar.timegm(expiry.timetuple()) * 1000
                    + expiry.microsecond // 1000 == share["expires_ms"])
            receipts, renewals, tasks, confirmed = details(db, share, scope)
            totals = decode(share["totals"])
            used, unknown = counts(totals["known"]), counts(totals["unknown"])
            known = [a + b for a, b in zip(known, used)]
            outstanding = number(decimal(grant["high_bytes"]) - used[2])
            require(unknown[2] <= outstanding)
            reason = classify(share, unknown, clock, result["retention_seconds"])
            if share["phase"] == "settled":
                receipt = decode(share["receipt"])
                require(tasks > 0 and receipt["scope"] == scope and number(receipt["task_count"]) == tasks
                        and [decimal(receipt[k]) for k in FIELDS] == confirmed == used
                        and decimal(receipt["unused_high"]) == outstanding and reason != "unknown_writes")
            else:
                reserved += outstanding
            result["receipts"][reason] += receipts
            result["renewals"][reason] += renewals
        require(known == counts(period["known"]) and reserved == number(period["reserved"])
                and known[2] + reserved <= MAX)
    for stream in ("receipts", "renewals"):
        total = db.execute(f"SELECT count(*) FROM traffic_{stream}").fetchone()[0]
        require(sum(result[stream].values()) == total)
        result[stream]["total"] = total
    return result


def report(path, hours):
    require(hours >= MIN_HOURS, "hours")
    original = snapshot(path)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0)) as db:
        db.executescript("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; "
                         "PRAGMA query_only=ON; BEGIN;")
        output = inspect(db, hours)
    require(snapshot(path) == original, "snapshot")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path, help="absolute path to a standalone restored control.sqlite3")
    parser.add_argument("--hours", type=int, default=MIN_HOURS, help="retention floor, at least 72 hours")
    args = parser.parse_args()
    try:
        output = report(args.snapshot, args.hours)
    except Rejected as exc:
        error = str(exc)
    except (OSError, sqlite3.Error, ValueError, TypeError, IndexError, KeyError, OverflowError,
            RuntimeError):
        error = "unreadable"
    else:
        print(json.dumps(output, sort_keys=True))
        return 0
    print(json.dumps({"error": error}), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
