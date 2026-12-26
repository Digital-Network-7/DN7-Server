"""Exercise offline retention counts on synthetic migrated databases only."""

import hashlib
import json
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "report-metering-retention.py"
tool = runpy.run_path(str(SCRIPT))
fixture = runpy.run_path(str(HERE / "measure-metering.py"))
encode = fixture["encode"]
start = fixture["PERIOD"]
window = 72 * 3600
margin = 60


def populate(db, shares=1):
    log, migrations = tool["reference"]()
    db.executescript("PRAGMA application_id=0x444e3701; PRAGMA trusted_schema=OFF; "
                     "PRAGMA foreign_keys=ON;")
    db.execute(log)
    for n, sql in enumerate(migrations, 1):
        db.executescript(sql.decode("utf8"))
        db.execute("INSERT INTO schema_migrations VALUES(?,?)", (n, hashlib.sha256(sql).digest()))
    # Two tasks and one renewal per share. Finish with a sparse final sequence.
    if shares:
        fixture["populate"](db, 2 * shares, 2, 2, 5, 0, False)
    db.commit()


def settle(db, observed=31):
    allocation, text, totals = db.execute(
        "SELECT allocation_id,permission,totals FROM traffic_allocations ORDER BY rowid LIMIT 1"
    ).fetchone()
    grant = json.loads(text)
    usage = json.loads(totals)["known"]
    for task, report in db.execute("SELECT id,last_report FROM traffic_tasks WHERE allocation_id=?",
                                   (allocation,)).fetchall():
        last = json.loads(report)
        last.update(sequence="5", final=True)
        body = encode(last)
        seq = (5).to_bytes(8, "big")
        db.execute("INSERT INTO traffic_receipts VALUES(?,?,?)",
                   (task, seq, hashlib.sha256(body.encode()).digest()))
        db.execute("UPDATE traffic_tasks SET last_report=?,complete=1 WHERE id=?", (body, task))
        db.execute("UPDATE meter_archive_events SET last_sequence=?,records=records+1 WHERE task=?",
                   (seq, task))
    receipt = dict(scope=grant["scope"], task_count=2, up=str(usage["up"]), down="0",
                   high=str(usage["high"]), unused_high=str(int(grant["high_bytes"]) - usage["high"]))
    db.execute("UPDATE traffic_allocations SET phase='settled',receipt=?,rate_until_ms=? "
               "WHERE allocation_id=?", (encode(receipt), (start + 31) * 1000 + 250, allocation))
    db.execute("UPDATE traffic_periods SET totals=json_set(totals,'$.reserved',0) WHERE owner_id="
               "(SELECT owner_id FROM traffic_allocations WHERE allocation_id=?)", (allocation,))
    db.execute("INSERT INTO meter_settlements VALUES(?,?,?)",
               (allocation, start + observed if observed is not None else None,
                30 if observed is not None else None))


def close_control(db, age=window + margin, wall_age=None, closed=100, trusted=True):
    db.execute("UPDATE meter_generations SET closed=1,closed_wall=?,closed_elapsed=?",
               (start + closed if closed is not None else None, 60 if closed is not None else None))
    db.execute("UPDATE meter_retention_clock SET last_wall=?,elapsed=?,trusted=?",
               (start + (closed or 100) + (age if wall_age is None else wall_age), 60 + age, trusted))


class Retention(unittest.TestCase):
    def fixture(self, shares=1):
        tmp = tempfile.TemporaryDirectory(prefix="dn7-synthetic-age-")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name).resolve() / "control.sqlite3"
        db = sqlite3.connect(self.path)
        self.path.chmod(0o600)
        self.addCleanup(db.close)
        populate(db, shares)
        return db

    def check(self, db, reason, hours=72, receipts=6):
        db.commit()
        db.close()
        result = tool["report"](self.path, hours)
        for name, count in (("receipts", receipts), ("renewals", 1)):
            self.assertEqual(result[name][reason], count)
            self.assertEqual(result[name]["total"], count)
        self.assertFalse(result["archive_coverage_checked"])
        self.assertFalse(result["automatic_deletion"])

    def cli(self, ok, *args):
        before = (self.path.stat().st_mtime_ns, hashlib.sha256(self.path.read_bytes()).digest(),
                  set(self.path.parent.iterdir()))
        result = subprocess.run([sys.executable, "-B", SCRIPT, self.path, *args],
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0 if ok else 1)
        self.assertFalse(result.stderr if ok else result.stdout)
        self.assertEqual(before, (self.path.stat().st_mtime_ns, hashlib.sha256(self.path.read_bytes()).digest(),
                                  set(self.path.parent.iterdir())))
        output = (result.stdout if ok else result.stderr).decode()
        for private in (str(self.path), "example.invalid", fixture["uid"]("owner-0"),
                        fixture["uid"]("control-0"), fixture["uid"]("allocation-0")):
            self.assertNotIn(private, output)
        return json.loads(output)

    def test_empty_snapshot_has_no_inferred_age(self):
        db = self.fixture(shares=0)
        db.close()
        result = self.cli(True)
        self.assertFalse(result["clock_trusted"])
        for stream in ("receipts", "renewals"):
            self.assertEqual(sum(result[stream].values()), 0)

    def test_boundary_clock_disagreement_and_downtime(self):
        target = window + margin
        for elapsed, wall, reason in (
                (window - 1, window - 1, "within_window"),
                (window, window, "within_window"),
                (target - 1, target, "within_window"),
                (target, target - 1, "within_window"),
                (0, 5 * target, "within_window"),
                (target, target, "age_met_only"),
                (target + 1, target + 1, "age_met_only")):
            with self.subTest(elapsed=elapsed, wall=wall):
                db = self.fixture()
                settle(db)
                close_control(db, elapsed, wall)
                self.check(db, reason)

    def test_early_closure_does_not_shorten_the_lease_or_configured_window(self):
        for extra, hours, reason in ((49, 72, "within_window"), (50, 72, "age_met_only"),
                                     (50, 73, "within_window")):
            db = self.fixture()
            settle(db)
            close_control(db, age=window + margin + extra, closed=40)  # Grant ends at +90.
            self.check(db, reason, hours)

    def test_absent_reversed_and_untrusted_observations(self):
        for observed, closed, trusted in ((None, 100, True), (31, None, True),
                                          (200, 100, True), (31, 100, False)):
            db = self.fixture()
            settle(db, observed)
            close_control(db, closed=closed, trusted=trusted)
            self.check(db, "time_unproven")

    def test_outstanding_and_disputed_details_are_counted_once(self):
        for phase, reason in (("active", "unsettled"), ("draining", "unsettled"),
                              ("orphaned", "conflict_or_orphaned"), ("conflict", "conflict_or_orphaned")):
            db = self.fixture()
            db.execute("UPDATE traffic_allocations SET phase=?", (phase,))
            self.check(db, reason, receipts=4)
        db = self.fixture()
        db.execute("UPDATE traffic_allocations SET totals=json_set(totals,'$.unknown.up',1,"
                   "'$.unknown.high',1)")
        self.check(db, "unknown_writes", receipts=4)
        db = self.fixture()
        settle(db)
        self.check(db, "control_open")

    def test_standalone_read_only_cli_preserves_other_reservations(self):
        db = self.fixture(shares=2)
        settle(db)
        close_control(db)
        db.execute("UPDATE traffic_allocations SET phase='orphaned',owner_id=? WHERE phase='active'",
                   (fixture["uid"]("owner-0"),))
        db.execute("UPDATE traffic_periods SET totals=? WHERE owner_id=?",
                   (encode(dict(known=dict(up=40, down=0, high=40), reserved=fixture["CREDIT"] - 20)),
                    fixture["uid"]("owner-0")))
        db.execute("UPDATE traffic_periods SET totals=? WHERE owner_id=?",
                   (encode(dict(known=dict(up=0, down=0, high=0), reserved=0)), fixture["uid"]("owner-1")))
        db.commit()
        db.close()
        self.path.chmod(0o400)
        self.path.parent.chmod(0o500)
        self.addCleanup(self.path.parent.chmod, 0o700)
        result = self.cli(True)
        self.assertEqual(result["receipts"]["total"], 10)
        self.assertEqual(result["receipts"]["age_met_only"], 6)
        self.assertEqual(result["receipts"]["conflict_or_orphaned"], 4)
        self.assertEqual(result["renewals"]["age_met_only"], 1)
        self.assertEqual(result["renewals"]["conflict_or_orphaned"], 1)
        self.assertEqual(self.cli(False, "--hours", "71"), {"error": "hours"})

    def test_reject_inconsistent_evidence_and_version_drift(self):
        for statement in ("UPDATE traffic_periods SET totals=json_set(totals,'$.reserved',5)",
                          "UPDATE traffic_allocations SET receipt=json_set(receipt,'$.unused_high','0')",
                          "UPDATE traffic_tasks SET complete=0",
                          "UPDATE traffic_tasks SET last_report=json_set(last_report,'$.sequence','6')",
                          "UPDATE traffic_tasks SET last_report=json_set(last_report,'$.unknown_down','1')",
                          "UPDATE traffic_allocations SET totals=json_set(totals,'$.unknown.up',1)",
                          "UPDATE schema_migrations SET checksum=zeroblob(32) WHERE version=31",
                          "INSERT INTO schema_migrations VALUES(32,zeroblob(32))",
                          "CREATE TABLE drift(id INTEGER)", "PRAGMA application_id=0"):
            with self.subTest(statement=statement):
                db = self.fixture()
                settle(db)
                close_control(db)
                db.execute(statement)
                db.commit()
                db.close()
                self.assertIn(self.cli(False)["error"], ("ledger", "schema"))

    def test_refuse_sidecars_wal_and_aliases(self):
        for suffix in ("-wal", "-journal", "-shm", ""):
            db = self.fixture()
            if not suffix:
                self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
            db.close()
            if suffix:
                Path(str(self.path) + suffix).write_bytes(b"synthetic")
            self.assertEqual(self.cli(False), {"error": "snapshot"})
        db = self.fixture()
        db.close()
        with tempfile.TemporaryDirectory() as directory:
            alias = Path(directory).resolve() / "control.sqlite3"
            alias.symlink_to(self.path)
            with self.assertRaises(tool["Rejected"]):
                tool["report"](alias, 72)


if __name__ == "__main__":
    unittest.main()
