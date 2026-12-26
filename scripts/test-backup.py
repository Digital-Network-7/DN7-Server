"""Recover two live WAL snapshots via the offline worker and a fresh Server.

Only disposable directories, generated credentials, and loopback listeners.
The per-command check deliberately uses a new OS process each time.
"""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import runpy
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import traceback

fixture = runpy.run_path(str(Path(__file__).with_name("test-upgrade.py")))
require = fixture["require"]
Browser = fixture["Browser"]
running = fixture["running"]
CheckFailed = fixture["CheckFailed"]


def exercise(root, binaries):
    server = binaries / "dn7-server"
    worker = binaries / "dn7-backup"
    source, state, config, key = (root / n for n in ("source", "state", "policy.json", "backup.key"))
    state.mkdir(mode=0o700)
    key.write_bytes(secrets.token_bytes(32))
    account = fixture["credentials"]()
    other = fixture["credentials"]()
    marker = "private-" + secrets.token_hex(12)
    private = [s.encode() for s in [account["email"], account["password"], marker]]
    private.append(key.read_bytes())

    def invoke(action, *args, fail=False):
        proc = subprocess.run([worker, action, source if action == "identity" else config, *args],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
        require(not any(s in proc.stdout + proc.stderr for s in private), "redaction")
        require(proc.returncode == (1 if fail else 0), action + " exit status")
        require(not (proc.stdout if fail else proc.stderr), action + " output stream")
        result = json.loads(proc.stderr if fail else proc.stdout)
        if fail:
            require(set(result) == {"error"} and isinstance(result["error"], str), "safe failure")
        return result

    def restore(batch, dest, fail=False):
        return invoke("restore-local", batch["kind"], str(batch["created_ms"]), batch["id"],
                      dest, fail=fail)

    with running(server, source) as port:
        owner = Browser(port, account, register=True)
        neighbor = Browser(port, other, register=True)
        dataset = invoke("identity")["dataset"]
        policy = dict(dataset=dataset, environment="test", source=str(source),
                      state=str(state), key_file=str(key), utc_minute=0, daily_archive=True,
                      full_interval_days=7, max_mib=64, reserve_mib=1, wal_growth_mib=8)
        config.write_text(json.dumps(policy), encoding="utf-8")
        require(invoke("status", fail=True)["error"] == "not_found", "status before first cycle")
        # A reader keeps the old view open so the committed inventory remains
        # in WAL. Copying only control.sqlite3 would lose this update.
        url = (source / "control.sqlite3").as_uri() + "?mode=ro"
        with closing(sqlite3.connect(url, uri=True)) as reader:
            reader.execute("BEGIN")
            require(reader.execute("SELECT count(*) FROM devices").fetchone() == (0,), "old view")
            identity = owner.call(port, "identities", 201, "POST", {
                "name": marker, "username": "reader", "kind": "private_key",
            })
            device = owner.call(port, "devices", 201, "POST", {
                "name": "演练", "host": "restore.example.invalid", "port": 22,
                "group": "test", "tags": ["备份"], "identity_id": identity["id"],
            })
            first = {"identities": [identity], "devices": [device], "snippets": []}
            empty = {name: [] for name in first}
            owner.verify(port, first)
            neighbor.verify(port, empty)
            require((source / "control.sqlite3-wal").stat().st_size > 32, "live WAL")
            jobs = invoke("run")["captured"]
            require(len(jobs) == 1 and jobs[0]["kind"] == "full", "first scheduled snapshot")
            require(reader.execute("SELECT count(*) FROM devices").fetchone() == (0,), "pinned view")
            require(not invoke("run")["captured"], "same schedule after worker restart")
            require(not invoke("archive")["captured"], "no artificial empty archive")
            snippet = owner.call(port, "snippets", 201, "POST", {"name": "短语", "command": " pwd "})
            second = {**first, "snippets": [snippet]}
            owner.verify(port, second)
            jobs.extend(invoke("snapshot")["captured"])
            require(len(jobs) == 2 and jobs[0]["id"] != jobs[1]["id"], "independent snapshots")
            neighbor.verify(port, empty)
    print("Passed live WAL capture, independent workers and scheduled deduplication.", flush=True)

    source.rename(root / "stopped")
    before = fixture["snapshot"](root / "stopped")
    status = invoke("status")
    require(status["dataset"] == dataset and not status["remote_enabled"]
            and not status["automatic_deletion"], "offline scope")
    require([item["batch"] for item in status["full"]["recent"]] == jobs[::-1], "durable queue")
    require(status["full"]["verified_batches"] == 0, "no false cloud success")
    invoke("sync", fail=True)
    require(not any(p.name.endswith(".part") for p in state.iterdir()), "no plaintext scratch")
    for file in state.iterdir():
        require(file.stat().st_mode & 0o077 == 0, "private spool")
        if file.is_file():
            data = file.read_bytes()
            require(not any(s in data for s in private), "no credentials in artifacts")
    target = root / "restored-0"
    secret = key.read_bytes()
    key.write_bytes(secrets.token_bytes(32))
    restore(jobs[0], target, fail=True)
    require(not target.exists(), "wrong key leaves no target")
    key.write_bytes(secret)
    blob = state / (jobs[0]["id"] + ".blob")
    good = blob.read_bytes()
    blob.write_bytes(good[:-1] + bytes([good[-1] ^ 1]))
    restore(jobs[0], target, fail=True)
    require(not target.exists(), "corruption leaves no target")
    blob.write_bytes(good)
    restore(jobs[0], source, fail=True)
    require(not source.exists(), "source path is never a restore target")
    print("Passed offline diagnostics, wrong key, corruption and destination guards.", flush=True)

    for index, (batch, expected) in enumerate(zip(jobs, (first, second))):
        restored = root / ("restored-" + str(index))
        result = restore(batch, restored)
        require(result["restored"] == batch and result["schema"] >= 31, "batch and schema")
        require(set(p.name for p in restored.iterdir()) == {"control.sqlite3"}, "database only")
        require(restored.stat().st_mode & 0o777 == 0o700 and
                (restored / "control.sqlite3").stat().st_mode & 0o777 == 0o600, "private destination")
        saved = fixture["snapshot"](restored)
        restore(batch, restored, fail=True)
        require(saved == fixture["snapshot"](restored), "no overwrite on repeat")
        with running(server, restored) as port:
            Browser(port, account).verify(port, expected)
            Browser(port, other).verify(port, empty)
            # Retained login state is sensitive. This is a private exercise,
            # never a signal to reconnect a restored authority to clients.
            owner.verify(port, expected)
            neighbor.verify(port, empty)
    require(before == fixture["snapshot"](root / "stopped"), "offline source untouched")
    require(invoke("status")["full"] == status["full"], "recovery does not advance cursors")
    print("Passed isolated restarts, two restoration points, account boundaries and inventory.")

    # A disaster host only has the original key, externally preserved batch
    # identity and read-only copies of the two encrypted files. Neither the
    # damaged database nor the damaged queue is available for verification.
    impaired = root / "impaired"
    broken_data, broken_queue, pair = (impaired / n for n in ("data", "queue", "pair"))
    impaired.mkdir(mode=0o700)
    for child in (broken_data, broken_queue, pair):
        child.mkdir(mode=0o700)
    (broken_data / "control.sqlite3").write_bytes(b"damaged source")
    (broken_queue / "queue.sqlite3").write_bytes(b"damaged catalog")
    batch = jobs[1]
    for ext in (".blob", ".manifest"):
        name = batch["id"] + ext
        (pair / name).write_bytes((state / name).read_bytes())
        (pair / name).chmod(0o400)
    config.write_text(json.dumps({**policy, "source": str(broken_data), "state": str(broken_queue)}),
                      encoding="utf-8")
    dest = root / "isolated"
    restore(batch, dest, fail=True)
    require(not dest.exists(), "no implicit fallback")
    pair.chmod(0o500)
    try:
        saved = fixture["snapshot"](impaired)
        args = (batch["kind"], str(batch["created_ms"]), batch["id"], pair, dest)
        invoke("restore-pair", batch["kind"], str(batch["created_ms"]), jobs[0]["id"],
               pair, dest, fail=True)
        require(not dest.exists(), "wrong pair rejected")
        report = invoke("restore-pair", *args)
        require(report["restored"] == batch and report["verification"] == "single_pair",
                "authenticated standalone selection")
        restored_copy = fixture["snapshot"](dest)
        invoke("restore-pair", *args, fail=True)
        require(restored_copy == fixture["snapshot"](dest), "preserve independent restore")
        require(saved == fixture["snapshot"](impaired), "damaged inputs and pair untouched")
        require(pair.stat().st_mode & 0o777 == 0o500, "read-only source")
    finally:
        pair.chmod(0o700)
    with running(server, dest) as port:
        Browser(port, account).verify(port, second)
        Browser(port, other).verify(port, empty)
    require(before == fixture["snapshot"](root / "stopped"), "original offline source preserved")
    print("Passed independent read-only pair recovery with unavailable database and queue.")

    # Start a separate queue from a disposable full restore. Split its
    # metering export over three processes, with an independent tail index.
    working = root / "metering"
    queue = root / "archive-queue"
    queue.mkdir(mode=0o700)
    previous = {**policy, "source": str(root / "stopped")}
    config.write_text(json.dumps(previous), encoding="utf-8")
    restore(jobs[0], working)
    config.write_text(json.dumps({**policy, "source": str(working), "state": str(queue)}),
                      encoding="utf-8")
    budget = runpy.run_path(str(Path(__file__).with_name("measure-metering.py")))
    batches = []
    with closing(sqlite3.connect(working / "control.sqlite3")) as writer:
        require(writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",), "archive WAL")
        writer.executescript("PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;")
        counts = budget["populate"](writer, 2, 2, 130, 5, 0, False)
        for through in (1, 3, counts[5]):
            writer.execute("UPDATE meter_archive_source SET sealed_through=?", (through,))
            writer.commit()
            added = invoke("archive")["captured"]
            require(len(added) == 1 and added[0]["kind"] == "metering", "export increment")
            batches.extend(added)
        require(not invoke("archive")["captured"], "no duplicate tail")
        live = invoke("snapshot")["captured"][0]
    checkpoint = root / "independent.index"
    invoke("chain-index", "verified", checkpoint, fail=True)
    require(not checkpoint.exists(), "no unwitnessed prefix")
    catalog = invoke("chain-index", "local", checkpoint)
    require(catalog["batches"] == 3 and catalog["last"] == batches[-1]
            and not catalog["chain_verified"], "last committed prefix")
    original = checkpoint.read_bytes()
    invoke("chain-index", "local", checkpoint, fail=True)
    require(checkpoint.read_bytes() == original, "no overwrite of index")
    new_copy = root / "metering-snapshot"
    restore(live, new_copy)
    tool = Path(__file__).with_name("report-metering-retention.py")
    before_report = fixture["snapshot"](new_copy)
    run = subprocess.run([sys.executable, "-I", "-B", tool, new_copy / "control.sqlite3"],
                         stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
    require(run.returncode == 0 and not run.stderr, "retention report on actual full restore")
    result = json.loads(run.stdout)
    for kind, total in zip(("receipts", "renewals"), counts[:2]):
        require(result[kind]["total"] == result[kind]["unsettled"] == total, "outstanding details")
    require(not result["archive_coverage_checked"] and not result["automatic_deletion"]
            and before_report == fixture["snapshot"](new_copy), "read-only age report")
    print("Passed read-only retention scan on a closed restored metering ledger.")
    pieces = impaired / "incremental"
    pieces.mkdir(mode=0o700)
    for item in reversed(batches):
        for ext in (".blob", ".manifest"):
            name = item["id"] + ext
            (pieces / name).write_bytes((queue / name).read_bytes())
            (pieces / name).chmod(0o400)
    config.write_text(json.dumps({**policy, "source": str(broken_data), "state": str(broken_queue)}),
                      encoding="utf-8")
    page = invoke("chain-list", checkpoint, "0")
    require(page["entries"] == batches and page["next"] is None, "independent batch order")
    tail = pieces / (batches[-1]["id"] + ".manifest")
    outside = root / "withheld"
    tail.rename(outside)
    require(invoke("verify-chain", checkpoint, pieces, fail=True)["error"] == "incomplete",
            "missing final pair")
    outside.rename(tail)
    saved = fixture["snapshot"](impaired)
    check = invoke("verify-chain", checkpoint, pieces)
    require(check["chain_verified"] and check["batches"] == 3 and not check["source_checked"]
            and not check["remote_checked"] and not check["automatic_deletion"]
            and (check["receipts"], check["renewals"], check["undated"]) == (counts[0], counts[1], 0),
            "indexed metering totals")
    require(saved == fixture["snapshot"](impaired) and checkpoint.read_bytes() == original,
            "chain verification left all recovery inputs intact")
    print("Passed separate index, three metering batches and missing-tail detection.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="dn7-backup-exercise-") as directory:
        exercise(Path(directory).resolve(), args.bin_dir.resolve(strict=True))


if __name__ == "__main__":
    try:
        main()
    except CheckFailed as error:
        sys.exit("Backup exercise failed at " + str(error))
    except Exception as error:
        lines = [f.lineno for f in traceback.extract_tb(error.__traceback__)
                 if Path(f.filename).name == "test-backup.py"]
        sys.exit(f"Backup exercise failed on line {lines[-1] if lines else 0} ({type(error).__name__}).")
