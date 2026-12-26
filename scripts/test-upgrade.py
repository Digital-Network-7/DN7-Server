"""Rehearse a stopped schema-13 backup and upgrade using two local builds."""

import argparse
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import traceback

ORIGIN = "http://localhost:5173"


class CheckFailed(Exception):
    """Only constant messages may be reported. Never echo a response or cookie."""


def require(ok, step):
    if not ok:
        raise CheckFailed(step)


def command(binary, directory):
    return [binary, "--data-dir", directory, "--listen", "127.0.0.1:0", "--origin", ORIGIN]


@contextlib.contextmanager
def running(binary, directory):
    child = subprocess.Popen(command(binary, directory), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        require(select.select([child.stdout], [], [], 15)[0], "startup deadline")
        match = re.fullmatch(rb"DN7 Server listening on 127\.0\.0\.1:(\d+)\n",
                             child.stdout.readline(128))
        require(match is not None, "standalone startup")
        yield int(match[1])
        require(child.poll() is None, "premature shutdown")
        child.terminate()
        require(child.wait(timeout=25) == 0, "graceful shutdown")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        child.stdout.close()


class Browser:
    def __init__(self, port, owner, register=False):
        self.headers = {"Origin": ORIGIN}
        self.session = self.call(port, "auth/register" if register else "auth/login",
                                 201 if register else 200, "POST", owner)
        self.headers["X-CSRF-Token"] = self.session["csrf_token"]

    def call(self, port, route, expected=200, method="GET", body=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        headers = self.headers.copy()
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        try:
            conn.request(method, "/api/v1/" + route, data, headers)
            response = conn.getresponse()
            require(response.status == expected, f"{method} {route.split('/')[0]} expected {expected}, got {response.status}")
            if route in ("auth/register", "auth/login"):
                self.headers["Cookie"] = response.getheader("Set-Cookie").split(";", 1)[0]
            raw = response.read(65537)
            require(len(raw) <= 65536, "unexpected response size")
            return json.loads(raw) if raw else None
        finally:
            conn.close()

    def verify(self, port, items):
        require(self.call(port, "auth/me") == self.session, "session continuity")
        for collection, records in items.items():
            require(self.call(port, collection) == {"items": records, "next_cursor": None},
                    "inventory continuity")
        require(self.call(port, "account/membership")["plan"] == "free", "membership")


def inspect(directory, minimum):
    # A clean stop can remove both WAL sidecars. Opening the database read-only
    # can then fail on platforms where SQLite needs to initialize the WAL index.
    # Let SQLite recover *only a disposable copy*, including all sidecars. Do
    # not open the backup or use immutable=1, which could hide pending WAL data.
    original = snapshot(directory)
    with tempfile.TemporaryDirectory(prefix="dn7-verify-") as work:
        replica = shutil.copytree(directory, Path(work).resolve() / "replica")
        require(snapshot(replica) == original, "complete inspection copy")
        version = inspect_copy(replica, minimum)
    require(snapshot(directory) == original, "inspection changed stopped database")
    return version


def inspect_copy(directory, minimum):
    path = directory / "control.sqlite3"
    require(path.stat().st_mode & 0o077 == 0, "database permissions")
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "SQLite integrity")
        require(not db.execute("PRAGMA foreign_key_check").fetchall(), "foreign keys")
        versions = [v for v, in db.execute("SELECT version FROM schema_migrations ORDER BY version")]
        require(versions == list(range(1, len(versions) + 1)) and len(versions) >= minimum,
                "migration history")
        if minimum >= 27:
            require(db.execute("SELECT singleton,elapsed FROM agent_retention_clock").fetchall()
                    == [(1, 0)], "empty monitoring clock after upgrade")
        if minimum >= 28:
            require(db.execute("SELECT length(source_id),legacy_task,legacy_control,sealed_through "
                               "FROM meter_archive_source WHERE singleton=1").fetchall()
                    == [(16, 0, 0, 0)], "empty metering boundary after upgrade")
            require(db.execute("SELECT elapsed,trusted FROM meter_retention_clock").fetchall()
                    == [(0, 0)], "inactive metering clock after upgrade")
        if minimum >= 29:
            require(db.execute("SELECT count(*) FROM transfer_fences").fetchone() == (0,),
                    "no pending transfer decisions after upgrade")
        if minimum >= 30:
            require(db.execute("SELECT partial FROM pragma_index_list('traffic_allocations') "
                               "WHERE name='meter_recoverable'").fetchall() == [(1,)],
                    "partial metering recovery index after upgrade")
        if minimum >= 31:
            require(db.execute("SELECT count(*) FROM meter_archive_seals").fetchone() == (0,),
                    "empty metering ledger has no seal identities")
        return len(versions)


def snapshot(directory):
    return {p.relative_to(directory): (p.stat().st_mode, hashlib.sha256(p.read_bytes()).digest())
            for p in directory.rglob("*") if p.is_file()}


def credentials():
    return {"email": secrets.token_hex(8) + "@example.invalid", "password": secrets.token_urlsafe(30)}


def exercise(root, previous, candidate):
    origin = root / "source"
    account = credentials()
    with running(previous, origin) as port:
        owner = Browser(port, account, register=True)
        other = Browser(port, account)
        neighbor = Browser(port, credentials(), register=True)
        identity = owner.call(port, "identities", 201, "POST", {
            "name": "演练", "username": "reader", "kind": "private_key",
        })
        device = owner.call(port, "devices", 201, "POST", {
            "name": "Archive", "host": "archive.example.invalid", "port": 22, "group": "test",
            "tags": ["备份", "restore"], "identity_id": identity["id"],
        })
        snippet = owner.call(port, "snippets", 201, "POST", {"name": "目录", "command": " pwd "})
        inventory = {"identities": [identity], "devices": [device], "snippets": [snippet]}
        empty = {key: [] for key in inventory}
        owner.verify(port, inventory)
        neighbor.verify(port, empty)
    require(inspect(origin, 13) == 13, "expected a schema-13 source")
    backup = shutil.copytree(origin, root / "backup")
    saved = snapshot(backup)
    require(saved == snapshot(origin), "complete stopped backup")
    print("Passed stopped backup with two owners and three logins.", flush=True)

    target = shutil.copytree(backup, root / "upgraded")
    with running(candidate, target) as port:
        for browser in (owner, other):
            browser.verify(port, inventory)
        neighbor.verify(port, empty)
        profile = owner.call(port, "networks")
        require(profile["items"] == [] and profile["remaining"] == 1, "initial network inventory")
        owner.headers["If-Match"] = f'"{profile["revision"]}"'
        network = owner.call(port, "networks", 200, "POST",
                             {"name": "local", "region": "mainland"})["items"]
        del owner.headers["If-Match"]
        require(other.call(port, "networks")["items"] == network, "shared account networks")
        require(not neighbor.call(port, "networks")["items"], "network owner separation")
        sessions = owner.call(port, "account/logins")
        current = sessions["current"]
        victim = other.call(port, "account/logins")["current"]
        require(current["id"] != victim["id"] and sessions["others"] == [victim],
                "distinct migrated login IDs")
        require(all(row["browser"] == row["platform"] == "other" for row in (current, victim)),
                "legacy browser metadata")
        owner.call(port, "account/logins/" + victim["id"], 204, "DELETE")
        other.call(port, "auth/me", 401)
        owner.verify(port, inventory)
        neighbor.verify(port, empty)
    version = inspect(target, 31)
    print("Passed upgrade, login retirement, owner separation and SQLite checks.", flush=True)

    # An old executable must refuse a *copy* of the newer database. A launch
    # failure for an unrelated reason does not count as a schema rejection.
    failed = subprocess.run(command(previous, shutil.copytree(target, root / "downgrade")),
                            capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
    require(failed.returncode != 0 and not failed.stdout and
            b"private data directory and schema version" in failed.stderr,
            "older binary did not reject the new schema")
    changed = {**account, "password": secrets.token_urlsafe(30)}
    with running(candidate, target) as port:
        require(owner.call(port, "account/logins")["current"] == current, "login label stability")
        other.call(port, "auth/me", 401)
        owner.verify(port, inventory)
        neighbor.verify(port, empty)
        owner.call(port, "account/password", 204, "PUT", {
            "current_password": account["password"], "new_password": changed["password"],
        })
        owner.call(port, "auth/me", 401)
        neighbor.verify(port, empty)
    with running(candidate, target) as port:
        owner.call(port, "auth/me", 401)
        other.call(port, "auth/me", 401)
        replacement = Browser(port, changed)
        replacement.verify(port, inventory)
        require(replacement.call(port, "networks")["items"] == network, "retained networks")
        neighbor.verify(port, empty)
    require(inspect(target, 31) == version, "unexpected repeat migration")

    # This branch deliberately restores old credentials. It is never exposed
    # to another client or reused as the upgraded service.
    recovered = shutil.copytree(backup, root / "recovered")
    with running(previous, recovered) as port:
        owner.verify(port, inventory)
        other.verify(port, inventory)
        neighbor.verify(port, empty)
    require(inspect(recovered, 13) == 13, "recovered baseline")
    require(saved == snapshot(origin) == snapshot(backup), "snapshot changed during rehearsal")
    print("Passed restart, downgrade refusal and isolated recovery of the original snapshot.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", type=Path, required=True, help="trusted schema-13 dn7-server")
    parser.add_argument("--candidate", type=Path, required=True, help="trusted new dn7-server")
    args = parser.parse_args()
    os.umask(0o077)
    require(not args.previous.samefile(args.candidate), "provide distinct builds")
    with tempfile.TemporaryDirectory(prefix="dn7-upgrade-") as work:
        exercise(Path(work).resolve(), args.previous.resolve(), args.candidate.resolve())


if __name__ == "__main__":
    try:
        main()
    except CheckFailed as exc:
        sys.exit("Upgrade check failed at " + str(exc))
    except Exception as error:
        # Keep OS and HTTP messages private. Report the exception class,
        # numeric errno and nearest fixture line to make CI failures actionable.
        frames = traceback.extract_tb(error.__traceback__)
        lines = [f.lineno for f in frames if Path(f.filename).name == "test-upgrade.py"]
        code = getattr(error, "errno", None)
        suffix = f", errno {code}" if isinstance(code, int) else ""
        site = lines[-1] if lines else 0
        sys.exit(f"Upgrade check failed on line {site} ({type(error).__name__}{suffix}).")
