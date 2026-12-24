"""Run two real binaries over loopback with a private, disposable OpenSSL 3 CA."""
import json
import os
from pathlib import Path
import selectors
import socket
import subprocess
import sys
import tempfile
import uuid


def materials(base, relay_id, port):
    def ssl(*args):
        subprocess.run([os.environ.get("OPENSSL", "openssl"), *args], cwd=base,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=10)

    def leaf(role, name, label, dns=None):
        use = "serverAuth" if role == "server" else "clientAuth"
        attrs = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        attrs += f"extendedKeyUsage={use}\n"
        if dns:
            attrs += f"subjectAltName=DNS:{dns}\n"
        (base / "extensions").write_text(attrs)
        ssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-noenc", "-subj", "/CN=" + label, "-keyout", "leaf.pem", "-out", "leaf.csr")
        ssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-set_serial", str(uuid.uuid4().int), "-days", "1", "-extfile", "extensions",
            "-outform", "DER", "-out", name + ".der")
        ssl("pkcs8", "-topk8", "-nocrypt", "-in", "leaf.pem", "-outform", "DER",
            "-out", name + ".key")

    ssl("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-noenc", "-subj", "/CN=DN7 disposable preflight", "-days", "1",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "ca.key", "-out", "ca.pem")
    ssl("x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der")
    for name in ("server", "other-server"):
        leaf("server", name, "api.dn7.cn", "api.dn7.cn")
    leaf("server", "wrong-name", "wrong.invalid", "wrong.invalid")
    for name in ("relay", "other-relay"):
        leaf("relay", name, "dn7-preflight-" + relay_id)
    for role in ("server", "relay"):
        directory = base / role
        directory.mkdir(mode=0o700)
        cfg = {"relay_id": relay_id, "control": f"127.0.0.1:{port}"}
        (directory / "proof.json").write_text(json.dumps(cfg))
        for fname in ("server.der", "relay.der", "ca.der", role + ".key"):
            (directory / ("proof-" + fname)).write_bytes((base / fname).read_bytes())


def exercise(base, server, relay):
    listener = [server, "verify-relay", base / "server"]
    client = [relay, "--verify-server", base / "relay"]

    def check(success):
        with subprocess.Popen(listener, stdout=subprocess.PIPE) as proc:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    if not selector.select(timeout=8) or b"Waiting" not in proc.stdout.readline():
                        raise RuntimeError("verification listener unavailable")
                rc = subprocess.run(client, timeout=12, capture_output=True).returncode
                expected = 0 if success else 1
                if (rc, proc.wait(timeout=10)) != (expected, expected):
                    raise RuntimeError("unexpected verification result")
            finally:
                if proc.poll() is None:
                    proc.kill()

    def replace(role, cert):
        for suffix in (".der", ".key"):
            (base / role / ("proof-" + role + suffix)).write_bytes(
                (base / (cert + suffix)).read_bytes())

    def rejected(command):
        if subprocess.run(command, capture_output=True, timeout=4).returncode != 1:
            raise RuntimeError("invalid input accepted")

    check(True)
    for role in ("relay", "server"):
        replace(role, "other-" + role)
        check(False)
        replace(role, role)
    replace("server", "wrong-name")
    rejected(listener)
    replace("server", "server")
    for role, command in (("relay", client), ("server", listener)):
        config = base / role / "proof.json"
        original = config.read_text()
        for change in ({"relay_id": str(uuid.uuid4())}, {"control": "0.0.0.0:12345"},
                       {"extra": True}):
            config.write_text(json.dumps({**json.loads(original), **change}))
            rejected(command)
        config.write_text(original)
    check(True)
    print("PASS: mutual verification, both pin substitutions, SAN, IDs, binds and schema")


if __name__ == "__main__":
    if len(sys.argv) != 3 or os.geteuid() == 0:
        sys.exit("Pass paths to dn7-server and dn7-relay as an unprivileged user.")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        materials(Path(tmp), str(uuid.uuid4()), port)
        exercise(Path(tmp), *sys.argv[1:])
