"""Private loopback fixture built exclusively from the existing integration lab."""
from base64 import b64encode
import json
import os
from pathlib import Path
import pwd
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
from time import monotonic, sleep
from types import SimpleNamespace
import uuid

from observe import Failure, Monitor, check

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from integrated import configure_workspace, spawn, start_signer
from openssh import configure, ready, stop


def configure_rate(path, bps, minutes=0):
    admission = path / "admission.json"
    cfg = json.loads(admission.read_bytes())
    binding, = cfg["bindings"]
    # Static, disjoint shares in the lab only. Separate long-run authority
    # does not imply real account limits or common scheduling across roles.
    check(0 <= minutes <= 120, "duration")
    cap = (4 if minutes > 60 else 2) * 1024**3
    cfg["budget_simulation"] = {
        "period": 202612,
        "lifetime_ms": max(40, minutes + 10) * 60 * 1000,
        "node_bps": bps,
        "node_burst_bytes": bps // 32,
        "forwarding_bytes": cap,
        "shares": [dict(allocation_id=str(uuid.uuid4()), budget_ref=binding["budget_ref"],
                        priority=2, bps=bps, burst_bytes=bps // 32, high_bytes=cap)],
    }
    admission.write_text(json.dumps(cfg))


class Client:
    def __init__(self, stack, client):
        settings = json.loads((client / "node.json").read_bytes())
        ip, port = settings["terminal"].split(":")
        check(ip == "127.0.0.1" and settings["web_origin"] == "https://localhost:5173",
              "fixture_destination")
        env = {"PATH": os.environ["PATH"], "WS_NO_BUFFER_UTIL": "1", "WS_NO_UTF_8_VALIDATE": "1"}
        self.process = subprocess.Popen(
            ["node", HERE / "client.mjs"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            bufsize=0, env=env)
        stack.callback(self.process.stdout.close)
        stack.callback(self.process.stdin.close)
        stack.callback(stop, self.process)
        self.call("init", port=int(port), ca=b64encode((client / "web-ca.der").read_bytes()).decode(),
                  leaf=b64encode((client / "terminal.der").read_bytes()).decode())

    def call(self, op, **fields):
        raw = json.dumps(dict(op=op, **fields)).encode() + b"\n"
        check(len(raw) <= 32768 and self.process.stdin.write(raw) == len(raw), "pipe_write")
        if not select.select([self.process.stdout], [], [], 15)[0]:
            raise Failure("client_" + op + "_timeout")
        result = self.process.stdout.readline(8193)
        check(result.endswith(b"\n") and len(result) <= 8192, "pipe_read")
        data = json.loads(result)
        if "failure" in data:
            raise Failure("client_" + op + "_" + data["failure"])
        return data

    def finish(self):
        self.call("done")
        self.process.stdin.close()
        check(self.process.wait(timeout=3) == 0, "client_exit")


def launch(stack, bindir, server, rate, minutes):
    check(os.geteuid() != 0, "unprivileged_account_required")
    os.umask(0o077)
    parent = pwd.getpwuid(os.getuid()).pw_dir if sys.platform == "linux" else None
    work = Path(stack.enter_context(tempfile.TemporaryDirectory(
        prefix="dn7-cap-", dir=parent))).resolve()
    check(not any(c in str(work) for c in ('"', "\n", "\r", "%", "\\")), "temporary_directory")
    # The isolated target retains both outputs for the entire run.
    pairs = minutes * 2 if minutes else 4
    size = ((8 if rate == 200 else 2) << 20) + 17
    check(shutil.disk_usage(work).free > 2 * pairs * size + 1024**3, "fixture_space")
    root, config, admin, ssh = configure(work, bindir, web=False, files=True)
    port = int((root / "api.addr").read_text().split(":")[1])
    credentials = dict(email=secrets.token_hex(16) + "@example.invalid",
                       password=secrets.token_urlsafe(24))
    node, client, ids, api, files = configure_workspace(
        stack, server, work, root, port, credentials, bindir)
    check(json.loads((node / "node.json").read_bytes())["max_sessions"] == 32, "terminal_capacity")
    # Reduce the file role's lab ceiling. The file binding digest does not
    # cover the local concurrency ceiling. Leave the actual policy unchanged.
    cfg_file = files.node / "node.json"
    cfg = json.loads(cfg_file.read_bytes())
    check(cfg["max_sessions"] >= 2, "file_capacity")
    cfg["max_sessions"] = 2
    cfg_file.write_text(json.dumps(cfg))
    configure_rate(node, 1_000_000, minutes)
    configure_rate(files.node, (rate - 1) * 1_000_000, minutes)

    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    helpers = [
        start_signer(stack, node, root),
        start_signer(stack, files.node, files.secret_dir),
        spawn(stack, [sshd, "-De", "-f", config], stderr=subprocess.DEVNULL),
    ]
    roles = dict(server=api.process,
                 terminal=spawn(stack, [bindir / "dn7-relay", "--local", node],
                                stdout=subprocess.DEVNULL),
                 file=spawn(stack, [bindir / "dn7-relay", "--local-files", files.node],
                            stdout=subprocess.DEVNULL))
    api.call("POST", "auth/login", 200, credentials)
    deadline = monotonic() + 15
    while True:
        check(all(p.poll() is None for p in [*roles.values(), *helpers]), "child_exit")
        if ready(admin, ssh):
            items = api.call("GET", "sessions/capabilities", 200)["items"]
            if len(items) == 1 and items[0]["device_id"] == ids["device_id"] and files.ready(api, ids):
                break
        check(monotonic() < deadline, "startup_timeout")
        sleep(0.05)
    monitor = Monitor(roles, dict(terminal=admin, file=files.admin))
    return SimpleNamespace(api=api, ids=ids, files=files, monitor=monitor,
                           client=Client(stack, client), rate=rate)
