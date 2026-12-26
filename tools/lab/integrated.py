#!/usr/bin/env python3
"""Test a real, private DN7-Server / Relay / OpenSSH workspace.

Run with --check for an unattended end-to-end check on dynamic ports.
Otherwise provide a new temporary account for the WebApp on fixed ports.
No account, configuration, or SSH key from outside the fixture is used.
"""
from contextlib import ExitStack
from http.client import HTTPConnection
import argparse
import json
import os
from pathlib import Path
import pwd
import secrets
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

sys.dont_write_bytecode = True
from openssh import configure, diagnostics, ready, stop

ORIGIN = "https://localhost:5173"
LOCALHOST = "127.0.0.1"


class Browser:
    """Minimal first-party HTTP upstream client, restricted to our own child."""
    def __init__(self, process, port, *, management=False):
        self.prefix = '/admin/v1/' if management else '/api/v1/'
        self.process = process
        self.port = port
        self.headers = {"Origin": ORIGIN}

    def call(self, method, path, status, data=None, **extra):
        if self.process.poll() is not None:
            raise RuntimeError("Server exited")
        headers = {**self.headers, **extra}
        if data is not None:
            headers["Content-Type"] = "application/json"
        http = HTTPConnection(LOCALHOST, self.port, timeout=10)
        try:
            http.request(method, self.prefix + path,
                         body=None if data is None else json.dumps(data), headers=headers)
            response = http.getresponse()
            body = response.read(65537)
            if len(body) > 65536 or response.status != status:
                raise RuntimeError(f"unexpected {method} response ({response.status})")
            result = json.loads(body) if body else None
            if path in ("auth/register", "auth/login"):
                self.headers.update({
                    "Cookie": response.getheader("Set-Cookie").split(";", 1)[0],
                    "X-CSRF-Token": result["csrf_token"],
                })
            return result
        finally:
            http.close()


def spawn(stack, command, **options):
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, **options)
    stack.callback(stop, child)
    return child


def start_server(stack, server, data, port, policy=None, files=None, meter=None, budget=None):
    address = f"{LOCALHOST}:{port}"
    command = [server, "--data-dir", data, "--listen", address, "--origin", ORIGIN]
    if policy:
        command.extend(["--relay-dir", policy])
    if files:
        command.extend(["--transfer-dir", files.policy])
    if meter:
        command.extend(["--metering-dir", meter / "server"])
    if budget:
        command.extend(["--node-budget-dir", budget.policy, "--admin-dir", budget.management])
    child = spawn(stack, command, stdout=subprocess.PIPE, bufsize=0)
    if budget:
        if not select.select([child.stdout], [], [], 10)[0]:
            raise RuntimeError("management startup timed out")
        budget.bind(child, Browser, child.stdout.readline(256))
    if not select.select([child.stdout], [], [], 10)[0] or (
            child.stdout.readline(256) != f"DN7 Server listening on {address}\n".encode()):
        raise RuntimeError("could not start the isolated Server")
    return Browser(child, port)


def configure_workspace(stack, server, work, source, port, credentials, file_bins=None,
                        meter=None, budget=None, host_keys=False):
    data = work / "data"
    data.mkdir()
    api = start_server(stack, server, data, port)
    user = api.call("POST", "auth/register", 201, credentials)["user"]
    target = json.loads((source / "ssh-target.json").read_text())
    identity = api.call("POST", "identities", 201, {
        "name": "DN7 OpenSSH", "username": target["username"], "kind": "private_key",
    })
    device = api.call("POST", "devices", 201, {
        "name": "OpenSSH PTY", "host": LOCALHOST, "port": target["port"],
        "group": "Workspace", "tags": ["loopback"], "identity_id": identity["id"],
    })
    api.call("POST", "auth/logout", 204)
    stop(api.process)
    if api.process.returncode:
        raise RuntimeError("bootstrap Server did not stop cleanly")

    server_dir = work / "server"
    server_dir.mkdir()
    for name in ("control.der", "control.key", "control-ca.der", "instance.der"):
        shutil.copyfile(source / name, server_dir / name)
    # Keep the Unix socket path short, including on macOS.
    node = Path(stack.enter_context(tempfile.TemporaryDirectory(
        prefix="dn7-node-", dir="/tmp"))).resolve()
    for name in ("instance.id", "instance.der", "instance.key", "control-ca.der",
                 "terminal.der", "terminal.key"):
        shutil.copyfile(source / name, node / name)
    cfg = json.loads((source / "node.json").read_text())
    cfg["web_origin"] = ORIGIN
    (node / "node.json").write_text(json.dumps(cfg))
    enrollment = dict(relay_id=cfg["relay_id"], instance_id=(node / "instance.id").read_text())
    ids = dict(device_id=device["id"], identity_id=identity["id"])
    binding = dict(**ids, device_version=device["version"], port=target["port"],
                   username=target["username"], fingerprint=target["fingerprint"],
                   budget_ref="controlled-test")
    policy = dict(**enrollment, terminal=cfg["terminal"], control=cfg["control"],
                  bindings=[dict(**binding, owner_id=user["id"], host=LOCALHOST,
                                 identity_version=identity["version"], kind=identity["kind"],
                                 algorithm="ssh-ed25519")])
    if host_keys:
        policy["bindings"][0]["require_owner_confirmation"] = True
    (server_dir / "relay.json").write_text(json.dumps(policy))
    pub = (source / "test-user.key.pub").read_text().strip()
    admission = dict(**enrollment, bindings=[dict(**binding, public_key=pub)])
    (node / "admission.json").write_text(json.dumps(admission))
    client = work / "browser"
    client.mkdir()
    for name in ("web-ca.der", "terminal.der"):
        shutil.copyfile(source / name, client / name)
    shutil.copyfile(node / "node.json", client / "node.json")
    relay_url = "wss://" + cfg["terminal"] + "/ws/v1/terminal"
    account = dict(**credentials, **ids, relay_url=relay_url)
    files = None
    if file_bins:
        from file_lab import FileLab
        files = FileLab(stack, work, file_bins, source, client, policy, admission)
        account["transfer_origin"] = files.origin
    if host_keys:
        # Test driver only. The app receives the public fingerprint through
        # the owner API and must match this independent fixture reference.
        account["expected_host_fingerprint"] = target["fingerprint"]
    (client / "account.json").write_text(json.dumps(account))
    if meter:
        from metering_lab import enroll
        enroll(file_bins, meter, user["id"], data, source, node, files.node)
    if budget:
        budget.prepare(server, data, cfg["relay_id"])
    api = start_server(stack, server, data, port, server_dir, files, meter, budget)
    return node, client, ids, api, files


def start_signer(stack, node, source):
    socket = node / "signer.sock"
    # Never inherit an SSH_AUTH_SOCK or use user configuration for key loading.
    env = {"PATH": "/usr/bin:/bin", "HOME": str(node), "SSH_ASKPASS_REQUIRE": "never",
           "SSH_AUTH_SOCK": str(socket)}
    signer = spawn(stack, ["/usr/bin/ssh-agent", "-D", "-a", socket],
                   stdout=subprocess.DEVNULL, env=env)
    deadline = time.monotonic() + 5
    while not socket.is_socket():
        if signer.poll() is not None or time.monotonic() > deadline:
            raise RuntimeError("isolated signer unavailable")
        time.sleep(0.02)
    socket.chmod(0o600)
    key = source / "test-user.key"
    subprocess.run(["/usr/bin/ssh-add", "-q", key], stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, check=True, timeout=8, env=env)
    key.unlink()
    return signer


def check_totals(admin, output):
    size, = (int(line.split(b"=")[1]) for line in output.splitlines() if line.startswith(b"pty.read="))
    sent = len(b"stty size\runicode\rwait\r\x03exit\r")
    if size == 0:
        raise RuntimeError("missing PTY bytes")
    http = HTTPConnection(LOCALHOST, admin, timeout=2)
    try:
        http.request("GET", "/metrics")
        response = http.getresponse()
        if response.status != 200:
            raise RuntimeError("metrics unavailable")
        metrics = response.read(8192).decode("ascii").splitlines()
        for direction, count in (("upload", sent), ("download", size)):
            for kind, expected in (("confirmed_total", count), ("pending", 0), ("unknown", 0)):
                row = f'dn7_payload_bytes_{kind}{{direction="{direction}"}} {expected}'
                if metrics.count(row) != 1:
                    raise RuntimeError(f"wrong {direction} byte counters")
        print(f"Verified logical payload bytes: {sent} up, {size} down")
    finally:
        http.close()


def exercise_terminal(api, ids, bindir, client, admin):
    payload = dict(**ids, purpose="terminal", terminal=dict(cols=137, rows=43))
    issued = api.call("POST", "sessions", 201, payload, **{"Idempotency-Key": str(uuid.uuid4())})
    result = subprocess.run([bindir / "lab-smoke", "--issued", client], timeout=40,
                            input=json.dumps(issued).encode(), check=True, stdout=subprocess.PIPE)
    check_totals(admin, result.stdout)


def exercise(api, ids, bindir, client, admin, files, long_run):
    def terminal():
        exercise_terminal(api, ids, bindir, client, admin)
    if files:
        files.exercise(api, ids, terminal, long_run=long_run)
        api.call("GET", "transfers/capabilities", 401)
    else:
        terminal()
        api.call("POST", "auth/logout", 204)
    api.call("GET", "sessions/capabilities", 401)
    print("DN7 Server: account, assets, mTLS grant, signer, OpenSSH and logout verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=Path("target/debug"))
    parser.add_argument("--server", required=True, type=Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--files", action="store_true", help="include an isolated Transfer V1 role")
    parser.add_argument("--paced", action="store_true", help="exercise disjoint local rate and burst shares")
    parser.add_argument("--long-run", action="store_true", help="verify real ticket expiry and renewal")
    parser.add_argument("--limit-check", nargs="?", const="upload", choices=("upload", "download"),
                        help="test refusal without excess credit, exhausted in the chosen direction")
    parser.add_argument("--metered", action="store_true", help="require live server accounting")
    parser.add_argument("--meter-loss", action="store_true", help="end the test authority mid-upload")
    parser.add_argument("--node-budget", action="store_true", help="check operator drain and hard stop")
    parser.add_argument("--host-keys", action="store_true", help="require SSH host key confirmation")
    args = parser.parse_args()
    if args.host_keys and (not args.files or args.paced or args.limit_check or args.long_run
                           or args.node_budget or args.meter_loss):
        parser.error("--host-keys requires --files, optionally --check and --metered")
    if args.node_budget and (not args.check or not args.metered or args.long_run or args.meter_loss):
        parser.error("--node-budget requires --check --files --metered without --long-run or --meter-loss")
    if args.meter_loss and (not args.check or not args.metered or args.long_run):
        parser.error("--meter-loss requires --check --files --metered without --long-run")
    if args.metered and (not args.files or args.paced or args.limit_check):
        parser.error("--metered requires --files and no simulated grants")
    if args.limit_check and (not args.check or not args.files or args.paced or args.long_run):
        parser.error("--limit-check requires --check --files without --paced or --long-run")
    if args.paced and not (args.check and args.files):
        parser.error("--paced requires --check --files")
    if args.long_run and not (args.check and args.files):
        parser.error("--long-run requires --check --files")
    if os.geteuid() == 0:
        parser.error("use an unprivileged account")
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    bindir = args.bin_dir.resolve()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    with ExitStack() as stack:
        parent = pwd.getpwuid(os.getuid()).pw_dir if sys.platform == "linux" else None
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(
            prefix="dn7-integ-", dir=parent))).resolve()
        if any(c in str(work) for c in ('"', "\n", "\r", "%", "\\")):
            raise RuntimeError("unsupported test directory")
        meter = work / "meter" if args.metered else None
        root, config, admin, ssh = configure(work, bindir, not args.check, files=args.files,
                                             metered=args.metered)
        port = int((root / "api.addr").read_text().split(":")[1]) if args.check else 18700
        credentials = dict(email=secrets.token_hex(8) + "@example.invalid",
                           password=secrets.token_urlsafe(24))
        budget = None
        if args.node_budget:
            from node_budget_lab import NodeBudget
            budget = NodeBudget(work)
        node, client, ids, api, files = configure_workspace(
            stack, args.server.resolve(), work, root, port, credentials,
            bindir if args.files else None, meter, budget, args.host_keys)
        if args.paced:
            from pacing_lab import configure_pacing, verify_pacing
            configure_pacing(node, files)
        elif args.limit_check:
            from pacing_lab import configure_limit, verify_limit
            configure_limit(node, files)
        log = stack.enter_context(tempfile.TemporaryFile(dir=work))
        relays = {}

        def relay(role, directory):
            command = [bindir / "dn7-relay", "--local" if role == "terminal" else "--local-files", directory]
            if meter:
                command.extend(["--metering-dir", meter / role])
                if args.check:
                    from metering_lab import reject_drift
                    reject_drift(command)
            relays[role] = spawn(stack, command, stdout=subprocess.DEVNULL)
            return relays[role]

        children = [
            api.process, start_signer(stack, node, root),
            spawn(stack, [sshd, "-De", "-f", config], stderr=log),
            relay("terminal", node),
        ]
        if files:
            children.append(start_signer(stack, files.node, files.secret_dir))
            if args.check and not meter:
                files.reject_drift(bindir)
            children.append(relay("files", files.node))
        try:
            api.call("POST", "auth/login", 200, credentials)
            if budget:
                budget.open(api, ids, initial=True)
            deadline = time.monotonic() + 12
            while True:
                if any(p.poll() is not None for p in children) or time.monotonic() > deadline:
                    raise RuntimeError("workspace did not become ready")
                if ready(admin, ssh):
                    if args.host_keys:
                        if files.role_ready():
                            break
                        time.sleep(0.05)
                        continue
                    items = api.call("GET", "sessions/capabilities", 200)["items"]
                    if (len(items) == 1 and items[0]["device_id"] == ids["device_id"]
                            and (files is None or files.ready(api, ids))):
                        break
                time.sleep(0.05)
            if args.host_keys and args.check:
                from host_key_lab import exercise_review
                exercise_review(stack, api, ids, client, admin, files, bool(meter))
            elif budget:
                budget.exercise(api, ids, files,
                                lambda: exercise_terminal(api, ids, bindir, client, admin), relays)
            elif args.meter_loss:
                from metering_lab import verify_loss

                def recover():
                    maintenance = start_server(stack, args.server.resolve(), work / "data", port)
                    maintenance.call("POST", "auth/login", 200, credentials)
                    return maintenance

                verify_loss(api, ids, files, relays, recover)
            elif args.check and meter:
                from metering_lab import verify
                verify(api, ids, lambda: exercise_terminal(api, ids, bindir, client, admin),
                       admin, files, args.long_run)
            elif args.limit_check:
                verify_limit(api, ids, files, args.limit_check)
            elif args.check:
                started = time.monotonic()
                exercise(api, ids, bindir, client, admin, files, args.long_run)
                if args.paced:
                    verify_pacing(admin, files, started)
            else:
                api.call("POST", "auth/logout", 204)
                print(f"DN7_TEST_DIR={client}", flush=True)
                while all(p.poll() is None for p in children):
                    time.sleep(0.2)
                raise RuntimeError("workspace exited unexpectedly")
        except Exception:
            diagnostics(log)
            raise


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
