#!/usr/bin/env python3
"""Test admission in the real two-role loopback lab with online metering.
The default is a strict regression. --expect-baseline requires the stale ticket.
"""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import uuid

from observe import check, emit
from workspace import Client
from host_key_lab import issue
from integrated import LOCALHOST, configure_workspace, spawn, start_signer
from metering_lab import wait_usage
from openssh import configure, ready

# Literal bytes of the fixed OpenSSH PTY prompt and one client.mjs probe.
PROMPT = b"DN7 test PTY\r\n43 137\r\ndn7$ "
ECHO = b"help\r\nstty size | unicode | wait | output | exit\r\ndn7$ "
TERMINAL_BYTES = len(PROMPT) + len(b"help\r") + len(ECHO)
FILE_BYTES = 262144 + 5  # FileLab.paused_upload
ENDPOINT = {"terminal": "sessions", "files": "transfers"}
CASES = tuple((role, cause) for role in ENDPOINT for cause in ("signal", "limit"))


def launch(stack, bins, server, role, cause):
    parent = pwd.getpwuid(os.getuid()).pw_dir if sys.platform == "linux" else None
    work = Path(stack.enter_context(tempfile.TemporaryDirectory(
        prefix="dn7-admission-", dir=parent))).resolve()
    check(not any(c in str(work) for c in ('"', "\n", "\r", "%", "\\")), "temporary_directory")
    root, config, admin, ssh = configure(work, bins, web=False, files=True, metered=True)
    host, raw = (root / "api.addr").read_text().split(":")
    initial = json.loads((root / "node.json").read_bytes())
    ports = [admin, ssh, int(raw), *json.loads((root / "file-endpoints.json").read_bytes())]
    for address in [initial["terminal"], initial["control"], (root / "meter.addr").read_text()]:
        ip, port = address.split(":")
        check(ip == LOCALHOST, "nonlocal_endpoint")
        ports.append(int(port))
    check(host == LOCALHOST and len(set(ports)) == 9 and min(ports) > 1023, "loopback_ports")
    meter = work / "meter"
    credentials = dict(email=secrets.token_hex(16) + "@example.invalid",
                       password=secrets.token_urlsafe(24))
    node, client, ids, api, files = configure_workspace(
        stack, server, work, root, int(raw), credentials, bins, meter)
    if cause == "limit":
        path = meter / role / "metering.json"
        data = json.loads(path.read_bytes())
        data["forwarding_bytes"] = str(TERMINAL_BYTES if role == "terminal" else FILE_BYTES)
        path.write_text(json.dumps(data))
    helpers = [start_signer(stack, node, root),
               start_signer(stack, files.node, files.secret_dir),
               spawn(stack, [shutil.which("sshd") or "/usr/sbin/sshd", "-De", "-f", config],
                     stderr=subprocess.DEVNULL)]
    roles = {}
    for name, mode, directory in (("terminal", "--local", node),
                                  ("files", "--local-files", files.node)):
        roles[name] = spawn(stack, [bins / "dn7-relay", mode, directory, "--metering-dir", meter / name],
                            stdout=subprocess.DEVNULL)
    api.call("POST", "auth/login", 200, credentials)
    deadline = time.monotonic() + 12
    while True:
        check(all(p.poll() is None for p in [*roles.values(), *helpers]), "startup_exit")
        if ready(admin, ssh) and files.ready(api, ids):
            items = api.call("GET", "sessions/capabilities", 200)["items"]
            if len(items) == 1 and all(items[0][k] == v for k, v in ids.items()):
                break
        check(time.monotonic() < deadline, "startup_timeout")
        time.sleep(.03)
    return SimpleNamespace(api=api, files=files, ids=ids, client=Client(stack, client),
                           terminal_url="wss://" + initial["terminal"] + "/ws/v1/terminal",
                           roles=roles, ports=dict(terminal=admin, files=files.admin))


def local(port):
    with closing(HTTPConnection(LOCALHOST, port, timeout=2)) as http:
        http.request("GET", "/metrics")
        reply = http.getresponse()
        lines = reply.read(8193)
        check(reply.status == 200 and len(lines) <= 8192, "metrics_missing")
        rows = {k: int(n) for k, n in (line.split() for line in lines.decode("ascii").splitlines())}
        http.request("GET", "/readyz")
        probe = http.getresponse()
        probe.read()
        return probe.status, rows


def capabilities(env, role):
    items = env.api.call("GET", ENDPOINT[role] + "/capabilities", 200)["items"]
    check(len(items) <= 1 and all(all(item[k] == v for k, v in env.ids.items())
                                  for item in items), "wrong_capability")
    return len(items)


def new_ticket(env, role):
    endpoint = ENDPOINT[role]
    body = (dict(**env.ids, purpose="terminal", terminal={"cols": 137, "rows": 43})
            if role == "terminal" else dict(**env.ids, operation="download", path="welcome.txt"))
    # Issue once. A transport failure is never a reason to repeat a creation.
    api = env.api
    check(api.process.poll() is None, "server_exit")
    headers = {**api.headers, "Content-Type": "application/json",
               "Idempotency-Key": str(uuid.uuid4())}
    with closing(HTTPConnection(LOCALHOST, api.port, timeout=5)) as http:
        http.request("POST", api.prefix + endpoint, body=json.dumps(body), headers=headers)
        reply = http.getresponse()
        raw = reply.read(65537)
        check(len(raw) <= 65536, "oversized_creation_reply")
        response = json.loads(raw)
    if reply.status == 201:
        check(bool(response["ticket"]), "missing_ticket")
        identity = response["session_id" if role == "terminal" else "transfer_id"]
        check(str(uuid.UUID(identity, version=4)) == identity, "bad_id")
        expected = (env.terminal_url if role == "terminal"
                    else env.files.origin + "/transfer/v1/download/" + identity)
        check(response["relay_url"] == expected, "different_destination")
        api.call("DELETE", endpoint + "/" + identity, 204 if role == "terminal" else 200)
    elif reply.status == 503:
        check(response == {"error": {"code": "relay_unavailable"}}, "wrong_denial")
    return reply.status


def observe(env, role, cause):
    peer = env.roles[role]
    other = "files" if role == "terminal" else "terminal"
    if cause == "signal":
        peer.terminate()
    start = time.monotonic()
    while True:
        check(peer.poll() is None, "early_exit")
        status, rows = local(env.ports[role])
        if status == 503:
            break
        check(time.monotonic() - start < 2, "still_ready")
        time.sleep(.01)
    check(rows["dn7_control_connected"] == 1, "lost_control")
    check(rows["dn7_draining"] == int(cause == "signal"), "unexpected_drain")
    remaining = rows["dn7_forwarding_permits_bytes"]
    check((remaining == 0) == (cause == "limit"), "forwarding_limit")
    observed = time.monotonic()
    # Sample as soon as the local gate closes and allow at most one second
    # for the asynchronously delivered notification. Issue only one POST.
    initial = count = capabilities(env, role)
    while count and time.monotonic() - observed < 1:
        time.sleep(.025)
        count = capabilities(env, role)
    elapsed = round((time.monotonic() - observed) * 1000)
    code = new_ticket(env, role)
    local_status, final = local(env.ports[role])
    check(peer.poll() is None and local_status == 503 and final["dn7_control_connected"] == 1,
          "control_changed")
    check(capabilities(env, role) == count, "unstable_capability")
    check(capabilities(env, other) == 1 and local(env.ports[other])[0] == 200, "role_isolation")
    emit("admission", role=role, cause=cause, local=status, control=rows["dn7_control_connected"],
         draining=rows["dn7_draining"], permits=remaining, initial=initial,
         visible=count, observation_ms=elapsed, create=code, other_ready=True)
    return count, code


def close_terminal(env, grant, key, body):
    identity = grant["session_id"]
    env.client.call("arm", id=identity)
    env.api.call("DELETE", "sessions/" + identity, 204)
    totals = env.client.call("closed", id=identity)
    deadline = time.monotonic() + 5
    while True:
        status = env.api.call("POST", "sessions/status", 200, body, **key)
        check(status["session_id"] == identity and "ticket" not in status, "session_status")
        if status["state"] == "closed":
            return totals
        check(status["state"] == "closing" and time.monotonic() < deadline, "terminal_receipt")
        time.sleep(.025)


def exercise(env, role, cause):
    def terminal():
        grant, key, body = issue(env.api, env.ids)
        env.client.call("open", grant=grant)
        env.client.call("probe")
        return grant, key, body

    if role == "terminal":
        live = terminal()
        state = observe(env, role, cause)
        if cause == "signal":
            env.client.call("probe")
        download = env.files.issue(env.api, env.ids, "download", "welcome.txt")
        check(env.files.request(download) == b"DN7\n", "other_download")
        env.files.wait_for(env.api, download, "succeeded", 4)
        totals = close_terminal(env, *live)
        expected = totals["upload"], totals["download"] + 4, 8, 0
    else:
        def while_streaming():
            nonlocal state, totals
            state = observe(env, role, cause)
            totals = close_terminal(env, *terminal())

        uploaded = env.files.paused_upload(env.api, env.ids, "Notes/admission.bin",
                                           task=while_streaming if cause == "signal" else lambda: None)
        check(uploaded == FILE_BYTES, "file_bytes")
        if cause == "limit":
            state = observe(env, role, cause)
            totals = close_terminal(env, *terminal())
        expected = totals["upload"] + uploaded, totals["download"], 4100, 0

    env.client.finish()
    wait_usage(env.api, expected)
    if cause == "signal":
        check(env.roles[role].wait(timeout=10) == 0, "unclean_drain")
        deadline = time.monotonic() + 2
        while capabilities(env, role):
            check(time.monotonic() < deadline, "availability_after_exit")
            time.sleep(.025)
        # A fresh key after disconnection is a separate control observation.
        check(new_ticket(env, role) == 503, "issued_after_exit")
        emit("disconnected", role=role, visible=0, create=503)
    else:
        check(env.roles[role].poll() is None, "deadline_not_reached")
        status, rows = local(env.ports[role])
        check(status == 503 and rows["dn7_forwarding_permits_bytes"] == 0, "permit_reuse")
        check(capabilities(env, role) == state[0], "unstable_limit")
        for side in ("upload", "download"):
            for label in ("unknown", "pending"):
                check(rows[f'dn7_payload_bytes_{label}{{direction="{side}"}}'] == 0, "unsettled")
    emit("settled", role=role, cause=cause, terminal_closed=True, file_succeeded=True,
         upload=expected[0], download=expected[1], high=expected[2], reserved=expected[3])
    env.api.call("POST", "auth/logout", 204)
    return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--expect-baseline", action="store_true",
                        help="require the pre-fix response with a stale role and a new ticket")
    parser.add_argument("--case", choices=["-".join(case) for case in CASES])
    args = parser.parse_args()
    check(os.geteuid() != 0, "unprivileged_account_required")
    os.umask(0o077)
    expected = (1, 201) if args.expect_baseline else (0, 503)
    failed = []
    for role, cause in CASES:
        if args.case and args.case != role + "-" + cause:
            continue
        with ExitStack() as stack:
            env = launch(stack, args.bin_dir.resolve(), args.server.resolve(), role, cause)
            if exercise(env, role, cause) != expected:
                failed.append(role + "-" + cause)
    emit("verdict", expected_visible=expected[0], expected_status=expected[1], failed=failed)
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Captured errors must never include requests, headers, paths or credentials.
        trace = error.__traceback__
        while trace.tb_next and trace.tb_next.tb_frame.f_code.co_filename == __file__:
            trace = trace.tb_next
        emit("failed", category=type(error).__name__, line=trace.tb_lineno)
        sys.exit(1)
