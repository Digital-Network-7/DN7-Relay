#!/usr/bin/env python3
"""Run the DN7 loopback lab with a disposable, restricted OpenSSH PTY.

No global configuration, SSH agent or authorized_keys file is touched.
The only executable offered to the channel is the fixed test program below.
"""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import pwd
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from http.client import HTTPConnection

FIXTURE = r"""import os, signal, subprocess, sys, time

# User input is never interpreted as a program, path or process argument.
signal.signal(signal.SIGINT, signal.default_int_handler)
def size():
    subprocess.run(["/bin/stty" if os.path.exists("/bin/stty") else "/usr/bin/stty",
                    "size"], check=True)
print("DN7 test PTY", flush=True)
size()
while True:
    try:
        os.write(1, b"dn7$ ")
        line = sys.stdin.buffer.readline(4096)
        if not line:
            break
        line = line.rstrip(b"\r\n")
        if line == b"stty size":
            size()
        elif line == b"help":
            print("stty size | unicode | wait | output | exit", flush=True)
        elif line == b"unicode":
            text = "\x1b[32m第七网络\x1b[0m\n".encode("utf-8")
            os.write(1, text[:6])
            time.sleep(0.05)
            os.write(1, text[6:])
        elif line == b"wait":
            print("Interrupt me", flush=True)
            time.sleep(15)
        elif line == b"output":
            for _ in range(64):
                sys.stdout.buffer.write(b"A" * 16384)
            sys.stdout.buffer.flush()
        elif line == b"exit":
            sys.exit(7)
        elif line:
            print("Type help for available test commands.", flush=True)
    except KeyboardInterrupt:
        print("\nSIGINT", flush=True)
"""


def run(argv):
    return subprocess.run(argv, check=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, timeout=30).stdout


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=3)


def launch(stack, argv, stderr=None):
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stderr=stderr)
    stack.callback(stop, child)
    return child


def ports(web, files=False, metered=False):
    with ExitStack() as stack:
        result = []
        selected = [17443, 19090, 18443, 19443, 0]
        if files:
            selected += [17445, 19091, 18445]
        if metered:
            selected += [18447]
        for port in (selected if web else [0] * len(selected)):
            listener = stack.enter_context(socket.socket())
            if port:
                # Treat a completed previous test's TIME_WAIT like the
                # actual listeners. Prove exclusivity with listen(), not bind alone.
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", port))
            if port:
                listener.listen(1)
            result.append(listener.getsockname()[1])
        return result


def configure(work, bindir, web, files=False, metered=False):
    root = work / "lab"
    terminal, admin, control, api, ssh, *extra = ports(web, files, metered)
    run([bindir / "lab-init", *(["--web"] if web else []), root])
    cfg = json.loads((root / "node.json").read_text())
    cfg.update(terminal=f"127.0.0.1:{terminal}", admin=f"127.0.0.1:{admin}",
               control=f"127.0.0.1:{control}")
    if not web:
        cfg["web_origin"] = f"https://127.0.0.1:{api}"
    (root / "node.json").write_text(json.dumps(cfg))
    (root / "api.addr").write_text(f"127.0.0.1:{api}")
    if metered:
        (root / "meter.addr").write_text(f"127.0.0.1:{extra.pop()}")

    user = pwd.getpwuid(os.getuid()).pw_name
    if not user or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-." for c in user):
        raise RuntimeError("unsupported local test username")
    host = work / "host"
    key = root / "test-user.key"
    for target in (host, key):
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "dn7-test", "-f", target])
    pin = run(["ssh-keygen", "-l", "-E", "sha256", "-f", str(host) + ".pub"]).decode().split()[1]
    (root / "ssh-target.json").write_text(json.dumps(
        dict(port=ssh, username=user, fingerprint=pin)))
    fixture = work / "terminal.py"
    program = FIXTURE
    if files:
        from file_lab import prepare_target
        program = prepare_target(work, root, extra) + program
    fixture.write_text(program)
    config = work / "sshd_config"
    config.write_text(f"""ListenAddress 127.0.0.1
Port {ssh}
HostKey "{host}"
AuthorizedKeysFile "{key}.pub"
PidFile "{work}/sshd.pid"
UsePAM no
AllowUsers {user}@127.0.0.1
DisableForwarding yes
PermitUserEnvironment no
PermitUserRC no
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
StrictModes yes
MaxSessions 1
LoginGraceTime 15
{"Subsystem sftp internal-sftp" if files else ""}
ForceCommand {shlex.quote(sys.executable)} -I -S {shlex.quote(str(fixture))}
LogLevel VERBOSE
""")
    return root, config, admin, ssh


def ready(admin, ssh):
    connection = HTTPConnection("127.0.0.1", admin, timeout=0.4)
    try:
        connection.request("GET", "/readyz")
        if connection.getresponse().status != 200:
            return False
        with socket.create_connection(("127.0.0.1", ssh), timeout=0.4) as sock:
            return sock.recv(32).startswith(b"SSH-2.0-")
    except OSError:
        return False
    finally:
        connection.close()


def diagnostics(log):
    """Only emit predeclared categories. Never dump SSH logs into CI."""
    log.seek(0)
    lines = log.read(32768).lower()
    for token, label in (
        (b"bad ownership", "authorization path ownership"),
        (b"account is locked", "test account locked"),
        (b"permission denied", "permission denied"),
        (b"failed publickey", "key rejected"),
        (b"accepted publickey", "key accepted"),
        (b"not allowed", "local test account not permitted"),
        (b"unable to negotiate", "negotiation failed"),
        (b"starting session", "session started"),
        (b"pty_allocate", "PTY allocation"),
        (b"fatal:", "daemon error"),
    ):
        if token in lines:
            print("OpenSSH fixture:", label, file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=Path("target/debug"))
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--web", action="store_true", help="run until interrupted for the local WebApp")
    mode.add_argument("--check", action="store_true", help="pick free ports and exercise the PTY")
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("use an unprivileged account")
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    bindir = args.bin_dir.resolve()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    with ExitStack() as stack:
        # StrictModes checks ancestors up to the account's home. An absolute
        # authorized_keys file under world-writable /tmp fails this check.
        parent = pwd.getpwuid(os.getuid()).pw_dir if sys.platform == "linux" else None
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(
            prefix="dn7-pty-", dir=parent))).resolve()
        if any(c in str(work) for c in ('"', "\n", "\r", "%", "\\")):
            raise RuntimeError("unsupported test directory")
        root, config, admin, ssh = configure(work, bindir, args.web)
        log = stack.enter_context(tempfile.TemporaryFile(dir=work))
        children = [
            launch(stack, [sshd, "-De", "-f", config], stderr=log),
            launch(stack, [bindir / "lab-authority", "--openssh", root]),
            launch(stack, [bindir / "lab-relay", "--openssh", root]),
        ]
        deadline = time.monotonic() + 12
        while not ready(admin, ssh):
            if any(p.poll() is not None for p in children) or time.monotonic() > deadline:
                raise RuntimeError("loopback lab did not become ready")
            time.sleep(0.05)
        if args.check:
            try:
                subprocess.run([bindir / "lab-smoke", "--pty", root], timeout=40, check=True)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                diagnostics(log)
                raise
        else:
            print(f"DN7_LAB_DIR={root}", flush=True)
            while all(p.poll() is None for p in children):
                time.sleep(0.2)
            raise RuntimeError("lab service exited")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
