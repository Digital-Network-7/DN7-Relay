"""Two independent mTLS clients share one synthetic personal allowance."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
import json
import subprocess
import time
import uuid

from openssh import run

TOTAL = 4100
CAP = 64 * 1024 * 1024


def enroll(bindir, root, owner, data, source, terminal, files):
    nodes = [terminal, files]
    ids = [(d / "instance.id").read_text() for d in nodes]
    run([bindir / "lab-meter", root, *ids])
    control = (source / "meter.addr").read_text()
    deadline = datetime.now(timezone.utc) + timedelta(hours=1)
    expiry = deadline.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    roles = []
    for directory, role, rate, high, overage in (
            (terminal, "terminal", 1_000_000, 4, 100_000),
            (files, "files", 9_000_000, 4096, 7_900_000)):
        path = directory / "admission.json"
        registration = json.loads(path.read_bytes())
        registration["online_metering"] = True
        path.write_text(json.dumps(registration))
        binding, = registration["bindings"]
        identity = {k: registration[k] for k in ("relay_id", "instance_id")}
        spec = dict(owner_id=owner, budget_ref=binding["budget_ref"], bps=rate, high_bytes=str(high),
                    burst_bytes=str(rate // 32), expires_at=expiry,
                    overage=dict(bps=overage, burst_bytes=str(overage // 32)))
        roles.append(dict(**identity, budgets=[spec]))
        local = dict(**identity, control=control, node_bps=rate, node_burst_bytes=str(rate // 32),
                     forwarding_bytes=str(CAP), lifetime_ms=3_600_000)
        (root / role / "metering.json").write_text(json.dumps(local))
    limits = {"free": {"monthly_high_speed_bytes": str(TOTAL), "overage_kbps": 8000},
              "pro": {}, "ultra": {}}
    (data / "membership.json").write_text(json.dumps(limits))
    (root / "server" / "metering.json").write_text(json.dumps(dict(control=control, instances=roles)))


def reject_drift(command):
    node, meter = command[2], command[-1]

    def refused(args):
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=3)
        if result.returncode != 1 or any((path / "instance.claimed").exists() for path in (node, meter)):
            raise RuntimeError("invalid metering enrollment accepted")

    refused(command[:3])
    path = meter / "metering.json"
    initial = path.read_bytes()
    for field, value in (("instance_id", str(uuid.uuid4())), ("control", "0.0.0.0:18447"),
                         ("node_burst_bytes", "0"), ("forwarding_bytes", "0")):
        try:
            path.write_text(json.dumps({**json.loads(initial), field: value}))
            refused(command)
        finally:
            path.write_bytes(initial)
    mixed = meter / "terminal.der"
    try:
        mixed.write_bytes((node / "terminal.der").read_bytes())
        refused(command)
    finally:
        mixed.unlink()


def numbers(port):
    with closing(HTTPConnection("127.0.0.1", port, timeout=2)) as conn:
        conn.request("GET", "/metrics")
        response = conn.getresponse()
        lines = response.read(8192).decode("ascii").splitlines()
        if response.status != 200:
            raise RuntimeError("local meter unavailable")
    values = dict(line.split() for line in lines)
    if len(values) != len(lines):
        raise RuntimeError("duplicate metric")
    counts = [int(values[f'dn7_payload_bytes_confirmed_total{{direction="{name}"}}'])
              for name in ("upload", "download")]
    if int(values["dn7_forwarding_permits_bytes"]) != CAP - sum(counts):
        raise RuntimeError("node forwarding receipts differ from actual payload")
    return (*counts, int(values["dn7_high_speed_bytes_confirmed_total"]))


def usage(api):
    result = api.call("GET", "account/membership", 200)
    if result["usage"] is None:
        return None
    return tuple(int(result["usage"][name + "_bytes"])
                 for name in ("uploaded", "downloaded", "high_speed", "reserved"))


def wait_usage(api, expected):
    until = time.monotonic() + 6
    while True:
        sample = usage(api)
        if sample == expected:
            return
        if time.monotonic() > until:
            raise RuntimeError(f"account evidence differed, observed {sample}, expected {expected}")
        time.sleep(0.05)


def verify(api, ids, terminal, admin, files, long_run):
    if usage(api) is not None:
        raise RuntimeError("empty account already has a traffic snapshot")
    listing = files.issue(api, ids, "list", "")
    files.request(listing)
    files.wait_for(api, listing, "succeeded", 0)
    if usage(api) is not None:
        raise RuntimeError("a directory listing acquired payload credit")

    def parallel():
        if usage(api) != (0, 0, 0, 4096):
            raise RuntimeError("active file task did not hold its original credit")
        terminal()

    uploaded = files.paused_upload(api, ids, "meter.dat", parallel)
    pty_up, pty_down, pty_high = numbers(admin)
    if pty_high != 4:
        raise RuntimeError("another role spent the terminal's credit")
    wait_usage(api, (uploaded + pty_up, pty_down, TOTAL, 0))
    downloaded = uploaded
    down = files.issue(api, ids, "download", "meter.dat")
    if files.request(down) != (files.root / "meter.dat").read_bytes():
        raise RuntimeError("metered content differs")
    files.wait_for(api, down, "succeeded", downloaded)
    uploaded += files.competing_creates(api, ids)
    uploaded += files.paused_upload(api, ids, "cancelled.dat")
    if long_run:
        wait_usage(api, (uploaded + pty_up, downloaded + pty_down, TOTAL, 0))

        def confirm_progress(part, size):
            if part not in (3, 5):
                return
            actual, down_total, high, held = usage(api)
            observed = actual - uploaded - pty_up
            if not (size * (part - 2) <= observed <= size * part
                    and (down_total, high, held) == (downloaded + pty_down, TOTAL, 0)):
                raise RuntimeError("live account checkpoint missing or counted twice")

        uploaded += files.check_renewal(api, ids, confirm_progress)
    wait_usage(api, (uploaded + pty_up, downloaded + pty_down, TOTAL, 0))
    files.totals(uploaded, downloaded)
    if numbers(files.admin) != (uploaded, downloaded, 4096):
        raise RuntimeError("file usage differed after return and reacquisition")
    api.call("POST", "auth/logout", 204)
    print(f"Metering V1 verified {uploaded + pty_up} B up, {downloaded + pty_down} B down, "
          f"{TOTAL} B high speed, 0 B reserved", flush=True)

def verify_loss(api, ids, files, relays, recover):
    # Only the newly created, isolated child is terminated. All files,
    # users and credentials belong to this invocation's temporary directory.
    body = bytes(range(256)) * 1024
    grant = files.issue(api, ids, "upload", "lost.dat", len(body) + 10)
    with closing(files.connection()) as conn:
        conn.putrequest("PUT", files.route(grant))
        conn.putheader("Authorization", "Bearer " + grant["ticket"])
        conn.putheader("Content-Length", str(len(body) + 10))
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Origin", "https://localhost:5173")
        conn.endheaders(body)
        files.wait_for(api, grant, "streaming", len(body))
        expected = (0, 0, 0, 4096)
        if usage(api) != expected:
            raise RuntimeError("incomplete account evidence was confirmed early")
        api.process.kill()
        api.process.wait(timeout=5)
        for relay in relays.values():
            if relay.wait(timeout=6) != 1:
                raise RuntimeError("metering loss did not fail closed")
    pending = list(files.root.glob(f'.dn7-upload-{grant["transfer_id"]}-*'))
    if ((files.root / "lost.dat").exists() or len(pending) != 1
            or pending[0].read_bytes() != body):
        raise RuntimeError("publication or cleanup after authority loss")
    restored = recover()
    wait_usage(restored, expected)
    for item in ("sessions", "transfers"):
        if restored.call("GET", item + "/capabilities", 200)["items"]:
            raise RuntimeError("unexpected business service after maintenance restart")
    restored.call("POST", "auth/logout", 204)
    print("Verified authority loss, two retired roles and a 4096 B hold after restart", flush=True)
