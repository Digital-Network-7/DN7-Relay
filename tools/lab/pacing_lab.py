"""Closed, simulated grants for the existing private OpenSSH lab."""
from http.client import HTTPConnection
from contextlib import closing
import json
import time
import uuid


CAP = 32 * 1024 * 1024


def configure_pacing(node, files):
    # Use disjoint slices on the two independent role processes. Keep the
    # combined upper rate and burst within one test account's allocation.
    for root, rate, high, reduced, burst in (
        (node, 1_000_000, 4, 4096, 3),
        (files.node, 29_000_000, 4096, 8_000_000, 250_000),
    ):
        path = root / "admission.json"
        registration = json.loads(path.read_bytes())
        entry, = registration["bindings"]
        registration["budget_simulation"] = {
            "period": 202612,
            "lifetime_ms": 300_000,
            "node_bps": rate,
            "node_burst_bytes": rate // 32,
            "forwarding_bytes": CAP,
            "shares": [{
                "allocation_id": str(uuid.uuid4()),
                "budget_ref": entry["budget_ref"],
                "priority": 2,
                "bps": rate,
                "burst_bytes": rate // 32,
                "high_bytes": high,
                "overage": {"bps": reduced, "burst_bytes": burst},
            }],
        }
        path.write_text(json.dumps(registration))


def counters(port, high):
    with closing(HTTPConnection("127.0.0.1", port, timeout=2)) as conn:
        conn.request("GET", "/metrics")
        response = conn.getresponse()
        lines = response.read(8192).decode("ascii").splitlines()
        if response.status != 200 or len({line.split()[0] for line in lines}) != len(lines):
            raise RuntimeError("missing or inconsistent usage samples")
    rows = {k: int(n) for k, n in (line.split() for line in lines)}
    actual = sum(rows[f'dn7_payload_bytes_confirmed_total{{direction="{side}"}}']
                 for side in ("upload", "download"))
    if not (actual > high and rows["dn7_high_speed_bytes_confirmed_total"] == high
            and rows["dn7_high_speed_bytes_pending"] == rows["dn7_high_speed_bytes_unknown"] == 0
            and rows["dn7_forwarding_permits_bytes"] == CAP - actual):
        raise RuntimeError("speed credit or node permit mismatch")
    return actual


def verify_pacing(terminal, files, started):
    elapsed = time.monotonic() - started
    total = counters(files.admin, 4096)
    pty = counters(terminal, 4)
    if total - 4096 > 250_000 + elapsed * 1_000_000:
        raise RuntimeError("combined upload and download exceeded their reduced rate")
    print(f"Verified pacing over {elapsed:.3f}s, PTY {pty} B and SFTP {total} B, "
          "high-speed bytes 4 and 4096", flush=True)

def configure_limit(node, files):
    configure_pacing(node, files)
    path = files.node / "admission.json"
    registration = json.loads(path.read_bytes())
    del registration["budget_simulation"]["shares"][0]["overage"]
    path.write_text(json.dumps(registration))


def verify_limit(api, ids, files, first):
    if first == "download":
        partial_download(api, ids, files)
        exhausted_downloads(api, ids, files)
        files.totals(0, 4096)
        api.call("POST", "auth/logout", 204)
        print("Verified partial, empty and refused SFTP downloads without excess bytes")
        return
    # Lack of credit is not loss of authority. The first task can still
    # unlink its own file, while the second should never open one.
    for name, count, up in (("partial.dat", 32768, 4096), ("exhausted.dat", 4, 0)):
        grant = files.issue(api, ids, "upload", name, count)
        files.request(grant, bytes(count), expected=503)
        final = files.wait_for(api, grant, "failed", up)
        if (final["cleanup_pending"] or (files.root / name).exists()
                or any(files.root.glob(f'.dn7-upload-{grant["transfer_id"]}-*'))):
            raise RuntimeError("exhausted upload left a staging file despite active authority")
    exhausted_downloads(api, ids, files)
    files.totals(4096, 0)
    api.call("POST", "auth/logout", 204)
    print("Verified upload exhaustion, empty download and refusal before the first download byte")

def exhausted_downloads(api, ids, files):
    (files.root / "empty.dat").write_bytes(b"")
    empty = files.issue(api, ids, "download", "empty.dat")
    if files.request(empty) != b"":
        raise RuntimeError("empty download consumed a payload slice")
    files.wait_for(api, empty, "succeeded", 0)
    blocked = files.issue(api, ids, "download", "welcome.txt")
    files.request(blocked, expected=503)
    files.wait_for(api, blocked, "failed", 0)

def partial_download(api, ids, files):
    payload = bytes(range(256)) * 128
    (files.root / "partial.bin").write_bytes(payload)
    grant = files.issue(api, ids, "download", "partial.bin")
    headers = {"Authorization": "Bearer " + grant["ticket"], "Origin": "https://localhost:5173"}
    with closing(files.connection()) as conn:
        conn.request("GET", files.route(grant), headers=headers)
        reply = conn.getresponse()
        if (reply.status != 200 or reply.getheader("Content-Length") != str(len(payload))
                or reply.getheader("Content-Type") != "application/octet-stream"
                or reply.getheader("X-DN7-Transfer-Id") != grant["transfer_id"]
                or reply.read(len(payload) + 1) != payload[:4096]):
            raise RuntimeError("download must stop exactly at the last funded byte")
    files.wait_for(api, grant, "failed", 4096)
