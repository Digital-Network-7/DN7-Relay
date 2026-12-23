"""Exercise a single synthetic provider policy over two real loopback roles."""
from contextlib import closing
import json
import secrets
import subprocess
import time
import uuid

from metering_lab import usage, wait_usage

HOST = "operator.localhost:5174"
ORIGIN = "https://" + HOST
LIMIT = 800_000_000_000
GB = 1_000_000_000


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def millis():
    return time.time_ns() // 1_000_000


def blocked(api, ids):
    for endpoint, spec in (
            ("sessions", dict(**ids, purpose="terminal", terminal=dict(cols=80, rows=24))),
            ("transfers", dict(**ids, operation="list", path=""))):
        capabilities = api.call("GET", endpoint + "/capabilities", 200)
        require(not capabilities["items"], "unavailable role still advertised")
        response = api.call("POST", endpoint, 503, spec, **{"Idempotency-Key": str(uuid.uuid4())})
        require(response == {"error": {"code": "relay_unavailable"}},
                "unavailable role must reject new grants")


class NodeBudget:
    def __init__(self, work):
        self.policy = work / "node-budget"
        self.management = work / "admin"
        self.policy.mkdir()
        self.management.mkdir()
        self.secret = secrets.token_urlsafe(24)
        self.start_ms = millis() - 3_600_000
        self.version = None

    def prepare(self, binary, data, relay):
        # All identities, directories and credentials belong to this invocation.
        subprocess.run([binary, "provision-admin", "--data-dir", data, "--username", "test-admin",
                        "--role", "administrator"], input=self.secret.encode(), check=True, timeout=10)
        config = dict(relay_id=relay, limit_bytes=str(LIMIT), safety_bytes=str(3 * GB),
                      min_admission_bytes=str(GB), max_billed_bps=60_000_000,
                      sample_ttl_secs=120, drain_seconds=5)
        (self.policy / "node-budget.json").write_text(json.dumps(config))
        (self.management / "admin.json").write_text(json.dumps(
            dict(listen="127.0.0.1:0", origin=ORIGIN)))

    def bind(self, process, browser, announcement):
        prefix = b"DN7 Admin upstream listening on 127.0.0.1:"
        if not announcement.startswith(prefix):
            raise RuntimeError("no isolated management listener")
        port = int(announcement[len(prefix):].strip())
        require(0 < port < 65536, "invalid management port")
        self.operator = browser(process, port, management=True)
        self.operator.headers = {"Origin": ORIGIN, "Host": HOST}

    def load(self):
        status = self.operator.call("GET", "node-budget", 200)
        require(status["enabled"] and status["limit_bytes"] == str(LIMIT), "unexpected policy")
        self.version = status["version"]
        return status

    def write(self, target, values, *, version=None, key=None, status=200):
        headers = {"If-Match": f'"{version if version is not None else self.version}"',
                   "Idempotency-Key": str(key or uuid.uuid4())}
        body = dict(**values, confirm=True, reason="review")
        result = self.operator.call("PUT", "node-budget/" + target, status, body, **headers)
        if status == 200:
            self.version = result["version"]
        return result

    def sample(self, late=0, outstanding=0, confirmed=790*GB):
        # The fixture does not contact a provider. These readings deliberately
        # cross the drain and hard-stop thresholds independently of user bytes.
        now = millis()
        reading = dict(period_start_ms=self.start_ms, period_end_ms=self.start_ms + 7_200_000,
                       observed_at_ms=now, covered_until_ms=now-1,
                       confirmed_bytes=str(confirmed), unreported_upper_bytes=str(late),
                       outstanding_bytes=str(outstanding))
        return self.write("snapshot", dict(snapshot=reading))

    def open(self, api, ids, *, initial=False):
        if initial:
            self.operator.call("POST", "auth/login", 200, dict(username="test-admin",
                                                               password=self.secret))
        before = self.load()
        require(before["mode"] == "locked" and not before["resume_allowed"],
                "previous authorization survived a lock")
        blocked(api, ids)
        self.write("mode", dict(mode="resume"), status=409)
        # The new observation must postdate the lock, even on a fast machine.
        time.sleep(0.005)
        measured = self.sample()
        require(measured["resume_allowed"] and measured["mode"] == "locked",
                "a sample was treated as permission")
        blocked(api, ids)
        previous = self.version
        operation = uuid.uuid4()
        resumed = self.write("mode", dict(mode="resume"), key=operation)
        require(resumed["mode"] == "open", "resume failed")
        retry = self.write("mode", dict(mode="resume"), version=previous, key=operation)
        require(retry == resumed, "an idempotent retry changed the opening")
        self.write("mode", dict(mode="stop"), version=previous, status=412)

    def exercise(self, api, ids, files, terminal, relays):
        terminal()
        wait_usage(api, (29, 130, 4, 0))
        pending = files.issue(api, ids, "list", "")

        def drain():
            observed = self.sample(late=4*GB, outstanding=3*GB)
            require(observed["remaining_bytes"] == "0" and observed["mode"] == "drain",
                    "the safety margin did not stop new admissions")
            blocked(api, ids)
            files.request(pending, expected=403)
            self.write("mode", dict(mode="resume"), status=409)
            time.sleep(0.005)
            fresh = self.sample()
            require(fresh["mode"] == "drain" and
                    fresh["drain_until_ms"] == observed["drain_until_ms"],
                    "refresh extended or cancelled drain")

        sent = files.paused_upload(api, ids, "drained.dat", drain)
        wait_usage(api, (29 + sent, 130, 4100, 0))
        deadline = time.monotonic() + 8
        while self.load()["mode"] == "drain" and time.monotonic() < deadline:
            time.sleep(0.1)
        require(self.load()["mode"] == "locked", "node did not lock after the drain deadline")
        blocked(api, ids)
        self.open(api, ids)
        files.request(pending, expected=403)
        down = files.issue(api, ids, "download", "drained.dat")
        require(files.request(down) == (files.root / "drained.dat").read_bytes(),
                "resumed download differs")
        files.wait_for(api, down, "succeeded", sent)
        wait_usage(api, (29 + sent, 130 + sent, 4100, 0))
        self.interrupt(api, ids, files, sent)
        require(all(p.poll() is None for p in relays.values()), "management lost a Relay role")
        self.operator.call("POST", "auth/logout", 204)
        api.call("POST", "auth/logout", 204)
        print("Verified operator startup lock, shared drain, live upload, deadline, recovery and hard stop",
              flush=True)

    def interrupt(self, api, ids, files, sent):
        body = bytes(range(256)) * 1024
        grant = files.issue(api, ids, "upload", "stopped.dat", len(body) + 10)
        with closing(files.connection()) as conn:
            conn.putrequest("PUT", files.route(grant))
            conn.putheader("Authorization", "Bearer " + grant["ticket"])
            conn.putheader("Content-Length", str(len(body) + 10))
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Origin", "https://localhost:5173")
            conn.endheaders(body)
            files.wait_for(api, grant, "streaming", len(body))
            stopped = self.sample(confirmed=LIMIT)
            require(stopped["mode"] == "locked" and stopped["reason"] == "exhausted",
                    "hard cap did not close authorization")
            blocked(api, ids)
            conn.sock.settimeout(4)
            # A single decision revokes two independent authenticated links.
            # The transfer revoke (403) and meter stop (503) may race.
            files.response(conn, grant, expected=(403, 503))
        final = files.wait_for(api, grant, "failed", len(body))
        require(final["cleanup_pending"] and not (files.root / "stopped.dat").exists(),
                "unconfirmed file published or cleanup evidence lost")
        partial = list(files.root.glob(f'.dn7-upload-{grant["transfer_id"]}-*'))
        require(len(partial) == 1 and partial[0].read_bytes() == body,
                "stopped transfer lost attribution")
        wait_usage(api, (29 + sent + len(body), 130 + sent, 4100, 0))
        require(usage(api)[2] == 4100, "physical cap altered personal credit")
