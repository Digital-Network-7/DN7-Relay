"""Bounded staircase, churn and mixed hold on a fresh unprivileged local workspace."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from time import monotonic, sleep
import uuid

from observe import check, distribution, emit, metrics, process_stats, revocations


class Stage:
    def __init__(self, run, label):
        self.run, self.label = run, label
        self.started = monotonic()
        self.opens = []
        self.echoes = []
        self.mixed = []
        self.revoke = []
        self.pairs = []
        self.overlaps = []
        self.parallel = 0

    def open(self):
        env = self.run.env
        start = monotonic()
        grant = env.api.call("POST", "sessions", 201, dict(
            **env.ids, purpose="terminal", terminal=dict(cols=137, rows=43)),
            **{"Idempotency-Key": str(uuid.uuid4())})
        env.client.call("open", grant=grant)
        self.run.active.append(grant["session_id"])
        self.opens.append((monotonic() - start) * 1000)
        self.parallel = max(self.parallel, len(self.run.active))

    def probe(self):
        before = monotonic()
        values = self.run.env.client.call("probe")["ms"]
        after = monotonic()
        check(len(values) == len(self.run.active), "sample_count")
        self.echoes.extend(values)
        return before, after, values

    def close(self):
        env = self.run.env
        identity = self.run.active[0]
        env.client.call("arm", id=identity)
        start = monotonic()
        env.api.call("DELETE", "sessions/" + identity, 204)
        totals = env.client.call("closed", id=identity)
        self.revoke.append((monotonic() - start) * 1000)
        self.run.active.pop(0)
        self.run.closed += 1
        for direction in ("upload", "download"):
            self.run.totals["terminal"][direction] += totals[direction]

    def mixed_pair(self):
        # Simultaneously exercise both directions in disjoint temporary files.
        env = self.run.env
        f = env.files
        suffix = str(self.run.pair_index)
        self.run.pair_index += 1
        put = "Notes/upload-" + suffix + ".bin"
        get = "Notes/download-" + suffix + ".bin"
        # Each pair exceeds the role's initial quarter-second burst.
        size = (8 if env.rate == 200 else 2) * 1024 * 1024 + 17
        source = bytes(range(256)) * (size // 256) + bytes(range(17))
        expected = source[::-1]
        (f.root / get).write_bytes(expected)
        upload = f.issue(env.api, env.ids, "upload", put, size)
        download = f.issue(env.api, env.ids, "download", get)
        barrier = Barrier(3, timeout=5)

        def submit(grant, body):
            barrier.wait()
            start = monotonic()
            result = f.request(grant, body)
            return result, start, monotonic()

        probes = []
        snapshot = None
        # Two transfer workers plus one independent observation.
        # Never retry an operation with an unknown outcome.
        with ThreadPoolExecutor(max_workers=3) as workers:
            a = workers.submit(submit, upload, source)
            b = workers.submit(submit, download, None)
            barrier.wait()
            while not a.done() and not b.done():
                count = metrics(f.admin)["dn7_file_slots_used"]
                check(count <= 2, "file_limit")
                if count == 2:
                    if snapshot is None:
                        snapshot = workers.submit(process_stats, env.monitor.processes)
                    probes.append(self.probe())
                sleep(0.05 if snapshot else 0.005)
            posted, us, ue = a.result()
            data, ds, de = b.result()
        overlap = min(ue, de) - max(us, ds)
        check(snapshot is not None and overlap > 0, "file_overlap_unobserved")
        env.monitor.record("mixed_observation", snapshot.result())
        self.overlaps.append(overlap * 1000)
        for start, end, values in probes:
            if start >= max(us, ds) and end <= min(ue, de):
                self.mixed.extend(values)
        check(posted == f.wait_for(env.api, upload, "succeeded", size) and not posted["cleanup_pending"],
              "upload_settlement")
        check((f.root / put).read_bytes() == source and data == expected, "file_integrity")
        f.wait_for(env.api, download, "succeeded", size)
        self.pairs.append((max(ue, de) - min(us, ds)) * 1000)
        for direction in ("upload", "download"):
            self.run.totals["file"][direction] += size
        # This directory lives only for this exercise. Retain both outputs
        # until the ExitStack removes the complete private workspace.

    def complete(self):
        check(not self.run.active and len(self.opens) == len(self.revoke), "terminal_leak")
        self.run.settled()
        rtt = distribution(self.echoes)
        base = self.run.baseline
        extra = round(rtt["p95"] - base, 3) if base is not None else 0.0
        emit("stage", phase=self.label, elapsed_s=round(monotonic() - self.started, 3),
             concurrent=self.parallel, opens_ms=distribution(self.opens), echo_ms=rtt,
             mixed_echo_ms=distribution(self.mixed), p95_delta_ms=extra, delta_le_100ms=extra <= 100,
             revoke_e2e_ms=distribution(self.revoke), file_pair_ms=distribution(self.pairs),
             file_overlap_ms=distribution(self.overlaps), totals=self.run.totals)
        if self.pairs:
            check(self.mixed, "no_confirmed_mixed_probe")
        if base is None:
            self.run.baseline = rtt["p95"]
        self.run.inspect(self.label + "_released")


class Exercise:
    def __init__(self, env):
        self.env = env
        self.baseline = None
        self.active = []
        self.closed = 0
        self.pair_index = 0
        self.totals = {name: {"upload": 0, "download": 0} for name in ("terminal", "file")}

    def inspect(self, label):
        return self.env.monitor.inspect(label, len(self.active), self.totals if not self.active else None)

    def settled(self):
        deadline = monotonic() + 5
        for name, port in self.env.monitor.ports.items():
            while metrics(port)["dn7_" + name + "_slots_used"]:
                check(monotonic() < deadline, "slot_release_timeout")
                sleep(0.02)

    def idle(self):
        stage = Stage(self, "baseline")
        stage.open()
        for _ in range(20):
            stage.probe()
            sleep(0.04)
        stage.close()
        stage.complete()

    def sample(self, count, dwell=0):
        stage = Stage(self, "hold" if dwell else "step_" + str(count))
        for _ in range(count):
            stage.open()
        self.inspect(stage.label + "_connected")
        start = monotonic()
        if not dwell:
            for _ in range(5):
                stage.probe()
                sleep(0.04)
            stage.mixed_pair()
        else:
            # Use fixed-rate start times without catching up in a burst.
            next_pair, next_probe = start, start
            rounds = 0
            while monotonic() < start + dwell:
                now = monotonic()
                if now >= next_pair:
                    stage.mixed_pair()
                    self.inspect("hold")
                    emit("progress", held_s=round(monotonic() - start, 3),
                         pairs=len(stage.pairs), echoes=len(stage.echoes))
                    next_pair += 30
                if monotonic() >= next_probe:
                    check(monotonic() - next_probe < 5, "hold_cadence")
                    stage.probe()
                    rounds += 1
                    next_probe += 5
                sleep(max(0, min(next_probe, next_pair, start + dwell) - monotonic()))
            check(rounds == dwell // 5 and len(stage.pairs) == dwell // 30, "hold_incomplete")
            emit("held", seconds=round(monotonic() - start, 3), count=count, rounds=rounds)
        stage.probe()
        for _ in range(count):
            stage.close()
        stage.complete()

    def churn(self, count):
        stage = Stage(self, "cycles")
        for i in range(count):
            stage.open()
            stage.probe()
            stage.close()
            self.settled()
            if (i + 1) % 25 == 0:
                self.inspect("cycles_" + str(i + 1))
        stage.complete()

    def run(self, profile, count, minutes, legacy=False):
        before = self.inspect("start")
        self.idle()
        if profile == "hold":
            self.sample(count, minutes * 60)
        else:
            for level in ((1, 8) if profile == "smoke" else (1, 8, 16, 32)):
                self.sample(level)
            self.churn(4 if profile == "smoke" else 100)
        stopped = revocations(metrics(self.env.monitor.ports["terminal"]), self.closed, legacy)
        emit("local_revoke", measured=stopped)
        self.env.client.finish()
        self.env.api.call("POST", "auth/logout", 204)
        self.env.api.call("GET", "sessions/capabilities", 401)
        sleep(1)
        after = self.inspect("end")
        delta = {role: {k: after[role][k] - before[role][k] for k in ("rss_kib", "fd")}
                 for role in before}
        emit("recovery", change=delta, sampled_relay_peak=self.env.monitor.peak,
             payload=self.totals, pairs=self.pair_index)
        check(all(delta[role]["fd"] <= 2 for role in ("terminal", "file")), "descriptor_growth")
