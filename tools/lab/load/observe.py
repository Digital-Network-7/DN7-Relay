"""Numerical observations only. Never print HTTP replies, process output or frames."""
from contextlib import closing
from http.client import HTTPConnection
import json
import math
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic


class Failure(Exception):
    """Only hard-coded diagnostics enter the report."""


def check(condition, code):
    if not condition:
        raise Failure(code)


def emit(event, **fields):
    print(json.dumps(dict(event=event, **fields), allow_nan=False, separators=(",", ":")), flush=True)


def distribution(samples):
    # Nearest-rank percentiles. Aggregate raw observations, not percentiles.
    ordered = sorted(samples)
    check(all(math.isfinite(value) and value >= 0 for value in ordered), "invalid_sample")
    if not ordered:
        return {"n": 0}
    result = {"n": len(ordered)}
    for pct in (50, 95, 99, 100):
        result["p" + str(pct)] = round(ordered[math.ceil(pct * len(ordered) / 100) - 1], 3)
    return result


def metrics(port):
    with closing(HTTPConnection("127.0.0.1", port, timeout=2)) as conn:
        conn.request("GET", "/metrics")
        response = conn.getresponse()
        raw = response.read(8193)
        check(response.status == 200 and len(raw) <= 8192, "metrics_missing")
    values = {}
    for line in raw.decode("ascii").splitlines():
        name, number = line.split()
        check(name not in values and number.isdecimal(), "metrics_format")
        values[name] = int(number)
    check(values["dn7_control_connected"] == 1 and values["dn7_draining"] == 0, "role_unavailable")
    return values


def verify_totals(values, expected):
    for direction in ("upload", "download"):
        for key in ("confirmed_total", "pending", "unknown"):
            actual = values['dn7_payload_bytes_' + key + '{direction="' + direction + '"}']
            check(actual == (expected[direction] if key == "confirmed_total" else 0), "usage_mismatch")
    check(values["dn7_high_speed_bytes_confirmed_total"] == sum(expected.values()), "tier_mismatch")
    check(values["dn7_high_speed_bytes_pending"] == values["dn7_high_speed_bytes_unknown"] == 0,
          "unsettled_usage")


def parse_cpu(value):
    days, _, clock = value.rpartition("-")
    total = 0.0
    for part in clock.split(":"):
        total = total * 60 + float(part)
    return total + int(days or 0) * 86400


def process_stats(children):
    # Filter by the exact PIDs of our children, never a process-name search.
    pids = {str(child.pid): role for role, child in children.items()}
    check(all(child.poll() is None for child in children.values()), "process_exit")
    selected = ",".join(pids)
    env = dict(os.environ, LC_ALL="C")
    fields = subprocess.check_output(
        ["ps", "-p", selected, "-o", "pid=,rss=,time="], text=True, timeout=5, env=env)
    counts = {}
    if sys.platform == "linux":
        for pid in pids:
            counts[pid] = len(list(Path("/proc", pid, "fd").iterdir()))
    else:
        rows = subprocess.check_output(
            ["lsof", "-nP", "-a", "-p", selected, "-Fpf"], text=True, timeout=5, env=env)
        current = None
        for row in rows.splitlines():
            if row.startswith("p"):
                current = row[1:]
                check(current in pids, "process_identity")
                counts[current] = 0
            elif row.startswith("f") and row[1:].isdigit():
                counts[current] += 1
    sample = {}
    for line in fields.splitlines():
        pid, rss, cpu = line.split()
        check(counts.get(pid, 0) > 0 and int(rss) > 0, "process_sample")
        sample[pids[pid]] = dict(fd=counts[pid], rss_kib=int(rss), cpu_s=round(parse_cpu(cpu), 3))
    check(sample.keys() == children.keys(), "process_sample")
    return sample


class Monitor:
    def __init__(self, processes, ports):
        self.processes, self.ports = processes, ports
        self.started = monotonic()
        self.peak = {"rss_kib": 0, "fd": 0}

    def inspect(self, label, expected, totals=None):
        sample = process_stats(self.processes)
        for role, port in self.ports.items():
            m = metrics(port)
            slots = m["dn7_" + role + "_slots_used"]
            check(slots == (expected if role == "terminal" else 0), "slot_count")
            sample[role].update(slots=slots, permits=m["dn7_forwarding_permits_bytes"])
            if totals is not None:
                verify_totals(m, totals[role])
        self.record(label, sample)
        return sample

    def record(self, label, sample):
        for key in self.peak:
            aggregate = sum(sample[role][key] for role in self.ports)
            self.peak[key] = max(self.peak[key], aggregate)
        emit("sample", phase=label, elapsed_s=round(monotonic() - self.started, 3), **sample)
        # Stop the exercise, never stress the host to measure a failure threshold.
        check(self.peak["rss_kib"] < 768 * 1024, "pressure_limit")


def revocations(values, expected, legacy=False):
    """Summarize cumulative local stop buckets after every task has exited."""
    name = "dn7_revoke_stop_microseconds"
    if legacy and not any(key.startswith(name) for key in values):
        return None
    bounds = (25, 50, 100, 250, 500, 1000, 2000, 5000, 10000, 25000, 50000,
              100000, 250000, 500000, 1000000, "+Inf")
    counts = [values.get(name + '_bucket{le="' + str(us) + '"}', -1) for us in bounds]
    check(expected > 0 and values.get(name + "_count") == expected == counts[-1],
          "revocation_count")
    check(0 <= counts[0] and sorted(counts) == counts, "revocation_buckets")
    maximum = values.get(name + "_max", -1)
    total = values.get(name + "_sum", -1)
    check(0 <= maximum <= total <= maximum * expected, "revocation_sum")
    for bound, n in zip(bounds[:-1], counts[:-1]):
        check((maximum <= bound) == (n == expected), "revocation_max")
    # Each nonempty bucket contributes at least its inclusive lower bound
    # per observation. The highest nonempty one must also contain the max.
    low, high, previous_n, first_us = 0, 0, 0, 0
    for bound, cumulative in zip(bounds, counts):
        n = cumulative - previous_n
        if n:
            low += n * first_us
            high += n * (maximum if bound == "+Inf" else min(maximum, bound))
        if cumulative == expected:
            low += maximum - first_us
            break
        previous_n, first_us = cumulative, bound + 1
    check(low <= total <= high, "revocation_sum")
    rank = (expected * 99 + 99) // 100
    ceiling = next(bound for bound, n in zip(bounds, counts) if n >= rank)
    return dict(n=expected, p99_upper_us=min(maximum, ceiling) if isinstance(ceiling, int) else maximum,
                max_us=maximum, sum_us=total, above_100ms=expected - counts[bounds.index(100000)])
