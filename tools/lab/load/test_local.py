"""Offline checks. No local listener, lab credentials or external services."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from exercise import Exercise, Stage
from observe import Failure, Monitor, distribution, parse_cpu, verify_totals, revocations
from workspace import configure_rate


class Observations(unittest.TestCase):
    def test_nearest_rank_without_interpolation(self):
        self.assertEqual(distribution([]), {"n": 0})
        self.assertEqual(distribution(range(100, 0, -1)),
                         {"n": 100, "p50": 50, "p95": 95, "p99": 99, "p100": 100})
        self.assertEqual(distribution([4])["p95"], 4)
        for value in (-1, float("nan"), float("inf")):
            with self.assertRaises(Failure):
                distribution([value])

    def test_ps_cpu_units(self):
        self.assertAlmostEqual(parse_cpu("0:00.09"), 0.09)
        self.assertEqual(parse_cpu("01:02:03"), 3723)
        self.assertEqual(parse_cpu("2-01:02:03"), 176523)

    def test_metering_cannot_hide_bytes_or_stalled_reservations(self):
        expected = dict(upload=55, download=100)
        sample = {}
        for state in ("confirmed_total", "pending", "unknown"):
            sample["dn7_high_speed_bytes_" + state] = 155 if state == "confirmed_total" else 0
            for direction, count in expected.items():
                key = 'dn7_payload_bytes_' + state + '{direction="' + direction + '"}'
                sample[key] = count if state == "confirmed_total" else 0
        verify_totals(sample, expected)
        for key in sample:
            with self.assertRaises(Failure):
                verify_totals({**sample, key: sample[key] + 1}, expected)

    def test_stop_at_aggregate_relay_threshold(self):
        monitor = Monitor({}, dict(terminal=1, file=2))
        row = dict(fd=10, rss_kib=384 * 1024)
        with redirect_stdout(StringIO()), self.assertRaisesRegex(Failure, "pressure_limit"):
            monitor.record("mixed", {"file": row, "terminal": row})

    def test_burst_and_allocations(self):
        ids = set()
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "admission.json"
            path.write_text(json.dumps({"bindings": [{"budget_ref": "control"}]}))
            for rate in (1_000_000, 29_000_000, 199_000_000):
                configure_rate(Path(root), rate)
                cfg = json.loads(path.read_text())["budget_simulation"]
                share, = cfg["shares"]
                self.assertEqual(cfg["node_bps"], rate)
                self.assertEqual(cfg["node_burst_bytes"], rate // 32)
                self.assertEqual(share["bps"], rate)
                self.assertEqual(share["budget_ref"], "control")
                ids.add(share["allocation_id"])
            self.assertEqual(len(ids), 3)

    def test_two_hour_policy_is_bounded_and_covers_all_payload(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "admission.json"
            path.write_text(json.dumps({"bindings": [{"budget_ref": "control"}]}))
            for minutes in [1, 30, 60, 61, 120]:
                configure_rate(Path(root), 199_000_000, minutes)
                cfg = json.loads(path.read_text())["budget_simulation"]
                total = minutes * 2 * 2 * ((8 << 20) + 17)
                self.assertTrue(total <= cfg["forwarding_bytes"] <= 4 * 1024**3)
                self.assertEqual(cfg["forwarding_bytes"], cfg["shares"][0]["high_bytes"])
                self.assertTrue((minutes+10)*60000 <= cfg["lifetime_ms"] <= 130*60000)
            with self.assertRaises(Failure):
                configure_rate(Path(root), 199_000_000, 121)

    def test_local_latency_distinguishes_tail_and_rejects_missing_samples(self):
        name = "dn7_revoke_stop_microseconds"
        bounds = [25, 50, 100, 250, 500, 1000, 2000, 5000, 10000, 25000,
                  50000, 100000, 250000, 500000, 1000000, "+Inf"]
        values = {name + '_bucket{le="' + str(b) + '"}': n for b, n in zip(
            bounds, [0]*11 + [99] + [100]*4)}
        values.update({name+"_max": 100001, name+"_sum": 10000001, name+"_count": 100})
        self.assertEqual(revocations(values, 100), dict(n=100, p99_upper_us=100000,
                         max_us=100001, sum_us=10000001, above_100ms=1))
        self.assertIsNone(revocations({}, 100, legacy=True))
        with self.assertRaises(Failure):
            revocations({}, 100)
        for key in list(values):
            changed = values.copy()
            del changed[key]
            with self.assertRaises(Failure):
                revocations(changed, 100, legacy=True)

    def test_latency_sum_must_fit_each_bucket_and_include_the_measured_max(self):
        name = "dn7_revoke_stop_microseconds"
        bounds = (25, 50, 100, 250, 500, 1000, 2000, 5000, 10000, 25000,
                  50000, 100000, 250000, 500000, 1000000, "+Inf")
        def measure(marks, maximum, total):
            values = {name + '_bucket{le="' + str(b) + '"}': n for b, n in zip(bounds, marks)}
            values.update({name + "_max": maximum, name + "_sum": total, name + "_count": 2})
            return revocations(values, 2)
        both = [0]*12 + [2]*4
        self.assertEqual(measure(both, 100001, 200002)["above_100ms"], 2)
        with self.assertRaisesRegex(Failure, "revocation_sum"):
            measure(both, 100001, 100001)
        split = [0, 1] + [2]*14
        self.assertEqual(measure(split, 100, 126)["sum_us"], 126)
        self.assertEqual(measure(split, 100, 150)["sum_us"], 150)
        for total in (125, 151):
            with self.assertRaisesRegex(Failure, "revocation_sum"):
                measure(split, 100, total)
        self.assertEqual(measure([0]*15 + [2], 2000000, 3000001)["p99_upper_us"], 2000000)
        self.assertEqual(measure([2]*16, 0, 0)["p99_upper_us"], 0)

    def test_missing_echo_is_a_failure(self):
        client = Mock()
        client.call.return_value = {"ms": [0.7]}
        run = Exercise(SimpleNamespace(client=client))
        run.active = ["a", "b"]
        with self.assertRaisesRegex(Failure, "sample_count"):
            Stage(run, "test").probe()

    def test_hold_cadence_and_stall(self):
        for stalled in (False, True):
            clock = [0.0]
            stage = Mock(pairs=[], echoes=[], label='hold')

            def pair():
                stage.pairs.append(1)
                clock[0] += 6 if stalled else 1

            def advance(seconds):
                self.assertGreaterEqual(seconds, 0)
                clock[0] += seconds

            stage.mixed_pair.side_effect = pair
            run = Exercise(Mock())
            with patch("exercise.Stage", return_value=stage), patch("exercise.emit"), \
                 patch("exercise.monotonic", side_effect=lambda: clock[0]), \
                 patch("exercise.sleep", side_effect=advance):
                if stalled:
                    with self.assertRaisesRegex(Failure, "hold_cadence"):
                        run.sample(8, 1800)
                else:
                    run.sample(8, 1800)
                    self.assertEqual(len(stage.pairs), 60)
                    self.assertEqual(stage.probe.call_count, 361)
                    self.assertEqual(stage.close.call_count, 8)
                    self.assertEqual(clock[0], 1800)

    def test_client_rejects_unconfigured_endpoint_before_network(self):
        for command in (
            {"op": "open", "grant": {"ticket": "redacted"}},
            {"op": "init", "port": 443, "leaf": "redacted"},
            {"op": "init", "port": 65536, "ca": "redacted"},
            {"op": "run", "data": "redacted"},
        ):
            result = subprocess.run(
                ["node", Path(__file__).with_name("client.mjs")],
                input=(json.dumps(command) + "\n").encode(), capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertIn("failure", json.loads(result.stdout))
            self.assertNotIn(b"redacted", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
