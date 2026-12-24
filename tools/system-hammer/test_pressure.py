# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
"""75k pressure evidence must prove completions and request commits during load."""

import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("pressure", Path(__file__).with_name("pressure.py"))
pressure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pressure)

BINARY = "a" * 64
SOURCE = "b" * 40
VERDICT_FIELDS = {
    "pass", "failures", "pressure_seconds", "required_rps", "offered_rps", "successes",
    "completed_rps", "committed_delta", "end_watermark", "final_committed", "peak_queue",
    "recovery_max", "http_503", "errors", "dropped", "commit_errors", "series", "sha",
    "binary_sha256", "schema",
}
SNAPSHOT_COUNTERS = (
    "committed", "committed_requests", "staged", "intake", "pending", "pending_bytes",
    "plane", "dropped", "plane_committed", "batches", "commit_errors", "plane_intake",
    "plane_queued", "plane_in_flight", "plane_active_drains", "plane_writer_active", "plane_store_active",
)


def traffic(seconds, rate):
    count = seconds * rate
    return {"ok": count, "errors": {}, "status_samples": {}, "body_total": count,
            "body_miss": 0, "windows_rps": [rate] * seconds, "completed_rps": [rate] * seconds}


def healthy():
    samples = []
    for second in range(110):
        committed = 100 * second + 80_000 * min(64, max(0, second - 15))
        snapshot = dict.fromkeys(SNAPSHOT_COUNTERS, 0)
        snapshot.update(durable=True, committed=committed, committed_requests=committed,
                        staged=committed + 5, pending=5, pending_bytes=4000, batches=5 * second + 1)
        samples.append({"elapsed_s": second, "snapshot": snapshot})
    total = 109 * 100 + 64 * 80_000
    return {
        "binary": {"sha256": BINARY, "git_sha": SOURCE}, "wall_seconds": 110,
        "results": [{
            "scenario": "llm-openai-hot", "case": "openai>openai c=64", "status": "ok",
            "saturated": False, "errors": {}, "status_samples": {}, "ok": total,
            "body_total": total, "body_miss": 0,
            "drain": {
                "pressure": True, "burst_concurrency": 256, "continuous_rate": 100,
                "require_plane": False, "burst_done_s": 79.1, "saturated": False, "failures": [],
                "continuous": traffic(109, 100), "burst": traffic(64, 80_000), "samples": samples,
            },
        }],
    }


class PressureEvidence(unittest.TestCase):
    def setUp(self):
        self.report = healthy()

    def reject(self, report):
        verdict = pressure.verify(report, BINARY, SOURCE)
        self.assertIsInstance(verdict, dict)
        self.assertIs(verdict.get("pass"), False)
        self.assertIsInstance(verdict.get("failures"), list)
        self.assertTrue(verdict["failures"], "rejection must explain missing or failed evidence")
        return verdict

    def test_full_on_time_request_commits_pass(self):
        before = copy.deepcopy(self.report)
        verdict = pressure.verify(self.report, BINARY, SOURCE)
        self.assertIs(verdict.get("pass"), True, verdict.get("failures"))
        self.assertEqual(verdict.get("failures"), [])
        self.assertTrue(VERDICT_FIELDS.issubset(verdict))
        self.assertEqual(verdict["binary_sha256"], BINARY)
        self.assertEqual(verdict["sha"], SOURCE)
        self.assertEqual(verdict["required_rps"], 75_000)
        self.assertTrue(verdict["schema"])
        self.assertEqual(self.report, before, "verification must not repair or mutate evidence")

    def test_missing_or_wrong_binary_and_source_fail(self):
        for key in ("sha256", "git_sha"):
            for value in (None, "wrong", True):
                with self.subTest(key=key, value=value):
                    report = copy.deepcopy(self.report)
                    report["binary"][key] = value
                    self.reject(report)
            report = copy.deepcopy(self.report)
            del report["binary"][key]
            self.reject(report)
        self.assertIs(pressure.verify(self.report, "c" * 64, SOURCE)["pass"], False)
        self.assertIs(pressure.verify(self.report, BINARY, "d" * 40)["pass"], False)

    def test_missing_or_malformed_report_returns_failure_instead_of_raising(self):
        for report in (None, [], {}, {"binary": None}, self.report | {"results": None},
                       self.report | {"results": []}, self.report | {"results": [None]}):
            with self.subTest(report=report):
                self.reject(report)
        for field in ("binary", "wall_seconds", "results"):
            report = copy.deepcopy(self.report)
            del report[field]
            self.reject(report)

    def test_wrong_workload_or_claimed_green_flags_do_not_pass(self):
        for changes in ({"scenario": "plane-mcp"}, {"case": "tools/list"}, {"status": "skip"},
                        {"status": "failed"}, {"saturated": True}, {"body_miss": 1}):
            report = copy.deepcopy(self.report)
            report["results"][0].update(changes)
            self.reject(report)
        for changes in ({"pressure": False}, {"burst_concurrency": 32}, {"continuous_rate": 0},
                        {"require_plane": True}, {"saturated": True}, {"failures": ["stalled"]}):
            report = copy.deepcopy(self.report)
            report["results"][0]["drain"].update(changes)
            self.reject(report)
        report = copy.deepcopy(self.report)
        report["results"].append(copy.deepcopy(report["results"][0]))
        self.reject(report)

    def test_short_run_or_missing_or_late_samples_fail(self):
        for elapsed in (108.9, 0, True, "110", float("nan")):
            self.reject(self.report | {"wall_seconds": elapsed})
        for index in (0, 17, 77, 109):
            report = copy.deepcopy(self.report)
            del report["results"][0]["drain"]["samples"][index]
            self.reject(report)
        for value in (31.6, -1, True, "30", float("nan")):
            report = copy.deepcopy(self.report)
            report["results"][0]["drain"]["samples"][30]["elapsed_s"] = value
            self.reject(report)

    def test_snapshot_fields_are_required_nonnegative_integers(self):
        for field in SNAPSHOT_COUNTERS:
            with self.subTest(field=field, missing=True):
                report = copy.deepcopy(self.report)
                del report["results"][0]["drain"]["samples"][30]["snapshot"][field]
                self.reject(report)
            for value in (-1, True, "0", None):
                with self.subTest(field=field, value=value):
                    report = copy.deepcopy(self.report)
                    report["results"][0]["drain"]["samples"][30]["snapshot"][field] = value
                    self.reject(report)
        for value in (False, 1, "true", None):
            report = copy.deepcopy(self.report)
            report["results"][0]["drain"]["samples"][30]["snapshot"]["durable"] = value
            self.reject(report)

    def test_scheduled_arrivals_cannot_replace_actual_completed_rate(self):
        for index in (2, 31, 61):
            for value in (0, 74_999):
                with self.subTest(index=index, actual=value):
                    report = copy.deepcopy(self.report)
                    # Keep scheduled windows, aggregates and final commits green: this actual
                    # central second alone is below the promised75k completed requests/second.
                    report["results"][0]["drain"]["burst"]["completed_rps"][index] = value
                    self.reject(report)
        report = copy.deepcopy(self.report)
        burst = report["results"][0]["drain"]["burst"]
        burst["completed_rps"] = [0] * 62 + [2_560_000, 2_560_000]
        self.reject(report)

    def test_traffic_completion_and_body_evidence_cannot_be_missing_or_malformed(self):
        for stream in ("continuous", "burst"):
            for field in ("ok", "errors", "status_samples", "body_total", "body_miss", "windows_rps", "completed_rps"):
                report = copy.deepcopy(self.report)
                del report["results"][0]["drain"][stream][field]
                self.reject(report)
            for field in ("windows_rps", "completed_rps"):
                for replacement in (None, [], [80_000], "80000"):
                    report = copy.deepcopy(self.report)
                    report["results"][0]["drain"][stream][field] = replacement
                    self.reject(report)
                for replacement in (-1, True, "80000", float("nan")):
                    report = copy.deepcopy(self.report)
                    report["results"][0]["drain"][stream][field][20] = replacement
                    self.reject(report)
            for changes in ({"ok": 0}, {"body_total": 0}, {"body_miss": 1}):
                report = copy.deepcopy(self.report)
                report["results"][0]["drain"][stream].update(changes)
                self.reject(report)

    def test_final_catchup_cannot_replace_request_commits_during_pressure(self):
        report = copy.deepcopy(self.report)
        samples = report["results"][0]["drain"]["samples"]
        for second in range(80):
            snapshot = samples[second]["snapshot"]
            snapshot["committed"] = 100 * second
            snapshot["committed_requests"] = 100 * second
            snapshot["pending"] = snapshot["staged"] - snapshot["committed"]
            snapshot["pending_bytes"] = snapshot["pending"] * 800
        # Every request finishes and the entire backlog commits by second80, with ample
        # recovery. None of that is evidence of4.5M request commits inside17..77.
        self.assertGreaterEqual(samples[-1]["snapshot"]["committed"], samples[79]["snapshot"]["staged"])
        self.reject(report)

    def test_stamp_or_control_commits_cannot_substitute_for_request_frames(self):
        report = copy.deepcopy(self.report)
        for sample in report["results"][0]["drain"]["samples"]:
            sample["snapshot"]["committed_requests"] = 0
        self.reject(report)

    def test_too_few_total_request_commits_or_regressed_counters_fail(self):
        for field in ("committed", "committed_requests", "staged", "batches", "plane_committed"):
            report = copy.deepcopy(self.report)
            samples = report["results"][0]["drain"]["samples"]
            if field == "plane_committed":
                samples[29]["snapshot"][field] = 1
            samples[30]["snapshot"][field] = 0
            self.reject(report)
        report = copy.deepcopy(self.report)
        for sample in report["results"][0]["drain"]["samples"]:
            snapshot = sample["snapshot"]
            snapshot["committed_requests"] //= 2
        self.reject(report)

    def test_recovery_must_cover_watermark_and_reach_near_empty(self):
        report = copy.deepcopy(self.report)
        for sample in report["results"][0]["drain"]["samples"][79:]:
            sample["snapshot"]["staged"] += 1_000_000
        self.reject(report)
        for field in ("intake", "pending", "plane"):
            report = copy.deepcopy(self.report)
            for sample in report["results"][0]["drain"]["samples"][100:]:
                sample["snapshot"][field] = 64
            self.reject(report)

    def test_any_503_error_drop_or_commit_error_fails(self):
        for location in ("row", "continuous", "burst"):
            for errors in ({"status 503": 1}, {"capacity 503": 1}, {"io": 1}):
                report = copy.deepcopy(self.report)
                target = report["results"][0]
                if location != "row":
                    target = target["drain"][location]
                target["errors"] = errors
                self.reject(report)
        for field in ("dropped", "commit_errors"):
            report = copy.deepcopy(self.report)
            report["results"][0]["drain"]["samples"][30]["snapshot"][field] = 1
            self.reject(report)


if __name__ == "__main__":
    unittest.main()
