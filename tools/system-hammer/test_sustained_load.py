# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
"""The sustained-load gate must reject a partly green report."""

import copy
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("sustained_load", Path(__file__).with_name("sustained-load.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class SustainedLoad(unittest.TestCase):
    def setUp(self):
        self.report = {
            "long": True, "windows": {"measure_s": 60}, "wall_seconds": 100,
            "binary": {"sha256": "binary", "git_sha": "source"},
            "results": [{
                "scenario": "production-mix", "status": "ok", "saturated": False,
                "ok": 2048, "body_total": 2000, "body_miss": 0, "errors": {},
                "windows_rps": [34] * 60, "background": {"ok": 1200, "errors": {}},
            }],
        }

    def test_complete_run_passes(self):
        self.assertEqual(gate.verify(self.report, "binary", "source"), [])

    def test_no_work_or_short_work_fails(self):
        for changes in ({"results": []}, {"long": False}, {"windows": {"measure_s": 3}}, {"wall_seconds": 5}):
            with self.subTest(changes=changes):
                self.assertTrue(gate.verify(self.report | changes, "binary", "source"))

    def test_partial_success_never_qualifies(self):
        for changes in (
            {"status": "skip"}, {"saturated": True}, {"ok": 100},
            {"body_total": 0}, {"body_miss": 1}, {"errors": {"status 503": 1}},
            {"windows_rps": [34] * 59}, {"windows_rps": [34] * 59 + [0]},
            {"background": None}, {"background": {"ok": 1, "errors": {"status 503": 1}}},
        ):
            with self.subTest(changes=changes):
                report = copy.deepcopy(self.report)
                report["results"][0].update(changes)
                self.assertTrue(gate.verify(report, "binary", "source"))

    def test_wrong_binary_or_source_fails(self):
        self.assertTrue(gate.verify(self.report, "other-binary", "source"))
        self.assertTrue(gate.verify(self.report, "binary", "other-source"))


class DrainEvidence(unittest.TestCase):
    def setUp(self):
        counters = {k: 0 for k in ("committed", "committed_requests", "staged", "intake", "pending", "pending_bytes",
                                  "plane", "dropped", "plane_committed", "batches", "commit_errors",
                                  "plane_intake", "plane_queued", "plane_in_flight",
                                  "plane_active_drains", "plane_writer_active", "plane_store_active")}
        snapshot = counters | {"durable": True}
        self.report = {"binary": {"sha256": "binary", "git_sha": "source"},
                       "wall_seconds": 120, "results": []}
        for name, concurrency, plane, case in [("llm-openai-hot", 128, False, "openai>openai c=64"),
                                                ("plane-mcp", 32, True, "tools/call")]:
            self.report["results"].append({"scenario": name, "case": case, "status": "ok", "saturated": False,
                "drain": {"failures": [], "saturated": False, "continuous_rate": 100, "burst_done_s": 25.1,
                          "burst_concurrency": concurrency, "require_plane": plane,
                          "continuous": {"ok": 5500, "body_total": 5500, "body_miss": 0, "errors": {}, "windows_rps": [100] * 55},
                          "burst": {"ok": 10000, "body_total": 10000, "body_miss": 0, "errors": {}, "windows_rps": [1000] * 10},
                          "samples": [{"elapsed_s": n, "snapshot": snapshot | {
                              "committed": n * 100 + min(max(n - 15, 0), 10) * 1000,
                              "staged": n * 100 + min(max(n - 15, 0), 10) * 1000,
                              "batches": n + 1, "plane_committed": n * 100 if plane else 0,
                          }} for n in range(56)]}})

    def test_full_rust_verdict_and_evidence_are_required(self):
        self.assertEqual(gate.verify_drain(self.report, "binary", "source"), [])
        self.report["results"][0]["drain"]["failures"] = ["watermark not caught"]
        self.assertTrue(gate.verify_drain(self.report, "binary", "source"))

    def test_missing_or_malformed_snapshot_never_qualifies(self):
        for field in ("committed_requests", "staged", "pending", "plane_committed", "commit_errors",
                      "plane_intake", "plane_queued", "plane_in_flight",
                      "plane_active_drains", "plane_writer_active", "plane_store_active"):
            report = copy.deepcopy(self.report)
            del report["results"][0]["drain"]["samples"][30]["snapshot"][field]
            self.assertTrue(gate.verify_drain(report, "binary", "source"))
        report = copy.deepcopy(self.report)
        report["results"][0]["drain"]["samples"][30]["snapshot"]["committed"] = "123"
        self.assertTrue(gate.verify_drain(report, "binary", "source"))
        self.report["results"][0]["drain"]["samples"].pop()
        self.assertTrue(gate.verify_drain(self.report, "binary", "source"))

    def test_plane_stage_types_and_writer_state_are_required(self):
        fields = ("plane_intake", "plane_queued", "plane_in_flight", "plane_active_drains",
                  "plane_writer_active", "plane_store_active")
        for field in fields:
            for bad in (-1, True, "0"):
                with self.subTest(field=field, bad=bad):
                    report = copy.deepcopy(self.report)
                    report["results"][1]["drain"]["samples"][30]["snapshot"][field] = bad
                    self.assertTrue(gate.verify_drain(report, "binary", "source"))
        for values in ({"plane_writer_active": 2}, {"plane_writer_active": 0, "plane_store_active": 1}):
            report = copy.deepcopy(self.report)
            report["results"][1]["drain"]["samples"][30]["snapshot"].update(values)
            self.assertTrue(gate.verify_drain(report, "binary", "source"))

    def test_mcp_tools_call_and_its_plane_evidence_cannot_be_skipped(self):
        self.report["results"][1]["case"] = "tools/list"
        self.assertTrue(gate.verify_drain(self.report, "binary", "source"))
        self.report["results"].pop()
        self.assertTrue(gate.verify_drain(self.report, "binary", "source"))

    def test_green_label_cannot_replace_committed_evidence(self):
        for field in ("committed", "batches", "plane_committed"):
            report = copy.deepcopy(self.report)
            for sample in report["results"][1]["drain"]["samples"]:
                sample["snapshot"][field] = 0
            with self.subTest(field=field):
                self.assertTrue(gate.verify_drain(report, "binary", "source"))

    def test_green_label_cannot_hide_regression_unrecovered_watermark_or_backlog(self):
        for field, second, value in (("committed", 30, 0), ("staged", 26, 1000000),
                                     ("intake", 54, 33), ("pending", 52, 33), ("plane", 51, 33)):
            report = copy.deepcopy(self.report)
            report["results"][0]["drain"]["samples"][second]["snapshot"][field] = value
            with self.subTest(field=field):
                self.assertTrue(gate.verify_drain(report, "binary", "source"))


class IndependentWorkloads(unittest.TestCase):
    def test_failed_missing_or_malformed_mix_still_collects_drain_without_forgiving_failure(self):
        for mode in ("failed", "missing", "malformed", "openai_failed", "openai_missing", "openai_wrong", "mcp_wrong", "healthy"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix="sustained-evidence-") as directory:
                root = Path(directory)
                binary = root / "busbar"
                binary.write_bytes(b"fixture binary")
                digest = hashlib.sha256(binary.read_bytes()).hexdigest()
                out = root / "out"
                calls = []

                def launch(command, **kwargs):
                    calls.append(command)
                    destination = Path(command[command.index("--out") + 1])
                    destination.mkdir(parents=True, exist_ok=True)
                    if "--drain" in command:
                        fixture = DrainEvidence()
                        fixture.setUp()
                        report = fixture.report
                        report["binary"]["sha256"] = digest
                        requested = command[command.index("--scenario") + 1]
                        self.assertEqual(command.count("--scenario"), 1)
                        reported = requested
                        if mode == "openai_wrong" and requested == "llm-openai-hot":
                            reported = "plane-mcp"
                        if mode == "mcp_wrong" and requested == "plane-mcp":
                            reported = "llm-openai-hot"
                        report["results"] = [r for r in report["results"] if r["scenario"] == reported]
                        report["wall_seconds"] = 60
                        if mode != "openai_missing" or requested != "llm-openai-hot":
                            (destination / "hammer-drain.json").write_text(json.dumps(report))
                        code = 3 if mode == "openai_failed" and requested == "llm-openai-hot" else 0
                    else:
                        code = 3 if mode in ("failed", "missing", "malformed") else 0
                        if mode != "missing":
                            fixture = SustainedLoad()
                            fixture.setUp()
                            fixture.report["binary"]["sha256"] = digest
                            text = "{" if mode == "malformed" else json.dumps(fixture.report)
                            (destination / "hammer-mix.json").write_text(text)
                    process = mock.MagicMock()
                    process.__enter__.return_value = process
                    process.wait.return_value = code
                    return process

                argv = ["sustained-load.py", "--bin", str(binary), "--hammer", str(root / "hammer"),
                        "--out", str(out), "--sha", "source"]
                with mock.patch.object(gate.sys, "argv", argv), mock.patch.object(gate.subprocess, "Popen", side_effect=launch), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(gate.main(), 0 if mode == "healthy" else 1)
                self.assertEqual(len(calls), 3)
                self.assertEqual([c[c.index("--scenario") + 1] for c in calls],
                                 ["production-mix", "llm-openai-hot", "plane-mcp"])
                verdict = json.loads((out / "verdict.json").read_text())
                self.assertEqual(verdict["pass"], mode == "healthy")
                self.assertEqual(bool(verdict["failures"]), mode != "healthy")
                expected = ({"plane-mcp"} if mode.startswith("openai_") else
                            {"llm-openai-hot"} if mode == "mcp_wrong" else {"llm-openai-hot", "plane-mcp"})
                self.assertEqual(set(verdict["drain"]), expected)


def load_tests(loader, suite, pattern):
    # The existing MR job invokes this file directly before any gateway build.
    # Exercise the dedicated-host verifier here too, without launching a host.
    module = importlib.util.spec_from_file_location("test_pressure", Path(__file__).with_name("test_pressure.py"))
    tests = importlib.util.module_from_spec(module)
    module.loader.exec_module(tests)
    suite.addTests(loader.loadTestsFromModule(tests))
    return suite


if __name__ == "__main__":
    unittest.main()
