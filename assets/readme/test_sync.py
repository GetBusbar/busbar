#!/usr/bin/env python3
"""Unit tests for assets/readme/sync_onthebench.py and assets/readme/generate.py."""
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import generate  # noqa: E402
import nightly_mr  # noqa: E402
import sync_onthebench  # noqa: E402


def _cert(val, certified=True, suppressed=False):
    return {"value": val, "certified": certified, "suppressed": suppressed}


def _make_board(busbar_ver="1.6.0", bifrost_ver="v2.6.0", bifrost_p99=980,
                generated_at="2026-12-17T08:00:00.000Z", awaiting_engine=None):
    protos = ["openai", "openai-responses", "anthropic", "gemini", "cohere", "bedrock"]
    bb_upstreams = {}
    for eg in protos:
        cells = {}
        for ing in protos:
            p50 = 70 if ing == eg else 95
            p99 = 81 if ing == eg else 108
            cell = {
                "served": True,
                "perf": {
                    "added_latency_p50_us": _cert(p50),
                    "added_latency_p99_us": _cert(p99),
                    "cpu_us_per_request": _cert(62.4),
                    "cost_window_conc": _cert(8),
                    "frontier": [
                        {"bound_ms": 1, "rps": _cert(66100), "concurrency": 64, "p99_us": 920},
                        {"bound_ms": None, "rps": _cert(68420), "concurrency": 512, "p99_us": 5200},
                    ],
                    "rungs": [
                        {"conc": 1, "rps": _cert(7200), "p99_us": 120},
                        {"conc": 8, "rps": _cert(34000), "p99_us": 240},
                        {"conc": 64, "rps": _cert(66100), "p99_us": 920},
                        {"conc": 512, "rps": _cert(68420), "p99_us": 5200},
                    ],
                },
                "stream": {
                    "added_ttft_p50_us": _cert(104),
                    "added_ttft_p99_us": _cert(140),
                },
                "memory": {
                    "idle_rss_mib": _cert(7.25),
                    "steady_state_rss_mib": _cert(20.1),
                    "recovered_rss_mib": _cert(14.8),
                    "peak_rss_mib": _cert(22.0),
                    "growth_rate_mib_per_min": _cert(0.02),
                    "time_to_plateau_s": _cert(15.0),
                    "load_s": 300,
                    "idle_window_s": 60,
                    "recovery_window_s": 60,
                    "idle_rss_series": [{"t_s": 0, "rss_mib": 7.25}, {"t_s": 60, "rss_mib": 7.25}],
                    "rss_series": [{"t_s": 0, "rss_mib": 20.1}, {"t_s": 360, "rss_mib": 14.8}],
                },
            }
            cells[ing] = cell
        bb_upstreams[eg] = {"cells": cells}

    def _comp(key, display, ver, served_n, p50, p99, cpu, rps, ttft, idle, steady):
        cells = {}
        for idx, ing in enumerate(protos):
            served = idx < served_n
            c = {"served": served}
            if ing == "openai":
                c["served"] = True
                c["perf"] = {
                    "added_latency_p50_us": _cert(p50),
                    "added_latency_p99_us": _cert(p99),
                    "cpu_us_per_request": _cert(cpu),
                    "frontier": [{"bound_ms": None, "rps": _cert(rps), "concurrency": 64, "p99_us": p99}],
                }
                c["stream"] = {
                    "added_ttft_p50_us": _cert(ttft) if ttft is not None else {"value": None, "certified": False, "suppressed": False},
                    "added_ttft_p99_us": _cert(ttft) if ttft is not None else {"value": None, "certified": False, "suppressed": False},
                }
                c["memory"] = {
                    "idle_rss_mib": _cert(idle),
                    "steady_state_rss_mib": _cert(steady),
                }
            cells[ing] = c
        up = {"openai": {"cells": cells}}
        for eg in protos[1:]:
            up[eg] = {"cells": {ing: {"served": (eg == "anthropic" and served_n > 6)} for ing in protos}}
        return {
            "key": key,
            "display": display,
            "version": ver,
            "lang": "Go",
            "cls": "AI gateway",
            "measured_at": "2026-12-17T01:00:00.000Z",
            "best_cell": {"path": {"ingress": "openai", "egress": "openai", "dialect": "openai"}},
            "matrix": {"upstreams": up},
        }

    bb_entry = {
        "key": "busbar",
        "display": "Busbar",
        "version": busbar_ver,
        "lang": "Rust",
        "cls": "Control plane",
        "repo": "https://github.com/GetBusbar/busbar",
        "measured_at": "2026-12-17T01:00:00.000Z",
        "best_cell": {"path": {"ingress": "openai", "egress": "openai", "dialect": "openai"}},
        "matrix": None if awaiting_engine else {
            "build": f"getbusbar/busbar:{busbar_ver}@sha256:deadbeef",
            "measured_at": "2026-12-17T01:00:00.000Z",
            "upstreams": bb_upstreams,
        },
    }
    if awaiting_engine:
        bb_entry["awaiting_engine"] = awaiting_engine

    return {
        "repo": "https://github.com/GetBusbar/benchmarking",
        "benchmark_version": "abcdef1234567890",
        "hardware": "AWS m7g.4xlarge (Graviton3, 16 cores / 64 GB).",
        "generated_at": generated_at,
        "gateways": [
            bb_entry,
            _comp("litellm-python", "LiteLLM · Python", "v1.109.0", 26, 8400, 9400, 8500.0, 122, 11000, 580.0, 620.0),
            _comp("litellm-rust", "LiteLLM · Rust", "v1.109.0", 5, 240, 270, 265.0, 10500, None, 13.1, 19.5),
            _comp("kong", "Kong", "3.9.5", 6, 210, 405, 219.0, 22400, 104200, 402.0, 610.0),
            _comp("bifrost", "Bifrost", bifrost_ver, 34, 620, bifrost_p99, 820.0, 4900, 910, 155.0, 990.0),
        ],
    }


class TestReadmeSync(unittest.TestCase):
    def test_checked_in_assets_pass_offline_check(self):
        rc = subprocess.call([sys.executable, os.path.join(HERE, "generate.py"), "--check"])
        self.assertEqual(rc, 0)

    def test_build_bundle_and_update_readme_round_trip(self):
        board = _make_board()
        bundle = sync_onthebench.build_readme_bundle(board)
        self.assertEqual(bundle["source"]["busbar_build"], "getbusbar/busbar:1.6.0@sha256:deadbeef")
        self.assertEqual(bundle["diagonal"]["latency_p99_us"], 81)
        self.assertIn("bifrost", bundle["coverage"])
        self.assertNotIn("portkey", bundle["coverage"])

        with open(os.path.join(REPO, "README.md"), encoding="utf-8") as fh:
            readme_orig = fh.read()
        updated = generate.update_readme_text(readme_orig, data=bundle)
        self.assertIn("Busbar 1.6.0", updated)
        self.assertIn("Bifrost 2.6.0", updated)
        self.assertIn("| **81** | 9,400 | 270 | 405 | 980 |", updated)
        self.assertNotIn("Portkey", updated)
        self.assertNotIn("\u2014", updated)
        self.assertNotIn("\u2013", updated)

    def test_readme_drift_caught_and_repaired(self):
        with tempfile.TemporaryDirectory() as td:
            readme_copy = os.path.join(td, "README.md")
            svg_dir = os.path.join(td, "svgs")
            shutil.copyfile(os.path.join(REPO, "README.md"), readme_copy)
            # First generate SVGs into svg_dir so check passes cleanly
            self.assertEqual(generate.run(out_dir=svg_dir, do_readme=True, check=False, readme_path=readme_copy), 0)
            self.assertEqual(generate.run(out_dir=svg_dir, do_readme=True, check=True, readme_path=readme_copy), 0)
            # Introduce manual drift inside generated block
            with open(readme_copy, encoding="utf-8") as fh:
                orig_text = fh.read()
            import re
            drifted, count = re.subn(r"\| \*\*\d+\*\* \|", "| **999** |", orig_text, count=1)
            self.assertEqual(count, 1, "expected a bold score cell in generated README table")
            with open(readme_copy, "w", encoding="utf-8") as fh:
                fh.write(drifted)
            self.assertEqual(generate.run(out_dir=svg_dir, do_readme=True, check=True, readme_path=readme_copy), 1)
            # Re-run --readme and verify check passes again
            self.assertEqual(generate.run(out_dir=svg_dir, do_readme=True, check=False, readme_path=readme_copy), 0)
            self.assertEqual(generate.run(out_dir=svg_dir, do_readme=True, check=True, readme_path=readme_copy), 0)

    def test_volatile_generated_at_does_not_churn_file(self):
        with tempfile.TemporaryDirectory() as td:
            board1 = _make_board(generated_at="2026-12-17T08:00:00.000Z")
            board2 = _make_board(generated_at="2026-12-18T08:00:00.000Z")
            src1 = os.path.join(td, "b1.json")
            src2 = os.path.join(td, "b2.json")
            out = os.path.join(td, "data.json")
            with open(src1, "w", encoding="utf-8") as fh:
                json.dump(board1, fh)
            with open(src2, "w", encoding="utf-8") as fh:
                json.dump(board2, fh)

            self.assertEqual(sync_onthebench.sync(src=src1, data_out=out, run_generate=False), 0)
            with open(out, encoding="utf-8") as fh:
                before = fh.read()
            self.assertEqual(sync_onthebench.sync(src=src2, data_out=out, run_generate=False), 0)
            with open(out, encoding="utf-8") as fh:
                after = fh.read()
            self.assertEqual(before, after)
            self.assertEqual(sync_onthebench.sync(src=src2, data_out=out, check=True, run_generate=False), 0)

    def test_competitor_delta_triggers_stale_and_updates(self):
        with tempfile.TemporaryDirectory() as td:
            board1 = _make_board(bifrost_p99=980)
            board2 = _make_board(bifrost_p99=915)
            src1 = os.path.join(td, "b1.json")
            src2 = os.path.join(td, "b2.json")
            out = os.path.join(td, "data.json")
            with open(src1, "w", encoding="utf-8") as fh:
                json.dump(board1, fh)
            with open(src2, "w", encoding="utf-8") as fh:
                json.dump(board2, fh)

            self.assertEqual(sync_onthebench.sync(src=src1, data_out=out, run_generate=False), 0)
            self.assertEqual(sync_onthebench.sync(src=src2, data_out=out, check=True, run_generate=False), 1)
            self.assertEqual(sync_onthebench.sync(src=src2, data_out=out, run_generate=False), 0)
            with open(out, encoding="utf-8") as fh:
                updated = json.load(fh)
            self.assertEqual(updated["coverage"]["bifrost"]["p99"], 915)

    def test_awaiting_engine_fails_closed(self):
        board = _make_board(awaiting_engine="abc123")
        with self.assertRaises(RuntimeError):
            sync_onthebench.build_readme_bundle(board)

    def test_uncertified_and_suppressed_values_ignored(self):
        self.assertIsNone(sync_onthebench._cert({"value": 42, "certified": False, "suppressed": False}))
        self.assertIsNone(sync_onthebench._cert({"value": 42, "certified": True, "suppressed": True}))
        self.assertEqual(sync_onthebench._cert({"value": 42, "certified": True, "suppressed": False}), 42)

    def test_nightly_mr_creates_and_arms_mwps(self):
        calls = []

        def fake_req(api, method, path, tok, payload=None):
            calls.append((method, path, payload))
            if method == "GET":
                return []
            if method == "POST":
                return {"iid": 9999, "web_url": "https://example.invalid/mr/9999"}
            return {"iid": 9999}

        res = nightly_mr.ensure_mr_and_mwps(
            api_base="https://example.invalid/api/v4",
            project_id="3",
            source_branch="mr/nightly-readme-benchmarks",
            target_branch="dev",
            title="docs(readme): sync onthebench.ai benchmarks (2026-12-17)",
            desc="body",
            token="tok",
            head_sha="deadbeef" * 5,
            request_fn=fake_req,
            sleep_fn=lambda _: None,
        )
        self.assertEqual(res["action"], "created")
        self.assertEqual(res["iid"], 9999)
        self.assertTrue(res["mwps_armed"])
        self.assertEqual([c[0] for c in calls], ["GET", "POST", "PUT"])
        self.assertTrue(calls[2][2]["merge_when_pipeline_succeeds"])

    def test_nightly_mr_reuses_existing_open_mr(self):
        calls = []

        def fake_req(api, method, path, tok, payload=None):
            calls.append((method, path, payload))
            if method == "GET":
                return [{"iid": 42, "web_url": "https://example.invalid/mr/42"}]
            return {"iid": 42, "web_url": "https://example.invalid/mr/42"}

        res = nightly_mr.ensure_mr_and_mwps(
            api_base="https://example.invalid/api/v4",
            project_id="3",
            source_branch="mr/nightly-readme-benchmarks",
            target_branch="dev",
            title="docs(readme): sync onthebench.ai benchmarks (2026-12-17)",
            desc="body",
            token="tok",
            head_sha="deadbeef" * 5,
            request_fn=fake_req,
            sleep_fn=lambda _: None,
        )
        self.assertEqual(res["action"], "updated")
        self.assertEqual(res["iid"], 42)
        self.assertTrue(res["mwps_armed"])
        self.assertEqual([c[0] for c in calls], ["GET", "PUT", "PUT"])

    def test_read_token_strips_private_token_header(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "tok.h")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("PRIVATE-TOKEN: glpat-example-123\n")
            self.assertEqual(nightly_mr.read_token(token_file=p), "glpat-example-123")


if __name__ == "__main__":
    unittest.main()
