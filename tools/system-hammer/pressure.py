#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
"""Require one real gateway to commit requests at the measured response rate."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile

RATE, FLOOR = 80_000, 75_000
LEAD, BURST, RECOVERY = 15, 64, 30
START, STOP = LEAD + 2, LEAD + BURST - 2
END = LEAD + BURST + RECOVERY
FIELDS = ("committed", "staged", "intake", "pending", "pending_bytes", "plane",
          "batches", "committed_requests")
COUNTERS = FIELDS + ("commit_errors", "dropped", "plane_committed", "plane_intake",
                     "plane_queued", "plane_in_flight", "plane_active_drains",
                     "plane_writer_active", "plane_store_active")


def counter(value):
    if type(value) is not int or not 0 <= value < 2**63:
        raise ValueError("counter")
    return value


def seconds(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("seconds")
    return value


def empty(digest, sha):
    return dict(schema="busbar-audit-pressure/1", sha=sha, binary_sha256=digest,
                failures=[], pressure_seconds=STOP - START, required_rps=FLOOR,
                offered_rps=RATE, successes=0, completed_rps=[], committed_delta=0,
                end_watermark=0, final_committed=0, peak_queue=0, recovery_max=0,
                http_503=0, errors=0, dropped=0, commit_errors=0, series=[],
                **{"pass": False})


def verify(report, binary_sha256, source_sha):
    """Recompute the gate independently. Never copy report-controlled text into the receipt."""
    v = empty(binary_sha256, source_sha)

    def check(ok, code):
        if not ok and code not in v["failures"]:
            v["failures"].append(code)

    try:
        binary = report["binary"]
        check(re.fullmatch("[0-9a-f]{64}", binary_sha256) and binary["sha256"] == binary_sha256
              and re.fullmatch("[0-9a-f]{40}", source_sha) and binary["git_sha"] == source_sha,
              "IDENTITY")
        check(seconds(report["wall_seconds"]) >= END, "SHORT_RUN")
        row, = report["results"]
        drain = row["drain"]
        check(row["scenario"] == "llm-openai-hot" and row["case"] == "openai>openai c=64"
              and drain["pressure"] is True and drain["require_plane"] is False
              and counter(drain["burst_concurrency"]) == 256
              and seconds(drain["continuous_rate"]) == 100, "WORKLOAD")
        check(row["status"] == "ok" and row["saturated"] is False
              and drain["saturated"] is False and drain["failures"] == [], "HAMMER")
        done = seconds(drain["burst_done_s"])
        check(LEAD + BURST <= done <= LEAD + BURST + 2, "LATE_BURST")
        # One total per request. The outer error map already combines both streams.
        v["errors"] = sum(counter(n) for n in row["errors"].values())
        v["http_503"] = sum(n for name, n in row["errors"].items() if name.endswith(" 503"))
        total = END * 100 + BURST * RATE
        check(row["errors"] == {} and row["status_samples"] == {}
              and counter(row["ok"]) == counter(row["body_total"]) == total
              and counter(row["body_miss"]) == 0, "REQUESTS")
        for name, length, rate in (("continuous", END, 100), ("burst", BURST, RATE)):
            traffic = drain[name]
            check(traffic["errors"] == {} and traffic["status_samples"] == {}
                  and counter(traffic["body_miss"]) == 0
                  and counter(traffic["body_total"]) == counter(traffic["ok"]) == length * rate,
                  "TRAFFIC")
            arrivals = [counter(x) for x in traffic["windows_rps"]]
            completed = [counter(x) for x in traffic["completed_rps"]]
            check(arrivals == [rate] * length, "ARRIVALS")
            check(len(completed) == length and min(completed) > 0
                  and sum(completed) <= length * rate, "COMPLETIONS")
            if name == "burst" and len(completed) == BURST:
                minute = completed[2:-2]
                v.update(completed_rps=minute, successes=sum(minute))
                check(min(minute) >= FLOOR, "BELOW_75000_RPS")

        samples = drain["samples"]
        if type(samples) is not list or len(samples) > END + 1:
            raise ValueError("samples")
        check(len(samples) == END + 1, "MISSING_SAMPLES")
        queues, acknowledged = [], []
        previous = None
        for t, sample in enumerate(samples):
            elapsed = seconds(sample["elapsed_s"])
            check(t <= elapsed <= t + 0.25, "LATE_SAMPLE")
            snapshot = sample["snapshot"]
            s = {field: counter(snapshot[field]) for field in COUNTERS}
            v["series"].append([t] + [s[k] for k in FIELDS])
            check(snapshot["durable"] is True and s["plane_store_active"] <= s["plane_writer_active"] <= 1,
                  "JOURNAL")
            v["dropped"] = max(v["dropped"], s["dropped"])
            v["commit_errors"] = max(v["commit_errors"], s["commit_errors"])
            check(not s["dropped"] and not s["commit_errors"], "AUDIT_ERRORS")
            # The WAL tip is read before the ledger lock. An intervening
            # acknowledgment can put the later request count ahead of that tip.
            check(max(s["committed_requests"], s["committed"]) <= s["staged"], "IMPOSSIBLE_COUNTERS")
            if previous is not None:
                check(all(s[k] >= previous[k] for k in
                          ("committed", "staged", "committed_requests", "batches", "plane_committed")),
                      "REGRESSION")
            previous = s
            queues.append(s["intake"] + s["pending"] + s["plane"])
            acknowledged.append(s["committed_requests"])
            if not v["end_watermark"] and elapsed >= done:
                v["end_watermark"] = max(s["staged"], s["committed"])
            v["final_committed"] = s["committed"]

        if queues:
            v.update(peak_queue=max(queues), recovery_max=max(queues[-5:]))
        if len(acknowledged) == END + 1:
            v["committed_delta"] = max(0, acknowledged[STOP] - acknowledged[START])
            # The journal also stores stamps and control frames. Only acknowledged
            # successful request units qualify here. No credit for later catch-up.
            for t in range(START, STOP, 5):
                check(acknowledged[t + 5] - acknowledged[t] >= 5 * FLOOR, "WRITER_TOO_SLOW")
            for t in range(0, END, 5):
                check(v["series"][min(t + 5, END)][7] > v["series"][t][7], "NO_BATCHES")
            check(acknowledged[-1] - acknowledged[0] >= BURST * RATE + (LEAD + BURST) * 100,
                  "REQUESTS_NOT_COMMITTED")
            check(v["final_committed"] >= v["end_watermark"] > 0 and v["recovery_max"] <= 32,
                  "NOT_RECOVERED")
    except (KeyError, TypeError, AttributeError, ValueError, IndexError, OverflowError):
        check(False, "INVALID_REPORT")
    v["pass"] = not v["failures"]
    return v


def execute(binary, hammer, work, sha):
    with subprocess.Popen([str(hammer), "--bin", str(binary), "--audit-pressure",
            "--scenario", "llm-openai-hot", "--scenarios", str(Path(__file__).resolve().parent / "scenarios"),
            "--driver-threads", "12", "--mock-threads", "12", "--busbar-sha", sha,
            "--work", str(work / "run"), "--out", str(work / "reports")],
            start_new_session=True) as child:
        try:
            rc = child.wait(timeout=240)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
            raise
    report, = (work / "reports").glob("hammer-*.json")
    if report.stat().st_size > 2**20:
        raise ValueError("oversized report")
    return rc, json.loads(report.read_text())


def main():
    parser = argparse.ArgumentParser()
    for name in ("bin", "hammer", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--sha", required=True)
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.sha):
        parser.error("full source SHA required")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    h = hashlib.sha256()
    with args.bin.open("rb") as handle:
        for block in iter(lambda: handle.read(2**20), b""):
            h.update(block)
    digest = h.hexdigest()
    verdict = empty(digest, args.sha)
    try:
        with tempfile.TemporaryDirectory(dir=out) as directory:
            rc, report = execute(args.bin.resolve(), args.hammer.resolve(), Path(directory), args.sha)
            verdict = verify(report, digest, args.sha)
            if rc:
                verdict["failures"].append("HAMMER_EXIT")
    except subprocess.TimeoutExpired:
        verdict["failures"].append("TIMEOUT")
    except (OSError, ValueError, TypeError, RecursionError):
        verdict["failures"].append("NO_FRESH_REPORT")
    verdict["pass"] = not verdict["failures"]
    (out / "verdict.json").write_text(json.dumps(verdict, allow_nan=False) + "\n")
    print("audit pressure", json.dumps({k: v for k, v in verdict.items() if k != "series"}), flush=True)
    return 0 if verdict["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
