#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
"""Run the real gateway continuously and reject a short, partial or degraded run."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys


def verify(report, binary_sha256, source_sha):
    failures = []

    def require(condition, message):
        if not condition:
            failures.append(message)

    require(report.get("long") is True, "the run did not select long windows")
    require(report.get("windows", {}).get("measure_s", 0) >= 60, "less than 60 seconds of measured load")
    require(report.get("wall_seconds", 0) >= 60, "the run ended before 60 seconds")
    binary = report.get("binary", {})
    require(binary.get("sha256") == binary_sha256, "the report names a different binary")
    require(binary.get("git_sha") == source_sha, "the report names a different source commit")
    rows = report.get("results", [])
    require(len(rows) == 1, "production-mix must produce exactly one case")
    for row in rows:
        require(row.get("scenario") == "production-mix", "the production mix did not run")
        require(row.get("status") == "ok", "case failed or was skipped")
        require(row.get("saturated") is False, "gateway capacity was exhausted")
        require(row.get("ok", 0) >= 1024, "fewer than 1024 successful requests")
        require(row.get("body_total", 0) > 0, "no response bodies were checked")
        require(row.get("body_miss") == 0, "a response body failed its assertion")
        require(not any(row.get("errors", {}).values()), "probe or load requests failed")
        windows = row.get("windows_rps", [])
        require(len(windows) >= 60 and all(n > 0 for n in windows), "load stopped making progress during a measured second")
        background = row.get("background") or {}
        require(background.get("ok", 0) > 0, "background admin requests did not succeed")
        require(not any(background.get("errors", {}).values()), "background admin requests failed")
    return failures


def verify_drain(report, binary_sha256, source_sha, workload=None):
    failures = []
    binary = report.get("binary", {})
    if binary.get("sha256") != binary_sha256 or binary.get("git_sha") != source_sha:
        failures.append("drain report names a different binary or source commit")
    rows = report.get("results", [])
    expected = {"llm-openai-hot": (128, False, "openai>openai c=64"),
                "plane-mcp": (32, True, "tools/call")}
    if workload is not None:
        expected = {workload: expected[workload]}
    if len(rows) != len(expected) or {r.get("scenario") for r in rows} != set(expected):
        failures.append("drain report does not contain exactly the requested workloads")
    if report.get("wall_seconds", 0) < 55 * len(expected):
        failures.append("drain workloads did not run for their full 55-second windows")
    counters = {"committed", "committed_requests", "staged", "intake", "pending", "pending_bytes", "plane",
                "dropped", "plane_committed", "batches", "commit_errors",
                "plane_intake", "plane_queued", "plane_in_flight",
                "plane_active_drains", "plane_writer_active", "plane_store_active"}
    for row in rows:
        name = row.get("scenario")
        if name not in expected:
            continue
        concurrency, plane, case = expected[name]
        drain = row.get("drain") or {}
        if (row.get("status") != "ok" or row.get("saturated") is not False
                or row.get("case") != case or drain.get("failures") != []
                or drain.get("saturated") is not False):
            failures.append(f"{name} did not prove a clean drain verdict")
        if (drain.get("continuous_rate") != 100 or drain.get("burst_concurrency") != concurrency
                or drain.get("require_plane") is not plane):
            failures.append(f"{name} did not run the required continuous/burst workload")
        burst_done = drain.get("burst_done_s")
        if type(burst_done) not in (int, float) or not 25 <= burst_done <= 27:
            failures.append(f"{name} has missing or late burst completion evidence")
        for kind, seconds, minimum in [("continuous", 55, 4950), ("burst", 10, 1000)]:
            traffic = drain.get(kind) or {}
            windows = traffic.get("windows_rps", [])
            if (traffic.get("ok", 0) < minimum or traffic.get("body_total", 0) == 0
                    or traffic.get("body_miss") != 0 or traffic.get("errors") != {}
                    or len(windows) != seconds or any(n <= 0 for n in windows)):
                failures.append(f"{name} has missing or failed {kind} traffic evidence")
        samples = drain.get("samples", [])
        if len(samples) != 56:
            failures.append(f"{name} has missing audit snapshots")
        valid_samples = len(samples) == 56
        for second, sample in enumerate(samples):
            elapsed = sample.get("elapsed_s")
            if type(elapsed) not in (int, float) or not second <= elapsed <= second + 1.5:
                failures.append(f"{name} has missing or late snapshot timing")
                valid_samples = False
            snapshot = sample.get("snapshot", {})
            if (snapshot.get("durable") is not True or not counters.issubset(snapshot)
                    or any(type(snapshot.get(k)) is not int or snapshot[k] < 0 for k in counters)
                    or snapshot.get("dropped") != 0 or snapshot.get("commit_errors") != 0
                    or snapshot["plane_writer_active"] > 1
                    or snapshot["plane_store_active"] > snapshot["plane_writer_active"]):
                failures.append(f"{name} has invalid or failed audit evidence")
                valid_samples = False
                break
        if valid_samples:
            snapshots = [sample["snapshot"] for sample in samples]
            progress = ("committed", "committed_requests", "staged", "batches", "plane_committed")
            if any(b[key] < a[key] for a, b in zip(snapshots, snapshots[1:]) for key in progress):
                failures.append(f"{name} audit progress counters regressed")
            for start in range(0, 55, 5):
                a, b = snapshots[start], snapshots[start + 5]
                if (b["committed"] <= a["committed"] or b["batches"] <= a["batches"]
                        or (plane and b["plane_committed"] <= a["plane_committed"])):
                    failures.append(f"{name} audit evidence did not commit during seconds {start}..{start + 5}")
            if type(burst_done) in (int, float) and 25 <= burst_done <= 27:
                end = next(sample["snapshot"] for sample in samples if sample["elapsed_s"] >= burst_done)
                if snapshots[-1]["committed"] < max(end["staged"], end["committed"]):
                    failures.append(f"{name} journal did not catch up to the end-of-burst watermark")
            # Intake units and plane reservations are not journal frames. Only
            # staged/committed establish a position; these queues must also empty.
            if any(s["intake"] + s["pending"] + s["plane"] > 32 for s in snapshots[-5:]):
                failures.append(f"{name} audit queues did not return near zero during continuing traffic")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--hammer", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--sha", required=True)
    args = parser.parse_args()
    binary, hammer, out = args.bin.resolve(), args.hammer.resolve(), args.out.resolve()
    # A fresh directory prevents an old green report from qualifying this run.
    out.mkdir(parents=True, exist_ok=False)
    work = out / "work"
    digest = hashlib.sha256()
    with binary.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    command = [str(hammer), "--bin", str(binary), "--scenario", "production-mix",
               "--scenarios", str(Path(__file__).resolve().parent / "scenarios"),
               "--long", "--busbar-sha", args.sha, "--out", str(out),
               "--work", str(work), "--keep-work"]
    def execute(command, timeout=600):
        with subprocess.Popen(command, start_new_session=True) as process:
            try:
                code = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                raise
        return code

    failures = []
    drain_progress = {}
    drain_work = out / "drain-work"
    try:
        code = execute(command)
        if code:
            failures.append(f"hammer exited {code}")
        reports = list(out.glob("hammer-*.json"))
        if len(reports) != 1:
            failures.append(f"expected one report, found {len(reports)}")
        else:
            failures.extend(verify(json.loads(reports[0].read_text()), digest.hexdigest(), args.sha))
    except (OSError, ValueError, TypeError, AttributeError, KeyError, StopIteration, subprocess.TimeoutExpired) as error:
        failures.append(f"production-mix evidence failed: {type(error).__name__}")
    # Recovery runs in fresh gateway processes and must remain observable even
    # when production-mix fails. Earlier failures still make the final verdict red.
    try:
        for workload in ("llm-openai-hot", "plane-mcp"):
            try:
                drain_out = out / "drain" / workload
                code = execute([str(hammer), "--bin", str(binary), "--drain",
                    "--scenario", workload,
                    "--scenarios", str(Path(__file__).resolve().parent / "scenarios"),
                    "--busbar-sha", args.sha, "--out", str(drain_out),
                    "--work", str(drain_work / workload), "--keep-work"], timeout=300)
                if code:
                    failures.append(f"{workload} drain workload exited {code}")
                drain_reports = list(drain_out.glob("hammer-*.json"))
                if len(drain_reports) != 1:
                    failures.append(f"{workload} missing drain workload report")
                else:
                    drain_report = json.loads(drain_reports[0].read_text())
                    drain_failures = verify_drain(drain_report, digest.hexdigest(), args.sha, workload)
                    failures.extend(drain_failures)
                    if code == 0 and not drain_failures:
                        for row in drain_report["results"]:
                            drain = row["drain"]
                            samples = drain["samples"]
                            snapshots = [s["snapshot"] for s in samples]
                            queues = [s["intake"] + s["pending"] + s["plane"] for s in snapshots]
                            end = next(s["snapshot"] for s in samples if s["elapsed_s"] >= max(25, drain["burst_done_s"]))
                            summary = {"continuous_accepted": drain["continuous"]["ok"],
                                       "burst_accepted": drain["burst"]["ok"],
                                       "committed_start": snapshots[0]["committed"],
                                       "end_burst_watermark": max(end["staged"], end["committed"]),
                                       "committed_end": snapshots[-1]["committed"],
                                       "plane_committed_start": snapshots[0]["plane_committed"],
                                       "plane_committed_end": snapshots[-1]["plane_committed"],
                                       "queued_peak": max(queues), "queued_recovery_tail_max": max(queues[-5:])}
                            drain_progress[row["scenario"]] = summary
                            print(f"drain {row['scenario']}: {json.dumps(summary, sort_keys=True)}")
            except (OSError, ValueError, TypeError, AttributeError, KeyError, StopIteration, subprocess.TimeoutExpired) as error:
                failures.append(f"{workload} drain evidence failed: {type(error).__name__}")
    finally:
        # Keep diagnostic logs, not temporary credentials/configuration files.
        for directory in [work, drain_work]:
            for log in directory.rglob("*.log"):
                destination = out / "gateway-logs" / directory.name / log.relative_to(directory)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(log, destination)
            shutil.rmtree(directory, ignore_errors=True)
    (out / "verdict.json").write_text(json.dumps({"pass": not failures, "failures": failures, "drain": drain_progress}, indent=2) + "\n")
    for failure in failures:
        print(f"sustained-load: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
