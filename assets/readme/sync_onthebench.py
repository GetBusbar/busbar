#!/usr/bin/env python3
"""Sync assets/readme/data.json, SVG figures, and README.md from onthebench.ai.

Fetches the canonical published benchmark dataset backing
https://onthebench.ai/gateways/data (https://onthebench.ai/data.json), extracts
the certified parity bundle into assets/readme/data.json, and regenerates the
README SVG figures and numeric blocks via assets/readme/generate.py --readme.

Usage:
  python3 assets/readme/sync_onthebench.py                 # sync from live onthebench.ai
  python3 assets/readme/sync_onthebench.py --check         # exit 1 if stale vs live or generated outputs
  python3 assets/readme/sync_onthebench.py --src path.json # read a local data.json snapshot
  python3 assets/readme/sync_onthebench.py --force         # rewrite data.json even if only generated_at moved

Only certified, non-suppressed measurements are accepted. If onthebench.ai
explicitly marks Busbar as awaiting a new engine run (awaiting_engine set and
matrix null), the script fails closed and leaves checked-in files untouched.
"""
import argparse
import copy
import datetime
import ipaddress
import json
import math
import os
import re
import socket
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_SRC = "https://onthebench.ai/data.json"
ALLOWED_SRC_HOSTS = frozenset({"onthebench.ai"})
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DATA_OUT = os.path.join(HERE, "data.json")
REQUIRED_COMPETITORS = ("litellm-python", "litellm-rust", "kong", "bifrost")


def _num(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)) and math.isfinite(v):
        return v
    return None


def _cert(m):
    if isinstance(m, dict) and m.get("certified") is True and m.get("suppressed") is not True:
        return _num(m.get("value"))
    return None


def _iso(s):
    if not s:
        return None
    raw = str(s).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(raw).astimezone(datetime.timezone.utc)
    ms = dt.microsecond // 1000
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"


def _is_busbar(g):
    key = g.get("key") or ""
    repo = g.get("repo") or ""
    return (
        key == "busbar"
        or bool(re.match(r"^busbar(-|$)", key))
        or bool(re.search(r"getbusbar/busbar(\b|$)", repo, re.IGNORECASE))
    )


class _RefuseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect to {newurl!r} refused", headers, fp)


def _checked_url(src):
    """Only https to an allowlisted host on the default port, resolving to public addresses."""
    u = urllib.parse.urlsplit(src)
    host = (u.hostname or "").lower()
    if (u.scheme != "https" or host not in ALLOWED_SRC_HOSTS or u.username or u.password
            or u.port not in (None, 443)):
        raise ValueError(f"refusing source URL {src!r}: only https to {sorted(ALLOWED_SRC_HOSTS)} allowed")
    for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP):
        if not ipaddress.ip_address(info[4][0].split("%", 1)[0]).is_global:
            raise ValueError(f"refusing source URL {src!r}: {host} resolves to non-public {info[4][0]}")
    return urllib.parse.urlunsplit(("https", host, u.path or "/", u.query, ""))


def _checked_path(src):
    """Resolve a local snapshot path; it must be an existing regular .json file."""
    path = os.path.realpath(os.path.expanduser(src))
    if not path.endswith(".json") or not os.path.isfile(path):
        raise ValueError(f"refusing source path {src!r}: not an existing .json file")
    return path


def load_source(src):
    if "://" in src:
        url = _checked_url(src)
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": "busbar-readme-sync/1.0 (+https://github.com/GetBusbar/busbar)",
            },
        )
        opener = urllib.request.build_opener(_RefuseRedirect)
        with opener.open(req, timeout=30) as resp:
            if resp.status != 200:
                raise RuntimeError(f"GET {url} -> HTTP {resp.status}")
            return json.loads(resp.read().decode("utf-8"))
    with open(_checked_path(src), encoding="utf-8") as fh:
        return json.load(fh)


def build_readme_bundle(board):
    gateways = board.get("gateways")
    if not isinstance(gateways, list) or not gateways:
        raise ValueError("data.json has no gateways list")

    bb = next((g for g in gateways if _is_busbar(g)), None)
    if bb is None:
        raise ValueError("data.json has no busbar row")

    if bb.get("awaiting_engine") and bb.get("matrix") is None:
        raise RuntimeError(
            f"upstream busbar benchmark awaits engine {bb['awaiting_engine']}; "
            "refusing to overwrite checked-in snapshot"
        )

    bb_matrix = bb.get("matrix") or {}
    upstreams = bb_matrix.get("upstreams") or {}
    if not upstreams:
        raise ValueError("busbar matrix has no upstreams")

    matrix = {}
    for egress, u in upstreams.items():
        row = {}
        for ingress, cell in (u.get("cells") or {}).items():
            perf = cell.get("perf") or {}
            mem = cell.get("memory") or {}
            row[ingress] = {
                "served": cell.get("served") is True,
                "p50": _cert(perf.get("added_latency_p50_us")),
                "p99": _cert(perf.get("added_latency_p99_us")),
                "idle_rss_mib": _cert(mem.get("idle_rss_mib")),
            }
        matrix[egress] = row

    dc = ((upstreams.get("openai") or {}).get("cells") or {}).get("openai")
    if not dc or dc.get("served") is not True:
        raise ValueError("busbar has no served openai/openai diagonal cell")

    dc_perf = dc.get("perf") or {}
    m = dc.get("memory") or {}
    diagonal = {
        "latency_p50_us": _cert(dc_perf.get("added_latency_p50_us")),
        "latency_p99_us": _cert(dc_perf.get("added_latency_p99_us")),
        "cpu_us_per_request": _cert(dc_perf.get("cpu_us_per_request")),
        "cost_window_conc": _cert(dc_perf.get("cost_window_conc")),
        "frontier": [
            {
                "bound_ms": f.get("bound_ms"),
                "rps": _cert(f.get("rps")),
                "conc": _num(f.get("concurrency")),
                "p99_us": _num(f.get("p99_us")),
            }
            for f in (dc_perf.get("frontier") or [])
        ],
        "rungs": [
            {
                "conc": _num(r.get("conc")),
                "rps": _cert(r.get("rps")),
                "p99_us": _num(r.get("p99_us")),
            }
            for r in (dc_perf.get("rungs") or [])
        ],
        "memory": {
            "idle_rss_mib": _cert(m.get("idle_rss_mib")),
            "steady_state_rss_mib": _cert(m.get("steady_state_rss_mib")),
            "recovered_rss_mib": _cert(m.get("recovered_rss_mib")),
            "peak_rss_mib": _cert(m.get("peak_rss_mib")),
            "growth_rate_mib_per_min": _cert(m.get("growth_rate_mib_per_min")),
            "time_to_plateau_s": _cert(m.get("time_to_plateau_s")),
            "load_s": _num(m.get("load_s")),
            "idle_window_s": _num(m.get("idle_window_s")),
            "recovery_window_s": _num(m.get("recovery_window_s")),
        },
        "rss_series": [
            {"t_s": p.get("t_s"), "rss_mib": p.get("rss_mib")}
            for p in (m.get("rss_series") or [])
        ],
        "idle_rss_series": [
            {"t_s": p.get("t_s"), "rss_mib": p.get("rss_mib")}
            for p in (m.get("idle_rss_series") or [])
        ],
    }

    if diagonal["latency_p50_us"] is None or diagonal["latency_p99_us"] is None:
        raise ValueError("busbar openai/openai diagonal missing certified latency")
    if not diagonal["frontier"] or diagonal["frontier"][-1].get("rps") is None:
        raise ValueError("busbar openai/openai diagonal missing certified frontier")
    if diagonal["memory"]["idle_rss_mib"] is None:
        raise ValueError("busbar openai/openai diagonal missing certified idle_rss_mib")

    coverage = {}
    for g in gateways:
        g_up = (g.get("matrix") or {}).get("upstreams") or {}
        cells = [
            cell
            for u in g_up.values()
            for cell in (u.get("cells") or {}).values()
        ]
        bp = (g.get("best_cell") or {}).get("path")
        bcell = (
            ((g_up.get(bp["egress"]) or {}).get("cells") or {}).get(bp["ingress"])
            if bp
            else None
        )
        bperf = (bcell or {}).get("perf") or {}
        bstream = (bcell or {}).get("stream") or {}
        bmem = (bcell or {}).get("memory") or {}
        bfrontier = bperf.get("frontier") or []

        def _at(bound):
            item = next((f for f in bfrontier if f.get("bound_ms") == bound), None)
            return _cert(item.get("rps")) if item else None

        coverage[g["key"]] = {
            "display": g.get("display"),
            "version": g.get("version"),
            "lang": g.get("lang"),
            "cls": g.get("cls"),
            "served": sum(1 for c in cells if c.get("served") is True),
            "total": len(cells),
            "best_path": (
                {
                    "ingress": bp["ingress"],
                    "egress": bp["egress"],
                    "dialect": bp.get("dialect"),
                }
                if bp
                else None
            ),
            "p50": _cert(bperf.get("added_latency_p50_us")),
            "p99": _cert(bperf.get("added_latency_p99_us")),
            "cpu_us": _cert(bperf.get("cpu_us_per_request")),
            "ttft_p50_us": _cert(bstream.get("added_ttft_p50_us")),
            "ttft_p99_us": _cert(bstream.get("added_ttft_p99_us")),
            "rps_1ms": _at(1),
            "rps_uncapped": _at(None),
            "idle_rss_mib": _cert(bmem.get("idle_rss_mib")),
            "steady_rss_mib": _cert(bmem.get("steady_state_rss_mib")),
            "measured_at": _iso(g.get("measured_at")),
        }

    for req_key in REQUIRED_COMPETITORS:
        row = coverage.get(req_key)
        if not row or row.get("idle_rss_mib") is None or not row.get("version"):
            raise ValueError(f"required competitor {req_key!r} missing certified coverage")

    busbar_measured_at = _iso(bb_matrix.get("measured_at") or bb.get("measured_at"))
    if not busbar_measured_at:
        raise ValueError("busbar row missing measured_at timestamp")

    return {
        "source": {
            "url": "https://onthebench.ai",
            "harness_repo": board.get("repo"),
            "engine_commit": board.get("benchmark_version"),
            "hardware": board.get("hardware"),
            "generated_at": _iso(board.get("generated_at")),
            "busbar_build": bb_matrix.get("build"),
            "busbar_measured_at": busbar_measured_at,
        },
        "matrix": matrix,
        "diagonal": diagonal,
        "coverage": coverage,
        "field": {},
    }


def strip_volatile(bundle):
    """Return a copy omitting source.generated_at so site rebuilds without new
    benchmark measurements do not churn data.json or open no-op MRs."""
    cleaned = copy.deepcopy(bundle)
    if isinstance(cleaned.get("source"), dict):
        cleaned["source"].pop("generated_at", None)
    return cleaned


def serialize_bundle(bundle):
    return json.dumps(bundle, indent=1, ensure_ascii=False) + "\n"


def sync(src=DEFAULT_SRC, data_out=DEFAULT_DATA_OUT, check=False, force=False,
         run_generate=True, readme_path=None, svg_out_dir=None):
    board = load_source(src)
    bundle = build_readme_bundle(board)

    current = None
    if os.path.exists(data_out):
        with open(data_out, encoding="utf-8") as fh:
            current = json.load(fh)

    measured_changed = (
        current is None or strip_volatile(current) != strip_volatile(bundle)
    )

    if check:
        stale = False
        if measured_changed:
            print(
                f"{data_out} is STALE vs {src}; run: python3 assets/readme/sync_onthebench.py",
                file=sys.stderr,
            )
            stale = True
        else:
            print(f"{data_out} is up to date with {src}")

        if run_generate:
            gen_cmd = [sys.executable, os.path.join(HERE, "generate.py"), "--check"]
            if svg_out_dir:
                gen_cmd.append(svg_out_dir)
            rc = subprocess.call(gen_cmd)
            if rc != 0:
                stale = True
        return 1 if stale else 0

    if measured_changed or force:
        with open(data_out, "w", encoding="utf-8") as fh:
            fh.write(serialize_bundle(bundle))
        print(f"wrote {data_out} (busbar={bundle['source']['busbar_build']}, measured={bundle['source']['busbar_measured_at'][:10]})")
    else:
        print(f"{data_out} unchanged (no measured benchmark delta vs {src})")

    if run_generate:
        gen_cmd = [sys.executable, os.path.join(HERE, "generate.py"), "--readme"]
        if svg_out_dir:
            gen_cmd.append(svg_out_dir)
        rc = subprocess.call(gen_cmd)
        if rc != 0:
            return rc

    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--src", default=os.environ.get("ONTHEBENCH_SRC", DEFAULT_SRC),
                    help="onthebench.ai data.json URL or local file path")
    ap.add_argument("--out", default=DEFAULT_DATA_OUT,
                    help="output path for README data.json bundle")
    ap.add_argument("--check", action="store_true",
                    help="exit 1 if data.json, SVGs, or README.md are stale")
    ap.add_argument("--force", action="store_true",
                    help="rewrite data.json even if only generated_at changed")
    ap.add_argument("--no-generate", action="store_true",
                    help="only sync data.json; skip running generate.py")
    args = ap.parse_args(argv)
    try:
        return sync(
            src=args.src,
            data_out=args.out,
            check=args.check,
            force=args.force,
            run_generate=not args.no_generate,
        )
    except Exception as exc:
        print(f"sync_onthebench: ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
