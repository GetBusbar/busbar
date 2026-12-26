#!/usr/bin/env python3
"""Generate the README figures as committed SVG, and the README's own numbers.

  python3 assets/readme/generate.py                 # redraw the SVGs
  python3 assets/readme/generate.py --readme        # ...and rewrite README.md's numeric blocks
  python3 assets/readme/generate.py --check         # exit 1 if either is stale

Every number is read from data.json, refreshed from https://onthebench.ai/data.json
by assets/readme/sync_onthebench.py (or from the website's metrics/onthebench.mjs):

  python3 assets/readme/sync_onthebench.py
  python3 assets/readme/generate.py --readme

so one re-measure moves the figures and this README together. Image and install
sizes are a different instrument and come from install.json (install-sizes.py).

The README's figures AND its tables are generated. A figure regenerated beside a
hand-typed table is a table that goes stale on the next re-measure, which is how
docs/protocols.md came to be stamped "last verified against 1.2.0" on a 1.6.0
tree. Nothing here is typed by hand except labels and prose.

No em dashes anywhere in the output (a build gate rejects them).
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
with open(os.path.join(HERE, "data.json"), encoding="utf-8") as _fh:
    D = json.load(_fh)
with open(os.path.join(HERE, "install.json"), encoding="utf-8") as _fh:
    INSTALL = json.load(_fh)
ARGS = [a for a in sys.argv[1:] if not a.startswith("-")]
FLAGS = {a for a in sys.argv[1:] if a.startswith("-")}
DO_README = "--readme" in FLAGS or "--check" in FLAGS
CHECK = "--check" in FLAGS
OUT = ARGS[0] if ARGS else HERE
os.makedirs(OUT, exist_ok=True)

THEMES = {
    "light": dict(
        bg="#ffffff", panel="#f6f8fa", grid="#d0d7de", line="#d0d7de",
        text="#1f2328", dim="#59636e", faint="#818b98",
        accent="#1a7f37", accent_soft="#dafbe1", accent_line="#2da44e",
        neutral="#8c959f", neutral_soft="#eaeef2", warn="#9a6700",
    ),
    "dark": dict(
        bg="#0d1117", panel="#161b22", grid="#30363d", line="#30363d",
        text="#e6edf3", dim="#9198a1", faint="#6e7681",
        accent="#3fb950", accent_soft="#132d1d", accent_line="#2ea043",
        neutral="#7d8590", neutral_soft="#1c2128", warn="#d29922",
    ),
}

FONT = ("ui-sans-serif,-apple-system,BlinkMacSystemFont,'Segoe UI',"
        "Helvetica,Arial,sans-serif")
MONO = "ui-monospace,SFMono-Regular,'SF Mono',Menlo,Consolas,monospace"

# One size scale for every figure. Everything below used to be a one-off
# (9.5, 10, 10.5, 11, 11.5, 12.5, 13, 15, 15.5, 19, 21, 26, 30, 38...); now
# every txt() call picks one of these six, and nothing renders below 12px.
SZ = dict(
    TITLE=22,    # figure title
    HEAD=16,     # panel/section headings inside a figure
    LABEL=14,    # axis labels, legends, row/column headers, callouts, body text
    VALUE=15,    # mono numeric values: cell readings, bar values, stat cards
    STAT=28,     # hero callout numbers (tile big numbers, headline percentages)
    CAPTION=12,  # ticks, units, fine print, provenance stamps
)


def esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def txt(x, y, s, size=12, fill="text", anchor="start", weight="400",
        mono=False, opacity=None, t=None):
    op = f' opacity="{opacity}"' if opacity is not None else ""
    fam = MONO if mono else FONT
    return (f'<text x="{x:.1f}" y="{y:.1f}" font-family="{fam}" font-size="{size}" '
            f'font-weight="{weight}" fill="{t[fill] if fill in t else fill}" '
            f'text-anchor="{anchor}"{op}>{esc(s)}</text>')


def rect(x, y, w, h, fill, t, rx=6, stroke=None, sw=1, opacity=None):
    st = f' stroke="{t.get(stroke, stroke)}" stroke-width="{sw}"' if stroke else ""
    op = f' opacity="{opacity}"' if opacity is not None else ""
    return (f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" '
            f'rx="{rx}" fill="{t.get(fill, fill)}"{st}{op}/>')


def frame(w, h, t, title, sub):
    """Common chrome: background, title, provenance line."""
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
         f'viewBox="0 0 {w} {h}" role="img" aria-label="{esc(title)}">',
         f'<rect width="{w}" height="{h}" rx="10" fill="{t["bg"]}"/>']
    if title:
        s.append(txt(28, 42, title, SZ["TITLE"], "text", weight="650", t=t))
    if sub:
        s.append(txt(28, 66, sub, SZ["LABEL"], "dim", t=t))
    return s


SRC = D["source"]
# Derived, not typed: the build and the day both come off the run's own stamp, so a
# re-measure restamps every figure that carries this line.
_BUILD = SRC["busbar_build"].split("@", 1)[0].rsplit(":", 1)[-1]
_DAY = SRC["busbar_measured_at"][:10]
STAMP = (f"Busbar {_BUILD} on AWS m7g.4xlarge (Graviton3), 4-core pin, measured "
         f"{_DAY}, published at onthebench.ai")


# ---------------------------------------------------------------- figure 1
def fig_matrix(t):
    order = ["openai", "openai-responses", "anthropic", "gemini", "cohere", "bedrock"]
    label = {"openai": "OpenAI", "openai-responses": "Responses",
             "anthropic": "Anthropic", "gemini": "Gemini",
             "cohere": "Cohere", "bedrock": "Bedrock"}
    W, H = 900, 512
    cw, ch, gap = 104, 44, 8
    x0, y0 = 196, 118
    s = frame(W, H, t, "One endpoint, every protocol, both directions",
              "Added latency p99 in microseconds, per ingress and upstream pair. "
              "Lower is better. 36 of 36 pairs served.")

    s.append(txt(x0 - 12, y0 - 34, "UPSTREAM", SZ["CAPTION"], "faint", anchor="end",
                 weight="700", t=t))
    for j, eg in enumerate(order):
        cx = x0 + j * (cw + gap) + cw / 2
        s.append(txt(cx, y0 - 34, label[eg], SZ["LABEL"], "dim", anchor="middle",
                     weight="600", t=t))
    s.append(f'<g transform="translate(38,{y0 + 3 * (ch + gap)}) rotate(-90)">'
             + txt(0, 0, "INGRESS", SZ["CAPTION"], "faint", anchor="middle",
                   weight="700", t=t)
             + "</g>")

    for i, ing in enumerate(order):
        cy = y0 + i * (ch + gap)
        s.append(txt(x0 - 16, cy + ch / 2 + 4, label[ing], SZ["LABEL"], "dim",
                     anchor="end", weight="600", t=t))
        for j, eg in enumerate(order):
            c = D["matrix"][ing][eg]
            cx = x0 + j * (cw + gap)
            same = ing == eg
            if same:
                s.append(rect(cx, cy, cw, ch, "accent", t, rx=7))
                s.append(txt(cx + cw / 2, cy + 20, f'{c["p99"]} µs', SZ["VALUE"],
                             t["bg"], anchor="middle", weight="700", mono=True, t=t))
                s.append(txt(cx + cw / 2, cy + 34, "your bytes", SZ["CAPTION"],
                             t["bg"], anchor="middle", weight="600", opacity="0.85",
                             t=t))
            else:
                s.append(rect(cx, cy, cw, ch, "accent_soft", t, rx=7,
                              stroke="accent_line", sw=1))
                s.append(txt(cx + cw / 2, cy + 27, f'{c["p99"]} µs', SZ["VALUE"],
                             "accent", anchor="middle", weight="600", mono=True, t=t))

    ly = y0 + 6 * (ch + gap) + 12
    s.append(rect(28, ly, 16, 16, "accent", t, rx=4))
    s.append(txt(52, ly + 12.5, "Same protocol: your original bytes, forwarded, "
                 "not re-serialized", SZ["LABEL"], "dim", t=t))
    s.append(rect(28, ly + 26, 16, 16, "accent_soft", t, rx=4,
                  stroke="accent_line"))
    s.append(txt(52, ly + 38.5, "Cross protocol: every modelled field arrives in "
                 "the target's native shape", SZ["LABEL"], "dim", t=t))
    s.append(txt(28, H - 18, STAMP, SZ["CAPTION"], "faint", t=t))
    s.append("</svg>")
    return "\n".join(s)


# ---------------------------------------------------------------- figure 2
def fig_perf(t):
    W, H = 900, 400
    dg = D["diagonal"]
    rungs = [r for r in dg["rungs"] if r["rps"]]
    s = frame(W, H, t, "Fast, and it stays fast under load",
              "Same protocol OpenAI cell. Added latency is the gateway leg minus the "
              "same call taken straight to the mock.")

    # three stat tiles
    tiles = [
        (f'{dg["latency_p50_us"]} µs', "added latency p50",
         f'p99 {dg["latency_p99_us"]} µs'),
        (f'{dg["cpu_us_per_request"]:.1f} µs', "gateway CPU per request",
         f'measured at c={dg["cost_window_conc"]}'),
        (f'{dg["frontier"][-1]["rps"]:,}', "requests/sec sustained",
         f'at c={dg["frontier"][-1]["conc"]}, zero failures'),
    ]
    tw, tx, ty = 268, 28, 86
    for k, (big, lab, sub) in enumerate(tiles):
        x = tx + k * (tw + 12)
        s.append(rect(x, ty, tw, 84, "panel", t, rx=8, stroke="grid"))
        s.append(txt(x + 16, ty + 38, big, SZ["STAT"], "accent", weight="700",
                     mono=True, t=t))
        s.append(txt(x + 16, ty + 58, lab, SZ["LABEL"], "text", weight="600", t=t))
        s.append(txt(x + 16, ty + 74, sub, SZ["CAPTION"], "dim", t=t))

    # throughput vs concurrency curve
    px, py, pw, ph = 28, 210, 844, 140
    s.append(rect(px, py, pw, ph, "panel", t, rx=8, stroke="grid"))
    import math
    xs = [math.log2(r["conc"]) for r in rungs]
    ys = [r["rps"] for r in rungs]
    xmin, xmax = min(xs), max(xs)
    ymax = max(ys) * 1.18
    gx = px + 60
    gw = pw - 250
    gy = py + 30
    gh = ph - 60

    def X(v):
        return gx + (v - xmin) / (xmax - xmin) * gw

    def Y(v):
        return gy + gh - (v / ymax) * gh

    for frac in (0, 0.5, 1.0):
        v = ymax * frac
        s.append(f'<line x1="{gx}" y1="{Y(v):.1f}" x2="{gx + gw}" y2="{Y(v):.1f}" '
                 f'stroke="{t["grid"]}" stroke-width="1" opacity="0.7"/>')
        s.append(txt(gx - 10, Y(v) + 4, f"{int(v / 1000)}k", SZ["CAPTION"], "faint",
                     anchor="end", mono=True, t=t))
    pts = " ".join(f"{X(x):.1f},{Y(y):.1f}" for x, y in zip(xs, ys))
    s.append(f'<polyline points="{pts}" fill="none" stroke="{t["accent"]}" '
             f'stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/>')
    for x, y, r in zip(xs, ys, rungs):
        s.append(f'<circle cx="{X(x):.1f}" cy="{Y(y):.1f}" r="3" '
                 f'fill="{t["accent"]}"/>')
    peak = max(rungs, key=lambda r: r["rps"])
    pxx, pyy = X(math.log2(peak["conc"])), Y(peak["rps"])
    s.append(f'<circle cx="{pxx:.1f}" cy="{pyy:.1f}" r="5.5" fill="{t["bg"]}" '
             f'stroke="{t["accent"]}" stroke-width="2.5"/>')
    s.append(txt(pxx + 12, pyy - 6, f'{dg["frontier"][-1]["rps"]:,} req/s',
                 SZ["LABEL"], "text", weight="700", mono=True, t=t))
    # Nudged further below the marker than the pre-scale offset (+9) so the
    # larger caption clears the nearly-flat line just right of the peak.
    s.append(txt(pxx + 12, pyy + 22, "peak, no failures", SZ["CAPTION"], "dim", t=t))
    for r in rungs:
        if r["conc"] in (1, 8, 64, 512, 4096):
            s.append(txt(X(math.log2(r["conc"])), gy + gh + 18, f'c={r["conc"]}',
                         SZ["CAPTION"], "faint", anchor="middle", mono=True, t=t))
    s.append(txt(gx, py + 20, "REQUESTS/SEC BY CONCURRENCY", SZ["CAPTION"], "faint",
                 weight="700", t=t))
    f1 = next(f for f in dg["frontier"] if f["bound_ms"] == 1)
    pct = 100.0 * f1["rps"] / dg["frontier"][-1]["rps"]
    cx = gx + gw + 26
    s.append(txt(cx, gy + 34, f'{pct:.0f}%', SZ["STAT"], "accent", weight="700",
                 mono=True, t=t))
    s.append(txt(cx, gy + 54, "of that rate is still held", SZ["CAPTION"], "text",
                 weight="600", t=t))
    s.append(txt(cx, gy + 68, f'inside a 1 ms p99 budget', SZ["CAPTION"], "dim", t=t))
    s.append(txt(cx, gy + 82, f'({f1["rps"]:,} req/s at c={f1["conc"]})',
                 SZ["CAPTION"], "dim", mono=True, t=t))
    s.append(txt(28, H - 16, STAMP, SZ["CAPTION"], "faint", t=t))
    s.append("</svg>")
    return "\n".join(s)


# ---------------------------------------------------------------- figure 3
def fig_memory(t):
    W, H = 900, 340
    dg = D["diagonal"]
    m = dg["memory"]
    idle = [dict(t_s=p["t_s"], rss_mib=p["rss_mib"]) for p in dg["idle_rss_series"]]
    ser = idle + [dict(t_s=p["t_s"] + 60, rss_mib=p["rss_mib"])
                  for p in dg["rss_series"]]
    s = frame(W, H, t, "Flat memory, and it gives it back",
              "Resident set size: 60 s idle at rest, then 300 s of load at c=32, "
              "then the load is removed.")

    px, py, pw, ph = 28, 92, 596, 194
    s.append(rect(px, py, pw, ph, "panel", t, rx=8, stroke="grid"))
    gx, gy, gw, gh = px + 52, py + 20, pw - 76, ph - 52
    tmax = max(p["t_s"] for p in ser)
    rmax = max(p["rss_mib"] for p in ser) * 1.25

    def X(v):
        return gx + v / tmax * gw

    def Y(v):
        return gy + gh - v / rmax * gh

    for v in (0, 10, 20):
        s.append(f'<line x1="{gx}" y1="{Y(v):.1f}" x2="{gx + gw}" y2="{Y(v):.1f}" '
                 f'stroke="{t["grid"]}" stroke-width="1" opacity="0.7"/>')
        s.append(txt(gx - 8, Y(v) + 4, f"{v}", SZ["CAPTION"], "faint", anchor="end",
                     mono=True, t=t))
    s.append(txt(gx - 8, Y(20) - 12, "MiB", SZ["CAPTION"], "faint", anchor="end", t=t))
    # load window shading
    idle_w = m.get("idle_window_s") or 60
    rec_w = m.get("recovery_window_s") or 30
    load_s = m.get("load_s") or max(60, int(tmax - idle_w - rec_w))
    ls, le = idle_w, idle_w + load_s
    s.append(f'<rect x="{X(ls):.1f}" y="{gy:.1f}" width="{X(le) - X(ls):.1f}" '
             f'height="{gh:.1f}" fill="{t["accent"]}" opacity="0.07"/>')
    s.append(txt((X(ls) + X(le)) / 2, gy + 12, "LOAD, c=32", SZ["CAPTION"], "faint",
                 anchor="middle", weight="700", t=t))
    pts = " ".join(f'{X(p["t_s"]):.1f},{Y(p["rss_mib"]):.1f}' for p in ser)
    s.append(f'<polyline points="{pts}" fill="none" stroke="{t["accent"]}" '
             f'stroke-width="2" stroke-linejoin="round"/>')
    step = max(60, int(round(tmax / 4 / 30) * 30))
    ticks = list(range(0, int(tmax) + 1, step))
    if ticks[-1] != int(tmax):
        ticks.append(int(tmax))
    for tt in ticks:
        s.append(txt(X(min(tt, tmax)), gy + gh + 18, f"{tt}s", SZ["CAPTION"], "faint",
                     anchor="middle", mono=True, t=t))

    stats = [
        (f'{m["idle_rss_mib"]:.1f} MiB', "idle, at rest"),
        (f'{m["steady_state_rss_mib"]:.1f} MiB', "steady state under load"),
        (f'{m["growth_rate_mib_per_min"]:+.2f} MiB/min', "growth over the load window"),
        (f'{m["recovered_rss_mib"]:.1f} MiB', "once the load stopped"),
    ]
    sx, sy = 648, 92
    for k, (big, lab) in enumerate(stats):
        y = sy + k * 50
        s.append(rect(sx, y, 224, 44, "panel", t, rx=8, stroke="grid"))
        s.append(txt(sx + 14, y + 22, big, SZ["VALUE"], "accent", weight="700",
                     mono=True, t=t))
        s.append(txt(sx + 14, y + 36, lab, SZ["CAPTION"], "dim", t=t))
    s.append(txt(28, H - 16, STAMP, SZ["CAPTION"], "faint", t=t))
    s.append("</svg>")
    return "\n".join(s)


# ---------------------------------------------------------------- figure 4
def fig_field(t):
    W, H = 1040, 604
    cov = D["coverage"]
    field_day = D["source"]["busbar_measured_at"][:10]
    bb_key = next(k for k in cov if k == "busbar" or k.startswith("busbar-"))
    keys = [bb_key, "litellm-python", "litellm-rust", "kong", "bifrost"]
    name = {
        bb_key: f"Busbar {_BUILD}",
        "litellm-python": f"LiteLLM Python {cov['litellm-python']['version'].lstrip('v')}",
        "litellm-rust": f"LiteLLM Rust {cov['litellm-rust']['version'].lstrip('v')}",
        "kong": f"Kong {cov['kong']['version'].lstrip('v')}",
        "bifrost": f"Bifrost {cov['bifrost']['version'].lstrip('v')}",
    }
    s = frame(W, H, t, "Why not LiteLLM, Kong or Bifrost",
              "Same box, same harness, same day, every gateway. Open source harness, "
              "per cell verdicts and reasons published at onthebench.ai.")

    def panel(x, y, w, h, title, sub):
        s.append(rect(x, y, w, h, "panel", t, rx=8, stroke="grid"))
        s.append(txt(x + 20, y + 30, title, SZ["HEAD"], "text", weight="700", t=t))
        s.append(txt(x + 20, y + 50, sub, SZ["CAPTION"], "dim", t=t))

    def bars(x, y, w, rows, fmt, logscale=False, lower_better=True, pitch=38):
        """One labelled bar per row. `pitch` is the row height; label and value
        both use the shared LABEL/VALUE sizes regardless of panel, so only the
        row spacing (not the type) differs between the five-row coverage panels
        and the two-row install panel below, which carries longer labels."""
        import math
        vals = [v for _, v in rows]
        if logscale:
            lo = min(vals) * 0.8
            span = math.log10(max(vals) / lo)
            frac = [math.log10(v / lo) / span for _, v in rows]
        else:
            mx = max(vals)
            frac = [v / mx for _, v in rows]
        for i, ((lab, v), f) in enumerate(zip(rows, frac)):
            yy = y + i * pitch
            good = i == 0
            s.append(txt(x, yy + 10, lab, SZ["LABEL"], "text" if good else "dim",
                         weight="700" if good else "500", t=t))
            bw = max(0.035 * w, f * w)
            s.append(rect(x, yy + 18, w, 11, "neutral_soft", t, rx=5.5))
            s.append(rect(x, yy + 18, bw, 11, "accent" if good else "neutral", t,
                          rx=5.5))
            s.append(txt(x + w + 12, yy + 27.5, fmt(v), SZ["VALUE"],
                         "accent" if good else "dim", weight="700" if good else "600",
                         mono=True, t=t))

    # Panels A and B: five rows each. Bars start 56px below the panel top so the first
    # row's label clears the subtitle instead of sitting on its baseline.
    # panel A: protocol coverage
    panel(28, 96, 492, 282, "Wire protocol pairs actually served",
          "Of 36 ingress and upstream combinations. Not a provider count")
    bars(48, 166, 316,
         [(name[k], cov[k]["served"]) for k in keys],
         lambda v: f"{v}/36")

    # panel B: idle memory
    panel(540, 96, 472, 282, "Idle resident memory",
          "At rest, before any request. Log scale, lower is better")
    bars(560, 166, 286,
         [(name[k], cov[k]["idle_rss_mib"]) for k in keys],
         lambda v: (f"{v:,.1f} MiB" if v < 10 else f"{v:,.0f} MiB"), logscale=True)

    # panel C: image + install size. Two rows, but the labels are full image references,
    # so they get a taller pitch than the five-row panels above (same type sizes).
    img = INSTALL["images"]
    bb_mib, ll_mib = img["busbar"]["compressed_mib"], img["litellm"]["compressed_mib"]
    panel(28, 398, 984, 168, "What you actually install",
          "Compressed container layers, read from the registry. Lower is better")
    rows = [(f"Busbar, {img['busbar']['image']}, {img['busbar']['platform']}", bb_mib),
            (f"LiteLLM, {img['litellm']['image']}, {img['litellm']['platform']}", ll_mib)]
    bars(48, 468, 604, rows, lambda v: f"{v:,.2f} MiB", pitch=48)
    s.append(txt(838, 500, f"{ll_mib / bb_mib:.0f}x", SZ["STAT"], "accent",
                 weight="700", mono=True, t=t))
    s.append(txt(838, 522, "smaller to pull", SZ["CAPTION"], "dim", t=t))
    s.append(txt(28, H - 20,
                 f"Coverage and memory: onthebench.ai field run, {field_day}, AWS "
                 "m7g.4xlarge (Graviton3), 4-core pin. Image sizes: registry "
                 f"manifests read {INSTALL['hand_measured']['measured_at']}.",
                 SZ["CAPTION"], "faint", t=t))
    s.append("</svg>")
    return "\n".join(s)


FIGS = {"matrix": fig_matrix, "perf": fig_perf, "memory": fig_memory,
        "field": fig_field}

NUMBERS_START = "<!-- onthebench:numbers:start -->"
NUMBERS_END = "<!-- onthebench:numbers:end -->"
FIELD_START = "<!-- onthebench:field:start -->"
FIELD_END = "<!-- onthebench:field:end -->"


def _fmt_int(v):
    return "n/a" if v is None else f"{int(round(v)):,}"


def _fmt_mib(v):
    if v is None:
        return "n/a"
    return f"{v:,.1f} MiB" if v < 100 else f"{v:,.0f} MiB"


def _fmt_ttft_prose(us):
    if us is None:
        return "n/a"
    if us >= 1000:
        return f"{round(us / 1000):,} ms"
    return f"{int(round(us)):,} µs"


def render_numbers_block(data=None):
    d = D if data is None else data
    src = d["source"]
    build = src["busbar_build"].split("@", 1)[0].rsplit(":", 1)[-1]
    day = src["busbar_measured_at"][:10]
    dg = d["diagonal"]
    m = dg["memory"]
    idles = [
        c["idle_rss_mib"]
        for row in d["matrix"].values()
        for c in row.values()
        if c.get("served") and c.get("idle_rss_mib") is not None
    ]
    lo, hi = min(idles), max(idles)
    perf_alt = (
        f'{dg["latency_p50_us"]} microseconds added latency p50, '
        f'{dg["cpu_us_per_request"]:.1f} microseconds of gateway CPU per request, '
        f'{dg["frontier"][-1]["rps"]:,} requests per second sustained with zero failures.'
    )
    mem_alt = (
        f'Resident set size flat at {m["idle_rss_mib"]:.1f} MiB idle, '
        f'{m["steady_state_rss_mib"]:.1f} MiB steady state under sustained load, '
        f'returning to {m["recovered_rss_mib"]:.1f} MiB when the load stops.'
    )
    if build.startswith("1.5."):
        caption = (
            f"*Published baseline: Busbar {build}, AWS m7g.4xlarge (Graviton3), 4-core pin, "
            f"measured {day} (same-protocol OpenAI cell; across all {len(idles)} cells idle "
            f"stayed between {lo:.2f} and {hi:.2f} MiB). Updated Busbar 1.6.0 benchmark "
            "numbers will replace this baseline once the 1.6.0 release run publishes. "
            "Live benchmark series and methodology: "
            "[getbusbar.com/performance](https://getbusbar.com/performance/).*"
        )
    else:
        caption = (
            f"*Busbar {build}, AWS m7g.4xlarge (Graviton3), 4-core pin, measured {day}. "
            f"Same-protocol OpenAI cell. Across all {len(idles)} cells idle stayed between "
            f"{lo:.2f} and {hi:.2f} MiB. Live benchmark series and methodology: "
            "[getbusbar.com/performance](https://getbusbar.com/performance/).*"
        )
    block = "\n".join([
        NUMBERS_START,
        "<picture>",
        '  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/perf-dark.svg">',
        f'  <img src="assets/readme/perf-light.svg" alt="{perf_alt}">',
        "</picture>",
        "",
        "<picture>",
        '  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/memory-dark.svg">',
        f'  <img src="assets/readme/memory-light.svg" alt="{mem_alt}">',
        "</picture>",
        "",
        caption,
        NUMBERS_END,
    ])
    if "\u2014" in block or "\u2013" in block:
        raise ValueError("dash in numbers block")
    return block


def render_field_block(data=None, install=None):
    d = D if data is None else data
    inst = INSTALL if install is None else install
    src = d["source"]
    build = src["busbar_build"].split("@", 1)[0].rsplit(":", 1)[-1]
    is_baseline_15 = build.startswith("1.5.")
    day = src["busbar_measured_at"][:10]
    cov = d["coverage"]
    dg = d["diagonal"]
    bb_key = next(k for k in cov if k == "busbar" or k.startswith("busbar-"))
    keys = [bb_key, "litellm-python", "litellm-rust", "kong", "bifrost"]
    ver = lambda k: cov[k]["version"].lstrip("v")
    total_cells = cov[bb_key]["total"]
    cost_conc = dg["cost_window_conc"]

    def row(label, fn):
        cells = []
        for i, k in enumerate(keys):
            val = fn(cov[k])
            cells.append(f"**{val}**" if i == 0 else val)
        return f"| {label} | " + " | ".join(cells) + " |"

    img = inst["images"]
    hm = inst["hand_measured"]
    bb_img = img["busbar"]
    ll_img = img["litellm"]
    ll_ref = ll_img["image"] if ll_img["image"].startswith("ghcr.io/") else f"ghcr.io/{ll_img['image']}"
    lr = cov["litellm-rust"]
    kg = cov["kong"]
    bf = cov["bifrost"]
    bb = cov[bb_key]

    bb_col_head = f"Busbar *({build} baseline)*" if is_baseline_15 else f"Busbar {build}"
    baseline_note = (
        " (1.6.0 release measurements will refresh the Busbar column upon publication)"
        if is_baseline_15
        else ""
    )
    bf_p99_ratio = (
        f" and ~{round(bf['p99'] / bb['p99'])}x higher p99 added latency "
        f"(`{_fmt_int(bf['p99'])} µs` vs `{_fmt_int(bb['p99'])} µs`)"
        if bf.get("p99") and bb.get("p99") and bf["p99"] > bb["p99"]
        else ""
    )

    block = "\n".join([
        FIELD_START,
        "## Why not LiteLLM, Kong or Bifrost",
        "",
        "Most gateways ask you to pick between protocol breadth, raw overhead, and "
        "operational simplicity. Python gateways add hundreds of megabytes of "
        "dependencies and millisecond latency; general API gateways bolt LLM plugins "
        "onto proxies that were never designed for streaming model protocols or "
        "tool-contract governance; narrower proxies cover only a handful of wire "
        f"pairs. Busbar puts all {total_cells} native model protocol pairs, five "
        "governed execution planes, and fault-attributed failover inside one Rust "
        "binary with sub-100 µs p99 overhead.",
        "",
        "<picture>",
        '  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/field-dark.svg">',
        '  <img src="assets/readme/field-light.svg" alt="Wire protocol pairs served, idle resident memory and container image size, comparing Busbar with LiteLLM, Kong and Bifrost.">',
        "</picture>",
        "",
        f"| | {bb_col_head} | LiteLLM&nbsp;Py {ver('litellm-python')} | "
        f"LiteLLM&nbsp;Rust {ver('litellm-rust')} | Kong {ver('kong')} | Bifrost {ver('bifrost')} |",
        "|---|---|---|---|---|---|",
        row(f"Wire protocol pairs served, of {total_cells}", lambda c: str(c["served"])),
        row("Added latency p99, µs", lambda c: _fmt_int(c["p99"])),
        row(f"CPU per request at c={cost_conc}, µs", lambda c: _fmt_int(c["cpu_us"])),
        row("Requests/sec, zero failures", lambda c: _fmt_int(c["rps_uncapped"])),
        row("Time to first token p50, µs", lambda c: _fmt_int(c["ttft_p50_us"])),
        row("Idle resident memory", lambda c: _fmt_mib(c["idle_rss_mib"])),
        "",
        "| | Container image | Install |",
        "|---|---|---|",
        f"| Busbar | **{bb_img['compressed_mib']:.2f} MiB**, {bb_img['layers']} layers "
        f"*(1.5.x scratch image; 1.6.0 uses a glibc base for runtime plugin loading)* "
        f"| one **{hm['busbar_binary_mib']:.2f} MiB** binary *(1.5.x baseline)* |",
        f"| LiteLLM | {ll_img['compressed_mib']:.2f} MiB, {ll_img['layers']} layers "
        f"| **{hm['litellm_venv_mib']} MiB** across {hm['litellm_venv_packages']} packages |",
        "",
        f"Measured {day} on an m7g.4xlarge pinned to 4 cores, published at "
        f"[onthebench.ai](https://onthebench.ai){baseline_note}. Image sizes are compressed registry "
        f"layers for `{bb_img['image']}` and `{ll_ref}`, {bb_img['platform']}.",
        "",
        "Four things we will say against ourselves:",
        "",
        "- **LiteLLM's provider catalogue is far larger than ours**, and if you want "
        "an in-process Python router library or out-of-the-box presets for niche "
        "providers, that is a real reason to pick it. The protocol row above counts "
        "ingress-to-upstream *wire protocol* pairs, not provider presets (any "
        "OpenAI-compatible provider is still a YAML entry in your own `providers.yaml`).",
        f"- **LiteLLM Rust has a small footprint** (`{_fmt_mib(lr['idle_rss_mib'])}` idle) "
        f"and is moving quickly, though its streaming and cross-protocol surface is "
        f"still narrow (`{lr['served']}/{lr['total']}` pairs).",
        f"- **Kong is a general API gateway** with a mature non-AI plugin ecosystem "
        f"and an LLM plugin bolted on. That is why its streaming row reads "
        f"{_fmt_ttft_prose(kg['ttft_p50_us'])} while Busbar reads "
        f"{_fmt_ttft_prose(bb['ttft_p50_us'])}, and why Kong makes more sense when you "
        "specifically want one traditional REST ingress proxy.",
        f"- **Bifrost covers {bf['served']}/{bf['total']} protocol pairs in Go**, "
        f"with a larger memory footprint (`{_fmt_mib(bf['idle_rss_mib'])}` idle)"
        f"{bf_p99_ratio} on this workload.",
        FIELD_END,
    ])
    if "\u2014" in block or "\u2013" in block:
        raise ValueError("dash in field block")
    return block


def _replace_marker_block(text, start_marker, end_marker, replacement):
    pattern = re.compile(
        re.escape(start_marker) + r".*?" + re.escape(end_marker),
        re.DOTALL,
    )
    matches = pattern.findall(text)
    if len(matches) != 1:
        raise ValueError(
            f"README.md must contain exactly one {start_marker} .. {end_marker} block "
            f"(found {len(matches)})"
        )
    return pattern.sub(lambda _: replacement, text, count=1)


def update_readme_text(readme_text, data=None, install=None):
    out = _replace_marker_block(
        readme_text, NUMBERS_START, NUMBERS_END, render_numbers_block(data)
    )
    out = _replace_marker_block(
        out, FIELD_START, FIELD_END, render_field_block(data, install)
    )
    return out


def run(out_dir=None, do_readme=False, check=False, readme_path=None):
    target_dir = OUT if out_dir is None else out_dir
    os.makedirs(target_dir, exist_ok=True)
    stale = []

    for fname, fn in FIGS.items():
        for theme, t in THEMES.items():
            body = fn(t) + "\n"
            if "\u2014" in body or "\u2013" in body:
                raise ValueError(f"dash in {fname}")
            p = os.path.join(target_dir, f"{fname}-{theme}.svg")
            if check:
                if os.path.exists(p):
                    with open(p, encoding="utf-8") as fh:
                        cur = fh.read()
                else:
                    cur = None
                if cur != body:
                    stale.append(p)
            else:
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(body)
                print(p, os.path.getsize(p))

    if do_readme:
        rp = os.path.join(REPO, "README.md") if readme_path is None else readme_path
        with open(rp, encoding="utf-8") as fh:
            cur = fh.read()
        expected = update_readme_text(cur)
        if check:
            if cur != expected:
                stale.append(rp)
        else:
            if cur != expected:
                with open(rp, "w", encoding="utf-8") as fh:
                    fh.write(expected)
                print(rp, "updated")
            else:
                print(rp, "unchanged")

    if check:
        if stale:
            print("README assets are STALE vs data.json/install.json:", file=sys.stderr)
            for s in stale:
                print(f"  {s}", file=sys.stderr)
            print("Run: python3 assets/readme/generate.py --readme", file=sys.stderr)
            return 1
        print("README SVGs and tables agree with data.json and install.json")
    return 0


if __name__ == "__main__":
    sys.exit(run(out_dir=OUT, do_readme=DO_README, check=CHECK))
