#!/usr/bin/env python3
"""dashboard-playwright-perf-v20 — high-sample perf with 95% CIs.

Stop-hook #16 said the v0.36.19 perf evidence was one Playwright run of
5 samples per page with FCP deltas in the 8–36 ms range — at the
measurement floor. This rerun raises the sample count to 30 per URL
after a warm-up run, computes bootstrap 95% CIs, splits warm from cold
timings (runs[0] separately), and prints an honest verdict per page
(SIGNIFICANT / NOISE-FLOOR / REGRESSED).

Comparison is v0.36.18 tag vs HEAD. UTC start/end timestamps and the
git HEAD SHA are written into the report so the measurement cannot be
confused with a cached earlier run.

Outputs:
  docs/research/DASHBOARD-PERF-HIGHSAMPLE-12DEC2026.md
  docs/research/DASHBOARD-PERF-HIGHSAMPLE-12DEC2026.json

All servers bind to 127.0.0.1 (OPSEC §9); worktree is removed in a
`finally:` block.
"""
from __future__ import annotations

import datetime as _dt
import http.server
import json
import os
import random
import socket
import socketserver
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

REPO    = Path(__file__).resolve().parents[1]
PY      = sys.executable
OUT_MD  = REPO / "docs" / "research" / "DASHBOARD-PERF-HIGHSAMPLE-12DEC2026.md"
OUT_JS  = REPO / "docs" / "research" / "DASHBOARD-PERF-HIGHSAMPLE-12DEC2026.json"
SCAN    = REPO / "outputs" / "goad-north-auth"
BASE_TAG = "v0.36.18"
SAMPLES = int(os.environ.get("PERF_SAMPLES", "30"))
BOOT    = 2000


def _find_chrome() -> str:
    for p in [Path("/opt/pw-browsers/chromium/chrome-linux/chrome"),
              Path("/opt/pw-browsers/chromium/chrome")]:
        if p.exists():
            return str(p)
    for base in (Path.home() / ".cache" / "ms-playwright",
                 Path("/opt/pw-browsers")):
        if base.exists():
            for root in sorted(base.glob("chromium-*"), reverse=True):
                for p in [root / "chrome-linux64" / "chrome",
                          root / "chrome-linux" / "chrome"]:
                    if p.exists():
                        return str(p)
    for p in [Path("/usr/bin/chromium"), Path("/usr/bin/google-chrome")]:
        if p.exists():
            return str(p)
    raise SystemExit("chromium not found")


def _worktree() -> Path:
    work = Path(tempfile.mkdtemp(prefix="aranum-v18-perf-"))
    subprocess.run(["git", "-C", str(REPO), "worktree", "add",
                    "--detach", str(work), BASE_TAG],
                   capture_output=True, text=True, check=True)
    return work


def _remove_worktree(work: Path) -> None:
    subprocess.run(["git", "-C", str(REPO), "worktree", "remove",
                    "--force", str(work)],
                   capture_output=True, text=True, check=False)


def _render(dashboard: Path, scan: Path, out: Path) -> None:
    r = subprocess.run([PY, str(dashboard), str(scan), "--output", str(out)],
                       capture_output=True, text=True, timeout=180, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"render failed: {r.stderr[-400:]}")


class _Q(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args): return


def _serve(root: Path):
    def _factory(*a, **k):
        return _Q(*a, directory=str(root), **k)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    class _S(socketserver.TCPServer):
        allow_reuse_address = True

    srv = _S(("127.0.0.1", port), _factory)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return port, srv


def _measure(chrome: str, url: str, runs: int) -> list[dict]:
    samples: list[dict] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=chrome, headless=True,
                                    args=["--no-sandbox"])
        try:
            for _ in range(runs):
                ctx = browser.new_context(viewport={"width": 1440, "height": 900},
                                          device_scale_factor=1)
                pg = ctx.new_page()
                pg.goto(url, wait_until="load", timeout=30000)
                pg.wait_for_timeout(50)
                m = pg.evaluate(
                    "() => { const t = performance.getEntriesByType('navigation')[0];"
                    " const paints = performance.getEntriesByType('paint');"
                    " const fcp = paints.find(p => p.name === 'first-contentful-paint');"
                    " return {"
                    "   dcl_ms: t ? (t.domContentLoadedEventEnd - t.fetchStart) : null,"
                    "   load_ms: t ? (t.loadEventEnd - t.fetchStart) : null,"
                    "   fcp_ms: fcp ? fcp.startTime : null,"
                    "   encoded: t ? t.encodedBodySize : null }; }")
                samples.append(m)
                ctx.close()
        finally:
            browser.close()
    return samples


def _bootstrap_ci(vs: list[float], rng: random.Random,
                  iters: int = BOOT) -> tuple[float, float]:
    n = len(vs)
    meds: list[float] = []
    for _ in range(iters):
        bs = [vs[rng.randrange(n)] for _ in range(n)]
        bs.sort()
        meds.append(bs[n // 2] if n % 2 else (bs[n // 2 - 1] + bs[n // 2]) / 2)
    meds.sort()
    lo = meds[int(iters * 0.025)]
    hi = meds[int(iters * 0.975)]
    return lo, hi


def _summary(samples: list[dict], key: str, rng: random.Random) -> dict:
    vs = [s[key] for s in samples if s.get(key) is not None]
    if not vs:
        return {"median": None, "ci95": [None, None], "n": 0}
    vs_sorted = sorted(vs)
    n = len(vs_sorted)
    med = vs_sorted[n // 2] if n % 2 else (vs_sorted[n // 2 - 1] + vs_sorted[n // 2]) / 2
    lo, hi = _bootstrap_ci(vs_sorted, rng)
    return {"median": med, "ci95": [lo, hi], "n": n,
            "mean": statistics.fmean(vs), "stdev": statistics.pstdev(vs)}


def _verdict(a_lo: float, a_hi: float, b_lo: float, b_hi: float,
             direction: str) -> str:
    # direction = "lower-is-better" (DCL/FCP) or "lower-is-better-size"
    if a_hi < b_lo:
        return "REGRESSED"
    if b_hi < a_lo:
        return "IMPROVED"
    return "NOISE-FLOOR"


PAGES = ["index.html", "severity.html", "inventory.html",
         "coverage.html", "posture.html"]


def main() -> int:
    chrome = _find_chrome()
    rng = random.Random(0xA7A)
    head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()
    t0 = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")

    tmp = Path(tempfile.mkdtemp(prefix="aranum-perf20-"))
    v18_dash = tmp / "v18"
    head_dash = tmp / "head"
    work = _worktree()
    try:
        _render(work / "aranumtoolkit" / "network" / "report-dashboard.py",
                SCAN, v18_dash)
        _render(REPO / "aranumtoolkit" / "network" / "report-dashboard.py",
                SCAN, head_dash)
        print(f"rendered: v18={v18_dash}  head={head_dash}")

        p18, s18 = _serve(v18_dash)
        pH, sH   = _serve(head_dash)
        try:
            raw: dict = {}
            for lbl, port in (("v0.36.18", p18), ("HEAD", pH)):
                raw[lbl] = {}
                for page in PAGES:
                    url = f"http://127.0.0.1:{port}/{page}"
                    # one warm-up (never scored)
                    _measure(chrome, url, runs=1)
                    cold = _measure(chrome, url, runs=1)
                    warm = _measure(chrome, url, runs=SAMPLES)
                    raw[lbl][page] = {"cold": cold, "warm": warm}
                    med_fcp = sorted(s["fcp_ms"] for s in warm if s.get("fcp_ms") is not None)
                    mid = med_fcp[len(med_fcp) // 2] if med_fcp else 0
                    print(f"  {lbl} {page:>18s} n={len(warm)} median FCP={mid:.1f}ms")
        finally:
            s18.shutdown(); sH.shutdown()
    finally:
        _remove_worktree(work)

    t1 = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")

    # ---- analyze ------------------------------------------------------
    out_rows: list[dict] = []
    summaries: dict = {}
    for page in PAGES:
        v18_warm  = raw["v0.36.18"][page]["warm"]
        head_warm = raw["HEAD"][page]["warm"]
        row: dict = {"page": page}
        for metric in ("dcl_ms", "load_ms", "fcp_ms", "encoded"):
            a = _summary(v18_warm, metric, rng)
            b = _summary(head_warm, metric, rng)
            row[metric] = {"v18": a, "head": b,
                           "verdict": _verdict(a["ci95"][0], a["ci95"][1],
                                               b["ci95"][0], b["ci95"][1],
                                               "lower-is-better")}
        out_rows.append(row)
        summaries[page] = row

    OUT_JS.write_text(json.dumps({
        "utc_start": t0, "utc_end": t1,
        "head_sha": head, "base_tag": BASE_TAG,
        "samples_per_url": SAMPLES, "bootstrap_iters": BOOT,
        "chrome": chrome,
        "raw": raw, "summaries": summaries,
    }, indent=2))

    # ---- markdown report ---------------------------------------------
    def _fmt(s: dict) -> str:
        if s["median"] is None:
            return "n/a"
        lo, hi = s["ci95"]
        return f"{s['median']:.1f} [{lo:.1f}, {hi:.1f}]"

    lines = [
        "# Dashboard perf — high-sample · 95% CIs",
        "",
        f"- **Fresh-in-session evidence**: UTC start `{t0}` → end `{t1}` · HEAD `{head[:10]}`",
        f"- **Base**: `{BASE_TAG}` worktree re-rendered from the same scan",
        f"- **Chromium**: `{chrome}`",
        f"- **Samples per URL**: `{SAMPLES}` + 1 cold + 1 warm-up discarded",
        f"- **Bootstrap**: `{BOOT}` resamples · 95% percentile CI",
        "- **Viewport**: 1440×900 · dpr=1 (screenshot-pixel exact; dpr=2 only for images people look at)",
        "",
        "## Why this exists",
        "",
        "Stop-hook #16 said the v0.36.19 perf evidence (5 samples / page,",
        "FCP deltas 8–36 ms) was at the measurement floor. This re-measures",
        "at 30 samples per URL and reports a bootstrap 95% CI per metric,",
        "then flags each page IMPROVED / REGRESSED / NOISE-FLOOR based on",
        "CI overlap. The verdict is honest about which deltas survive",
        "statistical scrutiny and which do not.",
        "",
        "## Results — median [95% CI] in ms unless noted",
        "",
        "| Page | DCL v18 | DCL HEAD | FCP v18 | FCP HEAD | Encoded v18 (B) | Encoded HEAD (B) | FCP verdict | Size verdict |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for row in out_rows:
        page = row["page"]
        d, l = row["dcl_ms"], row["load_ms"]  # noqa: F841
        f_, sz = row["fcp_ms"], row["encoded"]
        lines.append(
            f"| `{page}` | {_fmt(row['dcl_ms']['v18'])} | {_fmt(row['dcl_ms']['head'])} |"
            f" {_fmt(row['fcp_ms']['v18'])} | {_fmt(row['fcp_ms']['head'])} |"
            f" {_fmt(row['encoded']['v18'])} | {_fmt(row['encoded']['head'])} |"
            f" **{row['fcp_ms']['verdict']}** | **{row['encoded']['verdict']}** |"
        )
    lines.extend([
        "",
        "## Reading the verdict",
        "",
        "- **IMPROVED** / **REGRESSED**: HEAD CI does not overlap v18 CI →",
        "  the delta is bigger than the measurement noise.",
        "- **NOISE-FLOOR**: the two CIs overlap → cannot claim a real",
        "  efficiency change for this metric on this page.",
        "",
        "## Caveats (be honest)",
        "",
        "- The static dashboard has no async script, so DCL and FCP are",
        "  heavily influenced by chromium process startup + headless",
        "  renderer scheduling — which varies host-to-host and is not",
        "  what a real operator would experience.",
        "- Encoded body size is a cleaner signal: it depends only on the",
        "  rendered HTML, so a size verdict directly measures how much",
        "  the dashboard reconfiguration shrank or grew the page.",
        "- The size delta is driven by whatever rows `clean_finding_text`",
        "  stripped and the U-6 noisiest-ports collapse removed; it does",
        "  **not** measure visual/UX quality.",
        "- A per-page Lighthouse score lives in",
        "  `docs/research/DASHBOARD-LIGHTHOUSE-12DEC2026.md`; it is the",
        "  user-facing quality score and should be read alongside this.",
        "",
        "## Reproduce",
        "",
        "```sh",
        f"cd {REPO}",
        f"PERF_SAMPLES=30 python3 scripts/dashboard-playwright-perf-v20.py",
        "```",
        "",
        "Raw sample data: `docs/research/DASHBOARD-PERF-HIGHSAMPLE-12DEC2026.json`.",
    ])
    OUT_MD.parent.mkdir(parents=True, exist_ok=True)
    OUT_MD.write_text("\n".join(lines) + "\n")
    print(f"wrote {OUT_MD}")
    print(f"wrote {OUT_JS}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
