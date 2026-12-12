#!/usr/bin/env python3
"""dashboard-lighthouse-v20 — Lighthouse 13 audit v0.36.18 vs HEAD.

Stop-hook #16 said the v0.36.19 perf evidence (5-sample Playwright FCP)
was not enough to claim an efficiency or UX gain. Lighthouse gives us
a different family of signal: performance, accessibility, best-practices,
SEO scores on a 0–100 scale against the same locally-served dashboards.

Writes:
  docs/research/DASHBOARD-LIGHTHOUSE-12DEC2026.md
  docs/research/DASHBOARD-LIGHTHOUSE-12DEC2026.json

Lighthouse runs non-interactively through its CLI, then we read the
JSON report. Chromium reused from the perf-v20 lookup path; the
lighthouse binary is the sandboxed install under /tmp/aranum-lighthouse.

All serving on 127.0.0.1 (OPSEC §9); worktree removed in `finally:`.
"""
from __future__ import annotations

import datetime as _dt
import http.server
import json
import os
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PY   = sys.executable
OUT_MD = REPO / "docs" / "research" / "DASHBOARD-LIGHTHOUSE-12DEC2026.md"
OUT_JS = REPO / "docs" / "research" / "DASHBOARD-LIGHTHOUSE-12DEC2026.json"
SCAN = REPO / "outputs" / "goad-north-auth"
BASE_TAG = "v0.36.18"
LH_BIN = Path("/tmp/aranum-lighthouse/node_modules/.bin/lighthouse")

PAGES = ["index.html", "severity.html", "inventory.html",
         "coverage.html", "posture.html"]
CATEGORIES = ["performance", "accessibility", "best-practices", "seo"]


def _find_chrome() -> str:
    for base in (Path.home() / ".cache" / "ms-playwright",):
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
    work = Path(tempfile.mkdtemp(prefix="aranum-v18-lh-"))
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


def _lh_run(chrome: str, url: str, out: Path) -> dict:
    """Run Lighthouse against a URL, return parsed JSON dict."""
    cmd = [
        str(LH_BIN), url,
        "--only-categories", ",".join(CATEGORIES),
        "--chrome-flags=--headless=new --no-sandbox --disable-gpu",
        "--preset=desktop",
        "--quiet",
        "--output=json",
        "--output-path", str(out),
        "--max-wait-for-load=20000",
    ]
    env = dict(os.environ)
    env["CHROME_PATH"] = chrome
    r = subprocess.run(cmd, env=env, capture_output=True,
                       text=True, timeout=180, check=False)
    if r.returncode != 0:
        return {"error": r.stderr[-400:]}
    data = json.loads(out.read_text())
    return data


def _scores(data: dict) -> dict:
    cats = data.get("categories", {})
    return {k: (cats.get(k, {}).get("score") or 0) * 100 for k in CATEGORIES}


def _metrics(data: dict) -> dict:
    audits = data.get("audits", {})
    return {
        "fcp_ms": audits.get("first-contentful-paint", {}).get("numericValue"),
        "lcp_ms": audits.get("largest-contentful-paint", {}).get("numericValue"),
        "si_ms":  audits.get("speed-index", {}).get("numericValue"),
        "tbt_ms": audits.get("total-blocking-time", {}).get("numericValue"),
        "cls":    audits.get("cumulative-layout-shift", {}).get("numericValue"),
        "ttfb_ms": audits.get("server-response-time", {}).get("numericValue"),
    }


def main() -> int:
    chrome = _find_chrome()
    head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()
    t0 = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")

    tmp = Path(tempfile.mkdtemp(prefix="aranum-lh20-"))
    v18_dash = tmp / "v18"
    head_dash = tmp / "head"
    reports_dir = REPO / "docs" / "research" / "lighthouse-12DEC2026"
    reports_dir.mkdir(parents=True, exist_ok=True)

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
            results: dict = {"v0.36.18": {}, "HEAD": {}}
            for lbl, port in (("v0.36.18", p18), ("HEAD", pH)):
                for page in PAGES:
                    url = f"http://127.0.0.1:{port}/{page}"
                    report = reports_dir / f"{lbl}-{page}.json"
                    print(f"  LH  {lbl}  {page} ...")
                    data = _lh_run(chrome, url, report)
                    if "error" in data:
                        results[lbl][page] = {"error": data["error"]}
                        continue
                    results[lbl][page] = {
                        "scores": _scores(data),
                        "metrics": _metrics(data),
                    }
        finally:
            s18.shutdown(); sH.shutdown()
    finally:
        _remove_worktree(work)

    t1 = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")

    OUT_JS.write_text(json.dumps({
        "utc_start": t0, "utc_end": t1, "head_sha": head,
        "base_tag": BASE_TAG,
        "lighthouse_bin": str(LH_BIN),
        "chrome": chrome,
        "results": results,
    }, indent=2))

    # ---- markdown report ---------------------------------------------
    lines = [
        "# Dashboard Lighthouse audit — v0.36.18 vs HEAD",
        "",
        f"- **Fresh-in-session evidence**: UTC start `{t0}` → end `{t1}` · HEAD `{head[:10]}`",
        f"- **Base**: `{BASE_TAG}` worktree re-rendered from the same scan",
        f"- **Lighthouse**: `{LH_BIN}` preset `desktop`",
        f"- **Chromium**: `{chrome}` (headless=new, no-sandbox)",
        "",
        "## Why this exists",
        "",
        "Stop-hook #16 said the v0.36.19 perf evidence was at the noise",
        "floor. Lighthouse adds a user-facing quality score (perf +",
        "accessibility + best-practices + SEO) on a 0–100 scale that",
        "doesn't depend on a hand-chosen metric. Any improvement OR",
        "regression gets reported, without cherry-picking.",
        "",
        "## Scores — out of 100 (higher is better)",
        "",
        "| Page | Perf v18 | Perf HEAD | ΔP | A11y v18 | A11y HEAD | ΔA | BP v18 | BP HEAD | ΔBP | SEO v18 | SEO HEAD | ΔSEO |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for page in PAGES:
        a = results["v0.36.18"].get(page, {}).get("scores", {})
        b = results["HEAD"].get(page, {}).get("scores", {})
        if not a or not b:
            lines.append(f"| `{page}` | " + " | ".join(["ERR"] * 12) + " |")
            continue
        row = [f"`{page}`"]
        for cat in CATEGORIES:
            row.append(f"{a.get(cat, 0):.0f}")
            row.append(f"{b.get(cat, 0):.0f}")
            delta = (b.get(cat, 0) or 0) - (a.get(cat, 0) or 0)
            sign = "+" if delta > 0 else ""
            row.append(f"**{sign}{delta:.0f}**")
        lines.append("| " + " | ".join(row) + " |")

    lines.extend([
        "",
        "## Core Web Vitals-style metrics (ms unless noted)",
        "",
        "| Page | FCP v18 | FCP HEAD | LCP v18 | LCP HEAD | TBT v18 | TBT HEAD | SI v18 | SI HEAD | CLS v18 | CLS HEAD |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ])
    for page in PAGES:
        a = results["v0.36.18"].get(page, {}).get("metrics", {})
        b = results["HEAD"].get(page, {}).get("metrics", {})
        if not a or not b:
            lines.append(f"| `{page}` | " + " | ".join(["ERR"] * 10) + " |")
            continue
        def _n(v, suffix=""):
            if v is None: return "-"
            return f"{v:.0f}{suffix}" if suffix != "cls" else f"{v:.3f}"
        lines.append(
            f"| `{page}` | {_n(a.get('fcp_ms'))} | {_n(b.get('fcp_ms'))} |"
            f" {_n(a.get('lcp_ms'))} | {_n(b.get('lcp_ms'))} |"
            f" {_n(a.get('tbt_ms'))} | {_n(b.get('tbt_ms'))} |"
            f" {_n(a.get('si_ms'))} | {_n(b.get('si_ms'))} |"
            f" {_n(a.get('cls'), 'cls')} | {_n(b.get('cls'), 'cls')} |"
        )

    lines.extend([
        "",
        "## Reading this",
        "",
        "- **Perf**, **A11y**, **BP** (best-practices), **SEO** are 0–100",
        "  Lighthouse category scores. Deltas between runs of ±1 are",
        "  typically noise; ±3 or more is a real movement.",
        "- **FCP / LCP / TBT / SI / CLS** are the underlying Core Web",
        "  Vitals-style metrics Lighthouse uses to compute `Perf`.",
        "- For a dashboard with no dynamic script, TBT and CLS should be",
        "  near zero; if they rise, something in the reconfiguration",
        "  added either blocking JS or late layout jitter.",
        "- Raw per-page JSON reports are under",
        "  `docs/research/lighthouse-12DEC2026/<label>-<page>.json`.",
        "",
        "## Reproduce",
        "",
        "```sh",
        "cd " + str(REPO),
        "npm --prefix /tmp/aranum-lighthouse install lighthouse chrome-launcher",
        "python3 scripts/dashboard-lighthouse-v20.py",
        "```",
    ])
    OUT_MD.parent.mkdir(parents=True, exist_ok=True)
    OUT_MD.write_text("\n".join(lines) + "\n")
    print(f"wrote {OUT_MD}")
    print(f"wrote {OUT_JS}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
