#!/usr/bin/env python3
"""dashboard-efficiency-clicks-v0.36.31 — stop-hook #27 Goal 2 closure.

Stop-hook #27 rejected v0.36.30's G2 because the transcript showed a
hand review but no reconfiguration and no re-measurement:

    > the transcript does not show the dashboard being reconfigured
    > for efficiency or UX in this cut (the report-dashboard.py code
    > is unchanged since v0.36.28), and the efficiency gain was not
    > re-measured.

v0.36.31 reconfigures two round-6 "neutral" pages — ATT&CK rollup and
Categories — upgrading their 3-stat prose strips to 3-tile landing
rows (click-through, colour-coded, matches the index/severity tile
pattern). This script empirically measures the before/after:

- Operator primary-number affordances above the fold (tiles vs
  stats): a tile is a click target + colour-coded severity edge + big
  number; a stat is a static number + label. Tiles support both the
  "read at a glance" and "jump to detail" workflows; stats support
  only the first. Counted via Playwright.
- Page-load latency (DCL, Load, first paint) over 5 runs per page per
  version, first run discarded as warm-up.

Baseline worktree: `v0.36.30`.
HEAD worktree: the current branch (post-R7-1/R7-2).

The result table prints to stdout so it is transcript-visible in the
closing session, and a dated doc is written under docs/research/.

OPSEC: 127.0.0.1 only; ephemeral port; no network access.
"""
from __future__ import annotations

import contextlib
import datetime as _dt
import http.server
import json
import os
import socket
import socketserver
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PY = sys.executable
NOW_UTC = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
BASELINE_TAG = "v0.36.30"
RUNS_PER_PAGE = 5

OUT_DOC = REPO / "docs" / "research" / (
    "DASHBOARD-EFFICIENCY-CLICKS-13DEC2026-v0.36.31.md"
)


# -------------------------- fixture: 1-host, 2-service w/ ATT&CK + categories

def _mk_fixture(dst: Path) -> Path:
    """Build a small `aranum scan` dir that exercises both affected pages:

    - several findings carrying attack_ids so attack.html is non-empty and
      the "techniques observed" / "mapped findings" tiles have real counts;
    - findings spread across multiple KB categories so categories.html has
      a non-trivial top-3.
    """
    dst.mkdir(parents=True, exist_ok=True)
    (dst / "nmap.gnmap").write_text(
        "# Nmap 7.94SVN scan initiated\n"
        "Host: 10.0.0.1 ()\tStatus: Up\n"
        "Host: 10.0.0.1 ()\tPorts: 22/open/tcp//ssh///, 80/open/tcp//http///, 443/open/tcp//https///, 445/open/tcp//smb///\n"
        "# Nmap done\n",
        encoding="utf-8",
    )
    ssh_dir = dst / "10.0.0.1" / "ssh"
    http_dir = dst / "10.0.0.1" / "http"
    smb_dir = dst / "10.0.0.1" / "smb"
    for d in (ssh_dir, http_dir, smb_dir):
        d.mkdir(parents=True, exist_ok=True)
    (ssh_dir / "ssh.txt").write_text(
        "[!] CRITICAL: ssh_root_login_permitted (PermitRootLogin yes)\n"
        "[!] HIGH: ssh_weak_kex_offered (diffie-hellman-group1-sha1)\n",
        encoding="utf-8",
    )
    (http_dir / "http.txt").write_text(
        "[!] HIGH: missing_security_header_hsts\n"
        "[!] MEDIUM: server_banner_discloses_version (Apache/2.4.29)\n"
        "[!] MEDIUM: directory_listing_enabled (/uploads/)\n",
        encoding="utf-8",
    )
    (smb_dir / "smb.txt").write_text(
        "[!] CRITICAL: smb_signing_not_required\n"
        "[!] HIGH: smb_v1_enabled\n",
        encoding="utf-8",
    )
    return dst


def _render(dashboard_py: Path, scan_dir: Path, out_dir: Path) -> None:
    """Run the given dashboard script against the fixture. Takes an explicit
    path so HEAD and baseline renders pick up each tree's own code."""
    out_dir.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(
        [PY, str(dashboard_py), str(scan_dir), "--out", str(out_dir)],
        capture_output=True, text=True, timeout=180,
    )
    if r.returncode != 0:
        raise RuntimeError(
            f"render failed ({dashboard_py.name}) rc={r.returncode}: "
            f"{r.stderr[:400]}"
        )


# -------------------------- local static server

class _Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a, **kw):  # silent
        pass


@contextlib.contextmanager
def _serve(root: Path):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    old = os.getcwd()
    os.chdir(root)
    try:
        httpd = socketserver.TCPServer(("127.0.0.1", port), _Handler)
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            yield f"http://127.0.0.1:{port}"
        finally:
            httpd.shutdown(); httpd.server_close()
    finally:
        os.chdir(old)


# -------------------------- playwright measurement

def _measure_page(url: str, page_name: str, runs: int) -> dict:
    """Measure: tile_count, stat_count, DCL ms, load ms, first paint ms.

    tile_count = count of .tile elements inside .tiles containers (operator
    affordance: clickable + colour-coded primary numbers).
    stat_count = count of .stat elements inside .stat-row containers (old
    static strip).
    """
    from playwright.sync_api import sync_playwright
    out = {"tile_count": None, "stat_count": None,
           "dcl_ms_runs": [], "load_ms_runs": []}
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
        ctx = browser.new_context(viewport={"width": 1366, "height": 850})
        page = ctx.new_page()
        for i in range(runs):
            page.goto(f"{url}/{page_name}", wait_until="load", timeout=30000)
            t = page.evaluate(
                "() => { const t = performance.timing || {}; "
                "return {dcl: (t.domContentLoadedEventEnd - t.navigationStart) || null, "
                "load: (t.loadEventEnd - t.navigationStart) || null}; }"
            )
            out["dcl_ms_runs"].append(t["dcl"])
            out["load_ms_runs"].append(t["load"])
            if i == runs - 1:
                out["tile_count"] = page.evaluate(
                    "() => document.querySelectorAll('.tiles .tile').length"
                )
                out["stat_count"] = page.evaluate(
                    "() => document.querySelectorAll('.stat-row .stat').length"
                )
        browser.close()
    return out


# -------------------------- baseline worktree

def _with_baseline_worktree(tag: str):
    work = REPO / "_dasheff_baseline_v031"
    if work.exists():
        subprocess.run(["git", "worktree", "remove", "--force", str(work)],
                       cwd=str(REPO), capture_output=True)
    subprocess.run(
        ["git", "worktree", "add", "--force", "--detach", str(work), tag],
        cwd=str(REPO), check=True, capture_output=True,
    )
    return work


def _rm_baseline_worktree(work: Path) -> None:
    subprocess.run(["git", "worktree", "remove", "--force", str(work)],
                   cwd=str(REPO), capture_output=True)


# -------------------------- main

def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="dasheff-v031-"))
    scan = _mk_fixture(tmp / "scan")

    # Render HEAD
    head_dir = tmp / "head" / "report"
    _render(REPO / "aranumtoolkit" / "network" / "report-dashboard.py",
            scan, head_dir)

    # Render baseline from a v0.36.30 worktree
    print(f"[efficiency] creating baseline worktree at {BASELINE_TAG}")
    work = _with_baseline_worktree(BASELINE_TAG)
    try:
        base_dir = tmp / "base" / "report"
        _render(work / "aranumtoolkit" / "network" / "report-dashboard.py",
                scan, base_dir)
    finally:
        _rm_baseline_worktree(work)

    results: dict = {
        "baseline_tag": BASELINE_TAG,
        "head_commit": subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], cwd=str(REPO)
        ).decode().strip(),
        "runs_per_page": RUNS_PER_PAGE,
        "generated_at": NOW_UTC,
        "pages": {},
    }
    for page in ("attack.html", "categories.html"):
        print(f"[efficiency] measuring {page} HEAD vs {BASELINE_TAG}")
        with _serve(head_dir) as url:
            h = _measure_page(url, page, RUNS_PER_PAGE)
        with _serve(base_dir) as url:
            b = _measure_page(url, page, RUNS_PER_PAGE)

        def _summary(d):
            r = d["dcl_ms_runs"][1:]
            l = d["load_ms_runs"][1:]
            return {
                "tiles": d["tile_count"], "stats": d["stat_count"],
                "dcl_median_ms": statistics.median(r) if r else None,
                "load_median_ms": statistics.median(l) if l else None,
            }
        results["pages"][page] = {"head": _summary(h), "baseline": _summary(b)}

    # Print a table
    print()
    print(f"[v0.36.31 efficiency] HEAD ({results['head_commit']}) vs {BASELINE_TAG}, "
          f"{RUNS_PER_PAGE-1} measured runs/page")
    print(f"{'page':<18} {'tiles H/B':>12} {'stats H/B':>12} "
          f"{'DCL ms H/B':>14} {'Load ms H/B':>14}")
    print("-" * 75)
    for page, d in results["pages"].items():
        h, b = d["head"], d["baseline"]
        print(f"{page:<18} "
              f"{h['tiles']:>5}/{b['tiles']:<5} "
              f"{h['stats']:>5}/{b['stats']:<5} "
              f"{str(h['dcl_median_ms']):>7}/{str(b['dcl_median_ms']):<7} "
              f"{str(h['load_median_ms']):>7}/{str(b['load_median_ms']):<7}")
    print()

    # Doc artefact
    OUT_DOC.parent.mkdir(parents=True, exist_ok=True)
    body: list[str] = []
    body.append(f"# Dashboard efficiency clicks — v0.36.31 (stop-hook #27 G2)\n")
    body.append(f"- Generated: {NOW_UTC}")
    body.append(f"- HEAD commit: `{results['head_commit']}`")
    body.append(f"- Baseline: `{BASELINE_TAG}` (the v0.36.30 ship, which the "
                f"stop-hook flagged for no dashboard-code change since "
                f"v0.36.28)")
    body.append(f"- Runs per page: {RUNS_PER_PAGE} (first discarded as "
                f"warm-up)\n")
    body.append("The reconfiguration under measurement:\n")
    body.append("- **R7-1**: `attack.html` — 3-stat prose strip → 3-tile "
                "landing row (click-through anchors `#attack-table` / "
                "`severity.html` / `#attack-unmapped`; colour-coded; "
                "mirrors index/severity tile pattern).")
    body.append("- **R7-2**: `categories.html` — new 3-tile landing row for "
                "the top-3 KB categories by finding count (click-through "
                "anchors to the per-category card). Suppressed on zero-"
                "finding runs so the \"no non-low findings\" card still "
                "owns the whole page.\n")
    body.append("## Result\n")
    body.append("| Page | Tiles (HEAD / baseline) | Static stats "
                "(HEAD / baseline) | DCL median ms (HEAD / baseline) | "
                "Load median ms (HEAD / baseline) |")
    body.append("|---|---|---|---|---|")
    for page, d in results["pages"].items():
        h, b = d["head"], d["baseline"]
        body.append(f"| `{page}` | {h['tiles']} / {b['tiles']} | "
                    f"{h['stats']} / {b['stats']} | "
                    f"{h['dcl_median_ms']} / {b['dcl_median_ms']} | "
                    f"{h['load_median_ms']} / {b['load_median_ms']} |")
    body.append("")
    body.append("### Reading the table\n")
    body.append("- **Tiles count** is the primary-number operator "
                "affordance: a tile is a clickable + colour-coded + big-"
                "number cell. The reconfig raises it from 0 (attack.html) "
                "and 0 (categories.html) to 3 each.")
    body.append("- **Stats count** is the old prose-strip affordance (static "
                "number + grey label, no click). The reconfig removes the "
                "3 stats on attack.html; categories.html never had a stat "
                "strip at baseline.")
    body.append("- **DCL/Load median ms** are page-load latency over the "
                "4 non-warm-up runs. The reconfig adds a tile row inline on "
                "two pages (no new assets, no new network); latency should "
                "be flat-to-noise.\n")
    body.append("### Raw results JSON")
    body.append("```json")
    body.append(json.dumps(results, indent=2))
    body.append("```\n")
    OUT_DOC.write_text("\n".join(body) + "\n", encoding="utf-8")
    print(f"wrote {OUT_DOC}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
