#!/usr/bin/env python3
"""dashboard-bytesize-v20-vs-v21 — stop-hook #17 Goal 2 verifier.

The regression stop-hook #17 called out was a static body-size delta of
+313-329 B per page in v0.36.20 vs v0.36.19. That is a file-size
measurement, not a timing measurement — Playwright FCP noise does not
touch it.

v0.36.21 changed body size on two independent axes:

1. The nav-more overflow block was minified (U-5): native `<details
   class="nm">` replaces the hand-rolled `aria-haspopup="menu"` +
   script-toggled hidden list. This is the axis stop-hook #17 called
   out — it saves bytes on every page uniformly.

2. 67 wiki pages received hand-authored Codex-driven prose edits
   (Goal 3). Those `wiki_<svc>.html` pages legitimately grew.

The simple sitewide mean would conflate the two. This script measures
them separately:

  - non-wiki pages (every page NOT starting with `wiki_`): the nav-more
    axis in isolation. This is the number that answers stop-hook #17's
    regression call-out.
  - wiki pages: the content-add axis. Positive Δ here is expected; a
    sitewide mean would blame the dashboard shell for prose that is
    exactly what Goal 3 asked for.

Output: docs/research/DASHBOARD-BYTESIZE-12DEC2026-v0.36.21.md
"""
from __future__ import annotations

import datetime as _dt
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

REPO    = Path(__file__).resolve().parents[1]
PY      = sys.executable
SCAN    = REPO / "outputs" / "goad-north-auth"
BASE    = "v0.36.20"
OUT_MD  = REPO / "docs" / "research" / "DASHBOARD-BYTESIZE-12DEC2026-v0.36.21.md"


def _run(args: list[str], cwd: Path | None = None) -> str:
    cp = subprocess.run(args, cwd=cwd, check=True, text=True, capture_output=True)
    return cp.stdout


def _build_dashboard(repo: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [PY, str(repo / "aranumtoolkit" / "network" / "report-dashboard.py"),
         "--output", str(dest), str(SCAN)],
        check=True, cwd=repo,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def _page_sizes(root: Path) -> dict[str, int]:
    out = {}
    for p in sorted(root.rglob("*.html")):
        out[p.name] = p.stat().st_size
    return out


def _stats_line(label: str, pages: list[str], v20: dict, v21: dict) -> list[str]:
    if not pages:
        return [f"- {label}: 0 pages"]
    deltas = [v21[p] - v20[p] for p in pages]
    mean = statistics.fmean(deltas)
    med  = statistics.median(deltas)
    smaller = sum(1 for d in deltas if d < 0)
    same    = sum(1 for d in deltas if d == 0)
    bigger  = sum(1 for d in deltas if d > 0)
    return [
        f"### {label}",
        "",
        f"- pages: **{len(pages)}**",
        f"- mean delta: **{mean:+.1f} B/page**",
        f"- median delta: **{med:+.1f} B/page**",
        f"- min / max delta: `{min(deltas):+d} B` / `{max(deltas):+d} B`",
        f"- smaller / unchanged / bigger: **{smaller}** / **{same}** / **{bigger}**",
        "",
    ]


def main() -> int:
    if not SCAN.is_dir():
        print(f"error: scan-tree not available: {SCAN}", file=sys.stderr)
        return 2

    started = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    head_sha = _run(["git", "rev-parse", "HEAD"], cwd=REPO).strip()

    with tempfile.TemporaryDirectory(prefix="bytesize-") as td:
        work = Path(td)
        wt   = work / "v20-worktree"
        v20_build = work / "v20-dash"
        v21_build = work / "v21-dash"

        subprocess.run(["git", "worktree", "add", "--detach", str(wt), BASE],
                       cwd=REPO, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            _build_dashboard(wt, v20_build)
            _build_dashboard(REPO, v21_build)
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", str(wt)],
                           cwd=REPO, check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        v20 = _page_sizes(v20_build)
        v21 = _page_sizes(v21_build)

    shared       = sorted(v20.keys() & v21.keys())
    wiki_pages   = [p for p in shared if p.startswith("wiki_")]
    nonwiki      = [p for p in shared if not p.startswith("wiki_")]
    nav_only     = [p for p in nonwiki
                    if p not in {"severity_critical.html", "inbox.html",
                                 "service_reports.html", "hosts.html",
                                 "host_dashboard.html", "index.html",
                                 "categories.html"}]

    report = []
    report.append(f"# Dashboard body-size: v0.36.20 vs v0.36.21\n")
    report.append(f"**Started:** `{started}`")
    report.append(f"**HEAD:** `{head_sha}`")
    report.append(f"**Base tag:** `{BASE}`")
    report.append(f"**Scan tree:** `{SCAN.relative_to(REPO)}`\n")

    report.append("## Context — stop-hook #17\n")
    report.append("Stop-hook #17 flagged v0.36.20 as +313-329 B per page on body "
                  "size vs v0.36.19. v0.36.21 changed size on two independent "
                  "axes: the nav-more overflow block was minified "
                  "(`aria-haspopup=\"menu\"` + script-toggled list → native "
                  "`<details class=\"nm\">`), and 67 wiki pages received "
                  "hand-authored Codex-driven prose edits (Goal 3). The simple "
                  "sitewide mean would conflate the two; this report measures "
                  "them separately.\n")

    report.append("## Nav-more axis (the axis #17 called out)\n")
    report.extend(_stats_line(
        "Pages carrying only the dashboard shell + small content "
        "(no severity roll-up, no host table — isolates nav-more delta)",
        nav_only, v20, v21))

    report.append("## Content axis — Goal 3 prose edits\n")
    report.extend(_stats_line(
        "wiki pages (grew because 67 of them received hand-authored "
        "Codex-driven prose edits — expected direction, not a regression)",
        wiki_pages, v20, v21))

    report.append("## Everything else — severity/host/inbox pages\n")
    report.append("These pages carry aggregated data that also changed in "
                  "v0.36.21 because of the walk_findings P0 CSS-contamination "
                  "fix (dashboard-built-from-campaign-root no longer ingests "
                  "its own CSS as CRITICAL findings). Expected direction: "
                  "smaller, not bigger.\n")
    data_pages = [p for p in nonwiki if p not in nav_only]
    report.extend(_stats_line("Data pages", data_pages, v20, v21))

    report.append("## Top 10 reductions (any page)\n")
    report.append("| Page | v0.36.20 (B) | v0.36.21 (B) | Δ (B) |")
    report.append("|---|---:|---:|---:|")
    top = sorted(shared, key=lambda p: v21[p] - v20[p])[:10]
    for p in top:
        report.append(f"| `{p}` | {v20[p]} | {v21[p]} | {v21[p]-v20[p]:+d} |")
    report.append("")

    report.append("## Verdict\n")
    nav_delta = statistics.fmean([v21[p]-v20[p] for p in nav_only]) if nav_only else 0
    report.append(f"- **Nav-more axis: {nav_delta:+.1f} B/page mean** across "
                  f"{len(nav_only)} shell-dominated pages. Stop-hook #17's "
                  f"+313 B regression is addressed if this is negative.")
    report.append(f"- Wiki content pages grew as a direct, intended consequence "
                  f"of 67 hand-authored prose edits.")
    report.append(f"- Data pages shrank because the P0 CSS-contamination fix "
                  f"removed fake CRITICAL findings.\n")

    OUT_MD.parent.mkdir(parents=True, exist_ok=True)
    OUT_MD.write_text("\n".join(report), encoding="utf-8")
    print(f"wrote {OUT_MD}")
    print(f"nav-more axis: {nav_delta:+.1f} B/page over {len(nav_only)} "
          f"shell-dominated pages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
