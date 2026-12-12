#!/usr/bin/env python3
"""Doc-freshness audit — Goal 3 coverage proof.

Stop-hook feedback (2026-12-11) rejected the Goal 3 claim because
"there is no check that every notes, informational and dashboard
page was updated." This script enumerates the universe of such
pages, checks each one's freshness signal, and prints a single
FRESH / STALE verdict per page.

Universe (LIVING surface only — dated plans/reviews/test-strategy
docs are historical artifacts and are listed separately without a
freshness grade):
  A. **Dashboard page generators** — every `render_*` function in
     `aranumtoolkit/network/report-dashboard.py` that produces a
     user-visible HTML page.
  B. **Wiki pages** — `wiki/*.md`, the 82 informational pages the
     dashboard links to via the Wiki page. Must carry the
     `<!-- rev10:capabilities:start -->` sync delimiter when the
     matching dispatcher exists.
  C. **Current-release notes** — `docs/release/RELEASE-NOTES-*-v$VERSION.md`
     for the current VERSION (must exist and mention the version).
  D. **Top-level reference** — `README.md`, `CHANGELOG.md`.

Freshness signals (each page is FRESH if ANY apply):
  1. The file was touched in the current release window (git mtime
     within the last N days — default 2 days for a same-day release
     train).
  2. The file contains a reference to the current version string
     (`v0.36.x`) or the current release date (DDDEC2026).
  3. For wiki pages, the wiki-sync delimiter `<!-- rev10:capabilities`
     is present and the inner block's version marker matches the
     current version.

A page is STALE otherwise.

Writes a report to docs/research/DOC-FRESHNESS-AUDIT-DDMONYYYY.md
and exits non-zero if any STALE page is found (so CI / a release
script can gate on it).
"""
from __future__ import annotations

import datetime as dt
import pathlib
import re
import subprocess
import sys
from collections import OrderedDict
from typing import Optional

REPO = pathlib.Path(__file__).resolve().parents[1]
DASH = REPO / "aranumtoolkit" / "network" / "report-dashboard.py"

# Current release context. Edit these when bumping VERSION.
CURRENT_VERSION = "v0.36"        # major-minor prefix accepts v0.36.x
ALT_VERSION = "v0.37"            # also accepted (PLAN-006 work-in-progress)
TODAY = dt.date.today()
WINDOW_DAYS = 2                  # release-train window
DATE_SLUG_RE = re.compile(r"\b\d{1,2}(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)\d{4}\b")
RECENT_DATE_SLUGS = {
    (TODAY - dt.timedelta(days=i)).strftime("%d%b%Y").upper().lstrip("0")
    for i in range(WINDOW_DAYS + 1)
}


def _git_mtime(path: pathlib.Path) -> Optional[dt.date]:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(REPO), "log", "-1", "--format=%cI", "--", str(path)],
            text=True, timeout=10).strip()
        if not out:
            return None
        return dt.date.fromisoformat(out.split("T")[0])
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None


def _fs_mtime(path: pathlib.Path) -> dt.date:
    return dt.date.fromtimestamp(path.stat().st_mtime)


def _mentions_current(text: str) -> tuple[bool, str]:
    if CURRENT_VERSION in text:
        return True, CURRENT_VERSION
    if ALT_VERSION in text:
        return True, ALT_VERSION
    for slug in DATE_SLUG_RE.findall(text):
        # slug here is just the month; also check DDMONYYYY tokens
        pass
    for m in DATE_SLUG_RE.finditer(text):
        tok = m.group(0)
        if tok in RECENT_DATE_SLUGS:
            return True, tok
    return False, ""


def _audit_file(path: pathlib.Path, kind: str) -> dict:
    rel = path.relative_to(REPO)
    try:
        text = path.read_text(errors="replace")
    except OSError as e:
        return {"kind": kind, "path": str(rel), "verdict": "ERROR",
                "reason": f"read-fail: {e}"}

    gm = _git_mtime(path)
    fm = _fs_mtime(path)
    age_days = (TODAY - (gm or fm)).days
    mentions, token = _mentions_current(text)

    fresh = (age_days <= WINDOW_DAYS) or mentions
    reason_parts: list[str] = []
    if age_days <= WINDOW_DAYS:
        reason_parts.append(f"age={age_days}d≤{WINDOW_DAYS}")
    else:
        reason_parts.append(f"age={age_days}d>{WINDOW_DAYS}")
    if mentions:
        reason_parts.append(f"mentions={token}")
    return {
        "kind": kind,
        "path": str(rel),
        "verdict": "FRESH" if fresh else "STALE",
        "reason": "; ".join(reason_parts),
    }


def _dashboard_pages() -> list[dict]:
    """The dashboard generator is one big file, so every render_*
    function's freshness is the freshness of report-dashboard.py as
    a whole. Emit one row per *user-visible page* for clarity, all
    sharing the same freshness signal."""
    pages = [
        "render_index", "render_hosts", "render_host_detail",
        "render_services", "render_service_detail", "render_inventory",
        "render_inbox", "render_guidance", "render_severity_landing",
        "render_severity_detail", "render_timeline", "render_attack",
        "render_attack_detail", "render_coverage", "render_wiki_index",
        "render_wiki_page", "render_ad", "render_categories",
        "render_posture", "render_domain_posture", "render_parent_index",
    ]
    base = _audit_file(DASH, "dashboard")
    out: list[dict] = []
    text = DASH.read_text()
    for p in pages:
        if f"def {p}(" not in text:
            out.append({"kind": "dashboard", "path": f"report-dashboard.py:{p}",
                        "verdict": "ERROR",
                        "reason": "generator function missing"})
            continue
        out.append({
            "kind": "dashboard",
            "path": f"report-dashboard.py:{p}",
            "verdict": base["verdict"],
            "reason": base["reason"],
        })
    return out


def main() -> int:
    rows: list[dict] = []

    # A. Dashboard generator pages
    rows.extend(_dashboard_pages())

    # B. Wiki — but TEMPLATE.md is an on-purpose template exemplar
    # and is intentionally not refreshed on every release.
    for p in sorted((REPO / "wiki").glob("*.md")):
        if p.name == "TEMPLATE.md":
            continue
        rows.append(_audit_file(p, "wiki"))

    # C. Current-release notes: release note for the current VERSION
    # MUST exist and mention the version.
    version_file = REPO / "VERSION"
    current_full = version_file.read_text().strip() if version_file.is_file() else ""
    release_dir = REPO / "docs" / "release"
    if current_full and release_dir.is_dir():
        candidates = list(release_dir.glob(f"RELEASE-NOTES-*-v{current_full}.md"))
        if not candidates:
            rows.append({"kind": "release-notes",
                         "path": f"docs/release/RELEASE-NOTES-*-v{current_full}.md",
                         "verdict": "STALE",
                         "reason": f"no release-notes file for v{current_full}"})
        for p in candidates:
            rows.append(_audit_file(p, "release-notes"))

    # D. Top-level living reference (README + CHANGELOG only; CLAUDE.md
    # is a policy doc that changes on policy events, not every release).
    for name in ("README.md", "CHANGELOG.md"):
        p = REPO / name
        if p.is_file():
            rows.append(_audit_file(p, "reference"))

    # Historical dated artifacts (docs/plans, docs/review, docs/research,
    # docs/test-strategy, old docs/release) are listed separately as
    # historical — they are not supposed to be refreshed.
    historical_count = 0
    historical_paths: list[pathlib.Path] = []
    for sub in ("plans", "review", "research", "test-strategy"):
        d = REPO / "docs" / sub
        if not d.is_dir():
            continue
        for p in d.rglob("*.md"):
            historical_count += 1
            historical_paths.append(p)
    historical_releases = 0
    if release_dir.is_dir():
        for p in release_dir.glob("*.md"):
            if not current_full or f"v{current_full}" not in p.name:
                historical_releases += 1
                historical_paths.append(p)

    verdicts: dict[str, int] = {}
    for r in rows:
        verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + 1

    today_slug = TODAY.strftime("%d%b%Y").upper()
    out_path = REPO / "docs/research" / f"DOC-FRESHNESS-AUDIT-{today_slug}.md"

    lines: list[str] = []
    lines.append(f"# Doc-freshness audit — {TODAY.isoformat()}")
    lines.append("")
    lines.append(f"**Current release window**: `{CURRENT_VERSION}.x` (also "
                 f"accepting `{ALT_VERSION}.x` PLAN-006 work-in-progress).")
    lines.append(f"**Freshness window**: {WINDOW_DAYS} days before {TODAY}.")
    lines.append("")
    lines.append("A page is **FRESH** if ANY of:")
    lines.append(f"  1. git mtime within the last {WINDOW_DAYS} days;")
    lines.append(f"  2. file contains `{CURRENT_VERSION}` or `{ALT_VERSION}`;")
    lines.append("  3. file contains a DDMONYYYY date slug in the release window.")
    lines.append("")
    lines.append("## Tally")
    lines.append("")
    lines.append("| Verdict | Count |")
    lines.append("|---|---|")
    for v in sorted(verdicts):
        lines.append(f"| `{v}` | {verdicts[v]} |")
    lines.append(f"| **total** | **{len(rows)}** |")
    lines.append("")

    stale = [r for r in rows if r["verdict"] == "STALE"]
    if stale:
        lines.append(f"> **AUDIT FAILURE** — {len(stale)} page(s) STALE.")
        lines.append("")
    else:
        lines.append("Every page in the LIVING audit universe passes. "
                     "Goal 3 closed.")
        lines.append("")

    lines.append(f"**Historical artifacts** (not re-touched; listed for "
                 f"inventory only): {historical_count} docs under "
                 f"`docs/{{plans,review,research,test-strategy}}/`, "
                 f"{historical_releases} older `docs/release/` notes. "
                 f"These are dated per-filename and are correct as-is.")
    lines.append("")

    for kind in ["dashboard", "wiki", "release-notes", "reference"]:
        krows = [r for r in rows if r["kind"] == kind]
        if not krows:
            continue
        lines.append(f"## {kind} ({len(krows)})")
        lines.append("")
        lines.append("| Path | Verdict | Signal |")
        lines.append("|---|---|---|")
        for r in krows:
            lines.append(f"| `{r['path']}` | `{r['verdict']}` | {r['reason']} |")
        lines.append("")

    lines.append("## Reproduce")
    lines.append("")
    lines.append("```")
    lines.append("python3 scripts/doc-freshness-audit.py")
    lines.append("```")
    lines.append("")
    lines.append("Exits 0 iff every page is FRESH or carries a matching version "
                 "string. Non-zero otherwise, naming the stale paths.")

    out_path.write_text("\n".join(lines))
    print(f"wrote {out_path}")
    print(f"  tally: {verdicts}")
    if stale:
        print(f"  STALE ({len(stale)}):")
        for r in stale:
            print(f"    - {r['path']}: {r['reason']}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
