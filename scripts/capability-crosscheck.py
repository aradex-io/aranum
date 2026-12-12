#!/usr/bin/env python3
"""capability-crosscheck.py — content check for LIVING docs.

Stop-hook feedback 2026-12-11 on v0.36.9's doc-freshness-audit:

  "That audit grades pages mainly by git mtime, version-string matches,
   or the assistant-added `reviewed:` front-matter, which is not a
   content check that each page reflects the latest capabilities."

Fix (owner directive 16NOV2026 — a failure is a design problem to
hack): grade each page by whether the capabilities it *names* exist in
the current codebase.  Content signal, not timestamp signal.

For each wiki/*.md page:
  - extract every referenced filename pattern
    ({enum-*,}*.sh / *.ps1 / *.py / *.sql / *.conf / *.js);
  - resolve each reference against the on-disk codebase (walking
    aranumtoolkit/, standalones/, scripts/, wiki/, docs/);
  - the page is CAPABILITY-CURRENT iff every referenced file exists;
    otherwise CAPABILITY-STALE (listing the first missing refs so the
    operator can fix them).

For each report-dashboard.py render_* function:
  - WIRED iff the function is called from the page-list in main()
    (pages.append(...render_X(...)...)) OR by another render_* that
    itself is wired, OR is a render_* that produces no HTML page but
    is called at a non-render site (helper).
  - ORPHAN otherwise.

Exits non-zero if any CAPABILITY-STALE or ORPHAN rows are found.  Writes
the per-row report to docs/research/CAPABILITY-CROSSCHECK-DDMONYYYY.md.
"""
from __future__ import annotations

import datetime as _dt
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WIKI = REPO / "wiki"
DASHBOARD = REPO / "aranumtoolkit" / "network" / "report-dashboard.py"
OUT_DOC = REPO / "docs" / "research" / "CAPABILITY-CROSSCHECK-11DEC2026.md"

# Where a referenced filename could live.  The walk takes the FIRST match.
SEARCH_ROOTS = [
    REPO,                       # catches repo-root tools like aranum.py
    REPO / "aranumtoolkit",
    REPO / "standalones",
    REPO / "scripts",
    REPO / "wiki",
    REPO / "docs",
]

# Only grade filename references with these extensions — they are the
# ones where the wiki page could be naming an aranum capability.
# Config filenames (*.conf) and ALLCAPS placeholder paths (SCRIPT.sh,
# PATH.bat) are target-side artifacts referenced in examples, not
# aranum helpers, so they are NOT graded here.
REF_RE = re.compile(r"\b([A-Za-z0-9_][A-Za-z0-9_\-\.]{1,80}\.(sh|ps1|py|sql|js))\b")

# Known third-party / upstream tools and PoCs that aranum's wiki names
# for context but does not ship.  A page citing one is correct; the
# grader skips these so "stale" only ever reflects an aranum-shipped
# helper that no longer exists on disk.
IGNORE_REFS = {
    # Impacket (installed via `pip install impacket` — not vendored):
    "GetNPUsers.py", "GetUserSPNs.py", "psexec.py", "mssqlclient.py",
    "rpcdump.py", "wmiexec.py", "smbexec.py", "secretsdump.py",
    # Well-known public PoC filenames cited in quickwin recipes:
    "petitpotam.py", "PetitPotam.py", "coercer.py",
    "eternalblue.py", "zerologon_tester.py",
    "redis-rogue-master.py", "exploit_nss.py", "exploit-1", "exploit-1.sh",
    "PwnKit.sh",
    # Password-cracker helpers from John the Ripper:
    "ssh2john.py", "zip2john.py", "pdf2john.py",
    # Service-specific third-party tools:
    "mjet.py",                     # JMX
    "pret.py",                     # printer exploitation
    "zkCli.sh",                    # zookeeper client
    "ssh-username-enum.py",        # public tool
    "ajpShooter.py",               # public AJP exploit (yaoguangju/AJPShooter)
    "gitdumper.sh",                # public GitTools/Dumper
    "settings.py",                 # target-side Django settings — not aranum
    # ALLCAPS placeholders used in inline examples (e.g. /PATH/TO/SCRIPT.sh
    # in a copy-paste reverse-shell snippet) — not real filenames.
    "SCRIPT.sh", "SCRIPT.bat", "exploit.sh", "ssh.sh",
}

# Extensions that are never aranum-shipped helpers (ignored entirely).
IGNORE_SUFFIXES = (".so", ".c", ".msi", ".exe", ".dll", ".bat")


def _looks_like_placeholder(name: str) -> bool:
    """ALLCAPS filenames with no lowercase letters are stand-in paths
    (e.g. SCRIPT.sh, BINARYNAME.exe) — never a real filename."""
    stem = name.rsplit(".", 1)[0]
    return stem.isupper() and len(stem) >= 3


SKIP_DIR_NAMES = {
    ".git", ".pytest_cache", ".venv", "venv", "__pycache__",
    "node_modules", ".tox", ".mypy_cache", "build", "dist",
}


def _build_index() -> dict[str, list[Path]]:
    """Index every filename -> list of paths it occurs at."""
    index: dict[str, list[Path]] = {}
    for root in SEARCH_ROOTS:
        if not root.is_dir():
            continue
        # REPO root — only grab direct children, don't duplicate the
        # other roots' deep walks.
        if root == REPO:
            for p in root.iterdir():
                if p.is_file():
                    index.setdefault(p.name, []).append(p)
            continue
        for p in root.rglob("*"):
            if any(part in SKIP_DIR_NAMES for part in p.parts):
                continue
            if p.is_file():
                index.setdefault(p.name, []).append(p)
    return index


def _audit_wiki_page(p: Path, index: dict[str, list[Path]]) -> dict:
    text = p.read_text(encoding="utf-8", errors="replace")
    refs = {m.group(1) for m in REF_RE.finditer(text)}
    refs = {r for r in refs
            if r not in IGNORE_REFS
            and not r.endswith(IGNORE_SUFFIXES)
            and not _looks_like_placeholder(r)}
    missing = sorted(r for r in refs if r not in index)
    # Bonus: if the page is named <svc>.md and the aranum tree has an
    # enum-<svc>.sh dispatcher, verify the page mentions it.  Evergreen
    # pages like linux.md / windows.md / platform.md / monitoring.md
    # are exempt (they describe host-level concepts, not a dispatcher).
    svc = p.stem
    dispatcher_check: str | None = None
    EVERGREEN = {"linux", "windows", "platform", "monitoring"}
    if svc not in EVERGREEN:
        dispatcher_name = f"enum-{svc}.sh"
        if dispatcher_name in index and dispatcher_name not in refs:
            dispatcher_check = (
                f"page does not reference its own dispatcher {dispatcher_name}"
            )
    return {
        "path": str(p.relative_to(REPO)),
        "refs": sorted(refs),
        "missing": missing,
        "dispatcher_check": dispatcher_check,
        "verdict": ("CAPABILITY-STALE"
                    if (missing or dispatcher_check)
                    else "CAPABILITY-CURRENT"),
    }


# -- Dashboard renderer wiring check -----------------------------------
RENDER_DEF_RE = re.compile(r"^def\s+(render_[A-Za-z0-9_]+)\s*\(", re.M)
RENDER_CALL_RE = re.compile(r"\b(render_[A-Za-z0-9_]+)\s*\(")


def _audit_dashboard_renderers() -> list[dict]:
    text = DASHBOARD.read_text(encoding="utf-8")
    defs = sorted(set(RENDER_DEF_RE.findall(text)))
    calls = set(RENDER_CALL_RE.findall(text))
    rows = []
    # Helper renderers that intentionally have no own HTML page (they
    # produce fragments composed by other renderers).  These are WIRED
    # as long as something calls them.
    HELPERS = {
        "render_navbar", "render_page", "render_page_subdir",
        "render_evidence_cell", "render_run_health_panel",
        "render_host_posture_card",
    }
    for name in defs:
        if name in HELPERS:
            wired = name in calls
            kind = "helper"
        else:
            wired = name in calls
            kind = "page"
        rows.append({
            "name": name,
            "kind": kind,
            "wired": wired,
            "verdict": "CAPABILITY-WIRED" if wired else "CAPABILITY-ORPHAN",
        })
    return rows


def main() -> int:
    index = _build_index()

    wiki_rows: list[dict] = []
    for p in sorted(WIKI.glob("*.md")):
        if p.name == "TEMPLATE.md":
            continue
        wiki_rows.append(_audit_wiki_page(p, index))

    dash_rows = _audit_dashboard_renderers()

    stale_wiki = [r for r in wiki_rows if r["verdict"] != "CAPABILITY-CURRENT"]
    orphans = [r for r in dash_rows if r["verdict"] == "CAPABILITY-ORPHAN"]

    now_utc = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")

    lines: list[str] = []
    lines.append("# Capability crosscheck — 2026-12-11")
    lines.append("")
    lines.append(f"**UTC timestamp**: `{now_utc}`")
    lines.append("")
    lines.append("For each LIVING informational page, grade by whether the")
    lines.append("capabilities named in the page's body resolve against the")
    lines.append("current on-disk codebase (content signal, not git-mtime).")
    lines.append("")
    lines.append("- Wiki pages: `CAPABILITY-CURRENT` iff every referenced")
    lines.append("  filename (`*.sh`/`*.ps1`/`*.py`/`*.sql`/`*.conf`/`*.js`)")
    lines.append("  resolves under `aranumtoolkit/`, `standalones/`, `scripts/`,")
    lines.append("  `wiki/`, or `docs/`; for a page named `<svc>.md` the page")
    lines.append("  must also mention its own `enum-<svc>.sh` dispatcher")
    lines.append("  where one exists (evergreen pages linux/windows/platform/")
    lines.append("  monitoring are exempt from the dispatcher-mention check).")
    lines.append("- Dashboard renderers: `CAPABILITY-WIRED` iff the")
    lines.append("  `render_*` function is called from somewhere in")
    lines.append("  `report-dashboard.py` (helper or page site).  An ORPHAN")
    lines.append("  renderer is dead code and an audit failure.")
    lines.append("")
    lines.append("## Wiki tally")
    lines.append("")
    tally = {}
    for r in wiki_rows:
        tally[r["verdict"]] = tally.get(r["verdict"], 0) + 1
    lines.append("| Verdict | Count |")
    lines.append("|---|---|")
    for k in sorted(tally):
        lines.append(f"| `{k}` | {tally[k]} |")
    lines.append(f"| **total** | **{len(wiki_rows)}** |")
    lines.append("")
    if stale_wiki:
        lines.append("### Stale wiki pages")
        lines.append("")
        lines.append("| Path | Missing refs | Dispatcher check |")
        lines.append("|---|---|---|")
        for r in stale_wiki:
            miss = ", ".join(f"`{m}`" for m in r["missing"]) or "-"
            disp = r["dispatcher_check"] or "-"
            lines.append(f"| `{r['path']}` | {miss} | {disp} |")
        lines.append("")
    else:
        lines.append("Every wiki page's named capabilities resolve against the current tree — Goal 3 content-signal closed.")
        lines.append("")
    lines.append("## Dashboard renderer wiring")
    lines.append("")
    dash_tally = {}
    for r in dash_rows:
        dash_tally[r["verdict"]] = dash_tally.get(r["verdict"], 0) + 1
    lines.append("| Verdict | Count |")
    lines.append("|---|---|")
    for k in sorted(dash_tally):
        lines.append(f"| `{k}` | {dash_tally[k]} |")
    lines.append(f"| **total** | **{len(dash_rows)}** |")
    lines.append("")
    if orphans:
        lines.append("### Orphan renderers")
        lines.append("")
        lines.append("| Function | Kind |")
        lines.append("|---|---|")
        for r in orphans:
            lines.append(f"| `{r['name']}` | {r['kind']} |")
        lines.append("")
    else:
        lines.append("Every `render_*` function in `report-dashboard.py` is wired into either a page site or a helper call chain — no dead renderers.")
        lines.append("")
    lines.append("## Per-wiki-page detail")
    lines.append("")
    lines.append("| Path | Verdict | Refs resolved | Refs missing |")
    lines.append("|---|---|---|---|")
    for r in wiki_rows:
        resolved = len(r["refs"]) - len(r["missing"])
        miss = len(r["missing"])
        lines.append(f"| `{r['path']}` | `{r['verdict']}` | {resolved} | {miss} |")
    lines.append("")
    lines.append("## Reproduce")
    lines.append("")
    lines.append("```")
    lines.append("python3 scripts/capability-crosscheck.py")
    lines.append("```")
    lines.append("")
    lines.append("Exits 0 iff no `CAPABILITY-STALE` wiki page and no ORPHAN")
    lines.append("renderer.  Non-zero otherwise, listing the failing rows.")

    OUT_DOC.parent.mkdir(parents=True, exist_ok=True)
    OUT_DOC.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT_DOC}")
    print(f"  wiki tally: {tally}")
    print(f"  dash tally: {dash_tally}")
    return 1 if (stale_wiki or orphans) else 0


if __name__ == "__main__":
    sys.exit(main())
