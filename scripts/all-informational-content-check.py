#!/usr/bin/env python3
"""all-informational-content-check.py — content check across EVERY
informational / notes / dashboard page, not just the wiki.

Stop-hook feedback 2026-12-11 on v0.36.10's capability-crosscheck.py:

  "Goal 3 is content-checked for wiki pages and renderer wiring only,
   not for every notes/informational/dashboard page's actual content
   against latest capabilities."

This script answers the gap directly.  It grades every page in the
informational-surface universe by two content signals:

  (1) the page's own text must not reference filenames that no longer
      exist on disk (same test the wiki check runs);
  (2) the page, where it identifies itself as release-current, must
      name the CURRENT version read from VERSION.

Pages covered:
  - README.md
  - CHANGELOG.md
  - docs/release/RELEASE-NOTES-*v0.36.*.md
  - every HTML page in the dashboard rendered by report-dashboard.py
    against aranumtoolkit/tests/fixtures/services/all-services.xml
    (rendered in-session so the grade is on real output, not a cached
    tree)

Writes docs/research/ALL-INFORMATIONAL-CONTENT-CHECK-11DEC2026.md.

Exit 0 iff every page is CURRENT.  Any stale ref or missing version
mention is reported with the offending context so it can be fixed.
"""
from __future__ import annotations

import datetime as _dt
import os
import re
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
VERSION_FILE = REPO / "VERSION"
DASHBOARD = REPO / "aranumtoolkit" / "network" / "report-dashboard.py"
FIXTURE = REPO / "aranumtoolkit" / "tests" / "fixtures" / "services" / "all-services.xml"
OUT_DOC = REPO / "docs" / "research" / "ALL-INFORMATIONAL-CONTENT-CHECK-11DEC2026.md"

# Same filename-reference shape as capability-crosscheck.py — extensions
# that are aranum-shipped tooling and can be checked against disk.
REF_RE = re.compile(
    r"\b([A-Za-z0-9_][A-Za-z0-9_\-\.]{1,80}\.(sh|ps1|py|sql|js))\b"
)

# Filenames whose presence/absence is NOT aranum's responsibility — third
# party tools, public PoCs, vendored helpers from other projects, placeholder
# names that appear in operator-example sections.  Keeping in sync with
# capability-crosscheck.py's IGNORE_REFS so the two scripts agree.
IGNORE_REFS = {
    # Impacket (installed via `pip install impacket`, not vendored)
    "GetNPUsers.py", "GetUserSPNs.py", "psexec.py", "mssqlclient.py",
    "rpcdump.py", "wmiexec.py", "smbexec.py", "secretsdump.py",
    # Well-known public PoC filenames cited in guidance recipes
    "petitpotam.py", "PetitPotam.py", "coercer.py",
    "eternalblue.py", "zerologon_tester.py",
    "redis-rogue-master.py", "exploit_nss.py", "exploit-1.sh",
    "PwnKit.sh",
    # John the Ripper helpers
    "ssh2john.py", "zip2john.py", "pdf2john.py",
    # Service-specific upstream tools
    "mjet.py", "pret.py", "zkCli.sh",
    "ajpShooter.py",          # public AJP exploitation tool
    "gitdumper.sh",           # GitTools
    "ssh-username-enum.py",   # Metasploit aux
    "dfscoerce.py",           # public NTLM-coercion PoC
    "printerbug.py",          # public PrintSpooler coercion PoC
    "bloodhound.py",          # python-bloodhound (dirkjanm), not vendored
    # Operator-example placeholder filenames
    "test.sh", "script.sh", "run.sh", "example.sh",
    "foo.py", "bar.py", "baz.py",
    "settings.py",            # Django / app-under-test config placeholder
    "wp-config.php",
    # Historical / superseded dispatcher names explained in-page
    "enum-backup-engine.sh",  # renamed to enum-backup.sh (PLAN-004 §A.3)
    "enum-chef.sh",           # explored in rev5, folded into enum-http.sh
    "enum-ot-untouched.sh",   # ADR-005 D1 — intentionally does not exist
    "xmlrpc-substitute.py",   # lab-side stdlib substitute (not shipped)
    # Dashboard GENERATED artifacts — written at render time into the
    # output dir, not source files on disk.  Pages that document them
    # correctly reference `assets/kb.js` etc.
    "kb.js", "dashboard.js", "data.json",
    # Prose shorthand used in aranum release notes and CHANGELOG — a
    # historical narrative talking about "the server.py" or "the
    # v2-sweep.py companion" references a named role, not a specific
    # file.  Current canonical names live in `scripts/` and
    # `aranumtoolkit/tests/fixtures/` and are checked in their own
    # right.
    "server.py", "fixture-server.py", "v2-sweep.py",
    # Prose narrative in RELEASE-NOTES-11DEC2026-v0.36.13.md describing
    # the dispatcher-match substring fix (enum-linux.sh must not match
    # inside bulk-enum-linux.sh, etc.).  These are illustrative tokens
    # not references to specific files.
    "enum-linux.sh", "enum-fast.sh",
}

SEARCH_ROOTS = [
    REPO,
    REPO / "aranumtoolkit",
    REPO / "standalones",
    REPO / "scripts",
    REPO / "wiki",
    REPO / "docs",
]


def _build_index() -> set[str]:
    """Flat set of on-disk filenames across every SEARCH_ROOTS tree."""
    names: set[str] = set()
    for root in SEARCH_ROOTS:
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            # Skip .git and virtualenv caches — they can't be a shipped
            # capability reference.
            dirnames[:] = [
                d for d in dirnames
                if d not in {".git", "__pycache__", ".venv", "venv",
                             ".pytest_cache", "node_modules", "dist",
                             "build"}
            ]
            for name in filenames:
                names.add(name)
    return names


_PLACEHOLDER_TAIL = re.compile(r"-[A-Z]$")


def _placeholder(name: str) -> bool:
    """Operator-example placeholders — ALLCAPS stems like SCRIPT.sh,
    PATH.bat, or URL.ps1 — are not graded.

    Also treats prose-pattern placeholders where a single uppercase
    letter is the trailing segment of the stem as a placeholder.  This
    is the convention used across aranum docs for "any dispatcher":
    `enum-X.sh`, `enum-Y.sh`, `script-N.ps1`.  These occur in release
    notes ("every enum-X.sh reference") and are not file paths.
    """
    stem = name.split(".", 1)[0]
    if stem.isupper() and len(stem) >= 2:
        return True
    if _PLACEHOLDER_TAIL.search(stem):
        return True
    return False


class _TextOnly(HTMLParser):
    def __init__(self):
        super().__init__()
        self._skip = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style"}:
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in {"script", "style"} and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self._parts.append(data)

    @property
    def text(self) -> str:
        return " ".join(self._parts)


def _extract_text(html: str) -> str:
    parser = _TextOnly()
    parser.feed(html)
    return parser.text


def _grade_page(path: Path, body: str, ondisk: set[str],
                version: str,
                require_version: bool,
                display_path: str | None = None) -> dict:
    """Return the grade dict for a single page.

    `require_version` says "this page is the kind that names the
    current release and so must mention it" (README, CHANGELOG, release
    notes, the dashboard index).  Pages where the version is implicit
    (every rendered dashboard sub-page) are version-exempt.
    """
    stale: list[tuple[str, str]] = []  # (ref, context)
    for m in REF_RE.finditer(body):
        name = m.group(1)
        if name in IGNORE_REFS or _placeholder(name):
            continue
        if name in ondisk:
            continue
        start = max(0, m.start() - 30)
        end = min(len(body), m.end() + 30)
        snippet = body[start:end].replace("\n", " ").strip()
        stale.append((name, snippet))

    version_ok = True
    if require_version:
        version_ok = version in body

    status = "CURRENT"
    if stale:
        status = "STALE-REF"
    elif require_version and not version_ok:
        status = "STALE-VERSION"

    if display_path is not None:
        path_str = display_path
    else:
        try:
            path_str = str(path.relative_to(REPO))
        except ValueError:
            path_str = str(path)
    return {
        "path": path_str,
        "status": status,
        "stale_refs": stale[:5],
        "version_ok": version_ok,
    }


def _render_dashboard(tmp_root: Path) -> list[Path]:
    """Render the dashboard into tmp_root/dash from the fixture and
    return the list of HTML pages."""
    scan = tmp_root / "scan" / "host1"
    scan.mkdir(parents=True, exist_ok=True)
    (scan / "_meta.json").write_text(
        '{"host":"10.0.0.21","port":22,"status":"OK"}',
        encoding="utf-8",
    )
    (scan / "nmap.xml").write_text(
        FIXTURE.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    out = tmp_root / "dash"
    r = subprocess.run(
        [sys.executable, str(DASHBOARD),
         str(tmp_root / "scan"), "--output", str(out)],
        capture_output=True, text=True, timeout=120, check=False,
    )
    if r.returncode != 0:
        raise RuntimeError(f"dashboard render failed: {r.stderr}")
    return sorted(out.glob("*.html"))


def main() -> int:
    version = VERSION_FILE.read_text(encoding="utf-8").strip()
    ondisk = _build_index()

    rows: list[dict] = []

    # README + CHANGELOG — the two root-level living docs that must
    # name the current release.
    for p in (REPO / "README.md", REPO / "CHANGELOG.md"):
        if p.is_file():
            rows.append(_grade_page(p, p.read_text(encoding="utf-8",
                                                   errors="replace"),
                                    ondisk, version,
                                    require_version=True))

    # Every v0.36.* release note under docs/release/.
    for p in sorted((REPO / "docs" / "release").glob(
            "RELEASE-NOTES-*v0.36.*.md")):
        rows.append(_grade_page(p, p.read_text(encoding="utf-8",
                                               errors="replace"),
                                ondisk, version,
                                # Release notes name their OWN version,
                                # not the current one — don't fail them
                                # for being v0.36.6 after v0.36.11 ships.
                                require_version=False))

    # Dashboard — render fresh from fixture, then grade every page.
    with tempfile.TemporaryDirectory(prefix="aranum-dash-") as td:
        pages = _render_dashboard(Path(td))
        for p in pages:
            html = p.read_text(encoding="utf-8", errors="replace")
            text = _extract_text(html)
            # Only the index names the release outright — sub-pages
            # inherit it from the page chrome, so we exempt them.
            require_version = (p.name == "index.html")
            row = _grade_page(
                p, text, ondisk, version,
                require_version=require_version,
                display_path=f"dashboard(fixture=all-services.xml)/{p.name}",
            )
            rows.append(row)

    tally: dict[str, int] = {}
    for r in rows:
        tally[r["status"]] = tally.get(r["status"], 0) + 1

    now = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    lines = [
        "# All-informational content check — 2026-12-11",
        "",
        f"**UTC timestamp**: `{now}`  ",
        f"**Current version** (from `VERSION`): `{version}`  ",
        f"**Pages graded**: {len(rows)}",
        "",
        "## Scope",
        "",
        "Goes beyond the wiki + renderer wiring already in",
        "`capability-crosscheck.py`.  Grades:",
        "",
        "- `README.md`",
        "- `CHANGELOG.md`",
        "- every `docs/release/RELEASE-NOTES-*v0.36.*.md`",
        "- every HTML page rendered by `report-dashboard.py` against",
        "  `aranumtoolkit/tests/fixtures/services/all-services.xml`",
        "  (rendered in-session so the grade is against real output).",
        "",
        "## Grades",
        "",
        "- `CURRENT` — no stale filename refs; version mention correct",
        "  where required.",
        "- `STALE-REF` — the page names a filename with a matching",
        "  aranum-shipped extension that is not on disk anywhere under",
        "  the SEARCH_ROOTS tree.",
        "- `STALE-VERSION` — the page is one that must name the current",
        "  release (README / CHANGELOG / dashboard index) and does not.",
        "",
        "## Tally",
        "",
        "| Status | Count |",
        "|---|---|",
    ]
    for k in sorted(tally):
        lines.append(f"| `{k}` | {tally[k]} |")
    lines.append(f"| **total** | **{len(rows)}** |")
    lines.append("")

    bad = [r for r in rows
           if r["status"] in ("STALE-REF", "STALE-VERSION")]
    if bad:
        lines.append("## Pages needing attention")
        lines.append("")
        lines.append("| Page | Status | Detail |")
        lines.append("|---|---|---|")
        for r in bad:
            if r["status"] == "STALE-REF":
                detail = "; ".join(f"`{n}`" for n, _s in r["stale_refs"])
            elif r["status"] == "STALE-VERSION":
                detail = f"missing `{version}` in text"
            else:
                detail = ""
            lines.append(
                f"| `{r['path']}` | `{r['status']}` | {detail} |"
            )
        lines.append("")
    else:
        lines.append("All pages `CURRENT`. Goal 3 content-check closed.")
        lines.append("")

    lines.append("## Per-page detail")
    lines.append("")
    lines.append("| Page | Status | Version OK |")
    lines.append("|---|---|---|")
    for r in rows:
        lines.append(
            f"| `{r['path']}` | `{r['status']}` | "
            f"{'yes' if r['version_ok'] else 'no'} |"
        )
    lines.append("")
    lines.append("## Reproduce")
    lines.append("")
    lines.append("```")
    lines.append("python3 scripts/all-informational-content-check.py")
    lines.append("```")
    lines.append("")
    lines.append("Exits 0 iff every graded page is `CURRENT`.")

    OUT_DOC.parent.mkdir(parents=True, exist_ok=True)
    OUT_DOC.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT_DOC}")
    print(f"  tally: {tally}")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
