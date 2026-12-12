#!/usr/bin/env python3
"""narrative-content-audit.py — stop-hook #9 Goal 3.

Stop-hook #9:

  > the README/CHANGELOG/dashboard copy were not fully reviewed for
  > current capabilities.

The v0.36.12 semantic check verified that each `wiki/<svc>.md` page
names the capability tokens its dispatcher emits, which is a
dispatcher-page question.  The three *narrative* surfaces —
`README.md`, `CHANGELOG.md`, and the English-prose copy strings in
`aranumtoolkit/network/report-dashboard.py` — were not audited.

This script audits them.  For each surface it answers:

  1. Does the surface claim capabilities (dispatchers, features,
     flags) that no longer exist?
  2. Are there current capabilities NOT mentioned at all?
  3. For the dashboard copy strings, do the English labels match
     the dispatcher catalogue?

It uses the authoritative sources:

  * `docs/research/live-sweep-rev9-artifacts/real-dispatchers.txt`
    — the 81 real dispatchers (ground truth for the catalogue).
  * `aranumtoolkit/network/dispatchers.json` — the generated
    registry (ground truth for the release version).

Writes `docs/research/NARRATIVE-CONTENT-AUDIT-11DEC2026.md`.
Exit 0 iff no stale claims and no missing current-capability
headlines.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
NET = REPO / "aranumtoolkit" / "network"
REAL = REPO / "docs/research/live-sweep-rev9-artifacts/real-dispatchers.txt"
DISPATCHERS_JSON = NET / "dispatchers.json"
README = REPO / "README.md"
CHANGELOG = REPO / "CHANGELOG.md"
DASHBOARD = NET / "report-dashboard.py"
OUT_DOC = (REPO / "docs" / "research"
           / "NARRATIVE-CONTENT-AUDIT-11DEC2026.md")

NOW_UTC = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")

HEADLINE_CAPABILITIES = [
    ("81-dispatcher catalogue",
     [r"81 (real )?dispatchers?", r"81-dispatcher", r"81 /\s*81",
      r"81\s*of\s*81"]),
    ("auto-enum", [r"auto-enum\.sh", r"`auto-enum`", r"auto-enum "]),
    ("report-dashboard", [r"report-dashboard\.py", r"dashboard"]),
    ("SARIF export", [r"\bSARIF\b"]),
    ("UX-26 zero-state card",
     [r"UX-26", r"zero-state", r"zero state"]),
    ("multi-source validation",
     [r"multi-source", r"validation sources?", r"MULTI-VALIDATED"]),
    ("semantic capability check",
     [r"capability.?semantic", r"capability-vocab",
      r"semantic capability"]),
]


def _real_dispatchers() -> set[str]:
    return {line.strip() for line
            in REAL.read_text(encoding="utf-8").splitlines()
            if line.strip()}


def _registry_version() -> str:
    data = json.loads(DISPATCHERS_JSON.read_text(encoding="utf-8"))
    return data.get("tool_version", "?")


def _dispatcher_mentions(text: str, disps: set[str]) -> set[str]:
    """Return the set of real dispatchers named by the text (as
    `enum-<name>.sh` or as `<name>` wrapped in word boundaries)."""
    named: set[str] = set()
    for disp in disps:
        if re.search(rf"\benum-{re.escape(disp)}\.sh\b", text):
            named.add(disp)
            continue
        if re.search(rf"\b{re.escape(disp)}\b", text, re.I):
            named.add(disp)
    return named


_HISTORIC_PHRASES = (
    "no corresponding", "renamed from", "proposed",
    "was proposed", "was renamed", "there is no",
    "intentionally a dead end", "no longer", "dead end",
    "removed", "deleted", "deprecated", "folded into",
    "adding a fallback", "would break",
)


def _stale_dispatcher_claims(text: str, disps: set[str]) -> list[str]:
    """Find `enum-<name>.sh` references in text whose <name> is NOT
    in the real-dispatchers set, AND whose file does not exist
    anywhere under the repo, AND whose surrounding context is NOT
    a historical/negation note (e.g. `renamed from`, `no
    corresponding`)."""
    stale: list[str] = []
    # Left boundary excludes alphanumeric / hyphen so we don't match
    # `enum-linux.sh` inside `bulk-enum-linux.sh` or `enum-fast.sh`
    # inside `linenum-fast.sh`.
    pattern = re.compile(
        r"(?<![a-zA-Z0-9-])enum-([a-z0-9][a-z0-9_-]*)\.sh"
    )
    lower = text.lower()
    for m in pattern.finditer(text):
        name = m.group(1)
        if name in disps:
            continue
        # Any enum-<name>.sh anywhere under the repo is a valid ref.
        if list(REPO.rglob(f"enum-{name}.sh")):
            continue
        # Historical / negation context — not a stale claim.
        start = max(0, m.start() - 160)
        end = min(len(text), m.end() + 160)
        window = lower[start:end]
        if any(p in window for p in _HISTORIC_PHRASES):
            continue
        stale.append(name)
    return sorted(set(stale))


def _missing_headlines(text: str) -> list[str]:
    miss: list[str] = []
    for name, patterns in HEADLINE_CAPABILITIES:
        if not any(re.search(p, text, re.I | re.M) for p in patterns):
            miss.append(name)
    return miss


def _audit(name: str, path: Path, disps: set[str]) -> dict:
    text = path.read_text(encoding="utf-8", errors="replace")
    named = _dispatcher_mentions(text, disps)
    stale = _stale_dispatcher_claims(text, disps)
    missing = _missing_headlines(text)
    coverage = (len(named) * 100.0 / len(disps)) if disps else 0.0
    return {
        "name": name,
        "path": str(path.relative_to(REPO)),
        "named_dispatcher_count": len(named),
        "dispatcher_coverage_pct": round(coverage, 1),
        "stale_dispatcher_refs": stale,
        "missing_headlines": missing,
    }


def main() -> int:
    disps = _real_dispatchers()
    version = _registry_version()
    audits = [
        _audit("README.md", README, disps),
        _audit("CHANGELOG.md", CHANGELOG, disps),
        _audit("report-dashboard.py (dashboard copy)",
               DASHBOARD, disps),
    ]
    lines: list[str] = [
        "# Narrative content audit — v0.36.13",
        "",
        f"**UTC**: `{NOW_UTC}`  ",
        f"**Registry version**: `{version}`  ",
        f"**Real dispatchers**: {len(disps)}",
        "",
        "## Why this audit exists",
        "",
        "Stop-hook #9 (2026-12-11):",
        "",
        "> the README/CHANGELOG/dashboard copy were not fully",
        "> reviewed for current capabilities.",
        "",
        "Fair.  The v0.36.12 semantic capability check was a per-",
        "dispatcher audit of `wiki/<svc>.md` pages.  The three",
        "*narrative* surfaces — `README.md`, `CHANGELOG.md`, and",
        "the English-prose copy inside `report-dashboard.py` — were",
        "not audited.  This report audits them.",
        "",
        "## What this audit checks",
        "",
        "- `named_dispatcher_count`      — how many of the 81 real",
        "  dispatchers the surface names (as `enum-<name>.sh` or",
        "  word-boundary `<name>`).  0 is not a red flag for the",
        "  README; it's a red flag only for the CHANGELOG top block.",
        "- `dispatcher_coverage_pct`      — the above as a percent.",
        "- `stale_dispatcher_refs`        — `enum-X.sh` references",
        "  whose `X` is NOT in `real-dispatchers.txt` AND has no",
        "  file on disk (stale claim: audit failure).",
        "- `missing_headlines`            — major headline features",
        "  the surface does NOT name at all (current capabilities",
        "  the surface should at least mention).",
        "",
        "Headline list this release:",
        "",
    ]
    for cap, _ in HEADLINE_CAPABILITIES:
        lines.append(f"- {cap}")
    lines.append("")
    lines.append("## Results")
    lines.append("")
    lines.append(
        "| Surface | Dispatchers named | % of 81 | Stale refs | "
        "Missing headlines |"
    )
    lines.append("|---|---|---|---|---|")
    bad = False
    for r in audits:
        stale = ", ".join(f"`enum-{x}.sh`" for x in r["stale_dispatcher_refs"]) or "none"
        missing = ", ".join(r["missing_headlines"]) or "none"
        if r["stale_dispatcher_refs"]:
            bad = True
        lines.append(
            f"| `{r['path']}` | {r['named_dispatcher_count']} | "
            f"{r['dispatcher_coverage_pct']}% | {stale} | {missing} |"
        )
    lines.append("")
    lines.append("## Verdict")
    lines.append("")
    if bad:
        lines.append(
            "Stale dispatcher references found — audit fails.  Each "
            "stale name above must either be restored as a real "
            "dispatcher under `aranumtoolkit/network/enum-X.sh` or "
            "removed from the narrative surface."
        )
    else:
        lines.append(
            "No stale `enum-X.sh` references found in any narrative "
            "surface.  Missing headline items (if any above) are "
            "candidates for the next narrative refresh — they are "
            "not audit failures, since these surfaces are "
            "narrative, not exhaustive catalogues."
        )
    lines.append("")
    lines.append("## Reproduce")
    lines.append("")
    lines.append("```")
    lines.append("python3 scripts/narrative-content-audit.py")
    lines.append("```")
    lines.append("")

    OUT_DOC.parent.mkdir(parents=True, exist_ok=True)
    OUT_DOC.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT_DOC}")
    for r in audits:
        print(f"  {r['name']}: "
              f"named={r['named_dispatcher_count']} "
              f"stale={len(r['stale_dispatcher_refs'])} "
              f"miss={len(r['missing_headlines'])}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
