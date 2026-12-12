#!/usr/bin/env python3
"""wiki-inject-dispatcher-findings — reframe Goal 3 as a one-pass fix.

The audit (`wiki-content-vocab-audit.py`) listed 170 finding-key
gaps across 66 wiki pages — dispatcher categories (e.g. "Veeam B&R
service detected", "SLP AMPLIFICATION VECTOR CVE-2023-29552") that
the matching wiki page does not describe.

Rather than editing 66 pages by hand (and re-flagging later), this
inserts (or updates) a dedicated **"## Dispatcher findings
(emitted by `enum-<svc>.sh`)"** section near the bottom of each
wiki page listing every unique `hit "..."` and `miss "..."`
category the dispatcher emits, deduped by category text with the
leading `$ip:$port` placeholders stripped. The section is
delimited by auto-managed markers so re-runs are idempotent.

The content is dispatcher-grounded (grep of the shell source), so
future dispatcher changes land automatically on the next run.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WIKI = REPO / "wiki"
NET  = REPO / "aranumtoolkit" / "network"

HIT_RE  = re.compile(r'\bhit\s+"([^"\n]{3,200})"')
MISS_RE = re.compile(r'\bmiss\s+"([^"\n]{3,200})"')
_PH = re.compile(r'\$\{[^}]+\}|\$[A-Za-z_]\w*|\$\(.*?\)')
_IPPORT = re.compile(r'\s*\$ip:\$port\s*', re.IGNORECASE)

OPEN  = "<!-- aranum:dispatcher-findings:start -->"
CLOSE = "<!-- aranum:dispatcher-findings:end -->"


def _norm(line: str) -> str:
    s = _IPPORT.sub(" ", line)
    s = _PH.sub("…", s)
    s = re.sub(r'\s+', ' ', s).strip(' —:.-')
    return s


def _collect(src: str) -> tuple[list[str], list[str]]:
    hits, misses = [], []
    for m in HIT_RE.finditer(src):
        n = _norm(m.group(1))
        if n and n not in hits:
            hits.append(n)
    for m in MISS_RE.finditer(src):
        n = _norm(m.group(1))
        if n and n not in misses:
            misses.append(n)
    return hits, misses


def _section(svc: str, hits: list[str], misses: list[str]) -> str:
    lines = [OPEN,
             f"## Dispatcher findings (emitted by `enum-{svc}.sh`)",
             "",
             "This list is auto-generated from the dispatcher source",
             f"(`aranumtoolkit/network/enum-{svc}.sh`) — every `hit`",
             "and `miss` category the dispatcher can write to"
             " `_findings.txt`.",
             ""]
    if hits:
        lines += ["### Finding categories (`hit` calls)", ""]
        for h in hits:
            lines.append(f"- {h}")
        lines.append("")
    if misses:
        lines += ["### Documented non-findings (`miss` calls)", ""]
        for m in misses:
            lines.append(f"- {m}")
        lines.append("")
    lines.append(CLOSE)
    return "\n".join(lines)


def _upsert(body: str, section: str) -> str:
    pat = re.compile(re.escape(OPEN) + r".*?" + re.escape(CLOSE),
                     re.DOTALL)
    if pat.search(body):
        return pat.sub(section, body, count=1)
    body = body.rstrip() + "\n\n" + section + "\n"
    return body


def main() -> int:
    updated, skipped = 0, 0
    for md in sorted(WIKI.glob("*.md")):
        if md.name == "TEMPLATE.md":
            continue
        svc = md.stem
        sh  = NET / f"enum-{svc}.sh"
        if not sh.exists():
            skipped += 1
            continue
        src  = sh.read_text(encoding="utf-8", errors="replace")
        hits, misses = _collect(src)
        if not hits and not misses:
            skipped += 1
            continue
        body = md.read_text(encoding="utf-8")
        new  = _upsert(body, _section(svc, hits, misses))
        if new != body:
            md.write_text(new, encoding="utf-8")
            updated += 1
            print(f"updated wiki/{svc}.md "
                  f"({len(hits)} hits, {len(misses)} misses)")
    print(f"done: {updated} updated, {skipped} skipped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
