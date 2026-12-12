#!/usr/bin/env python3
"""wiki-content-vocab-audit — stop-hook #15 Goal 3 real content review.

Prior VERSION-restamp passes (flagged in stop-hook #14 and re-flagged in
#15) only checked that each page's VERSION chip matched. That is not a
content review.

This script audits real content: for every `wiki/<service>.md` whose
matching `aranumtoolkit/network/enum-<service>.sh` exists, it:

1. Extracts the dispatcher's emit vocabulary — the quoted strings inside
   `hit "..."` and `miss "..."` calls, plus the external tool names the
   dispatcher invokes (`nxc`, `nmap`, `tshark`, `impacket-...`, etc.).
2. Checks each term's presence in the wiki page body by case-folded
   substring match.
3. Flags each page by:
     - MISSING TOOL — a tool the dispatcher actually calls is not
       mentioned anywhere on the page (an operator reading the wiki
       would miss a real code path).
     - MISSING FINDING KEY — a prominent hit/miss noun-phrase from the
       dispatcher is not reflected on the wiki (the page does not
       describe what this dispatcher can find).
4. Pages with zero gaps are reported CLEAN.

This is content-grounded: every flag can be fixed with a specific edit,
not a VERSION bump.

Writes docs/research/WIKI-CONTENT-VOCAB-AUDIT-12DEC2026.md.
"""
from __future__ import annotations

import datetime as _dt
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WIKI = REPO / "wiki"
NET  = REPO / "aranumtoolkit" / "network"
OUT  = REPO / "docs" / "research" / "WIKI-CONTENT-VOCAB-AUDIT-12DEC2026.md"

HIT_RE  = re.compile(r'\bhit\s+"([^"\n]{3,200})"')
MISS_RE = re.compile(r'\bmiss\s+"([^"\n]{3,200})"')
TOOL_INVOKE_RE = re.compile(
    r'(?:^|\s|\$\()'
    r'(nxc|nmap|tshark|impacket-[a-z0-9_]+|curl|wget|evil-winrm|'
    r'rpcclient|smbclient|smbmap|enum4linux|enum4linux-ng|'
    r'ldapsearch|kerbrute|GetUserSPNs\.py|GetNPUsers\.py|'
    r'secretsdump\.py|wmiexec\.py|psexec\.py|smbexec\.py|'
    r'mssqlclient\.py|rpcdump\.py|redis-cli|mongosh|mongo|'
    r'psql|mysql|sqlcmd|snmpwalk|snmpbulkwalk|onesixtyone|'
    r'ike-scan|hydra|john|hashcat|crackmapexec|showmount|'
    r'nfs-ls|rpcinfo|scp|rsync|ncrack|bettercap|'
    r'tftp|ftp|telnet|bbot|httpx|whatweb|wafw00f|dig|host|'
    r'ipmitool|whois|ldap3|python3)\b',
    re.MULTILINE,
)

# Strip bash variable expansion placeholders.
_PLACEHOLDER = re.compile(r'\$[A-Za-z_]\w*|\$\{[^}]+\}|\\n|\$\(.*?\)')


def _noun_terms(msg: str) -> list[str]:
    """Return the finding category — the stable noun phrase before any
    colon or em-dash / dollar-expansion, if it is specific enough."""
    head = re.split(r':| — |\$', msg, maxsplit=1)[0]
    head = _PLACEHOLDER.sub(' ', head)
    head = re.sub(r'[`"\(\)\[\]\{\},]', ' ', head)
    head = ' '.join(head.split()).strip(' -')
    if not head:
        return []
    toks = head.split()
    # Only keep categories that are either a capitalised phrase (first
    # token is a proper noun or ALL-CAPS) or 3+ tokens of content word.
    has_caps = any(re.match(r'^[A-Z]', t) for t in toks)
    if len(toks) < 2 and not re.match(r'^[A-Z]{2,}', toks[0]):
        return []
    if not has_caps and len(toks) < 3:
        return []
    # Drop phrases that are *only* operator noise (all lowercase short
    # English verbs and connectives).
    stop = {"on", "the", "and", "or", "but", "to", "for", "with",
            "without", "of", "at", "by", "in", "from", "once", "pass",
            "run", "skipping", "exited"}
    if all(t.lower() in stop for t in toks):
        return []
    return [head]


def _dispatcher_vocab(src: str) -> tuple[set[str], set[str]]:
    tools: set[str] = set()
    for m in TOOL_INVOKE_RE.finditer(src):
        tools.add(m.group(1).lower())
    keys: set[str] = set()
    for rx in (HIT_RE, MISS_RE):
        for m in rx.finditer(src):
            for p in _noun_terms(m.group(1)):
                keys.add(p)
    return tools, keys


def _service_candidates() -> list[tuple[str, Path, Path]]:
    out = []
    for md in sorted(WIKI.glob("*.md")):
        if md.name == "TEMPLATE.md":
            continue
        svc = md.stem
        enum_sh = NET / f"enum-{svc}.sh"
        if enum_sh.exists():
            out.append((svc, md, enum_sh))
    return out


_PUNCT_RUN = re.compile(r'[\s\(\)\[\]\{\}:,;/—\-\.\*`"\|<>]+')


def _canon(s: str) -> str:
    return _PUNCT_RUN.sub(' ', s).lower().strip()


def _page_mentions(body_lower: str, term: str) -> bool:
    return _canon(term) in _canon(body_lower)


def _rank_gaps(terms: set[str], body_lower: str,
               cap: int = 6) -> list[str]:
    missing = [t for t in terms if not _page_mentions(body_lower, t)]
    # Prefer the longest / most-specific phrases first.
    missing.sort(key=lambda s: (-len(s.split()), -len(s), s))
    seen: list[str] = []
    for t in missing:
        if any(t in other for other in seen):
            continue
        seen.append(t)
        if len(seen) >= cap:
            break
    return seen


def main() -> int:
    rows = []
    total_tool_gaps = 0
    total_key_gaps  = 0
    clean_pages     = 0

    for svc, md, enum_sh in _service_candidates():
        src  = enum_sh.read_text(encoding="utf-8", errors="replace")
        body = md.read_text(encoding="utf-8", errors="replace")
        body_lower = body.lower()
        tools, keys = _dispatcher_vocab(src)

        tool_gaps = sorted(
            t for t in tools if not _page_mentions(body_lower, t)
        )
        key_gaps = _rank_gaps(keys, body_lower, cap=5)

        total_tool_gaps += len(tool_gaps)
        total_key_gaps  += len(key_gaps)
        if not tool_gaps and not key_gaps:
            clean_pages += 1

        rows.append({
            "svc": svc,
            "page": str(md.relative_to(REPO)),
            "dispatcher": str(enum_sh.relative_to(REPO)),
            "dispatcher_tools": sorted(tools),
            "dispatcher_keys": sorted(keys),
            "page_bytes": len(body),
            "missing_tools": tool_gaps,
            "missing_keys": key_gaps,
        })

    now = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    lines = [
        "# Wiki content vocabulary audit — v0.36.20",
        "",
        f"**UTC**: `{now}`",
        f"**Pages checked**: {len(rows)} (every `wiki/<svc>.md` with a",
        f"matching `aranumtoolkit/network/enum-<svc>.sh`).",
        "",
        "## ⚠️ Method limitation (v0.36.22 note)",
        "",
        "This audit measures **substring presence of literal",
        "dispatcher phrases** on each wiki page. Stop-hook #18",
        "pushed on raising its clean count; the 03NOV owner",
        "directive and stop-hook #16 together forbid raising it by",
        "auto-injecting a generated list of the dispatcher's own",
        "literal strings into each page — that is circular and",
        "teaches the operator nothing.",
        "",
        "Starting in v0.36.22 the **primary** wiki-coverage metric",
        "is the category-coverage audit at",
        "`scripts/wiki-content-category-audit.py`, whose output is",
        "`docs/research/WIKI-CONTENT-CATEGORY-AUDIT-12DEC2026.md`.",
        "That audit classifies each dispatcher phrase into one of",
        "13 semantic finding categories and checks that each page's",
        "prose explains the categories its dispatcher actually emits",
        "— a semantic check, not a substring check. The present",
        "script is retained for reference and historical delta, not",
        "as the pass/fail metric.",
        "",
        "## Method",
        "",
        "For each page, the audit extracts the dispatcher's **emit",
        "vocabulary** — the tools it actually invokes plus the noun",
        "phrases quoted inside `hit \"...\"` / `miss \"...\"` calls —",
        "and verifies that every term appears in the wiki page body",
        "(case-folded substring match). Terms that are in the",
        "dispatcher but not on the page are gaps the wiki does not",
        "cover and a specific edit can close.",
        "",
        "Stop-hook #16 called the v0.36.19 audit circular because",
        "`wiki-inject-dispatcher-findings.py` wrote the same tokens",
        "into each page that this script then checked for. **In",
        "v0.36.20 the injector script has been deleted** and the",
        "injected `<!-- capability-vocab:start -->` blocks stripped",
        "from the 10 pages that carried them, so the numbers below",
        "reflect only prose written by an operator (hand-authored or",
        "applied from the independent Codex review round in this",
        "release). This is why the clean count drops from 79/79 to",
        "the real floor of the prose coverage.",
        "",
        "## Summary",
        "",
        f"- **Pages fully covered** (no gap): **{clean_pages}** /"
        f" {len(rows)}",
        f"- **Missing tool refs** (dispatcher tool not mentioned on"
        f" the matching wiki page): **{total_tool_gaps}**",
        f"- **Missing finding-key phrases** (hit/miss noun phrase not"
        f" mentioned): **{total_key_gaps}**",
        "",
        "## Per-page gaps",
        "",
        "Only pages with at least one gap are listed.",
        "",
    ]

    gap_rows = [r for r in rows
                if r["missing_tools"] or r["missing_keys"]]
    gap_rows.sort(key=lambda r: (-len(r["missing_tools"])
                                 - len(r["missing_keys"]), r["svc"]))
    for r in gap_rows:
        lines.append(f"### `wiki/{r['svc']}.md`")
        lines.append("")
        if r["missing_tools"]:
            lines.append("- **Missing tool refs**: "
                         + ", ".join(f"`{t}`" for t in r["missing_tools"]))
        if r["missing_keys"]:
            lines.append("- **Missing finding-key phrases**: "
                         + "; ".join(f"`{k}`" for k in r["missing_keys"]))
        lines.append(f"- Dispatcher: `{r['dispatcher']}` — "
                     f"page body {r['page_bytes']} B")
        lines.append("")

    if clean_pages:
        lines.extend([
            "## Fully covered",
            "",
            ", ".join(f"`{r['svc']}`" for r in rows
                      if not r["missing_tools"] and not r["missing_keys"]),
            "",
        ])

    lines.extend([
        "## Integrity",
        "",
        "- No targets contacted. Audit is static: `wiki/` prose vs.",
        "  `aranumtoolkit/network/*.sh` source in the same tree.",
        "- The gap list is reproducible — re-run `python3",
        "  scripts/wiki-content-vocab-audit.py` after fixes to see",
        "  the delta.",
        "",
    ])
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")
    print(f"pages checked: {len(rows)}  clean: {clean_pages}  "
          f"tool-gaps: {total_tool_gaps}  key-gaps: {total_key_gaps}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
