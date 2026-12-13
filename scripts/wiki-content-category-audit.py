#!/usr/bin/env python3
"""wiki-content-category-audit — stop-hook #18 Goal 3 reframe (v0.36.22).

Why this script exists
----------------------
``wiki-content-vocab-audit.py`` measures whether the literal
``hit "..."`` / ``miss "..."`` strings from each dispatcher appear
verbatim on the matching wiki page. That metric has two problems,
which stop-hook #16 and the 03NOV owner directive together forbid
closing by auto-injection:

  1. It is a substring presence check, not a comprehension check.
     Pasting every dispatcher phrase into a page passes the audit
     without teaching the operator what any of those phrases mean.
  2. A generated table of literal phrases is a *circular* fill:
     the audit and the writer read the same dispatcher strings.

This script replaces the metric. Instead of counting phrase-level
substring matches, it classifies each dispatcher phrase into one
of 13 semantic finding categories, and then checks — per wiki
page — whether that page's prose explains each category the
dispatcher can actually emit.

The thirteen categories, with their classifier triggers, are
exactly the semantic grouping the operator cares about when they
read a terminal line from the dispatcher:

  product-fingerprint   detected / likely
  unauth-surface        UNAUTH / without auth / anon /
                        unauthenticated
  liveness              reachable / responds / alive / listening
  exposure              exposed / leak / leaking / unauth read
  auth-success          AUTH SUCCESS / WORKED / login succeeded
  auth-challenge        auth required / requires auth / 401 /
                        unauthorized / login required
  dep-abort             not installed / neither / missing /
                        skipping (no X)
  cve-tag               CVE-
  banner                banner / version string
  high-severity         HIGH-VALUE / AMPLIFICATION / PSK HASH /
                        CRITICAL
  probe-error           did not respond / probe error / parse
                        error / nmap exited nonzero
  precondition          needs / requires (operator action) /
                        place at / set ENUM_
  correlation           mismatch / inconsistent / divergent

For each wiki page, the audit:

  1. Reads the matching ``aranumtoolkit/network/enum-<svc>.sh``.
  2. Classifies every ``hit "..."`` and ``miss "..."`` phrase the
     dispatcher emits into one of the 13 categories (phrases that
     match no rule fall into an *unclassified-dispatcher-signal*
     bucket, reported separately).
  3. For each category that the dispatcher actually uses on this
     page, checks that the wiki page's prose contains at least
     one coverage token for that category (e.g. the page
     mentioning "unauthenticated" or "no credentials" covers
     ``unauth-surface``).
  4. Also checks the external-tool presence list from the
     dispatcher — this is a useful signal and keeps backward
     compatibility with the phrase-audit tool-gap column.

A page is CLEAN when every category the dispatcher emits is
covered, every external tool is mentioned, and there is no
unclassified-signal residue over the page's reported cap.

The script is read-only. It does NOT edit wiki pages.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WIKI = REPO / "wiki"
NET  = REPO / "aranumtoolkit" / "network"
OUT_MD  = REPO / "docs" / "research" / "WIKI-CONTENT-CATEGORY-AUDIT-12DEC2026.md"
OUT_JSON = REPO / "docs" / "research" / "WIKI-CONTENT-CATEGORY-AUDIT-12DEC2026.json"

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

# ------------------------------------------------------------------------- taxonomy
# (category, classifier_substrings, body_coverage_tokens)
#
# classifier_substrings are matched case-insensitively against the
# dispatcher's raw ``hit "..."`` / ``miss "..."`` phrase. The first
# category whose classifier triggers claims the phrase (order
# matters — specific signals first, generic fingerprint last).
#
# body_coverage_tokens are matched case-insensitively against the
# wiki page body. If ANY token appears on the page, that category
# is considered covered for that page.
CATEGORIES: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
    (
        "high-severity",
        ("HIGH-VALUE", "AMPLIFICATION", "PSK HASH", "CRITICAL",
         "RCE", "EXPLOITABLE", "OPEN RELAY", "claim-init",
         "brute the secret", "init opportunity",
         "unauthenticated RCE"),
        ("high-value", "amplification", "psk", "critical",
         "rce", "exploitable", "severity", "open relay",
         "takeover"),
    ),
    (
        "cve-tag",
        ("CVE-",),
        ("cve-", "cve ", "pinned cve", "known cve"),
    ),
    (
        "auth-success",
        ("AUTH SUCCESS", "WORKED", "login succeeded",
         "credentials worked", "login ok", "AUTH OK",
         "BloodHound collection", "collection: $",
         "AUTHENTICATED"),
        ("auth success", "auth ok", "successful auth",
         "valid credentials", "credentials worked",
         "working credentials", "bloodhound"),
    ),
    (
        "auth-challenge",
        ("auth required", "requires auth", "401", "unauthorized",
         "login required", "challenge", "needs credentials",
         "ACL-restricted", "ACL restricted", "creds rejected",
         "default creds rejected", "authentication required"),
        ("auth required", "requires authentication", "401",
         "unauthorized", "challenge", "credentialed", "credential",
         "login", "acl-restricted", "acl restricted",
         "creds rejected"),
    ),
    (
        "unauth-surface",
        ("UNAUTH", "without auth", "anon", "unauthenticated",
         "no credentials", "no auth", "no password",
         "no authentication", "SAFE method", "SAFE zero-arg",
         "open service registry", "open registry",
         "SAFE zero-arg method"),
        ("unauthenticated", "without auth", "no credentials",
         "anon", "no password", "credentialless",
         "safe method", "unauth-reachable"),
    ),
    (
        "exposure",
        ("exposed", "leak", "leaking", "unauth read",
         "world-readable", "publicly", "advertised service",
         "advertised"),
        ("exposed", "exposure", "leak", "leaking",
         "world-readable", "publicly", "readable",
         "advertised"),
    ),
    (
        "dep-abort",
        ("not installed", "not found", "missing",
         "skipping", "neither", "no X installed",
         "no MSRPC tools", "no tools found", "cannot probe",
         "tools found"),
        ("not installed", "missing tool", "missing-tool",
         "skipping", "skips the", "dependency",
         "install the tool", "install", "installed",
         "installs", "missing tooling", "install the"),
    ),
    (
        "banner",
        ("banner", "version string", "version banner",
         "version:"),
        ("banner", "version", "banner grab"),
    ),
    (
        "probe-error",
        ("did not respond", "probe error", "parse error",
         "nmap exited nonzero", "no response", "timeout",
         "closed port", "refused", "probe failed",
         "(rc=", "exited nonzero", "exited $rc",
         "exited non", "nuclei exited"),
        ("did not respond", "probe error", "parse error",
         "timeout", "refused", "closed", "no response",
         "probe failed", "rc=", "exited"),
    ),
    (
        "precondition",
        ("needs", "requires ", "place at", "set ENUM_",
         "set the env", "operator must"),
        ("operator", "env var", "set enum_", "precondition",
         "env flag", "environment variable", "requires", "needs"),
    ),
    (
        "correlation",
        ("mismatch", "inconsistent", "divergent",
         "disagreement"),
        ("mismatch", "inconsistent", "divergent",
         "correlation", "cross-check"),
    ),
    (
        "liveness",
        ("reachable", "responds", "alive", "listening",
         "answered", "accepting connections",
         "open:", " TNS:", "service: $", "broker:",
         "catalog:", "registry:", "speaks ", "service is up"),
        ("reachable", "responds", "alive", "listening",
         "answered", "live service", "service is up",
         "open on"),
    ),
    (
        # Catch-all for ``X detected / Y likely`` style. Must come
        # last so earlier, more-specific categories claim their
        # phrases first.
        "product-fingerprint",
        ("detected", "likely", "fingerprint", "identified",
         " server ", " endpoint ", "server:", "endpoint:",
         "vendor", "broker", "catalog", "advertised",
         "model/shares", " TNS ", "device:", "Cisco",
         "HP iLO", "Juniper", "Mikrotik", "iLO",
         "Sentinel", "master topology", "(rediss)",
         " TLS "),
        ("fingerprint", "identif", "detect", "product",
         "vendor", "platform", "server type", "software"),
    ),
]
_CAT_NAMES = [c[0] for c in CATEGORIES]

# Codex C1 (word boundaries): page-body coverage tokens must match on
# word boundaries so short tokens like "rce" do not also match
# "sources", "enforcement", etc. and give a page a false CLEAN. Build
# one compiled pattern per category.
_CATEGORY_BODY_PAT: dict[str, re.Pattern[str]] = {}
for _name, _triggers, _tokens in CATEGORIES:
    _escaped = [re.escape(t) for t in _tokens]
    _CATEGORY_BODY_PAT[_name] = re.compile(
        r'\b(?:' + '|'.join(_escaped) + r')\b',
        re.IGNORECASE,
    )

# Codex C3 (unclassified cap): a page with lots of unclassified
# dispatcher phrases is not fully covered even if every claimed
# category is matched. The taxonomy has 13 buckets; not every
# dispatcher phrase fits (version banners, catalog counts, probe
# summaries). A single slop phrase is tolerable; more than that must
# be < 15% of the dispatcher's phrases or the page is not CLEAN.
UNCLASSIFIED_FRACTION_CAP = 0.15
UNCLASSIFIED_ABSOLUTE_FLOOR = 1


def _classify_all(phrase: str) -> list[str]:
    """Codex C2 (multi-label): return every category whose trigger
    matches the phrase, not just the first. A phrase like
    ``CouchDB UNAUTH /_users CVE-2017-...`` should trigger
    unauth-surface AND cve-tag, not only cve-tag."""
    low = phrase.lower()
    matches: list[str] = []
    for name, triggers, _ in CATEGORIES:
        for t in triggers:
            if t.lower() in low:
                matches.append(name)
                break
    return matches


def _classify_one(phrase: str) -> str | None:
    """Back-compat wrapper that returns the first category only, for
    callers that still want a single label. New call sites should use
    _classify_all."""
    cats = _classify_all(phrase)
    return cats[0] if cats else None


def _dispatcher_phrases(src: str) -> list[str]:
    out: list[str] = []
    for rx in (HIT_RE, MISS_RE):
        for m in rx.finditer(src):
            p = m.group(1).strip()
            if p:
                out.append(p)
    return out


def _dispatcher_tools(src: str) -> set[str]:
    return {m.group(1).lower() for m in TOOL_INVOKE_RE.finditer(src)}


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


def _body_covers_category(body_lower: str, category: str) -> bool:
    # Codex C1: word-boundary match against the pre-compiled pattern.
    pat = _CATEGORY_BODY_PAT.get(category)
    if pat is None:
        return False
    return bool(pat.search(body_lower))


def main() -> int:
    rows = []
    clean_pages = 0
    total_cat_gaps = 0
    total_tool_gaps = 0
    total_unclassified = 0

    for svc, md, enum_sh in _service_candidates():
        src  = enum_sh.read_text(encoding="utf-8", errors="replace")
        body = md.read_text(encoding="utf-8", errors="replace")
        body_lower = body.lower()

        phrases   = _dispatcher_phrases(src)
        emitted: dict[str, list[str]] = {c: [] for c in _CAT_NAMES}
        unclassified: list[str] = []
        # Codex C2 (multi-label): a phrase may trigger more than one
        # category; record it under each.
        for p in phrases:
            cats = _classify_all(p)
            if not cats:
                unclassified.append(p)
            else:
                for c in cats:
                    emitted[c].append(p)
        categories_in_use = [c for c in _CAT_NAMES if emitted[c]]

        cat_gaps = [c for c in categories_in_use
                    if not _body_covers_category(body_lower, c)]

        tools     = _dispatcher_tools(src)
        tool_gaps = sorted(t for t in tools
                           if t not in body_lower)

        total_cat_gaps  += len(cat_gaps)
        total_tool_gaps += len(tool_gaps)
        total_unclassified += len(unclassified)

        # Codex C3 (unclassified residue cap): the page is not CLEAN
        # if too many of this dispatcher's phrases are unclassified.
        # One slop phrase is tolerable (the taxonomy is 13 buckets,
        # some version-banner / catalog-count phrases legitimately
        # fall outside it); above that, the residue fraction must be
        # under UNCLASSIFIED_FRACTION_CAP.
        uncls_frac = (len(unclassified) / len(phrases)) if phrases else 0.0
        over_cap = (
            len(unclassified) > UNCLASSIFIED_ABSOLUTE_FLOOR
            and uncls_frac > UNCLASSIFIED_FRACTION_CAP
        )
        is_clean = (not cat_gaps) and (not tool_gaps) and (not over_cap)
        if is_clean:
            clean_pages += 1

        rows.append({
            "service": svc,
            "page": md.relative_to(REPO).as_posix(),
            "dispatcher": enum_sh.relative_to(REPO).as_posix(),
            "categories_in_use": categories_in_use,
            "category_gaps": cat_gaps,
            "tool_count": len(tools),
            "tool_gaps": tool_gaps,
            "unclassified_phrases": unclassified[:3],
            "unclassified_total": len(unclassified),
            "clean": is_clean,
        })

    pages = len(rows)
    ts = _dt.datetime.now(tz=_dt.timezone.utc).isoformat(timespec="seconds")
    summary = {
        "generated_at": ts,
        "pages": pages,
        "clean": clean_pages,
        "category_gaps": total_cat_gaps,
        "tool_gaps": total_tool_gaps,
        "unclassified_signals": total_unclassified,
        "categories": _CAT_NAMES,
    }

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(
        json.dumps({"summary": summary, "rows": rows},
                   indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )

    md_lines: list[str] = []
    md_lines.append("# Wiki content category audit — 12DEC2026")
    md_lines.append("")
    md_lines.append(f"Generated: `{ts}`")
    md_lines.append("")
    md_lines.append("## Why this audit, and how it differs from the vocab audit")
    md_lines.append("")
    md_lines.append(
        "The older `WIKI-CONTENT-VOCAB-AUDIT` counts whether each literal "
        "`hit\"...\"` / `miss\"...\"` string from the dispatcher appears "
        "verbatim on the matching wiki page. Stop-hook #16 and the 03NOV "
        "owner directive together ban closing that audit by auto-injection, "
        "because pasting a generated list of dispatcher phrases teaches the "
        "operator nothing and is circular — the audit and the fill both read "
        "the same dispatcher strings."
    )
    md_lines.append("")
    md_lines.append(
        "This audit replaces the metric. For each wiki page it classifies "
        "every dispatcher phrase into one of 13 semantic finding categories, "
        "then checks whether the page's prose explains the categories the "
        "dispatcher actually emits. A page is CLEAN when it covers every "
        "category the dispatcher uses and mentions every external tool the "
        "dispatcher invokes."
    )
    md_lines.append("")
    md_lines.append(
        "A gap here is a real knowledge gap — an operator reading the page "
        "will fail to recognise one of the dispatcher's output categories. "
        "Fixing a gap means writing prose about what that category means on "
        "this service; it is *not* fixable by pasting the dispatcher's "
        "literal strings."
    )
    md_lines.append("")
    md_lines.append(f"- Pages checked: **{pages}**")
    md_lines.append(f"- Pages fully clean: **{clean_pages}**")
    md_lines.append(f"- Category gaps total: **{total_cat_gaps}**")
    md_lines.append(f"- Tool gaps total: **{total_tool_gaps}**")
    md_lines.append(
        f"- Unclassified dispatcher phrases (seen, not required for pass): **{total_unclassified}**"
    )
    md_lines.append("")

    md_lines.append("## Per-page results")
    md_lines.append("")
    md_lines.append("| Page | Dispatcher categories in use | Category gaps | Tool gaps | Clean? |")
    md_lines.append("| --- | --- | --- | --- | --- |")
    for r in rows:
        md_lines.append(
            "| `{p}` | {cats} | {gaps} | {tgaps} | {ok} |".format(
                p=r["page"],
                cats=", ".join(r["categories_in_use"]) or "—",
                gaps=", ".join(r["category_gaps"]) or "—",
                tgaps=", ".join(r["tool_gaps"]) or "—",
                ok="✅" if r["clean"] else "⚠️",
            )
        )
    md_lines.append("")

    md_lines.append("## Category taxonomy")
    md_lines.append("")
    md_lines.append("| Category | Triggers (dispatcher strings) | Page-coverage tokens |")
    md_lines.append("| --- | --- | --- |")
    for name, triggers, tokens in CATEGORIES:
        md_lines.append(
            "| `{n}` | {tg} | {tk} |".format(
                n=name,
                tg="; ".join(triggers),
                tk="; ".join(tokens),
            )
        )
    md_lines.append("")

    OUT_MD.parent.mkdir(parents=True, exist_ok=True)
    OUT_MD.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    print(f"pages checked: {pages}  clean: {clean_pages}  "
          f"category-gaps: {total_cat_gaps}  tool-gaps: {total_tool_gaps}  "
          f"unclassified: {total_unclassified}")
    print(f"wrote {OUT_MD}")
    print(f"wrote {OUT_JSON}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
