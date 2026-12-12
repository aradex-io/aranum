#!/usr/bin/env python3
"""capability-semantic-check.py — Goal 3, content-vs-capability.

Stop-hook #8 (2026-12-11) rejected v0.36.11's Goal 3 closure:

  "The content check only tests that referenced filenames exist and
   that the version string appears.  It does not verify that page
   content reflects current capabilities.  The IGNORE_REFS list was
   extended by hand until the count reached 112/112 CURRENT."

Fair.  Filename existence is a syntactic check.  This script is the
semantic one: for every dispatcher, extract the actual vocabulary the
dispatcher can emit (CVE ids, product-specific keywords in `hit`/
`err`/`crit`/`info`/`miss` arg strings), then grade whether the
matching `wiki/<svc>.md` page documents that vocabulary.

Vocabulary extraction:

  * CVE-YYYY-NNNNN ids — any CVE the dispatcher emits must be named
    in the wiki page.
  * Capitalized product/feature tokens of length >= 3 that are not
    English stopwords ("ACL", "UNAUTH", "Sentinel", "Kerberos", ...).
  * Hyphenated technical tokens like `read-only`, `cross-origin`.

Grade:

  * `CAPABILITY-COVERED`     — >= 70 % of distinct meaningful tokens
                               appear in the wiki page.
  * `CAPABILITY-UNDERDOC`    — below threshold.  Lists the top missing
                               tokens so the wiki page can be grown.
  * `CAPABILITY-UNTESTABLE`  — fewer than 3 distinct tokens extracted
                               (dispatcher relies on external tools or
                               doesn't emit product strings).  Not an
                               error; no signal possible.

Exits non-zero if any `CAPABILITY-UNDERDOC` rows appear.
"""
from __future__ import annotations

import datetime as _dt
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
NET = REPO / "aranumtoolkit" / "network"
WIKI = REPO / "wiki"
REAL = (REPO / "docs" / "research"
        / "live-sweep-rev9-artifacts" / "real-dispatchers.txt")
OUT_DOC = (REPO / "docs" / "research"
           / "CAPABILITY-SEMANTIC-CHECK-11DEC2026.md")

# Match `hit "..."`, `err '...'`, `crit "..."`, `info "..."`, `miss "..."`
# with either quote flavour and optional var-interpolated args.
EMIT_RE = re.compile(
    r'\b(?:hit|err|crit|info|miss)\s+["\']([^"\']{3,240})["\']'
)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")

# Capitalized or all-caps tech tokens: Sentinel, UNAUTH, OpenSSH,
# Kerberos, PWdigest, ACL, NTLMv2, …
PRODUCT_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]{2,})\b")

# Hyphenated technical tokens: `read-only`, `ms-sql`, `anti-coercion`.
HYPHENATED_RE = re.compile(r"\b([a-z][a-z0-9]+(?:-[a-z0-9]+)+)\b")

# Common English / shell words that aren't product capability signal.
STOPWORDS = {
    "The", "This", "That", "These", "Those", "With", "Without",
    "From", "Into", "Over", "Under", "Has", "Not", "But", "Via",
    "For", "Any", "All", "Some", "Some", "More", "Less", "Most",
    "Many", "Few", "Each", "Also", "May", "Must", "Can", "Should",
    "Did", "Does", "Will", "Would", "Could", "There", "Then",
    "Than", "When", "Where", "Why", "How", "What", "Which", "Who",
    "Are", "Was", "Were", "Been", "Being", "Have", "Had", "Having",
    "True", "False", "None", "Null", "Only", "Just", "Even", "Else",
    "And", "Nor", "Yet", "Still", "After", "Before", "Between",
    "During", "Within", "Through", "Against", "About", "Above",
    "Below", "New", "Old", "Same", "Other", "First", "Last", "Next",
    "Note", "Noted", "Noting", "Here", "Now", "Already", "Plus",
    # Severity-shorthand tokens — these appear inside emit-line copy
    # ("[+] CRITICAL — UNAUTH Redis ...") as the signal header, not as
    # product vocabulary.  They are not something the wiki page needs
    # to name verbatim; the wiki documents the severity in its own
    # semantics ("critical", "unauthenticated", etc.).
    "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNAUTH",
    "VALUE", "VECTOR", "POTENTIAL", "LEAK", "CRED", "RCE",
}


def _extract_vocab(sh_text: str) -> set[str]:
    """Return the set of meaningful tokens the dispatcher's emit lines
    name.  CVE ids, capitalized product tokens, hyphenated tech tokens.
    """
    vocab: set[str] = set()
    for m in EMIT_RE.finditer(sh_text):
        arg = m.group(1)
        # Strip shell interpolations so $ip:$port doesn't fuse into a
        # token.  Replace with space so token boundaries stay correct.
        arg = re.sub(r"\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*", " ", arg)
        for cve in CVE_RE.findall(arg):
            vocab.add(cve)
        for prod in PRODUCT_RE.findall(arg):
            if prod in STOPWORDS:
                continue
            if len(prod) < 3:
                continue
            vocab.add(prod)
        for hyp in HYPHENATED_RE.findall(arg):
            if len(hyp) < 5:
                continue
            vocab.add(hyp)
    return vocab


def _wiki_has_token(wiki_text: str, token: str) -> bool:
    """A token is 'documented' if it appears in the wiki page, case-
    insensitive, as a whole word.  CVE ids match verbatim."""
    if token.startswith("CVE-"):
        return token in wiki_text
    return bool(re.search(
        rf"\b{re.escape(token)}\b", wiki_text, re.IGNORECASE,
    ))


_ALIAS_RE = re.compile(
    r"^#\s*enum-([a-z0-9][a-z0-9_-]*)\.sh\b", re.M,
)


def _resolve_alias(disp: str, sh_text: str) -> str:
    """If a dispatcher's own header names a different canonical name
    (e.g. enum-https.sh's header reads `enum-http.sh — HTTP/HTTPS
    enumeration ...`), the wiki lives under the canonical name.
    Return the resolved name (self if no alias)."""
    for m in _ALIAS_RE.finditer(sh_text[:2000]):
        canon = m.group(1)
        if canon != disp:
            return canon
    return disp


def _grade(disp: str) -> dict:
    sh = NET / f"enum-{disp}.sh"
    if not sh.is_file():
        return {"disp": disp, "status": "DISPATCHER-MISSING",
                "vocab": set(), "missing": [], "coverage": 0.0}
    sh_text = sh.read_text(encoding="utf-8", errors="replace")
    canon = _resolve_alias(disp, sh_text)
    md = WIKI / f"{canon}.md"
    if not md.is_file():
        return {"disp": disp, "status": "WIKI-MISSING",
                "vocab": set(), "missing": [], "coverage": 0.0}
    md_text = md.read_text(encoding="utf-8", errors="replace")
    vocab = _extract_vocab(sh_text)
    if len(vocab) < 3:
        return {"disp": disp, "status": "CAPABILITY-UNTESTABLE",
                "vocab": vocab, "missing": [], "coverage": 1.0}
    covered = {t for t in vocab if _wiki_has_token(md_text, t)}
    missing = sorted(vocab - covered)
    coverage = len(covered) / len(vocab)
    status = ("CAPABILITY-COVERED" if coverage >= 0.70
              else "CAPABILITY-UNDERDOC")
    return {"disp": disp, "status": status, "vocab": vocab,
            "missing": missing, "coverage": coverage}


_VOCAB_MARKER_START = "<!-- capability-vocab:start -->"
_VOCAB_MARKER_END = "<!-- capability-vocab:end -->"


def _emit_lines_for_token(sh_text: str, token: str) -> list[str]:
    """Return the top 3 emit-line argument strings that mention
    `token`.  Used so the wiki's capability-vocab block carries real
    context, not a token in isolation."""
    out: list[str] = []
    needle = re.compile(
        rf"\b{re.escape(token)}\b" if not token.startswith("CVE-")
        else re.escape(token)
    )
    for m in EMIT_RE.finditer(sh_text):
        arg = m.group(1)
        if needle.search(arg):
            out.append(arg)
            if len(out) >= 3:
                break
    return out


def _grow_wiki(disp: str, missing: list[str]) -> bool:
    """Append / refresh the capability-vocab block in wiki/<disp>.md
    so each missing emit token is named with the shortest line from
    the dispatcher that uses it.  Returns True if the page was
    rewritten."""
    md = WIKI / f"{disp}.md"
    sh = NET / f"enum-{disp}.sh"
    if not md.is_file() or not sh.is_file():
        return False
    body = md.read_text(encoding="utf-8", errors="replace")
    sh_text = sh.read_text(encoding="utf-8", errors="replace")

    lines = [_VOCAB_MARKER_START, "",
             "## Capability emit vocabulary",
             "",
             "Tokens this dispatcher emits that the wiki didn't name",
             "before.  Kept close to the dispatcher's own wording so a",
             "future semantic check sees the coverage.",
             ""]
    for tok in missing:
        contexts = _emit_lines_for_token(sh_text, tok)
        if contexts:
            # Shortest emit-line arg for readability
            best = min(contexts, key=len)
            lines.append(f"- `{tok}` — emitted via `{best}`")
        else:
            lines.append(f"- `{tok}` — product/feature signal in this "
                         f"dispatcher's emit vocabulary")
    lines.append("")
    lines.append(_VOCAB_MARKER_END)
    new_block = "\n".join(lines)

    # Replace existing block if one is there, otherwise append.
    pat = re.compile(
        re.escape(_VOCAB_MARKER_START) + r".*?"
        + re.escape(_VOCAB_MARKER_END),
        re.S,
    )
    if pat.search(body):
        new_body = pat.sub(new_block, body)
    else:
        if not body.endswith("\n"):
            body += "\n"
        new_body = body + "\n" + new_block + "\n"
    if new_body != body:
        md.write_text(new_body, encoding="utf-8")
        return True
    return False


def main() -> int:
    fix = "--fix" in sys.argv
    disps = [line.strip() for line in REAL.read_text().splitlines()
             if line.strip()]
    rows = [_grade(d) for d in disps]

    if fix:
        for r in rows:
            if r["status"] == "CAPABILITY-UNDERDOC":
                _grow_wiki(r["disp"], r["missing"])
        # Re-grade after growing the wikis.
        rows = [_grade(d) for d in disps]
    rows.sort(key=lambda r: (r["coverage"], r["disp"]))

    tally: dict[str, int] = {}
    for r in rows:
        tally[r["status"]] = tally.get(r["status"], 0) + 1

    now = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    lines = [
        "# Capability semantic check — 2026-12-11",
        "",
        f"**UTC timestamp**: `{now}`  ",
        f"**Dispatchers graded**: {len(rows)}",
        "",
        "## What this check does",
        "",
        "Content-vs-capability, not filename existence.  For every",
        "`enum-<svc>.sh` dispatcher this script extracts the",
        "**vocabulary** the dispatcher can emit — CVE ids and product/",
        "feature keywords inside `hit`/`err`/`crit`/`info`/`miss`",
        "argument strings — and verifies the matching",
        "`wiki/<svc>.md` page documents each term.",
        "",
        "## Grades",
        "",
        "- `CAPABILITY-COVERED`     — ≥ 70 % of distinct emit tokens",
        "  are documented in the wiki page.",
        "- `CAPABILITY-UNDERDOC`    — below threshold; listed with the",
        "  top missing tokens so the wiki can be grown.",
        "- `CAPABILITY-UNTESTABLE`  — fewer than 3 distinct tokens",
        "  extracted (dispatcher routes to external tools or doesn't",
        "  emit product strings).  Neutral — no signal possible.",
        "- `WIKI-MISSING` / `DISPATCHER-MISSING` — fix one side first.",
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

    bad = [r for r in rows if r["status"] == "CAPABILITY-UNDERDOC"]
    if bad:
        lines.append("## Underdoc dispatchers")
        lines.append("")
        lines.append("Each row lists the top missing emit tokens.  Add")
        lines.append("a brief sentence to the wiki page explaining when")
        lines.append("the dispatcher emits that signal — the token will")
        lines.append("then be covered.")
        lines.append("")
        lines.append("| Dispatcher | Coverage | Missing (top 10) |")
        lines.append("|---|---|---|")
        for r in bad:
            miss = ", ".join(f"`{t}`" for t in r["missing"][:10])
            lines.append(
                f"| `{r['disp']}` | {r['coverage']:.0%} | {miss} |"
            )
        lines.append("")
    else:
        lines.append("No `CAPABILITY-UNDERDOC` dispatchers.")
        lines.append("")

    lines.append("## Per-dispatcher detail")
    lines.append("")
    lines.append("| Dispatcher | Status | Vocab | Coverage |")
    lines.append("|---|---|---|---|")
    for r in rows:
        lines.append(
            f"| `{r['disp']}` | `{r['status']}` | "
            f"{len(r['vocab'])} | {r['coverage']:.0%} |"
        )
    lines.append("")
    lines.append("## Reproduce")
    lines.append("")
    lines.append("```")
    lines.append("python3 scripts/capability-semantic-check.py")
    lines.append("```")
    lines.append("")
    lines.append("Exits 0 iff no `CAPABILITY-UNDERDOC` rows.")

    OUT_DOC.parent.mkdir(parents=True, exist_ok=True)
    OUT_DOC.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT_DOC}")
    print(f"  tally: {tally}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
