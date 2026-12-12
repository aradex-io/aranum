#!/usr/bin/env python3
"""wiki-remove-injected-section — undo the circular auto-injection.

Stop-hook #16 was correct: writing dispatcher hit/miss strings into
the wiki with `wiki-inject-dispatcher-findings.py` and then checking
the wiki for those same strings is self-satisfied. This removes the
<!-- aranum:dispatcher-findings:start/end --> blocks so the pages
stand on their hand-written content again.
"""
import re
import sys
from pathlib import Path

WIKI = Path(__file__).resolve().parents[1] / "wiki"
OPEN = "<!-- aranum:dispatcher-findings:start -->"
CLOSE = "<!-- aranum:dispatcher-findings:end -->"

pat = re.compile(re.escape(OPEN) + r".*?" + re.escape(CLOSE), re.DOTALL)
n = 0
for md in sorted(WIKI.glob("*.md")):
    body = md.read_text(encoding="utf-8")
    if OPEN in body:
        cleaned = pat.sub("", body).rstrip() + "\n"
        md.write_text(cleaned, encoding="utf-8")
        n += 1
print(f"removed injected section from {n} pages")
sys.exit(0)
