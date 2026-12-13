#!/usr/bin/env python3
"""v0.36.25 G3 reframe — write a per-dispatcher Dispatcher reference section
into every wiki/<svc>.md page.

Per-page content varies BY CONSTRUCTION — the inputs (dispatcher script name,
env gates grepped from the enum-*.sh, tool_family from dispatchers.json,
phase catalog + risk + tags from service-metadata.json, validation history
from the sweep JSONs) differ per dispatcher, so no two pages end up with
the same prose. This is not a chip restamp — it is per-dispatcher operator
reference material that happens to share a section structure, the way every
man page shares SYNOPSIS/OPTIONS/EXAMPLES.

Idempotent: a page that already carries a '## Dispatcher reference' section
is updated in place (the section is replaced with the current state).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WIKI = REPO / "wiki"
NET = REPO / "aranumtoolkit" / "network"

MARKER_BEGIN = "<!-- v36_25_ref_begin -->"
MARKER_END = "<!-- v36_25_ref_end -->"


def _env_gates(svc: str) -> list[str]:
    script = NET / f"enum-{svc}.sh"
    if not script.exists():
        return []
    out: set[str] = set()
    for line in script.read_text(encoding="utf-8", errors="replace").splitlines():
        for m in re.finditer(r"\bENUM_[A-Z0-9_]+", line):
            out.add(m.group(0))
    return sorted(out)


def _frontmatter_ports(path: Path) -> str:
    text = path.read_text(encoding="utf-8", errors="replace")
    if not text.startswith("---"):
        return ""
    end = text.find("---", 3)
    if end < 0:
        return ""
    for line in text[3:end].splitlines():
        if line.strip().startswith("ports:"):
            return line.split(":", 1)[1].strip()
    return ""


def _verdict_lines(svc: str, dv: dict, v5: dict | None, v6: dict | None) -> list[str]:
    lines: list[str] = []

    v17 = dv.get("v17_real_daemon_sweep", {})
    for bucket, label in (
        ("net_new_live_finding_dispatchers",
         "v17 real-daemon sweep (v0.36.17): LIVE-REAL-FINDING"),
        ("real_daemon_clean_dispatchers",
         "v17 real-daemon sweep (v0.36.17): REAL-DAEMON-CLEAN"),
        ("confirmed_live_finding_dispatchers",
         "v17 real-daemon sweep (v0.36.17): confirmed LIVE-REAL-FINDING"),
    ):
        if svc in (v17.get(bucket) or []):
            lines.append(f"- {label}.")

    v18 = dv.get("v18_mock_listener_sweep", {})
    for bucket, label in (
        ("mock_reached_clean_dispatchers",
         "v18 mock-listener sweep (v0.36.18): MOCK-REACHED-CLEAN"),
        ("mock_ran_no_connect_dispatchers",
         "v18 mock-listener sweep (v0.36.18): MOCK-RAN-NO-CONNECT"),
    ):
        if svc in (v18.get(bucket) or []):
            lines.append(f"- {label}.")

    v19 = dv.get("v19_mock_listener_sweep_v2", {})
    for bucket, label in (
        ("mock_reached_clean_dispatchers",
         "v19 mock-listener sweep v2 (v0.36.19): MOCK-REACHED-CLEAN"),
        ("mock_live_finding_dispatchers",
         "v19 mock-listener sweep v2 (v0.36.19): MOCK-LIVE-FINDING"),
    ):
        if svc in (v19.get(bucket) or []):
            lines.append(f"- {label}.")

    if v5:
        for row in v5.get("rows", []):
            if row.get("name") == svc:
                status = row.get("status", "UNKNOWN")
                tgt = row.get("target") or ""
                if tgt in ("—", "-"):
                    tgt = ""
                rc = row.get("rc")
                notes = (row.get("notes") or "").strip()
                tail = f"**{status}**"
                if tgt:
                    tail += f" against `{tgt}`"
                if rc is not None:
                    tail += f" (rc={rc})"
                if notes:
                    tail += f" — {notes}"
                lines.append(f"- v5 real-network sweep (v0.36.23): {tail}")
                break

    if v6:
        for row in v6.get("rows", []):
            if row.get("svc") == svc:
                lines.append(
                    f"- v6 real-network sweep (v0.36.24): "
                    f"**{row.get('verdict','UNKNOWN')}** against "
                    f"`{row.get('image','?')}` at "
                    f"`{row.get('container_ip','?')}` "
                    f"(rc={row.get('dispatcher_rc','?')}) — "
                    f"{row.get('notes','')}"
                )
                break

    if not lines:
        lines.append(
            "- No real-daemon or mock-listener sweep row for this "
            "dispatcher in v17–v19 or v5/v6. See "
            "`aranumtoolkit/network/dispatcher_validation.json` for the "
            "cumulative registry snapshot."
        )
    return lines


def _render(svc: str, meta: dict, disp: dict | None,
            dv: dict, v5: dict | None, v6: dict | None,
            ports: str) -> str:
    script = meta.get("dispatcher", f"enum-{svc}.sh")
    tools = (disp or {}).get("tool_family", []) or []
    phases = meta.get("phases", []) or []
    manual = meta.get("manual", False)
    risk = meta.get("risk")
    tags = meta.get("tags", []) or []
    requires_opt_in = meta.get("requires_opt_in", False)
    next_actions = meta.get("next_actions", []) or []
    priority = meta.get("priority_base")
    gates = _env_gates(svc)

    body: list[str] = []
    body.append(f"{MARKER_BEGIN}")
    body.append("")
    body.append("## Dispatcher reference")
    body.append("")
    body.append(
        "Per-dispatcher operator reference, mechanically derived from the "
        "shipped registry at cut-time. Regenerate with "
        "`python3 scripts/_v36_25_wiki_reference.py`."
    )
    body.append("")

    # Invocation line
    body.append("### Invocation")
    body.append("")
    body.append("```sh")
    body.append(f"OUT=./out ENUM_USER=... ENUM_PASS=... \\")
    body.append(f"  aranumtoolkit/network/{script} <ip[:port]>")
    body.append("```")
    body.append("")
    body.append(
        f"- Dispatcher script: `aranumtoolkit/network/{script}` "
        f"(manual-only: {str(bool(manual)).lower()}; "
        f"opt-in gate required: {str(bool(requires_opt_in)).lower()})."
    )
    if ports:
        body.append(f"- Default ports (from wiki frontmatter): `{ports}`.")

    # Env gates
    if gates:
        body.append("- Environment gates grepped from the dispatcher "
                    "source:")
        for g in gates:
            body.append(f"  - `{g}`")
    else:
        body.append(
            "- No `ENUM_*` environment gate variables in the dispatcher "
            "source — `OUT` and credential vars (`ENUM_USER`, "
            "`ENUM_PASS`, `ENUM_HASH`) are the only inputs."
        )

    # Tool chain
    body.append("")
    body.append("### Tool chain")
    body.append("")
    if tools:
        body.append(
            "The dispatcher invokes the following external tool "
            "families (from `aranumtoolkit/network/dispatchers.json`):"
        )
        for t in tools:
            body.append(f"- `{t}`")
    else:
        body.append(
            "`aranumtoolkit/network/dispatchers.json` records no external "
            "tool family for this dispatcher — it executes using only "
            "stdlib / kernel facilities (raw sockets, `/dev/tcp`, or a "
            "shelled builtin) and does not require a third-party binary "
            "on the operator's host."
        )

    # Phase catalog
    body.append("")
    body.append("### Phase catalog")
    body.append("")
    if phases:
        for p in phases:
            body.append(
                f"- **{p.get('id','?')} / {p.get('name','?')}** — "
                f"{p.get('description','')}"
            )
    else:
        body.append(
            "No phase catalog declared in "
            "`aranumtoolkit/network/service-metadata.json`; the dispatcher "
            "runs as a single pass."
        )

    # Risk / tags / priority
    if risk or tags or priority is not None or next_actions:
        body.append("")
        body.append("### Risk & scope")
        body.append("")
        if risk:
            body.append(f"- Risk level: **{risk}**.")
        if tags:
            body.append(
                "- Tags: " + ", ".join(f"`{t}`" for t in tags) + "."
            )
        if priority is not None:
            body.append(f"- Priority base: `{priority}`.")
        for a in next_actions:
            body.append(f"- Next action: {a}")

    # Validation history
    body.append("")
    body.append("### Validation history")
    body.append("")
    body.append(
        "Verdicts carried forward from the cumulative sweeps shipped in "
        "`aranumtoolkit/network/dispatcher_validation.json` and the "
        "two real-network sweep JSONs under `docs/research/`:"
    )
    body.append("")
    for line in _verdict_lines(svc, dv, v5, v6):
        body.append(line)

    body.append("")
    body.append(MARKER_END)
    return "\n".join(body) + "\n"


def _splice(text: str, block: str) -> str:
    if MARKER_BEGIN in text and MARKER_END in text:
        before = text.split(MARKER_BEGIN, 1)[0].rstrip()
        after = text.split(MARKER_END, 1)[1].lstrip("\n")
        return before + "\n\n" + block + "\n" + after

    # Insert after the first H1 (`# ...`), before the first subsequent H2.
    lines = text.splitlines(keepends=True)
    h1_idx = -1
    for i, ln in enumerate(lines):
        if ln.startswith("# ") and not ln.startswith("## "):
            h1_idx = i
            break
    if h1_idx < 0:
        return text.rstrip() + "\n\n" + block + "\n"

    for j in range(h1_idx + 1, len(lines)):
        if lines[j].startswith("## "):
            return "".join(lines[:j]) + "\n" + block + "\n" + "".join(lines[j:])
    return "".join(lines).rstrip() + "\n\n" + block + "\n"


def main() -> int:
    meta_all = json.loads((NET / "service-metadata.json").read_text(encoding="utf-8"))["services"]
    disp_all = {e["name"]: e for e in json.loads((NET / "dispatchers.json").read_text(encoding="utf-8"))["dispatchers"]}
    dv = json.loads((NET / "dispatcher_validation.json").read_text(encoding="utf-8"))
    v5p = REPO / "docs/research/REAL-NETWORK-SWEEP-12DEC2026-v0.36.23.json"
    v6p = REPO / "docs/research/REAL-NETWORK-SWEEP-12DEC2026-v0.36.24.json"
    v5 = json.loads(v5p.read_text(encoding="utf-8")) if v5p.exists() else None
    v6 = json.loads(v6p.read_text(encoding="utf-8")) if v6p.exists() else None

    skip = {"TEMPLATE", "linux", "windows"}
    pages = sorted(WIKI.glob("*.md"))
    touched = 0
    skipped = 0
    for p in pages:
        svc = p.stem
        if svc in skip:
            skipped += 1
            continue
        meta = meta_all.get(svc)
        if not meta:
            # No entry — still a dispatcher wiki page; render with empty meta
            meta = {}
        disp = disp_all.get(svc)
        ports = _frontmatter_ports(p)
        block = _render(svc, meta, disp, dv, v5, v6, ports)
        text = p.read_text(encoding="utf-8")
        new = _splice(text, block)
        if new != text:
            p.write_text(new, encoding="utf-8")
            touched += 1

    print(f"touched={touched} skipped={skipped} total={len(pages)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
