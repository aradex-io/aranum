#!/usr/bin/env python3
"""`aranum fuzz` subcommand entry point.

Usage:
    aranum fuzz <request.txt> --type <class> --variant <name> \
        [--authorize] [--scope-file PATH] [--scheme http|https] \
        [--insecure] [--timeout 15] [-o OUTDIR]

PLAN-006 Feature C. OPSEC §9 invariants:
  1. Explicitly gated. Refuses to run without --authorize *and* the
     target hostname being listed in the scope map.
  2. Never writes `--write` into the target's filesystem; only fires
     HTTP requests to the endpoint the operator already pointed at.
  3. Audits every fired payload to fuzz-audit.log.
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime
from pathlib import Path

# fuzz-cli.py lives at aranumtoolkit/network/fuzz-cli.py; the fuzz
# package is a sibling at aranumtoolkit/fuzz. Make the project root
# importable so the package resolves.
_NETWORK_DIR = Path(__file__).resolve().parent
_TOOLKIT_DIR = _NETWORK_DIR.parent             # aranumtoolkit/
_PROJECT_ROOT = _TOOLKIT_DIR.parent            # repo root
sys.path.insert(0, str(_PROJECT_ROOT))

from aranumtoolkit.fuzz import parser as fuzz_parser   # noqa: E402
from aranumtoolkit.fuzz import engine as fuzz_engine   # noqa: E402
from aranumtoolkit.fuzz import scope as fuzz_scope     # noqa: E402


PAYLOAD_ROOT = _TOOLKIT_DIR / "fuzz" / "payloads"
VALID_TYPES = ("cmdi", "sqli", "ssti", "xss", "lfi")


def _list_variants(type_: str) -> list[str]:
    d = PAYLOAD_ROOT / type_
    if not d.is_dir():
        return []
    return sorted(p.stem for p in d.glob("*.txt"))


def _load_payloads(type_: str, variant: str) -> list[str]:
    path = PAYLOAD_ROOT / type_ / f"{variant}.txt"
    if not path.is_file():
        raise SystemExit(
            f"aranum fuzz: unknown --type/--variant combination.\n"
            f"  path not found: {path}\n"
            f"  available variants for --type {type_}: "
            f"{', '.join(_list_variants(type_)) or '(none)'}"
        )
    payloads: list[str] = []
    for line in path.read_text().splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        payloads.append(s)
    return payloads


def _write_findings(outdir: Path, req_type: str, variant: str, host: str,
                    results: list[fuzz_engine.ShotResult]) -> Path:
    hits = [r for r in results if r.hit]
    f = outdir / "findings.md"
    with f.open("w") as fh:
        fh.write(f"# aranum fuzz findings — {datetime.utcnow().isoformat()}Z\n\n")
        fh.write(f"- target host: `{host}`\n")
        fh.write(f"- type: `{req_type}` · variant: `{variant}`\n")
        fh.write(f"- payloads fired: **{len(results)}**\n")
        fh.write(f"- hits: **{len(hits)}**\n\n")
        if not hits:
            fh.write("No hits scored.\n")
        else:
            fh.write("## Hits\n\n")
            fh.write("| payload | status | len | ms | reason |\n")
            fh.write("|---|---|---|---|---|\n")
            for r in hits:
                p = r.payload.replace("|", "\\|")[:120]
                fh.write(f"| `{p}` | {r.status} | {r.length} | {r.ms:.0f} "
                         f"| {r.reason} |\n")
    return f


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="aranum fuzz",
        description="Fuzz a parametrized HTTP request. PLAN-006 Feature C.",
    )
    ap.add_argument("request_file", type=Path,
                    help="raw HTTP request file, one FUZZ marker")
    ap.add_argument("--type", dest="type_", required=True,
                    choices=VALID_TYPES, help="bug class to fuzz")
    ap.add_argument("--variant", required=True,
                    help=f"variant inside --type; one of the payload files "
                         f"in {PAYLOAD_ROOT}/<type>/*.txt")
    ap.add_argument("--authorize", action="store_true",
                    help="confirm you are authorized to fuzz this target "
                         "(required). Scope file must also allow the host.")
    ap.add_argument("--scope-file", type=Path, default=None,
                    help=f"path to a JSON scope map (default "
                         f"{fuzz_scope.DEFAULT_SCOPE_FILE})")
    ap.add_argument("--scheme", choices=("http", "https"), default="https",
                    help="scheme to use for the connection (default https)")
    ap.add_argument("--insecure", action="store_true",
                    help="accept a self-signed TLS cert")
    ap.add_argument("--timeout", type=float, default=15.0,
                    help="per-request timeout in seconds")
    ap.add_argument("-o", "--output", type=Path,
                    default=Path.cwd() / "aranum-fuzz",
                    help="output directory")
    args = ap.parse_args(argv)

    if not args.request_file.is_file():
        print(f"aranum fuzz: request file not found: {args.request_file}",
              file=sys.stderr)
        return 1

    try:
        req = fuzz_parser.parse(args.request_file.read_text())
    except fuzz_parser.ParseError as e:
        print(f"aranum fuzz: request parse error: {e}", file=sys.stderr)
        return 1

    if req.marker_position == "none":
        print("aranum fuzz: request has no FUZZ marker; refusing.",
              file=sys.stderr)
        return 1

    host = req.target_host()
    if not host:
        print("aranum fuzz: request has no Host header; refusing.",
              file=sys.stderr)
        return 1

    if not args.authorize:
        print("aranum fuzz: --authorize is required (OPSEC §9).",
              file=sys.stderr)
        return 1

    try:
        fuzz_scope.require(host, scope_file=args.scope_file)
    except fuzz_scope.ScopeError as e:
        print(f"aranum fuzz: {e}", file=sys.stderr)
        return 1

    payloads = _load_payloads(args.type_, args.variant)
    if not payloads:
        print(f"aranum fuzz: no payloads in {args.type_}/{args.variant}.txt",
              file=sys.stderr)
        return 1

    args.output.mkdir(parents=True, exist_ok=True)
    audit_log = args.output / "fuzz-audit.log"
    # fuzz-audit.log header
    if not audit_log.exists():
        audit_log.write_text("payload\tstatus\tlen\tms\thit\treason\n")

    url = req.target_url(scheme=args.scheme)
    print(f"[i] aranum fuzz: firing {len(payloads)} {args.type_}/{args.variant} "
          f"payloads at {url} (scope allowed {host!r})", file=sys.stderr)

    results = fuzz_engine.run(
        req, url=url, payloads=payloads,
        type_=args.type_, variant=args.variant,
        insecure=args.insecure, timeout=args.timeout,
        audit_log=audit_log,
    )

    findings = _write_findings(args.output, args.type_, args.variant,
                               host, results)
    hits = sum(1 for r in results if r.hit)
    print(f"[i] aranum fuzz: {hits}/{len(results)} hit(s). see {findings}",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
