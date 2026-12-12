#!/usr/bin/env python3
"""Content-sniff RPC + service surfaces from HTTP body + headers.

PLAN-006 Feature A: the path grid misses endpoints that live at
non-canonical URLs (a Python server serving JSON-RPC on `/`,
`/service`, or any route the operator didn't pre-register). This
helper scans the response body and headers for RPC signatures so a
hit surfaces by content, not by URL guess.

Usage (CLI):
    python3 _content_sniff.py --url <url> [--body-file <path>] \\
        [--header "H: V"]... [--json]

    cat response.txt | python3 _content_sniff.py --from-raw

Usage (library):
    from _content_sniff import sniff
    hits = sniff(url="http://x/", body="…", headers={"Server": "Werkzeug/2"})

Returns a list of {kind, confidence, hint} dicts, highest-
confidence first, deduplicated by (kind, hint).

Kinds emitted:
    jsonrpc-2.0        — JSON-RPC 2.0 endpoint
    jsonrpc-1.0        — older JSON-RPC
    xmlrpc             — XML-RPC endpoint
    rpc-framework      — framework banner (Werkzeug+RPC, jsonrpcserver, …)
    rpc-reference      — HTML/JS source refers to an RPC path
    admin-surface      — admin / debug panel content
    api-surface        — generic API hints (/health, /metrics, /status)
    graphql            — GraphQL endpoint content
    swagger            — swagger / openapi content

Confidence:
    HIGH   — the signature is virtually unambiguous
    MEDIUM — matches a shape but could false-positive on docs/samples
    LOW    — one weak hint; useful only in combination

The helper never writes to the target and only inspects the body
and header dict it was given.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from typing import Iterable


@dataclass(frozen=True)
class Hit:
    kind: str
    confidence: str  # HIGH | MEDIUM | LOW
    hint: str


# Compiled once at import.
_RE_JSONRPC_20_BODY = re.compile(r'"jsonrpc"\s*:\s*"2\.0"')
_RE_JSONRPC_10_BODY = re.compile(r'"jsonrpc"\s*:\s*"1\.0"')
_RE_JSONRPC_METHOD_BODY = re.compile(
    r'"(method|params|result|error|id)"\s*:'
)
_RE_XMLRPC_TAG = re.compile(
    r'<\s*methodCall\s*>|<\s*methodResponse\s*>|<\s*methodName\s*>'
)
_RE_XMLRPC_FAULT = re.compile(r'<\s*fault\s*>\s*<\s*value\s*>')
_RE_RPC_DISCOVER_REF = re.compile(
    r'rpc\.discover|system\.listMethods|system\.multicall'
)
_RE_WERKZEUG = re.compile(r'Werkzeug/[\d.]+', re.IGNORECASE)
_RE_JSONRPCSERVER_BANNER = re.compile(
    r'jsonrpcserver[/ -][\d.]+', re.IGNORECASE
)
_RE_FLASK_JSONRPC_BANNER = re.compile(
    r'Flask[- ]JSONRPC[/ ]?[\d.]*', re.IGNORECASE
)
_RE_AIOHTTP_JRPC = re.compile(
    r'aiohttp[- ]json[- ]rpc', re.IGNORECASE
)
_RE_PYRO = re.compile(r'Pyro(?:5|4)?[/-][\d.]+', re.IGNORECASE)
_RE_ASTI = re.compile(
    r'ASTi\s*(?:Voisus|JSON[- ]?RPC|Simulation)', re.IGNORECASE
)
_RE_X_JSONRPC_HEADER = re.compile(r'^X-JSONRPC-', re.IGNORECASE)

# HTML/JS source refs to RPC paths.
_RE_HTML_RPC_REF = re.compile(
    r'''(?x)
    (?:
        (?:action|url|href|endpoint)\s*=\s*["']\s*
        (?:/[-_a-z0-9/]*?)*?
        (/(?:rpc|jsonrpc|xmlrpc|RPC2|api/jsonrpc|json-rpc)[/-_a-z0-9]*)
    )
    |
    (?:["']
        (/[-_a-z0-9/]*?(?:rpc|jsonrpc|xmlrpc|RPC2))
     ["'])
    ''',
    re.IGNORECASE,
)
_RE_FORM_RPC_CT = re.compile(
    r'enctype\s*=\s*["\']?(application/(?:xml-rpc|json-rpc|json))',
    re.IGNORECASE,
)

# Generic API / admin hints.
_RE_SWAGGER = re.compile(
    r'swagger|openapi\s*[:=]\s*["\']?[23]\.', re.IGNORECASE
)
_RE_GRAPHQL = re.compile(
    r'"__schema"|GraphQL[/ ]Playground|query\s*\{\s*__schema', re.IGNORECASE
)
_RE_ADMIN_SURFACE = re.compile(
    r'<title>[^<]*admin[^<]*</title>|'
    r'(?:dashboard|administrator|management\s+console)',
    re.IGNORECASE,
)
_RE_HEALTH_METRICS = re.compile(
    r'# HELP \w+|^# TYPE \w+ (gauge|counter|summary|histogram)',
    re.MULTILINE,
)


def _h_get(headers: dict[str, str] | None, name: str) -> str:
    if not headers:
        return ""
    low = name.lower()
    for k, v in headers.items():
        if k.lower() == low:
            return v or ""
    return ""


def _all_headers_text(headers: dict[str, str] | None) -> str:
    if not headers:
        return ""
    return "\n".join(f"{k}: {v}" for k, v in headers.items())


def sniff(
    *,
    url: str = "",
    body: str = "",
    headers: dict[str, str] | None = None,
) -> list[Hit]:
    """Return a de-duplicated, confidence-ordered list of Hits."""
    hits: list[Hit] = []
    seen: set[tuple[str, str]] = set()

    def emit(kind: str, confidence: str, hint: str) -> None:
        key = (kind, hint)
        if key in seen:
            return
        seen.add(key)
        hits.append(Hit(kind=kind, confidence=confidence, hint=hint))

    body_sample = body[:65_536]  # bound per-doc work
    headers_text = _all_headers_text(headers)
    server_hdr = _h_get(headers, "Server")
    ct_hdr = _h_get(headers, "Content-Type")
    xpb_hdr = _h_get(headers, "X-Powered-By")

    # ---- JSON-RPC 2.0/1.0 body matches ----
    if _RE_JSONRPC_20_BODY.search(body_sample):
        emit("jsonrpc-2.0", "HIGH", 'body contains "jsonrpc":"2.0"')
    if _RE_JSONRPC_10_BODY.search(body_sample):
        emit("jsonrpc-1.0", "HIGH", 'body contains "jsonrpc":"1.0"')
    # method/params/id trio without the version marker → medium
    body_pairs = _RE_JSONRPC_METHOD_BODY.findall(body_sample)
    if len(set(body_pairs)) >= 3 and not _RE_JSONRPC_20_BODY.search(body_sample):
        emit(
            "jsonrpc-2.0",
            "MEDIUM",
            f"body has method/params/id/result quartet × {len(set(body_pairs))}",
        )

    # ---- XML-RPC body ----
    if _RE_XMLRPC_TAG.search(body_sample):
        emit("xmlrpc", "HIGH", "body contains <methodCall>/<methodResponse>")
    if _RE_XMLRPC_FAULT.search(body_sample):
        emit("xmlrpc", "HIGH", "body contains an XML-RPC <fault><value>")

    # ---- Content-Type header ----
    ct_low = ct_hdr.lower()
    if "application/xml-rpc" in ct_low:
        emit("xmlrpc", "HIGH", f"Content-Type: {ct_hdr}")
    if "application/json-rpc" in ct_low:
        emit("jsonrpc-2.0", "HIGH", f"Content-Type: {ct_hdr}")

    # ---- RPC framework banners ----
    if _RE_WERKZEUG.search(server_hdr) and (
        _RE_JSONRPC_METHOD_BODY.search(body_sample) or "/jsonrpc" in body_sample.lower()
    ):
        emit("rpc-framework", "HIGH",
             f"Werkzeug server + JSON-RPC body shape (Server: {server_hdr})")
    if _RE_JSONRPCSERVER_BANNER.search(server_hdr) or _RE_JSONRPCSERVER_BANNER.search(xpb_hdr):
        emit("rpc-framework", "HIGH",
             f"jsonrpcserver banner in {'Server' if _RE_JSONRPCSERVER_BANNER.search(server_hdr) else 'X-Powered-By'}")
    if _RE_FLASK_JSONRPC_BANNER.search(server_hdr) or _RE_FLASK_JSONRPC_BANNER.search(xpb_hdr):
        emit("rpc-framework", "HIGH", "Flask-JSONRPC banner")
    if _RE_AIOHTTP_JRPC.search(body_sample) or _RE_AIOHTTP_JRPC.search(server_hdr):
        emit("rpc-framework", "HIGH", "aiohttp-json-rpc banner")
    if _RE_PYRO.search(server_hdr) or _RE_PYRO.search(body_sample):
        emit("rpc-framework", "MEDIUM", "Pyro4/5 RPC banner (non-HTTP wire)")
    if _RE_ASTI.search(body_sample) or _RE_ASTI.search(headers_text):
        emit("rpc-framework", "HIGH",
             "ASTi JSON-RPC / Voisus surface detected")

    # ---- X-JSONRPC-* headers ----
    if headers:
        for h in headers:
            if _RE_X_JSONRPC_HEADER.match(h):
                emit("rpc-framework", "HIGH", f"header: {h}")

    # ---- RPC path references in HTML/JS source ----
    for m in _RE_HTML_RPC_REF.finditer(body_sample):
        path = next((g for g in m.groups() if g), "")
        if path:
            emit("rpc-reference", "MEDIUM",
                 f"HTML/JS source refers to RPC path: {path}")
    if _RE_RPC_DISCOVER_REF.search(body_sample):
        emit("rpc-reference", "HIGH",
             "body references rpc.discover / system.listMethods")
    if _RE_FORM_RPC_CT.search(body_sample):
        emit("rpc-reference", "HIGH",
             "<form enctype> advertises an RPC content type")

    # ---- GraphQL ----
    if _RE_GRAPHQL.search(body_sample):
        emit("graphql", "HIGH", "GraphQL __schema or Playground marker")

    # ---- Swagger / OpenAPI ----
    if _RE_SWAGGER.search(body_sample):
        emit("swagger", "HIGH", "swagger/openapi marker in body")

    # ---- Prometheus / health metrics ----
    if _RE_HEALTH_METRICS.search(body_sample):
        emit("api-surface", "HIGH", "Prometheus-format metrics in body")

    # ---- Admin surface ----
    if _RE_ADMIN_SURFACE.search(body_sample):
        emit("admin-surface", "MEDIUM", "admin / management console markers in body")

    # Confidence ordering: HIGH > MEDIUM > LOW, then by kind.
    prio = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    hits.sort(key=lambda h: (prio.get(h.confidence, 99), h.kind, h.hint))
    return hits


def _parse_header(flag: str) -> tuple[str, str]:
    if ":" not in flag:
        raise ValueError(f"--header must be 'Name: value', got: {flag!r}")
    name, _, value = flag.partition(":")
    return name.strip(), value.strip()


def _load_raw(stream: Iterable[str]) -> tuple[dict[str, str], str]:
    # First blank line separates headers from body.
    lines = list(stream)
    headers: dict[str, str] = {}
    body_lines: list[str] = []
    in_body = False
    for ln in lines:
        s = ln.rstrip("\r\n")
        if not in_body and s == "":
            in_body = True
            continue
        if in_body:
            body_lines.append(ln)
        else:
            if ":" in s:
                k, _, v = s.partition(":")
                headers[k.strip()] = v.strip()
    return headers, "".join(body_lines)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="RPC / service content-sniff.")
    ap.add_argument("--url", default="",
                    help="Target URL (reported in hint only; not fetched).")
    ap.add_argument("--body-file",
                    help="Read body bytes from this file (else stdin).")
    ap.add_argument("--header", action="append", default=[],
                    help="Add a response header: 'Name: value' (repeatable).")
    ap.add_argument("--from-raw", action="store_true",
                    help="Parse stdin as a raw HTTP response "
                         "(headers blank-line body).")
    ap.add_argument("--json", action="store_true",
                    help="Emit JSON instead of human-readable rows.")
    ns = ap.parse_args(argv)

    headers: dict[str, str] = {}
    body = ""
    if ns.from_raw:
        headers, body = _load_raw(sys.stdin)
    else:
        if ns.body_file:
            with open(ns.body_file, "rb") as fh:
                body = fh.read().decode(errors="replace")
        else:
            body = sys.stdin.read()
        for h in ns.header:
            name, value = _parse_header(h)
            headers[name] = value

    hits = sniff(url=ns.url, body=body, headers=headers)
    if ns.json:
        print(json.dumps([asdict(h) for h in hits], indent=2))
    else:
        if not hits:
            print("(no RPC / service content signatures)", file=sys.stderr)
            return 0
        for h in hits:
            print(f"{h.confidence:6} {h.kind:18} {h.hint}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
