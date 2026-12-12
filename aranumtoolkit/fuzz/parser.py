#!/usr/bin/env python3
"""Raw HTTP request parser with FUZZ marker.

Request file format (what you'd paste out of Burp / browser dev
tools): a request-line, CRLF-separated headers, a blank line, then
an optional body. The literal ASCII token `FUZZ` marks a single
injection point. The parser:

- normalizes line endings (CRLF or LF both accepted);
- splits request-line (`METHOD /path HTTP/version`);
- parses headers into a case-insensitive OrderedDict wrapper;
- preserves body bytes verbatim;
- locates the FUZZ marker and classifies its position:
    - "request-line"   — in the path/query of the request-line
    - "header-value:<Name>" — in a header value
    - "body"           — in the body
    - "none"           — no FUZZ marker (invalid for fuzzing use)
- requires exactly ONE marker (multi-marker templates are a
  non-goal in v0.37.0 per PLAN-006 §Non-goals).

Returns a `ParsedRequest` dataclass. The engine uses `.render(payload)`
to substitute the marker for each payload and `.target_url()` +
`.target_host()` to pull the connection target.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Tuple
import re


FUZZ_MARKER = "FUZZ"


class ParseError(ValueError):
    """Raised on any malformed input."""


@dataclass
class Header:
    name: str
    value: str


@dataclass
class ParsedRequest:
    method: str
    raw_target: str     # the request-line path+query as written
    http_version: str   # e.g. "HTTP/1.1"
    headers: List[Header] = field(default_factory=list)
    body: str = ""
    marker_position: str = "none"  # one of request-line|header-value:<N>|body|none
    source_text: str = ""

    # --- helpers for the engine --------------------------------------------

    def header(self, name: str) -> str | None:
        n = name.lower()
        for h in self.headers:
            if h.name.lower() == n:
                return h.value
        return None

    def target_host(self) -> str:
        """Return the hostname only (strip port)."""
        host = self.header("Host") or ""
        return host.split(":", 1)[0].strip()

    def target_port(self, scheme: str = "http") -> int:
        host = self.header("Host") or ""
        if ":" in host:
            try:
                return int(host.rsplit(":", 1)[1])
            except ValueError:
                pass
        return 443 if scheme == "https" else 80

    def target_url(self, scheme: str = "http") -> str:
        """Return the full target URL (scheme + Host header + request-line path)."""
        host = self.header("Host") or ""
        return f"{scheme}://{host}{self.raw_target}"

    def render(self, payload: str) -> "ParsedRequest":
        """Return a clone with FUZZ replaced by `payload` at the marker
        position. If there is no marker, return a clone unchanged.
        """
        if self.marker_position == "none":
            return self

        new_headers = [Header(h.name, h.value) for h in self.headers]
        new_target = self.raw_target
        new_body = self.body

        if self.marker_position == "request-line":
            new_target = self.raw_target.replace(FUZZ_MARKER, payload, 1)
        elif self.marker_position == "body":
            new_body = self.body.replace(FUZZ_MARKER, payload, 1)
        elif self.marker_position.startswith("header-value:"):
            hn = self.marker_position.split(":", 1)[1]
            for h in new_headers:
                if h.name == hn and FUZZ_MARKER in h.value:
                    h.value = h.value.replace(FUZZ_MARKER, payload, 1)
                    break

        return ParsedRequest(
            method=self.method,
            raw_target=new_target,
            http_version=self.http_version,
            headers=new_headers,
            body=new_body,
            marker_position=self.marker_position,
            source_text=self.source_text,
        )

    def as_wire_bytes(self) -> bytes:
        """Serialize to the on-the-wire HTTP/1.x byte form (CRLF-separated)."""
        out: list[str] = [f"{self.method} {self.raw_target} {self.http_version}"]
        for h in self.headers:
            out.append(f"{h.name}: {h.value}")
        out.append("")
        header_block = "\r\n".join(out) + "\r\n"
        return header_block.encode("latin-1", "replace") + self.body.encode(
            "utf-8", "replace")


# --- parsing -----------------------------------------------------------------


_REQLINE_RE = re.compile(r"^([A-Z]+)\s+(\S+)\s+(HTTP/\d\.\d)\s*$")


def parse(text: str) -> ParsedRequest:
    """Parse a raw HTTP request string into a ParsedRequest.

    Accepts CRLF or LF line endings. Raises ParseError on malformed
    input, on missing Host header (required per HTTP/1.1), or on
    multiple FUZZ markers.
    """
    if not text:
        raise ParseError("empty request text")

    # Normalize to LF internally; the body retains its own bytes.
    unified = text.replace("\r\n", "\n").replace("\r", "\n")
    try:
        header_block, body = unified.split("\n\n", 1)
    except ValueError:
        header_block = unified
        body = ""

    lines = header_block.split("\n")
    if not lines:
        raise ParseError("no request line")

    m = _REQLINE_RE.match(lines[0])
    if not m:
        raise ParseError(f"malformed request line: {lines[0]!r}")
    method, target, version = m.group(1), m.group(2), m.group(3)

    headers: list[Header] = []
    for raw in lines[1:]:
        raw = raw.rstrip()
        if not raw:
            continue
        if ":" not in raw:
            raise ParseError(f"malformed header: {raw!r}")
        name, value = raw.split(":", 1)
        name = name.strip()
        value = value.lstrip()
        if not name:
            raise ParseError(f"empty header name in line: {raw!r}")
        headers.append(Header(name=name, value=value))

    has_host = any(h.name.lower() == "host" for h in headers)
    if not has_host:
        raise ParseError("request is missing required Host header")

    marker_positions: list[Tuple[str, str]] = []
    # request-line
    if FUZZ_MARKER in target:
        marker_positions.append(("request-line", ""))
    # headers
    for h in headers:
        if FUZZ_MARKER in h.value:
            marker_positions.append(("header-value", h.name))
    # body
    if FUZZ_MARKER in body:
        marker_positions.append(("body", ""))

    total = (
        target.count(FUZZ_MARKER)
        + sum(h.value.count(FUZZ_MARKER) for h in headers)
        + body.count(FUZZ_MARKER)
    )
    if total > 1:
        raise ParseError(
            f"multiple FUZZ markers found ({total}); PLAN-006 requires exactly one")

    if total == 0:
        marker_position = "none"
    else:
        kind, name = marker_positions[0]
        marker_position = kind if kind != "header-value" else f"header-value:{name}"

    return ParsedRequest(
        method=method,
        raw_target=target,
        http_version=version,
        headers=headers,
        body=body,
        marker_position=marker_position,
        source_text=text,
    )
