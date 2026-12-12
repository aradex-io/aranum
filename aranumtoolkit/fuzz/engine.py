#!/usr/bin/env python3
"""Baseline + diff fuzzing engine.

PLAN-006 Feature C step 2. Takes a `ParsedRequest` + a payload list +
a target URL, fires each payload-substituted request, compares its
response to a baseline (where FUZZ=`aranum-baseline`), and scores a
`hit` with a per-type reason.

stdlib-only (urllib.request). Uses the Python 3 TLS `ssl` context to
accept a self-signed cert when `--insecure` is on — the operator's
scope map and `--authorize` already gate the fire.

Scoring rules (simple + reproducible):
- `cmdi`  : body-length delta > 3× baseline OR a time-based payload
            that elapses > (baseline * 2.5) + 3 s.
- `sqli`  : the per-engine error substrings appear in the body AND
            were not in the baseline body.
- `ssti`  : the payload's arithmetic marker is in the response body
            (e.g. jinja {{49*49}} -> "2401").
- `xss`   : the payload is reflected VERBATIM in the body AND
            baseline did not contain it.
- `lfi`   : a signature string of the targeted file is in the body
            (e.g. "root:x:0:0:" for /etc/passwd).

Non-goals (v0.37.0): payload mutation, OOB confirmation, stateful
session re-use. Everything is stateless per-payload.
"""
from __future__ import annotations

import csv
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Iterable

from .parser import ParsedRequest


@dataclass
class Baseline:
    status: int
    length: int
    ms: float
    body_hash: str
    body_text: str  # kept for sqli error-string diff


@dataclass
class ShotResult:
    payload: str
    status: int
    length: int
    ms: float
    hit: bool
    reason: str


SQLI_ERROR_SIGS = {
    "error_my": (
        "You have an error in your SQL syntax",
        "MySQL server version",
        "supplied argument is not a valid MySQL",
    ),
    "error_pg": (
        "PostgreSQL",
        "PG::SyntaxError",
        "ERROR: unterminated quoted string",
    ),
    "error_ms": (
        "Unclosed quotation mark",
        "Microsoft OLE DB Provider",
        "SQLServerException",
    ),
    "error_oracle": (
        "ORA-00933", "ORA-00936", "ORA-01756",
    ),
}

SSTI_MARKERS = {
    "jinja":      ("{{49*49}}",    "2401"),
    "twig":       ("{{ 49*49 }}",  "2401"),
    "velocity":   ("#set($x=49*49)$x", "2401"),
    "freemarker": ("${49*49}",     "2401"),
    "erb":        ("<%= 49*49 %>", "2401"),
    "smarty":     ("{49*49}",      "2401"),
    "mako":       ("${49*49}",     "2401"),
    "golang":     ("{{49*49}}",    "2401"),
}

LFI_SIGS = {
    "/etc/passwd":   "root:x:0:0:",
    "/etc/hostname": None,       # no reliable canary; length-only check
    "/windows/win.ini": "[fonts]",
}


def _make_opener(insecure: bool, timeout: float) -> urllib.request.OpenerDirector:
    handler = urllib.request.HTTPSHandler(
        context=ssl._create_unverified_context() if insecure else ssl.create_default_context()
    )
    return urllib.request.build_opener(handler)


def _send(req: ParsedRequest, url: str, opener: urllib.request.OpenerDirector,
          timeout: float) -> tuple[int, str, float]:
    body = req.body.encode("utf-8", "replace") if req.body else None
    headers = {h.name: h.value for h in req.headers}
    r = urllib.request.Request(url=url, data=body, method=req.method, headers=headers)
    t0 = time.monotonic()
    try:
        with opener.open(r, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", "replace")
        status = e.code
    elapsed = (time.monotonic() - t0) * 1000.0
    return status, text, elapsed


def fire_baseline(req: ParsedRequest, url: str, *, insecure: bool = False,
                  timeout: float = 15.0) -> Baseline:
    probe = req.render("aranum-baseline")
    opener = _make_opener(insecure, timeout)
    status, text, ms = _send(probe, url, opener, timeout)
    return Baseline(status=status, length=len(text), ms=ms,
                    body_hash=sha256(text.encode("utf-8", "replace")).hexdigest(),
                    body_text=text)


def score(req_type: str, variant: str, baseline: Baseline, status: int,
          body: str, elapsed_ms: float) -> tuple[bool, str]:
    """Return (hit, reason) per the §Scoring-rules docstring."""
    body_len = len(body)
    if req_type == "cmdi":
        if "time_based" in variant and elapsed_ms > (baseline.ms * 2.5 + 3000.0):
            return True, f"time-delta: {elapsed_ms:.0f}ms vs {baseline.ms:.0f}ms baseline"
        if baseline.length > 0 and body_len > baseline.length * 3:
            return True, f"body-length delta: {body_len} vs {baseline.length} baseline"
        return False, ""

    if req_type == "sqli":
        sigs = SQLI_ERROR_SIGS.get(variant, ())
        for sig in sigs:
            if sig in body and sig not in baseline.body_text:
                return True, f"sql-error-string: {sig!r}"
        return False, ""

    if req_type == "ssti":
        mark = SSTI_MARKERS.get(variant)
        if mark and mark[1] in body and mark[1] not in baseline.body_text:
            return True, f"ssti-marker: {mark[1]!r} evaluated"
        return False, ""

    if req_type == "xss":
        # Reflected VERBATIM check happens in run() because it needs the
        # actual payload — pass through here.
        return False, ""

    if req_type == "lfi":
        for _, sig in LFI_SIGS.items():
            if sig and sig in body and sig not in baseline.body_text:
                return True, f"lfi-signature: {sig!r}"
        return False, ""

    return False, ""


def run(req: ParsedRequest, *, url: str, payloads: Iterable[str],
        type_: str, variant: str,
        insecure: bool = False, timeout: float = 15.0,
        audit_log: Path | None = None) -> list[ShotResult]:
    """Fire each payload through `req` and score it against `baseline`.

    `audit_log` is appended with one `payload\tstatus\tlen\tms\thit\treason`
    row per fire. The caller is expected to pre-create its parent.
    """
    baseline = fire_baseline(req, url, insecure=insecure, timeout=timeout)
    opener = _make_opener(insecure, timeout)
    results: list[ShotResult] = []
    for payload in payloads:
        if not payload.strip():
            continue
        try:
            fired = req.render(payload)
            status, body, ms = _send(fired, url, opener, timeout)
        except (urllib.error.URLError, OSError) as e:
            results.append(ShotResult(payload=payload, status=0, length=0, ms=0.0,
                                      hit=False, reason=f"transport: {e}"))
            continue

        hit, reason = score(type_, variant, baseline, status, body, ms)
        # Reflected-XSS check: payload reflected verbatim and new vs baseline.
        if type_ == "xss" and payload in body and payload not in baseline.body_text:
            hit = True
            reason = "xss-reflect: payload verbatim in body"

        res = ShotResult(payload=payload, status=status, length=len(body),
                         ms=ms, hit=hit, reason=reason)
        results.append(res)

        if audit_log is not None:
            with audit_log.open("a") as fh:
                w = csv.writer(fh, delimiter="\t")
                w.writerow([payload, status, len(body), f"{ms:.0f}",
                            "hit" if hit else "", reason])

    return results


__all__ = ("Baseline", "ShotResult", "fire_baseline", "run", "score")
