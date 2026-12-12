#!/usr/bin/env python3
"""Scope gate for `aranum fuzz` — §9 OPSEC invariant enforcer.

Reads a JSON scope map (`~/.aranum-scope.json` by default, or the path
given via `--scope-file`) and verifies the target hostname is listed.
Refuses to return otherwise.

Scope map shape (one object; unknown keys ignored):

    {
      "hosts": ["target.lab", "api.staging.example"],
      "domains": ["example.lab"]
    }

`hosts` is an exact-match list of lowercased hostnames.
`domains` is a suffix-match list — a hostname matches if it ends with
`"." + domain` or equals the domain exactly.

No wildcard regex; the goal is to refuse surprising matches.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path


DEFAULT_SCOPE_FILE = Path.home() / ".aranum-scope.json"


class ScopeError(Exception):
    """Raised when the scope map is missing, malformed, or disallows."""


@dataclass
class Scope:
    hosts: tuple[str, ...]
    domains: tuple[str, ...]

    def allows(self, host: str) -> bool:
        if not host:
            return False
        h = host.lower()
        if h in self.hosts:
            return True
        for d in self.domains:
            if h == d or h.endswith("." + d):
                return True
        return False


def load_scope(path: Path | None = None) -> Scope:
    """Load the scope map from `path`, or DEFAULT_SCOPE_FILE. Raises
    ScopeError with an actionable message if the file is missing or
    malformed.
    """
    p = Path(path) if path else DEFAULT_SCOPE_FILE
    if not p.is_file():
        raise ScopeError(
            f"scope file not found: {p}\n"
            f"  create {p} with a JSON object:\n"
            '    {"hosts": ["your.target.example"]}\n'
            f"  or pass --scope-file <path>"
        )
    try:
        data = json.loads(p.read_text())
    except (OSError, json.JSONDecodeError) as e:
        raise ScopeError(f"scope file is not valid JSON: {p}: {e}")

    if not isinstance(data, dict):
        raise ScopeError(f"scope file must be a JSON object: {p}")

    hosts = data.get("hosts", [])
    domains = data.get("domains", [])
    if not isinstance(hosts, list) or not all(isinstance(x, str) for x in hosts):
        raise ScopeError(f'scope "hosts" must be a list of strings: {p}')
    if not isinstance(domains, list) or not all(isinstance(x, str) for x in domains):
        raise ScopeError(f'scope "domains" must be a list of strings: {p}')

    return Scope(
        hosts=tuple(h.strip().lower() for h in hosts if h.strip()),
        domains=tuple(d.strip().lower() for d in domains if d.strip()),
    )


def require(host: str, scope_file: Path | None = None) -> Scope:
    """Load scope and raise ScopeError if `host` is not permitted.

    Returns the loaded Scope on success.
    """
    scope = load_scope(scope_file)
    if not scope.allows(host):
        raise ScopeError(
            f"target host {host!r} is not in the scope map "
            f"({scope_file or DEFAULT_SCOPE_FILE}).\n"
            f"  current hosts={list(scope.hosts)} domains={list(scope.domains)}\n"
            f"  §9 OPSEC invariant #3: operator-chosen targets only; "
            f"add the host to the scope file before running."
        )
    return scope
