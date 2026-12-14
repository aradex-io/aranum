#!/usr/bin/env python3
"""collector_timeouts.py - per-slug default timeouts for the wrapped host-enum collectors.

Reads `standalones/timeouts.json` (ADR-008 section 2.5.1; path fixed by ADDENDUM-01 section 3.11) and answers
one question: how many seconds may collector <slug> run before the wrapper's watchdog fires?

    from collector_timeouts import load_registry, resolve_timeout
    reg = load_registry()
    secs = resolve_timeout("creds-hunt", override=args.timeout_s, registry=reg)

Resolution order: an operator `--timeout-s` override, then the slug's table entry, then `default_timeout_s`.

The 1800 s tier is a POLICY CEILING, not a measurement (ADDENDUM-01 section 3.15): a deep walker that reaches it
is reported `status=timeout watchdog_fired=true`, which is an expected outcome and not a regression.

The loader is strict on purpose. A registry that parses but is wrong (a duplicated slug, a string where a number
belongs, 0 for "no limit") would silently change what every collector is allowed to do, so each of those raises
TimeoutRegistryError instead. stdlib only; Python 3.9+.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

REGISTRY_PATH = Path(__file__).resolve().parents[2] / "standalones" / "timeouts.json"
SCHEMA = "aranum-collector-timeouts/1"
# Both wrappers take a whole number of seconds: wrap-collector.sh needs > 0, Invoke-WrappedCollector.ps1 has
# [ValidateRange(1, 86400)]. The registry is held to the narrower of the two so it can be passed straight through.
MIN_TIMEOUT_S = 1
MAX_TIMEOUT_S = 86400
# ADDENDUM-02 section 3.1 slug production; \Z (not $) so a trailing LF cannot slip in.
SLUG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*\Z")


class TimeoutRegistryError(ValueError):
    """The registry file, or an operator-supplied timeout, is not usable."""


def _valid_seconds(value: Any) -> bool:
    # bool is an int subclass: `true` must not be read as 1 second.
    return isinstance(value, int) and not isinstance(value, bool) and MIN_TIMEOUT_S <= value <= MAX_TIMEOUT_S


def _reject_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise TimeoutRegistryError("duplicate key %r in the timeout registry" % key)
        out[key] = val
    return out


@dataclass(frozen=True)
class TimeoutRegistry:
    """A validated registry: `default_timeout_s` plus one entry per collector slug."""

    default_timeout_s: int
    by_slug: Mapping[str, int] = field(default_factory=dict)

    def timeout_for(self, slug: str, override: Optional[int] = None) -> int:
        """Seconds the wrapper deadline should be for `slug`; see resolve_timeout()."""
        if override is not None:
            if not _valid_seconds(override):
                raise TimeoutRegistryError(
                    "--timeout-s must be a whole number of seconds from %d to %d, got %r"
                    % (MIN_TIMEOUT_S, MAX_TIMEOUT_S, override))
            return int(override)
        return int(self.by_slug.get(slug, self.default_timeout_s))

    def __contains__(self, slug: object) -> bool:
        return slug in self.by_slug

    def __len__(self) -> int:
        return len(self.by_slug)


def parse_registry(text: str, source: str = "<string>") -> TimeoutRegistry:
    """Validate registry JSON text and return it as a TimeoutRegistry."""
    try:
        doc = json.loads(text, object_pairs_hook=_reject_duplicates)
    except json.JSONDecodeError as exc:
        raise TimeoutRegistryError("%s: not valid JSON: %s" % (source, exc)) from exc
    if not isinstance(doc, dict):
        raise TimeoutRegistryError("%s: top level must be an object" % source)
    if doc.get("schema") != SCHEMA:
        raise TimeoutRegistryError("%s: schema must be %r, got %r" % (source, SCHEMA, doc.get("schema")))
    default = doc.get("default_timeout_s")
    if not _valid_seconds(default):
        raise TimeoutRegistryError("%s: default_timeout_s must be a whole number of seconds from %d to %d, got %r"
                                   % (source, MIN_TIMEOUT_S, MAX_TIMEOUT_S, default))
    table = doc.get("timeout_s_by_slug")
    if not isinstance(table, dict) or not table:
        raise TimeoutRegistryError("%s: timeout_s_by_slug must be a non-empty object" % source)
    for slug, secs in table.items():
        if not SLUG_RE.match(slug):
            raise TimeoutRegistryError("%s: %r is not a valid collector slug" % (source, slug))
        if not _valid_seconds(secs):
            raise TimeoutRegistryError(
                "%s: timeout for %r must be a whole number of seconds from %d to %d, got %r"
                % (source, slug, MIN_TIMEOUT_S, MAX_TIMEOUT_S, secs))
    return TimeoutRegistry(default_timeout_s=default, by_slug=dict(table))


def load_registry(path: Optional[Path] = None) -> TimeoutRegistry:
    """Load and validate `standalones/timeouts.json` (or `path`). A missing file is an error, never a silent default."""
    target = Path(path) if path is not None else REGISTRY_PATH
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise TimeoutRegistryError("cannot read the timeout registry %s: %s" % (target, exc)) from exc
    return parse_registry(text, source=str(target))


def resolve_timeout(slug: str, override: Optional[int] = None,
                    registry: Optional[TimeoutRegistry] = None) -> int:
    """Timeout in seconds for collector `slug`: `override` (the --timeout-s flag) wins, then the table, then the default."""
    reg = registry if registry is not None else load_registry()
    return reg.timeout_for(slug, override)
