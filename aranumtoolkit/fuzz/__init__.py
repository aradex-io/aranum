"""aranum fuzz — raw-HTTP-request fuzzer with FUZZ marker.

PLAN-006 Feature C. See docs/plans/PLAN-006-11DEC2026-smart-rpc-fuzz-
unknown-web.md for the design + §9 OPSEC invariants. This package is
stdlib-only; it fires HTTP requests only at the host named in the
scope map and only when --authorize is set.
"""

__all__ = ("parser", "engine", "scope")
