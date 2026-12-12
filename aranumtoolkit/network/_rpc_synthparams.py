#!/usr/bin/env python3
"""Safe-literal parameter synthesizer for RPC method invocation.

PLAN-006 Feature A step 2. Given a mined signature from an XML-RPC
`system.methodSignature` or an OpenRPC `params` schema, emit a list of
synthesized parameter values whose types match — and whose values are
safe. Safe means: non-destructive, non-credential-shaped, non-path-like,
non-injectable. The point is to give dispatchers enough shape to
actually invoke a method that takes `(int, string)` on a server that
doesn't carry OpenRPC `examples`, without the dispatcher having to
guess literals from scratch.

What it does NOT do:
- synthesize credentials, path strings, email addresses, SQL fragments,
  shell fragments, or anything that looks like a real argument;
- call anything — pure synthesis, no network;
- validate the server. The dispatcher is still responsible for refusing
  to invoke CRITICAL methods per `rpc_classify`.

Two input flavours:

1. XML-RPC methodSignature — a `;`-separated column string of lowercase
   type tags. The first column is the return type; the rest are args:
       int;string;int   -> return int, arg0 string, arg1 int
   Multiple signatures may be joined with `|` (the shell layer picks
   the first); we accept either form on `--xmlrpc-sig`.

2. OpenRPC — a JSON list under `params` from an `rpc.discover` doc:
       [{"name":"id","schema":{"type":"integer"}}, ...]

Output (`--out xmlrpc` or `--out json`):

- `--out xmlrpc`: an XML-RPC `<params>…</params>` fragment ready to
  splice into a `<methodCall>` body.
- `--out json`: a JSON array ready to splice into a JSON-RPC payload's
  `params` field.

Safe literal defaults (fixed, documented, never tweaked at runtime):

| XML-RPC type       | JSON-Schema type  | Value                  |
|--------------------|-------------------|------------------------|
| `int`, `i4`, `i8`  | `integer`         | 1                      |
| `double`           | `number`          | 1.0                    |
| `boolean`          | `boolean`         | false                  |
| `string`           | `string`          | "aranum-probe"         |
| `base64`           | (n/a)             | "" (empty base64)      |
| `dateTime.iso8601` | `string` w/ fmt   | "20260101T00:00:00"    |
| `array`            | `array`           | []                     |
| `struct`           | `object`          | {}                     |
| `null` / unknown   | `null`            | null                   |

If the signature declares N args but one of them is unmappable (opaque
custom type name), the synthesizer refuses to emit (exit 2) rather than
guess — the dispatcher stays with its current zero-arg or
example-driven path. That is intentional; a wrong literal is worse than
no invocation.
"""
from __future__ import annotations

import argparse
import json
import sys
import xml.sax.saxutils as _xmlutil
from typing import Any

# --- Safe-literal table ------------------------------------------------------

_XMLRPC_LITERALS: dict[str, dict[str, str]] = {
    # Each entry is {xml_tag, xml_text}.
    "int":      {"tag": "int",      "text": "1"},
    "i4":       {"tag": "i4",       "text": "1"},
    "i8":       {"tag": "i8",       "text": "1"},
    "double":   {"tag": "double",   "text": "1.0"},
    "boolean":  {"tag": "boolean",  "text": "0"},
    "string":   {"tag": "string",   "text": "aranum-probe"},
    "base64":   {"tag": "base64",   "text": ""},
    "datetime.iso8601": {"tag": "dateTime.iso8601",
                        "text": "20260101T00:00:00"},
    "array":    {"tag": "array",    "text": "<data></data>"},
    "struct":   {"tag": "struct",   "text": ""},
    "nil":      {"tag": "nil",      "text": ""},
}

_JSON_LITERALS: dict[str, Any] = {
    "integer": 1,
    "number":  1.0,
    "boolean": False,
    "string":  "aranum-probe",
    "array":   [],
    "object":  {},
    "null":    None,
}


def _norm_xmlrpc_type(t: str) -> str:
    return t.strip().lower()


def _norm_json_type(t: str) -> str:
    return t.strip().lower()


# --- Core synthesis ----------------------------------------------------------


def synth_xmlrpc_params(sig: str) -> str:
    """Synthesize an XML-RPC <params>...</params> fragment.

    `sig` is a `;`-separated column string; the first column is the
    return type and is ignored. Multiple signatures joined with `|`
    are supported — only the first non-empty one is used. If any
    declared type is not in _XMLRPC_LITERALS we raise ValueError.
    """
    if not sig:
        return "<params></params>"
    first = next((s for s in sig.split("|") if s.strip()), "")
    cols = [c for c in first.split(";") if c != ""]
    if len(cols) <= 1:
        # zero-arg signature
        return "<params></params>"
    arg_types = [_norm_xmlrpc_type(c) for c in cols[1:]]
    pieces: list[str] = []
    for t in arg_types:
        spec = _XMLRPC_LITERALS.get(t)
        if spec is None:
            raise ValueError(f"unmappable xml-rpc type: {t}")
        inner = _xmlutil.escape(spec["text"]) if t not in {"array", "struct"} else spec["text"]
        pieces.append(f"<param><value><{spec['tag']}>{inner}</{spec['tag']}></value></param>")
    return "<params>" + "".join(pieces) + "</params>"


def synth_json_params(params: list[dict]) -> list[Any]:
    """Synthesize a JSON-RPC params list from OpenRPC `params`.

    Each entry must carry `name` and `schema.type`. Anything we can't
    classify raises ValueError.
    """
    out: list[Any] = []
    for p in params:
        if not isinstance(p, dict):
            raise ValueError("openrpc param is not a dict")
        schema = p.get("schema") or {}
        t = _norm_json_type(schema.get("type", ""))
        if t not in _JSON_LITERALS:
            raise ValueError(f"unmappable json type: {t or '<missing>'}")
        out.append(_JSON_LITERALS[t])
    return out


# --- CLI ---------------------------------------------------------------------


def _main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        description="PLAN-006 Feature A: safe-literal RPC parameter synth.")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--xmlrpc-sig",
                   help="methodSignature column string (';'-separated, "
                        "optional '|' between alternates). First column "
                        "= return type.")
    g.add_argument("--openrpc-params",
                   help="JSON list of OpenRPC params objects.")
    ap.add_argument("--out", choices=("xmlrpc", "json"), required=True,
                    help="output format.")
    args = ap.parse_args(argv)

    try:
        if args.xmlrpc_sig is not None:
            if args.out != "xmlrpc":
                print("--xmlrpc-sig requires --out xmlrpc", file=sys.stderr)
                return 2
            sys.stdout.write(synth_xmlrpc_params(args.xmlrpc_sig))
            return 0
        else:
            params = json.loads(args.openrpc_params)
            if not isinstance(params, list):
                print("--openrpc-params must be a JSON list", file=sys.stderr)
                return 2
            synthed = synth_json_params(params)
            if args.out == "json":
                sys.stdout.write(json.dumps(synthed, separators=(",", ":")))
            else:
                # XML-RPC output from OpenRPC: map JSON types back to XML-RPC.
                # Rare path; dispatchers wire the matching output themselves.
                print("OpenRPC → XML-RPC not supported in this helper",
                      file=sys.stderr)
                return 2
            return 0
    except ValueError as e:
        print(f"synthparams: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
