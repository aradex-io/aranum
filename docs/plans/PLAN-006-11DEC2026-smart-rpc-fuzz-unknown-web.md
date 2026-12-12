# PLAN-006 — smart-RPC detection, unknown→web upgrade, aranum fuzz

**Status**: draft · 11DEC2026 · covers aranum v0.37.0
**Owner directive**: 11DEC2026 (stop-hook feedback following v0.36.8 release)

> *"For xml and json rpc enum, I want the script to grab potential methods
> and parameters and test them — essentially smart fuzzing based on a
> really good regex and parsing algorithm. I also mean things like simple
> python servers serving json rpc — like for asti. The script should be
> able to find web pages with json rpc language, detect it, then grab it."*
>
> *"Bug: unknown ports that are web servers are not being scanned as web
> servers. We need a function that takes unknown ports and probes them
> with httpx."*
>
> *"Smart fuzzer. Full request via a txt file with a 'FUZZ' and a type
> specified — ex `aranum fuzz request.txt --type cmdi --variant bash_sub`
> → fuzz the specific parameter declared by FUZZ, using the provided
> request, focused on cmdi, with specific variant focused on bash
> substitution."*

## Three features

### A. Smart RPC detection + real-parameter fuzzing

Current state (v0.36.8): `enum-xmlrpc.sh` and `enum-jsonrpc.sh` POST a
`system.listMethods` / `rpc.discover` to a fixed path grid
(`/RPC2`, `/xmlrpc.php`, `/jsonrpc`, …), classify discovered methods
via `_rpc_classify.sh`, and gate opt-in SAFE invocation behind
`ARANUM_RPC_INVOKE_SAFE=1` (first-example-params or empty-params only
— never synthesizes values).

Owner wants two things more:

1. **Content-sniff detection.** A Python server serving JSON-RPC on
   `/`, `/api`, `/endpoint`, `/service`, or any other non-canonical
   path is invisible to the path grid, but the HTML/JSON body often
   advertises itself (`jsonrpc`, `"jsonrpc":"2.0"`, `method`,
   `methodCall`, `methodName`, server banners for `Werkzeug`,
   `jsonrpcserver`, `Flask-JSONRPC`, `aiohttp-json-rpc`, etc.).
   New flow: on every discovered HTTP target, pull `/`, scan body
   + headers for RPC signatures, and if it matches, add the hit
   path to the discovery queue.

2. **Real smart-fuzz with mined parameters.** Introspected methods
   today are either invoked with their OpenRPC `example` params or
   skipped. Owner wants: *mine* parameter types from
   `system.methodSignature` (XML-RPC) / the OpenRPC `params` schema
   (JSON-RPC) — if the method takes `(int, string)`, synthesize one
   safe int and one safe string and invoke. Record return value /
   fault shape. This gives real behaviour data where the server
   doesn't carry examples.

**Signatures to detect** (regex catalogue, applied to body + headers):

| Signature | Confidence | What it means |
|---|---|---|
| `"jsonrpc"\s*:\s*"2\.0"` in body | HIGH | JSON-RPC 2.0 endpoint |
| `<methodCall>` / `<methodResponse>` | HIGH | XML-RPC endpoint |
| `rpc.discover` / `system.listMethods` referenced | HIGH | introspection path exists |
| `Werkzeug/\d` + any `method`/`params` | HIGH | Flask-JSONRPC stack |
| `Server: jsonrpcserver/` | HIGH | Python jsonrpcserver lib |
| `X-JSONRPC-\w+` header | HIGH | explicit RPC header |
| `method"`, `params"`, `id"` in JSON body | MEDIUM | likely RPC |
| `jsonrpc` in `<script>` / `<form action>` | MEDIUM | HTML hints at an RPC |
| `<form>` POSTs `application/xml-rpc` | MEDIUM | XML-RPC client |
| `aranum-asti` style: "ASTi JSON-RPC" string | HIGH | targeted for ASTi gear |

Beyond RPC, extend the *content-sniff pattern* to admin surfaces the
dashboard already fingerprints at known paths — `/admin`, `/api`,
`/health`, `/metrics`, `/status`, `/graphql`, `/debug/vars` — by also
reading the body text when the path 200s so a non-standard path with
the right content classifies correctly. Gets its own helper at
`network/_content_sniff.py`.

**Deliverables for A**:

- `aranumtoolkit/network/_content_sniff.py` — stdlib-only. Takes a
  URL + body + headers, returns a list of `{kind, confidence, hint}`.
- Reuse hits from `_content_sniff.py` in `enum-http.sh` C.13 as a
  follow-up pass so the dispatcher re-routes to the matching service
  dispatcher.
- `enum-xmlrpc.sh` / `enum-jsonrpc.sh`: body-scan every 2xx reply
  for RPC signatures before trying the method-list probe; add any
  matching URL to the per-endpoint summary.
- `_rpc_classify.sh`: add `extract_param_types` function — returns
  `[{"name":"id","type":"int"}, {"name":"name","type":"string"}]`
  from method signatures.
- Parameter synthesizer: `_rpc_synthparams.py` — for each `(name,
  type)`, emit a safe literal: `int→1`, `string→"aranum-probe"`,
  `bool→false`, `float→1.0`, `array→[]`, `object→{}`, `null→null`.
  Never fabricates credential-looking strings; refuses to synthesize
  for CRITICAL methods per the classifier.

### B. Unknown → web upgrade

Current state: `enum-unknown.sh` uses `curl -ksI` per unknown port
and writes `_http_targets.txt`, but then only runs nmap's `http-*`
NSE set against the list. The full `enum-http.sh` product-
fingerprint phase C.13 (nuclei, ffuf, 40+ product detectors, cert+
SAN pivot, etc.) never runs on unknown-port web servers.

**Deliverables for B**:

- `enum-unknown.sh` step 2 rewritten: prefer `httpx` when installed
  (handles HTTP/2, SNI, weird ports, redirects correctly). Falls back
  to the current `curl -ksI` for python-less / httpx-less hosts.
- Write `_upgraded_http_targets.txt` with the confirmed-HTTP set.
- New step 5a: once the `_upgraded_http_targets.txt` is non-empty,
  shell out into `enum-http.sh` with that target list — same
  `--output`, same `--timeout`, same `--write` scope (never
  escalated). Flag the follow-up with `[i] unknown→http upgrade: N
  ports` so the operator sees it in the summary.
- Honest reporting: if httpx is missing, say so loud, don't claim
  the upgrade happened.

### C. `aranum fuzz` subcommand

New top-level command. CLI shape:

```
aranum fuzz <request.txt> --type <class> --variant <name> [--authorize]
```

Request file format: standard raw HTTP request bytes (what you'd
paste out of Burp / a browser dev tools). Literal `FUZZ` string
marks the single injection point:

```
POST /api/login HTTP/1.1
Host: target.lab
Content-Type: application/json

{"user":"admin","host":"FUZZ"}
```

**Payload library**: `aranumtoolkit/fuzz/<type>/<variant>.txt` — one
payload per line.

| `--type` | `--variant` examples |
|---|---|
| `cmdi` | `bash_sub`, `backtick`, `semicolon`, `pipe`, `logical_and`, `newline`, `time_based`, `blind_dns` |
| `sqli` | `union`, `error_ms`, `error_my`, `error_pg`, `error_oracle`, `blind_time`, `blind_bool`, `boolean_based`, `stacked` |
| `ssti` | `jinja`, `twig`, `velocity`, `freemarker`, `erb`, `smarty`, `mako`, `golang` |
| `xxe` | `basic`, `oob`, `blind`, `parameter_entity`, `expect_cmd` |
| `xss` | `reflected`, `attribute`, `js_context`, `dom`, `event_handler` |
| `ssrf` | `localhost`, `cloud_meta_aws`, `cloud_meta_gcp`, `cloud_meta_azure`, `file`, `dict`, `gopher` |
| `lfi` | `traversal`, `filter_php`, `wrapper_php`, `log_poison` |
| `rfi` | `data_uri`, `http`, `smb` |

**Fuzzing engine** (`aranumtoolkit/fuzz/engine.py`, stdlib-only):

1. Parse the raw HTTP request; identify the `FUZZ` marker position
   (body + any single header value).
2. Fire a **baseline** request with `FUZZ` replaced by a known-safe
   token (`aranum-baseline`); record status, length, timing,
   content-hash.
3. For every payload: fire the request, compare to baseline, score.
   - cmdi/sqli: diff in body length > 3× baseline → hit;
     time-based payloads: elapsed > baseline × 2.5 + 3 s → hit.
   - ssti: payload-specific marker returned (e.g. jinja `{{49*49}}`
     → `2401` in body).
   - xxe/xxe-oob: watch for the payload's canary string.
4. Report: one TSV row per payload (`payload, status, len, ms, hit,
   reason`) + one `findings.md` summary at the end.

**OPSEC invariants (§9)**:

1. Must be explicitly gated. The subcommand refuses to run without
   `--authorize` *and* the target hostname being in a scope-map
   file (`~/.aranum-scope.json` or `--scope-file <path>`).
2. Never emits `--write` into the target's filesystem; only generates
   HTTP requests to the endpoint the operator already pointed at.
3. Logs every fired payload to `fuzz-audit.log` for later review.

**Deliverables for C**:

- `aranumtoolkit/fuzz/__init__.py`
- `aranumtoolkit/fuzz/engine.py`
- `aranumtoolkit/fuzz/parser.py` — raw HTTP request parser
- `aranumtoolkit/fuzz/payloads/<type>/<variant>.txt` — payload lists
- `aranum.py`: add `fuzz` to `_COMMANDS` dispatcher
- `aranumtoolkit/tests/test_fuzz_engine.py` + fixture requests

## Sprints

| Sprint | Feature | Est. hours |
|---|---|---|
| S1 | A.1 content-sniff helper + regex catalogue | 3 |
| S2 | A.2 parameter mining + synthesizer | 3 |
| S3 | A.3 wire into enum-xmlrpc / enum-jsonrpc / enum-http | 3 |
| S4 | B.1 enum-unknown httpx probe + enum-http re-dispatch | 3 |
| S5 | C.1 fuzz request parser + engine | 4 |
| S6 | C.2 payload library + scoring | 3 |
| S7 | C.3 aranum.py wiring + scope gate + tests | 3 |
| S8 | Peer review (codex) + regression + release | 2 |

## Non-goals (v0.37.0)

- gRPC / SOAP / GraphQL mutation fuzzing (separate wave)
- Authenticated fuzzing with stored session cookies (owner
  deliberately keeps the FUZZ marker explicit; no auth is in scope yet)
- Headless-browser DOM XSS confirmation
- Payload mutation / genetic algorithms — stick to curated lists

## Integrity guards

- Content-sniff is **detect-only**: it never writes to the target,
  never invokes a method, never replays a form. Classification goes
  into the findings model only.
- Parameter synthesis is strictly safe-literal; it will not invent
  path strings, filenames, or credential-shaped data.
- `aranum fuzz` requires scope gate (as §9 above).
- Every new payload added to the library must carry a one-line
  provenance comment: where the payload came from (PayloadsAllThe-
  Things rev, HackTricks section, researcher attribution).
