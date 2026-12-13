---
service: xmlrpc
title: XML-RPC
ports: 80, 443, 8080, 8443, 602, 8834
aliases: xml-rpc, xmlrpc-beep, nessus-xmlrpc
---

# XML-RPC — quick wins

**When you see it:** a web app serving `/xmlrpc.php`, `/RPC2`, `/xmlrpc`, `/api/xmlrpc`,
or a bespoke path that accepts a `<methodCall>` document and replies with a
`<methodResponse>`. Most XML-RPC endpoints expose `system.listMethods`, giving you a free
inventory of the live attack surface.

> Authorized testing only. Triage is NOT one call per path — the dispatcher
> probes paths until the first `<methodResponse>`, then issues two further
> introspection calls (`system.methodSignature`, `system.methodHelp`) **for
> every parsed method**. Later paths are skipped once an endpoint has
> answered. Application methods are not invoked by default; see the
> "Opt-in invocation" section below for the one case that is.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-xmlrpc.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-xmlrpc.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `80, 443, 8080, 8443, 602, 8834`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`

### Phase catalog

- **1 / discovery** — XML-RPC endpoint path discovery
- **2 / enumeration** — system.listMethods and risky-method flagging

### Risk & scope

- Tags: `web`, `legacy-api`, `rpc`.
- Priority base: `620`.
- Next action: Review exposed methods, especially WordPress pingback/users and supervisor

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
# Common XML-RPC paths (dispatcher iterates these — the sample loop below is
# APPROXIMATE, not dispatcher-equivalent). The real dispatcher only picks
# https:// when the target port is one of 443 / 4443 / 8443 / 9443 / 10443;
# everything else is http. It does not pass `-L` (no redirect follow). Expect
# the dispatcher's path list to grow faster than this docblock — the source
# of truth is the `_XMLRPC_PATHS` array near the top of enum-xmlrpc.sh.
for p in /xmlrpc.php /xmlrpc /RPC2 /api/xmlrpc /openserver/xml-rpc.cgi /; do
    curl -sk --data-binary \
      '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params/></methodCall>' \
      -H 'Content-Type: text/xml' "http://H$p"
done
```

### Decide before you escalate

After a hit, read the exact classified TSV and the raw response before
sending anything else. The dispatcher's parser emits **every** `<string>`
element in the reply, not just the method array — a server that returns an
authentication-required fault as `<string>...</string>` will be classified
as a "method" and land in `_methods.txt`. Open
`xmlrpc_<port>_<slug>_methods-classified.tsv` plus the raw
`xmlrpc_<port>_<slug>.xml` and confirm each entry is a real method name
(and, where possible, an authorized one) before picking a follow-up.

## Quick wins

### WordPress /xmlrpc.php — pingback.ping SSRF
```sh
curl -sk --data-binary \
  '<?xml version="1.0"?><methodCall><methodName>pingback.ping</methodName>
   <params><param><value><string>http://ATT/test</string></value></param>
   <param><value><string>https://H/post-id</string></value></param></params></methodCall>' \
  -H 'Content-Type: text/xml' "https://H/xmlrpc.php"
```
*Why:* `pingback.ping` makes WordPress fetch the first URL server-side — a
classic CVE-2013-0235-class SSRF **primitive**. The dispatcher only labels
the method name; it does not test SSRF reachability and does not inspect
WordPress version. Exposure of `pingback.ping` is NOT, on its own, proof
the install is vulnerable (hardening plugins, the `xmlrpc_methods` filter,
and upstream commits have narrowed the primitive on many WP versions).
Escalate only under engagement scope and verify version context first.

### WordPress wp.getUsersBlogs — credential-brute oracle
```sh
# listed methods include wp.getUsersBlogs → password-check with no rate limit baked in.
# Record the method existence only. Any actual bruteforce goes through creds flow with
# explicit sign-off (and usually `--write` style flag discipline).
```

### Supervisor — `supervisor.*` methods exposed
```sh
# supervisord's XML-RPC interface, if unauthenticated, exposes process
# management plus log reads. Classification: the dispatcher labels every
# `supervisor.*` method as CRITICAL by name alone — it does NOT confirm the
# interface is unauthenticated, and `getAllProcessInfo` and
# `readProcessStderrLog` are only two of the methods in that namespace.
# Run the call below manually against the hit and read the response: a 401
# or an HTTP-level auth prompt means Supervisor is behind an auth wrapper;
# a successful `<methodResponse>` means the interface is open.
curl -sk --data-binary \
  '<?xml version="1.0"?><methodCall><methodName>supervisor.getAllProcessInfo</methodName><params/></methodCall>' \
  -H 'Content-Type: text/xml' "http://H:9001/RPC2"
```

### Nessus-xmlrpc (port 8834) — authenticated management
Nessus's XML-RPC endpoint always requires auth. When auth prevents a usable
method list, the dispatcher still probes 8834 but may record `no_match`
rather than a reliable service tag — don't rely on the Nessus presence line
if the method file for the port is empty or absent. Bruteforce only under
engagement scope.

## Avoid (don't do during triage)
- No actual `pingback.ping` call with a controlled host — that leaves an SSRF probe entry.
- No `system.multicall` wrapping a credential list — treat as a write operation.
- No invocation of `supervisor.startProcessGroup` or any method whose name is a verb.

## Smart-fuzz introspection (v0.36.1+)

Starting in v0.36.1, `enum-xmlrpc.sh` goes one step further than `system.listMethods`:
for every method it discovers, it also calls `system.methodSignature` (returns the typed
argument shapes) and `system.methodHelp` (returns the docstring). Every method is then
classified via the shared regex (`aranumtoolkit/network/_rpc_classify.sh`) into
`SAFE / UNSAFE / CRITICAL / UNKNOWN`. The output lives in:

Artifacts use the `xmlrpc_<port>_<slug>` filename prefix (one slug per
probed path). Three outputs per hit:

- `xmlrpc_<port>_<slug>_methods.txt` — plain method list
- `xmlrpc_<port>_<slug>_methods-classified.tsv` — one row per method:
  verdict + sig + help
- `xmlrpc_<port>_<slug>_fuzz/<method>.xml` — **only exists when SAFE
  invocation is opted in** (see below). These files contain the
  responses from the SAFE methods that were actually invoked, NOT
  ready-to-POST request bodies. Treat them as captured evidence; do
  not replay them as payloads without re-reading the content.

CRITICAL methods flagged by name (regardless of invocation):
`pingback.ping`, `wp.getUsersBlogs`, `supervisor.*`, `system.multicall`,
anything matching `admin/personal/miner/debug/trace/wallet/private/secret/shell/exec/
loadclass`.

### Opt-in invocation of SAFE methods

```sh
# Default is enumeration-only. Opt in with:
ARANUM_RPC_INVOKE_SAFE=1 ./enum-xmlrpc.sh --targets ./targets --output ./out

# Tunables:
#   ARANUM_RPC_FUZZ_LIMIT=25    # max invocations per endpoint
#   ARANUM_RPC_FUZZ_TIMEOUT=6   # per-invoke seconds
```

When `ARANUM_RPC_INVOKE_SAFE=1` is set, zero-argument SAFE methods are
invoked and the responses captured in `_fuzz/`. The dispatcher ALSO
attempts a zero-argument invocation whenever a SAFE method's
`system.methodSignature` response is missing or unparseable — the
"zero-argument" surface is therefore broader than the literal set of
explicitly-zero-arg methods. **`UNSAFE`, `CRITICAL`, and `UNKNOWN` are
never invoked, flag or no flag** — per aranum OPSEC §9 invariant #1
(no writes without explicit opt-in).

### Port 602 — not XML-RPC-over-BEEP

The service-list header mentions `xmlrpc-beep` on 602 for IANA
consistency, but `enum-xmlrpc.sh` does not speak BEEP: it sends an
ordinary HTTP POST with an `<methodCall>` body to port 602 just like
every other port. If a 602 hit actually requires BEEP framing, the
dispatcher will see it as a non-response; trust the port header, not
the result.

<!-- rev10:capabilities:start -->
<!-- synced from enum-xmlrpc.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--help`
- `--port`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`curl`, `host`, `nmap`, `python3`

### CVEs / KB references

- [CVE-2013-0235](https://nvd.nist.gov/vuln/detail/CVE-2013-0235)

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-xmlrpc.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `ochinchina/supervisord:latest`

**Wire-protocol surface:** REAL-DAEMON — ochinchina/supervisord (upstream maintained supervisord container, Docker Hub). Supervisord's HTTP server speaks real XML-RPC on `/RPC2` and real HTML on `/`. system.listMethods, supervisor.getState, supervisor.getProcessInfo are all real XML-RPC methods served by the real supervisord Python implementation. The dispatcher's methodCall → methodResponse round-trip lands on the real XML-RPC handler.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.18s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

