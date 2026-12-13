---
service: squid
title: Squid / open proxy
ports: 3128, 8080
aliases: squid-http, forward-proxy
---

# Squid / open proxy — quick wins

**When you see it:** 3128/tcp open and `curl -x http://H:3128 http://example.com/` returns `200` with a
`Via: ... squid` / `X-Cache` header → an **open forward proxy**. That's a pivot into whatever network
the proxy can reach.

> Authorized testing only. Commands assume you have written authorization for the
> target. Read-only triage first; anything that writes/changes state is marked ✏️.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-squid.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-squid.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `3128, 8080`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_PROXY_TEST_URL`

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`

### Phase catalog

- **1 / discovery** — open-proxy CONNECT test

### Risk & scope

- Tags: `proxy`, `pivot`.
- Next action: If open, pivot to internal hosts via the proxy

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
curl -sS -D - -x http://H:3128 http://CONTROLLED-HOST/ -o /dev/null \
    -w 'status=%{http_code}\n'                                   # headers + status
curl -sS -o /dev/null -w 'status=%{http_code}\n' \
    -x http://H:3128 https://CONTROLLED-HOST/                    # forces CONNECT
```

Run against a URL you own: the proxy will fetch the resource on your behalf and
`-D -` keeps the response headers (`Via:`, `X-Cache:`, `Server:`) in view so you can
tell Squid from an unrelated 200/403.

## Quick wins

### Confirm open forward proxy
```sh
curl -sS -D - -x http://H:3128 http://CONTROLLED-HOST/ -o /dev/null -w 'status=%{http_code}\n'
```
*Why:* a benign external URL you own that comes back through the proxy — `200` plus a
`Via:` or `X-Cache:` header naming Squid — is what proves it forwards for you. A bare
`200` with no Squid-specific header is a weaker signal: the dispatcher accepts it as
`OPEN PROXY` but a real engagement should confirm the server identity. `403` can be
either an ACL deny (expect `Access Denied` / `X-Squid-Error`) or the origin returning
403 — those cases look identical to the dispatcher, so inspect the body before
concluding ACL-restricted.

### Pivot to internal resources — **sensitive**
```sh
curl -s -x http://H:3128 http://INTERNAL-HOST/         # reach RFC1918 / internal-only hosts
curl -s -x http://H:3128 http://169.254.169.254/latest/meta-data/   # cloud metadata, if reachable
```
*Why:* the proxy resolves and fetches from *its* network position — internal web apps, admin panels,
and cloud metadata endpoints you can't reach directly. Treat any internal fetch as sensitive; scope and
log it, get sign-off before ranging.

### cachemgr config leak
```sh
curl -s -x http://H:3128 http://H/squid-internal-mgr/menu
curl -s -x http://H:3128 http://H/squid-internal-mgr/config
```
*Why:* the Squid cache manager can expose the running config, peers, and ACLs if not restricted —
maps the internal topology behind the proxy.

## aranum helpers
- `aranumtoolkit/network/enum-squid.sh` — proxies a `curl` request to
  `ENUM_PROXY_TEST_URL` (default `http://example.com/`) through each `host:port` on
  the targets file. The probe pulls only the response **body** (no `-i` / `-D`), then
  text-matches for `OPEN PROXY` (any HTTP 200), a vague `squid` string, or `403`
  (treated as ACL denial). Probe timeouts are hard-coded (`--connect-timeout 6
  --max-time 15`); neither `--port` nor `--timeout` is read by the dispatcher.
  Because headers are discarded before the match, a 200 from an unrelated non-Squid
  server is reported the same as a real open forward proxy — verify Squid identity
  manually from the triage block above.

The Squid proxy probe uses curl as a client to issue CONNECT and GET-through requests; without curl installed the dispatcher halts with a dependency-skipping line.


## Gotchas
- `--port` and `--timeout` are **not** honoured — the port comes from each target entry
  (`host:port`) and timeouts are hard-coded. `--output` is required.
- The dispatcher inspects the response **body only** and never the response headers,
  so the `Via:` / `X-Cache:` story lives in triage, not in the dispatcher match.
- A bare HTTP `200` from any origin — Squid or not — is reported as `OPEN PROXY`;
  confirm Squid presence before claiming a proxy.
- `403` is logged as ACL-restricted but could be the origin's own 403; read the body
  for `Access Denied` / `X-Squid-Error` before acting on it.
- Non-200/non-403 responses (auth challenges, redirects, 5xx, connection failures)
  produce **no** operator-facing classification — treat silence as inconclusive, not
  as "closed proxy".
- Set `ENUM_PROXY_TEST_URL` to a host **you control/trust** — the probe egresses through the target.
- ACL-restricted proxies still often allow `CONNECT` to specific ports, or leak via `cachemgr` — check both.
- 8080 is shared by many services (Tomcat, generic HTTP); confirm it's actually Squid via the `Via`/`Server` header before treating it as a proxy.
- `host` is listed in the capabilities block but the dispatcher never invokes it;
  only `curl` is actually required.

## Sources
- HackTricks `3128-pentesting-squid`; Squid cachemgr docs; aranum `enum-squid.sh` header.

<!-- rev10:capabilities:start -->
<!-- synced from enum-squid.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`curl`, `host`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-squid.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `sameersbn/squid:latest`

**Wire-protocol surface:** sameersbn/squid serves Squid HTTP proxy on 3128/tcp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.06s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

