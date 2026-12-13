---
service: couchbase
title: Couchbase
ports: 8091
aliases: couchbase-mgmt, couchbase-console
---

# Couchbase — quick wins

**When you see it:** 8091/tcp open and `GET /pools` returns a body that
mentions `implementationVersion`, `clusterCompatibility`, or `"pools"`. Treat
the aranum alert as a **lead**: the dispatcher does not retain the HTTP
status code or validate that the body is real Couchbase JSON, so an error
page, a reverse-proxy stub, or a 401 whose body happens to contain
`"pools"` can still fire the finding. Independently confirm HTTP 200 and
real JSON before trusting the "unauth" claim; the web-console default
`Administrator:password` is a common finish when it *is* unauthenticated.

> Authorized testing only. Commands assume you have written authorization for the
> target. Read-only triage first; anything that writes/changes state is marked ✏️.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-couchbase.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-couchbase.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `8091`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`

### Phase catalog

- **1 / discovery** — Couchbase /pools reachability

### Risk & scope

- Tags: `nosql`, `data`.
- Next action: Enumerate buckets; test console default cred

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
curl -s http://H:8091/pools                    # version + "pools" array (200, no 401 = unauth)
curl -s http://H:8091/pools/default            # cluster topology: nodes, RAM, services
curl -s http://H:8091/pools/default/buckets    # bucket names + settings
```

## Quick wins

### Unauth mgmt API — version + topology
```sh
curl -s http://H:8091/pools | python3 -m json.tool
curl -s http://H:8091/pools/default | python3 -m json.tool
```
*Why:* `/pools` and `/pools/default` disclose Couchbase version, node addresses, RAM quotas, and which
services (data/query/index) run where — patch-level tell + full cluster map, no auth.

### Bucket enumeration → data ports
```sh
curl -is http://H:8091/pools/default/buckets | head -1                      # confirm 200, not 401
curl -s  http://H:8091/pools/default/buckets | python3 -m json.tool | grep -E '"name"|saslPassword'
```
*Why:* lists buckets and their settings. **Next step** — once you have a
bucket name, test 11210 (KV/memcached) and 8093 (N1QL/query) reachability,
pick one discovered bucket, and send a **single** read-only request with a
Couchbase-aware client (`cbc`, `cbq`, or the SDK). That one request tells
you whether the data ports enforce authentication or allow anonymous
access — the REST unauth result alone does not predict it.

### Default console creds
```sh
curl -s -u Administrator:password http://H:8091/pools/default/buckets
```
*Why:* the admin account is created at setup; `Administrator:password` is a frequent leftover. A 200
(not 401) with creds = full cluster admin over the REST API and console.

## aranum helpers
- `aranumtoolkit/network/enum-couchbase.sh` — plain-HTTP probe of three
  endpoints. Artifacts per target in `${ip}_${port}/`:
  - `pools.json`                — raw body of `GET /pools` (the only one
    the dispatcher classifies; HIT when it matches `implementationVersion`
    OR `clusterCompatibility` OR `"pools"`)
  - `pools_default.json`        — raw body of `GET /pools/default`
    (saved unconditionally, **not** inspected)
  - `pools_default_buckets.json` — raw body of `GET /pools/default/buckets`
    (saved unconditionally, **not** inspected — treat empty files as
    inconclusive, not as "no buckets")

A Couchbase probe cannot run without curl installed; the dispatcher's dependency guard emits a skipping line and the probe exits without hitting `pools/default`.


## Gotchas
- A `401` on `/pools` means RBAC/auth is enforced — try `Administrator:password` and other setup defaults, then move on.
- Data lives on other ports: 11210 (KV/memcached), 8093 (N1QL/query), 18091 (TLS mgmt) — 8091 is just the control plane.
- Newer Couchbase forces a strong admin password at init, so defaults mostly land on older or lab clusters.
- The dispatcher always builds an `http://` URL. Pointing `--port 18091`
  at the TLS management port does **not** flip it to HTTPS — probe 18091
  by hand with `curl -ks https://H:18091/pools`.
- The dispatcher's HIT can fire with an empty `implementationVersion` value
  when the body only matched on `clusterCompatibility` or `"pools"`. Open
  `pools.json` and read the version yourself before reporting it.
- `--timeout` is a common-arg wrapper; the dispatcher hard-codes 6 s connect
  / 12 s total per `curl` and the user-supplied value does not reach those
  calls today.

## Sources
- HackTricks Couchbase notes; Couchbase REST API (`/pools`) docs; aranum `enum-couchbase.sh` header.

<!-- rev10:capabilities:start -->
<!-- synced from enum-couchbase.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`curl`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-couchbase.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `couchbase/server-sandbox:7.0.2`

**Wire-protocol surface:** couchbase/server-sandbox:7.0.2 serves the Admin REST API on 8091/tcp. The :community tag needs x86_64 microarch v3 (AVX2); the 7.0.2 sandbox tag runs on v2 which is what the sweep host provides.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.12s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

