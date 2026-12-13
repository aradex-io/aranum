---
service: rethinkdb
title: RethinkDB
ports: 28015, 8080
aliases: rethinkdb-driver, rethinkdb-admin
---

# RethinkDB — quick wins

**When you see it:** the admin UI on 8080 loads with no login, or the driver port 28015 answers the
V1_0 handshake with `success:true` → **candidate** no-auth; needs confirmation. Neither signal
alone proves full read/write — RethinkDB 2.3+ accepts the client's magic and returns a
`success:true` version-negotiation blob **before** authentication, and `/` serves the UI
shell whether or not login is required. Treat a dispatcher hit as a fingerprint and finish
the classification with a real client (Data Explorer load without login + read-only
`r.db_list()`) before calling it unauthenticated.

The dispatcher calls the 4-byte magic `0x34c2bdc3` "V0_4" in its Python snippet, but that
constant is the V1_0 protocol handshake; the first response legitimately contains
`success:true` whether or not auth is on.

> Authorized testing only. Commands assume you have written authorization for the
> target. Read-only triage first; anything that writes/changes state is marked ✏️.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-rethinkdb.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-rethinkdb.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `28015, 8080`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`

### Phase catalog

- **1 / discovery** — RethinkDB admin/driver handshake

### Risk & scope

- Tags: `nosql`, `data`.
- Next action: If unauth, read/write via Data Explorer or driver

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
curl -s http://H:8080/ | grep -i rethinkdb     # admin UI served with no auth
# driver handshake (28015): V0_4 magic → "SUCCESS" means auth disabled
python3 -c 'import socket,struct; s=socket.create_connection(("H",28015),5); s.sendall(struct.pack("<I",0x34c2bdc3)); print(s.recv(256))'
```

## Quick wins

### Unauth admin UI → Data Explorer
```sh
# browse to http://H:8080/  →  Data Explorer tab
r.db_list()
r.db('DBNAME').table_list()
```
*Why:* the console with no login gives the Data Explorer, which runs arbitrary ReQL — list databases,
read every table, and write/drop at will. Full data compromise from a browser.

### Driver-port access (28015) — fingerprint only, finish with a client
```sh
python3 -c 'import socket,struct; s=socket.create_connection(("H",28015),5); s.sendall(struct.pack("<I",0x34c2bdc3)); print(s.recv(256))'
# Response starts with "success":true  → candidate: handshake was accepted.
# Prove no-auth with a real client:
python3 -c 'import rethinkdb as r; c=r.r.connect("H",28015); print(r.r.db_list().run(c))'
```
*Why:* a `success:true` handshake means the server negotiated protocol version — not that
auth is disabled. Only a successful read (e.g. `r.db_list()` from an unauthenticated client)
confirms the service accepts anonymous connections. If `r.db_list()` fails with "Access
denied" or similar, auth is enforced and the dispatcher's `UNAUTH` label is a false
positive.

## aranum helpers
- `aranumtoolkit/network/enum-rethinkdb.sh` — dispatcher. Two probes per target:
  - **Driver port**: only runs on 28015 or 29015. Sends 4-byte magic `0x34c2bdc3` (V1_0 — the
    dispatcher calls it "V0_4" in a comment but the constant is V1_0), reads up to 256 bytes,
    flags `UNAUTH RethinkDB driver` whenever the response contains `SUCCESS`. The alert
    hard-codes "no auth on 28015" even when the hit was on 29015 — read the port in the host
    column, not the message body.
  - **Admin UI**: `curl` of `http://<ip>:<port>/` (whichever port was passed — not hard-coded
    to 8080). Flags `UNAUTH RethinkDB admin UI` whenever `RethinkDB` is found in the body —
    which is true for the login-gated UI too.
  - Silently swallows all errors (`|| true` on every I/O line) — timeout, TLS, protocol
    mismatch, or wrong service all look identical in the dispatcher's eyes (no hit).
  - Timeouts are hard-coded: 5s for the Python handshake, 6s connect / 10s max for curl.
    The `--port` and `--timeout` flags from the capability block are parsed by the common
    arg parser but have no effect on either probe.

## Gotchas
- Dispatcher signals are candidates, not confirmations. A `success:true` handshake precedes
  authentication; `RethinkDB` in the HTML is true for the login-gated UI too. Confirm with
  a real client / browser load before scoring the service "unauthenticated".
- A handshake that returns nothing is indeterminate, not confirmed-auth. The dispatcher
  silently discards errors, so no response means **timeout / TLS / wrong protocol / wrong
  service / auth-is-on / network blackhole** are all collapsed to "miss". Use a real
  client to differentiate.
- 28015 = client driver, 29015 = intra-cluster. The dispatcher probes both, and a reachable
  29015 lets a rogue node join the cluster, but the dispatcher's finding text always says
  "28015" — read the host:port column.
- The admin UI is often bound to loopback in hardened setups — reachable on any external
  port usually means it was deliberately exposed.

## Sources
- HackTricks `28015-29015-pentesting-rethinkdb`; RethinkDB security / driver-protocol docs; aranum `enum-rethinkdb.sh` header.

<!-- rev10:capabilities:start -->
<!-- synced from enum-rethinkdb.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`curl`, `python3`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-rethinkdb.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `rethinkdb:latest`

**Wire-protocol surface:** rethinkdb serves driver on 28015/tcp + admin HTTP on 8080/tcp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.12s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

