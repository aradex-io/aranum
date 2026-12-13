---
service: zookeeper
title: Apache ZooKeeper
ports: 2181, 2182, 2888, 3888
aliases: zookeeper
---

# ZooKeeper — quick wins

**When you see it:** 2181/tcp open and the `ruok` four-letter word returns
`imok` → **unauthenticated 4LW access is confirmed**. That is NOT the same as
"readable znodes": the dispatcher only probes the 4LW surface and separately
recommends an ACL audit; znode-read access depends on the ensemble's ACL
config and is not tested on the dispatcher's hot path. Verify readability
yourself with `getAcl /` and `get /PATH` (see Quick wins) before assuming the
znode tree is exposed.

When the 4LW set IS reachable, the commands leak config, environment, and
connected clients; when the znode tree is ALSO ACL-permissive, it stores the
coordination data for Kafka, HBase, Solr, Storm, and other registries —
frequently including connection strings and credentials.

> Authorized testing only. Triage is read-only. Writing/deleting znodes (marked ✏️) can
> disrupt the dependent cluster (Kafka/HBase brokers rely on this data) — read only unless
> sign-off explicitly covers znode mutation.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-zookeeper.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-zookeeper.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `2181, 2182, 2888, 3888`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

`aranumtoolkit/network/dispatchers.json` records no external tool family for this dispatcher — it executes using only stdlib / kernel facilities (raw sockets, `/dev/tcp`, or a shelled builtin) and does not require a third-party binary on the operator's host.

### Phase catalog

- **1 / discovery** — ZooKeeper reachability
- **2 / enumeration** — 4LW/config checks

### Risk & scope

- Tags: `coordination`, `infra`.
- Priority base: `760`.
- Next action: Review 4LW exposure and config output

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
echo ruok | nc -w3 H 2181                 # "imok" = alive + 4LW enabled
echo stat | nc -w3 H 2181                 # version, clients, mode (leader/follower)
echo envi | nc -w3 H 2181                 # java + OS environment
echo conf | nc -w3 H 2181                 # server config (dataDir, tickTime, ports)
```

## Quick wins

### Four-letter-word recon
```sh
for c in ruok stat conf envi mntr cons dump wchp; do echo "== $c =="; echo $c | nc -w3 H 2181; done
```
*Why:* the 4LW set (when not restricted by `4lw.commands.whitelist`) discloses version,
config, environment, connected clients (`cons`), and outstanding sessions/ephemerals
(`dump`) — a complete picture of the ensemble and its consumers with zero auth.

### Walk the znode tree
```sh
zkCli.sh -server H:2181 ls /                 # top-level znodes
zkCli.sh -server H:2181 ls /kafka/brokers/ids
zkCli.sh -server H:2181 get /PATH            # read a znode's data
```
*Why:* the znode tree holds the coordination state for whatever uses it — `/kafka` broker
lists, `/hbase` master info, `/solr` cluster state — often with connection strings, and
sometimes SASL/JAAS credentials, stored in plaintext.

### Credential / connection-string hunting
```sh
zkCli.sh -server H:2181 ls -R / 2>/dev/null | grep -Ei "cred|user|pass|conn|jdbc|auth"
```
*Why:* application configs stashed in znodes routinely contain DB connection strings and
service credentials — grep the recursive listing, then `get` the promising paths.

### Whitelist-restricted ZooKeeper 3.5+ — AdminServer fallback
```sh
curl -sk "http://H:8080/commands"       # 3.5+ AdminServer HTTP endpoint
curl -sk "http://H:8080/commands/stat"  # per-command handler (same data as `stat`)
```
*Why:* ZooKeeper 3.5+ ships an HTTP AdminServer on port 8080 (default) that
exposes the same command surface as 4LW even when `4lw.commands.whitelist` is
restrictive. If `ruok` returns `imok` but `stat`/`conf`/`dump` come back empty
or whitelist-denied, try this endpoint before concluding the ensemble is
hardened.

## aranum helpers
- `aranumtoolkit/network/enum-zookeeper.sh` — dispatcher. Fires the full
  4LW set — **`ruok`, `mntr`, `srvr`, `conf`, `stat`, `wchs`, `dump`,
  `cons`** — against the supplied port(s) and saves each to
  `$OUT/<ip>/zk_<cmd>_<port>.txt`. Flags: `ruok=imok` reachability
  (`Zookeeper reachable`), any `zk_*` key in `mntr` output
  (`4LW exposed: 4lw.commands.whitelist=*`), and a `dataDir` line in
  `conf` output (HIGH-VALUE config exposure). The dispatcher does NOT
  probe the ZooKeeper 3.5+ AdminServer at `http://H:8080/commands`
  (see the 3.5+ fallback in Quick wins); that endpoint is listed in
  `_hints.txt` as a manual follow-up.

## Gotchas
- ZooKeeper 3.5+ ships a `4lw.commands.whitelist` (default allows only
  `srvr`) — a hardened server will answer `srvr` but return empty bodies
  for `envi`/`conf`/`dump`. **The dispatcher reads `ruok` specifically
  for reachability**: `imok` is required, a healthy `srvr` response
  alone does not trigger the `Zookeeper reachable` hit. If `ruok` is
  also whitelist-denied, switch to the AdminServer HTTP fallback.
- `zkCli.sh` ships with ZooKeeper; `pip install kazoo` or `nc`-scripting works when it isn't installed locally.
- znodes are the live brain of Kafka/HBase/Solr clusters — a careless `delete`/`set` can knock brokers offline; treat writes as destructive.
- ZooKeeper auth (SASL/`DigestAuthenticationProvider`) is opt-in and often absent — read access with no creds is the common state.

## Sources
- ZooKeeper admin guide (four-letter words, `4lw.commands.whitelist`); HackTricks `2181-pentesting-zookeeper`; Kafka/ZooKeeper znode layout docs.

<!-- rev10:capabilities:start -->
<!-- synced from enum-zookeeper.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`nc`, `node`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-zookeeper.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `zookeeper:3.8`

**Wire-protocol surface:** zookeeper:3.8 serves ZooKeeper on 2181/tcp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.11s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

