---
service: cassandra
title: Apache Cassandra
ports: 9042, 9160
aliases: cql, cassandra-native
---

# Cassandra — quick wins

**When you see it:** 9042/tcp open (CQL native, Cassandra 2.1+) or 9160/tcp (Thrift,
deprecated, disabled by default in 4.x). `enum-cassandra.sh` says "Cassandra UNAUTH CQL"
**only** when an anonymous `SELECT cluster_name, release_version FROM system.local;` succeeds
via `cqlsh` on the discovered port — that is a read on *one* system table, not an authorization
check against application keyspaces. Default install may ship with
`authenticator: AllowAllAuthenticator` (no creds), or `PasswordAuthenticator` with
`cassandra:cassandra` as the shipped default. Cassandra 4+ now defaults to
`PasswordAuthenticator` in many distributions — version-check before assuming no-auth.

> Authorized testing only. Triage is read-only; steps marked ✏️ write to the target — get
> sign-off before modifying data or schema.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-cassandra.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-cassandra.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `9042, 9160`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `database-client`
- `nmap`

### Phase catalog

- **1 / discovery** — Cassandra reachability
- **2 / enumeration** — CQL/auth checks

### Risk & scope

- Tags: `database`, `nosql`.
- Priority base: `700`.
- Next action: Check unauth CQL and exposed keyspaces

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v17 real-daemon sweep (v0.36.17): REAL-DAEMON-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
# Nmap's cassandra-info / cassandra-brute are scoped to Thrift (9160) only — they are
# no-ops against native-transport 9042 because nmap sees `tcpwrapped`.
nmap -sV --script cassandra-info,cassandra-brute -p 9160 H   # Thrift fingerprint + brute
# For native CQL on 9042 (and any other native-transport port), the dispatcher's own
# CQL OPTIONS wire probe is the authoritative fingerprint; re-run it with cqlsh:
cqlsh H 9042                                        # no-auth connect (AllowAllAuthenticator)
cqlsh H 9042 -u cassandra -p cassandra              # default creds (PasswordAuthenticator)
```

## Decision gate after the dispatcher fires

Start from the port the dispatcher reported, not from `9042` by default:
1. Try `cqlsh H PORT` anonymously — the same probe the dispatcher used. If the `|`-delimited
   `system.local` row prints, UNAUTH CQL is confirmed for **system tables only**; application
   keyspace reads still need an authz check.
2. If authentication is required, retry `cqlsh H PORT -u cassandra -p cassandra` and inspect
   `$OUT/<ip>/cassandra_<port>.txt` for any `cassandra-brute` result the dispatcher's nmap
   pass already produced on 9160.
3. On 9160, treat the port as Thrift — use `cassandra-py` or another Thrift client, **not**
   `cqlsh` (which speaks only CQL binary).

## Quick wins

### Cluster and node info
```sh
# inside cqlsh:
SELECT cluster_name, release_version, native_protocol_version,
       data_center, rack, partitioner
FROM system.local;

SELECT peer, data_center, rack, release_version FROM system.peers;
```
*Why:* confirms reachable nodes, versions, and topology — useful for targeting other nodes
in a multi-DC cluster.

### Enumerate keyspaces and tables
```sh
SELECT keyspace_name FROM system_schema.keyspaces;
DESCRIBE KEYSPACE <KEYSPACE>;
SELECT table_name FROM system_schema.tables WHERE keyspace_name='<KEYSPACE>';
```
*Why:* reveals the full schema without touching data; identify high-value tables (`users`,
`sessions`, `credentials`, `config`).

### Dump a table
```sh
SELECT * FROM <KEYSPACE>.<TABLE> LIMIT 100;
# or export to CSV:
COPY <KEYSPACE>.<TABLE> TO '/tmp/dump.csv' WITH HEADER=TRUE;
```
*Why:* `SELECT *` returns all columns including any stored credentials, tokens, or PII.
`COPY TO` (inside cqlsh) writes a CSV to the local attacker machine when run client-side.

### Extract credential hashes from system_auth
```sh
SELECT role, salted_hash FROM system_auth.roles;   # Cassandra 3+
SELECT username, password FROM system_auth.credentials;   # Cassandra 2.x
```
*Why:* `system_auth.roles` stores bcrypt-hashed passwords for all database users including
`cassandra`; hashes are crackable offline with hashcat mode `3200`.

### Search for secrets across application keyspaces
```sh
# list tables across all keyspaces, then sample likely candidates:
SELECT keyspace_name, table_name FROM system_schema.tables;
USE <KEYSPACE>;
SELECT * FROM <TABLE> WHERE <COLUMN>='admin' ALLOW FILTERING LIMIT 10;
```
*Why:* `ALLOW FILTERING` bypasses the requirement for a partition key in the WHERE clause
— slow on large tables but fine for targeted searches on a pentest.

## aranum helpers
- `enum-cassandra.sh` — nmap `cassandra-info,cassandra-brute` (Thrift/9160 only — a no-op
  on 9042 where nmap sees `tcpwrapped`), followed by an in-dispatcher CQL binary-protocol
  OPTIONS probe (opcode 0x05 → 0x06 SUPPORTED frame) that tries protocol versions 5, 4, 3
  in order (v5 ↔ Cassandra 4.0+, v4 ↔ 2.2+, v3 ↔ 2.1+) and extracts `CQL_VERSION` from the
  reply, then — if `cqlsh` is installed — an anonymous `SELECT … FROM system.local`
  probe on the reported port. The dispatcher does **not** enumerate keyspaces or tables;
  `DESCRIBE KEYSPACES` is only suggested prose inside `_hints.txt`. It does **not** parse
  the authenticator in use — "UNAUTH CQL" is purely "the anonymous `system.local` query
  returned data", which does not establish authorization against any application keyspace.
  Nmap is mandatory (early-exit if absent); Python and `cqlsh` are optional (each path
  silently no-ops if missing). The capabilities block below lists only `nmap` and
  `python3` under "External tools used"; `cqlsh` is used when present but is not in that
  list because it is optional.

Cassandra's real signal is exposure, not liveness — the dispatcher reports leaked cluster info and keyspace names publicly readable over the native-transport protocol as its highest-value hit.


## Gotchas
- `PasswordAuthenticator` + default `cassandra:cassandra` is the other common state —
  try it immediately; many cloud AMIs ship with it enabled but creds unchanged.
- Cassandra 4+ defaults `authenticator: PasswordAuthenticator` in many distributions;
  `AllowAllAuthenticator` (no-auth) is now opt-in. Check the version before assuming
  no-auth.
- `ALLOW FILTERING` on a large production table causes a full-table scan; coordinate with
  the engagement owner to avoid service disruption.
- Port 9160 (Thrift) is deprecated and disabled by default in Cassandra 4+; target 9042.
- JMX (7199) may be unauthenticated on older nodes — lateral path to MBean-based code
  execution, out of scope for this page.
- `cqlsh` from `pip install cqlsh` works standalone; the bundled version inside
  `/usr/share/cassandra/bin/` requires a local Cassandra install.

## Sources
- HackTricks `9042/9160 Pentesting Cassandra` (blog.1nf1n1ty.team mirror); yezz123
  Pentesting-Exploitation gist (GitHub); Cassandra CQL reference docs.

<!-- rev10:capabilities:start -->
<!-- synced from enum-cassandra.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`nmap`, `python3`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-cassandra.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `cassandra:4.1`

**Wire-protocol surface:** cassandra:4.1 serves CQL native on 9042/tcp. First-boot is slow; dispatcher runs after warm-up.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.67s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

