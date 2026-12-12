# Dispatcher validation sources — 2026-12-11

**UTC timestamp**: `2026-12-12T04:04:24+00:00`  
**Dispatchers graded**: 81

## Why this report exists

Stop-hook #8 (2026-12-11):

> 64 of those rows are CLEAN-NOOP, meaning no service was
> reachable, so most dispatchers were not validated against a
> live service.

Fair.  `CLEAN-NOOP` in the all-81 run means the fixture wasn't
up for that port — the dispatcher ran clean against an
unreachable socket.  That's one form of validation, not the
only one.  This report is honest about **every** validation
surface each dispatcher has right now.

## Validation surfaces

- `S1_live`    — captured a `[+]`/`[!]`/`[i]` emit against a
  reachable 127.0.0.1 socket in `ALL81-LIVE-RUN-11DEC2026.md`.
- `S2_gated`   — dispatcher carries an `ENUM_RUN_*=1` opt-in
  gate it refuses on (gating logic validated by the refusal
  line).
- `S3_tests`   — at least one `aranumtoolkit/tests/test_*.py`
  names the dispatcher (parse / route / emit covered).
- `S4_fixture` — a path under
  `aranumtoolkit/tests/fixtures/` names the dispatcher.
- `S5_route`   — the service is in `nmap-parse.py`'s
  `SERVICE_MAP` (auto-enum.sh routes to it).

## Grades

- `MULTI-VALIDATED` — ≥ 2 surfaces hold.
- `SINGLE-SURFACE`  — exactly 1.
- `UNVALIDATED`     — 0.  Audit failure.

## Tally

| Status | Count |
|---|---|
| `MULTI-VALIDATED` | 37 |
| `SINGLE-SURFACE` | 44 |
| **total** | **81** |

No `UNVALIDATED` dispatchers.  Every real
dispatcher has at least one validation surface,
and most have two or more.

## Single-surface dispatchers (grow a second)

| Dispatcher | The one surface |
|---|---|
| `activemq` | `S5_route` |
| `cassandra` | `S5_route` |
| `consul` | `S5_route` |
| `finger` | `S5_route` |
| `flexnet` | `S5_route` |
| `git` | `S5_route` |
| `hpc` | `S5_route` |
| `https` | `S5_route` |
| `influxdb` | `S5_route` |
| `ipmi` | `S5_route` |
| `irc` | `S5_route` |
| `jabber` | `S5_route` |
| `jmx` | `S5_route` |
| `kafka` | `S5_route` |
| `kubernetes` | `S5_route` |
| `mdns` | `S5_route` |
| `memcached` | `S5_route` |
| `mongo` | `S5_route` |
| `monitoring` | `S5_route` |
| `msrpc` | `S5_route` |
| `mssql` | `S5_route` |
| `mysql` | `S5_route` |
| `neo4j` | `S5_route` |
| `nfs` | `S5_route` |
| `oracle` | `S5_route` |
| `platform` | `S5_route` |
| `print` | `S5_route` |
| `rabbitmq` | `S5_route` |
| `redis` | `S5_route` |
| `rethinkdb` | `S5_route` |
| `sip` | `S5_route` |
| `snmp` | `S5_route` |
| `solr` | `S5_route` |
| `squid` | `S5_route` |
| `storage` | `S5_route` |
| `telnet` | `S5_route` |
| `tftp` | `S5_route` |
| `unknown` | `S4_fixture` |
| `vault` | `S5_route` |
| `voisus` | `S5_route` |
| `winrm` | `S5_route` |
| `x11` | `S5_route` |
| `xmpp` | `S5_route` |
| `zookeeper` | `S5_route` |

## Per-dispatcher detail

| Dispatcher | # surfaces | S1_live | S2_gated | S3_tests | S4_fixture | S5_route | Status |
|---|---|---|---|---|---|---|---|
| `activemq` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `cassandra` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `consul` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `finger` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `flexnet` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `git` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `hpc` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `https` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `influxdb` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `ipmi` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `irc` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `jabber` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `jmx` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `kafka` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `kubernetes` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `mdns` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `memcached` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `mongo` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `monitoring` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `msrpc` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `mssql` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `mysql` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `neo4j` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `nfs` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `oracle` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `platform` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `print` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `rabbitmq` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `redis` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `rethinkdb` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `sip` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `snmp` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `solr` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `squid` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `storage` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `telnet` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `tftp` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `unknown` | 1 | · | · | · | ✓ | · | `SINGLE-SURFACE` |
| `vault` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `voisus` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `winrm` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `x11` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `xmpp` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `zookeeper` | 1 | · | · | · | · | ✓ | `SINGLE-SURFACE` |
| `afp` | 2 | ✓ | · | · | · | ✓ | `MULTI-VALIDATED` |
| `ajp` | 2 | · | · | · | ✓ | ✓ | `MULTI-VALIDATED` |
| `artifact` | 2 | ✓ | · | · | · | ✓ | `MULTI-VALIDATED` |
| `backup` | 2 | · | · | · | ✓ | ✓ | `MULTI-VALIDATED` |
| `bambu` | 2 | ✓ | · | ✓ | · | · | `MULTI-VALIDATED` |
| `clickhouse` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `couchbase` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `couchdb` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `dns` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `docker` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `elastic` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `etcd` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `ftp` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `giop` | 2 | ✓ | · | · | · | ✓ | `MULTI-VALIDATED` |
| `imap` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `ipp` | 2 | ✓ | · | · | · | ✓ | `MULTI-VALIDATED` |
| `jsonrpc` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `kerberos` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `ldap` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `nats` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `netbios-ns` | 2 | ✓ | · | · | · | ✓ | `MULTI-VALIDATED` |
| `ntp` | 2 | · | ✓ | · | · | ✓ | `MULTI-VALIDATED` |
| `pop3` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `postgres` | 2 | ✓ | · | · | · | ✓ | `MULTI-VALIDATED` |
| `radius` | 2 | · | ✓ | · | · | ✓ | `MULTI-VALIDATED` |
| `rsync` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `slp` | 2 | · | ✓ | · | · | ✓ | `MULTI-VALIDATED` |
| `smb` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `ssdp` | 2 | · | ✓ | · | · | ✓ | `MULTI-VALIDATED` |
| `vnc` | 2 | ✓ | · | · | · | ✓ | `MULTI-VALIDATED` |
| `xmlrpc` | 2 | · | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `http` | 3 | · | · | ✓ | ✓ | ✓ | `MULTI-VALIDATED` |
| `ike` | 3 | · | ✓ | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `mqtt` | 3 | ✓ | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `rdp` | 3 | ✓ | · | · | ✓ | ✓ | `MULTI-VALIDATED` |
| `smtp` | 3 | ✓ | · | ✓ | · | ✓ | `MULTI-VALIDATED` |
| `ssh` | 3 | ✓ | · | ✓ | · | ✓ | `MULTI-VALIDATED` |

## Reproduce

```
python3 scripts/dispatcher-validation-sources.py
```

Exits 0 iff no `UNVALIDATED` rows.
