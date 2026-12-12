# Capability semantic check — 2026-12-11

**UTC timestamp**: `2026-12-12T04:01:55+00:00`  
**Dispatchers graded**: 81

## What this check does

Content-vs-capability, not filename existence.  For every
`enum-<svc>.sh` dispatcher this script extracts the
**vocabulary** the dispatcher can emit — CVE ids and product/
feature keywords inside `hit`/`err`/`crit`/`info`/`miss`
argument strings — and verifies the matching
`wiki/<svc>.md` page documents each term.

## Grades

- `CAPABILITY-COVERED`     — ≥ 70 % of distinct emit tokens
  are documented in the wiki page.
- `CAPABILITY-UNDERDOC`    — below threshold; listed with the
  top missing tokens so the wiki can be grown.
- `CAPABILITY-UNTESTABLE`  — fewer than 3 distinct tokens
  extracted (dispatcher routes to external tools or doesn't
  emit product strings).  Neutral — no signal possible.
- `WIKI-MISSING` / `DISPATCHER-MISSING` — fix one side first.

## Tally

| Status | Count |
|---|---|
| `CAPABILITY-COVERED` | 46 |
| `CAPABILITY-UNTESTABLE` | 35 |
| **total** | **81** |

No `CAPABILITY-UNDERDOC` dispatchers.

## Per-dispatcher detail

| Dispatcher | Status | Vocab | Coverage |
|---|---|---|---|
| `jsonrpc` | `CAPABILITY-COVERED` | 11 | 73% |
| `couchdb` | `CAPABILITY-COVERED` | 4 | 75% |
| `smtp` | `CAPABILITY-COVERED` | 4 | 75% |
| `vault` | `CAPABILITY-COVERED` | 4 | 75% |
| `ike` | `CAPABILITY-COVERED` | 13 | 77% |
| `artifact` | `CAPABILITY-COVERED` | 9 | 78% |
| `clickhouse` | `CAPABILITY-COVERED` | 5 | 80% |
| `ipp` | `CAPABILITY-COVERED` | 5 | 80% |
| `neo4j` | `CAPABILITY-COVERED` | 5 | 80% |
| `xmlrpc` | `CAPABILITY-COVERED` | 15 | 80% |
| `imap` | `CAPABILITY-COVERED` | 6 | 83% |
| `kubernetes` | `CAPABILITY-COVERED` | 6 | 83% |
| `pop3` | `CAPABILITY-COVERED` | 6 | 83% |
| `redis` | `CAPABILITY-COVERED` | 12 | 83% |
| `radius` | `CAPABILITY-COVERED` | 13 | 85% |
| `activemq` | `CAPABILITY-COVERED` | 7 | 86% |
| `afp` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `ajp` | `CAPABILITY-UNTESTABLE` | 2 | 100% |
| `backup` | `CAPABILITY-COVERED` | 20 | 100% |
| `bambu` | `CAPABILITY-COVERED` | 3 | 100% |
| `cassandra` | `CAPABILITY-COVERED` | 3 | 100% |
| `consul` | `CAPABILITY-UNTESTABLE` | 2 | 100% |
| `couchbase` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `dns` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `docker` | `CAPABILITY-COVERED` | 3 | 100% |
| `elastic` | `CAPABILITY-UNTESTABLE` | 2 | 100% |
| `etcd` | `CAPABILITY-UNTESTABLE` | 0 | 100% |
| `finger` | `CAPABILITY-UNTESTABLE` | 0 | 100% |
| `flexnet` | `CAPABILITY-UNTESTABLE` | 2 | 100% |
| `ftp` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `giop` | `CAPABILITY-COVERED` | 3 | 100% |
| `git` | `CAPABILITY-UNTESTABLE` | 0 | 100% |
| `hpc` | `CAPABILITY-COVERED` | 4 | 100% |
| `http` | `CAPABILITY-COVERED` | 110 | 100% |
| `https` | `CAPABILITY-COVERED` | 110 | 100% |
| `influxdb` | `CAPABILITY-UNTESTABLE` | 2 | 100% |
| `ipmi` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `irc` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `jabber` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `jmx` | `CAPABILITY-COVERED` | 5 | 100% |
| `kafka` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `kerberos` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `ldap` | `CAPABILITY-COVERED` | 4 | 100% |
| `mdns` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `memcached` | `CAPABILITY-UNTESTABLE` | 0 | 100% |
| `mongo` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `monitoring` | `CAPABILITY-COVERED` | 7 | 100% |
| `mqtt` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `msrpc` | `CAPABILITY-UNTESTABLE` | 2 | 100% |
| `mssql` | `CAPABILITY-UNTESTABLE` | 0 | 100% |
| `mysql` | `CAPABILITY-COVERED` | 3 | 100% |
| `nats` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `netbios-ns` | `CAPABILITY-UNTESTABLE` | 2 | 100% |
| `nfs` | `CAPABILITY-COVERED` | 6 | 100% |
| `ntp` | `CAPABILITY-COVERED` | 9 | 100% |
| `oracle` | `CAPABILITY-COVERED` | 3 | 100% |
| `platform` | `CAPABILITY-COVERED` | 6 | 100% |
| `postgres` | `CAPABILITY-COVERED` | 3 | 100% |
| `print` | `CAPABILITY-COVERED` | 3 | 100% |
| `rabbitmq` | `CAPABILITY-UNTESTABLE` | 2 | 100% |
| `rdp` | `CAPABILITY-UNTESTABLE` | 0 | 100% |
| `rethinkdb` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `rsync` | `CAPABILITY-UNTESTABLE` | 0 | 100% |
| `sip` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `slp` | `CAPABILITY-COVERED` | 9 | 100% |
| `smb` | `CAPABILITY-COVERED` | 5 | 100% |
| `snmp` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `solr` | `CAPABILITY-COVERED` | 6 | 100% |
| `squid` | `CAPABILITY-COVERED` | 4 | 100% |
| `ssdp` | `CAPABILITY-COVERED` | 6 | 100% |
| `ssh` | `CAPABILITY-COVERED` | 7 | 100% |
| `storage` | `CAPABILITY-COVERED` | 7 | 100% |
| `telnet` | `CAPABILITY-COVERED` | 9 | 100% |
| `tftp` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `unknown` | `CAPABILITY-COVERED` | 3 | 100% |
| `vnc` | `CAPABILITY-COVERED` | 3 | 100% |
| `voisus` | `CAPABILITY-COVERED` | 4 | 100% |
| `winrm` | `CAPABILITY-UNTESTABLE` | 0 | 100% |
| `x11` | `CAPABILITY-COVERED` | 3 | 100% |
| `xmpp` | `CAPABILITY-UNTESTABLE` | 1 | 100% |
| `zookeeper` | `CAPABILITY-UNTESTABLE` | 1 | 100% |

## Reproduce

```
python3 scripts/capability-semantic-check.py
```

Exits 0 iff no `CAPABILITY-UNDERDOC` rows.
