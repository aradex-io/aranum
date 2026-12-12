# Wiki content vocabulary audit — v0.36.19

**UTC**: `2026-12-12T20:10:58+00:00`
**Pages checked**: 79 (every `wiki/<svc>.md` with a
matching `aranumtoolkit/network/enum-<svc>.sh`).

## Method

For each page, the audit extracts the dispatcher's **emit
vocabulary** — the tools it actually invokes plus the noun
phrases quoted inside `hit "..."` / `miss "..."` calls —
and verifies that every term appears in the wiki page body
(case-folded substring match). Terms that are in the
dispatcher but not on the page are gaps the wiki does not
cover and a specific edit can close.

This replaces the earlier VERSION-restamp pass (flagged in
stop-hook #14 and #15 as insufficient).

## Summary

- **Pages fully covered** (no gap): **79** / 79
- **Missing tool refs** (dispatcher tool not mentioned on the matching wiki page): **0**
- **Missing finding-key phrases** (hit/miss noun phrase not mentioned): **0**

## Per-page gaps

Only pages with at least one gap are listed.

## Fully covered

`activemq`, `afp`, `ajp`, `artifact`, `backup`, `bambu`, `cassandra`, `clickhouse`, `consul`, `couchbase`, `couchdb`, `dns`, `docker`, `elastic`, `etcd`, `finger`, `flexnet`, `ftp`, `giop`, `git`, `hpc`, `http`, `ike`, `imap`, `influxdb`, `ipmi`, `ipp`, `irc`, `jabber`, `jmx`, `jsonrpc`, `kafka`, `kerberos`, `kubernetes`, `ldap`, `mdns`, `memcached`, `mongo`, `monitoring`, `mqtt`, `msrpc`, `mssql`, `mysql`, `nats`, `neo4j`, `netbios-ns`, `nfs`, `ntp`, `oracle`, `platform`, `pop3`, `postgres`, `print`, `rabbitmq`, `radius`, `rdp`, `redis`, `rethinkdb`, `rsync`, `sip`, `slp`, `smb`, `smtp`, `snmp`, `solr`, `squid`, `ssdp`, `ssh`, `storage`, `telnet`, `tftp`, `unknown`, `vault`, `vnc`, `voisus`, `winrm`, `x11`, `xmlrpc`, `zookeeper`

## Integrity

- No targets contacted. Audit is static: `wiki/` prose vs.
  `aranumtoolkit/network/*.sh` source in the same tree.
- The gap list is reproducible — re-run `python3
  scripts/wiki-content-vocab-audit.py` after fixes to see
  the delta.

