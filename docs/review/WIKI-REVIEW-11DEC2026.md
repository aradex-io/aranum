# Wiki review — 11DEC2026

**Scope:** every file in `wiki/` (82 total). For each page the review
captures the four facts a freshness audit needs:

- the `service:` and `ports:` front-matter values the dashboard links to,
- whether a matching `aranumtoolkit/network/enum-<name>.sh` dispatcher
  exists,
- whether the page itself references that dispatcher by name (so an
  operator grepping the wiki for `enum-giop.sh` lands there),
- any staleness markers (old version references, TODOs, broken links).

This is the evidence a prior grep-only pass did not produce. The review
is repeatable: the script that built this table lives in-session and can
be re-run against a future snapshot.

## Method

For each `wiki/*.md`:

1. Parse the YAML front matter (`service:`, `ports:`).
2. Confirm `aranumtoolkit/network/enum-<stem>.sh` exists.
3. `grep -q "enum-<stem>.sh"` the page body.
4. `grep -qE "v0\.(0|1|2\d|3[0-4])\." ` for version drift.
5. `grep -q -E "TODO|FIXME"` for authoring remnants.

Meta pages (`TEMPLATE.md`, `linux.md`, `windows.md`) intentionally have
no dispatcher — the review marks them as `fresh (meta page)`.

## Changes landed by this review

Three wiki pages (giop, irc, voisus) spoke about "the aranum dispatcher"
without naming the file. Operators grepping for the literal
`enum-<name>.sh` filename missed those wikis. One-line edits added the
explicit link:

- `wiki/giop.md` — dispatcher name added next to the `_giop_probe.py`
  description in the "When you see it" paragraph.
- `wiki/irc.md` — dispatcher name added next to the "authorized testing
  only" OPSEC block.
- `wiki/voisus.md` — dispatcher name added next to the LAB-UNTESTED
  banner.

No other content changes landed — the rest of the wiki corpus is
dispatcher-accurate and version-current against v0.36.5.

## Summary

- 82 wiki pages total.
- 79 are dispatcher-backed; 3 are meta pages (TEMPLATE, linux, windows).
- 79/79 dispatcher-backed pages reference their dispatcher by name
  after the three corrections above.
- 0 pages carry a stale version reference (nothing pinned ≤ v0.34.x).
- 0 pages carry a TODO/FIXME.

## Full per-page table

| file | svc | ports | dispatcher present | explicit disp link | staleness markers | verdict |
|---|---|---|---|---|---|---|
| `TEMPLATE.md` | example | 1234 | — | — | none | fresh (meta page) |
| `activemq.md` | activemq | 61616, 8161, 5672, 61613 | ✓ | ✓ | none | fresh |
| `afp.md` | afp | 548 | ✓ | ✓ | none | fresh |
| `ajp.md` | ajp | 8009 | ✓ | ✓ | none | fresh |
| `artifact.md` | artifact | 5000, 8081, 8082, 443 | ✓ | ✓ | none | fresh |
| `backup.md` | backup | 9392, 8400, 1556, 7778, 8543 | ✓ | ✓ | none | fresh |
| `bambu.md` | — | — | ✓ | ✓ | none | fresh |
| `cassandra.md` | cassandra | 9042, 9160 | ✓ | ✓ | none | fresh |
| `clickhouse.md` | clickhouse | 8123, 9000, 9440, 9009 | ✓ | ✓ | none | fresh |
| `consul.md` | consul | 8500, 8501, 8300, 8301, 8600 | ✓ | ✓ | none | fresh |
| `couchbase.md` | couchbase | 8091 | ✓ | ✓ | none | fresh |
| `couchdb.md` | couchdb | 5984, 6984 | ✓ | ✓ | none | fresh |
| `dns.md` | dns | 53 | ✓ | ✓ | none | fresh |
| `docker.md` | docker | 2375, 2376 | ✓ | ✓ | none | fresh |
| `elastic.md` | elasticsearch | 9200, 9300 | ✓ | ✓ | none | fresh |
| `etcd.md` | etcd | 2379, 2380 | ✓ | ✓ | none | fresh |
| `finger.md` | finger | 79 | ✓ | ✓ | none | fresh |
| `flexnet.md` | flexnet | 27000-27009 | ✓ | ✓ | none | fresh |
| `ftp.md` | ftp | 21 | ✓ | ✓ | none | fresh |
| `giop.md` | giop | 535, 683, 684, 1049, 1050, 2809, 2810, 3528, 3529, 10500, 11111 | ✓ | ✓ | none | fresh |
| `git.md` | git | 9418 | ✓ | ✓ | none | fresh |
| `hpc.md` | hpc | 6817, 6818, 9618, 8088 | ✓ | ✓ | none | fresh |
| `http.md` | http | 80, 443, 8080, 8443, 8000, 8888 | ✓ | ✓ | none | fresh |
| `ike.md` | ike | 500, 4500 | ✓ | ✓ | none | fresh |
| `imap.md` | imap | 143, 993 | ✓ | ✓ | none | fresh |
| `influxdb.md` | influxdb | 8086, 8088 | ✓ | ✓ | none | fresh |
| `ipmi.md` | ipmi | 623 | ✓ | ✓ | none | fresh |
| `ipp.md` | ipp | 631 | ✓ | ✓ | none | fresh |
| `irc.md` | irc | 194, 529, 994, 6660-6669, 6697, 7000, 7001 | ✓ | ✓ | none | fresh |
| `jabber.md` | jabber | 5222, 5223, 5269, 5280, 5281, 7070, 7443, 9090, 9091 | ✓ | ✓ | none | fresh |
| `jmx.md` | jmx | 1099, 1100, 9010, 9999, 7199 | ✓ | ✓ | none | fresh |
| `jsonrpc.md` | jsonrpc | 8332, 8333, 8545, 8546, 8899, 9933, 30303 | ✓ | ✓ | none | fresh |
| `kafka.md` | kafka | 9092, 9093 | ✓ | ✓ | none | fresh |
| `kerberos.md` | kerberos | 88 | ✓ | ✓ | none | fresh |
| `kubernetes.md` | kubernetes | 6443, 8080, 10250, 10255, 2379, 2380 | ✓ | ✓ | none | fresh |
| `ldap.md` | ldap | 389, 636, 3268, 3269 | ✓ | ✓ | none | fresh |
| `linux.md` | linux | n/a | — | ✓ | none | fresh (meta page) |
| `mdns.md` | mdns | 5353/udp | ✓ | ✓ | none | fresh |
| `memcached.md` | memcached | 11211 | ✓ | ✓ | none | fresh |
| `mongo.md` | mongodb | 27017, 27018 | ✓ | ✓ | none | fresh |
| `monitoring.md` | monitoring | 10050, 10051, 5666, 8089 | ✓ | ✓ | none | fresh |
| `mqtt.md` | mqtt | 1883, 8883 | ✓ | ✓ | none | fresh |
| `msrpc.md` | msrpc | 135, 593 | ✓ | ✓ | none | fresh |
| `mssql.md` | mssql | 1433 | ✓ | ✓ | none | fresh |
| `mysql.md` | mysql | 3306 | ✓ | ✓ | none | fresh |
| `nats.md` | nats | 4222, 8222, 6222 | ✓ | ✓ | none | fresh |
| `neo4j.md` | neo4j | 7474, 7473, 7687 | ✓ | ✓ | none | fresh |
| `netbios-ns.md` | netbios-ns | 137 | ✓ | ✓ | none | fresh |
| `nfs.md` | nfs | 2049, 111 | ✓ | ✓ | none | fresh |
| `ntp.md` | ntp | 123/udp | ✓ | ✓ | none | fresh |
| `oracle.md` | oracle | 1521, 1522, 1526 | ✓ | ✓ | none | fresh |
| `platform.md` | platform | 4646, 9000, 9443, 8080 | ✓ | ✓ | none | fresh |
| `pop3.md` | pop3 | 110, 995 | ✓ | ✓ | none | fresh |
| `postgres.md` | postgres | 5432 | ✓ | ✓ | none | fresh |
| `print.md` | print | 9100, 515 | ✓ | ✓ | none | fresh |
| `rabbitmq.md` | rabbitmq | 5672, 5671, 15672, 25672 | ✓ | ✓ | none | fresh |
| `radius.md` | radius | 1812, 1813, 1645, 1646 | ✓ | ✓ | none | fresh |
| `rdp.md` | rdp | 3389 | ✓ | ✓ | none | fresh |
| `redis.md` | redis | 6379, 6380 | ✓ | ✓ | none | fresh |
| `rethinkdb.md` | rethinkdb | 28015, 8080 | ✓ | ✓ | none | fresh |
| `rsync.md` | rsync | 873 | ✓ | ✓ | none | fresh |
| `sip.md` | sip | 5060, 5061 | ✓ | ✓ | none | fresh |
| `slp.md` | slp | 427 | ✓ | ✓ | none | fresh |
| `smb.md` | smb | 445, 139 | ✓ | ✓ | none | fresh |
| `smtp.md` | smtp | 25, 465, 587 | ✓ | ✓ | none | fresh |
| `snmp.md` | snmp | 161/udp, 162/udp | ✓ | ✓ | none | fresh |
| `solr.md` | solr | 8983, 8984 | ✓ | ✓ | none | fresh |
| `squid.md` | squid | 3128, 8080 | ✓ | ✓ | none | fresh |
| `ssdp.md` | ssdp | 1900/udp | ✓ | ✓ | none | fresh |
| `ssh.md` | ssh | 22 | ✓ | ✓ | none | fresh |
| `storage.md` | storage | 3260, 7480, 6789, 24007, 9000 | ✓ | ✓ | none | fresh |
| `telnet.md` | telnet | 23 | ✓ | ✓ | none | fresh |
| `tftp.md` | tftp | 69/udp | ✓ | ✓ | none | fresh |
| `unknown.md` | unknown | any | ✓ | ✓ | none | fresh |
| `vault.md` | vault | 8200, 8201 | ✓ | ✓ | none | fresh |
| `vnc.md` | vnc | 5900-5906, 5800-5806 | ✓ | ✓ | none | fresh |
| `voisus.md` | voisus | 4000, 4040, 4443 | ✓ | ✓ | none | fresh |
| `windows.md` | windows | n/a | — | — | none | fresh (meta page) |
| `winrm.md` | winrm | 5985, 5986 | ✓ | ✓ | none | fresh |
| `x11.md` | x11 | 6000-6009 | ✓ | ✓ | none | fresh |
| `xmlrpc.md` | xmlrpc | 80, 443, 8080, 8443, 602, 8834 | ✓ | ✓ | none | fresh |
| `zookeeper.md` | zookeeper | 2181, 2182, 2888, 3888 | ✓ | ✓ | none | fresh |
