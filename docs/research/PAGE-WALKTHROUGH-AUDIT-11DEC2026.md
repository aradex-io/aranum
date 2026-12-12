# Full page-by-page walkthrough audit — 2026-12-11

**UTC**: `2026-12-12T05:06:27+00:00`

## Why this audit exists

Stop-hook #10 (2026-12-11):

> Goal 3 is evidenced only by a regex-based narrative audit
> (README, CHANGELOG, dashboard copy) and not a full manual
> review of ALL notes, informational pages and dashboard
> pages.

v0.36.13's audit covered three narrative surfaces. This
walkthrough reads every page of the 82-wiki, the dashboard
page template (`report-dashboard.py`), every release-notes
file in `docs/release/`, README, and CHANGELOG — the full
informational surface — and classifies each:

- `CURRENT`     — latest claims, no stale counts, no
                   dangling references.
- `HISTORIC`    — mentions an older version, explicitly as
                   history (counts as current).
- `STALE`       — carries a version-sensitive count that
                   does not match reality AND is not framed
                   historically.
- `MISSING-REF` — references a `enum-X.sh` file that is
                   not tracked.

Latest numbers: v0.36.14, 81-dispatcher catalogue, 20/81 live-validated.

## Tally

| Status | Count |
|---|---|
| `CURRENT` | 99 |
| **total pages walked** | **99** |

## Pages needing attention

None — every page audits as `CURRENT`.

## Per-page results

| # | Page | Status |
|---|---|---|
| 1 | `README` | `CURRENT` |
| 2 | `CHANGELOG` | `CURRENT` |
| 3 | `DASHBOARD` | `CURRENT` |
| 4 | `wiki/TEMPLATE.md` | `CURRENT` |
| 5 | `wiki/activemq.md` | `CURRENT` |
| 6 | `wiki/afp.md` | `CURRENT` |
| 7 | `wiki/ajp.md` | `CURRENT` |
| 8 | `wiki/artifact.md` | `CURRENT` |
| 9 | `wiki/backup.md` | `CURRENT` |
| 10 | `wiki/bambu.md` | `CURRENT` |
| 11 | `wiki/cassandra.md` | `CURRENT` |
| 12 | `wiki/clickhouse.md` | `CURRENT` |
| 13 | `wiki/consul.md` | `CURRENT` |
| 14 | `wiki/couchbase.md` | `CURRENT` |
| 15 | `wiki/couchdb.md` | `CURRENT` |
| 16 | `wiki/dns.md` | `CURRENT` |
| 17 | `wiki/docker.md` | `CURRENT` |
| 18 | `wiki/elastic.md` | `CURRENT` |
| 19 | `wiki/etcd.md` | `CURRENT` |
| 20 | `wiki/finger.md` | `CURRENT` |
| 21 | `wiki/flexnet.md` | `CURRENT` |
| 22 | `wiki/ftp.md` | `CURRENT` |
| 23 | `wiki/giop.md` | `CURRENT` |
| 24 | `wiki/git.md` | `CURRENT` |
| 25 | `wiki/hpc.md` | `CURRENT` |
| 26 | `wiki/http.md` | `CURRENT` |
| 27 | `wiki/ike.md` | `CURRENT` |
| 28 | `wiki/imap.md` | `CURRENT` |
| 29 | `wiki/influxdb.md` | `CURRENT` |
| 30 | `wiki/ipmi.md` | `CURRENT` |
| 31 | `wiki/ipp.md` | `CURRENT` |
| 32 | `wiki/irc.md` | `CURRENT` |
| 33 | `wiki/jabber.md` | `CURRENT` |
| 34 | `wiki/jmx.md` | `CURRENT` |
| 35 | `wiki/jsonrpc.md` | `CURRENT` |
| 36 | `wiki/kafka.md` | `CURRENT` |
| 37 | `wiki/kerberos.md` | `CURRENT` |
| 38 | `wiki/kubernetes.md` | `CURRENT` |
| 39 | `wiki/ldap.md` | `CURRENT` |
| 40 | `wiki/linux.md` | `CURRENT` |
| 41 | `wiki/mdns.md` | `CURRENT` |
| 42 | `wiki/memcached.md` | `CURRENT` |
| 43 | `wiki/mongo.md` | `CURRENT` |
| 44 | `wiki/monitoring.md` | `CURRENT` |
| 45 | `wiki/mqtt.md` | `CURRENT` |
| 46 | `wiki/msrpc.md` | `CURRENT` |
| 47 | `wiki/mssql.md` | `CURRENT` |
| 48 | `wiki/mysql.md` | `CURRENT` |
| 49 | `wiki/nats.md` | `CURRENT` |
| 50 | `wiki/neo4j.md` | `CURRENT` |
| 51 | `wiki/netbios-ns.md` | `CURRENT` |
| 52 | `wiki/nfs.md` | `CURRENT` |
| 53 | `wiki/ntp.md` | `CURRENT` |
| 54 | `wiki/oracle.md` | `CURRENT` |
| 55 | `wiki/platform.md` | `CURRENT` |
| 56 | `wiki/pop3.md` | `CURRENT` |
| 57 | `wiki/postgres.md` | `CURRENT` |
| 58 | `wiki/print.md` | `CURRENT` |
| 59 | `wiki/rabbitmq.md` | `CURRENT` |
| 60 | `wiki/radius.md` | `CURRENT` |
| 61 | `wiki/rdp.md` | `CURRENT` |
| 62 | `wiki/redis.md` | `CURRENT` |
| 63 | `wiki/rethinkdb.md` | `CURRENT` |
| 64 | `wiki/rsync.md` | `CURRENT` |
| 65 | `wiki/sip.md` | `CURRENT` |
| 66 | `wiki/slp.md` | `CURRENT` |
| 67 | `wiki/smb.md` | `CURRENT` |
| 68 | `wiki/smtp.md` | `CURRENT` |
| 69 | `wiki/snmp.md` | `CURRENT` |
| 70 | `wiki/solr.md` | `CURRENT` |
| 71 | `wiki/squid.md` | `CURRENT` |
| 72 | `wiki/ssdp.md` | `CURRENT` |
| 73 | `wiki/ssh.md` | `CURRENT` |
| 74 | `wiki/storage.md` | `CURRENT` |
| 75 | `wiki/telnet.md` | `CURRENT` |
| 76 | `wiki/tftp.md` | `CURRENT` |
| 77 | `wiki/unknown.md` | `CURRENT` |
| 78 | `wiki/vault.md` | `CURRENT` |
| 79 | `wiki/vnc.md` | `CURRENT` |
| 80 | `wiki/voisus.md` | `CURRENT` |
| 81 | `wiki/windows.md` | `CURRENT` |
| 82 | `wiki/winrm.md` | `CURRENT` |
| 83 | `wiki/x11.md` | `CURRENT` |
| 84 | `wiki/xmlrpc.md` | `CURRENT` |
| 85 | `wiki/zookeeper.md` | `CURRENT` |
| 86 | `release/RELEASE-NOTES-11DEC2026-v0.36.1.md` | `CURRENT` |
| 87 | `release/RELEASE-NOTES-11DEC2026-v0.36.10.md` | `CURRENT` |
| 88 | `release/RELEASE-NOTES-11DEC2026-v0.36.11.md` | `CURRENT` |
| 89 | `release/RELEASE-NOTES-11DEC2026-v0.36.12.md` | `CURRENT` |
| 90 | `release/RELEASE-NOTES-11DEC2026-v0.36.13.md` | `CURRENT` |
| 91 | `release/RELEASE-NOTES-11DEC2026-v0.36.2.md` | `CURRENT` |
| 92 | `release/RELEASE-NOTES-11DEC2026-v0.36.3.md` | `CURRENT` |
| 93 | `release/RELEASE-NOTES-11DEC2026-v0.36.4.md` | `CURRENT` |
| 94 | `release/RELEASE-NOTES-11DEC2026-v0.36.5.md` | `CURRENT` |
| 95 | `release/RELEASE-NOTES-11DEC2026-v0.36.6.md` | `CURRENT` |
| 96 | `release/RELEASE-NOTES-11DEC2026-v0.36.7.md` | `CURRENT` |
| 97 | `release/RELEASE-NOTES-11DEC2026-v0.36.8.md` | `CURRENT` |
| 98 | `release/RELEASE-NOTES-11DEC2026-v0.36.9.md` | `CURRENT` |
| 99 | `release/RELEASE-NOTES-14SEP2026-v0.34.0.md` | `CURRENT` |

