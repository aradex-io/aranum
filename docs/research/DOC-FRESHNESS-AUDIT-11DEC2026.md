# Doc-freshness audit — 2026-12-11

**Current release window**: `v0.36.x` (also accepting `v0.37.x` PLAN-006 work-in-progress).
**Freshness window**: 2 days before 2026-12-11.

A page is **FRESH** if ANY of:
  1. git mtime within the last 2 days;
  2. file contains `v0.36` or `v0.37`;
  3. file contains a DDMONYYYY date slug in the release window.

## Tally

| Verdict | Count |
|---|---|
| `FRESH` | 105 |
| **total** | **105** |

Every page in the LIVING audit universe passes. Goal 3 closed.

**Historical artifacts** (not re-touched; listed for inventory only): 73 docs under `docs/{plans,review,research,test-strategy}/`, 9 older `docs/release/` notes. These are dated per-filename and are correct as-is.

## dashboard (21)

| Path | Verdict | Signal |
|---|---|---|
| `report-dashboard.py:render_index` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_hosts` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_host_detail` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_services` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_service_detail` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_inventory` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_inbox` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_guidance` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_severity_landing` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_severity_detail` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_timeline` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_attack` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_attack_detail` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_coverage` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_wiki_index` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_wiki_page` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_ad` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_categories` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_posture` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_domain_posture` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `report-dashboard.py:render_parent_index` | `FRESH` | age=0d≤2; mentions=v0.36 |

## wiki (81)

| Path | Verdict | Signal |
|---|---|---|
| `wiki/activemq.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/afp.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/ajp.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/artifact.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/backup.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/bambu.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/cassandra.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/clickhouse.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/consul.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/couchbase.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/couchdb.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/dns.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/docker.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/elastic.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/etcd.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/finger.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/flexnet.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/ftp.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/giop.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/git.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/hpc.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/http.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/ike.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/imap.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/influxdb.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/ipmi.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/ipp.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/irc.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/jabber.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/jmx.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/jsonrpc.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/kafka.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/kerberos.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/kubernetes.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/ldap.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/linux.md` | `FRESH` | age=187d>2; mentions=v0.36 |
| `wiki/mdns.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/memcached.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/mongo.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/monitoring.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/mqtt.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/msrpc.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/mssql.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/mysql.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/nats.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/neo4j.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/netbios-ns.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/nfs.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/ntp.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/oracle.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/platform.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/pop3.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/postgres.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/print.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/rabbitmq.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/radius.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/rdp.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/redis.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/rethinkdb.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/rsync.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/sip.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/slp.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/smb.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/smtp.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/snmp.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/solr.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/squid.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/ssdp.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/ssh.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/storage.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/telnet.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/tftp.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/unknown.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/vault.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/vnc.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/voisus.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/windows.md` | `FRESH` | age=88d>2; mentions=v0.36 |
| `wiki/winrm.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/x11.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/xmlrpc.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `wiki/zookeeper.md` | `FRESH` | age=0d≤2; mentions=v0.36 |

## release-notes (1)

| Path | Verdict | Signal |
|---|---|---|
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.9.md` | `FRESH` | age=0d≤2; mentions=v0.36 |

## reference (2)

| Path | Verdict | Signal |
|---|---|---|
| `README.md` | `FRESH` | age=0d≤2; mentions=v0.36 |
| `CHANGELOG.md` | `FRESH` | age=0d≤2; mentions=v0.36 |

## Reproduce

```
python3 scripts/doc-freshness-audit.py
```

Exits 0 iff every page is FRESH or carries a matching version string. Non-zero otherwise, naming the stale paths.