# Capability crosscheck — 2026-12-11

**UTC timestamp**: `2026-12-12T03:23:29+00:00`

For each LIVING informational page, grade by whether the
capabilities named in the page's body resolve against the
current on-disk codebase (content signal, not git-mtime).

- Wiki pages: `CAPABILITY-CURRENT` iff every referenced
  filename (`*.sh`/`*.ps1`/`*.py`/`*.sql`/`*.conf`/`*.js`)
  resolves under `aranumtoolkit/`, `standalones/`, `scripts/`,
  `wiki/`, or `docs/`; for a page named `<svc>.md` the page
  must also mention its own `enum-<svc>.sh` dispatcher
  where one exists (evergreen pages linux/windows/platform/
  monitoring are exempt from the dispatcher-mention check).
- Dashboard renderers: `CAPABILITY-WIRED` iff the
  `render_*` function is called from somewhere in
  `report-dashboard.py` (helper or page site).  An ORPHAN
  renderer is dead code and an audit failure.

## Wiki tally

| Verdict | Count |
|---|---|
| `CAPABILITY-CURRENT` | 81 |
| **total** | **81** |

Every wiki page's named capabilities resolve against the current tree — Goal 3 content-signal closed.

## Dashboard renderer wiring

| Verdict | Count |
|---|---|
| `CAPABILITY-WIRED` | 27 |
| **total** | **27** |

Every `render_*` function in `report-dashboard.py` is wired into either a page site or a helper call chain — no dead renderers.

## Per-wiki-page detail

| Path | Verdict | Refs resolved | Refs missing |
|---|---|---|---|
| `wiki/activemq.md` | `CAPABILITY-CURRENT` | 6 | 0 |
| `wiki/afp.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/ajp.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/artifact.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/backup.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/bambu.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/cassandra.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/clickhouse.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/consul.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/couchbase.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/couchdb.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/dns.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/docker.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/elastic.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/etcd.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/finger.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/flexnet.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/ftp.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/giop.md` | `CAPABILITY-CURRENT` | 3 | 0 |
| `wiki/git.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/hpc.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/http.md` | `CAPABILITY-CURRENT` | 5 | 0 |
| `wiki/ike.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/imap.md` | `CAPABILITY-CURRENT` | 3 | 0 |
| `wiki/influxdb.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/ipmi.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/ipp.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/irc.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/jabber.md` | `CAPABILITY-CURRENT` | 6 | 0 |
| `wiki/jmx.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/jsonrpc.md` | `CAPABILITY-CURRENT` | 3 | 0 |
| `wiki/kafka.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/kerberos.md` | `CAPABILITY-CURRENT` | 4 | 0 |
| `wiki/kubernetes.md` | `CAPABILITY-CURRENT` | 3 | 0 |
| `wiki/ldap.md` | `CAPABILITY-CURRENT` | 3 | 0 |
| `wiki/linux.md` | `CAPABILITY-CURRENT` | 15 | 0 |
| `wiki/mdns.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/memcached.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/mongo.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/monitoring.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/mqtt.md` | `CAPABILITY-CURRENT` | 3 | 0 |
| `wiki/msrpc.md` | `CAPABILITY-CURRENT` | 3 | 0 |
| `wiki/mssql.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/mysql.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/nats.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/neo4j.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/netbios-ns.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/nfs.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/ntp.md` | `CAPABILITY-CURRENT` | 3 | 0 |
| `wiki/oracle.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/platform.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/pop3.md` | `CAPABILITY-CURRENT` | 3 | 0 |
| `wiki/postgres.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/print.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/rabbitmq.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/radius.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/rdp.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/redis.md` | `CAPABILITY-CURRENT` | 6 | 0 |
| `wiki/rethinkdb.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/rsync.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/sip.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/slp.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/smb.md` | `CAPABILITY-CURRENT` | 7 | 0 |
| `wiki/smtp.md` | `CAPABILITY-CURRENT` | 7 | 0 |
| `wiki/snmp.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/solr.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/squid.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/ssdp.md` | `CAPABILITY-CURRENT` | 3 | 0 |
| `wiki/ssh.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/storage.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/telnet.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/tftp.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/unknown.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/vault.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/vnc.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/voisus.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/windows.md` | `CAPABILITY-CURRENT` | 18 | 0 |
| `wiki/winrm.md` | `CAPABILITY-CURRENT` | 4 | 0 |
| `wiki/x11.md` | `CAPABILITY-CURRENT` | 2 | 0 |
| `wiki/xmlrpc.md` | `CAPABILITY-CURRENT` | 3 | 0 |
| `wiki/zookeeper.md` | `CAPABILITY-CURRENT` | 2 | 0 |

## Reproduce

```
python3 scripts/capability-crosscheck.py
```

Exits 0 iff no `CAPABILITY-STALE` wiki page and no ORPHAN
renderer.  Non-zero otherwise, listing the failing rows.
