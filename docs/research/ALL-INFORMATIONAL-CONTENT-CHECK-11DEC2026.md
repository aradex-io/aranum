# All-informational content check — 2026-12-11

**UTC timestamp**: `2026-12-12T07:10:58+00:00`  
**Current version** (from `VERSION`): `0.36.17`  
**Pages graded**: 119

## Scope

Goes beyond the wiki + renderer wiring already in
`capability-crosscheck.py`.  Grades:

- `README.md`
- `CHANGELOG.md`
- every `docs/release/RELEASE-NOTES-*v0.36.*.md`
- every HTML page rendered by `report-dashboard.py` against
  `aranumtoolkit/tests/fixtures/services/all-services.xml`
  (rendered in-session so the grade is against real output).

## Grades

- `CURRENT` — no stale filename refs; version mention correct
  where required.
- `STALE-REF` — the page names a filename with a matching
  aranum-shipped extension that is not on disk anywhere under
  the SEARCH_ROOTS tree.
- `STALE-VERSION` — the page is one that must name the current
  release (README / CHANGELOG / dashboard index) and does not.

## Tally

| Status | Count |
|---|---|
| `CURRENT` | 113 |
| `STALE-REF` | 6 |
| **total** | **119** |

## Pages needing attention

| Page | Status | Detail |
|---|---|---|
| `README.md` | `STALE-REF` | `v2-sweep.py` |
| `CHANGELOG.md` | `STALE-REF` | `server.py`; `server.py`; `server.py`; `enum-X.sh`; `enum-X.sh` |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.12.md` | `STALE-REF` | `enum-X.sh`; `enum-X.sh` |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.13.md` | `STALE-REF` | `enum-X.sh`; `enum-linux.sh`; `enum-fast.sh` |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.14.md` | `STALE-REF` | `server.py`; `enum-X.sh`; `enum-X.sh`; `enum-X.sh` |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.15.md` | `STALE-REF` | `fixture-server.py` |

## Per-page detail

| Page | Status | Version OK |
|---|---|---|
| `README.md` | `STALE-REF` | yes |
| `CHANGELOG.md` | `STALE-REF` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.1.md` | `CURRENT` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.10.md` | `CURRENT` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.11.md` | `CURRENT` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.12.md` | `STALE-REF` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.13.md` | `STALE-REF` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.14.md` | `STALE-REF` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.15.md` | `STALE-REF` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.2.md` | `CURRENT` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.3.md` | `CURRENT` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.4.md` | `CURRENT` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.5.md` | `CURRENT` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.6.md` | `CURRENT` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.7.md` | `CURRENT` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.8.md` | `CURRENT` | yes |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.9.md` | `CURRENT` | yes |
| `docs/release/RELEASE-NOTES-12DEC2026-v0.36.16.md` | `CURRENT` | yes |
| `docs/release/RELEASE-NOTES-12DEC2026-v0.36.17.md` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/ad.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/attack.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/categories.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/coverage.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/guidance.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/hosts.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/inbox.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/index.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/inventory.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/posture.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/services.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/severity.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/severity_critical.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/severity_high.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/severity_info.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/severity_low.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/severity_medium.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/timeline.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_activemq.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_afp.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_ajp.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_artifact.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_backup.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_bambu.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_cassandra.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_clickhouse.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_consul.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_couchbase.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_couchdb.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_dns.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_docker.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_elasticsearch.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_etcd.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_finger.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_flexnet.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_ftp.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_giop.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_git.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_hpc.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_http.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_ike.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_imap.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_influxdb.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_ipmi.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_ipp.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_irc.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_jabber.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_jmx.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_jsonrpc.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_kafka.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_kerberos.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_kubernetes.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_ldap.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_linux.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_mdns.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_memcached.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_mongodb.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_monitoring.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_mqtt.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_msrpc.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_mssql.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_mysql.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_nats.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_neo4j.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_netbios-ns.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_nfs.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_ntp.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_oracle.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_platform.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_pop3.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_postgres.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_print.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_rabbitmq.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_radius.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_rdp.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_redis.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_rethinkdb.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_rsync.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_sip.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_slp.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_smb.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_smtp.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_snmp.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_solr.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_squid.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_ssdp.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_ssh.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_storage.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_telnet.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_tftp.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_unknown.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_vault.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_vnc.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_voisus.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_windows.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_winrm.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_x11.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_xmlrpc.html` | `CURRENT` | yes |
| `dashboard(fixture=all-services.xml)/wiki_zookeeper.html` | `CURRENT` | yes |

## Reproduce

```
python3 scripts/all-informational-content-check.py
```

Exits 0 iff every graded page is `CURRENT`.
