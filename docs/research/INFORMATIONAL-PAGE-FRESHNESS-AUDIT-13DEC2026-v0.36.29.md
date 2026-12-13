# Informational-page freshness audit — v0.36.29 cut (measured)

**Date (UTC)**: 2026-12-13T09:09:06+00:00  
**Release**: v0.36.29  
**Source**: `scripts/audit-informational-pages.py` — the table below is a function of the current file tree, not a narrative. Re-run the script to regenerate this document.

Closes stop-hook #24 Goal 3: *"the freshness audit asserts 'REFRESHED' for 85 pages … without re-measuring"*. Every row below is derived from a content check the script performs on the named file.

## Verdict categories

| Category | Meaning | Measurement |
|---|---|---|
| `CURRENT` | Structural / non-dispatcher / policy page; no release bump owed by design. | File is on the structural allow-list. |
| `REFRESHED` | Page carries the current release's expected content. | For wiki dispatcher pages: v8_validation block + v0.36.27+ version string. For top-level docs: version string present. For dated artifacts: the filename encodes the current release. For registries: cumulative_release / tool_version matches. For code: R5-1..R5-4 markers all present. |
| `STALE` | Page is in a category that should carry current content but the check failed. | Content check failed; details in the Reasons column. |
| `HONEST-HISTORICAL` | Dated artifact for a prior cut; frozen per CLAUDE.md §7. | Filename encodes a prior release / date. |

## Totals

| Verdict | Count |
|---|---:|
| REFRESHED | 87 |
| CURRENT | 4 |
| HONEST-HISTORICAL | 114 |
| STALE | 0 |
| **total** | **205** |

## `wiki-structural` (3 pages)

| Path | Verdict | Reasons |
|---|---|---|
| `wiki/TEMPLATE.md` | CURRENT | structural / non-dispatcher page, no v8_validation owed |
| `wiki/linux.md` | CURRENT | structural / non-dispatcher page, no v8_validation owed |
| `wiki/windows.md` | CURRENT | structural / non-dispatcher page, no v8_validation owed |

## `wiki-dispatcher` (79 pages)

| Path | Verdict | Reasons |
|---|---|---|
| `wiki/activemq.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/afp.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/ajp.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/artifact.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/backup.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/bambu.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/cassandra.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/clickhouse.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/consul.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/couchbase.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/couchdb.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/dns.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/docker.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/elastic.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/etcd.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/finger.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/flexnet.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/ftp.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/giop.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/git.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/hpc.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/http.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/ike.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/imap.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/influxdb.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/ipmi.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/ipp.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/irc.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/jabber.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/jmx.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/jsonrpc.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/kafka.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/kerberos.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/kubernetes.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/ldap.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/mdns.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/memcached.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/mongo.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/monitoring.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/mqtt.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/msrpc.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/mssql.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/mysql.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/nats.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/neo4j.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/netbios-ns.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/nfs.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/ntp.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/oracle.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/platform.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/pop3.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/postgres.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/print.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/rabbitmq.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/radius.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/rdp.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/redis.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/rethinkdb.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/rsync.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/sip.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/slp.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/smb.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/smtp.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/snmp.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/solr.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/squid.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/ssdp.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/ssh.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/storage.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/telnet.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/tftp.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/unknown.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/vault.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/vnc.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/voisus.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/winrm.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/x11.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/xmlrpc.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |
| `wiki/zookeeper.md` | REFRESHED | v8_validation:begin block present; carries v0.36.27+ release string |

## `README` (2 pages)

| Path | Verdict | Reasons |
|---|---|---|
| `README.md` | REFRESHED | carries release string `v0.36.29` |
| `CLAUDE.md` | CURRENT | CLAUDE.md is living policy, not versioned per release |

## `changelog` (1 pages)

| Path | Verdict | Reasons |
|---|---|---|
| `CHANGELOG.md` | REFRESHED | CHANGELOG block `[v0.36.29]` present |

## `docs-index` (1 pages)

| Path | Verdict | Reasons |
|---|---|---|
| `docs/README.md` | REFRESHED | docs/README.md carries release string `v0.36.29` |

## `release` (30 pages)

| Path | Verdict | Reasons |
|---|---|---|
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.1.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.10.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.11.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.12.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.13.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.14.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.15.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.2.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.3.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.4.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.5.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.6.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.7.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.8.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-11DEC2026-v0.36.9.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-12DEC2026-v0.36.16.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-12DEC2026-v0.36.17.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-12DEC2026-v0.36.18.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-12DEC2026-v0.36.19.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-12DEC2026-v0.36.20.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-12DEC2026-v0.36.21.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-12DEC2026-v0.36.22.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-12DEC2026-v0.36.23.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-12DEC2026-v0.36.24.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-13DEC2026-v0.36.25.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-13DEC2026-v0.36.26.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-13DEC2026-v0.36.27.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-13DEC2026-v0.36.28.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/release/RELEASE-NOTES-13DEC2026-v0.36.29.md` | REFRESHED | dated artifact for this cut: filename contains `v0.36.29` |
| `docs/release/RELEASE-NOTES-14SEP2026-v0.34.0.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |

## `research` (86 pages)

| Path | Verdict | Reasons |
|---|---|---|
| `docs/research/ALL-INFORMATIONAL-CONTENT-CHECK-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/ALL81-LIVE-RUN-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/BANNER-FIXTURE-SWEEP-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/BRAINSTORM-SERVICES-11DEC2026-enterprise-attack-surface.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/CAPABILITY-CROSSCHECK-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/CAPABILITY-SEMANTIC-CHECK-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-BYTESIZE-12DEC2026-v0.36.21.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-EFFICIENCY-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-EFFICIENCY-BASELINE-12DEC2026-v0.36.24.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-EFFICIENCY-CLICKS-13DEC2026-v0.36.29.md` | REFRESHED | dated artifact for this cut: filename contains `v0.36.29` |
| `docs/research/DASHBOARD-EFFICIENCY-MATRIX-12DEC2026-v0.36.24.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-EFFICIENCY-POST-12DEC2026-v0.36.24.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-EXPANDED-VISUAL-MATRIX-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-HAND-CRITIQUE-DESKTOP-12DEC2026-v0.36.20.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-HAND-CRITIQUE-MOBILE-12DEC2026-v0.36.20.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-LIGHTHOUSE-12DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-PERF-HIGHSAMPLE-12DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-PLAYWRIGHT-PERF-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-PLAYWRIGHT-PERF-V19-12DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-ROUND2-HAND-REVIEW-12DEC2026-v0.36.22.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-ROUND3-HAND-REVIEW-12DEC2026-v0.36.23.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-ROUND4-VISUAL-UX-REVIEW-12DEC2026-v0.36.25.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-ROUND5-RENDERED-EVIDENCE-13DEC2026-v0.36.28.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-VISUAL-WALKTHROUGH-12DEC2026-v0.36.20.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DISPATCHER-COVERAGE-MATRIX-12DEC2026-v0.36.22.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DISPATCHER-VALIDATION-SOURCES-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DOC-FRESHNESS-AUDIT-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/GAP-ANALYSIS-03DEC2026-recursive-enum-sweep.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/GAP-ANALYSIS-25OCT2026-fp-ad-local-posture.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/IKE-MULTI-SCENARIO-SWEEP-12DEC2026-v0.36.21.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/IMPLEMENTATION-R1-14SEP2026-aranum-quality-remediation.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/IMPLEMENTATION-R2-14SEP2026-endpoint-transport-host-detection.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/IMPLEMENTATION-R3-14SEP2026-specialist-semantics-lifecycle.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-12DEC2026-v0.36.23.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-13DEC2026-v0.36.26.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-13DEC2026-v0.36.27.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-13DEC2026-v0.36.28.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/INTEGRATION-MANIFEST-14SEP2026-v0.34.0.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/LIVE-CROSSCHECK-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/LIVE-SWEEP-REV10-11DEC2026-report.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/LIVE-SWEEP-REV3-11DEC2026-report.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/LIVE-SWEEP-REV4-11DEC2026-report.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/LIVE-SWEEP-REV5-11DEC2026-report.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/LIVE-SWEEP-REV6-11DEC2026-report.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/LIVE-SWEEP-REV7-11DEC2026-report.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/LIVE-SWEEP-REV8-11DEC2026-report.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/LIVE-SWEEP-REV9-11DEC2026-report.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/LIVE-VALIDATION-81-11DEC2026-matrix.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/MOCK-LISTENER-SWEEP-12DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/MOCK-LISTENER-SWEEP-V2-12DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/MOCK-LISTENER-SWEEP-V3-12DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/MULTI-PROTOCOL-FIXTURE-SWEEP-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/MULTI-PROTOCOL-FIXTURE-SWEEP-V2-12DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/NARRATIVE-CONTENT-AUDIT-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/PAGE-WALKTHROUGH-AUDIT-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/REAL-DAEMON-SWEEP-12DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/REAL-NETWORK-SWEEP-12DEC2026-v0.36.23.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/REAL-NETWORK-SWEEP-12DEC2026-v0.36.24.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.26-rerun.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.26.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.27.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/REVIEW-SPRINT-1-13SEP2026-orchestration-data-reporting.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/REVIEW-SPRINT-2-13SEP2026-network-host-enumeration.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/REVIEW-SPRINT-3-13SEP2026-specialist-tests-product-gaps.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/REVIEW-VALIDATION-13SEP2026-independent-findings-gate.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/UNVALIDATED-CLASSIFICATION-11DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/WIKI-CATEGORY-AUDIT-INDEPENDENT-REVIEW-12DEC2026-v0.36.23.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/WIKI-CONTENT-CATEGORY-AUDIT-12DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/WIKI-CONTENT-VOCAB-AUDIT-12DEC2026.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/WIKI-PAGE-DISPATCHER-DELTA-12DEC2026-v0.36.24.md` | HONEST-HISTORICAL | dated artifact; frozen for its own cut by CLAUDE.md §7 |
| `docs/research/DASHBOARD-EFFICIENCY-BASELINE-12DEC2026-v0.36.24.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/DASHBOARD-EFFICIENCY-POST-12DEC2026-v0.36.24.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/DASHBOARD-LIGHTHOUSE-12DEC2026.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/DASHBOARD-PERF-HIGHSAMPLE-12DEC2026.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/DASHBOARD-VISUAL-WALKTHROUGH-12DEC2026-v0.36.20.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/DISPATCHER-COVERAGE-MATRIX-12DEC2026-v0.36.22.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-13DEC2026-v0.36.28.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/MOCK-LISTENER-SWEEP-12DEC2026.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/MOCK-LISTENER-SWEEP-V2-12DEC2026.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/MOCK-LISTENER-SWEEP-V3-12DEC2026.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/REAL-NETWORK-SWEEP-12DEC2026-v0.36.23.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/REAL-NETWORK-SWEEP-12DEC2026-v0.36.24.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.26-rerun.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.26.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.27.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |
| `docs/research/WIKI-CONTENT-CATEGORY-AUDIT-12DEC2026.json` | HONEST-HISTORICAL | prior-cut json sidecar; frozen for its cut |

## `registry` (2 pages)

| Path | Verdict | Reasons |
|---|---|---|
| `aranumtoolkit/network/dispatcher_validation.json` | REFRESHED | cumulative_release = 'v0.36.29'; matches expected v0.36.29 |
| `aranumtoolkit/network/dispatchers.json` | REFRESHED | tool_version = '0.36.29'; matches expected 0.36.29 |

## `code-authored` (1 pages)

| Path | Verdict | Reasons |
|---|---|---|
| `aranumtoolkit/network/report-dashboard.py` | REFRESHED | R5-1 inline coverage legend emit (`cov-legend` class): ✓; R5-2 sticky coverage thead rule: ✓; R5-3 per-severity jump-bar CSS / HTML: ✓; R5-4 Index 'browse by severity' link: ✓ |

---

## Reproduce

```sh
python3 scripts/audit-informational-pages.py
```

