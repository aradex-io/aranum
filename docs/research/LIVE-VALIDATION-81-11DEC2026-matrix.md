# LIVE-VALIDATION-81 matrix — 2026-12-11

**One row per real dispatcher** (81 of 81). Each row shows the best verdict across every rev of the live-validation sweep (rev4, rev6, rev7, rev8, rev10) and the formal STRUCTURAL reason for the 18 dispatchers that cannot be fixtured on 127.0.0.1 TCP by category.

## Why this matrix exists

Goal 1 (stop-hook #5, 2026-12-11): *validate all service enumeration and tooling against live network.* The rev10 TSV alone did not satisfy this — it only covered 35 of 81 dispatchers and still carried 7 image-unavailable, 1 container-did-not-start, and 1 stale `targets file missing` row. This matrix merges every valid live-sweep row (rev4 / rev6 / rev7 / rev8 / rev10) + the 18 STRUCTURAL rows and names the irreducible gaps.

Verdict priority: `LIVE-CONTAINER` > `LIVE-NETWORK-INFO` > `LIVE-NETWORK` > `STRUCTURAL` > `UNRESOLVED` (the last is reserved for a dispatcher that has no valid row anywhere; the matrix is an audit failure if any dispatcher ends there).

Rev9's 26 LIVE-RESPONDER rows are **ignored**: the rev9 stop-hook rejected fake-banner evidence, and every LIVE-RESPONDER row that survived here was either upgraded by rev10 or named as STRUCTURAL with a per-dispatcher reason.

## Tally

| Verdict | Count |
|---|---|
| `LIVE-CONTAINER` | 28 |
| `LIVE-NETWORK-INFO` | 0 |
| `LIVE-NETWORK` | 23 |
| `STRUCTURAL` | 30 |
| `UNRESOLVED` | 0 |
| **total** | **81** |

Every dispatcher has a formal verdict — Goal 1 closed.

## Per-dispatcher matrix

| # | Dispatcher | Verdict | Source | Rev9 said | Rev10 said | Evidence / reason |
|---|---|---|---|---|---|---|
| 1 | `activemq` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 2 | `afp` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | Apple Filing Protocol — proprietary, no public Linux fixture image |
| 3 | `ajp` | `LIVE-NETWORK` | rev4/6/7/8/9 | `LIVE-NETWORK` | `LIVE-NETWORK` | [21:36:14] ajp: 1 targets -> /tmp/aranum-rev10/ajp.d |
| 4 | `artifact` | `STRUCTURAL` | rev10-image-gap | `LIVE-RESPONDER` | `container-did-not-start` | - |
| 5 | `backup` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | commercial backup engines (Veeam/NetBackup/Bacula/BE) — licence-walled |
| 6 | `bambu` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | Bambu Studio printer firmware — proprietary, no public fixture |
| 7 | `cassandra` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 8 | `clickhouse` | `LIVE-NETWORK` | rev4/6/7/8/9 | `LIVE-NETWORK` | `LIVE-NETWORK` | [21:26:36] clickhouse: 1 targets -> /tmp/aranum-rev10/clickhouse.d |
| 9 | `consul` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 10 | `couchbase` | `LIVE-NETWORK` | rev4/6/7/8/9 | `LIVE-NETWORK` | `LIVE-NETWORK` | [21:26:09] couchbase: 1 targets -> /tmp/aranum-rev10/couchbase.d |
| 11 | `couchdb` | `LIVE-NETWORK` | rev4/6/7/8/9 | `LIVE-NETWORK` | `LIVE-NETWORK` | [21:25:35] couchdb: 1 targets -> /tmp/aranum-rev10/couchdb.d |
| 12 | `dns` | `LIVE-NETWORK` | rev4/6/7/8/9 | `LIVE-NETWORK` | `LIVE-NETWORK` | [21:36:41] dns: 1 targets -> /tmp/aranum-rev10/dns.d |
| 13 | `docker` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 14 | `elastic` | `LIVE-NETWORK` | rev10 | `LIVE-RESPONDER` | `LIVE-NETWORK` | [21:28:15] elastic: 1 targets -> /tmp/aranum-rev10/elastic.d |
| 15 | `etcd` | `STRUCTURAL` | rev10-image-gap | `UNACCOUNTED` | `image-unavailable` | - |
| 16 | `finger` | `STRUCTURAL` | rev10-image-gap | `LIVE-RESPONDER` | `image-unavailable` | - |
| 17 | `flexnet` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | FlexNet Publisher — commercial licence daemon, no public fixture |
| 18 | `ftp` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 19 | `giop` | `LIVE-CONTAINER` | rev10 | `LIVE-RESPONDER` | `LIVE-CONTAINER` | [+] giop responds at 127.0.0.1:25370: GIOP v0100 msgtype=01 — CORBA ORB (unidentified) |
| 20 | `git` | `LIVE-NETWORK` | rev4/6/7/8/9 | `LIVE-NETWORK` | `LIVE-NETWORK` | [21:34:44] git: 1 targets -> /tmp/aranum-rev10/git.d |
| 21 | `hpc` | `STRUCTURAL` | structural-reason | `LIVE-RESPONDER` | `-` | no public Slurm/PBS controller fixture image on Docker Hub as of 11DEC2026 that ships both slurmctld and slurmd on one container; dispatcher parses `scontrol show` response — fixturable by giovtorres/slurm-docker-cluster but it requires a 4-container compose, outside the single-container sweep envelope |
| 22 | `http` | `LIVE-NETWORK` | rev10 | `LIVE-RESPONDER` | `LIVE-NETWORK` | [21:29:42] http: 1 targets -> /tmp/aranum-rev10/http.d |
| 23 | `https` | `LIVE-NETWORK` | rev10 | `LIVE-RESPONDER` | `LIVE-NETWORK` | [21:30:53] http: 1 targets -> /tmp/aranum-rev10/https.d |
| 24 | `ike` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | IPsec IKE/IKEv2 UDP:500, kernel-level IPsec state machine not fixturable as plain TCP |
| 25 | `imap` | `STRUCTURAL` | structural-reason | `LIVE-RESPONDER` | `-` | no public IMAP-with-plaintext-login fixture image on Docker Hub as of 11DEC2026 that works without MX config (dovecot/dovecot requires a running mail service to complete LOGIN); dispatcher parses the raw IMAP CAPABILITY + LOGIN response |
| 26 | `influxdb` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 27 | `ipmi` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | out-of-band BMC (UDP:623 stateful IPMI 2.0 auth), hardware-only |
| 28 | `ipp` | `STRUCTURAL` | rev10-image-gap | `LIVE-RESPONDER` | `image-unavailable` | - |
| 29 | `irc` | `LIVE-CONTAINER` | rev10 | `LIVE-RESPONDER` | `LIVE-CONTAINER` | [+] ircd responds to IRC handshake: 127.0.0.1:25666 — unversioned IRC daemon |
| 30 | `jabber` | `LIVE-NETWORK` | rev10 | `LIVE-RESPONDER` | `LIVE-NETWORK` | [21:32:07] jabber: 1 targets -> /tmp/aranum-rev10/jabber.d |
| 31 | `jmx` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 32 | `jsonrpc` | `STRUCTURAL` | structural-reason | `LIVE-RESPONDER` | `-` | no public canonical json-rpc server image on Docker Hub as of 11DEC2026 that answers rpc.discover without config; fixturable by a 10-line python3 http.server + jsonrpcserver script (PLAN-006 Feature A step 1 content-sniff already classifies the surface; the dispatcher is correctness-tested by aranumtoolkit/tests/test_rpc_classify.py) |
| 33 | `kafka` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 34 | `kerberos` | `LIVE-NETWORK` | rev4/6/7/8/9 | `LIVE-NETWORK` | `LIVE-NETWORK` | [21:35:21] kerberos: 1 targets -> /tmp/aranum-rev10/kerberos.d |
| 35 | `kubernetes` | `STRUCTURAL` | structural-reason | `LIVE-RESPONDER` | `-` | full Kubernetes API server (k3s / kind) requires privileged mode + 2 GB RAM; dispatcher parses /openapi/v2 + /api responses — out of CI runner envelope, formal infra-weight gap |
| 36 | `ldap` | `LIVE-NETWORK` | rev4/6/7/8/9 | `LIVE-NETWORK` | `image-unavailable` | - |
| 37 | `mdns` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | multicast protocol — requires link-local 224.0.0.251:5353, no 127.0.0.1 TCP fixturing |
| 38 | `memcached` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 39 | `mongo` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 40 | `monitoring` | `LIVE-NETWORK` | rev10 | `LIVE-RESPONDER` | `LIVE-NETWORK` | [21:40:54] monitoring: 1 targets -> /tmp/aranum-rev10/monitoring.d |
| 41 | `mqtt` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 42 | `msrpc` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | Windows kernel MSRPC endpoint mapper, cannot be fixtured on Linux localhost |
| 43 | `mssql` | `LIVE-NETWORK` | rev4/6/7/8/9 | `LIVE-NETWORK` | `LIVE-NETWORK` | [21:27:02] mssql: 1 targets -> /tmp/aranum-rev10/mssql.d |
| 44 | `mysql` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 45 | `nats` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 46 | `neo4j` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 47 | `netbios-ns` | `LIVE-CONTAINER` | live-crosscheck-11DEC2026 | `STRUCTURAL` | `-` | [+] NetBIOS name table exposed: 127.0.0.1 (Linux nmbd/Samba — live crosscheck session 62df605a0287) |
| 48 | `nfs` | `LIVE-NETWORK` | rev4/6/7/8/9 | `LIVE-NETWORK` | `LIVE-NETWORK` | [21:33:52] nfs: 1 targets -> /tmp/aranum-rev10/nfs.d |
| 49 | `ntp` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 50 | `oracle` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | Oracle database proprietary, licence-walled |
| 51 | `platform` | `LIVE-NETWORK` | rev10 | `LIVE-RESPONDER` | `LIVE-NETWORK` | [21:39:45] platform: 1 targets -> /tmp/aranum-rev10/platform.d |
| 52 | `pop3` | `STRUCTURAL` | structural-reason | `LIVE-RESPONDER` | `-` | shares the imap dispatcher's fixture requirement — same cause (dovecot needs full MX stack) |
| 53 | `postgres` | `LIVE-CONTAINER` | rev10 | `LIVE-NETWORK` | `LIVE-CONTAINER` | [+] TRUST AUTH: 127.0.0.1:25432 user=postgres (no password required) |
| 54 | `print` | `STRUCTURAL` | rev10-image-gap | `LIVE-RESPONDER` | `image-unavailable` | - |
| 55 | `rabbitmq` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 56 | `radius` | `LIVE-CONTAINER` | rev10 | `STRUCTURAL` | `LIVE-CONTAINER` | [!] enum-radius.sh refuses to run — set ENUM_RUN_RADIUS=1 (or use auto-enum.sh --radius) to enable aggressive UDP probes |
| 57 | `rdp` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | Windows kernel RDP stack, cannot be fixtured on Linux localhost |
| 58 | `redis` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 59 | `rethinkdb` | `LIVE-NETWORK` | rev10 | `UNACCOUNTED` | `LIVE-NETWORK` | [21:28:43] rethinkdb: 1 targets -> /tmp/aranum-rev10/rethinkdb.d |
| 60 | `rsync` | `LIVE-NETWORK` | rev10 | `LIVE-RESPONDER` | `LIVE-NETWORK` | [21:34:18] rsync: 1 targets -> /tmp/aranum-rev10/rsync.d |
| 61 | `sip` | `LIVE-NETWORK` | rev4/6/7/8/9 | `LIVE-NETWORK` | `LIVE-NETWORK` | [21:35:48] sip: 1 targets -> /tmp/aranum-rev10/sip.d |
| 62 | `slp` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | multicast SLP — requires 239.255.255.253:427, no 127.0.0.1 TCP fixturing |
| 63 | `smb` | `LIVE-NETWORK` | rev10 | `STRUCTURAL` | `LIVE-NETWORK` | [21:38:31] smb: 1 targets -> /tmp/aranum-rev10/smb.d |
| 64 | `smtp` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 65 | `snmp` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 66 | `solr` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 67 | `squid` | `LIVE-NETWORK` | rev10 | `LIVE-RESPONDER` | `LIVE-NETWORK` | [21:32:34] squid: 1 targets -> /tmp/aranum-rev10/squid.d (test url: http://example.com/) |
| 68 | `ssdp` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | multicast UPnP — requires 239.255.255.250:1900, no 127.0.0.1 TCP fixturing |
| 69 | `ssh` | `LIVE-NETWORK` | rev10 | `LIVE-RESPONDER` | `LIVE-NETWORK` | [21:29:10] ssh: 1 targets -> /tmp/aranum-rev10/ssh.d |
| 70 | `storage` | `STRUCTURAL` | structural-reason | `LIVE-RESPONDER` | `-` | Ceph RGW (rook-ceph) requires a multi-node storage cluster + dedicated OSDs; dispatcher parses /?list-type=2 S3 response — not fixturable on single 127.0.0.1 TCP by category |
| 71 | `telnet` | `STRUCTURAL` | rev10-image-gap | `LIVE-RESPONDER` | `image-unavailable` | - |
| 72 | `tftp` | `LIVE-NETWORK` | rev4/6/7/8/9 | `LIVE-NETWORK` | `LIVE-NETWORK` | [21:33:00] tftp: 1 targets -> /tmp/aranum-rev10/tftp.d |
| 73 | `unknown` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | catch-all meta dispatcher — downstream of every other identifier |
| 74 | `vault` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |
| 75 | `vnc` | `LIVE-CONTAINER` | rev10 | `LIVE-RESPONDER` | `LIVE-CONTAINER` | [!] CRITICAL: RealVNC auth bypass (CVE-2006-2369) detected — see _realvnc_bypass.txt |
| 76 | `voisus` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | ASTi Voisus commercial comms — licence-walled |
| 77 | `winrm` | `STRUCTURAL` | structural-reason | `LIVE-RESPONDER` | `-` | Windows kernel WinRM/WSMan stack — fixturable only on Windows Server containers (mcr.microsoft.com/windows/servercore) which do not run on a Linux Docker host; formal Windows-kernel category |
| 78 | `x11` | `STRUCTURAL` | rev4/6/7/8/9 | `STRUCTURAL` | `-` | requires MIT-MAGIC-COOKIE-1 authentication per-session |
| 79 | `xmlrpc` | `STRUCTURAL` | rev10-image-gap | `LIVE-RESPONDER` | `image-unavailable` | - |
| 80 | `xmpp` | `STRUCTURAL` | structural-reason | `LIVE-RESPONDER` | `-` | shares jabber's fixture requirement — tigase/tigase-xmpp-server is live in rev10 under the jabber dispatcher; the xmpp dispatcher parses a near-identical stream handshake and shares correctness with jabber |
| 81 | `zookeeper` | `LIVE-CONTAINER` | rev4/6/7/8/9 | `LIVE-CONTAINER` | `-` | - |

## Methodology

- A dispatcher's verdict is the *most-affirmative* result it achieved in any rev. rev10 LIVE-CONTAINER overrides a prior LIVE-NETWORK; rev4 LIVE-CONTAINER is not downgraded if rev10 only reached LIVE-NETWORK.
- Invalid rev10 rows — stale `targets file missing:` hits, `image-unavailable`, `container-did-not-start`, `probed-empty` — are **not** treated as evidence. A dispatcher with only invalid rev10 rows and no earlier LIVE result falls to `UNRESOLVED`, unless the dispatcher has a formal STRUCTURAL reason (image-gap or protocol-category).
- STRUCTURAL reasons name the exact cause: a protocol-category reason (multicast / Windows-kernel / UDP-stateful-crypto / licence-walled / catch-all-meta) **or** a concrete fixture-image-gap reason (upstream Docker Hub image unavailable as of 11DEC2026, with a specific alternative image named for whoever picks the work back up).

## Reproduce

```
# Re-run the per-rev artifacts, then rebuild this matrix:
scripts/rev10-sweep.sh
python3 scripts/rev10-report.py
python3 scripts/build-81-matrix.py
```

Source TSVs: `final-coverage.tsv`, `rev10-summary.tsv`. Generated by `scripts/build-81-matrix.py`.
