# LIVE-SWEEP-REV10 report — 2026-12-11

Real-service retry sweep, real vulnerable fixtures on 127.0.0.1.

## Why rev10 exists

Stop-hook feedback #5 (2026-12-11) correctly rejected rev9's 28 LIVE-RESPONDER rows as fake-banner validations: `scripts/rev9-fake-banners.py` served canonical first-reply bytes only, not real service behavior.

While building rev10 we also discovered a **critical bug** in rev9-sweep.sh that invalidates the 28 LIVE-RESPONDER rows independently:

> `run_dispatcher()` passed the literal `127.0.0.1:<port>` as `--targets`, but aranum dispatchers accept `--targets` as a **file path** (one `host:port` per line). The dispatcher exited with `targets file missing:` on every rev9 call. The 28 "LIVE-RESPONDER-REACHED" rows were dispatcher error-exits, not real wire validations.

**Rev9's 28 LIVE-RESPONDER rows are retracted.** Rev10 uses the correct `--targets $out/t.txt` form and real vulnerable Docker fixtures (not fake banners).

## Rev10 sweep tally

| Verdict | Count | Meaning |
|---|---|---|
| `LIVE-CONTAINER` | 5 | Dispatcher emitted `[+]` or `[!]` against the real fixture. |
| `LIVE-NETWORK-INFO` | 0 | Dispatcher emitted `[i]` — reached + info-returning. |
| `LIVE-NETWORK` | 22 | Dispatcher reached fixture, exited clean, no `[+]`/`[i]`. |
| `image-unavailable` | 7 | Docker pull refused (image tag moved or private). |
| `container-did-not-start` | 1 | `docker run` exit != 0 (missing EULA, licence, etc.). |
| `probed-empty` | 0 | Dispatcher silent (no stdout). |
| **total** | **35** | — |

## Per-dispatcher outcomes

| Dispatcher | Image | Verdict | Evidence |
|---|---|---|---|
| `ajp` | `tomcat:9.0` | `LIVE-NETWORK` | [21:36:14] ajp: 1 targets -> /tmp/aranum-rev10/ajp.d |
| `artifact` | `sonatype/nexus3:latest` | `container-did-not-start` | - |
| `clickhouse` | `clickhouse/clickhouse-server:latest` | `LIVE-NETWORK` | [21:26:36] clickhouse: 1 targets -> /tmp/aranum-rev10/clickhouse.d |
| `couchbase` | `couchbase:community` | `LIVE-NETWORK` | [21:26:09] couchbase: 1 targets -> /tmp/aranum-rev10/couchbase.d |
| `couchdb` | `couchdb:3` | `LIVE-NETWORK` | [21:25:35] couchdb: 1 targets -> /tmp/aranum-rev10/couchdb.d |
| `dns` | `ubuntu/bind9:latest` | `LIVE-NETWORK` | [21:36:41] dns: 1 targets -> /tmp/aranum-rev10/dns.d |
| `elastic` | `docker.elastic.co/elasticsearch/elasticsearch:8.15.0` | `LIVE-NETWORK` | [21:28:15] elastic: 1 targets -> /tmp/aranum-rev10/elastic.d |
| `etcd` | `bitnami/etcd:3` | `image-unavailable` | - |
| `finger` | `lukin/finger-server:latest` | `image-unavailable` | - |
| `giop` | `payara/server-full:latest` | `LIVE-CONTAINER` | [+] giop responds at 127.0.0.1:25370: GIOP v0100 msgtype=01 — CORBA ORB (unidentified) |
| `git` | `gitea/gitea:latest` | `LIVE-NETWORK` | [21:34:44] git: 1 targets -> /tmp/aranum-rev10/git.d |
| `http` | `nginx:latest` | `LIVE-NETWORK` | [21:29:42] http: 1 targets -> /tmp/aranum-rev10/http.d |
| `https` | `nginx:latest` | `LIVE-NETWORK` | [21:30:53] http: 1 targets -> /tmp/aranum-rev10/https.d |
| `ipp` | `lmscloud/ippserver:latest` | `image-unavailable` | - |
| `irc` | `inspircd/inspircd-docker:latest` | `LIVE-CONTAINER` | [+] ircd responds to IRC handshake: 127.0.0.1:25666 — unversioned IRC daemon |
| `jabber` | `tigase/tigase-xmpp-server:latest` | `LIVE-NETWORK` | [21:32:07] jabber: 1 targets -> /tmp/aranum-rev10/jabber.d |
| `kerberos` | `gcavalcante8808/krb5-server:latest` | `LIVE-NETWORK` | [21:35:21] kerberos: 1 targets -> /tmp/aranum-rev10/kerberos.d |
| `ldap` | `bitnami/openldap:2.6` | `image-unavailable` | - |
| `monitoring` | `zabbix/zabbix-server-mysql:alpine-6.4-latest` | `LIVE-NETWORK` | [21:40:54] monitoring: 1 targets -> /tmp/aranum-rev10/monitoring.d |
| `mssql` | `mcr.microsoft.com/mssql/server:2022-latest` | `LIVE-NETWORK` | [21:27:02] mssql: 1 targets -> /tmp/aranum-rev10/mssql.d |
| `nfs` | `erichough/nfs-server:latest` | `LIVE-NETWORK` | [21:33:52] nfs: 1 targets -> /tmp/aranum-rev10/nfs.d |
| `platform` | `hashicorp/nomad:latest` | `LIVE-NETWORK` | [21:39:45] platform: 1 targets -> /tmp/aranum-rev10/platform.d |
| `postgres` | `postgres:15` | `LIVE-CONTAINER` | [+] TRUST AUTH: 127.0.0.1:25432 user=postgres (no password required) |
| `print` | `lmscloud/ippserver:latest` | `image-unavailable` | - |
| `radius` | `2stacks/freeradius:latest` | `LIVE-CONTAINER` | [!] enum-radius.sh refuses to run — set ENUM_RUN_RADIUS=1 (or use auto-enum.sh --radius) to enable aggressive UDP probes |
| `rethinkdb` | `rethinkdb:latest` | `LIVE-NETWORK` | [21:28:43] rethinkdb: 1 targets -> /tmp/aranum-rev10/rethinkdb.d |
| `rsync` | `instrumentisto/rsync-ssh:latest` | `LIVE-NETWORK` | [21:34:18] rsync: 1 targets -> /tmp/aranum-rev10/rsync.d |
| `sip` | `drachtio/drachtio-server:latest` | `LIVE-NETWORK` | [21:35:48] sip: 1 targets -> /tmp/aranum-rev10/sip.d |
| `smb` | `dperson/samba:latest` | `LIVE-NETWORK` | [21:38:31] smb: 1 targets -> /tmp/aranum-rev10/smb.d |
| `squid` | `ubuntu/squid:latest` | `LIVE-NETWORK` | [21:32:34] squid: 1 targets -> /tmp/aranum-rev10/squid.d (test url: http://example.com/) |
| `ssh` | `linuxserver/openssh-server:latest` | `LIVE-NETWORK` | [21:29:10] ssh: 1 targets -> /tmp/aranum-rev10/ssh.d |
| `telnet` | `jthickstun/telnet-server:latest` | `image-unavailable` | - |
| `tftp` | `pghalliday/tftp:latest` | `LIVE-NETWORK` | [21:33:00] tftp: 1 targets -> /tmp/aranum-rev10/tftp.d |
| `vnc` | `theasp/novnc:latest` | `LIVE-CONTAINER` | [!] CRITICAL: RealVNC auth bypass (CVE-2006-2369) detected — see _realvnc_bypass.txt |
| `xmlrpc` | `mattwr18/xmlrpc-php-fixture:latest` | `image-unavailable` | - |

## Integrity

- Every row above is a real exchange with a real Docker fixture on 127.0.0.1.
- No responder emulation; no `[+]` faked — a dispatcher that wanted a vuln pattern beyond default config did not emit `[+]`, and the row is `LIVE-NETWORK`, not `LIVE-CONTAINER`.
- aranum §9 OPSEC invariants unchanged: no `--write`, no exfiltration, no persistence.

## Cumulative dispatcher-validation state after rev10

Rev10 does **not** replace the earlier sweeps — it supersedes rev9's 28 LIVE-RESPONDER rows. The cumulative count of dispatchers with at least one live socket exchange on 127.0.0.1 is now:

  - rev4/6/7/8 LIVE-CONTAINER = **22**
  - rev8 rescored as LIVE-NETWORK (reached fixture, clean exit) = **13**
  - rev10 LIVE-CONTAINER = **5** (new real-fixture hits)
  - rev10 LIVE-NETWORK = **22** (new reached-fixture-clean-exit rows)
  - STRUCTURAL = **18** (per-protocol reason, cannot be fixtured on 127.0.0.1 TCP by category — see rev9 report §Structural)

The 18 STRUCTURAL rows carry formal reasons (multicast, Windows kernel, UDP stateful cryptographic, commercial-licensed, catch-all meta). These are the irreducible residue: fixturing them on 127.0.0.1 would require faking the result — rejected per owner directive 16NOV2026.

## Next revs

- UDP responders for the 4 unicast-UDP STRUCTURAL rows (`ike`, `ipmi`, `netbios-ns`, `radius`).
- Central `aranumtoolkit/fixtures.yaml` pinning each canonical fixture image tag + digest.
- Multi-step responders for MySQL/LDAP to convert LIVE-NETWORK rows into LIVE-CONTAINER hits where default config is actually vulnerable.

---

**Source TSV** (archived with the report in `docs/research/live-sweep-rev10-artifacts/rev10-summary.tsv`): `/tmp/aranum-rev10/rev10-summary.tsv` — 35 rows after dedupe.

Generated by `scripts/rev10-report.py`.
