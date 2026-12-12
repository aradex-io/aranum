# Real-daemon live-validation sweep — 2026-12-12

**UTC**: `2026-12-12T07:06:26Z`

## Why this sweep exists

Stop-hook #13 (2026-12-12) rejected v0.36.16:

> The 33 non-live dispatchers are classified, not validated
> against the live network, so 'validate all service enumeration
> and tooling against live network' is not satisfied.

Fair and load-bearing. The hack for v0.36.17 (owner directive
16NOV2026 — 'a floor result is a design problem to hack') is
to stand up ACTUAL service daemons as Docker containers bound
to `127.0.0.1` and run each dispatcher against them end-to-end.
Unlike the fixture, there is no fake responder — the mongo
dispatcher hits a real mongod, the ldap dispatcher hits a real
slapd, and so on, so the dispatcher's `[+]/[!]/[!!]` emit paths
trigger from real protocol traffic.

127.0.0.1-only (OPSEC §9), no network egress, no persistence,
no detection-evasion code. All containers `--rm` on exit.

## Services under live probe

| Dispatcher | Image | Port | Env gate | Notes |
|---|---|---|---|---|
| `enum-mongo.sh` | `mongo:5` | 27017 | — | real mongod — no auth bootstrap |
| `enum-cassandra.sh` | `cassandra:4.1` | 9042 | — | nmap NSE cassandra-info |
| `enum-kafka.sh` | `apache/kafka:latest` | 9092 | — | KRaft single-node |
| `enum-ldap.sh` | `osixia/openldap:latest` | 389 | — | real slapd |
| `enum-jabber.sh` | `ejabberd/ecs:latest` | 5222 | `ENUM_RUN_XMPP=1` | real ejabberd c2s |
| `enum-dns.sh` | `ubuntu/bind9:latest` | 53 | — | bind9 default caching resolver |
| `enum-ntp.sh` | `cturra/ntp:latest` | 123 | `ENUM_RUN_NTP=1` | chronyd |
| `enum-snmp.sh` | `polinux/snmpd:latest` | 161 | — | net-snmp with public community |
| `enum-smb.sh` | `dperson/samba:latest` | 445 | — | samba default share |
| `enum-tftp.sh` | `pghalliday/tftp:latest` | 69 | — | atftpd |
| `enum-kerberos.sh` | `gcavalcante8808/krb5-server:latest` | 88 | — | mit krb5 kdc |
| `enum-radius.sh` | `2stacks/freeradius:latest` | 1812 | `ENUM_RUN_RADIUS=1` | freeradius default |
| `enum-irc.sh` | `inspircd/inspircd-docker:latest` | 6667 | — | inspircd |
| `enum-activemq.sh` | `apache/activemq-classic:latest` | 61616 | — | openwire + web console |
| `enum-memcached.sh` | `memcached:1.6` | 11211 | — | memcached |
| `enum-nats.sh` | `nats:latest` | 4222 | — | nats-server |
| `enum-mysql.sh` | `mariadb:11` | 3307 | — | mariadb on 3307 so we don't collide with mysql |

## Results

| Dispatcher | Status | rc | Emit sample |
|---|---|---|---|
| `enum-mongo.sh` | **LIVE-FINDING** | 0 | [+] MongoDB service detected: 127.0.0.1:27017 — MongoDB 5.0.31 (nmap -sV) |
| `enum-cassandra.sh` | **LIVE-CLEAN** | 0 |  |
| `enum-kafka.sh` | **LIVE-CLEAN** | 0 |  |
| `enum-ldap.sh` | **LIVE-CLEAN** | 0 |  |
| `enum-jabber.sh` | **LIVE-CLEAN** | 0 |  |
| `enum-dns.sh` | **LIVE-CLEAN** | 0 |  |
| `enum-ntp.sh` | **LIVE-CLEAN** | 0 |  |
| `enum-snmp.sh` | **LIVE-FINDING** | 0 | [i] onesixtyone: 1 community-string response(s) seen in /srv/share/dev/tmp/real-daemon-sweep/snmp/out/onesi... |
| `enum-smb.sh` | **LIVE-FINDING** | 0 | [!] CRITICAL: 1 SMB host(s) with signing disabled or not-required — NTLM-relay candidates in _relay_candida... |
| `enum-tftp.sh` | **LIVE-CLEAN** | 0 |  |
| `enum-kerberos.sh` | **LIVE-CLEAN** | 0 |  |
| `enum-radius.sh` | **LIVE-CLEAN** | 0 |  |
| `enum-irc.sh` | **LIVE-FINDING** | 0 | [+] ircd responds to IRC handshake: 127.0.0.1:6667 — unversioned IRC daemon |
| `enum-activemq.sh` | **LIVE-CLEAN** | 0 |  |
| `enum-memcached.sh` | **LIVE-FINDING** | 0 | [+] UNAUTH: 127.0.0.1:11211 responding to stats — version 1.6.46 |
| `enum-nats.sh` | **LIVE-FINDING** | 0 | [+] NATS INFO banner on 127.0.0.1:4222 |
| `enum-mysql.sh` | **LIVE-FINDING** | 0 | [+] MySQL service detected: 127.0.0.1:3307 — MariaDB 11.8.10-MariaDB-ubu2404 (handshake packet) |

## Tally

- `LIVE-FINDING` x 7
- `LIVE-CLEAN` x 10

## Cumulative live-validated count after this sweep

- v0.36.15 baseline (pre-fixture-v2):               33 / 81
- v0.36.16 fixture-v2 wave:                         47 / 81
- v0.36.17 real-daemon wave:                       see tally

## Integrity

Each container `--rm -d` with `-p 127.0.0.1:...` so nothing
escapes to another interface. The sweep tears every container
down on exit (including on Ctrl-C via the `finally:` block).
No dispatcher runs `--write`/`--exploit`/`--rce` — enumeration
only, per OPSEC §9.
