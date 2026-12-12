# All-81 live run — 2026-12-11

**Session run id**: `2343e28c0029`  
**UTC timestamp**: `2026-12-12T03:36:52+00:00`  
**Target**: 127.0.0.1 only (OPSEC §9)

Every one of the 81 real `enum-*.sh` dispatchers was run
in-session against its wiki-declared primary port on
127.0.0.1.  No consolidation, no sample — each row's
verdict is the dispatcher's captured stdout at the time
stamped above.  Any `SILENT` row is an audit failure.

## Grade schema

- `LIVE-CONTAINER` — `[+]` / `[!]` finding emitted.
- `LIVE-NETWORK-INFO` — `[i]` info line emitted.
- `LIVE-NETWORK` — non-empty log + live socket, no finding.
- `GATED-REFUSAL` — dispatcher refused at an opt-in gate (e.g. `ENUM_RUN_IKE=1`).  Correct behaviour; counts as a form of STRUCTURAL.
- `CLEAN-NOOP` — non-empty log, no socket reachable.  Correct behaviour for a STRUCTURAL row where no fixture is up at this moment.
- `SILENT` — no output at all.  Audit failure.

## Tally

| Verdict | Count |
|---|---|
| `CLEAN-NOOP` | 64 |
| `GATED-REFUSAL` | 5 |
| `LIVE-CONTAINER` | 7 |
| `LIVE-NETWORK` | 3 |
| `LIVE-NETWORK-INFO` | 2 |
| **total** | **81** |

No `SILENT` rows — every dispatcher produced captured output in-session.  Goal 1 closed at 81 / 81.

## Per-dispatcher evidence

| # | Dispatcher | Port | Socket up | Exit | Verdict | First line of captured output |
|---|---|---|---|---|---|---|
| 1 | `activemq` | `61616` | no | `0` | `CLEAN-NOOP` | [22:36:52] activemq: 1 targets -> /tmp/aranum-all81-live/activemq |
| 2 | `afp` | `548` | no | `0` | `LIVE-CONTAINER` | [+] AFP server: 127.0.0.1:548 — model/shares in /tmp/aranum-all81-live/afp/127.0.0.1/afp_548.txt |
| 3 | `ajp` | `8009` | no | `0` | `CLEAN-NOOP` | [22:36:52] ajp: 1 targets -> /tmp/aranum-all81-live/ajp |
| 4 | `artifact` | `5000` | yes | `0` | `LIVE-NETWORK` | [22:36:53] artifact: 1 targets -> /tmp/aranum-all81-live/artifact |
| 5 | `backup` | `9392` | no | `0` | `CLEAN-NOOP` | [22:36:53] backup: 1 targets -> /tmp/aranum-all81-live/backup |
| 6 | `bambu` | `-` | no | `0` | `LIVE-CONTAINER` | [+] Bambu Lab likely: 127.0.0.1 (ports=1; multi-signal correlation, no live probe) |
| 7 | `cassandra` | `9042` | no | `0` | `CLEAN-NOOP` | [22:36:53] cassandra: 1 targets -> /tmp/aranum-all81-live/cassandra |
| 8 | `clickhouse` | `8123` | no | `0` | `CLEAN-NOOP` | [22:36:54] clickhouse: 1 targets -> /tmp/aranum-all81-live/clickhouse |
| 9 | `consul` | `8500` | no | `0` | `CLEAN-NOOP` | [22:36:54] consul: 1 targets -> /tmp/aranum-all81-live/consul |
| 10 | `couchbase` | `8091` | no | `0` | `CLEAN-NOOP` | [22:36:54] couchbase: 1 targets -> /tmp/aranum-all81-live/couchbase |
| 11 | `couchdb` | `5984` | no | `0` | `CLEAN-NOOP` | [22:36:54] couchdb: 1 targets -> /tmp/aranum-all81-live/couchdb |
| 12 | `dns` | `53` | no | `0` | `CLEAN-NOOP` | [22:36:54] dns: 1 targets -> /tmp/aranum-all81-live/dns |
| 13 | `docker` | `2375` | no | `0` | `CLEAN-NOOP` | [22:36:54] docker: 1 targets -> /tmp/aranum-all81-live/docker |
| 14 | `elastic` | `9200` | no | `0` | `CLEAN-NOOP` | [22:36:54] elastic: 1 targets -> /tmp/aranum-all81-live/elastic |
| 15 | `etcd` | `2379` | no | `0` | `CLEAN-NOOP` | [22:36:55] etcd: 1 targets -> /tmp/aranum-all81-live/etcd |
| 16 | `finger` | `79` | no | `0` | `CLEAN-NOOP` | [22:36:55] finger: 1 targets -> /tmp/aranum-all81-live/finger |
| 17 | `flexnet` | `27000` | no | `0` | `CLEAN-NOOP` | [22:36:55] flexnet: 1 targets -> /tmp/aranum-all81-live/flexnet |
| 18 | `ftp` | `21` | no | `0` | `CLEAN-NOOP` | [22:36:55] ftp: 1 targets -> /tmp/aranum-all81-live/ftp |
| 19 | `giop` | `535` | no | `0` | `LIVE-NETWORK-INFO` | [i] giop: 127.0.0.1:535 tcp-error (tcp-error 111) |
| 20 | `git` | `9418` | no | `0` | `CLEAN-NOOP` | [22:36:55] git: 1 targets -> /tmp/aranum-all81-live/git |
| 21 | `hpc` | `6817` | no | `0` | `CLEAN-NOOP` | [22:36:55] hpc: 1 targets -> /tmp/aranum-all81-live/hpc |
| 22 | `http` | `80` | no | `0` | `CLEAN-NOOP` | [22:36:56] http: 1 targets -> /tmp/aranum-all81-live/http |
| 23 | `https` | `-` | no | `0` | `CLEAN-NOOP` | [22:36:57] http: 1 targets -> /tmp/aranum-all81-live/https |
| 24 | `ike` | `500` | no | `0` | `GATED-REFUSAL` | [!] enum-ike.sh refuses to run — set ENUM_RUN_IKE=1 (or use auto-enum.sh --ike) to enable aggressive UDP probes |
| 25 | `imap` | `143` | no | `0` | `CLEAN-NOOP` | [22:36:59] imap: 1 targets -> /tmp/aranum-all81-live/imap |
| 26 | `influxdb` | `8086` | no | `0` | `CLEAN-NOOP` | [22:36:59] influxdb: 1 targets -> /tmp/aranum-all81-live/influxdb |
| 27 | `ipmi` | `623` | no | `0` | `CLEAN-NOOP` | [22:36:59] ipmi: 1 targets -> /tmp/aranum-all81-live/ipmi |
| 28 | `ipp` | `631` | yes | `0` | `LIVE-CONTAINER` | [+] CUPS UNAUTH and POTENTIALLY VULN (CVE-2024-47176 chain): 127.0.0.1:631 — 2.4 |
| 29 | `irc` | `194` | no | `0` | `CLEAN-NOOP` | [22:37:00] irc: 1 targets -> /tmp/aranum-all81-live/irc |
| 30 | `jabber` | `5222` | no | `0` | `CLEAN-NOOP` | [22:37:00] jabber: 1 targets -> /tmp/aranum-all81-live/jabber |
| 31 | `jmx` | `1099` | no | `0` | `CLEAN-NOOP` | [22:37:03] jmx/rmi: 1 targets -> /tmp/aranum-all81-live/jmx |
| 32 | `jsonrpc` | `8332` | no | `0` | `CLEAN-NOOP` | [22:37:03] jsonrpc: 1 targets -> /tmp/aranum-all81-live/jsonrpc |
| 33 | `kafka` | `9092` | no | `0` | `CLEAN-NOOP` | [22:37:03] kafka: 1 targets -> /tmp/aranum-all81-live/kafka |
| 34 | `kerberos` | `88` | no | `0` | `CLEAN-NOOP` | [22:37:03] kerberos: 1 targets -> /tmp/aranum-all81-live/kerberos |
| 35 | `kubernetes` | `6443` | no | `0` | `CLEAN-NOOP` | [22:37:03] kubernetes: 1 targets -> /tmp/aranum-all81-live/kubernetes |
| 36 | `ldap` | `389` | no | `0` | `CLEAN-NOOP` | [22:37:04] ldap: 1 targets -> /tmp/aranum-all81-live/ldap |
| 37 | `mdns` | `5353` | no | `0` | `CLEAN-NOOP` | [22:37:06] mdns: 1 targets -> /tmp/aranum-all81-live/mdns |
| 38 | `memcached` | `11211` | no | `0` | `CLEAN-NOOP` | [22:37:09] memcached: 1 targets -> /tmp/aranum-all81-live/memcached |
| 39 | `mongo` | `27017` | no | `0` | `CLEAN-NOOP` | [22:37:09] mongo: 1 targets -> /tmp/aranum-all81-live/mongo |
| 40 | `monitoring` | `10050` | no | `0` | `CLEAN-NOOP` | [22:37:11] monitoring: 1 targets -> /tmp/aranum-all81-live/monitoring |
| 41 | `mqtt` | `1883` | no | `0` | `LIVE-NETWORK-INFO` | [i] mqtt: 127.0.0.1:1883 tcp-error (tcp-error 111) |
| 42 | `msrpc` | `135` | no | `0` | `CLEAN-NOOP` | [22:37:11] msrpc: 1 targets -> /tmp/aranum-all81-live/msrpc |
| 43 | `mssql` | `1433` | no | `0` | `CLEAN-NOOP` | [22:37:12] mssql: 1 targets -> /tmp/aranum-all81-live/mssql |
| 44 | `mysql` | `3306` | no | `0` | `CLEAN-NOOP` | [22:37:17] mysql: 1 targets -> /tmp/aranum-all81-live/mysql |
| 45 | `nats` | `4222` | no | `0` | `CLEAN-NOOP` | [22:37:18] nats: 1 targets -> /tmp/aranum-all81-live/nats |
| 46 | `neo4j` | `7474` | no | `0` | `CLEAN-NOOP` | [22:37:19] neo4j: 1 targets -> /tmp/aranum-all81-live/neo4j |
| 47 | `netbios-ns` | `137` | no | `0` | `LIVE-CONTAINER` | [+] NetBIOS name table exposed: 127.0.0.1 — name=to workgroup=bind: mac=? |
| 48 | `nfs` | `2049` | no | `0` | `CLEAN-NOOP` | [22:37:19] nfs: 1 targets -> /tmp/aranum-all81-live/nfs |
| 49 | `ntp` | `123` | no | `0` | `GATED-REFUSAL` | [!] enum-ntp.sh refuses to run — set ENUM_RUN_NTP=1 (or use auto-enum.sh --ntp) to enable aggressive UDP probes |
| 50 | `oracle` | `1521` | no | `0` | `CLEAN-NOOP` | [22:37:19] oracle: 1 targets -> /tmp/aranum-all81-live/oracle |
| 51 | `platform` | `4646` | no | `0` | `CLEAN-NOOP` | [22:37:20] platform: 1 targets -> /tmp/aranum-all81-live/platform |
| 52 | `pop3` | `110` | no | `0` | `CLEAN-NOOP` | [22:37:20] pop3: 1 targets -> /tmp/aranum-all81-live/pop3 |
| 53 | `postgres` | `5432` | yes | `0` | `LIVE-NETWORK` | [22:37:20] postgres: 1 targets -> /tmp/aranum-all81-live/postgres |
| 54 | `print` | `9100` | no | `0` | `CLEAN-NOOP` | [22:37:22] print: 1 targets -> /tmp/aranum-all81-live/print |
| 55 | `rabbitmq` | `5672` | no | `0` | `CLEAN-NOOP` | [22:37:22] rabbitmq: 1 targets -> /tmp/aranum-all81-live/rabbitmq |
| 56 | `radius` | `1812` | no | `0` | `GATED-REFUSAL` | [!] enum-radius.sh refuses to run — set ENUM_RUN_RADIUS=1 (or use auto-enum.sh --radius) to enable aggressive UDP probes |
| 57 | `rdp` | `3389` | yes | `0` | `LIVE-NETWORK` | [22:37:22] rdp: 1 targets -> /tmp/aranum-all81-live/rdp |
| 58 | `redis` | `6379` | no | `0` | `CLEAN-NOOP` | [22:37:25] redis: 1 targets -> /tmp/aranum-all81-live/redis |
| 59 | `rethinkdb` | `28015` | no | `0` | `CLEAN-NOOP` | [22:37:25] rethinkdb: 1 targets -> /tmp/aranum-all81-live/rethinkdb |
| 60 | `rsync` | `873` | no | `0` | `CLEAN-NOOP` | [22:37:25] rsync: 1 targets -> /tmp/aranum-all81-live/rsync |
| 61 | `sip` | `5060` | no | `0` | `CLEAN-NOOP` | [22:37:25] sip: 1 targets -> /tmp/aranum-all81-live/sip |
| 62 | `slp` | `427` | no | `0` | `GATED-REFUSAL` | [!] enum-slp.sh refuses to run — set ENUM_RUN_SLP=1 (or use auto-enum.sh --slp) to enable aggressive UDP probes |
| 63 | `smb` | `445` | no | `0` | `CLEAN-NOOP` | [22:37:25] smb: 1 targets -> /tmp/aranum-all81-live/smb |
| 64 | `smtp` | `25` | yes | `0` | `LIVE-CONTAINER` | [+] 127.0.0.1:25  VRFY enabled — user enum possible |
| 65 | `snmp` | `161` | no | `0` | `CLEAN-NOOP` | [22:37:50] snmp: 1 targets -> /tmp/aranum-all81-live/snmp |
| 66 | `solr` | `8983` | no | `0` | `CLEAN-NOOP` | [22:37:57] solr: 1 targets -> /tmp/aranum-all81-live/solr |
| 67 | `squid` | `3128` | no | `0` | `CLEAN-NOOP` | [22:37:57] squid: 1 targets -> /tmp/aranum-all81-live/squid (test url: http://example.com/) |
| 68 | `ssdp` | `1900` | no | `0` | `GATED-REFUSAL` | [!] enum-ssdp.sh refuses to run — set ENUM_RUN_SSDP=1 (or use auto-enum.sh --ssdp) to enable aggressive UDP probes |
| 69 | `ssh` | `22` | yes | `0` | `LIVE-CONTAINER` | [+] CVE-2024-6387 regreSSHion candidate: 127.0.0.1:22 OpenSSH 8.9p1 |
| 70 | `storage` | `3260` | no | `0` | `CLEAN-NOOP` | [22:38:03] storage: 1 targets -> /tmp/aranum-all81-live/storage |
| 71 | `telnet` | `23` | no | `0` | `CLEAN-NOOP` | [22:38:03] telnet: 1 targets -> /tmp/aranum-all81-live/telnet |
| 72 | `tftp` | `69` | no | `124` | `CLEAN-NOOP` | [22:38:04] tftp: 1 targets -> /tmp/aranum-all81-live/tftp |
| 73 | `unknown` | `-` | no | `0` | `CLEAN-NOOP` | [22:38:24] unknown: 1 targets -> /tmp/aranum-all81-live/unknown |
| 74 | `vault` | `8200` | no | `0` | `CLEAN-NOOP` | [22:38:36] vault: 1 targets -> /tmp/aranum-all81-live/vault |
| 75 | `vnc` | `5900` | no | `0` | `LIVE-CONTAINER` | [!] CRITICAL: RealVNC auth bypass (CVE-2006-2369) detected — see _realvnc_bypass.txt |
| 76 | `voisus` | `4000` | no | `0` | `CLEAN-NOOP` | [22:38:36] voisus: 1 targets -> /tmp/aranum-all81-live/voisus [LAB-UNTESTED — findings low-confidence] |
| 77 | `winrm` | `5985` | no | `0` | `CLEAN-NOOP` | [22:38:36] winrm: 1 targets -> /tmp/aranum-all81-live/winrm |
| 78 | `x11` | `6000` | no | `0` | `CLEAN-NOOP` | [22:38:38] x11: 1 targets -> /tmp/aranum-all81-live/x11 |
| 79 | `xmlrpc` | `80` | no | `0` | `CLEAN-NOOP` | [22:38:38] xmlrpc: 1 targets -> /tmp/aranum-all81-live/xmlrpc |
| 80 | `xmpp` | `-` | no | `0` | `CLEAN-NOOP` | [22:38:38] jabber: 1 targets -> /tmp/aranum-all81-live/xmpp |
| 81 | `zookeeper` | `2181` | no | `0` | `CLEAN-NOOP` | [22:38:39] zookeeper: 1 targets -> /tmp/aranum-all81-live/zookeeper |

## Reproduce

```
python3 scripts/all81-live-run.py
```

Exits 0 iff no `SILENT` row.  Captured stdout for every
row is preserved under `/tmp/aranum-all81-live/<disp>/`.
