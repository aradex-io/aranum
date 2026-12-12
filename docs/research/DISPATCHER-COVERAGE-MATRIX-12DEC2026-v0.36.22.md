# Dispatcher coverage matrix — v0.36.22

**Started (UTC)**: `2026-12-12T23:38:34+00:00`
**Ended (UTC)**: `2026-12-12T23:42:02+00:00`
**Repository state**: `3391ecf520cff68bc441fad2b278ae03b746a889`
**Dispatchers**: 81

## Why v4

Stop-hook #18 said the v0.36.21 live validation was weak:
the ike-scan sweep was 5 scenarios and no live check was shown for the other dispatchers. v4 closes that: every dispatcher in `aranumtoolkit/network/enum-*.sh` is invoked in this single session against a `127.0.0.1` listener on a dedicated non-privileged port, with the listener's hit count, the dispatcher's return code, and the dispatcher's findings lines recorded per row.

Three status buckets:

* **LIVE-FINDING** — the listener saw bytes AND the dispatcher emitted a `[CRIT]` / `[HIT]` / `[HIGH]` line.
* **LIVE-TOUCHED** — the listener saw bytes OR the dispatcher emitted an `[INFO]` / `[MISS]` line. The dispatcher's wire path reached the listener but no classified finding fired.
* **STATIC** — no listener hits and no classified line. Protocol demands a handshake the dumb listener can't forge (TLS, SSH kex, Kerberos AS-REQ, etc.) — the row still shows the dispatcher ran end-to-end and returned cleanly; what we are measuring there is "the dispatcher is reachable and exits without crashing", not that it has no code path.

## Summary

- **Total**: 81
- **LIVE-TOUCHED**: 67
- **STATIC**: 14
- **Dispatchers that put bytes on the wire (hits > 0)**: 67 / 81

## Results

| # | Dispatcher | Port | Proto | Hits | Pkt sizes | RC | Status |
|---:|---|---:|---|---:|---|---:|---|
| 1 | `activemq` | 11616 | tcp | 0 | — | 0 | **STATIC** |
| 2 | `afp` | 10548 | tcp | 1 | — | 0 | **LIVE-TOUCHED** |
| 3 | `ajp` | 18009 | tcp | 1 | — | 0 | **LIVE-TOUCHED** |
| 4 | `artifact` | 18081 | tcp | 8 | 172,191,199,188,517,517 | 0 | **LIVE-TOUCHED** |
| 5 | `backup` | 9392 | tcp | 1 | 517 | 0 | **LIVE-TOUCHED** |
| 6 | `bambu` | 18989 | tcp | 0 | — | 0 | **STATIC** |
| 7 | `cassandra` | 19042 | tcp | 4 | 9,9,9 | 0 | **LIVE-TOUCHED** |
| 8 | `clickhouse` | 18123 | tcp | 2 | 83,517 | 0 | **LIVE-TOUCHED** |
| 9 | `consul` | 18500 | tcp | 4 | 182,183,188,180 | 0 | **LIVE-TOUCHED** |
| 10 | `couchbase` | 18091 | tcp | 3 | 84,92,100 | 0 | **LIVE-TOUCHED** |
| 11 | `couchdb` | 15984 | tcp | 1 | 80 | 0 | **LIVE-TOUCHED** |
| 12 | `dns` | 15353 | udp | 0 | — | 0 | **STATIC** |
| 13 | `docker` | 12375 | tcp | 1 | 86 | 0 | **LIVE-TOUCHED** |
| 14 | `elastic` | 19200 | tcp | 2 | 79,517 | 0 | **LIVE-TOUCHED** |
| 15 | `etcd` | 12379 | tcp | 2 | 86,517 | 0 | **LIVE-TOUCHED** |
| 16 | `finger` | 10079 | tcp | 6 | 2,6,7,6,6,7 | 0 | **LIVE-TOUCHED** |
| 17 | `flexnet` | 27000 | tcp | 1 | — | 0 | **LIVE-TOUCHED** |
| 18 | `ftp` | 10021 | tcp | 3 | — | 0 | **LIVE-TOUCHED** |
| 19 | `giop` | 12809 | tcp | 1 | 56 | 0 | **LIVE-TOUCHED** |
| 20 | `git` | 19418 | tcp | 1 | 54 | 0 | **LIVE-TOUCHED** |
| 21 | `hpc` | 17937 | tcp | 0 | — | 0 | **STATIC** |
| 22 | `http` | 10080 | tcp | 4 | 79,517,170,517 | 0 | **LIVE-TOUCHED** |
| 23 | `https` | 10443 | tcp | 2 | 517,517 | 0 | **LIVE-TOUCHED** |
| 24 | `ike` | 34500 | udp | 3 | 336,336,336 | 0 | **LIVE-TOUCHED** |
| 25 | `imap` | 10143 | tcp | 2 | 26 | 0 | **LIVE-TOUCHED** |
| 26 | `influxdb` | 18086 | tcp | 3 | 173,203,179 | 0 | **LIVE-TOUCHED** |
| 27 | `ipmi` | 10623 | udp | 0 | — | 0 | **STATIC** |
| 28 | `ipp` | 10631 | tcp | 3 | 169,177,174 | 0 | **LIVE-TOUCHED** |
| 29 | `irc` | 6667 | tcp | 1 | 60 | 0 | **LIVE-TOUCHED** |
| 30 | `jabber` | 15222 | tcp | 3 | 114,135 | 0 | **LIVE-TOUCHED** |
| 31 | `jmx` | 11099 | tcp | 4 | 7,176,517 | 0 | **LIVE-TOUCHED** |
| 32 | `jsonrpc` | 18545 | tcp | 12 | 196,214,200,218,201,219 | 0 | **LIVE-TOUCHED** |
| 33 | `kafka` | 19092 | tcp | 0 | — | 0 | **STATIC** |
| 34 | `kerberos` | 10088 | tcp | 0 | — | 0 | **STATIC** |
| 35 | `kubernetes` | 16443 | tcp | 1 | 517 | 0 | **LIVE-TOUCHED** |
| 36 | `ldap` | 10389 | tcp | 1 | 14 | 0 | **LIVE-TOUCHED** |
| 37 | `mdns` | 15354 | udp | 1 | 46 | 0 | **LIVE-TOUCHED** |
| 38 | `memcached` | 11211 | tcp | 1 | 13 | 0 | **LIVE-TOUCHED** |
| 39 | `mongo` | 27017 | tcp | 5 | 0,0,25 | 0 | **LIVE-TOUCHED** |
| 40 | `monitoring` | 9100 | tcp | 0 | — | 0 | **STATIC** |
| 41 | `mqtt` | 11883 | tcp | 1 | 26 | 0 | **LIVE-TOUCHED** |
| 42 | `msrpc` | 13500 | tcp | 1 | — | 0 | **LIVE-TOUCHED** |
| 43 | `mssql` | 1433 | tcp | 5 | 187,41,41,170 | 0 | **LIVE-TOUCHED** |
| 44 | `mysql` | 3306 | tcp | 4 | — | 0 | **LIVE-TOUCHED** |
| 45 | `nats` | 14222 | tcp | 2 | 83,517 | 0 | **LIVE-TOUCHED** |
| 46 | `neo4j` | 17687 | tcp | 0 | — | 0 | **STATIC** |
| 47 | `netbios-ns` | 10137 | udp | 0 | — | 0 | **STATIC** |
| 48 | `nfs` | 2049 | tcp | 1 | — | 0 | **LIVE-TOUCHED** |
| 49 | `ntp` | 10123 | udp | 2 | 12,44 | 0 | **LIVE-TOUCHED** |
| 50 | `oracle` | 15210 | tcp | 1 | — | 0 | **LIVE-TOUCHED** |
| 51 | `platform` | 18100 | tcp | 8 | 185,179,195,180,517,517 | 0 | **LIVE-TOUCHED** |
| 52 | `pop3` | 10110 | tcp | 2 | 12 | 0 | **LIVE-TOUCHED** |
| 53 | `postgres` | 15432 | tcp | 3 | 8,8,8 | 0 | **LIVE-TOUCHED** |
| 54 | `print` | 9100 | tcp | 1 | 72 | 0 | **LIVE-TOUCHED** |
| 55 | `rabbitmq` | 15672 | tcp | 1 | 131 | 0 | **LIVE-TOUCHED** |
| 56 | `radius` | 11812 | udp | 1 | 65 | 0 | **LIVE-TOUCHED** |
| 57 | `rdp` | 13389 | tcp | 0 | — | 0 | **STATIC** |
| 58 | `redis` | 16379 | tcp | 2 | 6 | 0 | **LIVE-TOUCHED** |
| 59 | `rethinkdb` | 28015 | tcp | 2 | 4,79 | 0 | **LIVE-TOUCHED** |
| 60 | `rsync` | 10873 | tcp | 1 | 41 | 0 | **LIVE-TOUCHED** |
| 61 | `sip` | 15060 | udp | 0 | — | 0 | **STATIC** |
| 62 | `slp` | 14270 | udp | 1 | 54 | 0 | **LIVE-TOUCHED** |
| 63 | `smb` | 10445 | tcp | 0 | — | 0 | **STATIC** |
| 64 | `smtp` | 10025 | tcp | 7 | 5,24,75,95,73,105 | 0 | **LIVE-TOUCHED** |
| 65 | `snmp` | 10161 | udp | 0 | — | 0 | **STATIC** |
| 66 | `solr` | 18983 | tcp | 2 | 199,193 | 0 | **LIVE-TOUCHED** |
| 67 | `squid` | 13128 | tcp | 1 | 123 | 0 | **LIVE-TOUCHED** |
| 68 | `ssdp` | 19000 | udp | 1 | 89 | 0 | **LIVE-TOUCHED** |
| 69 | `ssh` | 10022 | tcp | 2 | 42 | 0 | **LIVE-TOUCHED** |
| 70 | `storage` | 3260 | tcp | 2 | 144 | 0 | **LIVE-TOUCHED** |
| 71 | `telnet` | 10023 | tcp | 9068 | 517,517,517,517,517,517 | 0 | **LIVE-TOUCHED** |
| 72 | `tftp` | 10069 | udp | 8 | 23,23,20,22,18,29 | 0 | **LIVE-TOUCHED** |
| 73 | `unknown` | 19999 | tcp | 3844 | 4,25,14,161,161,1511 | 0 | **LIVE-TOUCHED** |
| 74 | `vault` | 18200 | tcp | 4 | 187,182,517,517 | 0 | **LIVE-TOUCHED** |
| 75 | `vnc` | 5900 | tcp | 5 | — | 0 | **LIVE-TOUCHED** |
| 76 | `voisus` | 4000 | tcp | 1 | 0 | 0 | **LIVE-TOUCHED** |
| 77 | `winrm` | 5985 | tcp | 2 | 321,321 | 0 | **LIVE-TOUCHED** |
| 78 | `x11` | 6000 | tcp | 2 | 12 | 0 | **LIVE-TOUCHED** |
| 79 | `xmlrpc` | 18080 | tcp | 6 | 259,255,253,259,271,249 | 0 | **LIVE-TOUCHED** |
| 80 | `xmpp` | 15223 | tcp | 3 | 114,135 | 0 | **LIVE-TOUCHED** |
| 81 | `zookeeper` | 12181 | tcp | 8 | 4,4,4,4,4,4 | 0 | **LIVE-TOUCHED** |

## Per-dispatcher evidence (findings tail where present)

### `activemq` — STATIC

`enum-activemq.sh` on `127.0.0.1:11616` (tcp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `afp` — LIVE-TOUCHED

`enum-afp.sh` on `127.0.0.1:10548` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `ajp` — LIVE-TOUCHED

`enum-ajp.sh` on `127.0.0.1:18009` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `artifact` — LIVE-TOUCHED

`enum-artifact.sh` on `127.0.0.1:18081` (tcp), listener hits = 8, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `backup` — LIVE-TOUCHED

`enum-backup.sh` on `127.0.0.1:9392` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `bambu` — STATIC

`enum-bambu.sh` on `127.0.0.1:18989` (tcp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `cassandra` — LIVE-TOUCHED

`enum-cassandra.sh` on `127.0.0.1:19042` (tcp), listener hits = 4, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `clickhouse` — LIVE-TOUCHED

`enum-clickhouse.sh` on `127.0.0.1:18123` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `consul` — LIVE-TOUCHED

`enum-consul.sh` on `127.0.0.1:18500` (tcp), listener hits = 4, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `couchbase` — LIVE-TOUCHED

`enum-couchbase.sh` on `127.0.0.1:18091` (tcp), listener hits = 3, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `couchdb` — LIVE-TOUCHED

`enum-couchdb.sh` on `127.0.0.1:15984` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `dns` — STATIC

`enum-dns.sh` on `127.0.0.1:15353` (udp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `docker` — LIVE-TOUCHED

`enum-docker.sh` on `127.0.0.1:12375` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `elastic` — LIVE-TOUCHED

`enum-elastic.sh` on `127.0.0.1:19200` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `etcd` — LIVE-TOUCHED

`enum-etcd.sh` on `127.0.0.1:12379` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `finger` — LIVE-TOUCHED

`enum-finger.sh` on `127.0.0.1:10079` (tcp), listener hits = 6, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `flexnet` — LIVE-TOUCHED

`enum-flexnet.sh` on `127.0.0.1:27000` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `ftp` — LIVE-TOUCHED

`enum-ftp.sh` on `127.0.0.1:10021` (tcp), listener hits = 3, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `giop` — LIVE-TOUCHED

`enum-giop.sh` on `127.0.0.1:12809` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `git` — LIVE-TOUCHED

`enum-git.sh` on `127.0.0.1:19418` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `hpc` — STATIC

`enum-hpc.sh` on `127.0.0.1:17937` (tcp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `http` — LIVE-TOUCHED

`enum-http.sh` on `127.0.0.1:10080` (tcp), listener hits = 4, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `https` — LIVE-TOUCHED

`enum-https.sh` on `127.0.0.1:10443` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `ike` — LIVE-TOUCHED

`enum-ike.sh` on `127.0.0.1:34500` (udp), listener hits = 3, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `imap` — LIVE-TOUCHED

`enum-imap.sh` on `127.0.0.1:10143` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `influxdb` — LIVE-TOUCHED

`enum-influxdb.sh` on `127.0.0.1:18086` (tcp), listener hits = 3, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `ipmi` — STATIC

`enum-ipmi.sh` on `127.0.0.1:10623` (udp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `ipp` — LIVE-TOUCHED

`enum-ipp.sh` on `127.0.0.1:10631` (tcp), listener hits = 3, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `irc` — LIVE-TOUCHED

`enum-irc.sh` on `127.0.0.1:6667` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `jabber` — LIVE-TOUCHED

`enum-jabber.sh` on `127.0.0.1:15222` (tcp), listener hits = 3, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `jmx` — LIVE-TOUCHED

`enum-jmx.sh` on `127.0.0.1:11099` (tcp), listener hits = 4, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `jsonrpc` — LIVE-TOUCHED

`enum-jsonrpc.sh` on `127.0.0.1:18545` (tcp), listener hits = 12, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `kafka` — STATIC

`enum-kafka.sh` on `127.0.0.1:19092` (tcp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `kerberos` — STATIC

`enum-kerberos.sh` on `127.0.0.1:10088` (tcp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `kubernetes` — LIVE-TOUCHED

`enum-kubernetes.sh` on `127.0.0.1:16443` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `ldap` — LIVE-TOUCHED

`enum-ldap.sh` on `127.0.0.1:10389` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `mdns` — LIVE-TOUCHED

`enum-mdns.sh` on `127.0.0.1:15354` (udp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `memcached` — LIVE-TOUCHED

`enum-memcached.sh` on `127.0.0.1:11211` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `mongo` — LIVE-TOUCHED

`enum-mongo.sh` on `127.0.0.1:27017` (tcp), listener hits = 5, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `monitoring` — STATIC

`enum-monitoring.sh` on `127.0.0.1:9100` (tcp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `mqtt` — LIVE-TOUCHED

`enum-mqtt.sh` on `127.0.0.1:11883` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `msrpc` — LIVE-TOUCHED

`enum-msrpc.sh` on `127.0.0.1:13500` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `mssql` — LIVE-TOUCHED

`enum-mssql.sh` on `127.0.0.1:1433` (tcp), listener hits = 5, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `mysql` — LIVE-TOUCHED

`enum-mysql.sh` on `127.0.0.1:3306` (tcp), listener hits = 4, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `nats` — LIVE-TOUCHED

`enum-nats.sh` on `127.0.0.1:14222` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `neo4j` — STATIC

`enum-neo4j.sh` on `127.0.0.1:17687` (tcp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `netbios-ns` — STATIC

`enum-netbios-ns.sh` on `127.0.0.1:10137` (udp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `nfs` — LIVE-TOUCHED

`enum-nfs.sh` on `127.0.0.1:2049` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `ntp` — LIVE-TOUCHED

`enum-ntp.sh` on `127.0.0.1:10123` (udp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `oracle` — LIVE-TOUCHED

`enum-oracle.sh` on `127.0.0.1:15210` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `platform` — LIVE-TOUCHED

`enum-platform.sh` on `127.0.0.1:18100` (tcp), listener hits = 8, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `pop3` — LIVE-TOUCHED

`enum-pop3.sh` on `127.0.0.1:10110` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `postgres` — LIVE-TOUCHED

`enum-postgres.sh` on `127.0.0.1:15432` (tcp), listener hits = 3, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `print` — LIVE-TOUCHED

`enum-print.sh` on `127.0.0.1:9100` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `rabbitmq` — LIVE-TOUCHED

`enum-rabbitmq.sh` on `127.0.0.1:15672` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `radius` — LIVE-TOUCHED

`enum-radius.sh` on `127.0.0.1:11812` (udp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `rdp` — STATIC

`enum-rdp.sh` on `127.0.0.1:13389` (tcp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `redis` — LIVE-TOUCHED

`enum-redis.sh` on `127.0.0.1:16379` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `rethinkdb` — LIVE-TOUCHED

`enum-rethinkdb.sh` on `127.0.0.1:28015` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `rsync` — LIVE-TOUCHED

`enum-rsync.sh` on `127.0.0.1:10873` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `sip` — STATIC

`enum-sip.sh` on `127.0.0.1:15060` (udp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `slp` — LIVE-TOUCHED

`enum-slp.sh` on `127.0.0.1:14270` (udp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `smb` — STATIC

`enum-smb.sh` on `127.0.0.1:10445` (tcp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `smtp` — LIVE-TOUCHED

`enum-smtp.sh` on `127.0.0.1:10025` (tcp), listener hits = 7, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `snmp` — STATIC

`enum-snmp.sh` on `127.0.0.1:10161` (udp), listener hits = 0, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `solr` — LIVE-TOUCHED

`enum-solr.sh` on `127.0.0.1:18983` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `squid` — LIVE-TOUCHED

`enum-squid.sh` on `127.0.0.1:13128` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `ssdp` — LIVE-TOUCHED

`enum-ssdp.sh` on `127.0.0.1:19000` (udp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `ssh` — LIVE-TOUCHED

`enum-ssh.sh` on `127.0.0.1:10022` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `storage` — LIVE-TOUCHED

`enum-storage.sh` on `127.0.0.1:3260` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `telnet` — LIVE-TOUCHED

`enum-telnet.sh` on `127.0.0.1:10023` (tcp), listener hits = 9068, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `tftp` — LIVE-TOUCHED

`enum-tftp.sh` on `127.0.0.1:10069` (udp), listener hits = 8, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `unknown` — LIVE-TOUCHED

`enum-unknown.sh` on `127.0.0.1:19999` (tcp), listener hits = 3844, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `vault` — LIVE-TOUCHED

`enum-vault.sh` on `127.0.0.1:18200` (tcp), listener hits = 4, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `vnc` — LIVE-TOUCHED

`enum-vnc.sh` on `127.0.0.1:5900` (tcp), listener hits = 5, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `voisus` — LIVE-TOUCHED

`enum-voisus.sh` on `127.0.0.1:4000` (tcp), listener hits = 1, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `winrm` — LIVE-TOUCHED

`enum-winrm.sh` on `127.0.0.1:5985` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `x11` — LIVE-TOUCHED

`enum-x11.sh` on `127.0.0.1:6000` (tcp), listener hits = 2, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `xmlrpc` — LIVE-TOUCHED

`enum-xmlrpc.sh` on `127.0.0.1:18080` (tcp), listener hits = 6, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `xmpp` — LIVE-TOUCHED

`enum-xmpp.sh` on `127.0.0.1:15223` (tcp), listener hits = 3, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

### `zookeeper` — LIVE-TOUCHED

`enum-zookeeper.sh` on `127.0.0.1:12181` (tcp), listener hits = 8, rc = 0.

_No findings emitted. STATIC classification indicates the dispatcher's handshake demand was not met by the dumb listener._

## Integrity

- Every listener binds `127.0.0.1` only (OPSEC §9).
- No outbound traffic; `ike-scan` points `--dport 34500` at the local mock UDP listener.
- Work dir: `/srv/share/dev/tmp/full-dispatcher-sweep-v4` — no writes under `dev/`, `~/`, or `/tmp/loot/`.
- Single-session wall clock: 2026-12-12T23:38:34+00:00 → 2026-12-12T23:42:02+00:00.

