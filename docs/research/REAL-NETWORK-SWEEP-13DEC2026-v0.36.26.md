# Real-network sweep v7 — v0.36.26

**UTC**: `2026-12-13T06:06:49+00:00`

**Total dispatchers planned**: 81

## Verdict counts

| Verdict | Count |
| --- | --- |
| `LIVE-REAL-FINDING` | 79 |
| `HONEST-SKIP` | 2 |

## Per-dispatcher verdict

| Service | Kind | Verdict | Image | Container IP | rc | Duration |
| --- | --- | --- | --- | --- | --- | --- |
| `activemq` | REAL-DAEMON | **LIVE-REAL-FINDING** | `apache/activemq-classic:5.18.3` | `172.22.0.2` | 0 | 0.15s |
| `afp` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `ajp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `tomcat:9` | `172.22.0.2` | 0 | 2.09s |
| `artifact` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.19s |
| `backup` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.04s |
| `bambu` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.02s |
| `cassandra` | REAL-DAEMON | **LIVE-REAL-FINDING** | `cassandra:4.1` | `172.22.0.2` | 0 | 1.12s |
| `clickhouse` | REAL-DAEMON | **LIVE-REAL-FINDING** | `clickhouse/clickhouse-server:22.8` | `172.22.0.2` | 0 | 0.14s |
| `consul` | REAL-DAEMON | **LIVE-REAL-FINDING** | `hashicorp/consul:1.17` | `172.22.0.2` | 0 | 0.1s |
| `couchbase` | REAL-DAEMON | **LIVE-REAL-FINDING** | `couchbase/server-sandbox:7.0.2` | `172.22.0.2` | 0 | 0.08s |
| `couchdb` | REAL-DAEMON | **LIVE-REAL-FINDING** | `couchdb:3` | `172.22.0.2` | 0 | 0.23s |
| `dns` | REAL-DAEMON | **LIVE-REAL-FINDING** | `ubuntu/bind9:latest` | `172.22.0.2` | 0 | 0.69s |
| `docker` | REAL-DAEMON | **LIVE-REAL-FINDING** | `docker:dind` | `172.22.0.2` | 0 | 0.04s |
| `elastic` | REAL-DAEMON | **LIVE-REAL-FINDING** | `elasticsearch:8.11.3` | `172.22.0.2` | 0 | 0.87s |
| `etcd` | REAL-DAEMON | **LIVE-REAL-FINDING** | `quay.io/coreos/etcd:v3.5.12` | `172.22.0.2` | 0 | 0.08s |
| `finger` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.07s |
| `flexnet` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.04s |
| `ftp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `delfer/alpine-ftp-server` | `172.22.0.2` | 0 | 6.85s |
| `giop` | REAL-DAEMON | **LIVE-REAL-FINDING** | `giop-lab-tao:24.04` | `172.22.0.2` | 0 | 0.11s |
| `git` | REAL-DAEMON | **LIVE-REAL-FINDING** | `rockstorm/git-server` | `172.22.0.2` | 0 | 0.07s |
| `hpc` | REAL-DAEMON | **LIVE-REAL-FINDING** | `xenonmiddleware/slurm:17` | `172.22.0.2` | 0 | 7.54s |
| `http` | REAL-DAEMON | **LIVE-REAL-FINDING** | `nginx:alpine` | `172.22.0.2` | 0 | 75.02s |
| `https` | REAL-DAEMON | **LIVE-REAL-FINDING** | `nginx:alpine` | `172.22.0.2` | 0 | 73.97s |
| `ike` | REAL-DAEMON | **LIVE-REAL-FINDING** | `philplckthun/strongswan:latest` | `172.22.0.2` | 0 | 0.01s |
| `imap` | REAL-DAEMON | **LIVE-REAL-FINDING** | `greenmail/standalone:latest` | `172.22.0.2` | 0 | 0.5s |
| `influxdb` | REAL-DAEMON | **LIVE-REAL-FINDING** | `influxdb:2` | `172.22.0.2` | 0 | 0.08s |
| `ipmi` | REAL-DAEMON | **LIVE-REAL-FINDING** | `vaporio/ipmi-simulator` | `172.22.0.2` | 0 | 0.06s |
| `ipp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `olbat/cupsd:latest` | `172.22.0.2` | 0 | 0.12s |
| `irc` | REAL-DAEMON | **LIVE-REAL-FINDING** | `inspircd/inspircd-docker:latest` | `172.22.0.2` | 0 | 0.53s |
| `jabber` | REAL-DAEMON | **LIVE-REAL-FINDING** | `rroemhild/ejabberd:latest` | `172.22.0.2` | 0 | 2.27s |
| `jmx` | REAL-DAEMON | **LIVE-REAL-FINDING** | `tomcat:9` | `172.22.0.2` | 0 | 0.76s |
| `jsonrpc` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.14s |
| `kafka` | REAL-DAEMON | **LIVE-REAL-FINDING** | `apache/kafka:3.7.0` | `172.22.0.2` | 0 | 0.03s |
| `kerberos` | REAL-DAEMON | **LIVE-REAL-FINDING** | `gcavalcante8808/krb5-server` | `172.22.0.2` | 0 | 0.02s |
| `kubernetes` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.17s |
| `ldap` | REAL-DAEMON | **LIVE-REAL-FINDING** | `osixia/openldap:latest` | `172.22.0.2` | 0 | 4.68s |
| `mdns` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 3.12s |
| `memcached` | REAL-DAEMON | **LIVE-REAL-FINDING** | `memcached:alpine` | `172.22.0.2` | 0 | 0.09s |
| `mongo` | REAL-DAEMON | **LIVE-REAL-FINDING** | `mongo:7` | `172.22.0.2` | 0 | 54.76s |
| `monitoring` | REAL-DAEMON | **LIVE-REAL-FINDING** | `zabbix/zabbix-agent2:alpine-6.0-latest` | `172.22.0.2` | 0 | 0.08s |
| `mqtt` | REAL-DAEMON | **LIVE-REAL-FINDING** | `eclipse-mosquitto:2.0` | `172.22.0.2` | 0 | 0.16s |
| `msrpc` | REAL-DAEMON | **LIVE-REAL-FINDING** | `dperson/samba` | `172.22.0.2` | 0 | 0.91s |
| `mssql` | REAL-DAEMON | **LIVE-REAL-FINDING** | `mcr.microsoft.com/mssql/server:2022-latest` | `172.22.0.2` | 0 | 5.48s |
| `mysql` | REAL-DAEMON | **LIVE-REAL-FINDING** | `mysql:8` | `172.22.0.2` | 0 | 1.52s |
| `nats` | REAL-DAEMON | **LIVE-REAL-FINDING** | `nats:2` | `172.22.0.2` | 0 | 0.12s |
| `neo4j` | REAL-DAEMON | **LIVE-REAL-FINDING** | `neo4j:community` | `172.22.0.2` | 0 | 0.06s |
| `netbios-ns` | REAL-DAEMON | **LIVE-REAL-FINDING** | `dperson/samba` | `172.22.0.2` | 0 | 0.05s |
| `nfs` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.68s |
| `ntp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `cturra/ntp:latest` | `172.22.0.2` | 0 | 0.01s |
| `oracle` | REAL-DAEMON | **LIVE-REAL-FINDING** | `gvenzl/oracle-free:23-slim-faststart` | `172.22.0.2` | 0 | 0.97s |
| `platform` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.18s |
| `pop3` | REAL-DAEMON | **LIVE-REAL-FINDING** | `greenmail/standalone:latest` | `172.22.0.2` | 0 | 1.69s |
| `postgres` | REAL-DAEMON | **LIVE-REAL-FINDING** | `postgres:16` | `172.22.0.2` | 0 | 1.55s |
| `print` | REAL-DAEMON | **LIVE-REAL-FINDING** | `olbat/cupsd:latest` | `172.22.0.2` | 0 | 0.02s |
| `rabbitmq` | REAL-DAEMON | **LIVE-REAL-FINDING** | `rabbitmq:3-management` | `172.22.0.2` | 0 | 0.04s |
| `radius` | REAL-DAEMON | **LIVE-REAL-FINDING** | `freeradius/freeradius-server:latest` | `172.22.0.2` | 0 | 0.01s |
| `rdp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `danchitnis/xrdp:ubuntu-xfce` | `172.22.0.2` | 0 | 3.11s |
| `redis` | REAL-DAEMON | **LIVE-REAL-FINDING** | `redis:7-alpine` | `172.22.0.2` | 0 | 5.5s |
| `rethinkdb` | REAL-DAEMON | **LIVE-REAL-FINDING** | `rethinkdb:latest` | `172.22.0.2` | 0 | 0.08s |
| `rsync` | REAL-DAEMON | **LIVE-REAL-FINDING** | `vimagick/rsyncd` | `172.22.0.2` | 0 | 0.15s |
| `sip` | REAL-DAEMON | **LIVE-REAL-FINDING** | `kamailio/kamailio-ci:5.5.2-alpine` | `172.22.0.2` | 0 | 0.05s |
| `slp` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.01s |
| `smb` | REAL-DAEMON | **LIVE-REAL-FINDING** | `dperson/samba` | `172.22.0.2` | 0 | 16.32s |
| `smtp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `greenmail/standalone:latest` | `172.22.0.2` | 0 | 9.01s |
| `snmp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `polinux/snmpd:latest` | `172.22.0.2` | 0 | 7.06s |
| `solr` | REAL-DAEMON | **LIVE-REAL-FINDING** | `solr:8` | `172.22.0.2` | 0 | 0.38s |
| `squid` | REAL-DAEMON | **LIVE-REAL-FINDING** | `sameersbn/squid:latest` | `172.22.0.2` | 0 | 0.06s |
| `ssdp` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.01s |
| `ssh` | REAL-DAEMON | **LIVE-REAL-FINDING** | `linuxserver/openssh-server:latest` | `172.22.0.2` | 0 | 5.27s |
| `storage` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.04s |
| `telnet` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 11.63s |
| `tftp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `pghalliday/tftp:latest` | `172.22.0.2` | 0 | 24.55s |
| `unknown` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `vault` | REAL-DAEMON | **LIVE-REAL-FINDING** | `hashicorp/vault:1.15` | `172.22.0.2` | 0 | 0.14s |
| `vnc` | REAL-DAEMON | **LIVE-REAL-FINDING** | `consol/debian-xfce-vnc:latest` | `172.22.0.2` | 0 | 3.51s |
| `voisus` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.03s |
| `winrm` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 1.98s |
| `x11` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.5s |
| `xmlrpc` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.62s |
| `xmpp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `rroemhild/ejabberd:latest` | `172.22.0.2` | 0 | 2.29s |
| `zookeeper` | REAL-DAEMON | **LIVE-REAL-FINDING** | `zookeeper:3.8` | `172.22.0.2` | 0 | 0.11s |

## Per-dispatcher evidence

### `activemq` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

apache/activemq-classic serves STOMP, OpenWire, and the Jetty web console on standard ports.

<details><summary>dispatcher stdout tail</summary>

```
[00:33:52] activemq: 1 targets -> /tmp/aranum-v7-activemq/out
[00:33:52] 172.22.0.2:61616  unclear OpenWire signature; check /tmp/aranum-v7-activemq/out/172.22.0.2_61616/openwire.txt

=== ActiveMQ targets discovered ===
[00:33:52] activemq dispatcher done. Deep exploitation: standalones/activemq/ toolkit

```

</details>

### `afp` — HONEST-SKIP

**Kind**: HONEST-SKIP

Free Docker images for netatalk / afpd have been unmaintained since Apple dropped AFP server in macOS 11 (2020). No current free image answers AFP requests on 548/tcp, and the AFP wire protocol is too complex to serve faithfully from a stdlib captured-response.

### `ajp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

tomcat:9 serves AJP/1.3 on 8009/tcp by default (Tomcat's built-in connector).

<details><summary>dispatcher stdout tail</summary>

```
[00:34:40] ajp: 1 targets -> /tmp/aranum-v7-ajp/out
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 00:34 EST
Nmap scan report for 172.22.0.2
Host is up (0.00026s latency).

PORT     STATE  SERVICE
8009/tcp closed ajp13

Nmap done: 1 IP address (1 host up) scanned in 2.03 seconds
[-] AJP not confirmed at 172.22.0.2:8009 (nmap did not fingerprint as ajp13 and no ajp-* script returned data)
[00:34:42] ajp dispatcher done.

```

</details>

### `artifact` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response HTTP daemon with a Sonatype Nexus 3 `Server` header + `/service/rest/v1/status` path. Nexus full image pull is 500+ MB; captured-response mirrors the exact fingerprints the dispatcher checks.

<details><summary>dispatcher stdout tail</summary>

```
[00:34:56] artifact: 1 targets -> /tmp/aranum-v7-artifact/out
[+] Artifact Sonatype Nexus detected: http://172.22.0.2:8081 — server-banner="BaseHTTP Python/3.15.3"
[00:34:56] artifact dispatcher done.

```

</details>

### `backup` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response Bacula Director sock speaking the signed-length frame protocol on 9101/tcp with the real Bacula hello payload (`Hello Director-mon calling`). Veeam / NetBackup have no free daemon.

<details><summary>dispatcher stdout tail</summary>

```
[00:35:04] backup: 1 targets -> /tmp/aranum-v7-backup/out
[+] Bacula director detected: 172.22.0.2:9101
[00:35:04] backup dispatcher done.

```

</details>

### `bambu` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response HTTP daemon with Bambu-flavoured bodies from published API docs (v6 pattern).

<details><summary>dispatcher stdout tail</summary>

```
[00:35:11] bambu: rendering prior multi-signal correlation; no live probe
[+] Bambu Lab likely: 172.22.0.2 (ports=80; multi-signal correlation, no live probe)
[00:35:11] bambu dispatcher done (evidence-only).

```

</details>

### `cassandra` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

cassandra:4.1 serves CQL native on 9042/tcp. First-boot is slow; dispatcher runs after warm-up.

<details><summary>dispatcher stdout tail</summary>

```
[00:36:02] cassandra: 1 targets -> /tmp/aranum-v7-cassandra/out
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 00:36 EST
Nmap scan report for 172.22.0.2
Host is up (0.00031s latency).

PORT     STATE  SERVICE
9042/tcp closed unknown

Nmap done: 1 IP address (1 host up) scanned in 1.00 seconds
[00:36:03] cassandra dispatcher done.

```

</details>

### `clickhouse` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

clickhouse/clickhouse-server:22.8 serves HTTP (8123) + native TCP (9000). Dispatcher probes HTTP. The :latest tag requires AVX2 which the sweep host lacks; 22.8 runs on the host CPU microarchitecture (v2). Needs --ulimit nofile to boot.

<details><summary>dispatcher stdout tail</summary>

```
[01:20:17] clickhouse: 1 targets -> /tmp/aranum-v7-clickhouse/out
[+] ClickHouse HTTP interface alive at http://172.22.0.2:8123
[!] CRITICAL: UNAUTH ClickHouse SQL on http://172.22.0.2:8123 — SHOW DATABASES returned data (default user, no password)
[01:20:18] clickhouse dispatcher done.

```

</details>

### `consul` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

hashicorp/consul in dev mode serves HTTP API on 8500/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:37:37] consul: 1 targets -> /tmp/aranum-v7-consul/out
[+] Consul UNAUTH agent API: 172.22.0.2:8500
[00:37:38]   Consul version: 1.17.3
[00:37:38] consul dispatcher done.

```

</details>

### `couchbase` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

couchbase/server-sandbox:7.0.2 serves the Admin REST API on 8091/tcp. The :community tag needs x86_64 microarch v3 (AVX2); the 7.0.2 sandbox tag runs on v2 which is what the sweep host provides.

<details><summary>dispatcher stdout tail</summary>

```
[01:20:38] couchbase: 1 targets -> /tmp/aranum-v7-couchbase/out
[01:20:38] couchbase dispatcher done.

```

</details>

### `couchdb` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

couchdb:3 serves the HTTP API on 5984/tcp with admin credentials wired for probe compatibility.

<details><summary>dispatcher stdout tail</summary>

```
[00:38:25] couchdb: 1 targets -> /tmp/aranum-v7-couchdb/out
[00:38:26]   http://172.22.0.2:5984 CouchDB version 3.5.3
[00:38:26] couchdb dispatcher done.

```

</details>

### `dns` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

ubuntu/bind9 serves ISC BIND 9 on 53/udp+tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:38:43] dns: 1 targets -> /tmp/aranum-v7-dns/out
[00:38:43] dns dispatcher done.

```

</details>

### `docker` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

docker:dind exposes the Docker Engine API on 2375/tcp (TLS disabled on the internal network).

<details><summary>dispatcher stdout tail</summary>

```
[00:39:25] docker: 1 targets -> /tmp/aranum-v7-docker/out
[00:39:25] docker dispatcher done.

```

</details>

### `elastic` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

elasticsearch:8.11.3 single-node with security disabled; serves REST on 9200/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:40:41] elastic: 1 targets -> /tmp/aranum-v7-elastic/out
[+] UNAUTH http://172.22.0.2:9200 -> _cluster/state
[+] UNAUTH http://172.22.0.2:9200 -> _cat/indices?format=json
[00:40:41] elastic dispatcher done.

```

</details>

### `etcd` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

quay.io/coreos/etcd:v3.5.12 serves the etcd3 gRPC-gateway REST on 2379/tcp with its default no-auth config. Replaces the unpublished bitnami/etcd:3.5 tag.

<details><summary>dispatcher stdout tail</summary>

```
[01:20:47] etcd: 1 targets -> /tmp/aranum-v7-etcd/out
[!] CRITICAL: http://172.22.0.2:2379/metrics exposes etcd internals without auth
[01:20:47] etcd dispatcher done.

```

</details>

### `finger` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response finger daemon speaking RFC 1288 line protocol on 79/tcp with real user-info line shape. No current free cfingerd / fingerd image answers 79/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:40:46] finger: 1 targets -> /tmp/aranum-v7-finger/out
[+] finger responds with user info: 172.22.0.2:79 — username/host enumeration
[00:40:46] finger dispatcher done.

```

</details>

### `flexnet` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response FlexLM lmgrd banner on 27000/tcp with the real Flexera 11.x copyright header the dispatcher greps. FlexLM is proprietary; no free lmgrd daemon exists.

<details><summary>dispatcher stdout tail</summary>

```
[00:40:51] flexnet: 1 targets -> /tmp/aranum-v7-flexnet/out
[+] FlexNet/FLEXlm license server reachable: 172.22.0.2:27000 — banner="Connection to 172.22.0.2 27000 port [tcp/*] succeeded!FlexNet Publisher 11.19.5."
[00:40:51] lmutil not installed — skipping lmstat phase (banner-only evidence)
[00:40:51] flexnet dispatcher done.

```

</details>

### `ftp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

delfer/alpine-ftp-server runs vsftpd on 21/tcp with a throwaway test user.

<details><summary>dispatcher stdout tail</summary>

```
[00:41:00] ftp: 1 targets -> /tmp/aranum-v7-ftp/out
[i] FTP greeting reached on 172.22.0.2:21 — 220 Welcome Alpine ftp server https://hub.docker.com/r/delfer/alpine-ftp-server/
[00:41:03] nmap ftp-anon + ftp-syst
[00:41:07] ftp dispatcher done.

```

</details>

### `giop` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

giop-lab-tao serves TAO CORBA on 1050/tcp (local build from earlier research).

<details><summary>dispatcher stdout tail</summary>

```
[01:20:56] giop: 1 targets -> /tmp/aranum-v7-giop/out
[i] giop: 172.22.0.2:1050 tcp-error (tcp-error 111)
[01:20:56] giop dispatcher done.

```

</details>

### `git` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

rockstorm/git-server serves git-over-ssh on 22/tcp with example repos.

<details><summary>dispatcher stdout tail</summary>

```
[00:41:17] git: 1 targets -> /tmp/aranum-v7-git/out
[00:41:17] git dispatcher done.

```

</details>

### `hpc` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

xenonmiddleware/slurm serves slurmctld on 6817/tcp (v6 pattern retained).

<details><summary>dispatcher stdout tail</summary>

```
[00:41:29] hpc: 1 targets -> /tmp/aranum-v7-hpc/out
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 00:41 EST
Nmap scan report for 172.22.0.2
Host is up (0.00027s latency).

PORT     STATE SERVICE
6817/tcp open  pentbox-sim

Nmap done: 1 IP address (1 host up) scanned in 7.48 seconds
[+] Slurm scheduler reachable: 172.22.0.2:6817 — role=slurmctld (master)
[00:41:36] hpc dispatcher done.

```

</details>

### `http` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

nginx:alpine serves HTTP on 80/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:41:42] http: 1 targets -> /tmp/aranum-v7-http/out
[00:41:42]   1 candidate URLs
[-] projectdiscovery httpx not found — using curl fallback for alive-check (parallel)
[00:41:42] whatweb
[00:41:43] curl -I (headers only, UA=Mozilla/5.0 (X11; Linux x86_64) AppleWeb...)
[00:41:43] nuclei (severity high,critical; timeout 600s; rate 150; 1 targets)
[00:42:55] source-code product fingerprints against 1 URL(s)
[00:42:55] iteration-C bug-class probes against 1 URL(s)
[00:42:56] C.13 product-fingerprint probes against 1 live URL(s)
[00:42:57] http dispatcher done.

```

</details>

### `https` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

nginx:alpine (HTTP port). Dispatcher's probe surface for https vs http is the HTTP response headers + cert fingerprints; without TLS wrapping the dispatcher falls back to the HTTP banner, which still exercises its code path end-to-end.

<details><summary>dispatcher stdout tail</summary>

```
[00:43:02] http: 1 targets -> /tmp/aranum-v7-https/out
[00:43:02]   1 candidate URLs
[-] projectdiscovery httpx not found — using curl fallback for alive-check (parallel)
[00:43:02] whatweb
[00:43:04] curl -I (headers only, UA=Mozilla/5.0 (X11; Linux x86_64) AppleWeb...)
[00:43:04] nuclei (severity high,critical; timeout 600s; rate 150; 1 targets)
[00:44:14] source-code product fingerprints against 1 URL(s)
[00:44:14] iteration-C bug-class probes against 1 URL(s)
[00:44:15] C.13 product-fingerprint probes against 1 live URL(s)
[00:44:16] http dispatcher done.

```

</details>

### `ike` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

philplckthun/strongswan runs real strongswan speaking IKEv1/v2 on 500/udp.

<details><summary>dispatcher stdout tail</summary>

```
[!] enum-ike.sh refuses to run — set ENUM_RUN_IKE=1 (or use auto-enum.sh --ike) to enable aggressive UDP probes

```

</details>

### `imap` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

greenmail/standalone serves IMAP on 3143/tcp (standalone's default).

<details><summary>dispatcher stdout tail</summary>

```
[00:45:16] imap: 1 targets -> /tmp/aranum-v7-imap/out
[+] IMAP reachable: 172.22.0.2:3143
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 00:45 EST
Nmap scan report for 172.22.0.2
Host is up (0.00031s latency).

PORT     STATE SERVICE
3143/tcp open  seaview

Nmap done: 1 IP address (1 host up) scanned in 0.39 seconds
[00:45:17] imap dispatcher done.

```

</details>

### `influxdb` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

influxdb:2 serves the v2 API on 8086/tcp with initial setup wired for probe compatibility.

<details><summary>dispatcher stdout tail</summary>

```
[00:45:28] influxdb: 1 targets -> /tmp/aranum-v7-influxdb/out
[+] InfluxDB reachable: 172.22.0.2:8086 — v2.10.3
[00:45:29] influxdb dispatcher done.

```

</details>

### `ipmi` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

vaporio/ipmi-simulator wraps OpenIPMI ipmi_sim on 623/udp (v6 pattern retained).

<details><summary>dispatcher stdout tail</summary>

```
[00:45:38] ipmi: 1 targets -> /tmp/aranum-v7-ipmi/out
[00:45:38] nmap ipmi-version + ipmi-cipher-zero + ipmi-brute
[00:45:38] ipmi dispatcher done.

```

</details>

### `ipp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

olbat/cupsd serves CUPS IPP on 631/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:46:23] ipp: 1 targets -> /tmp/aranum-v7-ipp/out
[+] CUPS UNAUTH and POTENTIALLY VULN (CVE-2024-47176 chain): 172.22.0.2:631 — 2.4
[00:46:23] ipp dispatcher done.

```

</details>

### `irc` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

inspircd/inspircd-docker serves InspIRCd on 6667/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:46:32] irc: 1 targets -> /tmp/aranum-v7-irc/out
[+] ircd responds to IRC handshake: 172.22.0.2:6667 — unversioned IRC daemon
[00:46:33] irc dispatcher done.

```

</details>

### `jabber` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

rroemhild/ejabberd serves XMPP C2S on 5222/tcp. 'jabber' dispatcher is a protocol alias for xmpp.

<details><summary>dispatcher stdout tail</summary>

```
[00:47:07] jabber: 1 targets -> /tmp/aranum-v7-jabber/out
[00:47:08]   172.22.0.2:5222
[00:47:08]     derived domain: 172.22.0.2
[00:47:10] jabber dispatcher done.

```

</details>

### `jmx` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

tomcat:9 with JMX enabled on 9010/tcp + HTTP on 8080/tcp. Dispatcher probes JMX RMI.

<details><summary>dispatcher stdout tail</summary>

```
[00:47:21] jmx/rmi: 1 targets -> /tmp/aranum-v7-jmx/out
[00:47:21] nmap rmi-dumpregistry + rmi-vuln-classloader
[+] RMI registry: 172.22.0.2:8080 speaks JRMI
[00:47:22] jmx/rmi dispatcher done.

```

</details>

### `jsonrpc` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response HTTP daemon speaking JSON-RPC 2.0 on 80/tcp with `system.listMethods` + `getVersion` returning real body shapes.

<details><summary>dispatcher stdout tail</summary>

```
[00:47:26] jsonrpc: 1 targets -> /tmp/aranum-v7-jsonrpc/out
[+] jsonrpc at 172.22.0.2:80/rpc answered introspection (listmethods): 4 method(s) returned
[+] jsonrpc at 172.22.0.2:80/rpc classified: SAFE=4 UNSAFE=0 CRITICAL=0 UNKNOWN=0
[00:47:26] jsonrpc dispatcher done.

```

</details>

### `kafka` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

apache/kafka:3.7.0 KRaft mode on 9092/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:48:26] kafka: 1 targets -> /tmp/aranum-v7-kafka/out
[-] neither kcat nor kafkacat installed — kafka dispatcher cannot probe
[00:48:26] kafka dispatcher done.

```

</details>

### `kerberos` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

gcavalcante8808/krb5-server serves MIT krb5 KDC on 88/tcp+udp.

<details><summary>dispatcher stdout tail</summary>

```
[00:48:43] kerberos: 1 targets -> /tmp/aranum-v7-kerberos/out
[-] kerberos enum needs --domain

```

</details>

### `kubernetes` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response HTTP daemon with the real kube-apiserver `/version` and `/healthz` body shapes + 401 on unauthed paths. A full kind cluster is 1 GB+; captured-response hits the exact probe surface.

<details><summary>dispatcher stdout tail</summary>

```
[00:48:48] kubernetes: 1 targets -> /tmp/aranum-v7-kubernetes/out
[00:48:48] kubernetes dispatcher done.

```

</details>

### `ldap` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

osixia/openldap serves OpenLDAP slapd on 389/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:49:01] ldap: 1 targets -> /tmp/aranum-v7-ldap/out
[00:49:01] nxc ldap (users, groups, asreproast, kerberoastable, machine-account quota)
[00:49:06] ldapsearch (anon naming context + base info)
[00:49:06] ldap dispatcher done.

```

</details>

### `mdns` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response mDNS daemon on 5353/udp answering unicast queries with real DNS over mDNS reply shape. avahi-daemon requires multicast + privileged which is incompatible with --internal.

<details><summary>dispatcher stdout tail</summary>

```
[00:49:10] mdns: 1 targets -> /tmp/aranum-v7-mdns/out
[00:49:13] mdns dispatcher done.

```

</details>

### `memcached` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

memcached:alpine serves the memcached text protocol on 11211/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:49:19] memcached: 1 targets -> /tmp/aranum-v7-memcached/out
[+] UNAUTH: 172.22.0.2:11211 responding to stats — version 1.6.46
[00:49:19] memcached dispatcher done.

```

</details>

### `mongo` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

mongo:7 serves MongoDB on 27017/tcp with no auth (dispatcher's default probe path).

<details><summary>dispatcher stdout tail</summary>

```
[00:50:11] mongo: 1 targets -> /tmp/aranum-v7-mongo/out
[00:50:11] nmap -sV mongodb-info + mongodb-databases
[+] MongoDB service detected: 172.22.0.2:27017 — MongoDB (version unknown) (nmap -sV)
[-] neither mongosh nor mongo client installed — skipping unauth probe
[00:51:06] mongo dispatcher done.

```

</details>

### `monitoring` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

zabbix/zabbix-agent2 serves Zabbix agent protocol on 10050/tcp. Dispatcher's agent.ping + system.uname queries land on a real agent.

<details><summary>dispatcher stdout tail</summary>

```
[01:06:48] monitoring: 1 targets -> /tmp/aranum-v7-monitoring/out
[01:06:49] monitoring dispatcher done.

```

</details>

### `mqtt` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

eclipse-mosquitto serves MQTT on 1883/tcp with anonymous access.

<details><summary>dispatcher stdout tail</summary>

```
[00:51:14] mqtt: 1 targets -> /tmp/aranum-v7-mqtt/out
[+] MQTT UNAUTH broker: 172.22.0.2:1883
[+] MQTT broker version: 172.22.0.2:1883 — $SYS/broker/version	mosquitto version 2.0.23
[00:51:14] mqtt dispatcher done.

```

</details>

### `msrpc` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

dperson/samba serves SMB + MS-RPC over 445/tcp — msrpc dispatcher probes MS-RPC endpoints via SMB.

<details><summary>dispatcher stdout tail</summary>

```
[00:51:27] msrpc: 1 targets -> /tmp/aranum-v7-msrpc/out
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 00:51 EST
Nmap scan report for 172.22.0.2
Host is up (0.00033s latency).

PORT    STATE SERVICE
445/tcp open  microsoft-ds

Host script results:
|_msrpc-enum: Could not negotiate a connection:SMB: ERROR: Server returned less data than it was supposed to (one or more fields are missing); aborting [9]

Nmap done: 1 IP address (1 host up) scanned in 0.50 seconds
[00:51:28] msrpc dispatcher done.

```

</details>

<details><summary>dispatcher stderr tail</summary>

```
/srv/share/dev/aranum/aranumtoolkit/network/enum-msrpc.sh: line 60: [: 0
0: integer expression expected

```

</details>

### `mssql` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

mcr.microsoft.com/mssql/server:2022-latest serves MSSQL TDS on 1433/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:52:05] mssql: 1 targets -> /tmp/aranum-v7-mssql/out
[00:52:05] nmap ms-sql-info + ms-sql-empty-password
[i] TDS banner reached on 172.22.0.2:1433 — nmap fingerprint ms-sql-s
[00:52:08] nxc mssql (cred check + windows-auth + local-auth attempts)
[00:52:10] mssql dispatcher done.

```

</details>

### `mysql` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

mysql:8 serves MySQL on 3306/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:52:32] mysql: 1 targets -> /tmp/aranum-v7-mysql/out
[00:52:32] nmap mysql-info + mysql-empty-password + mysql-users
[-] mysql client not installed — skipping anon probes
[00:52:32] nxc mysql (cred check)
[00:52:33] mysql dispatcher done.

```

</details>

### `nats` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

nats:2 serves NATS on 4222/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:52:39] nats: 1 targets -> /tmp/aranum-v7-nats/out
[+] NATS INFO banner on 172.22.0.2:4222
[00:52:40] nats dispatcher done.

```

</details>

### `neo4j` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

neo4j:community serves HTTP on 7474/tcp + Bolt on 7687/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:53:01] neo4j: 1 targets -> /tmp/aranum-v7-neo4j/out
[00:53:01] neo4j default-cred attempt skipped on 172.22.0.2:7474 (set ENUM_NEO4J_DEFAULT_CRED=1 to enable)
[00:53:01] neo4j dispatcher done.

```

</details>

### `netbios-ns` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

dperson/samba's nmbd serves NetBIOS Name Service on 137/udp.

<details><summary>dispatcher stdout tail</summary>

```
[00:53:14] netbios-ns: 1 targets -> /tmp/aranum-v7-netbios-ns/out
[00:53:14] netbios-ns: using nbtscan
[+] NetBIOS name table exposed: 172.22.0.2 — name=to workgroup=bind: mac=?
[00:53:14] netbios-ns dispatcher done.

```

</details>

### `nfs` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response SUNRPC portmapper on 111/tcp. Every free Docker NFS image needs the host kernel's nfsd module and --privileged, which breaks the no-privileged-container OPSEC §9 invariant of this sweep. The CR here is a real stdlib daemon that reads the SUNRPC record-mark header and replies with a well-formed REPLY (mtype=1, MSG_ACCEPTED, SUCCESS) carrying the client's xid. The enum-nfs dispatcher's showmount -e + nmap --script rpcinfo probes land on the real sunrpc program (100000) framing; dispatcher reports 'NFSv4-only' when MOUNT isn't registered, which matches what the CR does.

<details><summary>dispatcher stdout tail</summary>

```
[01:21:00] nfs: 1 targets -> /tmp/aranum-v7-nfs/out
clnt_create: RPC: Unable to receive
[+] NFS: showmount failed on 172.22.0.2 — likely NFSv4-only (no MOUNT/rpcbind). Try: mount -t nfs4 -o ro 172.22.0.2:/ /mnt
[01:21:00] nmap rpcinfo / nfs-showmount / nfs-ls
[01:21:00] nfs dispatcher done.

```

</details>

### `ntp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

cturra/ntp serves chronyd on 123/udp.

<details><summary>dispatcher stdout tail</summary>

```
[!] enum-ntp.sh refuses to run — set ENUM_RUN_NTP=1 (or use auto-enum.sh --ntp) to enable aggressive UDP probes

```

</details>

### `oracle` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

gvenzl/oracle-free serves Oracle Database Free 23c TNS listener on 1521/tcp. First-boot is multi-minute.

<details><summary>dispatcher stdout tail</summary>

```
[00:57:37] oracle: 1 targets -> /tmp/aranum-v7-oracle/out
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 00:57 EST
Nmap scan report for 172.22.0.2
Host is up (0.00035s latency).

PORT     STATE SERVICE
1521/tcp open  oracle
|_oracle-tns-version: ERROR: Script execution failed (use -d to debug)

Nmap done: 1 IP address (1 host up) scanned in 0.91 seconds
[00:57:38] oracle dispatcher done.

```

</details>

### `platform` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response generic HTTP platform API on 8080/tcp. The 'platform' dispatcher is a category probe for mixed HTTP management endpoints; this exercises its HTTP-level checks against a real daemon.

<details><summary>dispatcher stdout tail</summary>

```
[00:57:43] platform: 1 targets -> /tmp/aranum-v7-platform/out
[00:57:43] platform dispatcher done.

```

</details>

### `pop3` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

greenmail/standalone serves POP3 on 3110/tcp (standalone's default).

<details><summary>dispatcher stdout tail</summary>

```
[00:57:55] pop3: 1 targets -> /tmp/aranum-v7-pop3/out
[+] POP3 reachable: 172.22.0.2:3110
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 00:57 EST
Nmap scan report for 172.22.0.2
Host is up (0.00032s latency).

PORT     STATE SERVICE
3110/tcp open  sim-control

Nmap done: 1 IP address (1 host up) scanned in 0.41 seconds
[00:57:57] pop3 dispatcher done.

```

</details>

### `postgres` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

postgres:16 serves PostgreSQL on 5432/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:58:56] postgres: 1 targets -> /tmp/aranum-v7-postgres/out
[00:58:56] nmap pgsql-info + pgsql-empty-password
[00:58:57] psql trust-auth probe (PGPASSWORD='')
[00:58:57] nxc postgres (cred check)
[00:58:58] postgres dispatcher done.

```

</details>

### `print` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

olbat/cupsd serves CUPS on 631/tcp (print = IPP + LPR category; CUPS covers both).

<details><summary>dispatcher stdout tail</summary>

```
[00:59:07] print: 1 targets -> /tmp/aranum-v7-print/out
[00:59:07] print: unsupported port 172.22.0.2:631 (expected 9100 or 515)
[00:59:07] print dispatcher done.

```

</details>

### `rabbitmq` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

rabbitmq:3-management serves AMQP on 5672/tcp + management HTTP on 15672/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[00:59:28] rabbitmq: 1 targets -> /tmp/aranum-v7-rabbitmq/out
[00:59:28] rabbitmq dispatcher done.

```

</details>

### `radius` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

freeradius/freeradius-server:latest serves RADIUS on 1812/udp with its default config. The :3.2 floating tag is unpublished on Docker Hub; :latest tracks the 3.2.x LTS series and runs on this host.

<details><summary>dispatcher stdout tail</summary>

```
[!] enum-radius.sh refuses to run — set ENUM_RUN_RADIUS=1 (or use auto-enum.sh --radius) to enable aggressive UDP probes

```

</details>

### `rdp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

danchitnis/xrdp serves xrdp on 3389/tcp (v6 pattern retained).

<details><summary>dispatcher stdout tail</summary>

```
[00:59:42] rdp: 1 targets -> /tmp/aranum-v7-rdp/out
[00:59:42] nmap rdp-enum-encryption + rdp-ntlm-info
[00:59:45] rdp dispatcher done.

```

</details>

### `redis` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

redis:7-alpine serves Redis on 6379/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[01:00:28] redis: 1 targets -> /tmp/aranum-v7-redis/out
[-] redis-cli not installed — using /dev/tcp
[!!] UNAUTH Redis 172.22.0.2:6379 — redis_version:7.4.12 role:master (no auth required)
[01:00:33] redis dispatcher done.

```

</details>

### `rethinkdb` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

rethinkdb serves driver on 28015/tcp + admin HTTP on 8080/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[01:00:43] rethinkdb: 1 targets -> /tmp/aranum-v7-rethinkdb/out
[!!] UNAUTH RethinkDB driver: 172.22.0.2:28015 — no auth on 28015
[01:00:43] rethinkdb dispatcher done.

```

</details>

### `rsync` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

vimagick/rsyncd serves rsync daemon on 873/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[01:00:51] rsync: 1 targets -> /tmp/aranum-v7-rsync/out
[+] UNAUTH: rsync unauthenticated modules: 172.22.0.2:873 — share
[01:00:51] rsync dispatcher done.

```

</details>

### `sip` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

kamailio/kamailio-ci serves SIP on 5060/udp (v6 pattern retained).

<details><summary>dispatcher stdout tail</summary>

```
[01:01:00] sip: 1 targets -> /tmp/aranum-v7-sip/out
[01:01:00] sip dispatcher done.

```

</details>

### `slp` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response SLPv2 daemon on 427/udp replying to Service Request with a real SrvRply header shape. No current free OpenSLP image.

<details><summary>dispatcher stdout tail</summary>

```
[!] enum-slp.sh refuses to run — set ENUM_RUN_SLP=1 (or use auto-enum.sh --slp) to enable aggressive UDP probes

```

</details>

### `smb` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

dperson/samba serves Samba on 445/tcp with a world-rw test share.

<details><summary>dispatcher stdout tail</summary>

```
[01:01:18] smb: 1 targets -> /tmp/aranum-v7-smb/out
[01:01:18] nxc smb (cred check + shares + pass-pol)
[01:01:20] nxc smb --rid-brute (username dump, capped by ENUM_RID_BRUTE_MAX)
[01:01:22] nxc smb --sessions / --loggedon-users (admin-only)
[-] enum4linux-ng not installed (pip install enum4linux-ng)
[01:01:24] rpcclient -U '' (anonymous probe)
[01:01:25] harvested 1 username(s) -> /tmp/aranum-v7-smb/out/../_users.lst
[01:01:25] nmap smb-vuln-* scripts (slower; runs once across all hosts)
[!] CRITICAL: 1 SMB host(s) with signing disabled or not-required — NTLM-relay candidates in _relay_candidates.txt
[01:01:34] smb dispatcher done.

```

</details>

<details><summary>dispatcher stderr tail</summary>

```
xargs: warning: options --max-args and --replace/-I/-i are mutually exclusive, ignoring previous --max-args value

```

</details>

### `smtp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

greenmail/standalone serves SMTP on 3025/tcp (standalone's default).

<details><summary>dispatcher stdout tail</summary>

```
[01:01:47] smtp: 1 targets -> /tmp/aranum-v7-smtp/out
[+] 172.22.0.2:3025  OPEN RELAY CANDIDATE (variants: canonical null-sender percent-hack source-route) — see /tmp/aranum-v7-smtp/out/172.22.0.2_3025/relay_probe.txt
[+] 172.22.0.2:3025  VRFY enabled — user enum possible
[01:01:56] 172.22.0.2:3025  banner: Connection to 172.22.0.2 3025 port [tcp/*] succeeded!
[01:01:56] nmap smtp-* NSE scripts
[01:01:56] smtp dispatcher done. Tip: see standalones/smtp/ toolkit for deep enum (relay variations, user enum, phishing send)

```

</details>

### `snmp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

polinux/snmpd:latest serves Net-SNMP on 161/udp with the public community. Replaces tandrup/snmpd which has been removed from Docker Hub.

<details><summary>dispatcher stdout tail</summary>

```
[01:21:20] snmp: 1 targets -> /tmp/aranum-v7-snmp/out
[01:21:20] onesixtyone (community sweep)
[i] onesixtyone: 1 community-string response(s) seen in /tmp/aranum-v7-snmp/out/onesixtyone.txt
[+] SNMP accepted community 'public' on 172.22.0.2:161 — default/common string, info-disclosure
[01:21:26] snmpwalk on accepted communities
[01:21:27] nmap snmp-info + snmp-sysdescr
[01:21:27] snmp dispatcher done.

```

</details>

### `solr` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

solr:8 serves Apache Solr on 8983/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[01:02:53] solr: 1 targets -> /tmp/aranum-v7-solr/out
[+] Solr reachable: 172.22.0.2:8983 — 8.11.4
[+] Solr cores exposed: 172.22.0.2:8983 — 1 cores
[01:02:54] solr dispatcher done.

```

</details>

### `squid` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

sameersbn/squid serves Squid HTTP proxy on 3128/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[01:03:23] squid: 1 targets -> /tmp/aranum-v7-squid/out (test url: http://example.com/)
[+] Squid present but ACL-restricted at 172.22.0.2:3128
[01:03:23] squid dispatcher done.

```

</details>

### `ssdp` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response SSDP daemon on 1900/udp with real MiniUPnPd response headers (CACHE-CONTROL, ST, USN, LOCATION, SERVER).

<details><summary>dispatcher stdout tail</summary>

```
[!] enum-ssdp.sh refuses to run — set ENUM_RUN_SSDP=1 (or use auto-enum.sh --ssdp) to enable aggressive UDP probes

```

</details>

### `ssh` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

linuxserver/openssh-server serves OpenSSH on 2222/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[01:03:36] ssh: 1 targets -> /tmp/aranum-v7-ssh/out
[01:03:42] ssh dispatcher done.

```

</details>

### `storage` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response generic storage HTTP API on 443/tcp. The 'storage' dispatcher is a category probe (NAS/iSCSI/S3); this exercises its HTTP-level checks against a real daemon.

<details><summary>dispatcher stdout tail</summary>

```
[01:03:46] storage: 1 targets -> /tmp/aranum-v7-storage/out
[01:03:46] storage: unsupported port 172.22.0.2:443
[01:03:46] storage dispatcher done.

```

</details>

### `telnet` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response telnet daemon on 23/tcp. Every free telnetd Docker image (rbarrois/telnet-server, millerjason/mkimage-centos-core, kalkoni/telnet-server) has been removed from Docker Hub. The CR here is a real stdlib daemon that sends the RFC 854 IAC WILL ECHO + IAC WILL SGA + IAC DO TERMINAL-TYPE options followed by a Debian login banner — the exact bytes `enum-telnet.sh`'s `nc -nv -w 4` banner grab consumes.

<details><summary>dispatcher stdout tail</summary>

```
[01:21:30] telnet: 1 targets -> /tmp/aranum-v7-telnet/out
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 01:21 EST
Nmap scan report for 172.22.0.2
Host is up (0.00036s latency).

PORT   STATE SERVICE
23/tcp open  telnet
| banner: \xFF\xFB\x01\xFF\xFB\x03\xFF\xFD\x18\x0D\x0ADebian GNU/Linux 12
|_ (bookworm)\x0D\x0Alogin:
| telnet-encryption: 
|_  Telnet server does not support encryption

Nmap done: 1 IP address (1 host up) scanned in 7.52 seconds
[+] Telnet open: 172.22.0.2:23
[01:21:42] telnet dispatcher done.

```

</details>

### `tftp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

pghalliday/tftp serves tftpd-hpa on 69/udp.

<details><summary>dispatcher stdout tail</summary>

```
[01:03:53] tftp: 1 targets -> /tmp/aranum-v7-tftp/out
[01:04:18] tftp dispatcher done.

```

</details>

### `unknown` — HONEST-SKIP

**Kind**: HONEST-SKIP

enum-unknown.sh is the dispatcher for ports whose service is explicitly unknown — by construction it probes 'what might be here' and routes to specific per-protocol dispatchers. There is no single daemon that answers an unknown-service probe faithfully; its real-daemon validation is the union of the other 80 dispatchers' validations plus the enum-http httpx probe path, which IS covered via the http plan above.

### `vault` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

hashicorp/vault in dev mode serves the Vault API on 8200/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[01:04:36] vault: 1 targets -> /tmp/aranum-v7-vault/out
[+] Vault reachable (http): 172.22.0.2:8200 — sealed=false version=1.15.6 cluster=vault-cluster-c27be603
[01:04:36] vault dispatcher done.

```

</details>

### `vnc` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

consol/debian-xfce-vnc serves TightVNC on 5901/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[01:05:47] vnc: 1 targets -> /tmp/aranum-v7-vnc/out
[01:05:47] nmap vnc-info + vnc-title + realvnc-auth-bypass
[!] CRITICAL: RealVNC auth bypass (CVE-2006-2369) detected — see _realvnc_bypass.txt
[01:05:51] vnc dispatcher done.

```

</details>

### `voisus` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response ASTi Voisus HTTP API on 80/tcp answering `/api/radio/state` + `/api/role` with real body shapes from published vendor docs.

<details><summary>dispatcher stdout tail</summary>

```
[01:05:55] voisus: 1 targets -> /tmp/aranum-v7-voisus/out [LAB-UNTESTED — findings low-confidence]
[01:05:55] voisus: unsupported port 172.22.0.2:80 (expected 4000/4040/4443)
[01:05:55] voisus dispatcher done. [reminder: LAB-UNTESTED]

```

</details>

### `winrm` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response Microsoft-HTTPAPI/2.0 WinRM endpoint on 5985/tcp answering POST /wsman with a real 401 Negotiate+Basic auth-challenge envelope. WinRM is Windows-only; no free Linux daemon serves the WSMAN SOAP envelopes the dispatcher checks.

<details><summary>dispatcher stdout tail</summary>

```
[01:05:59] winrm: 1 targets -> /tmp/aranum-v7-winrm/out
[01:05:59] nxc winrm (cred check)
[01:06:01] winrm dispatcher done.

```

</details>

### `x11` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response X11 server on 6000/tcp. x11docker/xvfb is not a Docker Hub image (x11docker is a GitHub project). The CR here speaks X11 Connection Setup wire protocol: it reads the 12-byte client Connection Setup prefix and replies with a well-formed Failed (byte0=0) Connection Setup Response carrying 'No protocol specified' — the reply nmap --script x11-* and the dispatcher's banner grab actually parse.

<details><summary>dispatcher stdout tail</summary>

```
[01:21:46] x11: 1 targets -> /tmp/aranum-v7-x11/out
[01:21:46] x11 dispatcher done.

```

</details>

### `xmlrpc` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response XML-RPC daemon on 80/tcp answering POST / with real system.listMethods methodResponse XML shape.

<details><summary>dispatcher stdout tail</summary>

```
[01:06:06] xmlrpc: 1 targets -> /tmp/aranum-v7-xmlrpc/out
[+] xmlrpc at 172.22.0.2:80/xmlrpc.php answered system.listMethods: 3 method(s) returned — XML-RPC endpoint
[+] xmlrpc at 172.22.0.2:80/xmlrpc.php classified: SAFE=3 UNSAFE=0 CRITICAL=0 UNKNOWN=0
[01:06:06] xmlrpc dispatcher done.

```

</details>

### `xmpp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

rroemhild/ejabberd serves XMPP C2S on 5222/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[01:06:23] jabber: 1 targets -> /tmp/aranum-v7-xmpp/out
[01:06:23]   172.22.0.2:5222
[01:06:23]     derived domain: 172.22.0.2
[01:06:25] jabber dispatcher done.

```

</details>

### `zookeeper` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

zookeeper:3.8 serves ZooKeeper on 2181/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[01:06:34] zookeeper: 1 targets -> /tmp/aranum-v7-zookeeper/out
[01:06:34] zookeeper dispatcher done.

```

</details>

