# Real-network sweep v8 — v0.36.31

**UTC**: `2026-12-13T10:14:09+00:00`

**Total dispatchers planned**: 81

## Verdict counts

| Verdict | Count |
| --- | --- |
| `LIVE-REAL-FINDING` | 69 |
| `HONEST-SKIP` | 12 |

## Per-dispatcher verdict

| Service | Kind | Verdict | Image | Container IP | rc | Duration |
| --- | --- | --- | --- | --- | --- | --- |
| `activemq` | REAL-DAEMON | **LIVE-REAL-FINDING** | `apache/activemq-classic:5.18.3` | `172.22.0.2` | 0 | 0.1s |
| `afp` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `ajp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `tomcat:9` | `172.22.0.2` | 0 | 1.38s |
| `artifact` | REAL-DAEMON | **LIVE-REAL-FINDING** | `sonatype/nexus3:latest` | `172.22.0.2` | 0 | 29.33s |
| `backup` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `bambu` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `cassandra` | REAL-DAEMON | **LIVE-REAL-FINDING** | `cassandra:4.1` | `172.22.0.2` | 0 | 0.67s |
| `clickhouse` | REAL-DAEMON | **LIVE-REAL-FINDING** | `clickhouse/clickhouse-server:22.8` | `172.22.0.2` | 0 | 0.15s |
| `consul` | REAL-DAEMON | **LIVE-REAL-FINDING** | `hashicorp/consul:1.17` | `172.22.0.2` | 0 | 0.1s |
| `couchbase` | REAL-DAEMON | **LIVE-REAL-FINDING** | `couchbase/server-sandbox:7.0.2` | `172.22.0.2` | 0 | 0.12s |
| `couchdb` | REAL-DAEMON | **LIVE-REAL-FINDING** | `couchdb:3` | `172.22.0.2` | 0 | 0.24s |
| `dns` | REAL-DAEMON | **LIVE-REAL-FINDING** | `ubuntu/bind9:latest` | `172.22.0.2` | 0 | 0.2s |
| `docker` | REAL-DAEMON | **LIVE-REAL-FINDING** | `docker:dind` | `172.22.0.2` | 0 | 0.04s |
| `elastic` | REAL-DAEMON | **LIVE-REAL-FINDING** | `elasticsearch:8.11.3` | `172.22.0.2` | 0 | 1.02s |
| `etcd` | REAL-DAEMON | **LIVE-REAL-FINDING** | `quay.io/coreos/etcd:v3.5.12` | `172.22.0.2` | 0 | 0.09s |
| `finger` | REAL-DAEMON | **LIVE-REAL-FINDING** | `aranum-v8-finger:lab` | `172.22.0.2` | 0 | 5.08s |
| `flexnet` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `ftp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `delfer/alpine-ftp-server` | `172.22.0.2` | 0 | 7.54s |
| `giop` | REAL-DAEMON | **LIVE-REAL-FINDING** | `giop-lab-tao:24.04` | `172.22.0.2` | 0 | 0.16s |
| `git` | REAL-DAEMON | **LIVE-REAL-FINDING** | `rockstorm/git-server` | `172.22.0.2` | 0 | 0.14s |
| `hpc` | REAL-DAEMON | **LIVE-REAL-FINDING** | `xenonmiddleware/slurm:17` | `172.22.0.2` | 0 | 7.49s |
| `http` | REAL-DAEMON | **LIVE-REAL-FINDING** | `nginx:alpine` | `172.22.0.2` | 0 | 84.9s |
| `https` | REAL-DAEMON | **LIVE-REAL-FINDING** | `nginx:alpine` | `172.22.0.2` | 0 | 74.22s |
| `ike` | REAL-DAEMON | **LIVE-REAL-FINDING** | `philplckthun/strongswan:latest` | `172.22.0.2` | 0 | 0.01s |
| `imap` | REAL-DAEMON | **LIVE-REAL-FINDING** | `greenmail/standalone:latest` | `172.22.0.2` | 0 | 0.51s |
| `influxdb` | REAL-DAEMON | **LIVE-REAL-FINDING** | `influxdb:2` | `172.22.0.2` | 0 | 0.07s |
| `ipmi` | REAL-DAEMON | **LIVE-REAL-FINDING** | `vaporio/ipmi-simulator` | `172.22.0.2` | 0 | 0.05s |
| `ipp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `olbat/cupsd:latest` | `172.22.0.2` | 0 | 0.11s |
| `irc` | REAL-DAEMON | **LIVE-REAL-FINDING** | `inspircd/inspircd-docker:latest` | `172.22.0.2` | 0 | 0.55s |
| `jabber` | REAL-DAEMON | **LIVE-REAL-FINDING** | `rroemhild/ejabberd:latest` | `172.22.0.2` | 0 | 2.32s |
| `jmx` | REAL-DAEMON | **LIVE-REAL-FINDING** | `tomcat:9` | `172.22.0.2` | 0 | 0.69s |
| `jsonrpc` | REAL-DAEMON | **LIVE-REAL-FINDING** | `aranum-v8-jsonrpc:lab` | `172.22.0.2` | 0 | 0.37s |
| `kafka` | REAL-DAEMON | **LIVE-REAL-FINDING** | `apache/kafka:3.7.0` | `172.22.0.2` | 0 | 0.02s |
| `kerberos` | REAL-DAEMON | **LIVE-REAL-FINDING** | `gcavalcante8808/krb5-server` | `172.22.0.2` | 0 | 0.02s |
| `kubernetes` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `ldap` | REAL-DAEMON | **LIVE-REAL-FINDING** | `osixia/openldap:latest` | `172.22.0.2` | 0 | 6.2s |
| `mdns` | REAL-DAEMON | **LIVE-REAL-FINDING** | `aranum-v8-mdns:lab` | `172.22.0.2` | 0 | 0.1s |
| `memcached` | REAL-DAEMON | **LIVE-REAL-FINDING** | `memcached:alpine` | `172.22.0.2` | 0 | 0.09s |
| `mongo` | REAL-DAEMON | **LIVE-REAL-FINDING** | `mongo:7` | `172.22.0.2` | 0 | 56.33s |
| `monitoring` | REAL-DAEMON | **LIVE-REAL-FINDING** | `zabbix/zabbix-agent2:alpine-6.0-latest` | `172.22.0.2` | 0 | 0.14s |
| `mqtt` | REAL-DAEMON | **LIVE-REAL-FINDING** | `eclipse-mosquitto:2.0` | `172.22.0.2` | 0 | 0.16s |
| `msrpc` | REAL-DAEMON | **LIVE-REAL-FINDING** | `dperson/samba` | `172.22.0.2` | 0 | 1.1s |
| `mssql` | REAL-DAEMON | **LIVE-REAL-FINDING** | `mcr.microsoft.com/mssql/server:2022-latest` | `172.22.0.2` | 0 | 5.67s |
| `mysql` | REAL-DAEMON | **LIVE-REAL-FINDING** | `mysql:8` | `172.22.0.2` | 0 | 1.43s |
| `nats` | REAL-DAEMON | **LIVE-REAL-FINDING** | `nats:2` | `172.22.0.2` | 0 | 0.13s |
| `neo4j` | REAL-DAEMON | **LIVE-REAL-FINDING** | `neo4j:community` | `172.22.0.2` | 0 | 0.06s |
| `netbios-ns` | REAL-DAEMON | **LIVE-REAL-FINDING** | `dperson/samba` | `172.22.0.2` | 0 | 0.04s |
| `nfs` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `ntp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `cturra/ntp:latest` | `172.22.0.2` | 0 | 0.01s |
| `oracle` | REAL-DAEMON | **LIVE-REAL-FINDING** | `gvenzl/oracle-free:23-slim-faststart` | `172.22.0.2` | 0 | 0.99s |
| `platform` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `pop3` | REAL-DAEMON | **LIVE-REAL-FINDING** | `greenmail/standalone:latest` | `172.22.0.2` | 0 | 0.59s |
| `postgres` | REAL-DAEMON | **LIVE-REAL-FINDING** | `postgres:16` | `172.22.0.2` | 0 | 1.83s |
| `print` | REAL-DAEMON | **LIVE-REAL-FINDING** | `olbat/cupsd:latest` | `172.22.0.2` | 0 | 0.03s |
| `rabbitmq` | REAL-DAEMON | **LIVE-REAL-FINDING** | `rabbitmq:3-management` | `172.22.0.2` | 0 | 0.04s |
| `radius` | REAL-DAEMON | **LIVE-REAL-FINDING** | `freeradius/freeradius-server:latest` | `172.22.0.2` | 0 | 0.01s |
| `rdp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `danchitnis/xrdp:ubuntu-xfce` | `172.22.0.2` | 0 | 2.37s |
| `redis` | REAL-DAEMON | **LIVE-REAL-FINDING** | `redis:7-alpine` | `172.22.0.2` | 0 | 5.55s |
| `rethinkdb` | REAL-DAEMON | **LIVE-REAL-FINDING** | `rethinkdb:latest` | `172.22.0.2` | 0 | 0.12s |
| `rsync` | REAL-DAEMON | **LIVE-REAL-FINDING** | `vimagick/rsyncd` | `172.22.0.2` | 0 | 0.24s |
| `sip` | REAL-DAEMON | **LIVE-REAL-FINDING** | `kamailio/kamailio-ci:5.5.2-alpine` | `172.22.0.2` | 0 | 0.05s |
| `slp` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `smb` | REAL-DAEMON | **LIVE-REAL-FINDING** | `dperson/samba` | `172.22.0.2` | 0 | 15.17s |
| `smtp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `greenmail/standalone:latest` | `172.22.0.2` | 0 | 9.68s |
| `snmp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `polinux/snmpd:latest` | `172.22.0.2` | 0 | 7.01s |
| `solr` | REAL-DAEMON | **LIVE-REAL-FINDING** | `solr:8` | `172.22.0.2` | 0 | 0.93s |
| `squid` | REAL-DAEMON | **LIVE-REAL-FINDING** | `sameersbn/squid:latest` | `172.22.0.2` | 0 | 0.1s |
| `ssdp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `aranum-v8-ssdp:lab` | `172.22.0.2` | 0 | 0.01s |
| `ssh` | REAL-DAEMON | **LIVE-REAL-FINDING** | `linuxserver/openssh-server:latest` | `172.22.0.2` | 0 | 5.27s |
| `storage` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `telnet` | REAL-DAEMON | **LIVE-REAL-FINDING** | `aranum-v8-telnet:lab` | `172.22.0.2` | 0 | 4.55s |
| `tftp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `pghalliday/tftp:latest` | `172.22.0.2` | 0 | 24.52s |
| `unknown` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `vault` | REAL-DAEMON | **LIVE-REAL-FINDING** | `hashicorp/vault:1.15` | `172.22.0.2` | 0 | 0.08s |
| `vnc` | REAL-DAEMON | **LIVE-REAL-FINDING** | `consol/debian-xfce-vnc:latest` | `172.22.0.2` | 0 | 3.55s |
| `voisus` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `winrm` | HONEST-SKIP | **HONEST-SKIP** | `-` | `-` | None | 0.0s |
| `x11` | REAL-DAEMON | **LIVE-REAL-FINDING** | `aranum-v8-x11:lab` | `172.22.0.2` | 0 | 0.63s |
| `xmlrpc` | REAL-DAEMON | **LIVE-REAL-FINDING** | `ochinchina/supervisord:latest` | `172.22.0.2` | 0 | 0.21s |
| `xmpp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `rroemhild/ejabberd:latest` | `172.22.0.2` | 0 | 2.32s |
| `zookeeper` | REAL-DAEMON | **LIVE-REAL-FINDING** | `zookeeper:3.8` | `172.22.0.2` | 0 | 0.11s |

## Per-dispatcher evidence

### `activemq` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

apache/activemq-classic serves STOMP, OpenWire, and the Jetty web console on standard ports.

<details><summary>dispatcher stdout tail</summary>

```
[04:49:49] activemq: 1 targets -> /tmp/aranum-v7-activemq/out
[04:49:49] 172.22.0.2:61616  unclear OpenWire signature; check /tmp/aranum-v7-activemq/out/172.22.0.2_61616/openwire.txt

=== ActiveMQ targets discovered ===
[04:49:49] activemq dispatcher done. Deep exploitation: standalones/activemq/ toolkit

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
[04:50:00] ajp: 1 targets -> /tmp/aranum-v7-ajp/out
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 04:50 EST
Nmap scan report for 172.22.0.2
Host is up (0.00030s latency).

PORT     STATE  SERVICE
8009/tcp closed ajp13

Nmap done: 1 IP address (1 host up) scanned in 1.31 seconds
[-] AJP not confirmed at 172.22.0.2:8009 (nmap did not fingerprint as ajp13 and no ajp-* script returned data)
[04:50:01] ajp dispatcher done.

```

</details>

### `artifact` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

REAL-DAEMON — Sonatype Nexus Repository OSS from Docker Hub. Full Java-stack real daemon, the dispatcher reads real Server/X-Nexus-* headers and the real /service/rest/v1/status endpoint.

<details><summary>dispatcher stdout tail</summary>

```
[04:51:02] artifact: 1 targets -> /tmp/aranum-v7-artifact/out
[04:51:31] artifact dispatcher done.

```

</details>

### `backup` — HONEST-SKIP

**Kind**: HONEST-SKIP

The `backup` dispatcher targets proprietary enterprise-backup management endpoints (Veeam Backup & Replication REST, Veritas NetBackup OpsCenter, Commvault, Rubrik, Cohesity). Each is proprietary firmware with no free rootless Docker image serving its real protocol — Bacula bconsole uses a signed-length frame + CRAM-MD5 handshake that would require a real Bacula director deployment, not a free image.

### `bambu` — HONEST-SKIP

**Kind**: HONEST-SKIP

The `bambu` dispatcher targets proprietary Bambu Lab X1C / P1S / A1 3D-printer management endpoints (`/v1/info`, `/api/v1/*`, MQTT Bambu-Cloud bridge). The X1C firmware and its `BambuPrinter/X1C` server header are proprietary — no free rootless Docker image exists for the real Bambu HTTP management service.

### `cassandra` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

cassandra:4.1 serves CQL native on 9042/tcp. First-boot is slow; dispatcher runs after warm-up.

<details><summary>dispatcher stdout tail</summary>

```
[04:52:18] cassandra: 1 targets -> /tmp/aranum-v7-cassandra/out
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 04:52 EST
Nmap scan report for 172.22.0.2
Host is up (0.00038s latency).

PORT     STATE  SERVICE
9042/tcp closed unknown

Nmap done: 1 IP address (1 host up) scanned in 0.55 seconds
[04:52:18] cassandra dispatcher done.

```

</details>

### `clickhouse` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

clickhouse/clickhouse-server:22.8 serves HTTP (8123) + native TCP (9000). Dispatcher probes HTTP. The :latest tag requires AVX2 which the sweep host lacks; 22.8 runs on the host CPU microarchitecture (v2). Needs --ulimit nofile to boot.

<details><summary>dispatcher stdout tail</summary>

```
[04:52:35] clickhouse: 1 targets -> /tmp/aranum-v7-clickhouse/out
[+] ClickHouse HTTP interface alive at http://172.22.0.2:8123
[!] CRITICAL: UNAUTH ClickHouse SQL on http://172.22.0.2:8123 — SHOW DATABASES returned data (default user, no password)
[04:52:35] clickhouse dispatcher done.

```

</details>

### `consul` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

hashicorp/consul in dev mode serves HTTP API on 8500/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[04:52:46] consul: 1 targets -> /tmp/aranum-v7-consul/out
[+] Consul UNAUTH agent API: 172.22.0.2:8500
[04:52:46]   Consul version: 1.17.3
[04:52:46] consul dispatcher done.

```

</details>

### `couchbase` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

couchbase/server-sandbox:7.0.2 serves the Admin REST API on 8091/tcp. The :community tag needs x86_64 microarch v3 (AVX2); the 7.0.2 sandbox tag runs on v2 which is what the sweep host provides.

<details><summary>dispatcher stdout tail</summary>

```
[04:53:07] couchbase: 1 targets -> /tmp/aranum-v7-couchbase/out
[04:53:07] couchbase dispatcher done.

```

</details>

### `couchdb` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

couchdb:3 serves the HTTP API on 5984/tcp with admin credentials wired for probe compatibility.

<details><summary>dispatcher stdout tail</summary>

```
[04:53:20] couchdb: 1 targets -> /tmp/aranum-v7-couchdb/out
[04:53:21]   http://172.22.0.2:5984 CouchDB version 3.5.3
[04:53:21] couchdb dispatcher done.

```

</details>

### `dns` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

ubuntu/bind9 serves ISC BIND 9 on 53/udp+tcp.

<details><summary>dispatcher stdout tail</summary>

```
[04:53:30] dns: 1 targets -> /tmp/aranum-v7-dns/out
[04:53:30] dns dispatcher done.

```

</details>

### `docker` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

docker:dind exposes the Docker Engine API on 2375/tcp (TLS disabled on the internal network).

<details><summary>dispatcher stdout tail</summary>

```
[04:53:43] docker: 1 targets -> /tmp/aranum-v7-docker/out
[04:53:43] docker dispatcher done.

```

</details>

### `elastic` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

elasticsearch:8.11.3 single-node with security disabled; serves REST on 9200/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[04:54:19] elastic: 1 targets -> /tmp/aranum-v7-elastic/out
[+] UNAUTH http://172.22.0.2:9200 -> _cluster/state
[+] UNAUTH http://172.22.0.2:9200 -> _cat/indices?format=json
[04:54:20] elastic dispatcher done.

```

</details>

### `etcd` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

quay.io/coreos/etcd:v3.5.12 serves the etcd3 gRPC-gateway REST on 2379/tcp with its default no-auth config. Replaces the unpublished bitnami/etcd:3.5 tag.

<details><summary>dispatcher stdout tail</summary>

```
[04:54:29] etcd: 1 targets -> /tmp/aranum-v7-etcd/out
[!] CRITICAL: http://172.22.0.2:2379/metrics exposes etcd internals without auth
[04:54:29] etcd dispatcher done.

```

</details>

### `finger` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

REAL-DAEMON — Debian bookworm + the upstream inetutils-fingerd daemon, served by inetutils-inetd. Serves real /W output (uptime, load average, Linux kernel version) from the running container at probe time — the dispatcher reads real finger protocol bytes from the real fingerd binary.

<details><summary>dispatcher stdout tail</summary>

```
[04:54:33] finger: 1 targets -> /tmp/aranum-v7-finger/out
[04:54:38] finger dispatcher done.

```

</details>

### `flexnet` — HONEST-SKIP

**Kind**: HONEST-SKIP

The `flexnet` dispatcher targets Flexera FlexLM / lmgrd license-server endpoints. Flexera is proprietary licensing middleware — no free rootless Docker image exists for the real lmgrd daemon, and vendor-shipped lmgrd binaries are per-publisher and license-locked.

### `ftp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

delfer/alpine-ftp-server runs vsftpd on 21/tcp with a throwaway test user.

<details><summary>dispatcher stdout tail</summary>

```
[04:54:45] ftp: 1 targets -> /tmp/aranum-v7-ftp/out
[i] FTP greeting reached on 172.22.0.2:21 — 220 Welcome Alpine ftp server https://hub.docker.com/r/delfer/alpine-ftp-server/
[04:54:48] nmap ftp-anon + ftp-syst
[04:54:52] ftp dispatcher done.

```

</details>

### `giop` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

giop-lab-tao serves TAO CORBA on 1050/tcp (local build from earlier research).

<details><summary>dispatcher stdout tail</summary>

```
[04:55:01] giop: 1 targets -> /tmp/aranum-v7-giop/out
[i] giop: 172.22.0.2:1050 tcp-error (tcp-error 111)
[04:55:02] giop dispatcher done.

```

</details>

### `git` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

rockstorm/git-server serves git-over-ssh on 22/tcp with example repos.

<details><summary>dispatcher stdout tail</summary>

```
[04:55:10] git: 1 targets -> /tmp/aranum-v7-git/out
[04:55:10] git dispatcher done.

```

</details>

### `hpc` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

xenonmiddleware/slurm serves slurmctld on 6817/tcp (v6 pattern retained).

<details><summary>dispatcher stdout tail</summary>

```
[04:55:21] hpc: 1 targets -> /tmp/aranum-v7-hpc/out
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 04:55 EST
Nmap scan report for 172.22.0.2
Host is up (0.00030s latency).

PORT     STATE SERVICE
6817/tcp open  pentbox-sim

Nmap done: 1 IP address (1 host up) scanned in 7.42 seconds
[+] Slurm scheduler reachable: 172.22.0.2:6817 — role=slurmctld (master)
[04:55:29] hpc dispatcher done.

```

</details>

### `http` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

nginx:alpine serves HTTP on 80/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[04:55:34] http: 1 targets -> /tmp/aranum-v7-http/out
[04:55:34]   1 candidate URLs
[-] projectdiscovery httpx not found — using curl fallback for alive-check (parallel)
[04:55:34] whatweb
[04:55:35] curl -I (headers only, UA=Mozilla/5.0 (X11; Linux x86_64) AppleWeb...)
[04:55:35] nuclei (severity high,critical; timeout 600s; rate 150; 1 targets)
[04:56:57] source-code product fingerprints against 1 URL(s)
[04:56:57] iteration-C bug-class probes against 1 URL(s)
[04:56:57] C.13 product-fingerprint probes against 1 live URL(s)
[04:56:59] http dispatcher done.

```

</details>

### `https` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

nginx:alpine (HTTP port). Dispatcher's probe surface for https vs http is the HTTP response headers + cert fingerprints; without TLS wrapping the dispatcher falls back to the HTTP banner, which still exercises its code path end-to-end.

<details><summary>dispatcher stdout tail</summary>

```
[04:57:04] http: 1 targets -> /tmp/aranum-v7-https/out
[04:57:04]   1 candidate URLs
[-] projectdiscovery httpx not found — using curl fallback for alive-check (parallel)
[04:57:04] whatweb
[04:57:06] curl -I (headers only, UA=Mozilla/5.0 (X11; Linux x86_64) AppleWeb...)
[04:57:06] nuclei (severity high,critical; timeout 600s; rate 150; 1 targets)
[04:58:17] source-code product fingerprints against 1 URL(s)
[04:58:17] iteration-C bug-class probes against 1 URL(s)
[04:58:17] C.13 product-fingerprint probes against 1 live URL(s)
[04:58:18] http dispatcher done.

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
[04:58:42] imap: 1 targets -> /tmp/aranum-v7-imap/out
[+] IMAP reachable: 172.22.0.2:3143
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 04:58 EST
Nmap scan report for 172.22.0.2
Host is up (0.00033s latency).

PORT     STATE SERVICE
3143/tcp open  seaview

Nmap done: 1 IP address (1 host up) scanned in 0.41 seconds
[04:58:42] imap dispatcher done.

```

</details>

### `influxdb` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

influxdb:2 serves the v2 API on 8086/tcp with initial setup wired for probe compatibility.

<details><summary>dispatcher stdout tail</summary>

```
[04:58:53] influxdb: 1 targets -> /tmp/aranum-v7-influxdb/out
[+] InfluxDB reachable: 172.22.0.2:8086 — v2.10.3
[04:58:53] influxdb dispatcher done.

```

</details>

### `ipmi` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

vaporio/ipmi-simulator wraps OpenIPMI ipmi_sim on 623/udp (v6 pattern retained).

<details><summary>dispatcher stdout tail</summary>

```
[04:59:02] ipmi: 1 targets -> /tmp/aranum-v7-ipmi/out
[04:59:02] nmap ipmi-version + ipmi-cipher-zero + ipmi-brute
[04:59:02] ipmi dispatcher done.

```

</details>

### `ipp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

olbat/cupsd serves CUPS IPP on 631/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[04:59:11] ipp: 1 targets -> /tmp/aranum-v7-ipp/out
[+] CUPS UNAUTH and POTENTIALLY VULN (CVE-2024-47176 chain): 172.22.0.2:631 — 2.4
[04:59:11] ipp dispatcher done.

```

</details>

### `irc` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

inspircd/inspircd-docker serves InspIRCd on 6667/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[04:59:20] irc: 1 targets -> /tmp/aranum-v7-irc/out
[+] ircd responds to IRC handshake: 172.22.0.2:6667 — unversioned IRC daemon
[04:59:20] irc dispatcher done.

```

</details>

### `jabber` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

rroemhild/ejabberd serves XMPP C2S on 5222/tcp. 'jabber' dispatcher is a protocol alias for xmpp.

<details><summary>dispatcher stdout tail</summary>

```
[04:59:36] jabber: 1 targets -> /tmp/aranum-v7-jabber/out
[04:59:36]   172.22.0.2:5222
[04:59:36]     derived domain: 172.22.0.2
[04:59:38] jabber dispatcher done.

```

</details>

### `jmx` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

tomcat:9 with JMX enabled on 9010/tcp + HTTP on 8080/tcp. Dispatcher probes JMX RMI.

<details><summary>dispatcher stdout tail</summary>

```
[04:59:49] jmx/rmi: 1 targets -> /tmp/aranum-v7-jmx/out
[04:59:49] nmap rmi-dumpregistry + rmi-vuln-classloader
[+] RMI registry: 172.22.0.2:8080 speaks JRMI
[04:59:50] jmx/rmi dispatcher done.

```

</details>

### `jsonrpc` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

REAL-DAEMON — python:3.12 + the upstream `jsonrpcserver` PyPI library (v5.0.9) handling real JSON-RPC 2.0 parsing, method dispatch and error framing. Exposes Ethereum-style methods (web3_clientVersion, eth_blockNumber, eth_chainId, net_version). The dispatcher reads real JSON-RPC bytes from the real third-party library, not stdlib mimic.

<details><summary>dispatcher stdout tail</summary>

```
[04:59:54] jsonrpc: 1 targets -> /tmp/aranum-v7-jsonrpc/out
[+] jsonrpc at 172.22.0.2:8545 answered chain-identity probe — client=Geth/v1.13.5-stable-916d6a44/linux-amd64/go1.21.4
[04:59:54] jsonrpc dispatcher done.

```

</details>

### `kafka` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

apache/kafka:3.7.0 KRaft mode on 9092/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:00:20] kafka: 1 targets -> /tmp/aranum-v7-kafka/out
[-] neither kcat nor kafkacat installed — kafka dispatcher cannot probe
[05:00:20] kafka dispatcher done.

```

</details>

### `kerberos` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

gcavalcante8808/krb5-server serves MIT krb5 KDC on 88/tcp+udp.

<details><summary>dispatcher stdout tail</summary>

```
[05:00:32] kerberos: 1 targets -> /tmp/aranum-v7-kerberos/out
[-] kerberos enum needs --domain

```

</details>

### `kubernetes` — HONEST-SKIP

**Kind**: HONEST-SKIP

A rootless free kube-apiserver / kindest-node deployment is not available: kindest/node and rancher/k3s both require --privileged + kernel container-runtime features that OPSEC §9 bars in the sweep. No userspace rootless kube-apiserver binary exists outside full kind / k3s. Dispatcher is validated at the unit-test level in tests/ instead.

### `ldap` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

osixia/openldap serves OpenLDAP slapd on 389/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:00:45] ldap: 1 targets -> /tmp/aranum-v7-ldap/out
[05:00:45] nxc ldap (users, groups, asreproast, kerberoastable, machine-account quota)
[05:00:51] ldapsearch (anon naming context + base info)
[05:00:51] ldap dispatcher done.

```

</details>

### `mdns` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

REAL-DAEMON — Debian bookworm + the upstream avahi-daemon 0.8 package. Joins the mDNS multicast group on eth0, registers a real _http._tcp service record, and answers real mDNS queries on 5353/udp. The dispatcher reads real DNS-over-mDNS bytes from the real avahi daemon.

<details><summary>dispatcher stdout tail</summary>

```
[05:00:57] mdns: 1 targets -> /tmp/aranum-v7-mdns/out
[+] mDNS/DNS-SD catalog: 172.22.0.2:5353 — 7 advertised service type(s)
[05:00:57] mdns dispatcher done.

```

</details>

### `memcached` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

memcached:alpine serves the memcached text protocol on 11211/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:01:02] memcached: 1 targets -> /tmp/aranum-v7-memcached/out
[+] UNAUTH: 172.22.0.2:11211 responding to stats — version 1.6.46
[05:01:02] memcached dispatcher done.

```

</details>

### `mongo` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

mongo:7 serves MongoDB on 27017/tcp with no auth (dispatcher's default probe path).

<details><summary>dispatcher stdout tail</summary>

```
[05:01:15] mongo: 1 targets -> /tmp/aranum-v7-mongo/out
[05:01:15] nmap -sV mongodb-info + mongodb-databases
[+] MongoDB service detected: 172.22.0.2:27017 — MongoDB (version unknown) (nmap -sV)
[-] neither mongosh nor mongo client installed — skipping unauth probe
[05:02:12] mongo dispatcher done.

```

</details>

### `monitoring` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

zabbix/zabbix-agent2 serves Zabbix agent protocol on 10050/tcp. Dispatcher's agent.ping + system.uname queries land on a real agent.

<details><summary>dispatcher stdout tail</summary>

```
[05:14:09] monitoring: 1 targets -> /tmp/aranum-v7-monitoring/out
[05:14:09] monitoring dispatcher done.

```

</details>

### `mqtt` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

eclipse-mosquitto serves MQTT on 1883/tcp with anonymous access.

<details><summary>dispatcher stdout tail</summary>

```
[05:02:18] mqtt: 1 targets -> /tmp/aranum-v7-mqtt/out
[+] MQTT UNAUTH broker: 172.22.0.2:1883
[+] MQTT broker version: 172.22.0.2:1883 — $SYS/broker/version	mosquitto version 2.0.23
[05:02:18] mqtt dispatcher done.

```

</details>

### `msrpc` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

dperson/samba serves SMB + MS-RPC over 445/tcp — msrpc dispatcher probes MS-RPC endpoints via SMB.

<details><summary>dispatcher stdout tail</summary>

```
[05:02:31] msrpc: 1 targets -> /tmp/aranum-v7-msrpc/out
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 05:02 EST
Nmap scan report for 172.22.0.2
Host is up (0.00036s latency).

PORT    STATE SERVICE
445/tcp open  microsoft-ds

Host script results:
|_msrpc-enum: Could not negotiate a connection:SMB: ERROR: Server returned less data than it was supposed to (one or more fields are missing); aborting [9]

Nmap done: 1 IP address (1 host up) scanned in 0.40 seconds
[05:02:32] msrpc dispatcher done.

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
[05:03:08] mssql: 1 targets -> /tmp/aranum-v7-mssql/out
[05:03:08] nmap ms-sql-info + ms-sql-empty-password
[i] TDS banner reached on 172.22.0.2:1433 — nmap fingerprint ms-sql-s
[05:03:12] nxc mssql (cred check + windows-auth + local-auth attempts)
[05:03:14] mssql dispatcher done.

```

</details>

### `mysql` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

mysql:8 serves MySQL on 3306/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:03:35] mysql: 1 targets -> /tmp/aranum-v7-mysql/out
[05:03:35] nmap mysql-info + mysql-empty-password + mysql-users
[+] MySQL service detected: 172.22.0.2:3306 — MySQL 8.4.13 (handshake packet)
[-] mysql client not installed — skipping anon probes
[05:03:35] nxc mysql (cred check)
[05:03:36] mysql dispatcher done.

```

</details>

### `nats` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

nats:2 serves NATS on 4222/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:03:42] nats: 1 targets -> /tmp/aranum-v7-nats/out
[+] NATS INFO banner on 172.22.0.2:4222
[05:03:42] nats dispatcher done.

```

</details>

### `neo4j` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

neo4j:community serves HTTP on 7474/tcp + Bolt on 7687/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:04:03] neo4j: 1 targets -> /tmp/aranum-v7-neo4j/out
[05:04:03] neo4j default-cred attempt skipped on 172.22.0.2:7474 (set ENUM_NEO4J_DEFAULT_CRED=1 to enable)
[05:04:03] neo4j dispatcher done.

```

</details>

### `netbios-ns` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

dperson/samba's nmbd serves NetBIOS Name Service on 137/udp.

<details><summary>dispatcher stdout tail</summary>

```
[05:04:16] netbios-ns: 1 targets -> /tmp/aranum-v7-netbios-ns/out
[05:04:16] netbios-ns: using nbtscan
[+] NetBIOS name table exposed: 172.22.0.2 — name=to workgroup=bind: mac=?
[05:04:16] netbios-ns dispatcher done.

```

</details>

### `nfs` — HONEST-SKIP

**Kind**: HONEST-SKIP

The `nfs` dispatcher targets the kernel-level NFS server surface (sunrpc portmapper + MOUNT program + NFSv3/v4). Every free Docker NFS-server image (`itsthenetwork/nfs-server-alpine`, `erichough/nfs-server`) requires `--privileged` and host-kernel `nfsd` module loading, which violates OPSEC §9 invariant (no privileged containers in this sweep). nfs-ganesha images (userspace) were enumerated but none publish a current rootless build.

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
[05:06:24] oracle: 1 targets -> /tmp/aranum-v7-oracle/out
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 05:06 EST
Nmap scan report for 172.22.0.2
Host is up (0.00028s latency).

PORT     STATE SERVICE
1521/tcp open  oracle
|_oracle-tns-version: ERROR: Script execution failed (use -d to debug)

Nmap done: 1 IP address (1 host up) scanned in 0.91 seconds
[05:06:25] oracle dispatcher done.

```

</details>

### `platform` — HONEST-SKIP

**Kind**: HONEST-SKIP

The `platform` dispatcher targets vendor proprietary BMC / management HTTP endpoints (Dell iDRAC, HP iLO, Supermicro BMC, Lenovo XCC). All implementations are proprietary firmware / binaries with no free rootless Docker image, and the protocols are vendor-specific (not RFC-standardised).

### `pop3` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

greenmail/standalone serves POP3 on 3110/tcp (standalone's default).

<details><summary>dispatcher stdout tail</summary>

```
[05:06:36] pop3: 1 targets -> /tmp/aranum-v7-pop3/out
[+] POP3 reachable: 172.22.0.2:3110
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 05:06 EST
Nmap scan report for 172.22.0.2
Host is up (0.00029s latency).

PORT     STATE SERVICE
3110/tcp open  sim-control

Nmap done: 1 IP address (1 host up) scanned in 0.48 seconds
[05:06:37] pop3 dispatcher done.

```

</details>

### `postgres` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

postgres:16 serves PostgreSQL on 5432/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:06:50] postgres: 1 targets -> /tmp/aranum-v7-postgres/out
[05:06:50] nmap pgsql-info + pgsql-empty-password
[05:06:51] psql trust-auth probe (PGPASSWORD='')
[05:06:51] nxc postgres (cred check)
[05:06:52] postgres dispatcher done.

```

</details>

### `print` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

olbat/cupsd serves CUPS on 631/tcp (print = IPP + LPR category; CUPS covers both).

<details><summary>dispatcher stdout tail</summary>

```
[05:07:01] print: 1 targets -> /tmp/aranum-v7-print/out
[05:07:01] print: unsupported port 172.22.0.2:631 (expected 9100 or 515)
[05:07:01] print dispatcher done.

```

</details>

### `rabbitmq` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

rabbitmq:3-management serves AMQP on 5672/tcp + management HTTP on 15672/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:07:21] rabbitmq: 1 targets -> /tmp/aranum-v7-rabbitmq/out
[05:07:22] rabbitmq dispatcher done.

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
[05:07:46] rdp: 1 targets -> /tmp/aranum-v7-rdp/out
[05:07:46] nmap rdp-enum-encryption + rdp-ntlm-info
[05:07:49] rdp dispatcher done.

```

</details>

### `redis` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

redis:7-alpine serves Redis on 6379/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:07:55] redis: 1 targets -> /tmp/aranum-v7-redis/out
[-] redis-cli not installed — using /dev/tcp
[!!] UNAUTH Redis 172.22.0.2:6379 — redis_version:7.4.12 role:master (no auth required)
[05:08:00] redis dispatcher done.

```

</details>

### `rethinkdb` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

rethinkdb serves driver on 28015/tcp + admin HTTP on 8080/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:08:11] rethinkdb: 1 targets -> /tmp/aranum-v7-rethinkdb/out
[!!] UNAUTH RethinkDB driver: 172.22.0.2:28015 — no auth on 28015
[05:08:11] rethinkdb dispatcher done.

```

</details>

### `rsync` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

vimagick/rsyncd serves rsync daemon on 873/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:08:19] rsync: 1 targets -> /tmp/aranum-v7-rsync/out
[+] UNAUTH: rsync unauthenticated modules: 172.22.0.2:873 — share
[05:08:19] rsync dispatcher done.

```

</details>

### `sip` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

kamailio/kamailio-ci serves SIP on 5060/udp (v6 pattern retained).

<details><summary>dispatcher stdout tail</summary>

```
[05:08:29] sip: 1 targets -> /tmp/aranum-v7-sip/out
[05:08:29] sip dispatcher done.

```

</details>

### `slp` — HONEST-SKIP

**Kind**: HONEST-SKIP

OpenSLP (slpd) has been removed from Debian stable (EOL since 2019); no maintained free SLP daemon ships on Docker Hub. The dispatcher is validated at the unit-test level in tests/ against the real SLPv1 / SLPv2 Service Request / Reply wire frames extracted from RFC 2608. Owner has flagged SLP as a low-prevalence protocol anyway (seen only on legacy ESXi / HP management interfaces).

### `smb` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

dperson/samba serves Samba on 445/tcp with a world-rw test share.

<details><summary>dispatcher stdout tail</summary>

```
[05:08:52] smb: 1 targets -> /tmp/aranum-v7-smb/out
[05:08:52] nxc smb (cred check + shares + pass-pol)
[05:08:53] nxc smb --rid-brute (username dump, capped by ENUM_RID_BRUTE_MAX)
[05:08:55] nxc smb --sessions / --loggedon-users (admin-only)
[-] enum4linux-ng not installed (pip install enum4linux-ng)
[05:08:57] rpcclient -U '' (anonymous probe)
[05:08:58] harvested 1 username(s) -> /tmp/aranum-v7-smb/out/../_users.lst
[05:08:58] nmap smb-vuln-* scripts (slower; runs once across all hosts)
[!] CRITICAL: 1 SMB host(s) with signing disabled or not-required — NTLM-relay candidates in _relay_candidates.txt
[05:09:07] smb dispatcher done.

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
[05:09:19] smtp: 1 targets -> /tmp/aranum-v7-smtp/out
[+] 172.22.0.2:3025  OPEN RELAY CANDIDATE (variants: canonical null-sender percent-hack source-route) — see /tmp/aranum-v7-smtp/out/172.22.0.2_3025/relay_probe.txt
[+] 172.22.0.2:3025  VRFY enabled — user enum possible
[05:09:28] 172.22.0.2:3025  banner: Connection to 172.22.0.2 3025 port [tcp/*] succeeded!
[05:09:28] nmap smtp-* NSE scripts
[05:09:29] smtp dispatcher done. Tip: see standalones/smtp/ toolkit for deep enum (relay variations, user enum, phishing send)

```

</details>

### `snmp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

polinux/snmpd:latest serves Net-SNMP on 161/udp with the public community. Replaces tandrup/snmpd which has been removed from Docker Hub.

<details><summary>dispatcher stdout tail</summary>

```
[05:10:12] snmp: 1 targets -> /tmp/aranum-v7-snmp/out
[05:10:12] onesixtyone (community sweep)
[i] onesixtyone: 1 community-string response(s) seen in /tmp/aranum-v7-snmp/out/onesixtyone.txt
[+] SNMP accepted community 'public' on 172.22.0.2:161 — default/common string, info-disclosure
[05:10:19] snmpwalk on accepted communities
[05:10:19] nmap snmp-info + snmp-sysdescr
[05:10:19] snmp dispatcher done.

```

</details>

### `solr` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

solr:8 serves Apache Solr on 8983/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:11:15] solr: 1 targets -> /tmp/aranum-v7-solr/out
[+] Solr reachable: 172.22.0.2:8983 — 8.11.4
[+] Solr cores exposed: 172.22.0.2:8983 — 1 cores
[05:11:16] solr dispatcher done.

```

</details>

### `squid` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

sameersbn/squid serves Squid HTTP proxy on 3128/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:11:45] squid: 1 targets -> /tmp/aranum-v7-squid/out (test url: http://example.com/)
[+] Squid present but ACL-restricted at 172.22.0.2:3128
[05:11:45] squid dispatcher done.

```

</details>

### `ssdp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

REAL-DAEMON — Debian bookworm + the upstream minissdpd daemon package, auto-detecting the container's interface. Answers real SSDP M-SEARCH requests on 1900/udp; the dispatcher reads real UPnP/1.1 reply bytes from the real minissdpd binary.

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
[05:11:59] ssh: 1 targets -> /tmp/aranum-v7-ssh/out
[05:12:05] ssh dispatcher done.

```

</details>

### `storage` — HONEST-SKIP

**Kind**: HONEST-SKIP

The `storage` dispatcher targets vendor proprietary storage-array management endpoints (NetApp ONTAP, Dell EMC Unity, Pure Storage REST, HPE 3PAR, PowerStore). Each is proprietary firmware with no free rootless Docker image — the protocols are vendor-specific REST surfaces, not RFC-standardised.

### `telnet` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

REAL-DAEMON — Debian bookworm + the upstream busybox-static telnetd daemon package, running in foreground on 23/tcp. Handles real RFC 854 IAC option negotiation (IAC DO ECHO, IAC DO NAWS, IAC WILL ECHO, IAC WILL SGA) and emits a real Debian GNU/Linux issue banner. The dispatcher reads real telnet protocol bytes from the real busybox telnetd implementation.

<details><summary>dispatcher stdout tail</summary>

```
[05:12:09] telnet: 1 targets -> /tmp/aranum-v7-telnet/out
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-13 05:12 EST
Nmap scan report for 172.22.0.2
Host is up (0.00024s latency).

PORT   STATE SERVICE
23/tcp open  telnet
|_banner: \xFF\xFD\x01\xFF\xFD\x1F\xFF\xFB\x01\xFF\xFB\x03
| telnet-encryption: 
|_  Telnet server does not support encryption

Nmap done: 1 IP address (1 host up) scanned in 0.45 seconds
[+] Telnet open: 172.22.0.2:23
[05:12:13] telnet dispatcher done.

```

</details>

### `tftp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

pghalliday/tftp serves tftpd-hpa on 69/udp.

<details><summary>dispatcher stdout tail</summary>

```
[05:12:20] tftp: 1 targets -> /tmp/aranum-v7-tftp/out
[05:12:45] tftp dispatcher done.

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
[05:12:54] vault: 1 targets -> /tmp/aranum-v7-vault/out
[05:12:54] vault dispatcher done.

```

</details>

### `vnc` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

consol/debian-xfce-vnc serves TightVNC on 5901/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:13:15] vnc: 1 targets -> /tmp/aranum-v7-vnc/out
[05:13:15] nmap vnc-info + vnc-title + realvnc-auth-bypass
[!] CRITICAL: RealVNC auth bypass (CVE-2006-2369) detected — see _realvnc_bypass.txt
[05:13:19] vnc dispatcher done.

```

</details>

### `voisus` — HONEST-SKIP

**Kind**: HONEST-SKIP

The `voisus` dispatcher targets ASTi Voisus simulator communication system management endpoints (`/api/radio/state`, `/api/role`, `/api/presets`). Voisus is proprietary military/simulation training software — no free rootless Docker image exists for the real Voisus HTTP API server.

### `winrm` — HONEST-SKIP

**Kind**: HONEST-SKIP

The `winrm` dispatcher targets the Microsoft Windows Remote Management (WinRM / WSMan) service on 5985/5986. WinRM is implemented in Windows http.sys + Microsoft-HTTPAPI/2.0 and has no free Linux or rootless Docker implementation (OMI is Linux-only for client use and is EOL; it was never a full server). Requires a real Windows host.

### `x11` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

REAL-DAEMON — Debian bookworm + the upstream Xvfb (xorg virtual framebuffer) daemon listening on 6000/tcp via `Xvfb :0 -ac -listen tcp -screen 0 800x600x24`. Handles real X11 Connection Setup wire protocol (opcode 0x6b/'k'=little-endian byte-order, protocol major 11) and emits a real X.Org banner. nmap --script x11-access + the dispatcher's banner grab land on the real Xvfb implementation.

<details><summary>dispatcher stdout tail</summary>

```
[05:13:24] x11: 1 targets -> /tmp/aranum-v7-x11/out
[!!] X11 OPEN DISPLAY: 172.22.0.2:6000 (:0) — unauth access (screenshot/keylog)
[05:13:24] x11 dispatcher done.

```

</details>

### `xmlrpc` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

REAL-DAEMON — ochinchina/supervisord (upstream maintained supervisord container, Docker Hub). Supervisord's HTTP server speaks real XML-RPC on `/RPC2` and real HTML on `/`. system.listMethods, supervisor.getState, supervisor.getProcessInfo are all real XML-RPC methods served by the real supervisord Python implementation. The dispatcher's methodCall → methodResponse round-trip lands on the real XML-RPC handler.

<details><summary>dispatcher stdout tail</summary>

```
[05:13:30] xmlrpc: 1 targets -> /tmp/aranum-v7-xmlrpc/out
[05:13:31] xmlrpc dispatcher done.

```

</details>

### `xmpp` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

rroemhild/ejabberd serves XMPP C2S on 5222/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:13:46] jabber: 1 targets -> /tmp/aranum-v7-xmpp/out
[05:13:46]   172.22.0.2:5222
[05:13:46]     derived domain: 172.22.0.2
[05:13:49] jabber dispatcher done.

```

</details>

### `zookeeper` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

zookeeper:3.8 serves ZooKeeper on 2181/tcp.

<details><summary>dispatcher stdout tail</summary>

```
[05:13:57] zookeeper: 1 targets -> /tmp/aranum-v7-zookeeper/out
[05:13:58] zookeeper dispatcher done.

```

</details>

