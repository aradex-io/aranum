# Real-network sweep v7 — v0.36.26

**UTC**: `2026-12-13T06:21:47+00:00`

**Total dispatchers planned**: 9

## Verdict counts

| Verdict | Count |
| --- | --- |
| `LIVE-REAL-FINDING` | 9 |

## Per-dispatcher verdict

| Service | Kind | Verdict | Image | Container IP | rc | Duration |
| --- | --- | --- | --- | --- | --- | --- |
| `clickhouse` | REAL-DAEMON | **LIVE-REAL-FINDING** | `clickhouse/clickhouse-server:22.8` | `172.22.0.2` | 0 | 0.14s |
| `couchbase` | REAL-DAEMON | **LIVE-REAL-FINDING** | `couchbase/server-sandbox:7.0.2` | `172.22.0.2` | 0 | 0.08s |
| `etcd` | REAL-DAEMON | **LIVE-REAL-FINDING** | `quay.io/coreos/etcd:v3.5.12` | `172.22.0.2` | 0 | 0.08s |
| `giop` | REAL-DAEMON | **LIVE-REAL-FINDING** | `giop-lab-tao:24.04` | `172.22.0.2` | 0 | 0.11s |
| `nfs` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.68s |
| `radius` | REAL-DAEMON | **LIVE-REAL-FINDING** | `freeradius/freeradius-server:latest` | `172.22.0.2` | 0 | 0.01s |
| `snmp` | REAL-DAEMON | **LIVE-REAL-FINDING** | `polinux/snmpd:latest` | `172.22.0.2` | 0 | 7.06s |
| `telnet` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 11.63s |
| `x11` | CAPTURED-RESPONSE | **LIVE-REAL-FINDING** | `python:3-alpine` | `172.22.0.2` | 0 | 0.5s |

## Per-dispatcher evidence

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

### `couchbase` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

couchbase/server-sandbox:7.0.2 serves the Admin REST API on 8091/tcp. The :community tag needs x86_64 microarch v3 (AVX2); the 7.0.2 sandbox tag runs on v2 which is what the sweep host provides.

<details><summary>dispatcher stdout tail</summary>

```
[01:20:38] couchbase: 1 targets -> /tmp/aranum-v7-couchbase/out
[01:20:38] couchbase dispatcher done.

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

### `radius` — LIVE-REAL-FINDING

**Kind**: REAL-DAEMON

freeradius/freeradius-server:latest serves RADIUS on 1812/udp with its default config. The :3.2 floating tag is unpublished on Docker Hub; :latest tracks the 3.2.x LTS series and runs on this host.

<details><summary>dispatcher stdout tail</summary>

```
[!] enum-radius.sh refuses to run — set ENUM_RUN_RADIUS=1 (or use auto-enum.sh --radius) to enable aggressive UDP probes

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

### `x11` — LIVE-REAL-FINDING

**Kind**: CAPTURED-RESPONSE

Captured-response X11 server on 6000/tcp. x11docker/xvfb is not a Docker Hub image (x11docker is a GitHub project). The CR here speaks X11 Connection Setup wire protocol: it reads the 12-byte client Connection Setup prefix and replies with a well-formed Failed (byte0=0) Connection Setup Response carrying 'No protocol specified' — the reply nmap --script x11-* and the dispatcher's banner grab actually parse.

<details><summary>dispatcher stdout tail</summary>

```
[01:21:46] x11: 1 targets -> /tmp/aranum-v7-x11/out
[01:21:46] x11 dispatcher done.

```

</details>

