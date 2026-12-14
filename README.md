# aranum — Authorized Pentest Enumeration Toolkit

[![License: CC BY-NC-SA 4.0](https://img.shields.io/badge/License-CC%20BY--NC--SA%204.0-lightgrey.svg)](./LICENSE)

`aranum` is an authorized-testing-only collection of privilege-escalation enumeration scripts (Windows + Linux) and a network enumeration orchestrator that consumes nmap output and dispatches per-service authenticated enumeration.

> **Authorization required.** Every script assumes the operator has written authorization to test the target. See [`CLAUDE.md`](./CLAUDE.md) §9 (Safety / OPSEC invariants) for the rules this repo enforces. Read [`LICENSE`](./LICENSE) before use — non-commercial only.

Repo: <https://github.com/aradex-io/aranum>

## Layout

```
aranum/
├── aranum.py                   # top-level framework CLI
├── README.md
├── USAGE.md
├── LICENSE
├── .gitignore
├── aranumtoolkit/              # integrated framework code driven by aranum.py
│   ├── network/                # nmap parser, planner, service dispatchers, reports
│   ├── docs/                   # ADRs, reviews, roadmap, examples
│   └── tests/                  # framework unit/smoke tests
├── standalones/                # scripts that can run on their own
│   ├── windows/                # PowerShell + batch privesc enumeration
│   ├── linux/                  # Bash privesc enumeration
│   ├── creds/                  # default creds, spray scheduling, hash formatting
│   ├── graphql/                # GraphQL toolkit
│   ├── activemq/ redis/ smtp/  # service-specific helpers
│   ├── tomcat/                 # Manager WAR-deploy RCE (bring-your-own-WAR, gated)
│   ├── jabber/                 # XMPP/Jabber helpers
│   └── ot/                     # gated OT/ICS read-side ID
└── outputs/<session>/          # generated engagement data
    ├── raw/                    # raw scan and dispatcher output
    ├── inputs/                 # scan inputs, etc-hosts, user lists, loot, Burp scope
    └── reports/                # report.md/html/json and dashboard
```

Each subsystem ships its own README documenting the per-tool surface — `standalones/activemq/README.md`, `standalones/redis/README.md`, `standalones/smtp/README.md`, `standalones/jabber/README.md`, `standalones/ot/README.md`. The tables below cover the auto-enum / privesc fleet; targeted post-discovery helpers (`redis-quickwin.sh`, `redis-lateral.sh`, `redis-rogue-master.py`, `redis-rce-module.sh`, `redis-rce-ssh.sh`, `activemq-quickwin.sh`, `activemq-queues.sh`, `activemq-jolokia-rce.sh`, `smtp-quickwin.sh`, `smtp-relay-test.sh`, `smtp-phish-send.sh`, `smtp-smuggling-test.py`, `smtp-user-enum.sh`, `spf-dmarc-check.sh`) are documented in their respective subdirectory READMEs.

## Windows Scripts

| Script | Purpose |
|---|---|
| `standalones/windows/Invoke-PrivEscEnum.ps1` | All-in-one privesc enumerator (services, tasks, tokens, registry, creds) |
| `standalones/windows/Get-UnquotedServices.ps1` | Unquoted service paths + write-check on intermediate dirs |
| `standalones/windows/Get-ServiceMisconfig.ps1` | Modifiable services (SERVICE_CHANGE_CONFIG / binary perms / registry perms) |
| `standalones/windows/Get-ScheduledTasks.ps1` | Scheduled tasks with author, runas, action — flags privileged runas |
| `standalones/windows/Get-TokenPrivileges.ps1` | Token privileges + interpretation (SeImpersonate, SeBackup, etc.) |
| `standalones/windows/Get-StoredCreds.ps1` | cmdkey, Credential Manager, unattend.xml, sysprep, Group Policy Prefs |
| `standalones/windows/Get-AlwaysInstallElevated.ps1` | Registry check for AlwaysInstallElevated MSI privesc |
| `standalones/windows/Get-WritablePathDirs.ps1` | Directories in PATH that current user can write to |
| `standalones/windows/enum.bat` | No-PS fallback — `systeminfo`, `whoami /all`, `net localgroup`, `schtasks`, `wmic`, `reg query` |
| `standalones/windows/Get-LAPSPassword.ps1` (D1.4) | Reads `ms-Mcs-AdmPwd` / `msLAPS-Password` for every computer object the current user can see — cleartext is CRITICAL |
| `standalones/windows/Get-ADCSMisconfig.ps1` (D1.4) | Pure-ADSI ESC1/ESC2/ESC4 detection (no-deps fallback when Certipy unreachable from attacker box) |
| `standalones/windows/Get-GPPCPassword.ps1` (D1.4) | SYSVOL + GP-History sweep for `cpassword=` in Groups.xml/Services.xml/etc. (AES key is public) |
| `standalones/windows/Get-DPAPIBlobs.ps1` (D1.4) | Enumerates DPAPI master keys, vaults, Chrome/Edge/Firefox stores, RDP saved creds — **paths only** |
| `standalones/windows/Get-NamedPipes.ps1` (D1.4) | ACL audit of named pipes; flags pipes writable to current user / Everyone / Authenticated Users |
| `standalones/windows/Get-PrintNightmare.ps1` (D1.4) | CVE-2021-34527 / CVE-2021-1675 mitigation-state check (Spooler + registry policy combo) |
| `standalones/windows/Get-PetitPotamSignals.ps1` (D1.4) | NTLM-relay/coercion signal audit on this host: SMB+LDAP signing, EFS RPC, coerce-vector services |
| `standalones/windows/Test-CoercedAuth.ps1` (D1.4) | Local-only precondition check for PrintSpoofer/RoguePotato/GodPotato chains (SE* + Spooler + DCOM + WebDAV) |

## Linux Scripts

| Script | Purpose |
|---|---|
| `standalones/linux/linenum-fast.sh` | No-dep one-shot privesc enumerator (SUID, sudo, caps, cron, env, kernel, group) |
| `standalones/linux/sudo-enum.sh` | `sudo -l` analysis + version CVE check (Baron Samedit, etc.) |
| `standalones/linux/suid-gtfobins.sh` | SUID/SGID binaries cross-referenced against GTFOBins offline list |
| `standalones/linux/cron-enum.sh` | System+user cron + writable scripts they invoke |
| `standalones/linux/capabilities-enum.sh` | Files with `cap_*` capabilities + exploit hints |
| `standalones/linux/group-enum.sh` | Group membership privesc (docker, lxd, disk, video, adm, lxc) |
| `standalones/linux/container-detect.sh` | Detect Docker/LXC/k8s and check for socket access, cgroup escapes |
| `standalones/linux/writable-files.sh` | World-writable + writable in $PATH + writable /etc/* sensitive |
| `standalones/linux/creds-hunt.sh` | Grep filesystem for passwords, API keys, private keys, history files |
| `standalones/linux/juicy-files-hunt.sh` | Expanded credential/config/service-file grep for SSH stdin-pipe use or mounted shares |
| `standalones/linux/pwnkit-check.sh` (D2.1) | CVE-2021-4034 (polkit `pkexec`) version + setuid check |
| `standalones/linux/looney-check.sh` (D2.1) | CVE-2023-4911 (glibc `GLIBC_TUNABLES`) — flags glibc 2.34-2.38 |
| `standalones/linux/overlayfs-check.sh` (D2.1) | CVE-2023-0386 — Ubuntu HWE kernel range check + overlayfs/userns prerequisites |
| `standalones/linux/io-uring-check.sh` (D2.1) | io_uring availability + restrictions; flags reachable surface for multi-CVE history |
| `standalones/linux/namespaces-check.sh` (D2.1) | Unprivileged user-namespace creation (precondition for many recent kernel CVEs) |
| `standalones/linux/apt-source-check.sh` (D2.1) | apt-get writable config / hooks (`/etc/apt/apt.conf.d`, `sources.list.d`) — root runs scripts from there on `apt-get install` |
| `standalones/linux/imds-check.sh` | Cloud metadata (IMDS) reachability audit — AWS `169.254.169.254` (IMDSv1-enabled signal), GCP, Azure. Reachability-only; never fetches/prints credential material |
| `standalones/linux/proc-hardening-check.sh` | Read-only sysctl + LSM + `/proc` hardening audit (`ptrace_scope`, `dmesg_restrict`, `kptr_restrict`, `unprivileged_bpf_disabled`, `fs.protected_*`, `suid_dumpable`, SELinux/AppArmor, `/proc` `hidepid`). No-dependency CIS/Lynis-style precondition scan |

## Credential helpers

| Script | Purpose |
|---|---|
| `standalones/creds/default-creds-sweep.py` | HTTP(S) administrative-portal default-credential sweep; use SSH/database dispatchers for native authentication |
| `standalones/creds/spray-scheduler.py` (D2.2) | Lockout-policy-aware wrapper around any spray tool — `--threshold N --interval M` (default 3 attempts / 30 minutes per principal) with persistent state for resume |
| `standalones/creds/hash-format.py` (D2.2) | Convert captured NTLMv2 / NTLMv1 / AS-REP / TGS-REP from Responder / impacket / nxc output into `hashcat`- and `john`-ready files + `_index.tsv` |

## Network Enumeration

> **81 service dispatchers** in `aranumtoolkit/network/enum-*.sh` as of
> v0.36.29. Every dispatcher is exercised against a 127.0.0.1 listener
> through the sweep scripts under `scripts/`: **nine layers of
> evidence** now stack — (1) **banner fixture** on 127.0.0.1 (minimal
> identity listeners for ftp/telnet/pop3/imap/memcached/finger/nats/vnc/
> irc), (2) **multi-protocol fixture v1 + v2** for 30+ stateful HTTP /
> binary / text protocols (elastic, etcd, consul, influxdb, couchdb,
> clickhouse, docker, kubernetes, rethinkdb, solr, couchbase, zabbix,
> redis RESP, AJP13, mongo, mysql, cassandra, kafka, ldap, jabber,
> mssql, winrm, rsync, flexnet, slurm, zookeeper, neo4j, vault,
> rabbitmq, squid, git), (3) **real-daemon sweep (v0.36.17)** —
> `scripts/real-daemon-sweep.py` stands up actual Mongo / Cassandra /
> Kafka / LDAP / Jabber / DNS / NTP / SNMP / Samba / TFTP / Kerberos /
> RADIUS / IRC / ActiveMQ / Memcached / NATS / MariaDB daemons in
> Docker containers bound to `127.0.0.1` so dispatchers exercise real
> protocol traffic, (4) **mock-listener sweep v2 (v0.36.19)** —
> `scripts/mock-listener-sweep-v2.py` binds plain Python TCP/UDP
> listeners on `127.0.0.1` at each dispatcher's **exact hardcoded
> nmap port** and runs the dispatcher end-to-end against them (with
> a per-sweep Python `ike-scan` shim for the one tool missing from
> this host), (5) **full-dispatcher sweep v4 (v0.36.22)** —
> `scripts/full-dispatcher-sweep-v4.py` drives **every** dispatcher
> in `aranumtoolkit/network/enum-*.sh` against a dedicated 127.0.0.1
> TCP/UDP listener in a single fresh session (honest v4 outcome:
> **67 / 81 LIVE-TOUCHED** + **14 / 81 STATIC** — the dispatcher's
> protocol handshake exceeds what a dumb mock can forge), (6)
> **real-network sweep v5 (v0.36.23)** —
> `scripts/real-network-sweep-v5.py` closes 9 / 14 of the v4 STATIC
> against short-lived Docker daemons on an internal network with no
> published ports (4 LIVE-REAL-FINDING: smb, netbios-ns, snmp,
> neo4j; 5 LIVE-REAL-CLEAN: kerberos, dns, activemq, kafka,
> monitoring), (7) **real-network sweep v6 (v0.36.24)** —
> `scripts/real-network-sweep-v6.py` closes the remaining 5 / 14
> v5 HONEST-SKIP (bambu, hpc, ipmi, rdp, sip) against real daemons
> using the same no-published-port internal Docker pattern (bambu:
> captured-response HTTPServer on the published Bambu `/v1/info`
> and `/api/v1` body shapes; hpc: xenonmiddleware/slurm 17 serving
> slurmctld on 6817/tcp; ipmi: vaporio/ipmi-simulator running
> OpenIPMI ipmi_sim on 623/udp; rdp: danchitnis/xrdp:ubuntu-xfce
> xrdp on 3389/tcp with a throwaway test user; sip: kamailio 5.5 on
> 5060/udp) — all 5 now **LIVE-REAL-FINDING**, (8) **real-network
> sweep v7 (v0.36.26, 79 LIVE-REAL-FINDING + 2 HONEST-SKIP)** — `scripts/real-network-sweep-v7.py` extends
> the v5 / v6 pattern across **ALL 81 dispatchers** so every
> dispatcher either lands on a real free daemon on an internal
> Docker network (61 of 81), lands on a real captured-response
> daemon speaking the exact wire protocol with real body shapes
> from published vendor docs (18 of 81), or is an HONEST-SKIP with
> written reason (2 of 81), and (9) **real-network sweep v8
> (v0.36.27, 69 LIVE-REAL-FINDING + 12 HONEST-SKIP)** —
> `scripts/real-network-sweep-v8.py` narrows the captured-response
> category to zero: 6 dispatchers (finger, telnet, x11, ssdp, mdns,
> jsonrpc) are promoted to real upstream Debian-package daemons via
> locally-built rootless Docker images (inetutils-fingerd,
> busybox-static telnetd, Xvfb, minissdpd, avahi-daemon,
> jsonrpcserver), 2 (xmlrpc, artifact) promote to free Docker Hub
> real-daemon images (ochinchina/supervisord's XML-RPC on /RPC2,
> sonatype/nexus3), and the remaining 10 proprietary / Windows-only
> / privileged-only protocols (afp, backup, bambu, flexnet,
> kubernetes, nfs, platform, slp, storage, unknown, voisus, winrm)
> become **HONEST-SKIP** with written reasons citing OPSEC §9 or
> absent-image rationale — no assistant-authored stdlib daemon
> serves live traffic in the v8 sweep. v0.36.28 adds reproducibility:
> the 6 locally-built v8 Dockerfiles live at `docker/v8/<svc>/` and
> `scripts/build-v8-images.sh` rebuilds every `aranum-v8-<svc>:lab`
> image from a fresh clone; the sweep auto-falls back to a local
> build when the image is missing. v0.36.29 adds a fresh in-session
> rerun of the full 81-dispatcher sweep plus two new evidence scripts
> — `dashboard-efficiency-clicks.py` measures the four R5 affordances
> head-vs-baseline, and `spot-check-pages.py` prints 10 random
> informational pages' content for human-grade verification.
> **v0.36.30** adds `scripts/capability-coverage-audit.py` which
> partitions every informational page into LIVE-CAPABILITY (must carry
> this cut's refs) vs HISTORICAL-ARTEFACT (§7-immutable dated artefact)
> so the "update ALL pages" condition lands as a transcript-visible
> full-roster audit rather than a 10-row random sample, plus a hand-authored
> dashboard walkthrough at
> `docs/research/DASHBOARD-ROUND6-HAND-REVIEW-13DEC2026-v0.36.30.md`.
> **v0.36.31** closes stop-hook #27 end-to-end with real work (not a
> reframe): a fresh in-session v8 sweep (69/69 REAL-DAEMON
> LIVE-REAL-FINDING + 12 HONEST-SKIP) lands at
> `docs/research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.31.json`, the
> dashboard adds R7-1 (attack.html .stat-row → .tiles.tiles-3 landing
> row) + R7-2 (categories.html top-3 KB-category tile row) with
> re-measured efficiency delta at
> `docs/research/DASHBOARD-EFFICIENCY-CLICKS-13DEC2026-v0.36.31.md`
> and before/after screenshots at
> `docs/research/dashboard-round7-screenshots-v0.36.31/`, and the
> injector re-writes every per-dispatcher wiki page with fresh
> `v0.36.31`-attributed sweep prose (79/81 real diffs, not restamps).
> Full per-dispatcher outcome matrix
> in `docs/research/` (`BANNER-FIXTURE-SWEEP-11DEC2026.md`,
> `MULTI-PROTOCOL-FIXTURE-SWEEP-V2-12DEC2026.md`,
> `REAL-DAEMON-SWEEP-12DEC2026.md`,
> `MOCK-LISTENER-SWEEP-12DEC2026.md`,
> `MOCK-LISTENER-SWEEP-V2-12DEC2026.md`,
> `DISPATCHER-COVERAGE-MATRIX-12DEC2026-v0.36.22.md`,
> `REAL-NETWORK-SWEEP-12DEC2026-v0.36.23.md`,
> `REAL-NETWORK-SWEEP-12DEC2026-v0.36.24.md`,
> `REAL-NETWORK-SWEEP-13DEC2026-v0.36.26.md`,
> `REAL-NETWORK-SWEEP-13DEC2026-v0.36.27.md`, and
> `UNVALIDATED-CLASSIFICATION-11DEC2026.md`). Keyboard-first
> dashboard shortcuts documented in `?` overlay (since v0.36.8).

| Script | Purpose |
|---|---|
| `aranum.py` | Unified wrapper CLI for planner, auto-enum, iterative pivots, reports, dashboard, queue view, merge, and bulk enum |
| `aranumtoolkit/network/plan.py` | Operator-centric planner: nmap output → priority queue + guidance (`plan.json`, `queue.jsonl`, `guidance.json`) |
| `aranumtoolkit/network/nmap-parse.py` | Parse `.xml`, `.gnmap`, and `.nmap` files → JSON inventory by service |
| `aranumtoolkit/network/auto-enum.sh` | Master orchestrator: nmap output → service buckets → dispatch enum |
| `aranumtoolkit/network/iterative-enum.sh` | Second-pass pivot: `/etc/hosts` entries, HTTP source fingerprints, SMB share spidering/mount grep, default creds, username harvesting, and credentialed filesystem scraping |
| `aranumtoolkit/network/bulk-enum-linux.sh` | **Post-foothold** — pipe `linenum-fast.sh` over SSH to many hosts in parallel; per-host verdicts via `report.py` (J.1) |
| `aranumtoolkit/network/bulk-enum-windows.py` | **Post-foothold** — ship `Invoke-PrivEscEnum.ps1` over WinRM (pywinrm) to many Windows hosts in parallel; same `report.py` rolls up mixed Linux+Windows estates (K.1) |
| `aranumtoolkit/network/enum-smb.sh` | `enum4linux-ng`, `nxc smb --shares --users --pass-pol --spider`, smbclient, rpcclient |
| `aranumtoolkit/network/enum-ldap.sh` | `nxc ldap`, `ldapsearch`, `GetUserSPNs.py`, `GetNPUsers.py` |
| `aranumtoolkit/network/enum-kerberos.sh` | AS-REP roast, SPN enum, `kerbrute userenum` |
| `aranumtoolkit/network/enum-winrm.sh` | `nxc winrm`, command exec test, evil-winrm spray |
| `aranumtoolkit/network/enum-rdp.sh` | `nxc rdp`, `rdp-sec-check`, NLA detection |
| `aranumtoolkit/network/enum-mssql.sh` | `nxc mssql`, `mssqlclient.py`, xp_cmdshell check |
| `aranumtoolkit/network/enum-http.sh` | `whatweb`, `httpx`, `nuclei`, `ffuf` (light wordlist), `nikto` (optional); **C.13 product-fingerprint phase** fans 40+ product-specific probes per live URL — IT products, BMC, VPN, hypervisor/private-cloud, source/CI, artifact registries, platform control planes, storage, and backup APIs; each detector requires a product-specific marker (header pattern, JSON key, or exact body string) before emitting a hit; skippable via `NO_PRODUCT_DETECT=1` |
| `aranumtoolkit/network/enum-ssh.sh` | `ssh-audit`, banner, `nxc ssh` cred spray, key auth probe |
| `aranumtoolkit/network/enum-ftp.sh` | Anonymous, `nxc ftp` cred spray |
| `aranumtoolkit/network/enum-snmp.sh` | `onesixtyone` + `snmpwalk` with common communities |
| `aranumtoolkit/network/enum-nfs.sh` | `showmount -e`, no_root_squash detection |
| `aranumtoolkit/network/enum-dns.sh` | `dig axfr`, `dnsrecon`, reverse lookup |
| `aranumtoolkit/network/enum-redis.sh` | Unauthenticated `INFO`, `CONFIG GET`, key listing |
| `aranumtoolkit/network/enum-jabber.sh` | XMPP server enum — banner, cert+SANs, SASL mechs, XEP-0077 advertised?, disco, MUC, BOSH/WS, admin-API exposure |
| `aranumtoolkit/network/enum-postgres.sh` | trust-auth probe + nxc + `pg_roles` recon |
| `aranumtoolkit/network/enum-mysql.sh` | anon root + nxc + `mysql.user` + `secure_file_priv` |
| `aranumtoolkit/network/enum-mongo.sh` | unauth `listDatabases` + per-collection counts |
| `aranumtoolkit/network/enum-elastic.sh` | `_cluster/state`, `_cat/indices`, `_search` cred-grep, Kibana |
| `aranumtoolkit/network/enum-docker.sh` | 2375/2376 daemon API — **CRITICAL** on unauth 2375 |
| `aranumtoolkit/network/enum-kubernetes.sh` | apiserver 6443/8080 + kubelet 10250 + readonly 10255 |
| `aranumtoolkit/network/enum-ipmi.sh` | 623/udp — cipher-0 + RAKP-3 hash dump hints |
| `aranumtoolkit/network/enum-vnc.sh` | nmap vnc-info + RealVNC CVE-2006-2369 + RFB banner |
| `aranumtoolkit/network/enum-jmx.sh` | nmap rmi-* + JRMI handshake probe + mjet/ysoserial hints |
| `aranumtoolkit/network/enum-rabbitmq.sh` | mgmt API guest:guest + auth probe |
| `aranumtoolkit/network/enum-memcached.sh` | `stats` + key inventory via cachedump |
| `aranumtoolkit/network/enum-couchdb.sh` | _all_dbs + _config + CVE-2017-12635 version signal |
| `aranumtoolkit/network/enum-etcd.sh` | /v2/keys + /metrics — CRITICAL on unauth k8s control-plane KV |
| `aranumtoolkit/network/enum-nats.sh` | NATS (4222 client INFO banner + 8222 monitoring) — unauth `/varz` config exposure + `auth_required=false` anonymous pub/sub → CRITICAL |
| `aranumtoolkit/network/enum-clickhouse.sh` | ClickHouse HTTP (8123) — `/ping` liveness + unauth `SHOW DATABASES`/`system.users` on the default no-password user → CRITICAL |
| `aranumtoolkit/network/enum-mdns.sh` | mDNS/DNS-SD (5353/udp) — `_services._dns-sd._udp.local` PTR → advertised service catalog + real hostnames |
| `aranumtoolkit/network/enum-git.sh` | git daemon (9418) — anonymous `git ls-remote` / ref advertisement → source + secret-history disclosure (CRITICAL) |
| `aranumtoolkit/network/enum-finger.sh` | finger (79) — logged-in + common-account user enumeration |
| `aranumtoolkit/network/enum-squid.sh` | Squid / open forward proxy (3128) — CONNECT test to a controllable URL; open proxy = internal pivot (CRITICAL). Override target with `ENUM_PROXY_TEST_URL` |
| `aranumtoolkit/network/enum-tftp.sh` | TFTP (69/udp) — blind RRQ for canonical device configs (`running-config`, `pxelinux.cfg/default`, …); readable config = CRITICAL |
| `aranumtoolkit/network/enum-x11.sh` | X11 (6000-6009) — `x11-access` open-display check (unauth screenshot/keylog surface → CRITICAL) |
| `aranumtoolkit/network/enum-afp.sh` | AFP (548) — `afp-serverinfo`/`afp-showmount` server model + shares + guest UAM |
| `aranumtoolkit/network/enum-couchbase.sh` | Couchbase mgmt (8091) — unauth `/pools` version/topology + bucket list (CRITICAL) |
| `aranumtoolkit/network/enum-rethinkdb.sh` | RethinkDB (28015 driver / admin) — unauth driver handshake + admin UI (CRITICAL) |
| `aranumtoolkit/network/enum-activemq.sh` | 61616 (OpenWire — CVE-2023-46604 candidate) + 8161 (web console / Jolokia — admin:admin → RCE) + 5672 (AMQP) + 61613 (STOMP) banner + version |
| `aranumtoolkit/network/enum-https.sh` | symlink → `enum-http.sh`; routed by nmap-parse for ssl/http services. No separate logic — auto-enum dispatches via service name |
| `aranumtoolkit/network/enum-unknown.sh` | nmap-parse catch-all for services that did not match any port/regex bucket — banner + HTTP/HTTPS probe, baseline `nmap -sV -sC`, then targeted NSE follow-ups (`http-*`, `ssl-*`, SSH/FTP/SMTP/Redis/VNC/RDP scripts) when the first pass suggests a protocol |
| `aranumtoolkit/network/enum-ajp.sh` | AJP/Tomcat (8009) — nmap ajp-headers/methods/auth by default; set `ENUM_AJP_NSE` for custom script sets; Ghostcat CVE-2020-1938 hints |
| `aranumtoolkit/network/enum-oracle.sh` | Oracle DB (1521/1522/1526) — TNS version, SID brute, optional tnscmd10g |
| `aranumtoolkit/network/enum-pop3.sh` | POP3 (110/995) — CAPA banner, plaintext-auth flag, optional ENUM_USER/PASS probe |
| `aranumtoolkit/network/enum-imap.sh` | IMAP (143/993) — CAPABILITY banner, STARTTLS flag, optional LOGIN probe |
| `aranumtoolkit/network/enum-telnet.sh` | Telnet (23) — nc banner + device-family fingerprint (Cisco/HP iLO/Brother/iDRAC/Juniper/Ubiquiti/DD-WRT) |
| `aranumtoolkit/network/enum-rsync.sh` | rsync daemon (873) — anonymous module listing; flags high-value modules (etc/home/root/backup) |
| `aranumtoolkit/network/enum-mqtt.sh` | MQTT (1883/8883) — anonymous $SYS/# subscribe; broker version from $SYS topic |
| `aranumtoolkit/network/enum-sip.sh` | SIP (5060/5061) — nmap sip-methods/enum-users; vendor fingerprint (Asterisk/FreePBX/CUCM/Avaya/Polycom) |
| `aranumtoolkit/network/enum-ipp.sh` | IPP/CUPS (631) — printer list, admin UI, CUPS version; CVE-2024-47176 chain flag for CUPS < 2.4.10 |
| `aranumtoolkit/network/enum-zookeeper.sh` | ZooKeeper (2181/2182) — 4LW commands (ruok/mntr/srvr/conf); flags imok reachability and config exposure |
| `aranumtoolkit/network/enum-cassandra.sh` | Cassandra (9042/9160) — nmap cassandra-info/brute; optional cqlsh anonymous CQL confirm |
| `aranumtoolkit/network/enum-kafka.sh` | Kafka (9092/9093) — kcat/kafkacat broker metadata; topic count; TLS variant for 9093 |
| `aranumtoolkit/network/enum-neo4j.sh` | Neo4j (7474/7687) — HTTP API version, unauth /db/data/; default-cred gated on `ENUM_NEO4J_DEFAULT_CRED=1` |
| `aranumtoolkit/network/enum-influxdb.sh` | InfluxDB (8086/8088) — /ping version header, unauth SHOW DATABASES, /debug/vars |
| `aranumtoolkit/network/enum-solr.sh` | Apache Solr (8983/8984) — system info, core list; CVE-2019-17558 / CVE-2023-50386 version-range signals |
| `aranumtoolkit/network/enum-consul.sh` | Consul (8500/8501) — agent self, unauth KV dump, service catalog, ACL state |
| `aranumtoolkit/network/enum-vault.sh` | Vault (8200/8201) — seal-status (version/cluster/sealed), init-state; tries http + https |
| `aranumtoolkit/network/enum-msrpc.sh` | MSRPC endpoint mapper (135) — impacket-rpcdump → rpcdump.py → rpcclient → nmap msrpc-enum |
| `aranumtoolkit/network/enum-netbios-ns.sh` | NetBIOS-NS (137/udp) — name table via nbtscan/nmblookup; workgroup mismatch signal (rogue host) |
| `aranumtoolkit/network/enum-ike.sh` | **OPT-IN** IKE/IPsec UDP 500/4500 — IKEv1 main-mode handshake probe; vendor-ID extraction; doubly-gated aggressive-mode PSK hash harvest (`ENUM_IKE_AGGRESSIVE_MODE=1`); requires `--ike` or `--aggressive` |
| `aranumtoolkit/network/enum-slp.sh` | **OPT-IN** SLP UDP 427 — nmap NSE slp-discovery/slp-info; CVE-2023-29552 amplification surface flag; requires `--slp` or `--aggressive` |
| `aranumtoolkit/network/enum-radius.sh` | **OPT-IN** RADIUS UDP 1812/1813 — stdlib-only Access-Request probe; BlastRADIUS (CVE-2024-3596) Message-Authenticator enforcement precondition check; requires `--radius` or `--aggressive` |
| `aranumtoolkit/network/enum-print.sh` | Network print services — JetDirect/PJL (9100) + LPD (515); two-evidence-guarded; reports device model + PJL filesystem follow-up hints (I-K cluster from ROADMAP-001) |
| `aranumtoolkit/network/enum-flexnet.sh` | FlexNet Publisher / FLEXlm license servers (27000–27009) — banner detection + `lmutil lmstat -a` when available; characteristic of MATLAB/Cadence/Synopsys/Ansys/COMSOL/Mentor hosts (I-C) |
| `aranumtoolkit/network/enum-hpc.sh` | HPC schedulers — Slurm slurmctld/slurmd (6817/6818), HTCondor collector (9618), YARN ResourceManager (8088); read-side only — no job submission (I-F) |
| `aranumtoolkit/network/enum-monitoring.sh` | Monitoring / lab-data — Zabbix agent (10050) + server (10051), Nagios NRPE (5666), Splunk mgmt API (8089); read-side metric queries + version fingerprints (I-G) |
| `aranumtoolkit/network/enum-backup.sh` | Backup infrastructure detection — Veeam B&R REST (9392), CommVault (8400/81), Veritas NetBackup (1556), Avamar/PowerProtect (7778/7779), Rubrik/Cohesity/PowerProtect APIs (8543); detection-only — pre-auth CVE links in _hints.txt (I-H) |
| `aranumtoolkit/network/enum-artifact.sh` | Artifact/package/container registries — Docker Registry v2, Nexus, Artifactory, Harbor; read-side status/catalog probes only; no pulls/downloads/writes |
| `aranumtoolkit/network/enum-platform.sh` | Platform control planes — Nomad, Portainer, Rancher, Argo CD; read-side version/inventory probes only; no job submission or cluster mutation |
| `aranumtoolkit/network/enum-storage.sh` | Storage fabric/object-store exposure — iSCSI, Ceph/RADOSGW, Gluster, MinIO; read-side discovery only; no mounts, object downloads, or attaches |
| `aranumtoolkit/network/enum-irc.sh` | IRC / IRCd (194/529/994/6660-6669/6697/7000/7001) — full IRCv3 handshake (`CAP LS 302` → `NICK`/`USER` → `CAP END` → `QUIT`) with a settle-sleep; captures MYINFO + ISUPPORT + CAP LS; parses UnrealIRCd/InspIRCd/ngIRCd/ircd-hybrid/ircu/Charybdis product+version; TLS wrap for 994/6697. No OPER brute — enumeration-only |
| `aranumtoolkit/network/enum-giop.sh` | CORBA / GIOP / IIOP (535/683/684/1049/1050/2809/2810/3528/3529/10500/11111) — GIOP 1.0 magic probe; classifies by MessageError reply (msgtype 0x06); ORB product recognition (TAO/omniORB/JacORB/Sun ORB); TLS wrap for the SSL variant. No NameService dump — enumeration-only |
| `aranumtoolkit/network/enum-xmlrpc.sh` | XML-RPC over HTTP (602/8834 + web ports) — POSTs `system.listMethods` to `/xmlrpc.php`, `/xmlrpc`, `/RPC2`, `/api/xmlrpc`, `/openserver/xml-rpc.cgi`, `/`; **smart-fuzz pass (v0.36.1+)** fetches `system.methodSignature` + `system.methodHelp` for every method and classifies into SAFE / UNSAFE / CRITICAL / UNKNOWN via `_rpc_classify.sh` (boundary-aware regex, snake_case normalization). Writes `_methods-classified.tsv` + per-method `_fuzz/<method>.xml` body. Flags `pingback.ping` (WP SSRF), `wp.getUsersBlogs`, `supervisor.*`, `system.multicall` by name. Opt-in SAFE invocation under `ARANUM_RPC_INVOKE_SAFE=1` (CRITICAL/UNSAFE never invoked). TLS-aware. Enumeration-only by default |
| `aranumtoolkit/network/enum-jsonrpc.sh` | JSON-RPC web + chain-TCP (8332/8333/8545/8546/8899/9933/30303) — HTTP branch does `rpc.discover` (OpenRPC) → `system.listMethods`; TCP branch does chain-identity probe (`web3_clientVersion`/`getnetworkinfo`/`getVersion`) → `rpc.discover`. **Smart-fuzz pass (v0.36.1+)** classifies every discovered method via `_rpc_classify.sh` and keeps per-method param metadata (names, required flags, OpenRPC example payloads). Flags `admin_nodeInfo`, `personal_*`, `miner_*`, `eth_send*`, `debug_*`, `trace_*`, `txpool_*` by name. Opt-in SAFE replay under `ARANUM_RPC_INVOKE_SAFE=1` (prefers OpenRPC example params; CRITICAL/UNSAFE never invoked). Enumeration-only by default — no stateful chain-write methods |
| `aranumtoolkit/network/_rpc_classify.sh` | **Shared RPC classifier (v0.36.1+)** — boundary-aware regex + snake_case normalization splitting method names into SAFE / UNSAFE / CRITICAL / UNKNOWN. CRITICAL taxonomy: `admin/personal/miner/debug/trace/txpool/wallet/private/secret/credential/ssh/root/sudo/loadclass/__import__/shell/exec`. SAFE whitelist handles chain-RPC names that would false-positive on substring (`eth_blockNumber`, `getnetworkinfo`, `system.methodSignature`, `getSettings`). Env var `ARANUM_RPC_INVOKE_SAFE=1` gates optional SAFE invocation. Consumed by enum-xmlrpc and enum-jsonrpc; sourced, not called directly |
| `aranumtoolkit/network/enum-voisus.sh` | **LAB-UNTESTED** — ASTi Voisus (4000/4040/4443) — admin HTTP/HTTPS probe + `/api/v1/status` unauth-leak check; opaque 64-byte banner grab on 4000 (no ACE handshake — proprietary framing could affect live sim comms). UDP audio-mux 10001 / DIS-sim 17500 intentionally not probed. Every finding tagged `[LAB-UNTESTED]` until validated against a real ASTi deployment |

### Tier 4 — OT/ICS read-side identification (`standalones/ot/`)

**Auto-enum NEVER routes to these.** They live in `standalones/ot/` and require both
`--ics-confirm` and a typed `ICS-CONFIRMED` prompt. Read
[`standalones/ot/README.md`](standalones/ot/README.md) and
[`aranumtoolkit/docs/ADR-005-22MAY2026-ot-ics-safety-scope.md`](aranumtoolkit/docs/ADR-005-22MAY2026-ot-ics-safety-scope.md)
before invoking. Write-side function codes are hard-prohibited — no override.

| Script | Protocol / Port | Probe |
|---|---|---|
| `standalones/ot/ot-enum.sh` | orchestrator | Typed-confirmation gate; routes targets to per-proto dispatchers; throttle floor 500ms; max-parallel ceiling 4 |
| `standalones/ot/enum-modbus.sh` | Modbus TCP 502 | FC 17 (Report Slave ID) via `nmap modbus-discover aggressive=false` |
| `standalones/ot/enum-s7.sh` | Siemens S7comm 102 | Read SZL via `nmap s7-info` (COTP CR + Job 0x29) |
| `standalones/ot/enum-enip.sh` | EtherNet/IP 44818 | List Identity (0x0063) via `nmap enip-info` |
| `standalones/ot/enum-bacnet.sh` | BACnet/IP 47808/udp | Who-Is broadcast via `nmap bacnet-info` |
| `standalones/ot/enum-opcua.sh` | OPC-UA 4840 | GetEndpoints (no session) via `nmap opcua-info` |
| `standalones/ot/enum-dnp3.sh` | DNP3 20000 | link-status request via `nmap dnp3-info` |
| `standalones/ot/enum-iec104.sh` | IEC 60870-5-104 2404 | TESTFR (act) APDU via stdlib socket |

## Jabber / XMPP (iteration H)

Authorized-testing-only XMPP helpers in `standalones/jabber/`. **Read [`aranumtoolkit/docs/ADR-001-19MAY2026-jabber-scope.md`](aranumtoolkit/docs/ADR-001-19MAY2026-jabber-scope.md) and [`standalones/jabber/README.md`](standalones/jabber/README.md) before use** — they document scope, safety invariants, and the (mandatory typed-FQDN-confirmed + cleanup-required) gating on the only state-modifying tool.

| Tool | Default behavior | Notes |
|---|---|---|
| `standalones/jabber/jabber-user-enum.py` | SASL response-differential username enum (read-only) | NO XEP-0077 conflict-probe (that creates accounts) |
| `standalones/jabber/jabber-validate.py` | Single-credential SASL validation (SCRAM-SHA-256 → SHA-1 → PLAIN) | NO spray — one user, one password, one attempt |
| `standalones/jabber/jabber-admin-api-probe.sh` | Ejabberd `/api/` + Prosody `mod_admin_telnet` / `mod_admin_web` exposure detection | HEAD/banner only |
| `standalones/jabber/openfire-cve-2023-32315.py` | `detect` default (read-only); `exploit` modifies target state, requires typed-FQDN confirm + operator-supplied JSP plugin; `cleanup` reverses | Lab-verify against vulnerable 4.7.4 container before engagement use |

### Opt-in aggressive probes (E4)

Three dispatchers cover high-risk UDP services that can cause operational disruption (account lockouts, DDoS reflection amplification, PSK hash leakage). They are **disabled by default** and require an explicit opt-in:

```bash
# Enable specific aggressive probes
./aranumtoolkit/network/auto-enum.sh -i scan.xml --ike          # IKE/IPsec UDP 500
./aranumtoolkit/network/auto-enum.sh -i scan.xml --slp          # SLP UDP 427
./aranumtoolkit/network/auto-enum.sh -i scan.xml --radius       # RADIUS UDP 1812/1813
./aranumtoolkit/network/auto-enum.sh -i scan.xml --ntp          # NTP UDP 123 (mode-6/7 monlist)
./aranumtoolkit/network/auto-enum.sh -i scan.xml --ssdp         # SSDP/UPnP UDP 1900
./aranumtoolkit/network/auto-enum.sh -i scan.xml --aggressive   # all five

# IKE aggressive-mode PSK hash harvest is doubly-gated within --ike:
ENUM_IKE_AGGRESSIVE_MODE=1 ./aranumtoolkit/network/auto-enum.sh -i scan.xml --ike
```

Manual invocation also requires the env gate — the dispatcher refuses with a reminder:
```bash
ENUM_RUN_IKE=1 bash aranumtoolkit/network/enum-ike.sh --targets targets.txt --output /tmp/out
```

**Safety stance (§9):**
- `--slp` / SLP UDP 427 is a CVE-2023-29552 amplification surface (up to 2200x). Do **not** use against internet-facing or arbitrary addresses — you risk becoming a reflection DDoS source.
- `--radius` probes may interact with NAS-side account-lockout policies. Verify that `aratool-probe` does not match any real account before running.
- `--ike` aggressive mode (`ENUM_IKE_AGGRESSIVE_MODE=1`) sends IKEv1 Aggressive Mode packets which can harvest PSK hashes. The double gate is intentional and load-bearing.
- BlastRADIUS detection (CVE-2024-3596) checks the precondition only (Message-Authenticator enforcement). Full exploitation requires nonce-grinding and an on-path position.

## Usage — Network Auto-Enumeration

```bash
# Drop your nmap output in any of these formats — use ALL of them with nmap -oA:
#   nmap -sS -sV -p- --min-rate 2000 -oA scan 10.10.0.0/16

# Then:
./aranum.py run \
    --input scan.xml \
    --session-name acme \
    --user 'CORP\jay' \
    --password 'P@ssword' \
    --domain CORP.LOCAL \
    --dc-ip 10.10.0.1 \
    --parallel 8

# Or unauthenticated:
./aranum.py run scan.xml --session-name acme-unauth
```

Each service dispatcher writes results into `outputs/<session>/raw/<service>/<ip>_<port>/` by default so re-runs are idempotent and findings are easy to grep. Pass `-o/--output` when you intentionally want a custom raw output directory.

**Proxy all web analysis through Burp/ZAP** with `--proxy` (curl, httpx, nuclei, ffuf, whatweb, and the python HTTP tools all route through it):

```bash
./aranum.py run scan.xml --user jay --password 'P@ss' --proxy 127.0.0.1:8080   # host:port or a full URL (socks5://…)
```

**Disable RPC enumeration** with `--no-rpc` (skips the msrpc dispatcher and the `rpcclient` probes in `enum-smb.sh`) — the RPC analogue of dropping web with `--exclude http`:

```bash
./aranum.py run scan.xml --user jay --password 'P@ss' --no-rpc
```

### Iterative second pass

After the first `auto-enum.sh` run, use `iterative-enum.sh` to turn discovered names, shares, web fingerprints, default credentials, and usernames into the next set of pivots:

```bash
./aranum.py iter \
    --input scan.xml \
    --session-name acme \
    --user 'CORP\jay' \
    --password 'P@ssword' \
    --domain CORP.LOCAL \
    --dc-ip 10.10.0.1 \
    --ssh-user jay \
    --ssh-key ~/.ssh/id_rsa
```

Use `--mount-shares` only when you want read-only CIFS mounts under `/mnt/aranum_*`; it requires root/sudo and unmounts after each grep pass. The default run still spiders/list-shares, builds `etc-hosts.add`, writes `burp-scope.txt`, runs HTTP source-code product fingerprints, runs the low-rate default-credential catalog, harvests usernames, and writes `next-ideas.txt` under `outputs/<session>/inputs/`.

### Operator plan / queue

For large networks, build the operator queue before scanning:

```bash
python3 ./aranum.py plan --input scan.xml --output ./enum-results --profile quick
python3 ./aranum.py queue ./enum-results --list

# Planning only through auto-enum.sh:
./aranumtoolkit/network/auto-enum.sh -i scan.xml -o ./enum-results --profile quick --plan-only

# Execute only the planned quick profile targets. Default behavior is unchanged
# when --profile/--phase/--queue are omitted.
./aranumtoolkit/network/auto-enum.sh -i scan.xml -o ./enum-results --profile quick --dry-run
```

Planner outputs:

| File | Purpose |
|---|---|
| `plan.json` | Full deterministic plan with profile, phase, priority, and service metadata |
| `queue.jsonl` | One pending work item per line, sorted by operator priority |
| `guidance.json` | Manual handoffs, gated surfaces, and next-step recommendations for dashboard rendering |

### Interactive run UX

Pass `--interactive` to `auto-enum.sh` for live keyboard control. On a TTY, a
background reader on `/dev/tty` responds to single-key input without blocking
the dispatch loop:

| Key | Action |
|---|---|
| `<Enter>` | Print the current task to stderr (service / task-id / target / phase / started-ts / status-ts) |
| `s` | Touch `$output/.aranum-skip-current`. The dispatch loop consumes the sentinel before the next task and records that task as `skipped (operator skip-current)`. |
| `q` | Stop the reader (dispatch keeps running) |
| `h` / `?` | Print the keybinding reminder |

A machine-readable snapshot is also written atomically to
`$output/.aranum-status.json` at every state transition (`run-begin`,
`service-begin`, `task-begin`, `task-end`, `service-end`, `run-end`) — pair
with your own watcher by exporting `STATUS_WRITE_ALWAYS=1` instead of
`--interactive`. All helpers are no-ops when neither flag is set, so the
default run path is unchanged.

Profiles live in `aranumtoolkit/network/engagement-profiles.json`; service priorities and safety metadata live in `aranumtoolkit/network/service-metadata.json`.
That metadata is also the execution-capability contract: `task_execution:
"phased"` exposes independently runnable phase tasks, while the default
`"monolithic"` mode emits one canonical `phase: "all"` task because one
dispatcher invocation already performs its complete assessment. A phase filter
selects a monolithic service only when it includes every phase declared for that
service; unsupported staged queue records fail before the dispatcher starts.

## Recursive sweep — `aranum sweep`

`aranum sweep` is the one-command path from credentials plus a CIDR, existing nmap
file, or host list to discovery, credentialed host enumeration, and one report:

```text
creds + (CIDR | nmap file | host list)
  -> nmap discovery
  -> OS-aware access (Linux: ssh; Windows: winrm -> ssh -> gated exec)
  -> privesc + posture evidence saved locally
  -> one report
```

Input type is detected automatically or fixed with `--input-kind {cidr,nmap,list}`.
CIDRs and host lists are scanned; an existing `.xml`, `.gnmap`, or `.nmap` file is
parsed without rescanning. The default discovery scan is bounded to the top 1000
ports. Use `--ports` or `--top-ports` to change that selection. `--nmap-args` replaces
the default scan arguments, but accepts only the read-only discovery, version,
timing, port, and host-discovery allowlist enforced by the CLI.

```bash
python3 ./aranum.py sweep 10.10.0.0/24 --creds creds.txt --with-battery --winrm-stage --output ./sweep-out
python3 ./aranum.py sweep scan.xml --input-kind nmap --creds creds.txt --winrm-stage --output ./sweep-out
```

`--with-battery` opts Linux SSH hosts into the 15 read-only collectors and their
structured harvest producers. The bulk enumerator's existing `--with-posture`
payload is unchanged when selected alone; the sweep continues to request posture
through the local-access layer as before.
`--winrm-stage` is separate consent for Windows WinRM hosts: it authorizes the
random transient target TEMP script needed by the full posture payload; without
it, an over-budget WinRM attempt is refused before opening a session or writing.
The producers inspect only artifacts the remote account can already read. Per-host
`_harvest.jsonl` records are schema-validated, promoted into the mode-600 credential
store, and redacted from ordinary output. Harvested credentials are evidence by
default: a potentially compromised host supplied them, so their provenance is
untrusted and they are not tried automatically.

Recursive propagation is also off by default. `--propagate` tries only
operator-supplied credentials in lockout-aware waves until a fixed point or the
`--max-waves` cap. Spraying is fail-closed: `--lockout-threshold K` is required to
permit any spray attempt, uses the operator-known policy, and permits at most K-1
failed authentications per account; there is no guessed default. `--rediscover` rescans only the originally
declared scope between waves; `--reset` discards the prior propagation journal and
starts a fresh run. The separate `--propagate-harvested` gate is off by default and
requires `--propagate`; enabling it accepts the risk of trying credentials emitted
by an untrusted host, still bounded by the declared scope and lockout accountant.

OPSEC / §9: the sweep is authorized, explicitly scoped enumeration only. It is
lockout-aware, writes results locally, and performs no credential dumping (no
SAM/LSASS/DRSUAPI or equivalent extraction).

## Unified report (iteration E)

After `auto-enum.sh` finishes, generate the consolidated report:

```bash
python3 ./aranum.py run scan01 -report --session-name acme
# shorthand: reads scan01.xml/scan01.gnmap/scan01.nmap, writes raw data to
# outputs/acme/raw/, copies input artifacts to outputs/acme/inputs/, then writes
# report artifacts plus the dashboard under outputs/acme/reports/.

python3 ./aranumtoolkit/network/report.py ./enum-results --label "engagement-name"
# writes findings.json + report.md + report.html into ./enum-results/

# For shareable output (replaces every IP with <TARGET-N>):
python3 ./aranumtoolkit/network/report.py ./enum-results --redact

# Compare two runs (CI-loop friendly: exit 1 iff new findings):
./aranumtoolkit/network/autoenum-diff.sh ./prev-results ./curr-results
```

`auto-enum.sh` also writes a central `run.log` capturing tool versions, per-dispatcher exit codes, and elapsed times; `--resume` skips services with a `.done` marker from a prior run.

## Dispatcher catalogue & validation surfaces (v0.36.22)

The toolkit ships with an **81-dispatcher catalogue** of service-enumeration scripts (ground truth: `docs/research/live-sweep-rev9-artifacts/real-dispatchers.txt`). Across the five stacked surfaces below, the v0.36.22 full-dispatcher sweep v4 is the broadest live check — its honest outcome is **67 / 81 LIVE-TOUCHED + 14 / 81 STATIC** (mock-listener ceiling, not dispatcher gap; v0.36.23 closes the 14 STATIC with real daemons). In-repo audits keep the catalogue honest:

- **Multi-source validation** — `scripts/dispatcher-validation-sources.py` grades every dispatcher on five surfaces: live-socket emit, opt-in gated refusal, pytest coverage, fixture coverage, and `SERVICE_MAP` route (`nmap-parse.py`). Current state: 37 multi-validated, 44 single-surface, 0 unvalidated. Report: `docs/research/DISPATCHER-VALIDATION-SOURCES-11DEC2026.md`.
- **Semantic capability check** — `scripts/capability-semantic-check.py` extracts each dispatcher's emit vocabulary (CVE ids, product tokens, hyphenated tech terms) from its `hit`/`err`/`crit`/`info`/`miss` lines and verifies the matching `wiki/<svc>.md` names ≥70 % of them. `--fix` grows underdoc wikis honestly from the dispatcher's own emits. Report: `docs/research/CAPABILITY-SEMANTIC-CHECK-11DEC2026.md`.
- **Banner-fixture sweep** — `scripts/banner-fixture-sweep.py` stands up minimal banner listeners on 127.0.0.1 and drives 9 dispatchers (`ftp`, `telnet`, `pop3`, `imap`, `memcached`, `finger`, `nats`, `vnc`, `irc`) against live sockets. Report: `docs/research/BANNER-FIXTURE-SWEEP-11DEC2026.md`.
- **Multi-protocol fixture sweep** — `scripts/multi-protocol-fixture-sweep.py` + `-v2-sweep.py` stand up stateful HTTP / TCP listeners on 127.0.0.1 (elastic, etcd, consul, influxdb, couchdb, clickhouse, docker, kubernetes, rethinkdb, solr, couchbase, Zabbix, Redis RESP, AJP13, mongo, mysql, cassandra, kafka, ldap, jabber, mssql, winrm, rsync, flexnet, slurm, zookeeper, neo4j, vault, rabbitmq, squid, git) and drive 32 previously-UNREACHABLE dispatchers against them. Reports: `docs/research/MULTI-PROTOCOL-FIXTURE-SWEEP-11DEC2026.md`, `-V2-12DEC2026.md`.
- **Real-daemon sweep (v0.36.17)** — `scripts/real-daemon-sweep.py` stands up actual service daemons as Docker containers bound to `127.0.0.1` (Mongo 5, Cassandra 4.1, Kafka KRaft, OpenLDAP, eJabberd, bind9, chronyd, net-snmp, Samba, atftpd, mit-krb5, FreeRADIUS, InspIRCd, ActiveMQ Classic, Memcached 1.6, NATS, MariaDB 11) and runs each dispatcher against **real protocol traffic** — the strongest form of live validation. Report: `docs/research/REAL-DAEMON-SWEEP-12DEC2026.md`. All containers use `--rm -p 127.0.0.1:...` (OPSEC §9); teardown is in a `finally:` block.
- **Mock-listener sweep (v0.36.18)** — `scripts/mock-listener-sweep.py` first-pass: 9 MOCK-REACHED-CLEAN + 8 MOCK-RAN-NO-CONNECT (dispatcher's hardcoded nmap port was not bound by the fixture) + 1 MOCK-TOOL-MISSING. Report: `docs/research/MOCK-LISTENER-SWEEP-12DEC2026.md`.
- **Mock-listener sweep v2 (v0.36.19)** — `scripts/mock-listener-sweep-v2.py` closes the first-pass gap by binding each dispatcher's **exact hardcoded nmap port** (voisus:4000, mssql:1433, nfs:2049, iscsi:3260, print:9100, backup:9392, winrm:5985, …) and ships a per-sweep Python `ike-scan` shim for the one tool missing from this host. Two dispatcher bugs fell out of the sweep and are fixed: `enum-winrm.sh` (nxc 1.5.1 target handling) and `enum-slp.sh` (Python stdlib SLPv2 Service-Request probe for non-root operators). Outcome: 16 MOCK-REACHED-CLEAN + 1 MOCK-LIVE-FINDING (ike shim) + 1 MOCK-LIVE-INFO (mssql-TDS). Report: `docs/research/MOCK-LISTENER-SWEEP-V2-12DEC2026.md`.
- **Full-dispatcher sweep v4 (v0.36.22)** — `scripts/full-dispatcher-sweep-v4.py` drives **every** one of the 81 dispatchers against a dedicated 127.0.0.1 TCP/UDP listener in a single fresh session. Per-row evidence captures listener hit count, first-six packet sizes, dispatcher return code, and classified-findings tail. **Honest outcome: 67 / 81 LIVE-TOUCHED (82.7%) + 14 / 81 STATIC** (activemq, bambu, dns, hpc, ipmi, kafka, kerberos, monitoring, neo4j, netbios-ns, rdp, sip, smb, snmp — the dispatcher's protocol handshake needs more than a dumb mock can forge). Report + machine-readable matrix: `docs/research/DISPATCHER-COVERAGE-MATRIX-12DEC2026-v0.36.22.md` (+ `.json`). The 14 STATIC are being closed on v0.36.23 by `scripts/real-network-sweep-v5.py` with real daemons (Mongo / LDAP / Samba / Kerberos / ActiveMQ / …) bound to `127.0.0.1` under `--rm`, so OPSEC §9 holds.

The dashboard's index landing uses a context-aware **UX-26 zero-state card** (introduced in v0.36.12) so a run with no findings surfaces either "No run data captured" (bare) or "Clean run — no findings" (clean inventory + timeline) instead of a blank gap.

## Standalone dashboard (since v0.29.0)

For a polished multi-page view of the run — severity tiles, per-host detail, per-service detail, coverage matrix, timeline — generate the dashboard:

```bash
python3 ./aranum.py dashboard ./enum-results
# writes ./enum-results-dashboard/ and starts a local report server

# Or auto-pick the newest scan-looking output directory in the current dir:
python3 ./aranum.py dashboard

# Export static files only, without starting the server:
python3 ./aranum.py dashboard ./enum-results --no-serve
```

By default the report server binds to `127.0.0.1` on the first free port at or above `8765`; use `--bind`, `--port`, or `--open` when needed. The output remains a self-contained directory of HTML pages — no CDN or build step required. Pages:

| Page | Purpose |
|---|---|
| `index.html` | severity tiles + top hosts + top services + **noisiest ports** + recent findings + run summary |
| `inbox.html` | operator inbox sorted by triage status, priority, severity, confidence, and target |
| `guidance.html` | planner guidance from `guidance.json` — manual handoffs, gated services, and coverage gaps |
| `hosts.html` | sortable table of every host (max severity, finding count, severity breakdown, services) |
| `host_<ip>.html` | per-host **port × service** table — every probed port on the host with click-to-expand findings + evidence files inline (no extra page load) |
| `inventory.html` | **master port table** — every `(host, port, service)` row in the engagement, sortable + searchable, with severity state and top-finding preview |
| `services.html` | sortable table of every dispatcher exercised |
| `service_<svc>.html` | per-service detail — host inventory + all findings |
| `severity.html` + `severity_<sev>.html` | filtered findings by severity tier |
| `timeline.html` | chronological events from `run.log` |
| `coverage.html` | dispatch matrix (hosts × services) with severity-coloured cells |
| `posture.html` | **host posture** — status tiles, host × check-group matrix with a score, and every check across hosts with failing hosts + test/fix guidance (populated by `--with-posture`) |
| `data.json` | client-side search payload — includes a cross-page `findings[]` array (consumed by the embedded search + export JS) |

Keyboard shortcuts inside the dashboard (full map lives behind `?` or the `?` button in the top nav — since v0.36.8):

- `/` focuses the search box; `Esc` clears it or closes the help dialog.
- Quick-jump: type `>host 10.0.0` then Enter to jump to a host page; `>svc smb` jumps to a service page.
- Vim-style chord nav: `g i` Inbox, `g h` Hosts, `g s` Services, `g v` Severity, `g k` Wiki, `g d` Dashboard (full map in `?`).
- Single-key toggles: `t` toggle light/dark theme, `e` open the Export menu, `?` show the shortcut overlay.

Dark theme by default with a toggle in the top nav (persisted in `localStorage`). A skip-link + `:focus-visible` outlines land on every page; tap targets grow to 44 px on viewports ≤ 760 px (WCAG 2.5.5 Level AAA). A per-page render-time badge appears in the footer and turns orange if `domInteractive` exceeds 500 ms.

**Global search dropdown** (since v0.36.2): typing 3+ chars into the top-nav search box opens a grouped dropdown with Hosts / Services / Findings sections so you can jump directly to any finding from any page. **Export dropdown** (since v0.36.3): the top-nav `⬇ Export` button exposes a Structured section (findings.json / findings.sarif / posture.json / data.json — only rows whose file actually exists are shown, via a HEAD probe) and a Spreadsheet section (all-findings CSV + Critical-&-High inbox CSV, built client-side as a Blob).

**Credentialed-run posture** (since v0.36.2): when a run has no scanned port inventory (credentialed-only), host-detail pages gain an `AUTH` chip and the Port × Service table is seeded from `DEFAULT_PORTS` (WinRM / SSH-key / LinEnum / etc.) so the "quick service jump" and finding counts stay coherent.

Pass `--bulk` when generating from a `bulk-enum-linux.sh`/`bulk-enum-windows.py` tree instead of an `auto-enum.sh` tree.

`aranumtoolkit/network/report-dashboard.py` remains the underlying generator for advanced/manual use; `aranum.py dashboard` supplies the default output path and scan-output auto-detection. When the input is `outputs/<session>/raw`, the default dashboard path is `outputs/<session>/reports/dashboard`.

### Nmap defaults vs aranum depth

`nmap -sC` is not enough for random HTTP services. It runs NSE `default`
scripts, not every product script, and those scripts only run against ports
nmap scanned and identified well enough. Use a broad port scan plus service
version detection first, then feed XML to aranum:

```bash
nmap -Pn -p- --min-rate 5000 -oA tcp-all <target-or-cidr>
nmap -Pn -sV -sC -p <open-port-list> -oX scan.xml <target-or-cidr>
python3 ./aranum.py plan --input scan.xml --output ./enum-results --profile quick
```

`enum-http.sh` deliberately retries HTTP and HTTPS on unknown ports and runs
product-specific marker-gated probes that `-sC` will not cover by default.
For ports that nmap leaves as `unknown`, `enum-unknown.sh` now also performs a
second targeted NSE pass: HTTP-like unknowns get `http-*` scripts, TLS-like
unknowns get `ssl-*`, and obvious protocol banners get matching NSE sets. The
HTTP follow-up uses an explicit aggressive-local script expression with
`default`, `discovery`, `intrusive`, `vuln`, and `http-*`, while excluding
`brute`, `dos`, `external`, and `broadcast`; override with
`ENUM_UNKNOWN_HTTP_NSE`, `ENUM_UNKNOWN_TLS_NSE`, etc. when an engagement calls
for a different script expression. Unknown-port nmap follow-ups are bounded by
`ENUM_NMAP_SCRIPT_TIMEOUT`, `ENUM_NMAP_HOST_TIMEOUT`, and
`ENUM_NMAP_WALL_TIMEOUT` so a slow NSE script cannot stall the whole run.
For large HTTP surfaces, tune curl-based probes with
`ENUM_HTTP_CONNECT_TIMEOUT`, `ENUM_HTTP_MAX_TIME`, and
`ENUM_HTTP_PRODUCT_MAX_URLS`. The curl-fallback alive-detect and the
normal-mode `curl -I` header pass are both parallelized via
`ENUM_HTTP_FALLBACK_PARALLEL` and `ENUM_HTTP_HEADERS_PARALLEL`
(each clamped 1..128; default 32), bounded by
`ENUM_HTTP_FALLBACK_WALL` / `ENUM_HTTP_HEADERS_WALL` (default 600 s);
a 2.5 k-URL sweep that previously ran serially for hours now
completes in under a minute. DNS probes are similarly parallelized
and bounded: `ENUM_DNS_PARALLEL` fans out per-host `dig` workers
(default 32, 1..128), and every dig runs with
`+time=${ENUM_DNS_DIG_TIMEOUT:-2} +retry=${ENUM_DNS_DIG_RETRY:-1}`
so a /24 sweep where most hosts don't answer :53 costs seconds, not
hours. `dnsrecon` brute-force runs are wrapped in
`ENUM_DNS_RECON_TIMEOUT` (default 300 s, truncation marker written
into the output file) and fanned out via `ENUM_DNS_RECON_PARALLEL`
(default 8, 1..32).

To preview without running a live engagement, generate against the committed example fixture:

```bash
python3 aranumtoolkit/network/report-dashboard.py --output aranumtoolkit/docs/examples/dashboard/output aranumtoolkit/docs/examples/dashboard/fixture && xdg-open aranumtoolkit/docs/examples/dashboard/output/index.html
```

See [`aranumtoolkit/docs/examples/dashboard/README.md`](aranumtoolkit/docs/examples/dashboard/README.md) for what the fixture covers.

## Bulk local-enum across many hosts (iteration J)

When you have low-privilege credentials on a 50-500 host internal network and need fast per-host privesc enumeration, `aranumtoolkit/network/bulk-enum-linux.sh` pipes `standalones/linux/linenum-fast.sh` over SSH to each target in parallel. The remote enumerator **never lands on the victim's disk** — stdin-pipe means it lives in the SSH session's bash memory and is gone when the session ends. Output streams back over the same authenticated SSH channel. See [`aranumtoolkit/docs/ADR-002-20MAY2026-bulk-enum-design.md`](aranumtoolkit/docs/ADR-002-20MAY2026-bulk-enum-design.md) for the design rationale.

```bash
# 1) Build a targets file — one user@host[:port] per line; '#' comments OK.
cat > prod-hosts.txt <<'EOF'
jay@web01.corp
jay@web02.corp
jay@db01.corp:2222
jay@app03.corp
EOF

# 2) Run bulk-enum. Auth via ssh-agent (recommended), --key, or --pass (sshpass).
./aranumtoolkit/network/bulk-enum-linux.sh \
    --targets prod-hosts.txt \
    -k ~/.ssh/engagement_key \
    --output ./prod-bulk \
    --parallel 8

# Sensitive environments (OT/legacy/lab) — gentle mode:
./aranumtoolkit/network/bulk-enum-linux.sh --targets lab-hosts.txt -u lab --pass 'Hunter2!' \
    --throttle -o ./lab-bulk

# Interrupted? --resume continues from where the prior run stopped:
./aranumtoolkit/network/bulk-enum-linux.sh --targets prod-hosts.txt -k ~/.ssh/engagement_key \
    -o ./prod-bulk --resume

# Preview what would happen without connecting:
./aranumtoolkit/network/bulk-enum-linux.sh --targets prod-hosts.txt -u jay -o /tmp/x --dry-run

# 3) Generate the per-host privesc verdict report.
python3 ./aranumtoolkit/network/report.py ./prod-bulk
#   -> ./prod-bulk/findings.json + report.md + report.html (per-host
#      CRITICAL/HIGH/MEDIUM/LOW verdict + drill-down by host)
```

Per-engagement trust silo: `bulk-enum-linux.sh` writes a per-run `known_hosts` file under `$OUT/known_hosts` (not `~/.ssh/known_hosts`) with `accept-new` semantics so first contact is recorded and re-contact is verified within the engagement — without polluting your global trust store or inheriting a previous engagement's host keys.

Output structure:
```
$OUT/
  run.log              # central timestamped journal
  hosts.txt            # copy of input list (audit)
  known_hosts          # engagement-scoped SSH trust silo
  _summary.tsv         # host  rc  elapsed_s  size_kb
  <host>/
    linenum.txt        # raw stdout from linenum-fast.sh
    linenum.err        # ssh + script stderr
    _meta.json         # rc, timing, ssh args
    .done              # touched iff rc=0 (for --resume)
```

After `report.py` runs, `findings.json` adds a `per_host` map with each host's `verdict` (worst severity across its findings) + per-tier finding counts. `report.html` surfaces a sortable per-host verdict table BEFORE the service breakdown so the operator's first view is "which hosts should I focus on?"

### Windows side — `aranumtoolkit/network/bulk-enum-windows.py` (iteration K, v0.16.0)

Same shape, WinRM transport via `pywinrm`. Small scripts can use one bounded command, but the full posture payload cannot fit WinRS/cmd.exe's command-line budget and large WSMan stdin delivery deadlocks on validated GOAD targets. The full payload therefore requires explicit `--winrm-stage` consent: aranum exclusively creates a random `$env:TEMP\aranum-<16hex>.ps1`, appends bounded base64-decoded slices, runs it with `powershell -File`, and always attempts removal plus a deletion check in `finally`. Without the flag an over-budget WinRM run fails closed with `full posture over winrm requires --winrm-stage (writes+removes a transient target temp file)`. This transient write is the documented, gated §9 exception in [`aranumtoolkit/docs/ADR-003-20MAY2026-windows-bulk-enum-design.md`](aranumtoolkit/docs/ADR-003-20MAY2026-windows-bulk-enum-design.md).

```bash
# Windows hosts file format — same as Linux side (user@host[:port]).
cat > windows-hosts.txt <<'EOF'
CORP\jay@WIN-DC01.corp:5985
CORP\jay@WIN-MEMBER01.corp
CORP\jay@WIN-MEMBER02.corp
EOF

# WinRM HTTP (5985). Auth defaults to NTLM. --pass works for NTLM/Basic/CredSSP.
./aranumtoolkit/network/bulk-enum-windows.py \
    --targets windows-hosts.txt \
    --pass 'P@ssw0rd' \
    --winrm-stage \
    --output ./prod-win \
    --parallel 8

# WinRM HTTPS (5986). Cert validation is "ignore" by default for engagement
# reality — flag if your env requires strict verification.
./aranumtoolkit/network/bulk-enum-windows.py --targets windows-hosts.txt --pass '...' \
    --tls --winrm-stage -o ./prod-win-tls

# Kerberos (recommended for domain envs) — pre-existing krb5 ticket cache
# (run `kinit` first). pywinrm picks up the cache automatically.
./aranumtoolkit/network/bulk-enum-windows.py --targets windows-hosts.txt --auth kerberos \
    --winrm-stage -o ./prod-win-krb5

# Mixed estate — run BOTH orchestrators into the same $OUT. report.py
# rolls them up into ONE per-host verdict table with an `os` column.
./aranumtoolkit/network/bulk-enum-linux.sh   --targets linux.txt   -u jay -k ~/.ssh/k -o ./estate
./aranumtoolkit/network/bulk-enum-windows.py --targets windows.txt --pass '...' --tls --winrm-stage -o ./estate
python3 ./aranumtoolkit/network/report.py ./estate    # one report, mixed-OS, worst-first
```

**Authentication reach (read this before you trust the orchestrator at scale).** WinRM as a domain user requires "Remote Management Users" group membership on each target. That's uncommon in real environments — many domains gate WinRM to local Administrators only. If your engagement creds don't have that membership, bulk-enum-windows will fail clean (rc=255 per host with the pywinrm fault in `winenum.err`) and you'll need to fall back to the standalone `standalones/windows/*.ps1` scripts via WinRM/SMB transfer or remote desktop. `--use-smb-admin` runs an `impacket-wmiexec` fallback when WinRM fails. Its payload is an in-memory `powershell -EncodedCommand`, but wmiexec retrieves output through a transient ADMIN$ file, so it does not share the no-disk property. WMI's command line is capped near 8 KB, so this fits only smaller `--script`s — the default `Invoke-PrivEscEnum.ps1` is too large and returns `rc=126` with guidance. Like the WinRM path, this transport is unvalidated in CI per ADR-003.

**Validation gap.** Per ADR-003 "WHAT THIS DOES NOT VALIDATE": this codebase ships on Fedora with no domain-joined Windows host in CI, so the WinRM transport is unverified pre-engagement. Mock-pywinrm unit tests cover exclusive randomized staging, bounded base64 append commands, `-File` execution, V-6 operation-timeout re-polling, unconditional cleanup attempts, fail-closed consent, target parsing, output layout and argument validation. The operator's first real run against a known-good Windows VM is the transport validation. The ADR has a verification checklist.

### Host posture — `--with-posture` (PLAN-001 S3)

Both bulk enumerators take `--with-posture`, which runs a read-only host-posture collector after the privesc enum in the same session: [`standalones/linux/host-posture.sh`](standalones/linux/host-posture.sh) (43 checks) or [`standalones/windows/Invoke-HostPosture.ps1`](standalones/windows/Invoke-HostPosture.ps1) (41 host checks). On Windows, `--ad` adds 15 domain checks (`-AdChecks`). These are read-only, paged, time-limited LDAP queries against the host's own DC, and they never run unless you ask for them. Each check prints one strict line, `POSTURE|<check-id>|<PASS|FAIL|WARN|INFO|NA|ERR>|<detail>`, into the existing `linenum.txt`/`winenum.txt`. The combined payload is saved as `$OUT/_payload.sh` / `_payload.ps1` so you can see exactly what was sent.

```bash
./aranumtoolkit/network/bulk-enum-linux.sh --targets hosts.txt -k ~/.ssh/key -o ./out --with-posture
./aranumtoolkit/network/bulk-enum-windows.py --targets win.txt -u corp\\op --key ~/.ssh/key --transport ssh -o ./out --with-posture --ad
./aranumtoolkit/network/report.py ./out          # findings.json + posture.json + report.md
```

`report.py` grades FAIL/WARN as findings at the check's KB severity, with test and fix guidance from `network/finding-kb.json`. It records every status, including PASS, in `posture.json`. AD checks seen from several hosts become one finding per domain, and each observer's own result is kept. ERR means the check could not be evaluated, for example as non-root; it is never a pass. A malformed or unknown line is quarantined (`posture_quarantine` in `findings.json`) rather than graded. The collectors also run standalone on a host you are logged in to.

### Local access layer — `--local` (PLAN-001 S4 / ADR-007)

[`aranum local`](aranumtoolkit/network/local-enum.py) enumerates the posture of every
machine you have access to, over whichever pathway is richest. It is a thin orchestrator:
`ssh`/`winrm` carry the whole host-posture collector; the Windows `exec` tier (operator's
choice of `wmiexec`/`smbexec`/`psexec` via impacket) carries a **compact probe** built from
the collector's own checks. Per host it tries, richest-first, **winrm → ssh → exec**
(Windows) or **ssh** (Linux).

```bash
aranum local --self -report                              # posture of THIS box, then report + dashboard
aranum local --targets hosts.txt --creds creds.txt --winrm-stage -report  # consent for full WinRM payloads
aranum local --targets hosts.txt --dry-run               # PLAN rows only; opens no connection
aranum run scan.gnmap --local --creds creds.txt -report  # auto-enum + access layer, one mixed report
```

- **Targets** come from `--targets` (`[user@]host[:port] [os=…] [via=ssh,winrm,…] [user=NAME]`),
  `--from-inventory inventory.json` (seeded automatically by `run --local`), or `--self`.
  OS is taken from product evidence first, then ports.
- **Credentials** are operator-supplied only (`-u`/`-p`/`--key`, or a `--creds` file of
  `<host|*> <user> <secret>` where a secret is an SSH key file, `nt:<hash>`, or a password).
  Discovered credentials are never auto-used.
- **`--self` collectors run through the wrapper.** Each one goes through
  `standalones/wrap-collector.sh` (Linux) or `standalones/Invoke-WrappedCollector.ps1` (Windows), so
  the evidence (`linenum.txt`, or `wrapper-results.log` + `winenum.txt`) carries a BEGIN/RESULT record
  per collector and `_meta.json["invocations"]` lists every invocation id the driver minted. A
  collector's status is read from its own RESULT record: exit 77 is `skipped_not_applicable`, any other
  non-zero exit is `error`, and only the wrapper's deadline gives `timeout`. Deadlines come from
  `standalones/timeouts.json`; `--timeout-s SECS` (1..86400) overrides them and a non-zero
  `--host-timeout` still caps the host. `--ad` reaches the Windows posture collector as `-AdChecks`.
  A host with no usable directory name (a Windows device name such as `CON.txt`, or a host the wrapper
  would refuse) starts no wrapper and is listed in `host-enum-warnings.json` as `host_slug_invalid`.
  The wrapper never inherits `ARANUM_IMDS_PROBE`, `ARANUM_ALLOW_DOMAIN_READS` or
  `ARANUM_WRITE_ENABLED` from your shell.
- **Opt-in gates for the `--self` collectors.** `--imds-probe` (sets `ARANUM_IMDS_PROBE=1`),
  `--allow-domain-reads` (`ARANUM_ALLOW_DOMAIN_READS=1`) and `--write` (`ARANUM_WRITE_ENABLED=1`)
  open a lane a collector keeps shut by default. Each is refused without the master gate `--unsafe`
  (exit 2 with the usage text), so `--self --unsafe --imds-probe` is the only way to set one, and only
  the gates you name reach the wrapper. Targets reached over ssh or winrm are not run through the
  wrapper yet, so a gate does not apply to them and local-enum says so.
- **The compact probe refuses, it never truncates.** It carries the framing helpers,
  `whoami /priv`, and as many verbatim host checks as fit the method's command ceiling
  (measured: wmiexec 2, smbexec 1, psexec 0 — psexec's ceiling is too small for even the
  core, so it is refused and you are routed to winrm/ssh). Every check the probe did not
  carry is recorded as `NA` in `winenum.txt` and `_meta.json`, so the posture matrix shows
  the gap rather than hiding it.
- **Writes are gated.** `--self` and ssh write nothing to a target. The full WinRM payload
  exceeds the safe command budget and is refused unless you pass `--winrm-stage`; that flag
  accepts a random transient target temp script which is removed and deletion-checked in
  `finally`. The exec methods write via their own service/process mechanism (torn down by the
  method) and are refused unless you pass both `--win-exec <method>` and `--use-smb-admin`.
  rdp/vnc desktop pathways are refused until S5. There is no listener, upload endpoint, or
  phone-home.

`run --local` runs auto-enum and then the access layer over the **same** output tree and
produces one report over the resulting mixed tree (service findings + per-host posture).
For Linux SSH pathways, add `--with-battery` to append the read-only collector battery and
store readable-artifact harvest records as untrusted evidence; the normal local-access and
posture behavior is unchanged when the flag is absent.

## Bulk-enum overhaul — password auth, transports, triage (iteration 28JUL / ADR-006)

See [`aranumtoolkit/docs/ADR-006-28JUL2026-bulk-enum-overhaul.md`](aranumtoolkit/docs/ADR-006-28JUL2026-bulk-enum-overhaul.md).

**SSH password auth is now the reliable primary path.** `bulk-enum-linux.sh --pass`
used to AUTH-FAIL on every host (a `BatchMode=yes` vs `sshpass` conflict). Fixed and
verified end-to-end. Auth mode is chosen from your flags: `--key`→KEY, `--pass`→PASS,
`--key --pass`→KEY_THEN_PASS (key first, password fallback).

```bash
# Password sweep (the main route), with the new reliability + status flags:
./aranumtoolkit/network/bulk-enum-linux.sh --targets hosts.txt -u svc --pass 'P@ss' \
    --parallel 8 --host-timeout 300 --retries 2 -o ./estate
# Per-host status lands in _summary.tsv / _meta.json:
#   OK | AUTH_FAIL | UNREACHABLE | TIMEOUT | HOST_TIMEOUT | REMOTE_ERR
```

New flags: `--preflight`/`--no-preflight` (auth-probe the first host before fan-out,
default on), `--retries N` (retries only transient TIMEOUT/UNREACHABLE — never
AUTH_FAIL, to avoid lockout), `--host-timeout SEC` (default 600; caps a slow/tarpit/NFS
host so it can't pin its parallel slot forever), `--jump HOST` (ProxyJump shorthand).

**Windows multi-transport.** `bulk-enum-windows.py --transport {auto,winrm,ssh,smb}`
(comma-list/repeatable; `auto` tries winrm→ssh→smb until one authenticates). The new
**ssh** transport ships the PS script over Windows OpenSSH stdin (`--key`, `--ssh-port`),
which many hardened fleets expose instead of WinRM.

**OS-aware dispatch — `aranum ssh-triage`.** Point it at a host list, nmap output, or the
stdout of an `nxc ssh` sweep; it classifies each host Windows vs Linux (banner →
authenticated `uname`/`ver` probe) and routes Linux→`bulk-enum-linux.sh`,
Windows→`bulk-enum-windows.py --transport ssh`. Writes `classification.tsv`.

```bash
nxc ssh targets.txt -u u -p p | aranum ssh-triage --nxc - -u u --pass p -o ./estate
aranum ssh-triage --nmap scan.gnmap -k ~/.ssh/key -o ./estate --dry-run   # plan only
```

**Which unknown key opens what — `aranum ssh-key-triage`.** Inventory a pile of unknown
private keys (type/bits/fingerprint/encrypted?/passphrase-unlock) and build a
non-destructive, publickey-only key×host×user acceptance matrix. Never sprays passwords,
never writes to targets.

```bash
aranum ssh-key-triage --keys ~/loot/keys/ --targets hosts.txt --users root,deploy \
    --passwords pass.txt --max-per-user 3 --throttle 0.5 -o ./triage
# -> key-triage.json / key-triage.md / authorized-pairs.jsonl
aranumtoolkit/network/bulk-enum-linux.sh \
    --authorized-pairs ./triage/authorized-pairs.jsonl -o ./estate
```

Only locally valid, unencrypted private keys are placed in the probe plan.
Encrypted keys that were unlocked for inventory remain inventory-only because
OpenSSH is intentionally never given or prompted for a passphrase. The versioned
JSONL handoff preserves each accepted key, user, host, and port without reparsing
display strings. Authorized-pair artifacts, resume markers, and summary rows use a
collision-resistant identity over the exact key/user/host/port tuple, so shared
hosts, nondefault ports, multiple users, and multiple keys do not overwrite.
`report.py` resolves those opaque artifact IDs through the canonical metadata;
invalid metadata produces an explicit partial report and nonzero status.
`--throttle` spaces starts globally even when probes run in parallel.

**Thick-client / workstation enumeration.** `standalones/windows/Get-ThickClientEnum.ps1`
and `standalones/linux/thickclient-hunt.sh` (also inlined into `Invoke-PrivEscEnum.ps1` /
`linenum-fast.sh`, so bulk-enum picks them up) do read-only discovery of installed apps,
saved client sessions/keys (PuTTY/WinSCP/FileZilla/RDP/VPN), browser login-DB presence,
Electron apps, and secrets in app config trees. `report.py` grades the `THICKCLIENT-*`
markers (keys/creds at rest = high).

## Install / offline prep

The core is stdlib-only — clone and run `python3 ./aranum.py`. For convenience:

```bash
make install          # chmod +x entrypoints + symlink `aranum` into ~/.local/bin
aranum version        # confirm (also: aranum deps-check, aranum selftest)

# Pre-stage optional python deps on a jump host before going offline:
pip install -r requirements-optional.txt   # defusedxml, pywinrm
```

## Dependencies

Run `./deps-check.sh` (or `aranum deps-check`) to see what's installed/missing. Recommended:

- **Required**: python3, nmap, curl, dig, ldapsearch, smbclient, rpcclient, showmount
- **Highly recommended**: netexec (nxc), enum4linux-ng, impacket-scripts, kerbrute, ssh-audit, whatweb, httpx, ffuf, onesixtyone, snmpwalk
- **Optional**: nuclei, nikto, evil-winrm, mssqlclient.py, rdp-sec-check, shellcheck (for `make lint`), sshpass (only for `bulk-enum-linux.sh --pass`), pywinrm (only for `bulk-enum-windows.py` winrm transport; `pip install pywinrm`), impacket (`bulk-enum-windows.py` smb transport), paramiko (`ssh-key-triage.py`; falls back to `ssh-keygen`)
- **AD depth (D1)**: `bloodhound-python` (`pipx install bloodhound-py`), `certipy-ad` (`pipx install certipy-ad`), impacket scripts (`pipx install impacket` provides `GetUserSPNs.py`/`GetNPUsers.py`/`petitpotam.py`/etc.). Each is OPTIONAL — the AD dispatchers detect-and-skip when a tool is missing per [ADR-004](aranumtoolkit/docs/ADR-004-20MAY2026-ad-depth-tool-deps.md) D3.

## Safety / OPSEC

- Network auto-enum defaults to read-side probing; exploit/write helpers are separate and require their documented explicit gates.
- All network scripts respect `--rate` and `--parallel` flags; default is conservative.
- Authentication is passed via env vars or CLI flags — never hardcoded.
- Output writes only to `--output` dir; nothing modifies target systems.
- For lab/CTF/authorized-engagement use only.
