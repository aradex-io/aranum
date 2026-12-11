# BRAINSTORM — Enterprise Services Not Yet Covered by aranum Dispatchers

- **Date:** 11DEC2026
- **Author:** session brainstorm (Opus 4.7)
- **Status:** candidate list for operator triage — not a plan
- **Sibling:** `docs/plans/PLAN-004-11DEC2026-dispatcher-coverage-expansion.md`
  (coverage expansion currently in flight)
- **Governance:** CLAUDE.md §1 (authorized testing only), §9 (safety / OPSEC
  invariants), ADR-005 (OT/ICS lane is closed to this effort)

---

## 1. Scope & method

**What counts.** Services that (a) appear on real enterprise internal networks
with non-trivial frequency, (b) expose a pre-auth or weak-credential read-only
surface that a lockout-aware, non-destructive probe can lift value from, and
(c) are not already dispatched by one of the 83 services registered in
`aranumtoolkit/network/service-metadata.json`. The focus is on orchestrator-
driven **auto-enum** reach, not standalone exploitation helpers.

**What doesn't.** Single-user desktop apps (Slack, Discord, Minecraft servers,
BitTorrent trackers), consumer IoT without enterprise deployment, pure
SaaS-only properties where the probe becomes an internet scan, and any
candidate whose pre-auth probe demands sending a byte that would be
interpreted as a write/command by the target protocol. Also excluded by
ADR-005: additional OT/ICS protocols beyond the already-gated Modbus/S7/
ENIP/BACnet/OPC-UA/DNP3/IEC-104 set in `standalones/ot/`.

**Rubric.** Candidates are ranked by `prevalence × severity × dispatchable_effort`.
Prevalence is "how often an engagement finds it"; severity is "what the
pre-auth read-only probe lifts" (banner vs. config vs. authenticated-tier
secrets); dispatchable_effort is how far the probe is from the existing
Bash/Python stdlib pattern used by the other 83 dispatchers.

**§9 bar.** No candidate in any tier may need `--write`/`--exploit`/`--rce` to
be useful. Every probe sketch below describes a byte sequence or HTTP verb
whose service-side side-effect is strictly read (identify / enumerate /
report config). Default-credential retrieval always routes through the
existing lockout-aware spray scheduler; it is never implied by the dispatcher
itself.

---

## 2. Tier 1 — High priority (ship next sprint)

Services with high enterprise prevalence, a clean read-only probe, and a
severity floor that justifies a dedicated dispatcher.

### 2.1 Saltstack Master (ZeroMQ 4505 pub, 4506 ret)
- **Deployment pattern.** SaltStack is the number-two Python config
  management tool after Ansible. Still common in VFX/media, finance,
  universities, and legacy SRE estates. Master-of-masters topology leaves a
  4505/4506 pair exposed on the internal "mgmt VLAN" more often than
  operators realize.
- **Attack surface.** CVE-2020-11651 (unauth `_prep_auth_info`/`_send_pub`)
  remains the pre-eminent entry; CVE-2020-16846, CVE-2021-25281..2 enlarged
  it. Pre-auth we can safely confirm the master is there via the ZeroMQ
  greeting (magic byte `0xFF` + 8-byte size + `0x7F` + protocol version),
  then walk away.
- **Dispatcher sketch.** Python stdlib `socket.connect()` to 4505, send 10
  bytes of the ZeroMQ `greeting`, read ≤64 bytes, assert the `0xFF ... 0x7F`
  shape, record the ZMTP minor version. Hit criteria: valid ZMTP greeting
  on 4505 or 4506. No PUB/SUB, no `saltutil.*`, no `cmd.run`. Severity:
  **CRITICAL** when both ports open and version falls inside
  CVE-2020-11651 or CVE-2021-25281 windows — version band is derived from
  ZMTP + the ret port's TLS vs. clearsalt behaviour, not from a
  salt-side call.
- **Priority rationale.** Cheap TCP probe; catastrophic severity when
  present and often missed by generic port scanners that call 4505
  "unknown".
- **Anchors.** CVE-2020-11651, CVE-2020-16846, CVE-2021-25281/25282.

### 2.2 JDWP — Java Debug Wire Protocol (8000, 8787, 5005, 9000 commonly)
- **Deployment pattern.** JVM dev leftover in prod — Tomcat/Jetty/Spring
  Boot/Weblogic with `-Xdebug -Xrunjdwp:transport=dt_socket,...` still
  listening. Very common on build/staging hosts that leaked into prod VLANs.
- **Attack surface.** Any JDWP-reachable TCP port is a pre-auth RCE: the
  protocol by design allows class loading, method invocation and arbitrary
  bytecode execution.
- **Dispatcher sketch.** Send the ASCII string `JDWP-Handshake` (14 bytes),
  expect the identical 14-byte echo. If echoed, report CRITICAL. Pull the
  `VirtualMachine.Version` reply (command set 1, command 1) to record the
  JVM version string — read-only. Never send `ClassType.InvokeMethod`,
  `ClassObjectReference.ReflectedType`, nor any bytecode-upload commands.
- **Priority rationale.** Trivial handshake, no auth, straight to RCE.
- **Anchors.** No CVE needed — the protocol itself is the exposure
  (Oracle JDK/OpenJDK JDWP docs).

### 2.3 EPMD — Erlang Port Mapper Daemon (4369/tcp)
- **Deployment pattern.** Any Erlang/Elixir stack: RabbitMQ (most common
  enterprise case), CouchDB, Riak, Ejabberd, Phoenix/Elixir apps, LeoFS.
  4369 is listed in `nmap-services` as `epmd` and is an extremely reliable
  fingerprint for "a BEAM VM lives on this host".
- **Attack surface.** EPMD itself returns a node registry (names + port of
  each live BEAM node). Combined with a known or guessable `.erlang.cookie`
  that's a trivial `erl -setcookie` remote shell (BEAM distribution 25672
  etc.) — out of scope for the dispatcher, but the node list is high-value
  intel for the next step.
- **Dispatcher sketch.** Send the EPMD `NAMES_REQ` packet (0x6E inside a
  big-endian 16-bit length frame), parse the newline-separated
  `name <node> at port <port>` reply. Record every node + its distribution
  port. Severity: **HIGH** (always — listing every BEAM node is operator
  intel); escalate to **CRITICAL** if any listed port + the default
  `monster`/`erlang`/`rabbit` cookie is still default (checked only via the
  existing lockout-aware scheduler, never the dispatcher itself).
- **Priority rationale.** One of the highest ROI probes we don't yet ship:
  four lines of code, reveals the full Erlang topology.
- **Anchors.** EPMD protocol spec; the RabbitMQ-cluster-with-default-cookie
  pattern is covered by multiple vendor advisories.

### 2.4 MSSQL Browser (SSRP, UDP 1434)
- **Deployment pattern.** Every multi-instance SQL Server host with the SQL
  Browser service running. Default on SQL Express, often default on
  developer / staging instances in prod networks. Companion to our existing
  `enum-mssql.sh` (which only probes the 1433/tcp side).
- **Attack surface.** One UDP byte (`0x02`) → unauth SSRP CLNT_UCAST_EX
  reply containing every SQL instance name, version, listen port, named-pipe
  path, and clustering flag. Historically a reflection-amplification vector
  (CVE-2021-1636 / CERT reports), so the probe must be **unicast-only**
  with a strict-mode destination filter.
- **Dispatcher sketch.** Stdlib `socket.SOCK_DGRAM` to each target's 1434/udp,
  send `\x02`, read ≤4096 bytes, parse the semicolon-delimited key/value
  blob (`ServerName`, `InstanceName`, `IsClustered`, `Version`, `tcp`,
  `np`, …). Register each named instance as a follow-up target for
  `enum-mssql.sh` on the discovered TCP port. Never fan out to a CIDR —
  the dispatcher hits the operator-scoped target list only.
- **Priority rationale.** One of the highest-value UDP probes in the game —
  unauth, cheap, reveals SID + version for every SQL instance; directly
  improves our existing SQL-side dispatcher.
- **Anchors.** [MC-SQLR] protocol spec; CVE-2021-1636; historical SSRP
  amplification reports.

### 2.5 Intel AMT / vPro (16992, 16993, 16994, 16995)
- **Deployment pattern.** Enterprise laptops/desktops with vPro BIOS; often
  provisioned by IT and forgotten. Still ubiquitous on Dell/Lenovo/HP
  management ranges and knowledge-worker VLANs.
- **Attack surface.** CVE-2017-5689 — AMT HTTP digest-auth accepts an
  empty response hash. Still unpatched on fleet-wide BIOS versions that
  predate the firmware remediation. Pre-auth we can safely fingerprint via
  the HTTP `Server: Intel(R) Active Management Technology` header and the
  `/index.htm`/`/logon.htm` body.
- **Dispatcher sketch.** HTTP GET `/` on 16992 (clear) and 16993 (TLS);
  pattern-match `Server: Intel(R) Active Management Technology` and
  capture the `AMT ##.##.##.####` version string; cross-reference against
  the CVE-2017-5689 fixed-build table. Also list whether AMT 16994/16995
  (SOL/IDE-R serial-over-LAN and IDE-redirect) accept TCP connect — do
  not negotiate them.
- **Priority rationale.** CVE-2017-5689 still finds targets; the probe is
  a pair of HTTP GETs.
- **Anchors.** CVE-2017-5689, Intel SA-00075.

### 2.6 IBM MQ (1414/tcp, plus listener variants 1415/1416)
- **Deployment pattern.** Financial services, logistics, insurance, legacy
  enterprise integration. Heavy in mainframe-connected estates. Default
  queue-manager names (`QM1`, `QUEUE.MANAGER.1`, `SYSTEM.DEF.*`) are
  practically universal in field engagements.
- **Attack surface.** Pre-auth banner + weak channel auth. Classic
  CVE-2020-4376/CVE-2023-29266 and the `SYSTEM.ADMIN.SVRCONN`-exposed
  channel pattern gives an auth-less MQI client on many deployments.
- **Dispatcher sketch.** Send the MQ TSH (Transport Segment Header):
  bytes `b"TSH \x00..."` with a magic initial packet and record the
  reply. Classify as IBM MQ by the TSH echo + a MQ-style version byte.
  Walk a short list of common channel names to see whose `MQCONN` reply
  is `CSQX*` auth rejected vs. accepted — the response differential is
  the pre-auth signal; no credentials are ever sent. Severity: **HIGH**
  when a default channel name accepts an anonymous MQCONN (i.e. the
  surface is reachable); never promote to CRITICAL without the operator
  running the dedicated `mqadmin`/`mqiclient` follow-up.
- **Priority rationale.** Underserved — most ops frameworks lump MQ under
  "unknown binary" and miss it entirely, yet in finance/logistics it's an
  always-present pivot.
- **Anchors.** CVE-2020-4376, CVE-2023-29266, CSI "SYSTEM.ADMIN.SVRCONN"
  tradition.

### 2.7 SAP NI — SAProuter / Dispatcher / HANA XSE (3299, 3200, 3600, 3xx13/15/17)
- **Deployment pattern.** Every SAP-running estate (very common in
  manufacturing, retail, utilities). SAProuter 3299 is often the only
  SAP port reachable from the attacker's network because it's deliberately
  used to pivot into the SAP back-end.
- **Attack surface.** SAProuter speaks a plaintext "NI" (Network Interface)
  protocol: send `ROUTE` command with a bogus route-string to pull back a
  version banner + reachability echo. Dispatcher ports leak kernel release
  + patch level. HANA XSE (3xx13/15/17) has the HANA web dispatcher
  response + pre-auth `/sap/hana/xs/docs/version` on many versions.
- **Dispatcher sketch.** For 3299, send a well-formed `NI_ROUTE` with a
  single-hop route pointing to the target itself + no payload; parse the
  version string from the error reply. For 3200/3600, send an `NI_PING`
  (`NI_RAW` with packet type 2) and record the dispatcher kernel version.
  For 3xx13/15/17, HTTPS GET `/sap/public/info` + `/sap/hana/xs/formLogin/`
  for version and tenancy fingerprint. No `/sap/bc/webrfc` / no RFC
  callbacks / no DIAG login.
- **Priority rationale.** SAP is huge, under-dispatchered, and the NI
  version string alone unlocks a large known-CVE backlog (10KBLAZE / "SAP
  RECON" CVE-2020-6287).
- **Anchors.** CVE-2020-6287 (RECON), CVE-2019-0344, Onapsis 10KBLAZE.

### 2.8 Puppet Server (8140, CA 8141, PuppetDB 8080/8081)
- **Deployment pattern.** Any Puppet-managed estate — enterprise ops, HPC,
  dev-tooling, financial infra. Autosign-enabled masters are a common
  misconfig.
- **Attack surface.** Pre-auth we can safely retrieve the CA cert chain
  (`/puppet-ca/v1/certificate/ca`) and probe `/status/v1/simple` for
  version. If `/puppet-ca/v1/certificate_statuses/*` is reachable without
  a client cert, the master is wide open. CVE-2020-7943 and the historic
  autosign.conf leakage patterns anchor the severity.
- **Dispatcher sketch.** TLS GET `/status/v1/simple` and
  `/puppet-ca/v1/certificate/ca` on 8140. Fingerprint by the Puppet-specific
  response header `X-Puppet-Version`. Attempt `/puppet-ca/v1/certificate_
  requests` as the identity-less user to see whether the CA refuses
  (expected) or serves (misconfigured — CRITICAL). Do not sign anything.
- **Priority rationale.** High prevalence; `nmap -sV` often mis-IDs Puppet
  as "generic HTTPS"; the Puppet-specific headers are an easy reliable
  fingerprint.
- **Anchors.** CVE-2020-7943, CVE-2022-36158, Puppet-CA auto-sign
  advisories.

### 2.9 Redfish / OOB management API (HTTPS 443, 8443)
- **Deployment pattern.** Modern iLO (Gen10+), iDRAC9+, Supermicro, Lenovo
  XClarity, Quanta, Huawei iBMC — every current-gen BMC speaks Redfish
  alongside IPMI. Often on a dedicated `mgmt-oob` VLAN but routinely
  reachable from the operator's engagement network.
- **Attack surface.** `/redfish/v1/` is specified as pre-auth. It leaks
  vendor, model, firmware version, and the enabled auth types. Default
  creds (`root:calvin`, `admin:admin`, `ADMIN:ADMIN`, `Administrator:
  Password`) remain disturbingly common. Known CVEs: iLO HPE SA-2022-1016,
  iDRAC CVE-2021-21506, Supermicro IPMI/Redfish weak-TLS.
- **Dispatcher sketch.** TLS GET `/redfish/v1/`, parse the JSON service
  root for `Vendor`, `ProductName`, `FirmwareVersion`, `Systems`,
  `Managers`, `SessionService`. Classify vendor by the `@odata.id` /
  OEM blocks. Never POST to `/SessionService/Sessions` from the
  dispatcher; default-cred retrieval routes through the lockout-aware
  spray scheduler.
- **Priority rationale.** BMC-centric; a single hit reveals vendor+model
  and feeds the HTTP product-fingerprint catalog for free.
- **Anchors.** HPE SA-2022-1016, CVE-2021-21506, Supermicro TLS/cred
  defaults.

### 2.10 RTSP (554, 8554 — IP camera / NVR control plane)
- **Deployment pattern.** Any physical-security vendor deployment (Axis,
  Hikvision, Dahua, Milestone, Pelco, Bosch), IP intercoms, medical-
  imaging carts, media production.
- **Attack surface.** Unauth RTSP `OPTIONS *` reveals vendor + firmware.
  `DESCRIBE rtsp://target/<path>` against a common path list (`/live`,
  `/h264`, `/stream1`, `/cam/realmonitor`, `/MediaInput/stream_1`,
  `/videoinput_1:0/mainStream`) enumerates reachable media endpoints
  without a credential. CVE-2021-36260 (Hikvision) and CVE-2021-33044
  (Dahua) anchor severity.
- **Dispatcher sketch.** Stdlib `socket` RTSP/1.0 `OPTIONS`; parse the
  `Server:` header; for a small path dictionary try `DESCRIBE` and record
  the verbatim RTSP reply code (200 vs. 401 vs. 404). Severity: HIGH
  when ≥1 path returns 200 without a WWW-Authenticate challenge.
- **Priority rationale.** Very common on segmented physical-security
  VLANs that operators reach from the corp VLAN by mistake. Low-cost,
  high-signal.
- **Anchors.** CVE-2021-36260, CVE-2021-33044.

### 2.11 Grafana (3000) — dedicated fingerprint + CVE gate
- **Deployment pattern.** Ubiquitous observability dashboard. Common on
  a `monitoring.corp` or `obs.<env>` VLAN; often administered by the SRE
  team with `admin:admin` left in place during install and never rotated.
- **Attack surface.** `/login` + `/api/health` reveal version; CVE-2021-
  43798 path traversal, CVE-2022-39328 race; `admin:admin` prevalence.
  Public endpoints `/public/img/fav32.png` (favicon) and `/api/datasources/
  proxy/` (SSRF class on older versions).
- **Dispatcher sketch.** HTTP GET `/api/health` for version; if version ≤
  `8.3.0` flag CVE-2021-43798 (plugin path traversal) as a precondition —
  don't actually request the traversal path. Fingerprint by favicon MMH3
  hash (default Grafana favicon is well-known). No login attempts from
  the dispatcher.
- **Priority rationale.** Dedicated dispatcher closes a persistent
  `enum-http.sh` gap because Grafana's first page is a SPA that the HTTP
  fingerprinter does not reliably match. Default-cred value is outsized.
- **Anchors.** CVE-2021-43798, CVE-2022-39328.

### 2.12 Jolokia — JMX-over-HTTP (common on 8080/8778/8161 and WAR paths)
- **Deployment pattern.** Any ActiveMQ/Tomcat/Jetty/WebLogic/Spring-Boot
  Actuator deployment. Jolokia is bundled with Spring Boot Actuator and
  with ActiveMQ's web console (we already scan for the ActiveMQ side, but
  Jolokia-elsewhere is unaddressed).
- **Attack surface.** Unauth `/jolokia/version` lists Jolokia version +
  the JMX endpoint; from there, unauth `/jolokia/list` enumerates every
  MBean. Classic chain to RCE via `deserialize` / `loadMBean` sinks —
  but as a read-only probe we stop at `list`.
- **Dispatcher sketch.** Over HTTP(S), GET `/jolokia/`, `/actuator/
  jolokia`, `/hawtio/jolokia/`, `/api/jolokia/`, `/jmx/`, parse the JSON
  for `request.type=version`. Classify by the embedded `agentType`,
  `secured`, and `protocol` fields. Pre-auth severity floor: HIGH; if
  `secured=false` → CRITICAL (MBean listing wide open).
- **Priority rationale.** Already seen on dozens of our own dashboard
  reports under HTTP product fingerprints, but no dedicated path
  dictionary; a focused probe raises coverage without changing the
  general http dispatcher.
- **Anchors.** CVE-2018-1000130 (Jolokia JNDI), CVE-2020-13933 (ActiveMQ
  Jolokia), Spring Boot Actuator misconfig patterns.

---

## 3. Tier 2 — Medium priority (next sprint but one)

### 3.1 Big-data / scheduling plane — Hadoop / Spark / Flink / Airflow / Hive
- **Ports.** NameNode 9870 (50070 legacy); DataNode 9864/50075; Hive
  Server2 10000/10001; Spark Master 7077 + UI 8080 + REST submit 6066;
  Flink JobManager 8081; Airflow 8080; Oozie 11000; Zeppelin 8080;
  Jupyter 8888; RStudio 8787.
- **Deployment.** Financial, healthcare, ad-tech, research. Extremely
  common with Yarn ResourceManager (already in `enum-hpc.sh`) but the
  rest of the stack isn't.
- **Surface.** HDFS WebUI anon; Spark REST submit (CVE-2022-33891);
  Flink JobManager unauth job-submit (CVE-2020-17519); Airflow default
  `airflow:airflow`; Jupyter token-less servers; Zeppelin unauth.
- **Dispatcher sketch.** Unified `enum-bigdata.sh` that fans out GETs on
  each port's identity path (`/dfshealth.html`, `/api/v1/applications`,
  `/overview`, `/api/experimental/pools`, `/api/kernelspecs`), and
  classifies by the JSON `clusterId` / `version` / `activeMaster` fields.
  Severity: HIGH per confirmed component.
- **Priority rationale.** Prevalence is high; each component on its own
  doesn't warrant a dispatcher, but one unified detector covers them all
  at low cost.
- **Anchors.** CVE-2022-33891 (Spark), CVE-2020-17519 (Flink), Airflow
  default cred, Jupyter tokenless, HDFS WebUI anon.

### 3.2 VPN edge appliances — Pulse/Ivanti, Fortinet SSL VPN, Cisco ASA WebVPN, GlobalProtect, Citrix Gateway, OpenVPN AS
- **Ports.** 443 (HTTPS) always; 10443 Fortinet alt; 500/4500/udp for the
  IPsec side (`enum-ike.sh` already gated).
- **Surface.** Well-known CVE windows per vendor: Ivanti CVE-2024-21893 /
  21887 / 24996; Fortinet CVE-2023-27997, CVE-2022-42475; Cisco ASA
  CVE-2020-3452, CVE-2018-0101; GlobalProtect CVE-2024-3400 / CVE-2020-
  2050; Citrix CVE-2023-4966 (Bleed).
- **Dispatcher sketch.** `enum-vpn-edge.sh` fingerprints by vendor via
  the HTTPS login page (Ivanti `/dana-na/auth/`, Fortinet `/remote/login`,
  Cisco ASA `/+CSCOE+/logon.html`, GlobalProtect `/global-protect/login.esp`,
  Citrix `/vpn/index.html`, `/netscaler/`). Parses the version hint
  (`X-Dell-BIOS`-equivalent vendor tokens) and anchors to the CVE
  calendar. Pure HTTP GETs.
- **Priority rationale.** HTTP product fingerprinter already covers some,
  but a vendor-aware dispatcher that tracks the CVE calendar explicitly
  gets us the "patched / unpatched" flag the operator needs. Moderately
  complex only because of vendor-detail breadth.

### 3.3 NETCONF / RESTCONF / gNMI (830 ssh, 443 https, 9339 grpc)
- **Deployment.** Modern network-device management. Juniper, Cisco IOS XE/
  XR, Arista, Nokia, Huawei. Enterprise campus and service-provider lab
  gear.
- **Surface.** NETCONF-over-SSH `<hello>` exchange leaks YANG model names
  and NETCONF capabilities. RESTCONF `/restconf/data/ietf-netconf-
  monitoring:netconf-state` returns capability list unauth on common
  misconfigs. gNMI `Capabilities` RPC over TLS reveals vendor+release.
- **Dispatcher sketch.** SSH dispatch to the `netconf` subsystem (already
  authorized by the existing SSH dispatcher's banner handling) with a
  one-shot `<hello>` + immediate close. HTTPS `restconf` path probe. gNMI
  branch requires gRPC reflection — see Tier 2 §3.9.
- **Priority rationale.** Vendor-neutral and a leading indicator of a
  device-management plane that's otherwise invisible to a port scan.

### 3.4 TACACS+ (49/tcp)
- **Deployment.** Cisco-heavy estates (TACACS+ in ISE / ACS). Still common
  at the core-switch / firewall tier.
- **Surface.** Unauth `START` packet (authentication) with a random key
  returns a protocol version byte + optional error; the vendor can be
  inferred by error-text patterns. CVE-2020-27638 (ACS), CVE-2020-6065.
- **Dispatcher sketch.** Build a minimal TACACS+ header (`version=0xC0`,
  `type=1 (AUTHEN)`, `seq_no=1`, `flags=UNENCRYPTED`) with a plausible
  but wrong secret, parse the reply status byte. Never try a valid
  authentication; we only identify the presence + protocol version. Risk:
  excessive TACACS+ attempts can spam the policy-decision log; the
  dispatcher sends ≤1 packet per host and always honours the global
  `--throttle` already present in `auto-enum.sh`.
- **Priority rationale.** Low-footprint, high-signal — reveals the
  authentication plane for the rest of the network gear.

### 3.5 MSMQ (1801/tcp, 1801/udp, 2101–2107)
- **Deployment.** Windows enterprise legacy; healthcare and
  manufacturing are especially sticky. Still ubiquitous as a message
  backbone for in-house apps.
- **Surface.** CVE-2023-21554 ("QueueJumper") unauth RCE as SYSTEM;
  CVE-2024-30080 unauth RCE; the MSMQ binary protocol magic bytes
  identify the service pre-auth.
- **Dispatcher sketch.** Send the MSMQ "ConnectRequest" packet with a
  harmless envelope; reply bytes identify MSMQ presence. Record Windows
  flavour by the MSMQ version reply byte. **Never** post a message —
  MSMQ writes are state-modifying.
- **Priority rationale.** High-severity CVE anchor and underserved by
  mainstream scanners.

### 3.6 Firebird SQL (3050), IBM DB2 (50000/50001/523), Informix (1526), Sybase/ASE (5000), Teradata (1025), SAP HANA XS JDBC (30015), CockroachDB (26257), ArangoDB (8529), Vertica (5433)
- **Deployment.** The "long tail" of enterprise databases: Firebird in
  legacy ERP (Sage/Pastel); DB2 in finance/retail; Informix in
  telco/retail; Sybase in finance; Teradata in retail/data-warehouse;
  CockroachDB in modern cloud-native; Arango in dev-ops; Vertica in
  analytics. Any one is modest, but together they're a chronic gap
  between our MSSQL/Oracle/Postgres/MySQL/Mongo coverage.
- **Surface.** Each has a wire-protocol greeting that leaks version
  pre-auth; several have well-known default admin creds (Firebird
  SYSDBA/masterkey; DB2 db2admin/db2admin; Vertica dbadmin/''; Arango
  root/'' on `_system`; CockroachDB root/no password on insecure mode).
- **Dispatcher sketch.** One unified `enum-dbfamily.sh` with a
  per-vendor greeting table: Firebird op_connect, DB2 EXCSAT, Informix
  SQLI greeting, Sybase TDS login prelogin, Teradata CLIv2, HANA JDBC
  TLS hello, CockroachDB Postgres-v3 startup, Arango HTTP `/_api/version`,
  Vertica startup packet. Version string + vendor tag only. Pre-auth.
- **Priority rationale.** Each is medium prevalence individually;
  consolidated dispatcher amortizes the cost.
- **Anchors.** Firebird SYSDBA default; DB2 CVE-2022-22482 / weak defaults;
  Arango CVE-2023-27927; Vertica weak cred; CockroachDB insecure-mode
  prevalence.

### 3.7 Zimbra / Postfix admin / Dovecot admin / Sieve ManageSieve
- **Ports.** Zimbra 7071 (admin SOAP), 7025 (LMTP), 4190 (Sieve), 783
  (spamd), 10023 (Postfix policy).
- **Deployment.** SMB/legacy mail estates; charity/education sectors;
  DMARC-less / weak-auth mail infra.
- **Surface.** Zimbra CVE-2022-27925 / CVE-2022-41352 / CVE-2023-37580
  (XSS→priv-esc) class; Sieve script-upload abuse on mis-configured
  servers; spamd unauth inject.
- **Dispatcher sketch.** HTTPS GET `/service/admin/soap/Health` (Zimbra
  health endpoint) + banner-grab Sieve + spamd. Pre-auth, read-only.
- **Priority rationale.** Complements the already-shipped SMTP/IMAP/POP3
  dispatchers.

### 3.8 Graylog / GELF / Loki / Logstash / Fluentd
- **Ports.** Graylog 9000 (HTTP) + 12201 (GELF UDP/TCP); Loki 3100;
  Logstash 5044 (Beats) + 9600 (API); Fluentd 24224.
- **Deployment.** Observability / SIEM ingest. Often exposed on an `obs`
  VLAN that can reach the engagement network.
- **Surface.** Loki `/loki/api/v1/labels` unauth leak; Logstash `/node/*`
  config leak; Fluentd forwarder accepts anon forwards; Graylog
  CVE-2023-39390 / CVE-2024-24824.
- **Dispatcher sketch.** HTTP GETs against each service's identity path;
  GELF side: send a minimal `_version=1.1` GELF chunk and watch for
  accept-vs-reject.
- **Priority rationale.** Underserved and a leading indicator of an
  observability pivot (lots of creds end up in logs).

### 3.9 Mesh / proxy admin — Envoy (9901), Kong (8001/8444), Traefik (8080), HAProxy stats (1936), Varnish CLI (6082), Nginx Plus (/status)
- **Ports.** Plus `/status` on 80/443 wherever Nginx Plus is deployed.
- **Surface.** Each is an unauth admin pane in default configs. Envoy
  9901 on default Istio config leaks full cluster state; Kong 8001 in
  default install leaks and writes routes.
- **Dispatcher sketch.** HTTP GETs on `/clusters`, `/config_dump`,
  `/status`, `/stats`, `/dashboard/`. Read-only.
- **Priority rationale.** Cloud-native enterprises overfit on these and
  misconfigure routinely.

### 3.10 Prometheus / Alertmanager / Node Exporter / cAdvisor / Blackbox Exporter
- **Ports.** 9090 Prometheus, 9093 Alertmanager, 9100 Node Exporter
  (**careful** — same port as JetDirect PJL; the dispatcher must TCP-sniff
  first and fall through to the existing `enum-print.sh` if the response
  is PJL), 8080 cAdvisor, 9115 Blackbox Exporter, 9091 Pushgateway.
- **Surface.** Unauth `/metrics` leaks hostnames, container names,
  secrets-via-labels, cluster topology; `/api/v1/targets` lists every
  scrape target. CVE-2019-3826 Grafana+Prom chain.
- **Dispatcher sketch.** GET `/metrics` → probe size + specific metric
  names (`node_exporter_build_info`, `container_cpu_usage_seconds_total`,
  `prometheus_build_info`); classify. Never persist the metric body —
  only metric names and version-info label values.
- **Priority rationale.** Very common; metric-name probe disambiguates
  cleanly.

### 3.11 ONVIF (80, 8080)
- **Ports.** 80/8080 HTTP WSDL; also WS-Discovery over multicast
  3702/udp.
- **Deployment.** Physical security + building automation. Enterprise
  CCTV/NVR estates.
- **Surface.** Unauth `POST /onvif/device_service` with
  `GetSystemDateAndTime` reveals vendor + firmware; subsequent unauth
  `GetCapabilities` enumerates every ONVIF service endpoint. Weak admin
  creds (`admin:admin`, `admin:12345`) are near-universal on Hikvision /
  Dahua estates.
- **Dispatcher sketch.** Single unauth SOAP POST for date; parse the
  `tds:*` XML namespace vendor string. No stream retrieval, no PTZ
  commands.

### 3.12 WireGuard (51820/udp) and OpenVPN (1194/udp 1194/tcp) identification
- **Deployment.** WireGuard is the modern lightweight VPN; OpenVPN is the
  legacy open-source. Both are common in SMB and in "VPN-in-a-box"
  cloud hosts reachable from the engagement network.
- **Surface.** Both are deliberately quiet, but:
  - **WireGuard** replies to a valid `message_initiation` (type 1) with
    `message_response` when the public key matches, and silently drops
    otherwise — a `-timed-no-reply` is itself the fingerprint (only MAC
    is checked). We can safely identify the service without a legitimate
    public key by sending a well-formed noise packet and measuring the
    no-response-vs-ICMP-unreachable differential.
  - **OpenVPN** `P_CONTROL_HARD_RESET_CLIENT_V2` on 1194/udp returns a
    `P_CONTROL_HARD_RESET_SERVER_V2`.
- **Dispatcher sketch.** Stdlib `socket`; one packet each; record
  reply-shape + any peer-ID bytes echoed. No tunnel handshake completion.
- **Priority rationale.** Quietly growing in enterprise use; our existing
  IKE/IPsec dispatcher doesn't cover these.

### 3.13 H.323 / Cisco SCCP (1720 tcp; 2000 tcp) + Asterisk IAX (4569 udp)
- **Deployment.** Legacy VoIP. Still common in Cisco CallManager /
  CUBE / CUCM estates and Asterisk-based SMB PBX.
- **Surface.** H.323 Setup PDU reveals gatekeeper; SCCP `KeepAliveMessage`
  prompts a station list; IAX `IAX2 NEW` reveals Asterisk version.
- **Dispatcher sketch.** Vendor-specific one-packet probes per port.
  Severity: MEDIUM baseline (fingerprint), HIGH on unauth registration
  reply.

---

## 4. Tier 3 — Research-needed / deferred

### 4.1 Mainframe DRDA / Tn3270 / Tn5250 / AS-400 Host Servers (446, 23, 8470–8476)
- **Blockers.** Lab access is scarce; probe shape is well-understood on
  paper (DRDA EXCSAT, Tn3270 negotiate, AS/400 host-server protocol)
  but we have no safe test harness. Scope-sensitivity is high — mis-
  parsing an EBCDIC stream could cause operational alarms. Needs a
  recorded replay from an authorized engagement before implementation.

### 4.2 SAP Message Server / Gateway RFC (3600, 3900, 3300)
- **Blockers.** SAP ops teams monitor these ports actively; even an
  identify-only probe can trip SIEM rules. Needs dedicated
  SAProuter-tunnelled design + ADR (same template as ADR-005 OT lane).
  Pre-work: a dated ADR that mirrors ADR-005's typed-confirmation gate.

### 4.3 Firewall management planes — CheckPoint FW-1 (256/264), FortiManager (541), Palo Alto Panorama (3978)
- **Blockers.** CheckPoint FW-1's RDP/264 is proprietary; a noisy probe
  can be mistaken for an attack. FortiManager's TCP 541 handshake is
  binary with a handshake magic that varies by version. Lab validation
  is per-vendor and non-trivial. Overlap with the Tier-2 VPN-edge
  dispatcher argues against duplicating effort — better to extend that
  dispatcher once it ships.

### 4.4 Service-mesh deep inspection — Istio (xDS over gRPC on 15010, 15012), Linkerd admin (4191), Consul Connect SPIFFE, Cilium Hubble
- **Blockers.** gRPC reflection requires HTTP/2 + protobuf descriptor
  handling. Our existing stdlib pattern doesn't do gRPC. Would need a
  slim `grpcurl`-equivalent Python helper (research spike). Lab
  reproducibility needs a k8s cluster.

### 4.5 CCTV OEM admin surfaces outside ONVIF (Hikvision ISAPI, Dahua CGI, Axis VAPIX)
- **Blockers.** Each vendor has a bespoke HTTP API; the right thing is
  to extend the http product fingerprinter rather than spin a dispatcher.
  Needs a vendor-API inventory pass first.

### 4.6 Niche DB wire protocols — Perforce p4 (1666), svnserve (3690), CVSPserver (2401)
- **Blockers.** svnserve has a documented plaintext handshake and could
  move to Tier 2 easily; Perforce p4's protocol is semi-documented with
  binary length-prefixing and warrants a focused design doc. CVS is
  near-dead and probably not worth building.

### 4.7 Printer OEM admin APIs (HP WebJet / Lexmark MVP / Canon CPCA)
- **Blockers.** The existing `enum-print.sh` covers JetDirect PJL + LPD;
  the OEM HTTP admin planes add CVE-anchored value (print-nightmare-
  adjacent + stored creds) but each vendor needs model-aware heuristics.
  Candidate for an "extend `enum-print.sh`" sprint rather than a new
  dispatcher.

### 4.8 WebDAV (HTTP verbs PROPFIND / MKCOL / COPY / MOVE)
- **Blockers.** Not a service per se — it's a verb-set on existing HTTP
  endpoints. Belongs inside `enum-http.sh`'s product-fingerprint phase as
  a WebDAV precondition, not a new dispatcher.

---

## 5. Deliberate exclusions

- **No new OT/ICS protocols.** ADR-005-22MAY2026 (`aranumtoolkit/docs/
  ADR-005-22MAY2026-ot-ics-safety-scope.md`) governs that lane.
  OPC-DA/OPC-HDA (DCOM-bound), Melsec, Omron FINS, GE SRTP, IEC-61850
  MMS, Siemens TIA Portal — not here.
- **No mass-SaaS endpoint scanners.** Office 365 / Workspace / Zoom / Okta
  SaaS fingerprinting is a different threat model (OSINT, per §1) and
  risks straying out of scope on an engagement.
- **No detection-evasion tooling, no exfil, no persistence.** CLAUDE.md §9.
- **No new credential-dumping surfaces** (no SAM/LSASS/DRSUAPI-style
  probes). Enumeration-only.
- **No reflection-amplification UDP probes that can't be contained to a
  single scoped target.** `--slp` and `--ntp` already carry this
  constraint; any new UDP candidate inherits the opt-in/aggressive gate.
- **No "scan the internet" patterns.** `auto-enum.sh` only runs against
  targets the operator declared.

---

## 6. Cross-cutting enhancements

1. **SRV-record-driven follow-up.** When DNS discovery lifts `_kerberos._tcp`,
   `_ldap._tcp`, `_autodiscover._tcp`, `_sip._tcp`, `_xmpp-client._tcp`,
   `_collab-edge._tls`, `_caldavs._tcp`, `_carddavs._tcp`, `_matrix._tcp`,
   `_puppet._tcp`, `_mqtt._tcp`, auto-queue the matching dispatcher against
   each listed target. Feeds plan.json + queue.jsonl with intelligent
   follow-ups.
2. **TLS-SAN mining pass.** Iterate every open TLS port, parse the leaf
   cert's SAN list (and CN), add each DNS-name to `etc-hosts.add` and
   re-feed `enum-http.sh` so vhost-dependent apps are reached.
3. **Generic unauth-admin-GUI detector.** MMH3 favicon hash × common-admin-
   path pair (e.g. Grafana favicon + `/login`, Kibana favicon + `/app/
   kibana`, Portainer favicon + `/`). When both match without a product
   match, emit a HIGH "unknown admin panel discovered" finding.
4. **WebSocket upgrade probe.** For each HTTPS endpoint, try an
   `Upgrade: websocket` against `/ws`, `/socket.io`, `/graphql`, `/stomp`.
   Many big-data / mesh dashboards expose data only via WS and are
   invisible to classic HTTP fingerprinting.
5. **gRPC reflection detector.** HTTP/2 probe with
   `content-type: application/grpc` and
   `grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo`. Lifts
   the service list without needing a client-provided proto file.
6. **OIDC / SAML metadata fingerprinter.** `/.well-known/openid-
   configuration`, `/adfs/ls/?wa=wsignin1.0`, `/saml/metadata`,
   `/oauth2/.well-known/jwks.json`, `/.well-known/matrix/server`. The
   returned issuer + algorithms are higher-value than any one
   dispatcher's probe.
7. **LDAPS StartTLS + anonymous-bind cross-check.** Ensure LDAPS-only
   deployments with StartTLS are not missed when `389/tcp` is closed but
   `636/tcp` is open.
8. **Default-cred catalog expansion to Tier-1 surfaces.** Grafana
   admin:admin, Jupyter token='', Keycloak admin, Puppet CA signing,
   Redfish root:calvin — routed through the existing lockout-aware
   scheduler, never the dispatcher itself.
9. **Harmonised CSV emit.** `(host, port, service, probe_name, verdict,
   version_hint)` CSV per new dispatcher for diff-friendly operator
   review and faster `autoenum-diff.sh` consumption.
10. **Probe-cost budgeting.** Each new dispatcher declares a
    `max_connect_attempts_per_host` and `max_wall_seconds_per_target`
    that the planner honors, so new coverage doesn't blow the overall
    wall-clock budget on large engagements.

---

## 7. Next-step recommendation — PLAN-005 scaffold

Ship the three highest-ROI Tier-1 candidates as a dedicated PLAN-005 sprint
(suggested filename: `docs/plans/PLAN-005-12DEC2026-saltstack-jdwp-epmd-
mssqlbrowser.md`):

### Sprint goal
Add four small dispatchers that together close the highest-severity /
lowest-complexity gaps in the current 83-service roster, and register
them in `service-metadata.json` + `enum-registry` + `queue.jsonl` planner
output.

### S-1 — `enum-saltstack.sh` (ZeroMQ 4505/4506)
- New dispatcher; new metadata entry; priority_base 150 (high),
  `risk: read-safe`, monolithic task.
- `.aranum-status.json` lifecycle: run-begin → service-begin → task-begin →
  task-end.
- Severity table: open+valid-ZMTP → HIGH; version in CVE-2020-11651 /
  CVE-2021-25281 band → CRITICAL (version band only, no active probe).
- Tests: a fake-salt-master Python server fixture that returns the ZMTP
  greeting; one offline unit + one `auto-enum.sh --dry-run` smoke test.

### S-2 — `enum-jdwp.sh` (TCP ports 8000/5005/8787/9000 + planner-expanded)
- Handshake-only probe. Priority_base 100 (very high — CRITICAL on hit).
- Expands the planner's "unknown port + banner looks ASCII" bucket to
  retry a JDWP handshake when the banner shape is consistent with a
  JVM debug socket.
- Tests: canned handshake replies.

### S-3 — `enum-mssql-browser.sh` (UDP 1434)
- Companion to `enum-mssql.sh`. Priority_base 180 (high).
- SSRP CLNT_UCAST_EX probe; parses the semicolon-delimited reply.
- Writes discovered named-instance TCP ports back into the planner so
  `enum-mssql.sh` picks them up in the same run.
- Tests: an offline UDP-echo fixture that replays a recorded SSRP reply
  from a lab SQL Express.

### S-4 (stretch) — `enum-epmd.sh` (TCP 4369)
- Simple NAMES_REQ probe. Priority_base 150.
- Lists every BEAM node + its distribution port; feeds planner.
- Severity: HIGH always; CRITICAL if default-cookie path is enabled by
  the spray scheduler (no cookie attempts from the dispatcher itself).
- Tests: a canned TCP-echo fixture.

### Cross-sprint deliverables
- `service-metadata.json` updates (four new services, phase list,
  default ports, dispatcher paths).
- `aranumtoolkit/network/enum-registry` updates.
- README dispatcher-table rows.
- CHANGELOG `[Unreleased]` entries (`Added` section, one line per
  dispatcher, scope-prefixed per CLAUDE.md §6).
- `docs/research/` follow-up artefact: a round-2 brainstorm scoped to the
  Tier-2 big-data stack.

### Guardrails
- Every new dispatcher is read-safe by metadata default and §9 compliant:
  no writes, no exfil, no persistence.
- Every new dispatcher respects the operator's `--throttle`, `--parallel`,
  `--proxy`, and `--no-rpc` switches as applicable.
- Every new dispatcher's status-line lifecycle matches the pattern in
  `aranumtoolkit/network/README.md` (`service-begin`, `task-begin`,
  `task-end`, `service-end`).
- Opus plans; Sonnet executes (CLAUDE.md §2). This brainstorm is Opus's
  side.

---

## 8. Appendix — Candidate index (quick alphabetical pointer)

| Service | Default ports | Tier |
|---|---|---|
| ArangoDB | 8529 | 2 |
| Airflow | 8080 | 2 (bigdata) |
| CheckPoint FW-1 | 256/264 | 3 |
| Cisco SCCP | 2000 | 2 |
| CockroachDB | 26257 + 8080 | 2 |
| DB2 | 50000/50001/523 | 2 |
| Envoy admin | 9901 | 2 (mesh) |
| EPMD | 4369 | 1 |
| Firebird | 3050 | 2 |
| Flink JobManager | 8081 | 2 (bigdata) |
| FortiGate SSL VPN | 443/10443 | 2 (vpn-edge) |
| Fluentd | 24224 | 2 |
| Graylog + GELF | 9000 + 12201 | 2 |
| Grafana | 3000 | 1 |
| gRPC reflection | HTTP/2 any | cross-cutting |
| H.323 | 1720 | 2 |
| Hadoop NameNode | 9870 / 50070 | 2 (bigdata) |
| HAProxy stats | 1936 | 2 (mesh) |
| IAX (Asterisk) | 4569/udp | 2 |
| IBM MQ | 1414/1415/1416 | 1 |
| Informix | 1526 | 2 |
| Intel AMT | 16992-16995 | 1 |
| JDWP | 8000/8787/5005/9000 | 1 |
| Jolokia | 8080/8778/8161 + paths | 1 |
| Jupyter | 8888 | 2 (bigdata) |
| Kong Admin | 8001/8444 | 2 (mesh) |
| Logstash | 5044 + 9600 | 2 |
| Loki | 3100 | 2 |
| Mainframe (DRDA / Tn3270) | 446/23/8470-8476 | 3 |
| MSMQ | 1801 + 2101-2107 | 2 |
| MSSQL Browser | 1434/udp | 1 |
| NETCONF / RESTCONF | 830 + 443/restconf | 2 |
| Node Exporter | 9100 (careful) | 2 (metrics) |
| ONVIF | 80/8080 + 3702/udp | 2 |
| OpenVPN | 1194/udp 1194/tcp | 2 |
| Prometheus + Alertmanager | 9090/9093 | 2 (metrics) |
| Puppet | 8140 + 8080/8081 | 1 |
| Pulse / Ivanti | 443 | 2 (vpn-edge) |
| RTSP | 554/8554 | 1 |
| Redfish | 443/8443 | 1 |
| SAP NI / HANA | 3299/3200/3600/3xx13-17 | 1 |
| SAP Message Server | 3600/3900 | 3 |
| Saltstack Master | 4505/4506 | 1 |
| Spark Master + REST | 7077 + 6066/8080 | 2 (bigdata) |
| Sybase ASE | 5000 | 2 |
| svnserve | 3690 | 3 |
| TACACS+ | 49/tcp | 2 |
| Teradata | 1025 | 2 |
| Traefik dashboard | 8080 | 2 (mesh) |
| Varnish CLI | 6082 | 2 (mesh) |
| Vertica | 5433 | 2 |
| WireGuard | 51820/udp | 2 |
| Zimbra admin | 7071/7025 + 4190 | 2 |

Tier-1 count: **12** · Tier-2 count: **~13 clusters (≈30 services)** ·
Tier-3 count: **8 clusters** · Cross-cutting enhancements: **10**.

— end —
