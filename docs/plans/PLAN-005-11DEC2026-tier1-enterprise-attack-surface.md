# aranum PLAN-005 — Tier-1 enterprise-attack-surface dispatchers + rev3 close-outs (11DEC2026)

**Date:** 2026-12-11
**Status:** **proposed — awaiting execution go.**
**Driver:** The 11DEC2026 enterprise-attack-surface brainstorm
(`docs/research/BRAINSTORM-SERVICES-11DEC2026-enterprise-attack-surface.md`)
nominated twelve Tier-1 services the current 83-dispatcher roster does not
cover. This plan picks the top five — the highest-ROI probes with the
cleanest read-only shapes — and pairs them with three close-out items left
dangling by the live-sweep rev3 report
(`docs/research/LIVE-SWEEP-REV3-11DEC2026-report.md` § *Next sprint seeds*).

## Scope

Two workstreams run in parallel. Workstream A ships five new dispatchers
against high-prevalence enterprise services (Saltstack Master, JDWP,
MSSQL Browser, EPMD, Intel AMT/vPro) — each with a fingerprint-only,
read-safe probe, service-map routing, metadata registration, and
≥2 regression unit tests. Workstream B closes three sprint-seed items
the rev3 campaign surfaced: NTP opt-in knob plumbing, in-tree IPP +
telnet fixture Dockerfiles, and a dispatcher host-dependency manifest
wired into `auto-enum.sh --doctor`.

Release target: **v0.37.0** (MINOR per CLAUDE.md §5 — five new
dispatchers + a new `--doctor` subcommand). The version bump is NOT
part of this plan — PLAN-005 ships proposal-only; the tag follows when
the A/B commits land green.

## Workstream A — five new Tier-1 dispatchers

Each dispatcher is one commit per CLAUDE.md §3. Each ships with a probe
script under `aranumtoolkit/network/`, a `SERVICE_MAP` entry in
`aranumtoolkit/network/nmap-parse.py`, a row in
`aranumtoolkit/network/service-metadata.json`, an `auto-enum.sh` `case`
arm, 2+ regression unit tests in `test_nmap_parse.py`, and at least one
live-container validation (where a lab image exists) before merge.

Dispatcher ordering below matches the scheduled execution ordering in
§Execution order.

### A.1 — `enum-saltstack.sh` (SaltStack Master, ZeroMQ 4505/4506)

- **Dispatcher filename:** `aranumtoolkit/network/enum-saltstack.sh`
- **Ports (set):** `{4505, 4506}` — pub/ret pair; dispatcher requires
  the ret port (4506) and treats 4505 alone as low-confidence.
- **Service-map regex:** `r"^(saltstack|salt-master|zeromq|zmtp)"`
  (anchor on the IANA-free range; `nmap-services` labels both ports
  as `unknown`, so the dispatcher is also planner-routed by port-set
  as `enum-voisus.sh` does).
- **Probe shape:** Stdlib `socket.connect()` to each port, send the
  10-byte ZMTP greeting (`\xFF\x00\x00\x00\x00\x00\x00\x00\x01\x7F`),
  read ≤64 bytes with a 3-second timeout, assert the reply opens
  `\xFF ... \x7F` with the expected ZMTP minor-version byte. No
  `PUB`/`SUB`/`SREQ` frames follow the greeting — the dispatcher
  closes the socket as soon as the greeting echoes.
- **Why definitive:** The ZMTP greeting shape is specified by
  rfc.zeromq.org/spec/23 and is the *only* way a stock Salt master
  responds on a bare TCP connect. A non-ZMTP TLS or HTTP banner on
  4505/4506 is a different workload (operator sees `err:` and the
  dispatcher skips the salt-specific inference).
- **Scoring contract** (via `_lib.sh` helpers):
  - `hit:saltstack-ret <ip>:<port> zmtp=<minor>` when either port
    echoes a valid ZMTP greeting.
  - `crit:saltstack-cve <ip>:<port> cve=<CVE-list> zmtp=<minor>`
    when the ZMTP minor + the ret-port's TLS-vs-clearsalt flag place
    the master inside the CVE-2020-11651 / CVE-2020-16846 /
    CVE-2021-25281 / CVE-2021-25282 version band.
  - `err:saltstack-partial <ip>:<port>` when only one of 4505/4506
    greets (asymmetric exposure is still worth recording).
- **Lab target:** `saltstack/salt:latest` on Docker Hub, run with
  `-p 4505:4505 -p 4506:4506 --name saltmaster` + an inline `master`
  config that enables the bind addresses. One-shot container validation
  is enough; no salt-minion needed because the probe stops at the ZMTP
  greeting. Fallback if the image is yanked (per rev3 B.2): vendor a
  minimal Dockerfile that `pip install salt==3006` and runs
  `salt-master -d --log-level=info` — target cost ≈15 LoC.
- **OPSEC notes:** Dispatcher must **not** send any `cmd.run`,
  `salt-cp`, `salt-run`, `pillar.*`, `grains.*`, or `saltutil.*` RPC
  even when the master is unauthenticated and exploitable. No
  `_prep_auth_info`/`_send_pub` frames — the dispatcher is ZMTP
  greeting only. Any "verify the CVE is exploitable" step is an
  operator follow-up that must go through a separate exploit helper
  outside this repo. CLAUDE.md §9 invariants #1 and #4 apply.
- **Routing:** `SERVICE_MAP["saltstack"]` → `enum-saltstack.sh`;
  `service-metadata.json` row with `default_ports=[4505,4506]`,
  `transport=tcp`, `phase=["fingerprint","version"]`,
  `risk="read-safe"`, `priority_base=150`.

### A.2 — `enum-jdwp.sh` (Java Debug Wire Protocol)

- **Dispatcher filename:** `aranumtoolkit/network/enum-jdwp.sh`
- **Ports (set):** `{5005, 8000, 8787, 9000}` baseline + any planner
  port tagged `unknown` whose first 14 bytes echo `JDWP-Handshake`.
- **Service-map regex:** `r"^(jdwp|java-debug|java-or-OTGfileshare)"`
  (the latter is nmap's generic "ASCII handshake" catch-all that often
  matches JDWP).
- **Probe shape:** Stdlib `socket.connect()`, send the fourteen-byte
  ASCII string `JDWP-Handshake` with a 2-second write timeout, read
  exactly 14 bytes back with a 3-second read timeout. A byte-identical
  echo is the definitive hit. One optional follow-up command
  (`VirtualMachine.Version`, command set 1 command 1, 11-byte header)
  pulls back the JVM version string for operator intel.
- **Why definitive:** The JDWP handshake is specified to be a 14-byte
  echo with no variants; nothing else on TCP speaks that exact string
  back. Record the hit, read the VM version, close the socket.
- **Scoring contract:**
  - `crit:jdwp-exposed <ip>:<port> jvm=<version>` on any 14-byte
    echo — JDWP is unauth RCE by protocol design, not by CVE.
  - `hit:jdwp-ascii-noise <ip>:<port>` when 14 bytes come back but
    they do not match the handshake (candidate for the planner's
    ASCII-echo bucket).
- **Lab target:** `openjdk:11-jdk` run with
  `java -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:8000 -version`,
  bound to `127.0.0.1:8000`. Trivial to stand up, no application code
  needed. One-shot container validation via `docker run --rm`.
- **OPSEC notes:** Dispatcher must **never** send `ClassType.InvokeMethod`,
  `ClassObjectReference.ReflectedType`, `VirtualMachine.CreateString`,
  nor any `*.Set` / `*.Get` command that can mutate the debuggee's
  state. No bytecode upload. No attaching a `java.lang.Runtime` for a
  shell. The dispatcher is handshake + `VM.Version` only — exactly
  the shape that `nmap -p 8000 --script=jdwp-info` fingerprints with,
  nothing further. Exploit-grade follow-up is operator-owned.
- **Routing:** `SERVICE_MAP["jdwp"]` → `enum-jdwp.sh`;
  `service-metadata.json` row with `default_ports=[5005,8000,8787,9000]`,
  `transport=tcp`, `phase=["fingerprint"]`, `risk="read-safe"`,
  `priority_base=100` (CRITICAL on hit — high planner weight so it
  runs early in a scan).

### A.3 — `enum-mssql-browser.sh` (SSRP, UDP 1434)

- **Dispatcher filename:** `aranumtoolkit/network/enum-mssql-browser.sh`
- **Ports (set):** `{1434/udp}` only.
- **Service-map regex:** `r"^(ms-sql-s|ms-sql-m|microsoft-ds-ssrp|ssrp)"`
  (nmap tags 1434/udp as `ms-sql-m`; the regex keeps the existing
  `enum-mssql.sh` TCP-1433 routing untouched).
- **Probe shape:** Stdlib `socket.SOCK_DGRAM` to each target's UDP 1434,
  send the single byte `\x02` (CLNT_UCAST_EX), read ≤4096 bytes with a
  2-second timeout. The dispatcher sets a strict unicast destination
  (operator-scoped target list only) — never a broadcast or multicast
  address. Parse the reply as the SSRP semicolon-delimited key/value
  blob documented in `[MC-SQLR]`.
- **Why definitive:** The `\x02 → \x05 <len-LE> ServerName;InstanceName;…`
  response shape is spec-fixed; no other UDP service answers that way
  on 1434. Record each named instance (`ServerName`, `InstanceName`,
  `IsClustered`, `Version`, `tcp`, `np`) and re-queue the discovered
  TCP port into the planner so `enum-mssql.sh` reaches it in the same
  run.
- **Scoring contract:**
  - `hit:mssql-browser <ip>:1434/udp instances=<n> servername=<name>`
    per SSRP response; one line per named instance.
  - `crit:mssql-browser-amp <ip>:1434/udp` when the reply size
    exceeds a configurable amplification threshold (default 1 KB) —
    operator-visible signal that the host is a potential reflector
    for CVE-2021-1636-class amplification.
- **Lab target:** `mcr.microsoft.com/mssql/server:2022-latest` in a
  container with `MSSQL_PID=Express` and the SQL Browser enabled
  via `MSSQL_BROWSER=1` + `-p 1434:1434/udp`. Live-container
  validation confirms the SSRP parser against a real reply blob; a
  recorded reply (hex-dumped) also goes into `test_nmap_parse.py` as
  an offline fixture.
- **OPSEC notes:** Hard rule: **never broadcast** (`\xFF\xFF\xFF\xFF`
  or any `.255`-terminated address), never multicast. The dispatcher
  loops the operator target list only, one unicast packet per host.
  Historical SSRP reflection-amplification (CVE-2021-1636, CERT
  advisories) is why CLAUDE.md §9 invariant #4 and the brainstorm's
  §5 "no reflection-amplification UDP probes" clause apply. Opt-in
  gate is NOT needed because unicast-only probes are not amplifiable
  outside the attacker's own path.
- **Routing:** `SERVICE_MAP["mssql-browser"]` → `enum-mssql-browser.sh`;
  `service-metadata.json` row with `default_ports=[1434]`,
  `transport=udp`, `phase=["fingerprint","version","planner-feed"]`,
  `risk="read-safe"`, `priority_base=180`. **Writes back**: the
  dispatcher's `planner-feed` phase re-queues discovered named
  instance TCP ports onto the operator target list for
  `enum-mssql.sh`, matching the pattern `enum-dns.sh` already uses
  for SRV-record follow-up.

### A.4 — `enum-epmd.sh` (Erlang Port Mapper Daemon, 4369/tcp)

- **Dispatcher filename:** `aranumtoolkit/network/enum-epmd.sh`
- **Ports (set):** `{4369/tcp}` — the IANA-registered EPMD port, which
  is also what `nmap-services` tags as `epmd`.
- **Service-map regex:** `r"^(epmd|erlang-port-mapper|epmd-auth)"`
- **Probe shape:** Stdlib `socket.connect()`, send the `NAMES_REQ`
  packet (`\x00\x01\x6E`: 16-bit big-endian length `0x0001` + opcode
  `0x6E`), read the length-prefixed reply, parse the newline-separated
  `name <node> at port <dist_port>` lines. One socket, one request,
  one response. Close.
- **Why definitive:** EPMD is one of the few Erlang-OTP protocols with
  a stable, documented wire shape (see `erts/doc/src/erl_dist_protocol.xml`).
  The `NAMES_REQ` reply is ASCII, newline-delimited, and parsable with
  a 10-line Python shim. The node list uniquely identifies a BEAM VM
  on the host (RabbitMQ, CouchDB, Riak, Ejabberd, Elixir/Phoenix, LeoFS).
- **Scoring contract:**
  - `hit:epmd-node <ip>:4369 node=<name> dist_port=<port>` — one
    line per BEAM node registered.
  - `crit:epmd-rabbit-default-port <ip>:4369 node=<name> dist_port=25672`
    when a node is listed on the well-known RabbitMQ distribution
    port, which combined with the default `rabbit` cookie is a
    CRITICAL finding (cookie checks route through the existing
    lockout-aware scheduler — never from this dispatcher).
  - `err:epmd-empty <ip>:4369` when EPMD is up but has no registered
    nodes (rare but worth recording — someone pre-emptively hardened
    the process layer).
- **Lab target:** `rabbitmq:3-management` on Docker Hub, which
  publishes `4369:4369` and `25672:25672` by default. The live
  dispatcher exercises both the EPMD query and the planner-feed of
  the distribution port.
- **OPSEC notes:** Dispatcher must **not** attempt an Erlang-distribution
  handshake (`ALIVE2_REQ`), must **not** send any `.erlang.cookie`
  guesses, must **not** fan out to the discovered distribution ports
  itself — those are operator follow-ups. Enumeration of the node
  list is read-only by protocol design (EPMD exposes the registry
  without auth), so the probe passes CLAUDE.md §9 invariant #1.
- **Routing:** `SERVICE_MAP["epmd"]` → `enum-epmd.sh`;
  `service-metadata.json` row with `default_ports=[4369]`,
  `transport=tcp`, `phase=["fingerprint","planner-feed"]`,
  `risk="read-safe"`, `priority_base=150`. Discovered distribution
  ports (e.g. 25672 for RabbitMQ) are re-queued as `unknown` TCP
  ports against the operator target list — the generic HTTP + ASCII
  fallback dispatcher picks them up on the next planner pass.

### A.5 — `enum-amt.sh` (Intel AMT / vPro, 16992–16995)

- **Dispatcher filename:** `aranumtoolkit/network/enum-amt.sh`
- **Ports (set):** `{16992, 16993, 16994, 16995}` — clear HTTP,
  HTTPS, SOL (serial-over-LAN), IDE-R (IDE redirect). Dispatcher
  routes by port: 16992/3 → HTTP(S) banner probe; 16994/5 →
  TCP-connect reachability only (no protocol negotiation).
- **Service-map regex:** `r"^(amt-soap-http|amt-soap-https|amt-redir-tcp|amt-redir-tls|vpro-amt)"`
- **Probe shape:** HTTP `GET /` on 16992 (clear) and 16993 (TLS via
  `openssl s_client -connect`), 2-second header read, pattern-match
  `Server: Intel(R) Active Management Technology` and
  capture the `AMT <ver>` build string from the response body
  (`<title>Intel® Active Management Technology</title>` + the
  `/index.htm` build line). Cross-reference the captured build number
  against a bundled fixed-build table for CVE-2017-5689. For 16994
  and 16995: TCP `connect()` only, record `open` / `filtered` /
  `closed`; **no** AMT-redir negotiation.
- **Why definitive:** The `Server:` header "Intel(R) Active Management
  Technology" is AMT-only — no non-AMT product emits that exact
  banner. The build string is a precise version anchor against
  Intel's SA-00075 fixed-build table.
- **Scoring contract:**
  - `hit:amt-banner <ip>:16992 ver=<build>` / `…:16993 ver=<build>`
    on any `Intel(R) Active Management Technology` match.
  - `crit:amt-cve-2017-5689 <ip>:<port> ver=<build>` when the
    captured build falls inside the fixed-build table's "vulnerable"
    column — CVE-2017-5689 empty-digest-auth bypass, confirmed from
    the banner alone (no auth attempt).
  - `hit:amt-redir-open <ip>:16994 proto=sol` /
    `…:16995 proto=ider` when the SOL/IDE-R ports accept TCP
    connects. Record only — do not negotiate.
- **Lab target:** **LAB-UNTESTED.** No public AMT firmware is legally
  redistributable; the only real AMT lab is physical vPro hardware,
  which the aranum build host does not have. Dispatcher ships with a
  `[LAB-UNTESTED]` header comment (same pattern `enum-voisus.sh`
  uses) and tags every live finding with `confidence=low` in the
  CSV output until operator validation. Offline fixture = a canned
  AMT `/index.htm` HTML body + banner headers loaded from
  `test/fixtures/amt-16992-index.htm` into the unit tests.
- **OPSEC notes:** Dispatcher must **not** POST to
  `/redirection/` nor to any `/wsman/` SOAP endpoint, must **not**
  attempt an IME (Intel Management Engine) command, must **not**
  negotiate SOL or IDE-R on 16994/16995 — connect-and-close only.
  The empty-digest-auth bypass (CVE-2017-5689) is a known RCE: the
  dispatcher reports exposure via the version banner alone and
  stops. Any exploitation is operator-owned, outside this repo.
  CLAUDE.md §9 invariants #1 and #4 apply.
- **Routing:** `SERVICE_MAP["amt"]` → `enum-amt.sh`;
  `service-metadata.json` row with `default_ports=[16992,16993,16994,16995]`,
  `transport=tcp`, `phase=["fingerprint","version","cve-match"]`,
  `risk="read-safe"`, `priority_base=170`. CSV output tags
  `confidence=low` until the LAB-UNTESTED flag is cleared.

## Workstream B — rev3 close-outs

Three supporting items lifted verbatim from the rev3 report's
"Next sprint seeds" §2 / §4 / §5. Each is one commit, independent of
Workstream A.

### B.1 — NTP opt-in knob through the sweep driver (rev3 seed §2)

- **Anchor:** rev3 §2 — *"Thread an opt-in env knob through the sweep
  driver for `enum-ntp.sh` and any future opt-in dispatchers."*
- **Problem:** `enum-ntp.sh` refuses to run without `ENUM_RUN_NTP=1`
  (aggressive UDP probing gate per CLAUDE.md §9 invariant #4). The
  rev3 sweep driver (`run-sweep.sh`) does not know how to pass
  dispatcher-specific opt-in env vars, so the NTP row scored
  `probed-no-hit` with the dispatcher never actually probing.
- **Change:** Add an optional `authorized_opt_in_env` field to each
  row in the sweep driver's `progress.json` schema (e.g.
  `"authorized_opt_in_env": ["ENUM_RUN_NTP=1"]`). When present, the
  driver `export`s each `KEY=VALUE` pair before invoking
  `timeout … bash enum-<svc>.sh`. Field is optional and absent on
  every row except NTP.
- **Scope guard:** The knob is additive and respects the §9 invariant
  — the operator still has to put the opt-in env var in
  `progress.json` explicitly. Default behavior (NTP refuses) is
  unchanged.
- **Acceptance:** After B.1 lands, re-running the rev3 sweep with
  `authorized_opt_in_env=["ENUM_RUN_NTP=1"]` set on the NTP row must
  produce ≥1 `hit:ntp-*` line from `cturra/ntp:latest`. CHANGELOG
  under `Enhanced` → `network/run-sweep.sh`.

### B.2 — In-tree IPP + telnet fixture Dockerfiles (rev3 seed §4)

- **Anchor:** rev3 §4 — *"Bundle a vendored IPP + telnet fixture
  Dockerfile inside `aranumtoolkit/network/fixtures/` so the sweep
  stops depending on public images that upstream can delete."*
- **Problem:** Rev3 showed two `image-unavailable` rows:
  `openprinting/ipp-sample` no longer exists on Docker Hub, and
  `danielguerra/alpine-telnet` was revoked. Eight probed alternatives
  per row also returned `manifest unknown`. The sweep driver has no
  in-tree fallback.
- **Change:** Add `aranumtoolkit/network/fixtures/ipp/Dockerfile` and
  `aranumtoolkit/network/fixtures/telnet/Dockerfile`, each ≤30
  lines, building from a stable public base image
  (`debian:stable-slim` or `alpine:3.20`) and installing the service
  via distro packages (`cups-ipp-utils`/`cups-daemon` for IPP;
  `telnetd` from `inetutils` for telnet). Each ships with a `README`
  stub that documents the build command and expected service port.
- **Scope guard:** Fixtures are build-time only — they are **not**
  pushed to a registry and are **not** auto-built by any CI (CLAUDE.md
  does not use GitHub CI). The sweep driver's existing "image-unavailable
  → substitute" logic learns one new source: if the public pull
  fails, try `docker build -t aranum-fixture-<svc>
  aranumtoolkit/network/fixtures/<svc>/`.
- **Acceptance:** Re-running the rev3 sweep after B.2 lands produces
  `LIVE-CONTAINER` rows (not `image-unavailable`) for both `ipp`
  and `telnet`, with ≥1 scored `hit:`/`err:` line each. CHANGELOG
  under `Added` → `network/fixtures/ipp/Dockerfile` and
  `network/fixtures/telnet/Dockerfile`.

### B.3 — Dispatcher host-dependency manifest + `auto-enum.sh --doctor` (rev3 seed §5)

- **Anchor:** rev3 §5 — *"Ship a small host-dependency manifest for
  aranum dispatchers (`kcat`, `onesixtyone`, `snmpwalk`, nmap,
  `cupsctl`, etc.) and have `auto-enum.sh --doctor` print `[-]`
  lines for each missing binary before launching a sweep."*
- **Problem:** The rev3 kafka row showed the dispatcher short-circuiting
  because `kcat`/`kafkacat` were not installed on the campaign host.
  Correct behaviour — but the operator only found out *after* paying
  for the image pull + container start + run-time cost. No pre-flight
  check exists.
- **Change:** Add a static manifest file
  `aranumtoolkit/network/host-deps.json` mapping each dispatcher
  filename to its required host binaries. Add `--doctor` to
  `auto-enum.sh` that reads the manifest, runs `command -v` on each
  listed binary, and prints a two-column
  `[+] enum-<svc>.sh : <bin>` / `[-] enum-<svc>.sh : <bin>` report.
  When invoked without a target list, `--doctor` is read-only and
  exits non-zero if any dispatcher scheduled by the current planner
  has a missing dependency.
- **Scope guard:** `--doctor` is opt-in. The existing `auto-enum.sh`
  entry path does **not** gain an automatic pre-flight — the manifest
  is for operator inspection only. CLAUDE.md §9 is not affected (no
  new network traffic, no writes).
- **Acceptance:** `auto-enum.sh --doctor` against a host missing
  `kcat` must print a `[-] enum-kafka.sh : kcat` line and exit
  non-zero when a kafka target is planned. Unit tests: two — one
  with all deps satisfied, one with a canned-missing binary.
  CHANGELOG under `Added` → `network/host-deps.json` and
  `Enhanced` → `network/auto-enum.sh`.

## Execution order

Highest-leverage item at the top; items on the same bullet level may
run in parallel.

1. **A.2 — `enum-jdwp.sh` first.** Shortest spec, smallest probe
   (14-byte handshake + optional VM version read), highest severity
   per LoC. Clears the "cheap CRITICAL finding on a stray JVM port"
   gap immediately and gives the planner a working ASCII-echo
   dispatcher to lift the "unknown ASCII banner" bucket.
2. In parallel:
   - **A.4 — `enum-epmd.sh`** — five lines of wire protocol, one
     NAMES_REQ, one parse. Low risk; high ROI against every
     RabbitMQ/Elixir estate.
   - **B.1 — NTP opt-in knob.** Pure driver change, no dispatcher
     work; unblocks the rev3 NTP row and any future opt-in dispatcher.
3. **A.3 — `enum-mssql-browser.sh`.** SSRP parser + planner-feed
   path; direct uplift to the existing MSSQL dispatcher's coverage.
   Runs after A.2/A.4 land green because it introduces the first
   UDP-only dispatcher in this sprint batch (unicast guards need a
   code-review pass).
4. In parallel:
   - **A.1 — `enum-saltstack.sh`.** ZMTP greeting parser; moderate
     complexity (version-band logic for the CVE-match arm).
   - **B.2 — In-tree IPP + telnet fixtures.** Independent of any
     dispatcher; can land any time after B.1.
5. **A.5 — `enum-amt.sh` last.** LAB-UNTESTED, same posture as
   `enum-voisus.sh`. Ships with the version-band table, offline
   fixture-driven tests, and the `[LAB-UNTESTED]` banner; operator
   validation against real vPro hardware is a follow-up out of
   PLAN-005 scope.
6. **B.3 — `--doctor` + host-deps manifest.** Lands last because the
   manifest's dispatcher list must include the five new entries
   from §A. Do not merge B.3 before A.1–A.5 are in `[Unreleased]`.

## Out of scope

- OT/ICS protocols — ADR-005 closes that lane; any OPC/MMS/Siemens/
  Melsec work is **not** in PLAN-005.
- Mass-SaaS scanners (Okta/O365/Workspace) — brainstorm §5 excludes
  them.
- Exploitation helpers for any Tier-1 service: no `--rce`, no
  `--write`, no cred-spray, no cookie-brute — those surfaces are
  either out of this repo entirely or route through the existing
  lockout-aware scheduler (not PLAN-005).
- Tier-2 and Tier-3 services from the brainstorm (big-data stack,
  VPN edge appliances, NETCONF, TACACS+, IBM MQ, SAP NI, Puppet,
  Redfish, RTSP, Grafana, Jolokia, long-tail DBs, mail admin,
  log/SIEM, mesh/proxy admin, Prometheus exporters, ONVIF,
  WireGuard/OpenVPN ID, H.323/SCCP/IAX, mainframe DRDA, SAP Msg
  Server, firewall mgmt planes, service-mesh deep inspection, CCTV
  OEM admin, Perforce/svnserve, printer OEM admin, WebDAV). These
  are candidates for PLAN-006.
- Cross-cutting enhancements from brainstorm §6 (SRV-driven follow-up,
  TLS-SAN mining, generic unauth-admin-GUI detector, WebSocket
  upgrade probe, gRPC reflection detector, OIDC/SAML metadata,
  LDAPS StartTLS cross-check, default-cred catalog expansion,
  harmonised CSV emit, probe-cost budgeting). Also PLAN-006 fodder.
- Version bump / release tagging. PLAN-005 is proposal-only; the
  v0.37.0 bump + CHANGELOG roll happens when A.1–A.5 + B.1–B.3 are
  code-complete, not here.

## Peer-review hook

Before any A/B commit lands, run PLAN-005 through the model-tiering
peer review per `/home/net0ruser/.claude/CLAUDE.md` § *Model tiering
& review* — independent Tier-2 reviewer (Sol 5.6 `xhigh` via
`/codexrev`, or Daybreak Blue `xhigh` for the cyber-leaning
dispatchers — A.1 Saltstack, A.2 JDWP, A.5 Intel AMT). Do **not**
launch the review from this plan; it is a named gate the executor
clears before merging the first A-dispatcher.
