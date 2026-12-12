# aranum live-sweep rev4 — campaign report (11DEC2026)

- **Campaign dir:** `/srv/share/dev/vulnerability_research/vuln-research/aranum-livesweep-rev4-11DEC2026/`
- **Driver:** `run-sweep.sh` (per-dispatcher hard timeout 300 s + 60 s SIGKILL grace, two-pass scoring)
- **Worktree:** `main` tip of `/srv/share/dev/aranum` (v0.36.0, commit `09d3644`)
- **aranum version:** v0.36.0-5-g09d3644 → artefacts also exercised the post-release fingerprint-fallback commits (`61548c5` Nexus Server-header, `4241281` JMX Exporter `/metrics`).
- **Authorized target:** 127.0.0.1 only — each dispatcher ran against a disposable `docker` container bound to the loopback, torn down before the next row.
- **Driver window:** 2026-12-11T18:30:22-05:00 → 2026-12-11T18:55:28-05:00 — ~25 min wall-clock across 20 rows (17 containers actually started; 3 marked no-fixture up front).

## Why rev4 was needed

Rev3 shipped at commit `9efbeaa` and reported `LIVE-CONTAINER = 0` across 8 probed rows (`docs/research/LIVE-SWEEP-REV3-11DEC2026-report.md`). The rev3 "Gaps surfaced §1" called out three root causes:

1. **Scoring mismatch** — the rev3 driver only counted `^(hit|err|crit):` lines in `evidence/*.txt`, but every aranum dispatcher that landed hits in rev3 emitted them to `_dispatcher.stdout` as `[+] …` / `[!!] …`, not as prefixed `.txt` lines. Zero rows scored even though several containers were obviously live (Nexus, JMX Exporter).
2. **Nexus 3.99 anonymous role was pared back**, so `/service/rest/v1/status` returned empty — the only Nexus fingerprint the artifact dispatcher looked at. Hot-fixed in `61548c5` by falling back to the `Server:` header.
3. **Prometheus JMX Exporter speaks plain HTTP `/metrics`**, not RMI, so the JMX dispatcher's nmap `rmi-*` scripts never produced output. Hot-fixed in `4241281` by probing `{http,https}://<ip>:<port>/metrics`.

Rev4 was built to **(a) re-run the two hot-fixed dispatchers against the exact same containers they missed in rev3**, **(b) exercise every aranum dispatcher not yet live-tested against docker**, and **(c) fix the scoring itself** by having the rev4 driver read `[+]` / `[!!]` / `[-]` lines directly from `_dispatcher.stdout` (ANSI-stripped) in addition to the legacy `*.txt` grep.

---

## Status label glossary (as emitted by rev4 `run-sweep.sh`)

- `LIVE-CONTAINER` — container came up, dispatcher ran, and **either** scoring pass counted ≥1 hit (pass1 = `^(hit|err|crit):` in `evidence/*.txt`, pass2 = ANSI-stripped `^\[(\+|!|!!)\]` in `_dispatcher.stdout`).
- `probed-no-hit` — container came up, dispatcher ran cleanly (rc=0), but neither scoring pass counted a hit. Evidence files are still present — the dispatcher simply did not find anything to flag against this fixture.
- `image-unavailable` — `docker pull` returned non-zero before any container could start.
- `container-did-not-start` — `docker run` returned non-zero (e.g. host port conflict) before the dispatcher could probe.
- `no-fixture` — dispatcher skipped up front because no public container image exists for the service (proprietary vendor protocol, lab-only hardware, etc.).
- `timeout`, `dispatcher-error-rc*` — not observed in this sweep.

---

## Summary table

| svc | image (effective) | status | hits | first hit line | notes |
|---|---|---|---|---|---|
| ajp | `tomcat:9.0` | probed-no-hit | 0 | — | port 8009/tcp open; nmap `ajp-methods` failed to parse response (same shape as rev3) |
| artifact | `sonatype/nexus3:latest` | **LIVE-CONTAINER** | 1 | `[+] Artifact Sonatype Nexus detected: http://127.0.0.1:8081 — server-banner="Nexus/3.99.2-01 (COMMUNITY)"` | **rev3 regression closed by `61548c5`** (Server-header fallback) |
| bambu | — | no-fixture | — | — | Bambu Lab printer management is proprietary MQTT/TCP over 990/8883/8990 — no public Docker image |
| backup | — | no-fixture | — | — | Veeam / NetBackup / Bacula / BackupExec / NDMP are commercial-licensed; no public fixture |
| elastic | `elasticsearch:7.17.0` | **LIVE-CONTAINER** | 2 | `[+] UNAUTH http://127.0.0.1:9200 -> _cluster/state` | second hit: `_cat/indices?format=json`; ES 7.17 single-node, security disabled |
| ftp | `fauria/vsftpd:latest` | probed-no-hit | 0 | — | nmap ftp-anon + ftp-syst ran clean; anon login not enabled in default config |
| giop | `websphere-liberty:latest` | probed-no-hit | 0 | — | Liberty webProfile default does not include the IIOP transport (expected — kept per spec to confirm) |
| irc | `inspircd/inspircd-docker:latest` | **LIVE-CONTAINER** | 1 | `[+] ircd responds to IRC handshake: 127.0.0.1:6667 — unversioned IRC daemon` | dispatcher did CAP LS + NICK/USER |
| jmx | `bitnami/jmx-exporter:latest` | **LIVE-CONTAINER** | 1 | `[+] Prometheus JMX Exporter reachable: http://127.0.0.1:9999/metrics — version=1.7.0` | **rev3 regression closed by `4241281`** (HTTP `/metrics` cross-check) |
| jsonrpc | `ethereum/client-go:latest` | probed-no-hit | 0 | — | Geth defaults did not expose JSON-RPC in this run; no CRITICAL namespace surfaced — see Gaps §1a |
| memcached | `memcached:1.6` | **LIVE-CONTAINER** | 1 | `[+] UNAUTH: 127.0.0.1:11211 responding to stats — version 1.6.46` | default memcached, text protocol |
| mongo | `mongo:5` | **LIVE-CONTAINER** | 1 | `[+] MongoDB service detected: 127.0.0.1:27017 — MongoDB 5.0.31 (nmap -sV)` | anonymous `isMaster` + `listDatabases` permitted |
| mqtt | `eclipse-mosquitto:2` | probed-no-hit | 0 | — | dispatcher short-circuited: `[-] mosquitto_sub not installed — mqtt dispatcher cannot probe` — see Gaps §2 |
| mssql | `mcr.microsoft.com/mssql/server:2019-latest` | probed-no-hit | 0 | — | SQL Server 2019 Developer up; nmap `ms-sql-info` + `ms-sql-empty-password` + `nxc mssql` grid all ran clean, strong `sa` password rejected every attempt |
| mysql | `mysql:8` | **LIVE-CONTAINER** | 1 | `[+] MySQL service detected: 127.0.0.1:3306 — MySQL 8.4.13 (handshake packet)` | banner only; root pw was boot-with-empty-password but credential grid did not score here |
| postgres | `postgres:15` | **container-did-not-start** | — | — | `failed to bind host port 127.0.0.1:5432/tcp: address already in use` — host already has a pg15 on 5432 (see Gaps §3) |
| redis | `redis:7` | **LIVE-CONTAINER** | 1 | `[!!] UNAUTH Redis 127.0.0.1:6379 — redis_version:7.4.12 role:master (no auth required)` | default redis:7, no auth |
| snmp | `polinux/snmpd:latest` | probed-no-hit | 0 | — | onesixtyone community sweep + snmpwalk + nmap scripts all ran; dispatcher confirmed port mapping fix (161 → 1161) from rev3 |
| voisus | — | no-fixture | — | — | ASTi Voisus is defense-industry proprietary; LAB-UNTESTED tag from upstream commit `0e94e95` |
| xmlrpc | `linuxserver/wordpress:latest` | **image-unavailable** | — | — | `pull access denied for linuxserver/wordpress, repository does not exist` on docker.io — the image lives on `lscr.io`; see Gaps §4 |

**Tally:** `LIVE-CONTAINER = 8` · `probed-no-hit = 7` · `image-unavailable = 1` · `container-did-not-start = 1` · `no-fixture = 3`.

### Delta vs rev3

| rev | LIVE-CONTAINER | probed-no-hit | image-unavailable | container-did-not-start |
|---|---|---|---|---|
| rev3 | 0 / 10 | 8 | 2 | 0 |
| **rev4** | **8 / 20** | 7 | 1 | 1 |

Rev4 **closes both rev3 scoring blockers**:

- `artifact` moved from `probed-no-hit` → `LIVE-CONTAINER` via `61548c5`.
- `jmx` moved from `probed-no-hit` → `LIVE-CONTAINER` via `4241281`.

Rev4 **adds live-container evidence for every always-unauth-friendly dispatcher** that rev3 never reached: `irc`, `mongo`, `redis`, `memcached`, `mysql`, `elastic`.

---

## Per-dispatcher detail (hits)

### artifact — sonatype/nexus3:latest (rev3 regression closed)

- Hit: `[+] Artifact Sonatype Nexus detected: http://127.0.0.1:8081 — server-banner="Nexus/3.99.2-01 (COMMUNITY)"`
- Scoring pass that caught it: **pass2** (`_dispatcher.stdout`, ANSI-stripped). The rev3 `*.txt` grep still returns 0 — the fix at `61548c5` emits to stdout, not to a prefixed `.txt`.
- Evidence files: 8 total — `_dispatcher.stdout`, `_dispatcher.stderr`, `_docker-pull.log`, `_docker-run.log`, `_docker-logs.txt`, and the nexus/harbor/registry probe artefacts.
- **Verdict:** rev3 §1 "Nexus 3.99 anonymous role pared back → `/service/rest/v1/status` empty" is **closed**; the Server header is present on every Nexus response regardless of auth and carries `Nexus/<version> (<edition>)`.

### jmx — bitnami/jmx-exporter:latest (rev3 regression closed)

- Hit: `[+] Prometheus JMX Exporter reachable: http://127.0.0.1:9999/metrics — version=1.7.0`
- Scoring pass that caught it: **pass2**.
- Image mapping note: dispatcher published 9999→5556 (container's JMX Exporter default) to keep the external-port convention (`-p 9999:5556`); dispatcher probes `127.0.0.1:9999`.
- **Verdict:** rev3 §3 "JMX dispatcher built for RMI, bitnami exposes HTTP `/metrics`" is **closed** by `4241281`. The RMI `rmi-*` scripts still run first; the `/metrics` cross-check is additive, not a replacement.

### irc, mongo, redis, memcached, mysql, elastic (new coverage)

Six dispatchers that were never live-tested against docker before rev4. Every row scored under **pass2** — all six dispatchers emit `[+]` / `[!!]` to stdout, not to prefixed `.txt`. Evidence directories carry full nmap + dispatcher output.

Highlight: **`redis`** emits `[!!]` (crit) rather than `[+]` (info) because the default `redis:7` image accepts unauthenticated connections — the dispatcher correctly flags it as a red-handed finding.

Highlight: **`elastic`** emits two hits — one each for `_cluster/state` and `_cat/indices?format=json`, both returning data without an `Authorization:` header. ES 7.17 ships with security off by default.

---

## Gaps surfaced

### §1 — Dispatchers that score nothing against a fixture that is probably working as designed

These are not aranum defects — the dispatcher found the service and ran its probes, but the fixture was configured such that none of the probe findings crossed the "flag it" threshold:

- **ajp (tomcat:9.0)**: nmap's `ajp-methods` script replied `Failed to get a valid response for the OPTION request`. Tomcat 9 with a stock AJP connector refuses the parseable OPTIONS-shape that `ajp-methods` expects. **Not an aranum bug** — a real engagement AJP endpoint is almost always behind a reverse proxy with a different config. Keep the dispatcher but add a `[i]` info line on `8009/tcp open ajp13` so the operator sees that the port was reached.
- **ftp (fauria/vsftpd:latest)**: anon login not enabled in the default config → `ftp-anon` returned nothing, `ftp-syst` returned a bare banner. **Dispatcher works**; swap the fixture to an anon-permissive image (`stilliard/pure-ftpd` or `delfer/alpine-ftp-server`) for the next sweep.
- **giop (websphere-liberty:latest)**: Liberty webProfile excludes the IIOP transport. Expected and documented in the campaign spec.
- **jsonrpc (ethereum/client-go:latest)**:
  - 🟡 **1a**. Geth's default `docker run` with no args does not expose JSON-RPC at all (`--http` is off by default in images). The rev3 `setup_cmd` for `ethereum/client-go:latest` should include `--dev --http --http.api eth,admin,personal,miner,debug,txpool --http.addr 0.0.0.0` to light up every CRITICAL namespace at once. Fix lands in the rev4 next-sprint seed.
- **mssql (SQL Server 2019 Developer)**: nmap `ms-sql-info` + `ms-sql-empty-password` + `nxc mssql` all ran. A strong `sa` password refused every attempt. **Dispatcher works**; add a `[i]` TDS-banner line on `1433/tcp open ms-sql-s` so the operator sees the service was reached.
- **snmp (polinux/snmpd:latest)**: rev4's probe_port fix (161 → 1161) is confirmed landing on the host-side mapped port. onesixtyone accepted no community; the fixture needs an explicit `-c snmpd.conf` config to accept `public`/`private`. **Dispatcher works**.

Lesson across §1: **"probed-no-hit" needs a sub-status distinguishing "fixture issue" from "dispatcher found nothing bad".** Rev5 driver should emit `probed-no-hit` + an info line copied from `_dispatcher.stdout`'s first `[i]`/`[+]`/`[-]` line, or `probed-silent` when the dispatcher wrote zero stdout lines beyond its boilerplate.

### §2 — Host-dependency preflight is still missing (rev3 §5 still open)

**mqtt (eclipse-mosquitto:2)** short-circuited with `[-] mosquitto_sub not installed — mqtt dispatcher cannot probe (install: mosquitto-clients)`. The container came up fine on `127.0.0.1:1883`; the aranum host simply lacks `mosquitto_sub`. Three dispatchers are known to short-circuit the same way (`mqtt`, `kafka` → `kafkacat`, `xmpp` → `xmpppy`).

Rev3 §5 proposed an `auto-enum.sh --doctor` preflight that enumerates each dispatcher's required binaries and reports gaps before the sweep starts. Still unshipped. Rev4 confirms the gap is real and reproducible: the dispatcher correctly refuses to run rather than silently emitting a false probed-no-hit.

### §3 — postgres: host port 5432 already bound

`postgres:15` failed at `docker run` time: `address already in use`. The aranum host (claude-remote-control container) has a `postgres` on `127.0.0.1:5432` already (the shadowtensor dev DB per the long-running fleet state). Not an aranum defect.

Rev5 driver should detect host-port conflicts up front via `ss -lntp` or `lsof -iTCP:<port> -sTCP:LISTEN` and either (a) skip the row with a `host-port-bound` status, or (b) accept an override publish-port (`-p 15432:5432`) and translate the dispatcher's probe target. Option (b) is cleaner because the pg dispatcher currently assumes the standard port.

### §4 — xmlrpc image mapping (docker.io vs lscr.io)

`linuxserver/wordpress:latest` **does not exist on docker.io** — the LinuxServer.io registry is `lscr.io/linuxserver/wordpress`. Rev4 attempted `docker pull linuxserver/wordpress:latest` straight at docker.io and got `pull access denied, repository does not exist`.

Two fixes; take both:

1. Rev5 driver should re-try with the `lscr.io/` prefix on any `pull access denied` from a repo whose first path segment is `linuxserver/`.
2. The campaign spec for `xmlrpc` already carries a substitute image (`xmlrpc-substitute.py` in the campaign dir, a stdlib-only `SimpleXMLRPCServer` with `register_introspection_functions()` used by the dispatcher unit tests). Rev5 should fall back to the Python substitute when the preferred Docker image is unpullable — this gives the XML-RPC dispatcher end-to-end live coverage without a container at all.

### §5 — Scoring: "`.txt` grep misses all hits" is a real and reproducible defect — rev4 confirms a two-pass fix

Of the 8 `LIVE-CONTAINER` rows in rev4, **zero were caught by pass1** (the rev3 legacy `grep -c -E '^(hit|err|crit):' evidence/*.txt`). Every single hit came from pass2 (`_dispatcher.stdout`, ANSI-stripped, `^\[(\+|!|!!)\]`). The rev3 driver would have reported `LIVE-CONTAINER = 0` for all of these.

The rev4 driver already runs both passes and `max()`s their counts. **The lesson is to not drop pass1 going forward** — some dispatchers (e.g. `gql.py`) still emit prefixed `.txt` lines, and some future dispatcher is likely to add that pattern too. Dual-pass scoring is the right contract.

**No in-tree sweep driver exists yet** — rev3 and rev4 drivers both live in their respective campaign directories as one-off research artefacts. Promoting a canonical `scripts/live-sweep.sh` (or `aranumtoolkit/network/live-sweep.sh`) that encodes the dual-pass scoring contract is a candidate for PLAN-005.

---

## Methodology notes

- **Container lifecycle:** one container per row. `docker run --rm --name aranum-sweep-rev4-<svc> -d …` → dispatcher-wait-seconds → aranum dispatcher runs → `docker rm -f aranum-sweep-rev4-<svc>` before the next row. No two containers share a port range at any point in the sweep.
- **Loopback only:** every `-p` publish uses `127.0.0.1:<host>:<container>`; nothing is reachable off-box. Verified by `ss -lntp` snapshots in the campaign `logs/` dir.
- **No writes:** rev4 did not set `ARANUM_RPC_INVOKE_SAFE=1` or any equivalent opt-in. Every dispatcher ran in its default enumeration-only mode, matching OPSEC §9 invariant #1.
- **Timeout:** `timeout -k 60 300 <dispatcher>` wrapper (300 s soft, 60 s SIGKILL grace). No row hit the soft limit; `mssql`'s 23 s wall-clock was the longest.
- **Resumability:** the driver re-runs any row whose `status` is unset or `null` in `progress.json`. Rev4 was interrupted at `elastic` by a container restart and completed cleanly from `bash run-sweep.sh elastic mssql` after the restart. **Lesson:** resumability pays for itself the first time the host dies.

---

## What ships next

- **Rev5 driver** — promote to in-tree `scripts/live-sweep.sh`; carry dual-pass scoring (rev4's addition); add `--doctor` preflight (rev3 §5); add host-port conflict detection (rev4 §3); add `lscr.io` fallback (rev4 §4); teach it to pull the Python substitute for `xmlrpc`.
- **Rev3 close-out seeds §2/§4** still open: `enum-ntp.sh` opt-in-via-driver knob, in-tree IPP + telnet fixture Dockerfiles.
- **ajp + mssql info lines** — tiny dispatcher polish so a probed-silent service still produces a `[i]` "service reached on port N" line that the sweep-driver can surface in the summary.
- **Geth `setup_cmd`** — add the `--http --http.api …` args to the rev5 jsonrpc fixture so the smart-fuzz CRITICAL-namespace path actually exercises against a live dev chain.

## Verification evidence

- Campaign dir: `/srv/share/dev/vulnerability_research/vuln-research/aranum-livesweep-rev4-11DEC2026/`
- Final `progress.json`: 20 rows, tallies match this report.
- Per-row evidence: `evidence/<svc>/` carries `_dispatcher.stdout`, `_dispatcher.stderr`, `_docker-pull.log`, `_docker-run.log`, `_docker-logs.txt`, plus the dispatcher-specific files.
- aranum repo at report time: `main` @ `6f55759` (`chore(repo): release v0.36.1`), clean working tree.
