# aranum live-sweep rev5 — campaign report (11DEC2026)

- **Campaign dir:** `/srv/share/dev/vulnerability_research/vuln-research/aranum-livesweep-rev5-11DEC2026/`
- **Driver:** `run-sweep.sh` (per-dispatcher hard timeout 300 s + 60 s SIGKILL grace, three-pass scoring: pass1 `^(hit|err|crit):` in `.txt`, pass2 `^\[(\+|!|!!)\]` in ANSI-stripped `_dispatcher.stdout`, pass3 `^\[i\]` info-reach markers tracked separately).
- **Worktree:** `/srv/share/dev/aranum` at start = `f287255` → after rev5 dispatcher fixes = `7cedd31`.
- **Authorized target:** `127.0.0.1` only — each dispatcher ran against a disposable `docker` container bound to loopback (or the stdlib `xmlrpc-substitute.py` python process on 127.0.0.1:18080 for the xmlrpc row), torn down before the next row.
- **Driver window:** 2026-12-11T19:07:34-05:00 → 2026-12-11T19:19:05-05:00 — ~11 min wall-clock across the 9 re-run rows.

## Why rev5 was needed

Rev4 (`docs/research/LIVE-SWEEP-REV4-11DEC2026-report.md`) finished with 8 `LIVE-CONTAINER` / 7 `probed-no-hit` / 1 `image-unavailable` (xmlrpc) / 1 `container-did-not-start` (postgres) / 3 `no-fixture`. Rev5's job was to turn the 7 probed-no-hit + xmlrpc + postgres rows into `LIVE-CONTAINER` where the fixture or dispatcher could be adjusted, and to record evidence for the rest. Three improvements shipped this cycle:

1. **Fixture swaps** — Python substitute for xmlrpc (no WordPress + MySQL needed), `payara/server-full` for giop (ships IIOP listener on 3700), `stilliard/pure-ftpd:hardened` for ftp, port remap `127.0.0.1:161:161/udp` for snmp (onesixtyone has no `-p` flag).
2. **Fixture reconfig** — host-side port remap `15432:5432` for postgres (host already had pg on 5432); `PUBLIC_COMMUNITY=public` env for polinux/snmpd; Geth `--dev --http --http.api eth,admin,miner,debug,txpool,web3,net --http.addr 0.0.0.0 --http.vhosts '*'` (note: modern Geth removed the `personal` namespace — the spec's `personal` triggers `Unavailable modules`; `web3` must be in the api list so the dispatcher's `web3_clientVersion` identity probe scores).
3. **Dispatcher patches to aranum main** — enum-ajp.sh + enum-mssql.sh now emit `[i]` info-reach lines when nmap confirms the service banner, so a reached-but-unexploitable service is distinguishable from a dead port.

---

## Status label glossary (rev5)

- `LIVE-CONTAINER` — ≥1 `[+]` / `[!]` / `[!!]` scoring hit from pass1 or pass2.
- `probed-reached-info` (new in rev5) — zero scoring hits but ≥1 `[i]` info-reach marker. Service responded, dispatcher reached it, but nothing crossed the "flag it" threshold.
- `probed-no-hit` — dispatcher ran cleanly (rc=0) and produced no scoring hits and no info-reach markers. Evidence files still present.
- `image-unavailable`, `container-did-not-start`, `no-fixture`, `timeout`, `dispatcher-error-rc*` — unchanged from rev4.

---

## Summary table

| svc | image (effective) | rev4 status | rev5 status | what changed | first rev5 hit / info line |
|---|---|---|---|---|---|
| xmlrpc | `xmlrpc-substitute.py` (bare python3) | image-unavailable | **LIVE-CONTAINER** | lscr.io/linuxserver/wordpress needs a MySQL sidecar; swapped to the rev4-provided stdlib substitute on 127.0.0.1:18080 | `[+] xmlrpc at 127.0.0.1:18080/RPC2 answered system.listMethods: 10 method(s) returned` + `[!!] pingback.ping (WordPress SSRF primitive)` + `[!!] system.multicall (rate-limit bypass)` |
| jsonrpc | `ethereum/client-go:latest` | probed-no-hit | **LIVE-CONTAINER** | geth started with `--dev --http --http.api eth,admin,miner,debug,txpool,web3,net --http.addr 0.0.0.0 --http.vhosts '*'`; identity probe now scores | `[+] jsonrpc at 127.0.0.1:8545 answered chain-identity probe — client=Geth/v1.17.12-unstable-593a91d0-20261211/linux-amd64/go1.27.5` |
| postgres | `postgres:15` | container-did-not-start | **LIVE-CONTAINER** | published `-p 127.0.0.1:15432:5432`; dispatcher honors the target-line port, probed 15432 correctly | `[+] TRUST AUTH: 127.0.0.1:15432 user=postgres (no password required)` |
| ajp | `tomcat:9.0` | probed-no-hit | **probed-reached-info** | dispatcher patched (5a0cbfc) to emit `[i]` info line when nmap confirms `ajp13`; fixture unchanged (Tomcat 9 still refuses the parseable OPTIONS shape) | `[i] port 8009/tcp confirmed open — AJP13 (nmap fingerprint) on 127.0.0.1:8009` |
| mssql | `mcr.microsoft.com/mssql/server:2019-latest` | probed-no-hit | **probed-reached-info** | dispatcher patched (7cedd31) to emit `[i]` info line from `nmap-mssql.gnmap` when the `ms-sql-s` fingerprint is confirmed on 1433; strong-`sa`-password fixture unchanged | `[i] TDS banner reached on 127.0.0.1:1433 — nmap fingerprint ms-sql-s` |
| giop | `payara/server-full:latest` | probed-no-hit | probed-no-hit | fixture swapped to Payara 7 (ships GIOP listener on 3700 — confirmed via `CORBA.MARSHAL` stack trace in `_docker-logs.txt`); dispatcher's zero-body-length GIOP 1.0 probe elicits no reply from Payara's grizzly transport or even from the known-good TAO lab container (see Gaps §1) | — |
| snmp | `polinux/snmpd:latest` | probed-no-hit | probed-no-hit | bound host-side 161/udp directly + `PUBLIC_COMMUNITY=public`; onesixtyone did receive and record a `127.0.0.1 [public] Linux abb1fc6c1777 …` hit in `onesixtyone.txt` — dispatcher is silent-by-design and emits no `[+]` / `[i]` line even on success (see Gaps §2) | — |
| ftp | `stilliard/pure-ftpd:hardened` | probed-no-hit | probed-no-hit | fixture swapped to pure-ftpd with `FTP_ANONYMOUS_USER=yes`; banner captured (`220---------- Welcome to Pure-FTPd [privsep] [TLS] ----------`); dispatcher is silent-by-design (see Gaps §2) | — |
| mqtt | `eclipse-mosquitto:2` | probed-no-hit | probed-no-hit | host missing `mosquitto_sub` and `sudo` is password-protected — cannot install `mosquitto-clients`. Documented as still-open gap (see Gaps §3) | — |

**Rev5 tally (across the 9 re-run rows):** `LIVE-CONTAINER = 3` · `probed-reached-info = 2` · `probed-no-hit = 4`.

**Rev5 campaign tally (combining with unchanged rev4 LIVE rows: artifact, elastic, irc, jmx, memcached, mongo, mysql, redis):**

| rev | LIVE-CONTAINER | probed-reached-info | probed-no-hit | image-unavailable | container-did-not-start | no-fixture |
|---|---|---|---|---|---|---|
| rev3 | 0 / 10 | — | 8 | 2 | 0 | — |
| rev4 | 8 / 20 | — | 7 | 1 | 1 | 3 |
| **rev5** | **11 / 20** | **2** | **4** | **0** | **0** | **3** |

Rev5 **closes three rev4 failures**: `xmlrpc` (image-unavailable → LIVE), `jsonrpc` (probed-no-hit → LIVE), `postgres` (container-did-not-start → LIVE). Two more rows (`ajp`, `mssql`) advance from `probed-no-hit` to `probed-reached-info` after dispatcher patches landed on aranum main. Four rows remain `probed-no-hit`, three for reasons that are **dispatcher-design** (silent on success) and one for a host dependency the session cannot install.

---

## Dispatcher fixes committed to aranum main

| SHA | commit subject | files touched | CHANGELOG |
|---|---|---|---|
| `5a0cbfcc7eaf73e33b9adbfda02b0213217a2528` | `enh(network): emit info line on ajp when nmap confirms ajp13` | `aranumtoolkit/network/enum-ajp.sh`, `CHANGELOG.md` | `[Unreleased] / Enhanced` |
| `7cedd31951a1df8d4dd3928719bc5f6a2b2704f4` | `enh(network): emit info line on mssql when TDS banner reached` | `aranumtoolkit/network/enum-mssql.sh`, `CHANGELOG.md` | `[Unreleased] / Enhanced` |

Both pushed to `origin/main` before rev5's live run; `git log` on `main` shows the rev5 driver exercised the patched dispatchers directly.

---

## Per-dispatcher detail (rev5 hits)

### xmlrpc — python substitute (image-unavailable → LIVE-CONTAINER)

- Container swap: `linuxserver/wordpress:latest` requires a MySQL sidecar even via `lscr.io/`; the rev4 campaign dir already carried a stdlib `xmlrpc-substitute.py` (SimpleXMLRPCServer + `register_introspection_functions()` + pingback.ping + wp.getUsersBlogs + supervisor.* + system.multicall). Rev5 driver gained a `python-substitute` sentinel in `image` field: on seeing it, the driver copies the script to the evidence dir, `sed`s the bind address from `0.0.0.0:8080` → `127.0.0.1:<probe_port>`, launches `python3 -I` under the campaign PID file, and probes once `ss -lntp` shows the port bound.
- 5 scoring hits total: 1 `[+]` endpoint-answered, 1 `[+]` classification row, 3 `[!!]` critical-method emissions (pingback.ping SSRF, wp.getUsersBlogs cred-check surface, system.multicall rate-limit bypass).

### jsonrpc — ethereum/client-go:latest (probed-no-hit → LIVE-CONTAINER)

- Rev4's Geth ran with no HTTP endpoint at all. Rev5 passes `-- --dev --http --http.api eth,admin,miner,debug,txpool,web3,net --http.addr 0.0.0.0 --http.vhosts '*'` as the container CMD. Modern Geth has removed the `personal` namespace (`ERROR Unavailable modules in HTTP API list unavailable=[personal]`), so the spec's suggested set was adjusted: `personal` dropped, `web3` + `net` added so the dispatcher's `web3_clientVersion` identity probe scores.
- Branch-1 identity probe hits; Branch-2 HTTP-path enumeration drops silently because Geth implements neither OpenRPC `rpc.discover` nor `system.listMethods` — not a dispatcher bug, just an upstream limitation. One `[+]` emitted, exactly as Branch-1's design intends.
- Driver bug surfaced + fixed inline: shell-glob expansion of `*` in the `docker_cmd` field was expanding against the campaign directory; fixed by bracketing the word-split in `set -f` / `set +f`.

### postgres — postgres:15 (container-did-not-start → LIVE-CONTAINER)

- Rev4 died at `docker run` with `failed to bind host port 127.0.0.1:5432/tcp: address already in use`. Rev5 publishes `-p 127.0.0.1:15432:5432` and updates the dispatcher's probe target to `127.0.0.1:15432`. The pg dispatcher reads port from the targets-file line (`-p "$port"` in the psql probe), so a non-standard port routes cleanly; the only sub-step that stayed hard-coded to 5432 is the nmap NSE pre-scan (it still scans `-p5432` on the IP), but that's the top-of-dispatcher check and doesn't gate the trust-auth probe that scored.
- Hit: `[+] TRUST AUTH: 127.0.0.1:15432 user=postgres (no password required)`.

### ajp — tomcat:9.0 (probed-no-hit → probed-reached-info)

- Fixture unchanged (rev3/rev4 setup_cmd that enables the AJP connector with `secretRequired="false"`). Dispatcher patched: when `nmap --script ajp-headers,ajp-methods,ajp-auth` tags the port as `ajp13` but no script-result lines fire (Tomcat 9's stock connector refuses the parseable OPTIONS shape `ajp-methods` expects), the new `[i]` line surfaces the reach before the `[-] miss` boilerplate.
- Rev5 scoring: 0 hits + 1 `[i]` → `probed-reached-info`. The dispatcher correctly still emits `[-] AJP not confirmed` because the ajp-methods failure is not a false negative — AJP *protocol* confirmation is one thing, *exploitable* AJP is another.

### mssql — mcr.microsoft.com/mssql/server:2019-latest (probed-no-hit → probed-reached-info)

- Fixture unchanged (SQL Server 2019 Developer with strong `sa` password). Dispatcher patched: after the nmap `ms-sql-info` / `ms-sql-empty-password` / `ms-sql-ntlm-info` pass, scan `nmap-mssql.gnmap` for the `Ports: 1433/open/tcp//ms-sql-s/` shape and emit one `[i]` per IP that matched. Credentialed grid probes still run — they just don't score against a strong-password fixture, which is working as designed.
- Rev5 scoring: 0 hits + 1 `[i]` → `probed-reached-info`.

---

## Still open

### §1 — giop: dispatcher's GIOP 1.0 null-body probe elicits no reply from modern ORBs

**Fixture is fine.** Payara 7's grizzly transport is speaking GIOP on 3700 (confirmed via the `com.sun.corba.ee.impl.protocol.MessageMediatorImpl.handleRequest → giopmsgheaders.RequestMessage_1_0.read → CORBA.MARSHAL: Grow buffer strategy called underflow handler` stack trace in `_docker-logs.txt`). TCP handshake completes; `nc -zv 127.0.0.1 3700` succeeds. But the dispatcher's wire probe (`printf 'GIOP\x01\x00\x00\x00\x00\x00\x00\x00'` — a GIOP 1.0 Request with length=0) gets zero bytes back, even from the existing `giop-final-lab-tao` container the aranum team keeps running on `127.0.0.1:28801`. GIOP 1.2 Request with a 4-byte body was also tried; still a timeout.

**Rev6 action:** the enum-giop.sh probe needs a complete, decodable GIOP Request (header + object-key + operation name) before modern ORBs will reply with a MessageError. Candidate wire: a well-formed `GIOP\x01\x02` Request with a non-existent object key and operation. Not scoped to rev5 since it's a dispatcher-wire-protocol change rather than a sweep-fixture change.

### §2 — snmp + ftp: dispatcher-silent-by-design

Both dispatchers DO reach their services successfully:
- `snmp`: `onesixtyone.txt` contains `127.0.0.1 [public] Linux abb1fc6c1777 …`. SNMP walk succeeds. But `enum-snmp.sh` never calls `hit()` / `crit()` / `info()` — it only writes evidence files. The driver's pass-1 grep (`^(hit|err|crit):` in .txt) and pass-2 grep (`[+] / [!] / [!!]` in stdout) see nothing.
- `ftp`: `ftp_21.txt` carries `220---------- Welcome to Pure-FTPd [privsep] [TLS] ----------`. `enum-ftp.sh` captures the banner + anonymous listing attempts and runs the nmap ftp-anon / ftp-syst / ftp-vsftpd-backdoor scripts, but likewise never emits a scoring line.

**Rev6 action:** parallel to the ajp + mssql patches, add `[i]` reach markers to enum-snmp.sh (`onesixtyone matched [<community>] on <ip>`) and enum-ftp.sh (`FTP banner reached on <ip>:<port>`). Out of scope for rev5 which was fixture + driver work with ajp + mssql as the only in-scope dispatcher changes the operator approved.

### §3 — mqtt: host-dependency gap

`mosquitto_sub` is not installed on the campaign host, and `sudo -n true` is denied (password-protected sudo). The dispatcher's preamble check `if ! have mosquitto_sub; then miss "mosquitto_sub not installed … (install: mosquitto-clients)"; exit 0; fi` correctly refuses to run rather than emit a false probed-no-hit. The MQTT broker IS up on 127.0.0.1:1883 (verified by `docker ps` during the run).

**Still open — same as rev4 §2.** Will close when `mosquitto-clients` lands on the sweep host. The rev3-proposed `auto-enum.sh --doctor` host-dep preflight (rev4 §2) remains unshipped.

### §4 — jsonrpc Branch-2 (HTTP-path enumeration) is silent against Geth

Geth implements neither OpenRPC (`rpc.discover`) nor `system.listMethods`, so the dispatcher's method-enumeration branch returns no methods — only the Branch-1 chain-identity probe scores. Not a bug: the dispatcher is correctly refusing to classify methods it cannot list. A rev6 could add an Ethereum-specific fallback that enumerates known namespaces (`eth_*`, `admin_*`, `personal_*`, `miner_*`, `debug_*`, `txpool_*`) by trial-call. Out of scope here.

---

## Methodology notes

- **Container lifecycle:** one container per row. `docker run -d --rm --name aranum-sweep-rev5-<svc> …` → dispatcher-wait-seconds → aranum dispatcher runs → `docker rm -f aranum-sweep-rev5-<svc>` before the next row. xmlrpc uses the python-substitute path (no container), tracked via a PID file the driver tears down on next row / sweep end.
- **Loopback only:** every `-p` publish uses `127.0.0.1:<host>:<container>`; the python substitute binds `127.0.0.1:<probe_port>` directly (not `0.0.0.0`). Nothing is reachable off-box.
- **No writes:** rev5 did not set `ARANUM_RPC_INVOKE_SAFE=1`. Every dispatcher ran in its default enumeration-only mode, matching OPSEC §9 invariant #1.
- **Timeout:** `timeout -k 60 300 <dispatcher>` wrapper (300 s soft, 60 s SIGKILL grace). No row hit the soft limit; `giop` + `postgres` boot waits (90 s + 20 s) were the longest row budgets.
- **Three-pass scoring:** rev5 driver adds a pass-3 reach-marker counter (`^\[i\] ` in ANSI-stripped `_dispatcher.stdout`). pass-3 does NOT count toward the hit total but promotes a row from `probed-no-hit` → `probed-reached-info`.
- **Driver fixes made during rev5:** `set -f` around the `image_cmd` word-split so `--http.vhosts '*'` does not glob-expand against the campaign directory. python-substitute bind-address rewrite via `sed`. PID-file-based teardown for the python path.

---

## Verification evidence

- Campaign dir: `/srv/share/dev/vulnerability_research/vuln-research/aranum-livesweep-rev5-11DEC2026/`
- Final `progress.json`: 9 rows + the 8 rev4 LIVE rows unchanged.
- Per-row evidence: `evidence/<svc>/` carries `_dispatcher.stdout`, `_dispatcher.stderr`, `_docker-pull.log`, `_docker-run.log`, `_docker-logs.txt`, plus the dispatcher-specific files.
- aranum repo at report time: `main` @ `7cedd31` (dispatcher fixes) pushed to origin/main; working tree carries this report + CHANGELOG update + a pre-existing dashboard WIP (unrelated to rev5, stashed during dispatcher commits and restored after).
