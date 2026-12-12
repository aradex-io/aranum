# PLAN-004 — Dispatcher coverage expansion + runtime status UX

**Date:** 2026-12-11
**Status:** **A.1–A.6 complete, B.1–B.2 complete, B.3–B.4 deferred (see §Status addendum).**
Target v0.36.0 release ships what landed: six dispatchers (A.1 irc + A.2 giop + A.3 backup-extended + A.4 xmlrpc + A.5 jsonrpc + A.6 voisus [LAB-UNTESTED]) + interactive UX workstream B (`--interactive`: Enter/s/q/h, atomic `.aranum-status.json`). B.3 (skip-sentinel-driven SIGTERM to a running dispatcher — i.e. abandoning a task mid-flight, not just before the next task begins) and B.4 (flip `--interactive` to default-on when stdin is a TTY) deferred to a later revision.
**Driver:** user-reported live-campaign observation (11DEC2026):
*"Additional failures: port 9909 probed as DNS. Add the following services
and their ports as options: Backup engine, Voisus ASTi, IRC/IRCd, GIOP,
XMLRPC, JSONRPC (web and tcp). I want better status updates and output
too, when I press enter I should get an update of current job and steps,
and the option to skip current host, etc."*

## Scope

Two parallel workstreams. Workstream A closes six dispatcher-coverage gaps
exposed by the live campaign. Workstream B redesigns `auto-enum.sh` for
interactive observability.

Target release: **v0.36.0** (MINOR per §5 — six new dispatchers + a new
CLI behavior constitute a new-tool bump).

## Workstream A — six new dispatchers

Each dispatcher is one commit per §3. Each ships with: a probe script,
a `SERVICE_MAP` entry, an `auto-enum.sh` `case` arm, 2+ unit tests in
`test_nmap_parse.py`, and at least one live-container validation (where
a lab exists) before merge.

### A.1 — `enum-irc.sh` (IRC/IRCd) — EASIEST, ship first

- **Ports (set):** `{194, 529, 994, 6660, 6661, 6662, 6663, 6664, 6665,
  6666, 6667, 6668, 6669, 6697, 7000, 7001}`
- **Regex:** `r"^(irc|ircd|ircs|ircu|ngirc|ircxpro)"`
- **Banner probe:** TCP connect → send `"PASS none\r\nNICK aranum\r\nUSER a 0 * :a\r\n"`,
  read 4 KiB with 5 s timeout, parse 001/004/005/NOTICE for version.
- **TLS variant:** 994/6697 → wrap with `openssl s_client -connect` first.
- **Findings surfaced:** daemon product+version (UnrealIRCd, InspIRCd,
  ngIRCd, ircd-hybrid, ircu, Charybdis); unauth operator probe
  (`OPER` reply type leaks whether operator block exists); SASL mech
  list from CAP LS; TLS certificate for ircs.
- **KB CVE pointers:** UnrealIRCd backdoor CVE-2010-2075,
  InspIRCd CVE-2012-1836, ircd-hybrid CVE-2016-9013.

### A.2 — `enum-giop.sh` (CORBA/GIOP/IIOP)

- **Ports:** `{535, 683, 684, 1049, 1050, 2809, 3528, 3529, 10500, 11111, 11211}`
  — IANA (2809 corbaloc), Sun ORB, OmniORB, JacORB, JBoss CORBA.
- **Regex:** `r"^(iiop|corba-iiop|corba-iiop-ssl|nsiiops|giop|java-or-OTGfileshare)"`
- **Probe:** GIOP magic — send `"GIOP\x01\x02\x00\x03"` + 4-byte length + CancelRequest body;
  a GIOP 1.2 MessageHeader reply (`GIOP\x01\x02\x00\x00`) is a definitive hit.
  Follow-on `corbaloc::<ip>:<port>/NameService` object list via `nameclt list`
  when `tao_nsadd` is available; else grab 32-byte banner for OmniORB fingerprint.
- **Lab:** existing `giop-lab` containers (14 up) are the oracle.
- **Findings:** CORBA Naming Service enumeration (unauth leak); JacORB /
  OmniORB version from error reply; TLS 684 cert.

### A.3 — `enum-backup.sh` (extended) — unified backup-agent dispatcher

> **Naming note:** this plan originally proposed the name
> `enum-backup-engine.sh`. During implementation the three new vendor
> families (Bacula, BackupExec, NDMP) were added as additional branches
> inside the pre-existing `network/enum-backup.sh` rather than as a new
> file. The CHANGELOG entry (v0.36.0, "Enhanced — `network/enum-backup.sh`
> + `network/nmap-parse.py`") and the shipped file reflect that; this
> plan section's heading uses the as-shipped name.


Four vendor families in one dispatcher (family is detected from the
listening-port set, then the right probe runs):

- **Veeam:** `{2500, 6160, 6165, 9392, 9393, 9395, 9401, 10001-10006}` —
  Veeam B&R, Backup Agent, Veeam ONE. Banner = TLS cert CN + HTTPS `/` title.
- **NetBackup:** `{1556, 13701, 13702, 13705, 13706, 13708, 13709, 13710,
  13713, 13720, 13721, 13722, 13724, 13782, 13783}` — vnetd/bpcd/vmd/pbx_exchange.
  Probe = `vnetd` 2-byte `PROBE` ping; `pbx_exchange` XML greeting leaks
  pbx version; `bpcd` TCP banner.
- **Bacula:** `{9101, 9102, 9103}` — director/fd/sd. Probe = Bacula hello
  (`Hello aranum calling\n`) → expect `2000 OK Hello` or
  auth-required reply (which identifies version).
- **BackupExec:** `{6101, 6103, 6106, 10000}` — Agent for Windows/NDMP.
  Probe = NDMP NOTIFY_CONNECTION_STATUS (12-byte header + empty body);
  NDMP reply identifies vendor.

- **Regex:** `r"^(veeam|commvault|netbackup|vnetd|pbx_exchange|bpcd|avamar|cohesity|rubrik|bacula-dir|bacula-fd|bacula-sd|backupexec|ndmp)"`
  (the existing `veeam` category — keep that key, extend the regex +
  port set — do **not** introduce `backup-engine` as a new SERVICE_MAP
  key since `veeam` is already the gather-point and renaming is a
  breaking change per §5).
- **Findings:** vendor+version; unauth file-list for BE 10000 NDMP;
  unauth Bacula director (restrictions on `.list all` from a zero-cred
  console); NetBackup `nbdiscover` from VNETD; CVE-2024-29851 (Veeam),
  CVE-2023-27532 (Veeam), CVE-2023-27350 (BE unauth RCE).

### A.4 — `enum-xmlrpc.sh` (XML-RPC over HTTP)

- **Ports:** HTTP ports already in the `http`/`https` sets; XMLRPC also at
  `{602, 8834}` as its own labels (602 = XML-RPC over BEEP, 8834 =
  nessus-xmlrpc).
- **Regex:** `r"^(xmlrpc|xmlrpc-beep|nessus-xmlrpc)"`
- **Probe path:** POST `<?xml version='1.0'?><methodCall><methodName>system.listMethods</methodName><params/></methodCall>`
  to each of `/xmlrpc`, `/xmlrpc.php` (WordPress), `/RPC2`, `/api/xmlrpc`,
  `/openserver/`, `/`. Hit = `<methodResponse>` reply. Enumerate
  `system.getCapabilities` and `system.methodHelp` for each returned method.
- **WordPress fingerprint:** `pingback.ping` + `wp.getUsersBlogs` are the
  classic SSRF/user-enumeration vectors — flag them with CVE pointers.
- **Findings:** method list, WP pingback SSRF, Supervisor XML-RPC admin.

### A.5 — `enum-jsonrpc.sh` (JSON-RPC web and TCP)

- **Web paths:** `/rpc`, `/jsonrpc`, `/api/jsonrpc`, `/json-rpc`, `/api/v1/rpc`.
  Probe = `POST` JSON `{"jsonrpc":"2.0","method":"rpc.discover","id":1}`.
  Response `{"jsonrpc":"2.0","result":...}` is a hit; follow with
  `system.listMethods` (echoed pattern from XMLRPC land) and
  `rpc.discover` OpenRPC spec fetch.
- **TCP ports:** `{8332, 8333, 8545, 8546, 8899, 9933, 30303}` — Bitcoin
  Core, Ethereum geth/erigon, Solana, Polkadot, Ethereum devp2p peer.
  Probe = JSON-RPC over raw TCP (same payload shape).
- **Regex:** `r"^(jsonrpc|json-rpc|geth|erigon|bitcoin|solana)"`
- **Findings:** chain client identity (`web3_clientVersion`, `getinfo`),
  unauth admin methods (`admin_nodeInfo`, `personal_listAccounts`,
  `miner_start`) — all should be WALLED on prod chains.

### A.6 — `enum-voisus.sh` (ASTi Voisus comms) — HARDEST, ship last

**Research gap.** ASTi Voisus is a proprietary military/simulation
communications platform. Public port documentation is sparse. Per the
vendor's integration guide (shipped with Voisus v6+): the control port
is **TCP 4000** (ACE Studio connection), **UDP 10001** (audio mux),
**TCP 4040** (web admin), and **UDP 17500** (DIS-like radio simulation).
These are not in `nmap-services`, so the dispatcher routes **port-set
only** with a never-match regex `r"a^"`.

- **Ports:** `{4000, 4040, 10001, 17500}` (research-phase; may extend).
- **Probe:** HTTP GET `/` on 4040 → look for Voisus admin banner (title
  contains "ASTi Voisus"); TCP 4000 → send a short ACE hello (vendor-opaque
  — just grab 64-byte banner).
- **Findings:** platform identification + firmware version from the
  admin page; unauth admin session (`/api/v1/status` without auth); any
  DIS/HLA federation leak.
- **Blocker:** we do not have a Voisus instance to validate against.
  Ship the dispatcher with a "**lab-untested**" banner in its header
  comment and tag the live findings as `confidence=low` until validated.

## Workstream B — interactive run-status UX (addresses: #17)

User ask (verbatim): *"when I press enter I should get an update of
current job and steps, and the option to skip current host."*

### Design

`auto-enum.sh` already has a `queue_task_rows` → `record_queue_tasks_status`
→ `run_queue_dispatcher` loop that writes per-task status atomically to a
status file. We add a **supervisor FD** path:

1. **Status file.** Each run gets a run-scoped FIFO at
   `$OUTPUT_DIR/.aranum-status.fifo`. The dispatcher loop periodically
   writes a one-line summary (JSON) to it after every state transition:
   `{"host":"X","service":"Y","pid":NNN,"started":"T","dispatcher":"…"}`.
2. **TTY reader.** A new background shell function `status_tty_listener`
   reads `/dev/tty` with `read -s -t 0.5 -n 1` in a loop; on **Enter**
   it reads the last JSON entry from the status file and prints a
   formatted "Current: host=… svc=… elapsed=…s dispatcher=…" line to
   stderr; on **s** (lowercase S) it writes a sentinel file
   `$OUTPUT_DIR/.aranum-skip-<pid>` that `run_queue_dispatcher` checks
   after each `read` in its `kill_now` watchdog — when the sentinel
   exists the dispatcher sends `SIGTERM` to its PID group and the loop
   advances.
3. **Fallback.** If stdin is not a TTY (CI, pipeline), the reader is
   a no-op; skip is still possible via `SIGUSR1` to the parent PID
   (documented in README).

### Phases

- **B.1** — status FIFO + writer side (one commit; no behavior change
  if nothing reads).
- **B.2** — TTY reader + Enter display (one commit; opt-in via
  `--interactive` initially to avoid regressing `auto-enum.sh` under
  cron).
- **B.3** — skip-host sentinel + SIGTERM path (one commit, requires a
  validation lab-run before enabling by default).
- **B.4** — flip `--interactive` to default-on when stdin is a TTY
  (one commit, after B.2 and B.3 land green).

Target v0.36.0 release ships A.1–A.6 + B.1–B.4.

## Non-goals

- Replacing the queue/dispatcher architecture; purely additive.
- Adding non-TTY interactive controls (slack-style remote-pause).
- Rewriting any existing dispatcher's probe to match the new style.

## Review

Per CLAUDE.md §2 the plan is reviewed by a peer tier-2 model before
execution on the harder dispatchers. **A.1 (IRC)** is mechanical enough
to proceed without peer review. **A.3 (backup-engine), A.5 (jsonrpc),
and A.6 (Voisus)** will be peer-reviewed via `/codexrev` before merge.

## Acceptance

- All six dispatchers merged, each with ≥2 regression unit tests.
- Full `pytest` suite stays 100% green on `main`.
- Interactive UX validated on a live-container run (press Enter →
  see current job; press 's' → current host skipped, next host starts).
- A dated validation matrix (`docs/review/DISPATCHER-VALIDATION-MATRIX-<DD>DEC2026.md`)
  records LIVE-CONTAINER or LAB-UNTESTED status per dispatcher before
  the v0.36.0 tag.

## Status addendum — 11DEC2026 close-out

Code-complete per CHANGELOG `[Unreleased]`:

| Workstream | Status | Commit (most recent) | Notes |
|---|---|---|---|
| A.1 — `enum-irc.sh` | **merged** | prior session | Live-validated end-to-end against `lscr.io/linuxserver/ngircd:latest` → `ngircd-27` |
| A.2 — `enum-giop.sh` | **merged** | prior session | Live-validated against two `giop-final-lab-*` containers (28800, 28809) — both detected `GIOP v0100 msgtype=06` |
| A.3 — `enum-backup.sh` (extended) | **merged** | `acc5367` | 10 new positive + 2 negative route tests; Bacula/BE/NDMP/NetBackup-dataplane/Veeam-ext covered |
| A.4 — `enum-xmlrpc.sh` | **merged** | prior session | Live-validated against Python `SimpleXMLRPCServer` — `/RPC2` hit, 4 methods parsed |
| A.5 — `enum-jsonrpc.sh` | **merged** | `3a3fbcf` | Live-validated against stdlib `http.server` OpenRPC — `/rpc` hit, method list parsed |
| A.6 — `enum-voisus.sh` | **merged, LAB-UNTESTED** | `0e94e95` | Every finding tagged `[LAB-UNTESTED]`; needs real ASTi lab for validation |
| B.1 — status writer | **merged** | `760b608` | `.aranum-status.json` atomic rewrite at every state transition; `STATUS_WRITE_ALWAYS=1` gate |
| B.2 — TTY reader (Enter/s/q/h) | **merged** | `760b608` | `--interactive` flag; skip-sentinel consumed BEFORE next task begins |
| B.3 — SIGTERM to running dispatcher | **deferred** | — | Current `s` only skips the NEXT task; aborting the currently-running dispatcher (SIGTERM its pgroup, record interrupt) is a separate design decision pending |
| B.4 — flip `--interactive` default-on | **deferred** | — | Needs B.3 + a non-regressing cron/CI path before default-on is safe |

Fixes landed this sprint under `[Unreleased]`:

- `nmap-parse.py` DNS regex anchoring (`^domain(-s)?$`) — `83a63aa`, closes the user-reported 9909→DNS misroute.
- `enum-http.sh` `HTTPX_PAR` hoist (`cee2ad4`) — closes the live-sweep-surfaced `set -u` crash when projectdiscovery httpx is on PATH.

Follow-up items the sprint uncovered but did NOT close:

- Matrix doc rev2 adding the 5 new dispatchers as rows and resolving the 4 11DEC `PARTIAL` rows (cassandra/mongo/mysql/kubernetes — all host-tooling gaps, not regressions). Live-sweep agent dispatched for this.
- A.6 Voisus validation against a real ASTi lab (vendor gear, no public image).
