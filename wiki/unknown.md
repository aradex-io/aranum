---
service: unknown
title: Unknown / Unidentified Service
ports: any
aliases: unknown, tcpwrapped
---

# Unknown service — quick wins

**When you see it:** nmap left a port as `unknown` / `tcpwrapped` — it matched no service
signature. This page is methodology: identify the protocol first (banner, probe responses,
byte patterns), then pivot to the right specialist page. aranum's `enum-unknown.sh` actively
probes every target (banner / newline / HTTP / `-sV`) and its default HTTP NSE expression
includes **`intrusive` and `vuln`** classes, so it is **not** read-only. The dispatcher also
automatically redirects any confirmed HTTP target into `enum-http.sh` (`--write` scope
propagates), runs a generic nuclei pass (HTTP, HTTPS, raw TCP: `network,tcp,default-logins,
exposure`), and runs `amap` when installed. The targeted NSE second pass is driven by the
dispatcher's own banner/HTTP probe artefacts, **not** by the baseline `-sV`, so a protocol
that only the baseline Nmap identified does not receive its specialist NSE set.

> Authorized testing only. On fragile / embedded / OT targets do **not** run the dispatcher
> unchanged — disable the HTTP redispatch (`NO_HTTP_UPGRADE=1`), the nuclei pass (`NO_NUCLEI=1`),
> and narrow `ENUM_UNKNOWN_HTTP_NSE` before invoking it. Sending crafted protocol probes (marked
> ✏️) can interact with the service in unexpected ways.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/None <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/None` (manual-only: true; opt-in gate required: false).
- Default ports (from wiki frontmatter): `any`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_NMAP_HOST_TIMEOUT`
  - `ENUM_NMAP_MAX_RETRIES`
  - `ENUM_NMAP_SCRIPT_TIMEOUT`
  - `ENUM_NMAP_WALL_TIMEOUT`
  - `ENUM_PARALLEL`
  - `ENUM_UNKNOWN_FTP_NSE`
  - `ENUM_UNKNOWN_HTTP_NSE`
  - `ENUM_UNKNOWN_RDP_NSE`
  - `ENUM_UNKNOWN_REDIS_NSE`
  - `ENUM_UNKNOWN_SMTP_NSE`
  - `ENUM_UNKNOWN_SSH_NSE`
  - `ENUM_UNKNOWN_TLS_NSE`
  - `ENUM_UNKNOWN_VNC_NSE`

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`
- `database-client`
- `http-enum`
- `nmap`
- `ssh`

### Phase catalog

- **1 / operator-handoff** — Service name was not matched; operator triage required.

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v18 mock-listener sweep (v0.36.18): MOCK-REACHED-CLEAN.
- v19 mock-listener sweep v2 (v0.36.19): MOCK-REACHED-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nmap -sV --version-all -sC -p PORT H                 # aggressive version detection + default NSE
nc -nv -w 5 H PORT                                    # grab any banner (wait, then send \r\n)
{ printf '\r\n'; sleep 2; } | nc -w5 H PORT | xxd | head   # first bytes as hex (binary proto ID)
curl -sk https://H:PORT/  ; curl -s http://H:PORT/    # is it HTTP/HTTPS on an odd port?
```

## Quick wins

### After aranum runs — read the artefacts first
Decision gate before running more probes:
1. Open `$OUT/_findings.txt` and `$OUT/_summary.txt` — the dispatcher already summarised what
   it identified.
2. Check `$OUT/_http_targets.txt` and `$OUT/_http_upgrade/` — any entry means the target was
   redispatched into `enum-http.sh`; pivot to `wiki/http.md` rather than re-probing.
3. Only then rerun manual probes from this page, and only on targets still unresolved.

### Aggressive protocol identification
```sh
nmap -sV --version-all --version-intensity 9 -sC -p PORT H
amap H PORT                                           # legacy but good at odd protocols
```
*Why:* `--version-all` runs every probe regardless of port heuristics — the single best way to
name a service nmap's default intensity missed. `amap` fingerprints protocols nmap doesn't.

### HTTP/TLS retry on odd ports
```sh
curl -skI https://H:PORT/ ; curl -sI http://H:PORT/
openssl s_client -connect H:PORT -quiet 2>/dev/null | head   # TLS? cert reveals the app
```
*Why:* a large share of "unknown" ports are just web/APIs on non-standard ports; the TLS cert
CN/SAN or an HTTP `Server:` header names the product instantly → pivot to `wiki/http.md`.

### Byte-pattern / banner triage ✏️
```sh
{ printf '\x00'; sleep 1; } | nc -w3 H PORT | xxd | head        # some binary protos need a nudge
{ printf 'HELP\r\n'; sleep 1; } | nc -w3 H PORT                 # text protocols often answer HELP/?
```
*Why:* the first response bytes fingerprint the protocol (e.g. `REDIS`→ Redis, `SSH-2.0`,
`RFB 003` → VNC, `220` → FTP/SMTP). Match against known port/protocol databases, then jump to
the matching specialist page.

## aranum helpers
- `aranumtoolkit/network/enum-unknown.sh` — catch-all dispatcher. Five phases, all enabled
  by default:
  1. **Banner + HTTP/HTTPS probe** — `httpx` when the ProjectDiscovery binary is on PATH,
     otherwise curl + nmap. Classifier reads `banner.txt` and `http_*.txt` (**not** the
     baseline `-sV` output).
  2. **Baseline `nmap -sV --version-all -sC`** — writes `baseline_*.nmap` but the output is
     not fed back into the classifier; a protocol only Nmap recognises will not get its
     targeted NSE pass.
  3. **Targeted NSE second pass** — `http-*`, `ssl-*`, and protocol-specific scripts for
     SSH, FTP, SMTP, Redis, VNC, RDP. The default HTTP NSE expression includes
     `intrusive` and `vuln`; the VNC branch explicitly runs `realvnc-auth-bypass`
     (CVE-2006-2369, RealVNC 4.1.0–4.1.1 auth bypass).
  4. **HTTP redispatch** — any target that passed the HTTP probe is automatically sent
     into `enum-http.sh`, carrying `--write` scope forward when set. Disable with
     `NO_HTTP_UPGRADE=1`.
  5. **Generic nuclei pass** — HTTP, HTTPS, and raw TCP, templates
     `network,tcp,default-logins,exposure`. Tune with `NO_NUCLEI=1`, `NUCLEI_TIMEOUT`,
     `NUCLEI_RATE`.
  6. **`amap` catch-all** — runs whenever the binary is installed (not a manual step).
  Protocol NSE overrides: `ENUM_UNKNOWN_HTTP_NSE`, `ENUM_UNKNOWN_TLS_NSE`,
  `ENUM_UNKNOWN_SSH_NSE`, `ENUM_UNKNOWN_FTP_NSE`, `ENUM_UNKNOWN_SMTP_NSE`,
  `ENUM_UNKNOWN_REDIS_NSE`, `ENUM_UNKNOWN_VNC_NSE`, `ENUM_UNKNOWN_RDP_NSE`. Timing:
  `ENUM_NMAP_*_TIMEOUT`.
- Once identified, pivot to the relevant page — `wiki/http.md`, `wiki/redis.md`, `wiki/ssh.md`, etc.
- The sync'd "External tools" block undercounts the dispatcher's real surface:
  `httpx`, `nuclei`, and `amap` are also invoked directly when installed.

## Gotchas
- `tcpwrapped` means the TCP handshake completed but the service closed before responding — often a firewall/tarpit or an auth-gated service; not necessarily interesting.
- There is **no** OT detection or suppression gate in the dispatcher — the "never auto-probe fragile/OT" rule is operator policy, not code. If you're not sure, set `NO_HTTP_UPGRADE=1 NO_NUCLEI=1` and narrow `ENUM_UNKNOWN_HTTP_NSE` before you point it at an industrial range.
- The classifier reads only `banner.txt` and `http_*.txt`; a service that only `-sV` recognised will **not** receive its targeted NSE pass. Rerun the specialist dispatcher directly for those hosts.
- Non-response to one probe ≠ closed — try a few protocol nudges (`\r\n`, `\x00`, `HELP`) before giving up.
- Slow NSE scripts can stall the run — aranum bounds them with `ENUM_NMAP_SCRIPT_TIMEOUT` / `ENUM_NMAP_HOST_TIMEOUT` / `ENUM_NMAP_WALL_TIMEOUT`.

## Sources
- nmap service/version-detection docs (`--version-all`); `amap`; HackTricks Pentesting Methodology (service identification); aranum `enum-unknown.sh` header + README "Nmap defaults vs aranum depth".

The unknown-service dispatcher falls back to `httpx` plus `nmap -sV` — a missing httpx is logged as a skipping-dependency note, and the service is handed off to the nmap-only `-sV` probe instead.

<!-- rev10:capabilities:start -->
<!-- synced from enum-unknown.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--kill-after`
- `--output`
- `--port`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`curl`, `ffuf`, `host`, `nc`, `nmap`, `python3`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** HONEST-SKIP — no free rootless real implementation of this protocol exists on Docker Hub or in Debian stable, so the v8 sweep does not run `enum-unknown.sh` against a live daemon.

**Why skipped:** enum-unknown.sh is the dispatcher for ports whose service is explicitly unknown — by construction it probes 'what might be here' and routes to specific per-protocol dispatchers. There is no single daemon that answers an unknown-service probe faithfully; its real-daemon validation is the union of the other 80 dispatchers' validations plus the enum-http httpx probe path, which IS covered via the http plan above.

A HONEST-SKIP row is explicitly **not** a live validation. The dispatcher continues to be covered by unit tests under `aranumtoolkit/tests/` that parse captured real-response fixtures extracted from real engagement evidence. To promote this dispatcher to REAL-DAEMON, we would need a free rootless upstream implementation of the protocol; see the OPSEC §9 and Docker-image hunt log in the v0.36.27 release notes for the alternatives that were evaluated and rejected.

<!-- v8_validation:end -->

