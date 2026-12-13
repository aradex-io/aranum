---
service: rdp
title: RDP (Remote Desktop Protocol)
ports: 3389
aliases: ms-wbt-server, terminal-services
---

# RDP — quick wins

**When you see it:** 3389/tcp open and `rdp-enum-encryption` shows `Security layer: RDP`
(no NLA) → pre-authentication attack surface exists; or NLA is present but valid creds
are in scope → `xfreerdp` gives a GUI shell.

> Authorized testing only. Spray attacks risk account lockout — always read the password
> policy first. Steps marked ✏️ authenticate to or write state on the target.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-rdp.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-rdp.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `3389`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_USER`

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`
- `nxc`

### Phase catalog

- **1 / discovery** — RDP availability and service banner
- **2 / enumeration** — Remote Desktop exposure checks

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v5 real-network sweep (v0.36.23): **HONEST-SKIP**
- v6 real-network sweep (v0.36.24): **LIVE-REAL-FINDING** against `danchitnis/xrdp:ubuntu-xfce` at `172.22.0.2` (rc=0) — danchitnis/xrdp:ubuntu-xfce serves real xrdp on 3389/tcp — a real RDP daemon. Dispatcher's banner + CredSSP + security-layer probes land on a real server, not a mock listener.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nmap -Pn -p3389 --script rdp-enum-encryption,rdp-ntlm-info H
nxc rdp H -u '' -p ''                          # NLA check + banner
rdp-sec-check.pl H 2>/dev/null                 # detailed protocol/cipher audit
```

## Quick wins

### NLA / encryption level recon
```sh
nmap -Pn -p3389 --script rdp-enum-encryption H
```
*Why:* Identifies whether Network Level Authentication is enforced. Without NLA, the
logon screen is reached pre-auth, widening the attack surface (BlueKeep, credential
spray without lockout on some old builds). `rdp-ntlm-info` also leaks NetBIOS/AD
domain names without credentials.

### BlueKeep check — CVE-2019-0708
```sh
rdpscan H                          # github.com/robertdavidgraham/rdpscan
# Or: msfconsole -q -x "use auxiliary/scanner/rdp/cve_2019_0708_bluekeep; set RHOSTS H; run; exit"
```
*Why:* BlueKeep is a pre-auth RCE in Windows 7 / Server 2008 R2 via the RDP channel
`MS_T120`. `rdpscan` reports `VULNERABLE`, `SAFE`, or `UNKNOWN`. No reliable nmap NSE
exists for this — use rdpscan or the Metasploit auxiliary (detection only; exploitation
is a separate scope decision). The aranum dispatcher does **not** check BlueKeep — it
checks a different RDP bug family (MS12-020, see Gotchas), so BlueKeep triage is manual.

### Credential validation ✏️
```sh
nxc rdp H -u U -p P                           # single cred check
nxc rdp H -u users.txt -p passwords.txt --no-bruteforce --continue-on-success
```
*Why:* nxc validates credentials against RDP's NTLMv2 challenge without opening a full
session — faster and less noisy than a full xfreerdp login. `--no-bruteforce` pairs
each user with one password (spray, not brute), keeping lockout risk low. **Scope
warning**: `enum-rdp.sh` couples validation to `--screenshot` — any time `ENUM_USER` is
set and nxc/netexec is available, the dispatcher runs a `nxc rdp … --screenshot` pass
right after the cred check. If screenshotting is out of scope for the engagement, run the
`nxc rdp -u U -p P` cred check manually and leave `ENUM_USER` unset in the dispatcher
environment.

### GUI session ✏️
```sh
xfreerdp /v:H /u:U /p:P /d:DOMAIN +clipboard /dynamic-resolution
# Pass-the-hash (requires DisableRestrictedAdmin=0 on target):
xfreerdp /v:H /u:U /pth:NTLMHASH /d:DOMAIN
```
*Why:* Full interactive desktop. PTH works when Restricted Admin Mode is disabled on the
target (common on older Server releases; blocked by default on Server 2012R2+).

### Screenshot without interaction ✏️
```sh
nxc rdp H -u U -p P --screenshot --screentime 5
```
*Why:* Captures the desktop of authenticated sessions (or the logon screen if no NLA).
Useful for quickly identifying who is logged in and what is running.

## aranum helpers
- `aranumtoolkit/network/enum-rdp.sh` — three independently-gated phases, each silent when
  its tool / env var is missing:
  - **nmap** (if `have nmap`): `rdp-enum-encryption,rdp-ntlm-info,rdp-vuln-ms12-020` on
    port 3389, output to `$OUT/nmap-rdp.{nmap,gnmap,xml}`.
  - **nxc / netexec** (only when `have nxc || have netexec` AND `ENUM_USER` is set): a
    cred check at `$OUT/nxc_rdp.txt`, immediately followed by a `--screenshot
    --screentime 5` pass at `$OUT/nxc_rdp_screenshot.txt` — the screenshot is **not**
    independently flag-gated.
  - **rdp-sec-check.pl** (only when `have rdp-sec-check.pl`): a per-IP cipher/NLA audit
    at `$OUT/rdpseccheck_<ip>.txt`.
  BlueKeep (CVE-2019-0708) is **not** checked by this dispatcher — use `rdpscan` manually.

## Gotchas
- RDP lockout policy is typically the same as the domain policy — check `--pass-pol` via
  SMB before any spray. Default Server 2019 lockout is often 5 attempts / 30 min.
- BlueKeep affects only non-NLA RDP (NLA requires auth before the vulnerable channel).
  Patch status: all vendors patched by mid-2019; expect it only on legacy/air-gapped
  targets.
- PTH via xfreerdp requires the `Restricted Admin Mode` registry key to be enabled
  (`DisableRestrictedAdmin = 0`); it was disabled by default after MS16-072 / Server 2016+.
- `rdp-vuln-ms12-020` is run **automatically** by `enum-rdp.sh` whenever `nmap` is
  present — there is no opt-out flag or env gate. MS12-020 covers two separate CVEs:
  **CVE-2012-0152** (the DoS trigger — a pre-auth packet that crashes the service) and
  **CVE-2012-0002** (the underlying pre-auth RCE). The NSE tests the CVE-2012-0152
  condition and reports patch status as a proxy for the RCE; it is designed to avoid
  actually firing the DoS, but the probe is still intrusive, so get explicit approval
  before running the dispatcher against production. This is a different bug family from
  BlueKeep (CVE-2019-0708), which the dispatcher does not check at all.
- RDP over 5987 or non-standard ports (common in hardened deployments) won't be caught
  by default nmap; re-scan with `-p-` if you suspect a redirect.

## Sources
- HackTricks `pentesting-rdp`; Hackviser RDP pentesting;
  rdpscan README (robertdavidgraham/rdpscan); NetExec wiki RDP;
  CVE-2019-0708 BlueKeep advisory (Microsoft).

<!-- rev10:capabilities:start -->
<!-- synced from enum-rdp.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--targets`

### External tools used

`nmap`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-rdp.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `danchitnis/xrdp:ubuntu-xfce`

**Wire-protocol surface:** danchitnis/xrdp serves xrdp on 3389/tcp (v6 pattern retained).

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `2.37s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

