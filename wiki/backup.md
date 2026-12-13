---
service: backup
title: Backup Infrastructure
ports: 9392, 8400, 81, 1556, 7778, 7779, 8543, 9101, 9102, 9103, 6101, 6103, 6106, 10000, 13701, 13702, 13705, 13706, 13708, 13709, 13710, 13713, 13720, 13721, 13722, 13724, 13782, 13783, 2500, 6160, 6165, 9393, 9395, 9401, 10001, 10002, 10003, 10004, 10005, 10006
aliases: veeam, commvault, netbackup, avamar, rubrik, cohesity, powerprotect, bacula, backupexec, ndmp
---

# Backup infrastructure — quick wins

**When you see it:** `enum-backup.sh` covers a wider port range than this frontmatter did in
earlier revs — Veeam B&R REST (9392) **plus** twelve supplementary Veeam ports (2500, 6160,
6165, 9393, 9395, 9401, 10001–10006), CommVault (8400 **HTTPS**, 81 **HTTP** — these schemes
are NOT interchangeable), Veritas NetBackup PBX (1556) and fourteen data/control ports
(13701/13702/13705/13706/13708/13709/13710/13713/13720/13721/13722/13724/13782/13783),
Avamar/PowerProtect legacy (7778/7779), Rubrik + Cohesity + Dell PowerProtect Data Manager
(8543), Bacula director/fd/sd (9101/9102/9103), Veritas BackupExec Agent (6101/6103/6106), and
NDMP (10000). Backup servers hold credentials to *every* system they protect, so a single
pre-auth bug here is domain-wide. aranum is **detection-only**; pre-auth CVE follow-ups are
plain prose references in `_hints.txt` — not a curated per-CVE match, and the dispatcher only
extracts a version for Veeam (`vbrVersion`/`patchLevel`) and sometimes Bacula. CommVault,
NetBackup, Avamar, Rubrik, Cohesity, PowerProtect, BackupExec, and NDMP get **reachability +
product fingerprint only**; version-vs-CVE is operator follow-up.

> Authorized testing only. Triage is read-only. Exploitation of these products is high-impact
> and destructive-adjacent (they can restore/delete data) — get explicit sign-off and stay at
> the version-confirm level unless the engagement scopes exploitation.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-backup.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-backup.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `9392, 8400, 81, 1556, 7778, 7779, 8543, 9101, 9102, 9103, 6101, 6103, 6106, 10000, 13701, 13702, 13705, 13706, 13708, 13709, 13710, 13713, 13720, 13721, 13722, 13724, 13782, 13783, 2500, 6160, 6165, 9393, 9395, 9401, 10001, 10002, 10003, 10004, 10005, 10006`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`
- `nmap`

### Phase catalog

- **1 / discovery** — Backup product detection
- **2 / enumeration** — Backup service metadata checks

### Risk & scope

- Tags: `backup`, `crown-jewel`.
- Priority base: `850`.
- Next action: Prioritize backup console review and credential exposure checks

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v18 mock-listener sweep (v0.36.18): MOCK-RAN-NO-CONNECT.
- v19 mock-listener sweep v2 (v0.36.19): MOCK-REACHED-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
curl -sk https://H:9392/api/v1/serverInfo                    # Veeam B&R REST — version banner
curl -s http://H:81/SearchSvc/CVWebService.svc/              # CommVault legacy web svc (HTTP)
curl -sk https://H:8400/SearchSvc/CVWebService.svc/          # CommVault REST (HTTPS, alt port)
nmap -sV -p 1556,13724 H                                     # Veritas NetBackup PBX/vnetd
curl -sk https://H:8543/api/v1/cluster/me                    # Rubrik cluster info
curl -sk https://H:8543/irisservices/api/v1/public/cluster   # Cohesity cluster info
curl -sk https://H:8543/api/v2/about                         # Dell PowerProtect Data Manager
```

## Quick wins

### Veeam B&R — version → known pre-auth CVEs
```sh
curl -sk https://H:9392/api/v1/serverInfo | python3 -m json.tool
```
*Why:* the unauth `serverInfo` banner discloses the exact build; map it to CVE-2023-27532
(credential decrypt via the backup service), CVE-2024-40711 (unauth deserialization RCE in
12.1.2 and below), or CVE-2025-23120. Confirm version before touching anything else.

### CommVault — pre-auth SSRF→RCE (CVE-2025-34028) / webshell (CVE-2025-3928)
```sh
curl -s  "http://H:81/SearchSvc/CVWebService.svc/GetCVSPInfo"      # legacy, HTTP only
curl -sk "https://H:8400/SearchSvc/CVWebService.svc/GetCVSPInfo"   # modern, HTTPS
```
*Why:* the dispatcher's own scheme selection is NOT symmetric — port 81 is tried over
plain HTTP and port 8400 over HTTPS, and a wrong-scheme probe reads as a silent miss, not
an error. Both CVE-2025-34028 (pre-auth SSRF→RCE — the primitive is server-side request
forgery escalated into code execution, not a path-traversal file read) and CVE-2025-3928
(authenticated webshell) target the same `SearchSvc/CVWebService.svc` surface; `GetCVSPInfo`
is the no-auth banner that tells you whether the build is in range. The dispatcher only
confirms "CVWebService reachable" and does not extract a CommVault version, so patch-state
is operator follow-up — compare the response build string against pre-11.32.x advisories
before escalating.

### NetBackup / Avamar service fingerprint
```sh
nmap -sV --script banner -p 1556,13724,7778,7779 H
```
*Why:* NetBackup PBX (1556) and Avamar/PowerProtect (7778/7779) rarely expose a web UI;
banner + port profile confirms product and version for offline CVE lookup — no live exploit
from the read side.

### Rubrik / Cohesity / Dell PowerProtect — three products on 8543
```sh
curl -sk https://H:8543/api/v1/cluster/me                       # Rubrik
curl -sk https://H:8543/irisservices/api/v1/public/cluster      # Cohesity
curl -sk https://H:8543/api/v2/about                            # Dell PowerProtect Data Manager
```
*Why:* port 8543 hosts three distinct appliances and the dispatcher issues **all three**
GETs per target, then classifies by response content: `rubrik|brik|cdm` → Rubrik,
`cohesity|clusterIncarnationId|clusterSoftwareVersion` → Cohesity, and `PowerProtect|PPDM|Data
Manager` → PPDM. `/api/v2/about` is PPDM's endpoint, **not** a shared Rubrik/Cohesity version
page — do not read a PPDM response as if it were Rubrik. All three leak enough identity to
scope the appliance; none reveal a software version unless the body carries it.

## Decision gate after the dispatcher fires

Before you lean on a CommVault/NetBackup/Rubrik/Cohesity/PowerProtect hit:
1. **Confirm the product's actual version** — the dispatcher extracts a version only for
   Veeam (and sometimes Bacula from its ASCII hello). Everything else is reachability +
   product fingerprint, so re-pull the vendor banner yourself before picking a CVE.
2. **Record user-VLAN reachability as a segmentation finding regardless of patch state** —
   backup appliances should sit on a dedicated management VLAN; a hit from a user segment
   is itself a report-worthy finding even if the patch level is current.
3. **Confirm explicit backup-tier scope before any validation** — many engagement
   statements explicitly exclude backup infrastructure even when the rest of the network
   is in scope. Stay at the version-confirm level until scope is documented.

Version families worth checking against the extracted/banner-grabbed build:
- Veeam B&R: v9–v10 vs v11+ (CVE-2023-27532 pre-auth cred leak, CVE-2024-40711 pre-auth
  RCE in 12.1.2 and below, CVE-2024-29849 auth-bypass chain, CVE-2025-23120).
- CommVault: pre-11.32.x (CVE-2024-29156 auth bypass, CVE-2025-34028 SSRF→RCE,
  CVE-2025-3928 webshell, CVE-2023-7028 priv-esc on specific builds).
- Veritas NetBackup: pre-9.x master servers for legacy bpcd/vnetd chains.

## aranum helpers
- `aranumtoolkit/network/enum-backup.sh` — dispatcher. Fires a per-port probe and writes
  per-product evidence files under `$OUT/$ip/`: `veeam_${port}.txt{,.headers,.body}` (REST
  + extended-port fallback, scheme=https then http for extended ports),
  `commvault_${port}.txt` (scheme=https on 8400, scheme=http on 81),
  `netbackup_${port}.txt` (nmap `--script banner` on 1556 and the 14 data/control ports —
  nmap is the oracle, not the dispatcher), `avamar_${port}.txt` (nc banner on 7778/7779),
  `backup_api_${port}.txt.{rubrik,cohesity,ppdm}.{headers,body}` for 8543,
  `bacula_${port}.txt` (clear-text "Hello aranum calling" on 9101/9102/9103, role inferred
  from port number plus any Bacula reply),
  `backupexec_${port}.txt` (nmap banner on 6101/6103/6106; nc fallback if nmap missing),
  and `ndmp_${port}.bin` (a 24-byte NDMP_CONNECT_OPEN body on 10000, classified by
  reply header `0x00000020` or vendor strings via `strings`). Version extraction is
  **Veeam-only** (`vbrVersion` / `patchLevel`) with partial Bacula from the greeting;
  everything else is reachability + product fingerprint. `_hints.txt` is a hand-curated
  prose follow-up list, not a dispatcher-generated CVE-per-finding mapping, and does
  not currently cite CVE-2025-23120, CVE-2025-34028, or CVE-2025-3928 — compare against
  vendor advisories directly.

The outer guard trips with a dependency-skipping line when neither curl nor nc is installed, and inner sub-probes (Veeam, Commvault) each skip individually when curl is missing, so a partially tooled host still produces per-vendor evidence from whichever path did run.


## Gotchas
- These are the crown jewels — coordinate tightly; a mistimed "restore test" can overwrite production data.
- Many appliances present a generic nginx/IIS front — rely on the product-specific API path, not the server header.
- Ports overlap with unrelated services (81 = alt-HTTP, 8543 = many appliances); require the product marker before believing the hit.
- Veeam creds, once decrypted, unlock every guest OS credential stored for backup jobs — treat as a full-network pivot.

## Sources
- CVE-2023-27532 / CVE-2024-40711 (Veeam); CVE-2025-34028 (CommVault); vendor security advisories;
  ROADMAP-001 iteration I-H notes.

<!-- rev10:capabilities:start -->
<!-- synced from enum-backup.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`curl`, `host`, `nc`, `nmap`, `vault`

### CVEs / KB references

- [CVE-2023-27532](https://nvd.nist.gov/vuln/detail/CVE-2023-27532)
- [CVE-2023-7028](https://nvd.nist.gov/vuln/detail/CVE-2023-7028)
- [CVE-2024-29156](https://nvd.nist.gov/vuln/detail/CVE-2024-29156)
- [CVE-2024-29849](https://nvd.nist.gov/vuln/detail/CVE-2024-29849)
- [CVE-2024-40711](https://nvd.nist.gov/vuln/detail/CVE-2024-40711)

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** HONEST-SKIP — no free rootless real implementation of this protocol exists on Docker Hub or in Debian stable, so the v8 sweep does not run `enum-backup.sh` against a live daemon.

**Why skipped:** The `backup` dispatcher targets proprietary enterprise-backup management endpoints (Veeam Backup & Replication REST, Veritas NetBackup OpsCenter, Commvault, Rubrik, Cohesity). Each is proprietary firmware with no free rootless Docker image serving its real protocol — Bacula bconsole uses a signed-length frame + CRAM-MD5 handshake that would require a real Bacula director deployment, not a free image.

A HONEST-SKIP row is explicitly **not** a live validation. The dispatcher continues to be covered by unit tests under `aranumtoolkit/tests/` that parse captured real-response fixtures extracted from real engagement evidence. To promote this dispatcher to REAL-DAEMON, we would need a free rootless upstream implementation of the protocol; see the OPSEC §9 and Docker-image hunt log in the v0.36.27 release notes for the alternatives that were evaluated and rejected.

<!-- v8_validation:end -->

