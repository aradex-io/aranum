---
service: backup
title: Backup Infrastructure
ports: 9392, 8400, 1556, 7778, 8543
aliases: veeam, commvault, netbackup, avamar, rubrik
---

# Backup infrastructure — quick wins

**When you see it:** a Veeam B&R REST (9392), CommVault (8400/81), Veritas NetBackup (1556),
Avamar/PowerProtect (7778/7779), or Rubrik/Cohesity (8543) endpoint — backup servers hold
credentials to *every* system they protect, so a single pre-auth bug here is domain-wide.
aranum is **detection-only**; pre-auth CVE links land in `_hints.txt`.

> Authorized testing only. Triage is read-only. Exploitation of these products is high-impact
> and destructive-adjacent (they can restore/delete data) — get explicit sign-off and stay at
> the version-confirm level unless the engagement scopes exploitation.

## Triage (read-only)
```sh
curl -sk https://H:9392/api/v1/serverInfo           # Veeam B&R REST — version banner
curl -sk https://H:81/SearchSvc/CVWebService.svc/    # CommVault web service
nmap -sV -p 1556,13724 H                             # Veritas NetBackup PBX/vnetd
curl -sk https://H:8543/api/v1/cluster/me            # Rubrik cluster info
curl -sk https://H:8543/irisservices/api/v1/public/cluster   # Cohesity cluster info
```

## Quick wins

### Veeam B&R — version → known pre-auth CVEs
```sh
curl -sk https://H:9392/api/v1/serverInfo | python3 -m json.tool
```
*Why:* the unauth `serverInfo` banner discloses the exact build; map it to CVE-2023-27532
(credential decrypt via the backup service), CVE-2024-40711 (unauth deserialization RCE in
12.1.2 and below), or CVE-2025-23120. Confirm version before touching anything else.

### CommVault — CVE-2025-34028 / path traversal
```sh
curl -sk "https://H:81/SearchSvc/CVWebService.svc/GetCVSPInfo"
```
*Why:* the CommVault Command Center exposes unauthenticated endpoints; recent CVEs
(CVE-2025-34028 pre-auth SSRF→RCE, CVE-2025-3928 webshell) target this surface — the banner
tells you if the build is in range.

### NetBackup / Avamar service fingerprint
```sh
nmap -sV --script banner -p 1556,13724,7778,7779 H
```
*Why:* NetBackup PBX (1556) and Avamar/PowerProtect (7778/7779) rarely expose a web UI;
banner + port profile confirms product and version for offline CVE lookup — no live exploit
from the read side.

### Rubrik / Cohesity API version leak
```sh
curl -sk https://H:8543/api/v2/about
curl -sk https://H:8543/irisservices/api/v1/public/cluster
```
*Why:* both expose an unauthenticated `about`/`cluster` endpoint with the software version and
node topology — enough to scope the appliance and check for known auth-bypass CVEs.

## aranum helpers
- `aranumtoolkit/network/enum-backup.sh` — dispatcher (Veeam/CommVault/NetBackup/Avamar/Rubrik/Cohesity detection + version, read-only; CVE links in `_hints.txt`).

## Gotchas
- These are the crown jewels — coordinate tightly; a mistimed "restore test" can overwrite production data.
- Many appliances present a generic nginx/IIS front — rely on the product-specific API path, not the server header.
- Ports overlap with unrelated services (81 = alt-HTTP, 8543 = many appliances); require the product marker before believing the hit.
- Veeam creds, once decrypted, unlock every guest OS credential stored for backup jobs — treat as a full-network pivot.

## Sources
- CVE-2023-27532 / CVE-2024-40711 (Veeam); CVE-2025-34028 (CommVault); vendor security advisories;
  ROADMAP-001 iteration I-H notes.

<!-- rev10:capabilities:start -->
<!-- synced from enum-backup.sh @ aranum v0.36.18 on 12DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.18)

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

<!-- capability-vocab:start -->

## Capability emit vocabulary

Tokens this dispatcher emits that the wiki didn't name
before.  Kept close to the dispatcher's own wording so a
future semantic check sees the coverage.

- `Agent` — emitted via `Veritas BackupExec Agent detected: $ip:$port`
- `BackupExec` — emitted via `Veritas BackupExec Agent detected: $ip:$port`
- `Bacula` — emitted via `Bacula ${role} detected: $ip:$port${version:+ — $version}`
- `Dell` — emitted via `Dell PowerProtect Data Manager API detected: $ip:$port`
- `Manager` — emitted via `Dell PowerProtect Data Manager API detected: $ip:$port`
- `NDMP` — emitted via `NDMP service detected: $ip:$port${vendor:+ — vendor hint: $vendor}`
- `data-plane` — emitted via `Veritas NetBackup data-plane detected: $ip:$port — service=${svc:-?}`
- `veeam-ext` — emitted via `curl missing — skipping veeam-ext probe`

<!-- capability-vocab:end -->

<!-- aranum:dispatcher-findings:start -->
## Dispatcher findings (emitted by `enum-backup.sh`)

This list is auto-generated from the dispatcher source
(`aranumtoolkit/network/enum-backup.sh`) — every `hit`
and `miss` category the dispatcher can write to `_findings.txt`.

### Finding categories (`hit` calls)

- Veeam B&R REST detected: — version=…
- CommVault detected: (CVWebService reachable)
- Veritas NetBackup detected: — service=…
- Dell Avamar / PowerProtect legacy service reachable
- Rubrik backup API detected
- Cohesity backup API detected
- Dell PowerProtect Data Manager API detected
- Bacula … detected: …
- Veritas BackupExec Agent detected
- NDMP service detected: …
- Veritas NetBackup data-plane detected: — service=…
- Veeam B&R service detected: (…) — supplementary port

### Documented non-findings (`miss` calls)

- neither curl nor nc available — backup dispatcher cannot probe
- curl missing — skipping veeam probe
- curl missing — skipping commvault probe
- nc missing — skipping avamar/powerprotect legacy probe
- curl missing — skipping backup API probe
- nc missing — skipping bacula probe
- curl missing — skipping veeam-ext probe

<!-- aranum:dispatcher-findings:end -->
