---
service: solr
title: Apache Solr
ports: 8983, 8984
aliases: solr
---

# Apache Solr — quick wins

**When you see it:** 8983/tcp open and `/solr/admin/info/system` returns JSON without auth →
an unauthenticated Solr admin API. Solr has a rich RCE history: the Velocity template RCE
(CVE-2019-17558), the ConfigSet/backup RCE (CVE-2023-50386), plus config-API SSRF and an XXE.

> Authorized testing only. Triage is read-only. Enabling params / config changes and the RCE
> chains (marked ✏️) modify the target — get sign-off; they toggle `params.resource.loader`
> and write config.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-solr.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-solr.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `8983, 8984`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`

### Phase catalog

- **1 / discovery** — Solr HTTP reachability
- **2 / enumeration** — Core/system info checks

### Risk & scope

- Tags: `search`, `java`.
- Priority base: `720`.
- Next action: Review cores, version, and CVE signal output

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
curl -s "http://H:8983/solr/admin/info/system?wt=json" | python3 -m json.tool | grep -i version
curl -s "http://H:8983/solr/admin/cores?wt=json"                 # core list
curl -s "http://H:8983/solr/admin/collections?action=LIST&wt=json"
curl -s "http://H:8983/solr/CORE/config?wt=json"                 # per-core config
```

## Quick wins

### Enumerate cores / collections
```sh
curl -s "http://H:8983/solr/admin/cores?wt=json" | python3 -m json.tool
curl -s "http://H:8983/solr/admin/collections?action=LIST&wt=json" | python3 -m json.tool
```
*Why:* names the indexes and their config/schema — the target set for data queries and the
core name you need for the RCE chains below. Branch on the result: standalone cores and
SolrCloud collections take different paths through the config and ConfigSet APIs, so decide
which mode you are in before touching the write chains.

### Data query / secret hunting
```sh
curl -s "http://H:8983/solr/CORE/select?q=*:*&rows=20&wt=json"
curl -s "http://H:8983/solr/CORE/select?q=password:*+OR+secret:*&wt=json"
```
*Why:* `q=*:*` dumps documents; Solr indexes application data that frequently includes PII,
tokens, and credentials in fields.

### VelocityResponseWriter RCE — CVE-2019-17558 ✏️
```sh
# 1) enable params resource loader on the core (config API), then
# 2) request a Velocity template that runs a command. Public PoCs / Metasploit
#    (exploit/multi/http/solr_velocity_rce) automate both steps.
```
*Why:* The dispatcher flags Solr `<8.2.0` as a CVE-2019-17558 candidate from the
`solr-spec-version` field — a narrower band than the published 5.0–8.3.1 advisory range,
and silent on anything in 8.2.0–8.3.1 because that gate only fires below 8.2.0. Confirm
the Velocity plugin and a writable config API before any change; absence of an aranum
warning for 8.2.0–8.3.1 is **not** evidence the target is safe. The chain itself: flip
`params.resource.loader.enabled` via the config API, then land a `v.template` that runs
Java/OS commands — unauth RCE. Use the public Metasploit module for the two-step orchestration.

### ConfigSet / backup-restore RCE — CVE-2023-50386 ✏️
```sh
# upload a malicious ConfigSet (with a lib/ jar) via the backup/restore or
# configset upload API, then load it — public advisories detail the steps.
```
*Why (✏️ write action):* The dispatcher flags Solr `<8.11.4` (including 8.11.3, which the
wiki previously missed) or 9.x `<9.4.1`; proceed only after confirming ConfigSet upload and
RESTORE capability on the target, because the chain writes a ConfigSet jar and triggers a
restore. Also note CVE-2017-12629 (RunExecutableListener RCE + XXE) on old 5.x/6.x and
CVE-2021-27905 (replication-handler SSRF) — both are wiki-only context; the aranum
dispatcher does not detect or signal them.

## aranum helpers
- `aranumtoolkit/network/enum-solr.sh` — pulls `/admin/info/system`, `/admin/cores` and
  per-core `/config`, then signals CVE-2019-17558 (`<8.2.0`) and CVE-2023-50386
  (`<8.11.4`, or 9.x `<9.4.1`) when `solr-spec-version` is parseable. The dispatcher
  is detection-only — it never writes to the target. `_hints.txt` points at the
  follow-ups aranum does **not** automate: ConfigSet listing, replication-handler
  inspection, schema browser, query interface, and JMX metrics. The `--rce` hint in
  `_hints.txt` is a reminder for the operator-run exploit chain, not an aranum flag.

Solr config endpoints like `/admin/cores` are routinely world-readable and the exposure hit is more interesting than a bare liveness; the dispatcher reaches those endpoints only when curl is installed, and emits a dependency-skipping line when it is not.


## Gotchas
- Solr's Admin UI is unauthenticated by default — auth (BasicAuthPlugin) is opt-in and often absent, which is exactly why these RCEs land.
- CVE-2019-17558 needs the config API reachable to flip the Velocity loader — locked-down cores where config edits are blocked defeat it.
- 8984 is a common second node/replica; check both.
- `RunExecutableListener` (CVE-2017-12629) is disabled by default in later 6.x/7.x — version-gate before trying.
- The dispatcher is silent on CVEs whenever it can't parse `solr-spec-version` from
  `/admin/info/system`. A clean aranum run against an auth-walled or hardened Solr
  therefore prints no CVE candidates even for a vulnerable build — treat "no CVE line"
  as "version unavailable" rather than "not vulnerable".

## Sources
- CVE-2019-17558 / CVE-2023-50386 / CVE-2017-12629 / CVE-2021-27905 advisories; HackTricks `8983-pentesting-apache-solr`; Metasploit `solr_velocity_rce`.

<!-- rev10:capabilities:start -->
<!-- synced from enum-solr.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--help`
- `--port`
- `--targets`

### External tools used

`curl`

### CVEs / KB references

- [CVE-2019-17558](https://nvd.nist.gov/vuln/detail/CVE-2019-17558)
- [CVE-2023-50386](https://nvd.nist.gov/vuln/detail/CVE-2023-50386)

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-solr.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `solr:8`

**Wire-protocol surface:** solr:8 serves Apache Solr on 8983/tcp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.93s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

