---
service: monitoring
title: Monitoring Agents (Zabbix / NRPE / Splunk)
ports: 10050, 10051, 5666, 8089
aliases: zabbix-agent, zabbix-server, nrpe, splunkd
---

# Monitoring agents — quick wins

**When you see it:** Zabbix agent (10050) / server (10051), Nagios NRPE (5666), or Splunk
management (8089) — monitoring agents run on *every* host and often execute commands by
design. A Zabbix agent with `EnableRemoteCommands` or an NRPE with `dont_blame_nrpe`/arg
support is direct RCE. aranum stays on read-side metric queries + version fingerprints.

> Authorized testing only. Triage is read-only. Remote-command / command-injection paths
> (marked ✏️) execute on the monitored host — get sign-off before triggering them.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-monitoring.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-monitoring.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `10050, 10051, 5666, 8089`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`
- `nmap`

### Phase catalog

- **1 / discovery** — Monitoring endpoint detection
- **2 / enumeration** — Read-side metric/version checks

### Risk & scope

- Tags: `monitoring`, `infra`.
- Priority base: `670`.
- Next action: Review metric/API exposure for host inventory leaks

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v5 real-network sweep (v0.36.23): **LIVE-REAL-CLEAN** against `127.0.0.1:10051` (rc=0) — Zabbix server trapper; 10050 agent side not in this image

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nc -nv -w 4 H 10050                                    # Zabbix agent reachable?
(printf 'agent.version'; ) | nc -w4 H 10050            # agent version (passive item)
nmap -sV --script zabbix-agent-info -p 10050 H
/usr/lib/nagios/plugins/check_nrpe -H H                # NRPE v2 plaintext version banner — modern NRPE (v3/v4, TLS) will refuse
curl -sk https://H:8089/services/info -u : 2>/dev/null | head        # Splunk mgmt — exact path the dispatcher calls
curl -ski https://H:8089/services/info -u : 2>/dev/null | head       # add -i to see the 401 status line when auth-gated
```

## Quick wins

### Zabbix agent — read arbitrary items
```sh
printf 'system.run[cat /etc/passwd]' | nc -w4 H 10050          # only if EnableRemoteCommands
printf 'vfs.file.contents[/etc/passwd]' | nc -w4 H 10050
```
*Why:* passive items like `vfs.file.contents[...]` read files as the zabbix user; `system.run[...]`
is outright command execution when `EnableRemoteCommands=1` is set in `zabbix_agentd.conf`
(the ✏️ path). Test `agent.version` first to confirm reachability.

### NRPE — exercise a configured command / arg injection ✏️
```sh
check_nrpe -H H -c check_users                         # executes a known configured command; NRPE does NOT enumerate command names
check_nrpe -H H -c check_disk -a '/;id'                # arg injection if dont_blame_nrpe=1 AND the command uses $ARGn$
```
*Why:* NRPE has no "list commands" primitive — you need an existing command name (take an educated
guess from the role of the host, or lift one from a leaked `nrpe.cfg`). With `dont_blame_nrpe=1`
*and* a command definition that references `$ARG$`, a crafted argument becomes shell injection
→ RCE as the nagios user. Confirm both preconditions before claiming the finding.

### Splunk management API — version + auth check
```sh
curl -sk https://H:8089/services/info -u admin:changeme | grep -i version
```
*Why:* 8089 is the Splunk management port; `admin:changeme` was the historic default, and the
authenticated REST API allows scripted-input creation → RCE. The unauth `/services/info`
at minimum leaks version for CVE mapping. The dispatcher calls `/services/info`, not
`/services/server/info` — reproduce manually with the same path or the result won't match.

## aranum helpers
- `aranumtoolkit/network/enum-monitoring.sh` — dispatcher. Reads only; no `--write` path.
  Timeouts are hard-coded (`timeout 5`/`--max-time 8` and NRPE `settimeout(4)`); any `--timeout`
  value passed to the dispatcher is cosmetic.
  * **Zabbix agent (10050)**: ZBXD-framed `agent.ping`, `agent.version`, `system.uname`,
    `agent.hostname`. Finding fires only when the response carries a ZBXD header *and* a
    non-`ZBX_NOTSUPPORTED` value — see Gotchas, this is where silent false negatives come from.
  * **Zabbix server (10051)**: TCP connect + optional `nmap --script zabbix-info`. A bare
    connect never produces a finding; reporting requires nmap returning structured `zabbix-info`
    fields.
  * **NRPE (5666)**: a plaintext NRPE **v2** `_NRPE_CHECK` packet only. No TLS handshake and no
    v3/v4 fallback, so a no-hit does **not** exclude modern NRPE — it excludes only
    unencrypted v2 reachable from this source.
  * **Splunk (8089)**: `GET /services/info` — not `/services/server/info` the triage snippet
    historically showed. `curl -ks` saves the response body only; the dispatcher's 401 detection
    greps for an HTTP status line that would be in the headers it drops, so auth-gated Splunk
    typically produces no finding **and** no auth-gated log line. Treat silence on 8089 as
    inconclusive, not as "not Splunk".

Zabbix and NRPE agents are the main unauthenticated surface — the dispatcher's unauth probes look for responses that leak monitored-host identity with no credentials needed; those probes each dependency-skip when nc or python3 is not installed, and the miss is logged per sub-probe.


## Gotchas
- Zabbix agent by default only answers hosts in its `Server=` allowlist. A non-allowlisted
  source either gets refused or gets `ZBX_NOTSUPPORTED` on every key. The dispatcher's two-evidence
  gate requires the response **not** to contain `ZBX_NOTSUPPORTED`, so a single `ZBX_NOTSUPPORTED`
  on *any* key in the accumulated response suppresses the whole finding — even when another key
  succeeded. If the probe should have hit, open `zabbix_agent_<port>.txt` and read it by hand.
- `EnableRemoteCommands` is off by default in modern Zabbix — the file-read items still work when
  the agent is reachable.
- The dispatcher **appends** to `zabbix_agent_<port>.txt` across runs (the Python helper opens with
  `>>`). Reusing `-o` on the same host mixes a previous clean run's values into the current
  decision — always run into a fresh output directory, or delete the per-host file before
  re-running on the same target.
- NRPE without SSL (or with `check_nrpe -n`) is the common case in labs; production NRPE often
  enforces TLS + `allowed_hosts`, which the dispatcher cannot speak. Try `check_nrpe -H H` by
  hand with `--ssl` before writing the host off.
- Splunk 8089 uses a self-signed cert (`curl -k`); default creds are usually changed on real
  deployments — confirm version and pivot to known CVEs. If the dispatcher emits no finding and
  no auth-gated log, run the same `curl -ski` by hand to see whether the response is a 401
  (auth-gated), a redirect, or a non-Splunk app.
- Port 10051 is advertised in the frontmatter but TCP-only probing never produces a finding on
  its own — the finding comes from `nmap --script zabbix-info`. On a host with `nmap` missing
  the dispatcher stays silent on 10051 even when the port is open.

## Sources
- Zabbix agent item/`system.run` docs; NRPE `dont_blame_nrpe` advisories; Splunk REST API reference; HackTricks Zabbix/Splunk notes; aranum iteration I-G.

Zabbix, Nagios and Icinga each advertise a distinctive banner in their agent/web-UI headers — the dispatcher writes a product fingerprint line naming the detected platform and vendor so follow-on probes target the right default creds.

<!-- rev10:capabilities:start -->
<!-- synced from enum-monitoring.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`curl`, `host`, `nc`, `nmap`, `python3`

### CVEs / KB references

- [CVE-2017-7714](https://nvd.nist.gov/vuln/detail/CVE-2017-7714)

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-monitoring.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `zabbix/zabbix-agent2:alpine-6.0-latest`

**Wire-protocol surface:** zabbix/zabbix-agent2 serves Zabbix agent protocol on 10050/tcp. Dispatcher's agent.ping + system.uname queries land on a real agent.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.09s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

