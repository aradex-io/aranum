---
service: platform
title: Platform Control Planes (Nomad / Portainer / Rancher / Argo CD)
ports: 4646, 9000, 9443, 8080
aliases: nomad, portainer, rancher, argocd
---

# Platform control planes — quick wins

**When you see it:** a Nomad (4646), Portainer (9000/9443), Rancher (443), or Argo CD
(8080/443) endpoint — orchestration control planes that schedule containers/jobs across a
fleet. An unauthenticated Nomad or a fresh Portainer (no admin set) is direct cluster-wide
RCE. aranum probes read-side version/inventory only — no job submission or cluster mutation.

> Authorized testing only. Triage is read-only. Job/stack creation (marked ✏️) runs
> containers on the cluster = RCE across nodes — explicitly out of aranum scope; only with
> written exploitation sign-off.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-platform.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-platform.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `4646, 9000, 9443, 8080`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`

### Phase catalog

- **1 / discovery** — Platform control-plane detection
- **2 / enumeration** — Read-side API and inventory checks

### Risk & scope

- Tags: `platform`, `kubernetes-adjacent`, `control-plane`.
- Priority base: `835`.
- Next action: Prioritize platform API exposure and cluster/workload inventory review

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v18 mock-listener sweep (v0.36.18): MOCK-REACHED-CLEAN.
- v19 mock-listener sweep v2 (v0.36.19): MOCK-REACHED-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
curl -s http://H:4646/v1/status/leader                 # Nomad — leader (unauth?)
curl -s http://H:4646/v1/jobs                          # Nomad job list
curl -sk https://H:9443/api/status                     # Portainer status (+ /api/users/admin/check)
curl -sk https://H:443/v3/settings/server-version      # Rancher version
curl -sk https://H:8080/api/version                    # Argo CD version
```

## Quick wins

### Nomad — unauth job read (RCE surface)
```sh
curl -s http://H:4646/v1/status/leader
curl -s http://H:4646/v1/jobs
curl -s http://H:4646/v1/nodes                         # every client node + address — manual, dispatcher does not fetch
```
*Why:* Nomad with ACLs disabled (default) answers these unauthenticated. **Unauthenticated job
inventory proves read exposure only; separately verify the ACL write policy, proxy restrictions,
and available task drivers (`raw_exec`/`docker`/`exec`/etc.) before treating job-submission RCE
as reachable.** The dispatcher only requests `/v1/status/leader` and `/v1/jobs`; `/v1/nodes` is a
manual follow-up.

### Portainer — uninitialized admin ✏️
```sh
curl -sk https://H:9443/api/users/admin/check          # 404 = no admin yet (seizable) — manual, not run by dispatcher
# if 404: POST /api/users/admin/init to set your own admin password
```
*Why:* a freshly deployed Portainer with no admin lets the first caller to `/api/users/admin/init`
set the admin password and take the whole Docker/Swarm/K8s environment it manages. The dispatcher
only hits `/api/status` for the version fingerprint — the "seizable?" question above is a manual
follow-up on every Portainer it finds.

### Rancher / Argo CD — default creds + version
```sh
curl -sk https://H:443/v3/settings/server-version
# Argo CD v1.8 and earlier: initial admin password = the argocd-server pod name
# Argo CD v1.9+: random password in the argocd-initial-admin-secret Secret (requires Kubernetes access)
curl -sk https://H:8080/api/version
```
*Why:* the version endpoints are unauthenticated; check the returned version against each
vendor's advisory affected-range list before picking a credential or exposure test. Rancher
historically shipped `admin:admin`; **Argo CD v1.8 and earlier used the server pod name as the
initial admin password, while v1.9+ generates a random password stored in the
`argocd-initial-admin-secret` Secret (reachable only through Kubernetes API access to the
cluster hosting Argo CD).** The dispatcher fingerprints the version but does not try any
credential on these — that remains a manual, versioned decision.

## aranum helpers
- `aranumtoolkit/network/enum-platform.sh` — dispatcher. **HTTPS-only on ports 443, 8443, 9443;
  both `http://` and `https://` on every other supplied port.** For each scheme it fetches Nomad
  `/v1/status/leader` (and `/v1/jobs` on a leader hit), Portainer `/api/status`, Rancher
  `/v3/settings/server-version`, and Argo CD `/api/version`. The capabilities block below lists
  `host`/`nomad` as external tools — those names appear as variables and product strings; the
  dispatcher actually only invokes `curl`. Probe failures are swallowed and detection requires
  specific JSON markers in the response, so an absent hit does not exclude the product; re-probe
  by hand (curl -ks, 4443/8443/custom ports, both schemes) before concluding negative.

> **Automated coverage boundary.** The dispatcher automates Nomad leader/jobs, Portainer status,
> Rancher version, and Argo CD version only. `/v1/nodes` enumeration, Portainer's
> `/api/users/admin/check`, every credential test, and CVE-vs-version matching are manual
> follow-ups — the dispatcher carries no CVE list of its own, so the "maps to known control-plane
> CVEs" claim must be grounded by consulting the relevant vendor advisories per detected
> version.

curl is a hard dependency for the platform probe — without curl installed the dispatcher logs a dependency-skipping line and does not reach `/healthz`.


## Gotchas
- Nomad ACLs, when enabled, return 403 with `Permission denied` — a leaked `X-Nomad-Token` re-opens the API.
- Portainer's `admin/check` returning 204/`true` means an admin already exists — pivot to default/guessed creds instead.
- These planes usually manage Docker/K8s underneath — success here chains straight to `wiki/docker.md` / `wiki/kubernetes.md`.
- 9000 (Portainer) collides with MinIO and others — require the product marker before trusting the hit.

## Sources
- HashiCorp Nomad API docs (ACL/`raw_exec`); Portainer `admin/init` writeups; Rancher/Argo CD default-credential notes; aranum `enum-platform.sh`.

<!-- rev10:capabilities:start -->
<!-- synced from enum-platform.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`curl`, `host`, `nomad`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** HONEST-SKIP — no free rootless real implementation of this protocol exists on Docker Hub or in Debian stable, so the v8 sweep does not run `enum-platform.sh` against a live daemon.

**Why skipped:** The `platform` dispatcher targets vendor proprietary BMC / management HTTP endpoints (Dell iDRAC, HP iLO, Supermicro BMC, Lenovo XCC). All implementations are proprietary firmware / binaries with no free rootless Docker image, and the protocols are vendor-specific (not RFC-standardised).

A HONEST-SKIP row is explicitly **not** a live validation. The dispatcher continues to be covered by unit tests under `aranumtoolkit/tests/` that parse captured real-response fixtures extracted from real engagement evidence. To promote this dispatcher to REAL-DAEMON, we would need a free rootless upstream implementation of the protocol; see the OPSEC §9 and Docker-image hunt log in the v0.36.27 release notes for the alternatives that were evaluated and rejected.

<!-- v8_validation:end -->

