---
service: etcd
title: etcd
ports: 2379, 2380
aliases: etcd-client, etcd-server
---

# etcd — quick wins

**When you see it:** 2379/tcp open. The aranum dispatcher tries **both
`http://` and `https://`** on the port and only continues on the scheme
that returns HTTP 200 to `/version` — a silent run is "neither scheme
answered", not "the service is hardened". Once a scheme succeeds, a
successful v2 read (HTTP 200 with a real v2 envelope — `"action"` and
`"node"` — and no auth-required message) means the entire key-value
store is readable. On a Kubernetes control plane that is *game over*:
etcd holds every Secret, ServiceAccount token, and kubelet cert. If
v2 is unavailable (404), move to `etcdctl` v3 before concluding safety.

> Authorized testing only. Triage is read-only (GET only). Anything that writes keys is out
> of scope for enumeration — do not `PUT`/`DELETE` against a live control plane.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-etcd.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-etcd.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `2379, 2380`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`

### Phase catalog

- **1 / discovery** — etcd endpoint discovery
- **2 / enumeration** — KV and metrics checks

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
curl -sk https://H:2379/version                         # etcd + cluster version
curl -sk "https://H:2379/v2/keys/?recursive=true" | head # legacy v2 unauth read
curl -sk https://H:2379/metrics | head                  # Prometheus metrics (leaks peers)
etcdctl --endpoints=https://H:2379 --insecure-skip-tls-verify endpoint status
```

## Quick wins

### v2 API — full key dump
```sh
curl -sk "https://H:2379/v2/keys/?recursive=true" | python3 -m json.tool
```
*Why:* legacy v2 reads succeed only when **neither** mutual TLS **nor**
etcd authentication/RBAC blocks the request. Confirm an HTTP 200 **and**
a real v2 envelope (the body contains `"action"` and `"node"`) before
treating it as exposure — a 404 "page not found" body is etcd 3.5+ with
v2 disabled, not an unauth read. `?recursive=true` then walks the whole
tree; on k8s the `/registry/secrets/...` path holds base64 Secrets.

### v3 API — read Kubernetes secrets
```sh
etcdctl --endpoints=https://H:2379 --insecure-skip-tls-verify \
  get / --prefix --keys-only | head
etcdctl --endpoints=https://H:2379 --insecure-skip-tls-verify \
  get /registry/secrets --prefix
```
*Why:* v3 stores values under `/registry/...`. A recovered ServiceAccount
token authenticates to the apiserver **as that specific ServiceAccount**;
its reach depends on that account's RBAC permissions, not on etcd itself
— high-value targets are tokens bound to broad roles (for example
`default` in `kube-system`, or any `cluster-admin`-bound SA).

### Metrics → cluster topology
```sh
curl -sk https://H:2379/metrics | grep -E "etcd_server_id|etcd_cluster_version|peer"
```
*Why:* `/metrics` commonly leaks member IDs, peer URLs (2380), and version
even when the KV store itself is locked down. The aranum dispatcher
classifies `/metrics` only on HTTP 200 **with** at least one `etcd_`
metric line — it does not independently confirm member-ID / peer-URL /
version disclosure, so run the grep above by hand to confirm which of
those fields the body actually contains before reporting them.

## aranum helpers
- `aranumtoolkit/network/enum-etcd.sh` — read-only HTTP probe over **both
  `http://` and `https://`**, continuing only on whichever scheme returns
  HTTP 200 to `/version`. Per-target artifacts under `${ip}_${port}/`
  (one set per scheme that answered):
  - `version_<scheme>.json` — `/version` body (kept only on HTTP 200)
  - `v2_keys_<scheme>.json` — `/v2/keys/?recursive=true` body; kept
    **only** when HTTP 200 AND the body contains both `"action"` and
    `"node"` AND no auth-required message. CRITICAL fires on that same
    gate.
  - `metrics_<scheme>.txt` — `/metrics` body; kept **only** when HTTP
    200 AND at least one `etcd_` metric line is present. CRITICAL fires
    on that same gate.
  - The dispatcher uses fixed curl timeouts (5s connect / 10–15s
    per-request); the `--timeout` CLI flag is a common-arg wrapper and
    does **not** reach these calls. Plain `curl` is the only tool
    actually invoked — the `_hints.txt` follow-up names `etcdctl` for
    v3 reads but the dispatcher never runs it.

If curl is not installed the etcd dispatcher never reaches `/version` and simply reports its own dependency-skipping line.


## Gotchas
- Properly hardened etcd requires mutual TLS (`--client-cert-auth`) → curl returns 401/`Unauthorized`; a leaked apiserver client cert re-opens it.
- The v2 API is **disabled by default in etcd 3.5+** and **removed in 3.6**
  — use `etcdctl` v3 (`ETCDCTL_API=3`) when `/v2/keys` returns 404. (The
  common "3.4+" shorthand is incorrect: 3.4 still ships v2 on by default.)
- 2380 is the peer port (cluster-internal) — not for client reads, target
  2379 for triage. Externally reachable 2380 is itself a finding: without
  peer-TLS and `--peer-cert-allowed-cn`, an attacker can **join the
  cluster**, so review peer-TLS and membership config whenever 2380 is
  listening.
- k8s Secrets are base64, not encrypted, unless `EncryptionConfiguration` is set — decode and check.
- The auto-generated **Capabilities** block below lists `host` and `node`
  as external tools and `--endpoints`, `--port`, `--timeout` as CLI flags;
  these are artifacts of the wiki-sync-capabilities scanner — the
  dispatcher invokes **only `curl`**, has no per-run `--endpoints` or
  `--port` surface, and uses fixed curl timeouts. Trust this prose over
  the sync block.

## Sources
- HackTricks `2379-pentesting-etcd`; etcd API v2/v3 docs; Kubernetes etcd hardening guidance.

<!-- rev10:capabilities:start -->
<!-- synced from enum-etcd.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--endpoints`
- `--port`
- `--targets`
- `--timeout`

### External tools used

`curl`, `etcdctl`, `host`, `node`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-etcd.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `quay.io/coreos/etcd:v3.5.12`

**Wire-protocol surface:** quay.io/coreos/etcd:v3.5.12 serves the etcd3 gRPC-gateway REST on 2379/tcp with its default no-auth config. Replaces the unpublished bitnami/etcd:3.5 tag.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.09s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

