---
service: hpc
title: HPC Schedulers (Slurm / HTCondor / YARN)
ports: 6817, 6818, 9618, 8088
aliases: slurm, slurmctld, condor, yarn
---

# HPC schedulers — quick wins

**When you see it:** Slurm `slurmctld` (6817) / `slurmd` (6818), HTCondor collector (9618),
or Hadoop YARN ResourceManager (8088) — cluster schedulers that run arbitrary jobs across
many nodes. An unauthenticated YARN RM is a well-known unauth-RCE-via-job-submission surface.
aranum is **read-side only** — it never submits a job, and the dispatcher's `--write` flag
is inherited from the common-argument parser; `enum-hpc.sh` has no write or submission path
that reads it.

Slurm detection here is port-based only — the protocol is opaque to the dispatcher, so
a 6817/6818 "hit" is a reachability + canonical-port role hint, not a protocol handshake.
Confirm with `sinfo` / `scontrol` from a real Slurm client before treating the port as a
verified controller or compute node.

> Authorized testing only. Triage is read-only. Job submission = code execution on cluster
> nodes; it is explicitly out of aranum scope — only run it with written exploitation sign-off.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-hpc.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-hpc.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `6817, 6818, 9618, 8088`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`
- `nmap`

### Phase catalog

- **1 / discovery** — Scheduler reachability
- **2 / enumeration** — Scheduler read-side inventory

### Risk & scope

- Tags: `hpc`, `compute`.
- Priority base: `680`.
- Next action: Review scheduler role, queues, and app inventory

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v5 real-network sweep (v0.36.23): **HONEST-SKIP**
- v6 real-network sweep (v0.36.24): **LIVE-REAL-FINDING** against `xenonmiddleware/slurm:17` at `172.22.0.2` (rc=0) — xenonmiddleware/slurm serves a real slurmctld / slurmd stack on 6817/6818. The HPC fabric is proprietary (Omni-Path / InfiniBand), but SLURM is the de-facto free HPC fabric manager and the dispatcher's generic HPC probes (TCP connect, banner grab) land on a real daemon.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
curl -s http://H:8088/ws/v1/cluster/info           # YARN RM — Hadoop version, HA state
curl -s http://H:8088/ws/v1/cluster/apps           # running/finished applications
nmap -sV -p 6817,6818,9618 H                        # Slurm/HTCondor banners
nc -nv -w 4 H 9618                                   # HTCondor collector reachability
```

## Quick wins

### YARN ResourceManager — unauth cluster read
```sh
curl -s http://H:8088/ws/v1/cluster/info | python3 -m json.tool
curl -s http://H:8088/ws/v1/cluster/nodes          # every NodeManager + address
curl -s "http://H:8088/ws/v1/cluster/apps?limit=20"  # app history, users, queues
curl -s http://H:8088/ws/v1/cluster/scheduler      # queue capacity + priority config
```
*Why:* when the RM REST API is unauthenticated (default in stock Hadoop), you read the whole
cluster — versions, node inventory, running users, and app configs. The dispatcher itself
captures `/cluster/info` and **at most 20** applications from `/cluster/apps?limit=20`; it
does not fetch nodes, full application history, per-application configuration, or the
scheduler endpoint — run those manually from this list. Once confirmed unauthenticated,
record the `hadoopVersion` and send **Cloudera CDH `<2.7`** or **MapR `<6.0`** to
vendor-advisory review (do not infer exploitability from version alone). The same API's
`/apps/new-application` + submit is the RCE primitive (out of scope here, but confirm the
surface is open).

### Slurm cluster state (read commands)
```sh
sinfo -M all                    # partitions, node states (needs slurm client + reachable ctld)
scontrol show config | grep -Ei "version|AuthType|SlurmUser"
```
*Why:* `scontrol show config` reveals the Slurm version and `AuthType` (`munge` vs none). No
munge / shared munge key = the door to job submission; version maps to known slurmctld CVEs.

### HTCondor collector query
```sh
condor_status -pool H:9618        # daemons, slots, versions (needs condor client)
condor_status -any -pool H:9618   # every machine in the pool + role
condor_q -allusers -pool H:9618   # all queued jobs across users
```
*Why:* the collector answers pool-wide status queries; it discloses every startd/schedd, its
version, and slot layout — reconnaissance for a `condor_submit` foothold. The dispatcher's
own HTCondor branch is **not** a pool query: it opens an empty TCP connection to 9618 and
looks for `DC_` / `CONDOR` / `shared_port` / `condor_` markers in whatever bytes the shared
port returns, falling back to an nmap open-port check. To learn daemons, slots or versions
you must run a real `condor_status` / `condor_q` from a client.

## aranum helpers
- `aranumtoolkit/network/enum-hpc.sh` — dispatcher.
  - **Slurm (6817/6818):** nmap-banner probe only; two-evidence is "port open on a canonical
    Slurm port", not a protocol handshake. Role is tagged `slurmctld (master)` for 6817 and
    `slurmd (compute)` for 6818 by port number alone.
  - **HTCondor (9618):** `nc`-delivered empty TCP; two-evidence requires `DC_` / `CONDOR` /
    `shared_port` / `condor_` in the response, falling back to nmap-only "open with no
    banner" logging.
  - **YARN (8088):** `curl /ws/v1/cluster/info`; two-evidence requires `"clusterInfo"` AND
    at least one of `hadoopVersion` / `resourceManagerVersion` / `state` / `startedOn`.
    Follow-up pull is `/cluster/apps?limit=20`.
  - Runtime deps: `nmap` is effectively required for the Slurm branch, `nc` for HTCondor,
    `curl` for YARN, and `timeout` for the HTCondor `nc` probe. The capabilities block's
    "curl or nc" startup check is only a weak floor — a host with only `nc` cannot complete
    the YARN branch, and vice versa.

The HPC dispatcher's outer dependency guard trips when neither curl nor nc is installed, halting with a dependency-skipping line and no SLURMREST / HPCM evidence.


## Gotchas
- Slurm auth is `munge`-based, but the limiting factor to *submit* is socket access, not
  a stolen `/etc/munge/munge.key`. A foothold on any compute node gives
  `/var/run/munge/munge.socket.2` and therefore the authentication capability — do **not**
  exfiltrate without explicit authorization. Read-side `scontrol show config` may still
  answer without any munge credential.
- YARN clusters secured with Kerberos / SPNEGO return HTTP 401 on `/ws/v1/cluster/info`;
  record the response and require the `clusterInfo` + YARN-specific JSON markers before
  calling the endpoint unauthenticated. `yarn.acl.enable` alone is an ACL on queue
  operations, not the authentication test.
- 8088 is also generic alt-HTTP; require the `ws/v1/cluster` marker before calling it YARN.
- Job submission on any of these executes on worker nodes as the scheduler/job user — treat
  as RCE and gate accordingly.

## Sources
- Hadoop YARN ResourceManager REST API docs; SchedMD Slurm `scontrol`/`sinfo` reference; HTCondor manual; aranum iteration I-F.

<!-- rev10:capabilities:start -->
<!-- synced from enum-hpc.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`curl`, `host`, `nc`, `nmap`, `node`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-hpc.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `xenonmiddleware/slurm:17`

**Wire-protocol surface:** xenonmiddleware/slurm serves slurmctld on 6817/tcp (v6 pattern retained).

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `7.49s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

