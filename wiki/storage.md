---
service: storage
title: Storage Fabric / Object Store (iSCSI / Ceph / Gluster / MinIO)
ports: 3260, 3300, 7480, 6789, 24007, 9000, 9001
aliases: iscsi, ceph, radosgw, gluster, minio
---

# Storage fabric — quick wins

**When you see it:** an iSCSI target (3260), Ceph mon on msgr1 (6789) or **msgr2 (3300)**,
Ceph RADOSGW (7480), MinIO on 9000 or its admin console 9001, or Gluster (24007) — storage
backends that expose block/object data. Unauth iSCSI lets you attach LUNs; MinIO has a
config-disclosure CVE and default `minioadmin:minioadmin`. aranum does **read-side discovery
only** — no mounts, downloads, or attaches — and for the three HTTP ports (7480/9000/9001) it
probes **both** HTTP and HTTPS and tests **both** MinIO and RADOSGW markers on each port.
Carry the reported scheme+port forward into follow-ups rather than assuming an HTTP/9000
mapping.

> Authorized testing only. Triage is read-only. Attaching an iSCSI LUN, downloading objects,
> or mounting a volume (marked ✏️) touches live data — get sign-off; attaching a LUN in use can
> corrupt a filesystem.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-storage.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-storage.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `3260, 3300, 7480, 6789, 24007, 9000, 9001`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`
- `nmap`

### Phase catalog

- **1 / discovery** — Storage fabric and object-store detection
- **2 / enumeration** — Read-side storage metadata checks

### Risk & scope

- Tags: `storage`, `data`, `segmentation`.
- Priority base: `825`.
- Next action: Review storage fabric exposure and anonymous object-store access

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v18 mock-listener sweep (v0.36.18): MOCK-RAN-NO-CONNECT.
- v19 mock-listener sweep v2 (v0.36.19): MOCK-REACHED-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nmap -sV -p 3260 --script iscsi-info H              # iSCSI targets + auth requirement
nc -nv -w 4 H 3300                                   # Ceph msgr2 (v2 wire) reachable
nc -nv -w 4 H 6789                                   # Ceph msgr1 (legacy) reachable
curl -s http://H:7480/                              # RADOSGW (S3/Swift) — anonymous root
curl -s http://H:9000/minio/health/live             # MinIO liveness (data port)
curl -s http://H:9001/minio/health/live             # MinIO console / admin API
nc -nv -w 4 H 24007                                  # Gluster daemon reachable
```

> Review the dispatcher's per-IP output directory before pivoting: it saves
> `ceph_mon_<port>.txt`, `minio_<scheme>_<port>.{headers,body}`,
> `ceph_rgw_<scheme>_<port>.{headers,body}`, `iscsi_3260.txt`, and
> `gluster_24007.txt`. The `.headers` / `.body` pair is the evidence base for
> product confirmation — a `hit` line alone is a candidate, not a product
> identification.

## Quick wins

### iSCSI — target discovery (and LUN attach) ✏️
```sh
nmap -sV -p 3260 --script iscsi-info H              # read-only: lists IQNs + auth
# attach (WRITES to your initiator; do NOT mount a LUN already in use):
iscsiadm -m discovery -t st -p H:3260
iscsiadm -m node -T IQN -p H:3260 --login
```
*Why:* `iscsi-info` (read-only) lists exported targets and whether CHAP is required. An
unauth target can be logged into and appears as a local block device — full read of the volume
(often VM disks / DB storage). Attaching is ✏️ and risky if the LUN is mounted elsewhere.

### MinIO — config disclosure & default creds ✏️
```sh
# Use the scheme and port the dispatcher reported (http vs https; 9000 vs 9001):
BASE="<scheme>://H:<port>"

# Confirm product first — look for MinIO/x-minio in the saved artifact:
grep -iE '(MinIO|x-minio)' \
    /path/to/out/H/minio_${scheme}_${port}.{headers,body}

# Determine version from the server header or /minio/admin/v3/info before testing CVE:
curl -ks -D - "$BASE/" -o /dev/null | grep -iE '^server:'

# CVE-2023-28432 (fixed in RELEASE.2023-03-20T20-16-18Z): unauth POST leaks env
# vars incl MINIO_ROOT_USER/PASSWORD — send only after confirming product + version band.
curl -ks -X POST "$BASE/minio/bootstrap/v1/verify"

# Default creds (console port 9001 is the web/admin UI; 9000 is the data/S3 API):
mc alias set t "$BASE" minioadmin minioadmin && mc ls t
```
*Why:* CVE-2023-28432 returns the server's environment — including the root access/secret keys
— to an unauthenticated request; `minioadmin:minioadmin` is the install default. Either yields
full object-store access. **Validate MinIO identity from the dispatcher's saved
`minio_*.headers` / `minio_*.body` before sending the bootstrap POST** — the dispatcher
reports any HTTP 200 from `/minio/health/live` as a candidate, so 9001-but-not-MinIO
dashboards and health-proxying reverse-proxies look the same as a live MinIO until you read
the response bytes.

### RADOSGW / Ceph anonymous buckets
```sh
BASE="<scheme>://H:<port>"   # scheme and port from the dispatcher hit (7480/9000/9001)
curl -ks "$BASE/"                              # S3 ListAllMyBuckets if anon-readable
curl -ks "$BASE/BUCKET/"                       # public bucket listing
```
*Why:* Ceph RADOSGW speaks the S3 API; misconfigured buckets with public ACLs list and serve
objects to anonymous requests — the object-store equivalent of an open S3 bucket. The
dispatcher checks `x-amz-request-id` / `x-rgw-object-type` / `ceph` / `radosgw` markers in
response headers and body on each of 7480/9000/9001 over both HTTP and HTTPS — don't assume
7480 is the only RADOSGW surface.

### Ceph monitor — msgr1 / msgr2 segmentation finding
```sh
nc -nv -w 4 H 3300          # Ceph messenger v2 (default since Nautilus 14.2)
nc -nv -w 4 H 6789          # Ceph messenger v1 (legacy, still common)
```
*Why:* The dispatcher reports raw TCP reachability on 3300 or 6789 as a storage finding; the
Ceph messenger speaks neither HTTP nor a text banner, so `connected/open` from `nc` is the
signal. Reachability of either monitor port from a user VLAN is typically a segmentation
finding on its own — do not try to speak the messenger protocol directly.

### Gluster volume info
```sh
gluster --remote-host=H volume info all             # if management is reachable
```
*Why:* discloses volume names, brick paths, and node topology — recon for which volumes hold
data and which nodes to target next.

## aranum helpers
- `aranumtoolkit/network/enum-storage.sh` — per-target port-switched probe. Routes:
  - **3260 →** `nmap --script iscsi-info` (requires `nmap`; saved as
    `iscsi_3260.txt`; grep for `iscsi-info:` / `Target Name:` to confirm).
  - **3300, 6789 →** `nc -nv -w 4` reachability check (requires `nc`; saved
    as `ceph_mon_<port>.txt`; grep for `connected`/`open`).
  - **7480, 9000, 9001 →** HTTP+HTTPS loop (requires `curl`). For each
    `(scheme, port)` pair the dispatcher issues two requests: `GET
    /minio/health/live` (MinIO) and `GET /` (RADOSGW). It saves `.headers` and
    `.body` per probe, and reports MinIO on any HTTP 200 **or** a `MinIO` /
    `x-minio` marker match, and RADOSGW on `x-amz-request-id` /
    `x-rgw-object-type` / `ceph` / `radosgw` markers.
  - **24007 →** `nc -nv -w 4` reachability (requires `nc`; grep for
    `gluster`/`connected`/`open`).
  - Any other port routes to `log "storage: unsupported port …"` — the
    dispatcher does nothing with it.

  The dispatcher has **no write side** (no iSCSI login, no MinIO disclosure
  POST, no bucket read, no mount). CVE-2023-28432 and default-cred checks
  belong to the operator; `_hints.txt` lists the follow-ups aranum does not
  automate.

## Gotchas
- Attaching an iSCSI LUN that's actively mounted by a host can corrupt the filesystem — enumerate with `iscsi-info` and stop there unless sign-off covers attach.
- MinIO 9000 collides with Portainer, 9001 collides with internal dashboards — a bare HTTP
  200 from `/minio/health/live` is treated as a MinIO candidate by the dispatcher **without
  any `MinIO`/`x-minio` header match**, so confirm the product from the saved
  `.headers` / `.body` before pivoting.
- The dispatcher probes both HTTP and HTTPS on 7480/9000/9001 — a product reported on the
  HTTPS leg does not imply the HTTP leg is also live, and vice versa; the scheme and port in
  each `hit` line are authoritative for follow-up.
- Ceph mon (6789 msgr1, 3300 msgr2) speaks the Ceph messenger protocol, not HTTP — RADOSGW is the HTTP face for object access on 7480 / sometimes 9000 / 9001.
- Reachability-only Ceph mon findings (nc `connected`/`open`) do not prove the monitor is
  usable — they prove the port is open and typically document a segmentation issue.
- MinIO patched CVE-2023-28432 in RELEASE.2023-03-20T20-16-18Z — the dispatcher does not
  pull the build, so version-gate manually from the `Server:` header or
  `/minio/admin/v3/info` before sending the disclosure POST. Default creds persist regardless of version.
- `host` and `nc` are listed in the capabilities block but the dispatcher never invokes
  `host`; `nc` is only used on 3300/6789 (Ceph mon) and 24007 (Gluster).

## Sources
- CVE-2023-28432 (MinIO) advisory; nmap `iscsi-info` NSE; Ceph RADOSGW S3 docs; HackTricks `3260-pentesting-iscsi` / MinIO notes; aranum `enum-storage.sh`.

<!-- rev10:capabilities:start -->
<!-- synced from enum-storage.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`curl`, `host`, `nc`, `nmap`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** HONEST-SKIP — no free rootless real implementation of this protocol exists on Docker Hub or in Debian stable, so the v8 sweep does not run `enum-storage.sh` against a live daemon.

**Why skipped:** The `storage` dispatcher targets vendor proprietary storage-array management endpoints (NetApp ONTAP, Dell EMC Unity, Pure Storage REST, HPE 3PAR, PowerStore). Each is proprietary firmware with no free rootless Docker image — the protocols are vendor-specific REST surfaces, not RFC-standardised.

A HONEST-SKIP row is explicitly **not** a live validation. The dispatcher continues to be covered by unit tests under `aranumtoolkit/tests/` that parse captured real-response fixtures extracted from real engagement evidence. To promote this dispatcher to REAL-DAEMON, we would need a free rootless upstream implementation of the protocol; see the OPSEC §9 and Docker-image hunt log in the v0.36.27 release notes for the alternatives that were evaluated and rejected.

<!-- v8_validation:end -->

