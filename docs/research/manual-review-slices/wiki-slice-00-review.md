# Wiki slice-00 manual review — v0.36.15 wave

**Date:** 2026-12-12
**Reviewer:** slice-0 fork (17 pages: activemq → flexnet)
**Scope:** genuine read-and-judge per page. For each file in
`docs/research/manual-review-slices/wiki-slice-00`, read the full page,
note what it documents, decide whether the content reflects v0.36.14's
actual state (20/81 live, 81-dispatcher catalogue, UX-26 zero-state,
Export button fix), flag specific stale claims, propose edits.

## Cross-cutting observation (all 17 pages)

Every page in this slice ends with an auto-generated
`<!-- rev10:capabilities:start --> ... <!-- rev10:capabilities:end -->`
block stamped **"synced from enum-X.sh @ aranum v0.36.7 on 11DEC2026 by
scripts/wiki-sync-capabilities.py"**. The block carries a
**DO NOT HAND-EDIT** marker, so this reviewer did NOT inline-edit any
page — the fix is one script re-run:

```sh
python3 scripts/wiki-sync-capabilities.py        # re-stamps every wiki/*.md capability block to v0.36.14
```

That re-run should land in the v0.36.15 release commit so every page's
footer agrees with its project VERSION. Content-of-the-block (flags,
tools, CVEs) is NOT stale — only the version string in the sync comment.
The sync will refresh the stamp AND pick up any dispatcher capability
drift since v0.36.7 (notably `enum-backup.sh` has added
`BackupExec`/`Bacula`/`NDMP`/`PowerProtect` emits, which are already
documented in the dispatcher but may want an updated flag/tool list).

---

## wiki/activemq.md

Documents the `enum-activemq.sh` dispatcher: OpenWire (61616), console
(8161), AMQP (5672), STOMP (61613); flags CVE-2023-46604 and the Jolokia
MBean RCE; names helpers in `standalones/activemq/`.

**Current:** Content accurate for v0.36.14 — dispatcher path, standalones
layout, CVE affected-ranges, `--port`/`--targets`/`--timeout` flag set all
match the current state of the repo and the live-validated
`enum-activemq.sh` (part of the 20 live set via container fixture).

**Stale claims:** none in body prose. Footer capability block says
v0.36.7 (cross-cutting; fix via sync script).

**Suggested edit:** none needed (re-run wiki-sync-capabilities.py at release).

**Confidence:** high.

---

## wiki/afp.md

Documents the `enum-afp.sh` dispatcher: AFP on 548/tcp, nmap scripts
`afp-serverinfo` and `afp-showmount`, Guest UAM mount path.

**Current:** Content accurate. AFP dispatcher is nmap-only, flags
unchanged (`--port`, `--targets`, `--timeout`), and the described
triage still fires with the current dispatcher. AFP is in the
UNREACHABLE-IN-SESSION classification (stateful-emulator-required) —
the page doesn't claim live validation, so no mismatch.

**Stale claims:** none in body prose. Footer capability block v0.36.7
stamp (cross-cutting).

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/ajp.md

Documents the `enum-ajp.sh` dispatcher: Tomcat AJP on 8009; walks
Ghostcat (CVE-2020-1938) read + RCE paths; `ajpShooter.py` and Metasploit
module recipes; gotcha list on `secret` attribute, loopback binding,
upload-into-appBase constraint.

**Current:** Content accurate. Dispatcher flag set matches
(`--output`/`--port`/`--targets`/`--timeout`), CVE affected-ranges still
match current advisories. AJP is UNREACHABLE-IN-SESSION
(stateful-emulator-required) and the page does not claim live validation.

**Stale claims:** none.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/artifact.md

Documents the `enum-artifact.sh` dispatcher: Docker Registry v2 (5000),
Nexus (8081), Artifactory (8081/8082), Harbor (443); CVE-2024-4956,
CVE-2019-7238, CVE-2019-16097, default-admin recipes.

**Current:** Content accurate. Registry endpoints, Nexus/Artifactory
defaults, Harbor API path (`/api/v2.0/`) all current. Dispatcher
flag/tool set (`--port`/`--targets`/`--timeout`; `curl`/`docker`/`host`)
matches the shipped `enum-artifact.sh`.

**Stale claims:** none.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/backup.md

Documents the `enum-backup.sh` dispatcher: Veeam (9392), CommVault
(8400/81), Veritas NetBackup (1556), Avamar/PowerProtect (7778/7779),
Rubrik/Cohesity (8543). Includes CVE-2023-27532, CVE-2024-40711,
CVE-2025-34028, CVE-2025-23120. Capability vocab correctly names the
expanded emits (`Bacula`, `BackupExec`, `Dell PowerProtect`, `NDMP`,
`veeam-ext`) from the PLAN-004 vendor-family expansion.

**Current:** Content accurate. The page captures both the original Veeam
/CommVault/NetBackup/Avamar/Rubrik surface AND the PLAN-004 §A.3
Bacula/BackupExec/NDMP expansion — those are documented under "Capability
emit vocabulary". No live-validation claim on this page; backup appliances
are in the OT/industrial/specialized or stateful-emulator buckets.

**Stale claims:** none.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/bambu.md

Short page: documents the evidence-only `enum-bambu.sh` correlation
behaviour (no device packet, no port-3000-as-HTTP assumption, no proprietary
framing) and the `jq` recipe to read the parser's stored evidence.

**Current:** Content accurate. The dispatcher is evidence-only, the
capability emit `multi-signal` matches the dispatcher wording, no flag
drift (`--port` only).

**Stale claims:** none. The page also does NOT make a live-validation
claim — correctly, since Bambu correlation lives in the non-protocol
aggregator bucket.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/cassandra.md

Documents the `enum-cassandra.sh` dispatcher: CQL native (9042), Thrift
(9160, deprecated). Walks `cqlsh` no-auth connect, `system.local` /
`system.peers`, keyspace/table enumeration, `system_auth.roles` bcrypt
hashes, `ALLOW FILTERING` recipe.

**Current:** Content accurate — dispatcher IS live-validated (part of
the 20/81 live set, via `cassandra:4.0` container fixture per
rev7-report; see v0.36.5 release notes: `Cassandra CQL native-transport
responds: ... proto=v5 cql=3.4.5`). Flag set (`--write` included)
matches the shipped dispatcher. Cassandra 4+ default-authenticator note
is accurate.

**Stale claims:** none.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/clickhouse.md

Documents the `enum-clickhouse.sh` dispatcher: HTTP interface (8123),
native (9000/9440); unauth `/ping`, `version()`, `SHOW DATABASES`, `file()`
and `url()` table-function abuse (local file read + IMDS SSRF).

**Current:** Content accurate. Dispatcher flag/tool set matches
(`--port`/`--targets`/`--timeout`; `curl`). ClickHouse is
UNREACHABLE-IN-SESSION (stateful-emulator-required).

**Stale claims:** none.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/consul.md

Documents the `enum-consul.sh` dispatcher: Consul HTTP (8500), HTTPS
(8501), Serf/RPC (8300/8301); `/v1/agent/self`, `/v1/acl/list`,
`?recurse` KV dump, service-check RCE via `enable_script_checks`.

**Current:** Content accurate. Script-check RCE requires
`enable_script_checks` or `enable_local_script_checks true`
(disabled-by-default since Consul 0.9 — correctly noted in gotchas).
`consul` is listed under external tools used — matches dispatcher.
CVE-2020-7955 referenced.

**Stale claims:** none.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/couchbase.md

Documents the `enum-couchbase.sh` dispatcher: management REST (8091),
`/pools`, `/pools/default`, `/pools/default/buckets` unauth banner;
`Administrator:password` default; data ports 11210/8093.

**Current:** Content accurate. Couchbase is UNREACHABLE-IN-SESSION
(stateful-emulator-required). Flag set matches.

**Stale claims:** none.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/couchdb.md

Documents the `enum-couchdb.sh` dispatcher: 5984/6984; admin-party mode,
`_all_dbs`, `_users` hash dump, CVE-2017-12635 admin create via duplicate
JSON key, CVE-2017-12636 query-server RCE.

**Current:** Content accurate. Flag set (`--write` included), tool set
(`curl`, `host`), CVE list (12635/12636/2022-24706) all match the shipped
dispatcher. CouchDB is UNREACHABLE-IN-SESSION
(stateful-emulator-required).

**Stale claims:** none.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/dns.md

Documents the `enum-dns.sh` dispatcher: 53/tcp+udp; `version.bind`, AXFR
via `dig axfr`, subdomain brute (dnsrecon/dnsenum/gobuster), ANY dump,
cache-snoop via `+norecurse`, reverse PTR sweep, NSEC zone walk.

**Current:** Content accurate. Flag set (`--kill-after`, `--output`,
`--port`, `--targets`, `--timeout`) matches shipped `enum-dns.sh`.
DNS is UDP-centric (needs real service) bucket — correctly
UNREACHABLE-IN-SESSION.

**Stale claims:** none.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/docker.md

Documents the `enum-docker.sh` dispatcher: Docker Remote API (2375,
2376 TLS); container enumeration, `--privileged`/`--pid=host` host
escape, bind-mount `/etc` + `/root/.ssh` paths, Swarm `/run/secrets/`
read, image-layer secret hunt.

**Current:** Content accurate. Capability emit `host-equivalent` matches
dispatcher wording. Flag set (`--write` included), tool set (`curl`,
`docker`, `host`, `python3`). Docker is UNREACHABLE-IN-SESSION
(stateful-emulator-required — needs real dockerd listening).

**Stale claims:** none.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/elastic.md

Documents the `enum-elastic.sh` dispatcher: ES HTTP (9200), transport
(9300); unauth banner, `_cat/nodes`, `_cat/indices`, `_search?size=9999`
dump, credential-keyword search, `elastic:changeme` default,
CVE-2015-1427 Groovy sandbox escape, `_snapshot` exfil. Correctly notes
ES 8.0+ enables TLS+auth by default.

**Current:** Content accurate. Flag set, tool set (`curl`, `python3`),
CVE-2014-3120 reference all match shipped dispatcher. Elasticsearch
is UNREACHABLE-IN-SESSION (stateful-emulator-required).

**Stale claims:** none. One tiny nit: the KB lists CVE-2014-3120 but
the page body highlights CVE-2015-1427 — both are real ES RCE CVEs
(Groovy vs MVEL scripting), they just cover different versions. Not
stale, just non-overlapping doc vs KB — fine as is.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/etcd.md

Documents the `enum-etcd.sh` dispatcher: etcd client (2379), peer
(2380); unauth `/v2/keys?recursive=true`, `/version`, `/metrics` topology
leak, `etcdctl --insecure-skip-tls-verify` v3 `/registry/secrets` for
Kubernetes secrets.

**Current:** Content accurate. Flag set includes `--endpoints` (etcd-
specific), tool set (`curl`, `etcdctl`, `host`, `node`) matches. etcd is
UNREACHABLE-IN-SESSION (stateful-emulator-required).

**Stale claims:** none. Correctly notes v2 API disabled by default in
etcd 3.4+ — accurate for current k8s control planes.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/finger.md

Documents the `enum-finger.sh` dispatcher: finger (79/tcp); `finger @H`
for logged-in users, specific-account probe with the dispatcher's
hardcoded username list (`root`/`admin`/`test`/`user`/`guest`).

**Current:** Content accurate. Finger IS live-validated as of v0.36.14
(part of the 9 banner-fixture dispatchers that fired, now in the 20/81
live set). The banner fixture emits the exact `Login/Name/Tty` lines
that the dispatcher flags on. Flag set and tool set match.

**Stale claims:** none.

**Suggested edit:** none needed.

**Confidence:** high.

---

## wiki/flexnet.md

Documents the `enum-flexnet.sh` dispatcher: FLEXlm/FlexNet Publisher
`lmgrd` port range 27000-27009; `lmutil lmstat -a`, `lmdiag`, `lmhostid`,
vendor-daemon fingerprint (`MLM` MATLAB, `snpslmd` Synopsys).

**Current:** Content accurate. FlexNet is in the OT/industrial/
specialized UNREACHABLE bucket (`lmutil` requires a real licensed
install locally; no fixture available). Flag/tool set matches.

**Stale claims:** none.

**Suggested edit:** none needed.

**Confidence:** high.

---

## Tally

| Status | Count |
|---|---|
| Clean (no stale claims, content current for v0.36.14) | 17 |
| Needs-edit | 0 |
| Unsure | 0 |

**One cross-cutting stamp-staleness** affects all 17 (rev10 capability
block says v0.36.7 instead of v0.36.14), fixable in one command via
`python3 scripts/wiki-sync-capabilities.py`. The block itself carries a
**DO NOT HAND-EDIT** marker, so this reviewer deliberately did not
inline-edit.

## Edits applied

None. Every page in slice-00 is factually current for v0.36.14; the
systematic rev10 sync stamp is out of scope for per-page hand-editing
and should be refreshed by re-running the sync script as part of the
v0.36.15 release.

## Recommendation to the main agent

Add to the v0.36.15 commit list:

```
chore(repo): resync wiki capability blocks to v0.36.14+

Run scripts/wiki-sync-capabilities.py to refresh the
<!-- rev10:capabilities --> blocks across all 82 wiki pages so the
synced-from version stamp matches the current VERSION. The rev10
blocks are machine-generated and marked DO NOT HAND-EDIT; this
regenerates them in one pass and picks up any dispatcher flag/tool
drift since v0.36.7 (notably enum-backup.sh capability-vocab
additions already present on disk but worth a fresh sync).

Refs: CHANGELOG [Unreleased] / repo
```
