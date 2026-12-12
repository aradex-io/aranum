# wiki-slice-02 — manual review for aranum v0.36.15

Reviewed: 17 pages (ldap→platform) against the v0.36.14 state (81-dispatcher
catalogue, 20/81 live-validated, banner fixture, defer, UX-26 zero-state card,
Export button fix, OT dispatchers under `standalones/ot/`).

Reviewer: human-grade read, page in full, no regex script.

## wiki/ldap.md

One-sentence summary: LDAP / AD anon-bind recon, cred hunts, ASREPRoast / Kerberoast
LDAP filters, Certipy ESC1–11 and unconstrained-delegation queries.

**Current:** accurate. Technique set (anon bind, `description`-field hunt,
`userPassword`, ASREPRoast, Kerberoast, Certipy, unconstrained delegation,
nxc/BloodHound) is correctly scoped. Sources list stays valid. Classifies as
Auth-walled in the 7-bucket v0.36.14 classification — matches.

**Stale claims:** Capabilities block stamped "v0.36.7"; v0.36.14 is the current
tag. Content is identical to what the dispatcher exposes, but the version tag
is stale by 7 patches. This affects every page in this slice.

**Suggested edit:** none needed (capabilities block is auto-synced, marked
`DO NOT HAND-EDIT`; fix is a `wiki-sync-capabilities.py` re-run).

**Confidence:** high

## wiki/linux.md

One-sentence summary: Linux local privesc quick-wins — SUID/GTFOBins, sudo
escapes, LD_PRELOAD, Baron Samedit, capabilities, PwnKit, DirtyPipe, Looney
Tunables, OverlayFS, docker/lxd, NFS no_root_squash.

**Current:** accurate. Every CVE row names a correct kernel/glibc band. The
standalones helper list matches `standalones/linux/*.sh` on disk (suid-gtfobins,
sudo-enum, capabilities-enum, cron-enum, writable-files, pwnkit-check,
looney-check, overlayfs-check, io-uring-check, linenum-fast, creds-hunt,
group-enum, container-detect, bulk-enum-linux). Linux is a non-network wiki
page so it does NOT appear in the 81-dispatcher catalogue; no bucket conflict.

**Stale claims:** `reviewed: v0.36.9 (11DEC2026)` front-matter is now 5 patches
behind — stamp only, no content drift.

**Suggested edit:** none needed (review-stamp bump is a chore for a doc-pass
PR, not a content fix).

**Confidence:** high

## wiki/mdns.md

One-sentence summary: 5353/udp mDNS / DNS-SD service-catalog + PTR→SRV→A
resolution, link-local plus unicast cross-subnet.

**Current:** accurate. Technique correctly caveated as link-local by design
with cross-subnet unicast being the non-default. `enum-mdns.sh` correctly
described as single unicast PTR, not amplification-gated. Matches
UDP-centric bucket in the v0.36.14 classification.

**Stale claims:** v0.36.7 capabilities stamp (slice-wide issue).

**Suggested edit:** none needed.

**Confidence:** high

## wiki/memcached.md

One-sentence summary: 11211 memcached stats/cachedump, libmemcached-tools
batch dump, cache-poisoning.

**Current:** accurate. Matches `enum-memcached.sh` and the banner fixture
emits a `VERSION`-style greeting on 11211 in the live sweep — correctly
placed in the LIVE-VALIDATED bucket (20/81) in v0.36.14.

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## wiki/mongo.md

One-sentence summary: Mongo 27017 anon-connect, cross-db password-field
sweep, NoSQLi auth bypass via `$ne`/`$regex`, `noauth` config bypass.

**Current:** accurate. Classifies as Stateful-emulator-required in the
7-bucket (wire protocol — `isMaster` would be needed). Technique set
tracks current best practice.

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## wiki/monitoring.md

One-sentence summary: Zabbix agent/server, Nagios NRPE, Splunk management
API — version fingerprints and read-side metric pulls.

**Current:** accurate. Zabbix `EnableRemoteCommands`, NRPE
`dont_blame_nrpe`/arg injection, Splunk 8089 defaults all still correct.
Correctly mapped to Stateful-emulator-required bucket (needs a full Zabbix
agent reply loop with the expected server allowlist — a banner isn't enough).

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## wiki/mqtt.md

One-sentence summary: MQTT 1883/8883 anon CONNECT, `#`/`$SYS/#` sniff,
publish injection, TLS variant, cred spray.

**Current:** accurate and well-dated. v0.36.3 `_mqtt_probe.py` migration
reference is a correct historic note. Dispatcher is in the LIVE-VALIDATED
bucket (mqtt fires live via the pre-existing fixture, not the banner fixture).

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## wiki/msrpc.md

One-sentence summary: 135/593 MSRPC endpoint mapper — rpcdump, PetitPotam /
PrinterBug / DFSCoerce coercion, null-session recon via rpcclient.

**Current:** accurate. Correct Auth-walled bucket (rpcclient null-session
and full rpcdump need an SMB/RPC stack, not a banner).

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## wiki/mssql.md

One-sentence summary: MSSQL 1433 — sa/default auth, `xp_cmdshell` enable,
OLE Automation, `xp_dirtree` UNC NTLM capture, IMPERSONATE escalation,
linked servers, `BULK INSERT` file read.

**Current:** accurate. Technique set is well-ordered (auth → cmd → NTLM capture
→ impersonate → lateral → file read). Correct Stateful-emulator-required
bucket (needs TDS handshake, not just a banner).

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## wiki/mysql.md

One-sentence summary: MySQL / MariaDB 3306 — blank-root, hash dump, FILE
privilege, INTO OUTFILE webshell, SSL bypass, UDF RCE via DUMPFILE.

**Current:** accurate. `authentication_string` vs `Password` version
split is correctly called out. UDF path correctly flagged as
heavily-restricted on modern hardened installs. Stateful-emulator-required
bucket.

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## wiki/nats.md

One-sentence summary: NATS 4222 INFO banner (`auth_required`), 8222 `/varz`
config leak, `>` wildcard sniff, publish injection, 6222 cluster route.

**Current:** accurate. v0.36.14 adds NATS to the banner fixture at port 4223
with an `INFO {...}` emit; the wiki's claim that the INFO banner is the
first line on connect is correct and backed by the new fixture. Correctly
placed in the LIVE-VALIDATED bucket (fires LIVE-CLEAN against the fixture;
LIVE-FINDING requires reaching the 8222 monitoring port).

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## wiki/neo4j.md

One-sentence summary: Neo4j 7474/7687 — default `neo4j:neo4j`, user
enumeration, APOC `apoc.load.json` local file read / SSRF.

**Current:** accurate. Correct Auth-walled bucket (Bolt handshake + default
cred probe gated on `ENUM_NEO4J_DEFAULT_CRED=1`). Neo4j 4.x forced-password-
change note stays valid.

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## wiki/netbios-ns.md

One-sentence summary: UDP 137 NBNS name-table dump via nmblookup/nbtscan;
rogue-host workgroup sweep.

**Current:** accurate. Correct UDP-centric bucket. Responder/LLMNR
poisoning is correctly left out-of-scope.

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## wiki/nfs.md

One-sentence summary: NFS 111/2049 — showmount enumeration, `no_root_squash`
SUID-root path, UID spoofing, world-readable exports, v3 bypass.

**Current:** accurate. Capability-vocab block (Try / setuid-root /
uid-preserving) matches what `enum-nfs.sh` emits. Correct Stateful-
emulator-required bucket.

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## wiki/ntp.md

One-sentence summary: 123/udp NTP mode-6 `readvar` version leak + mode-7
`monlist` amplification precondition (CVE-2013-5211).

**Current:** accurate. Correctly flagged ENUM_RUN_NTP=1 gate on amplification
probe — matches Gated-by-design bucket in v0.36.14.

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## wiki/oracle.md

One-sentence summary: Oracle 1521 — SID enumeration, default creds, hash
dump, DBMS_SCHEDULER / Java / UTL_FILE / UTL_HTTP RCE paths, ODAT automation.

**Current:** accurate and realistic (page explicitly notes thinner coverage
is intentional — Oracle quick wins gate on SID + creds). Correct
Stateful-emulator-required bucket (TNS handshake + listener probe).

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## wiki/platform.md

One-sentence summary: Nomad 4646 / Portainer 9000-9443 / Rancher 443 /
Argo CD 8080-443 — read-side version + inventory; unauth-job / uninitialized-
admin / default-cred RCE surfaces referenced as out-of-scope ✏️.

**Current:** accurate. aranum-provisioner / Chef path folded into
`enum-platform.sh` is correctly reflected (matches the v0.36.5 release-notes
footnote that `enum-chef.sh` never shipped). Correct Stateful-emulator-
required bucket.

**Stale claims:** v0.36.7 capabilities stamp.

**Suggested edit:** none needed.

**Confidence:** high

## Tally

- 17/17 pages CURRENT against v0.36.14 content state.
- 17/17 pages carry the slice-wide v0.36.7 capabilities-block stamp — stale
  tag only, not stale content (tags re-generate from `enum-X.sh` on the next
  `scripts/wiki-sync-capabilities.py` run).
- 1 review-stamp bump pending (linux.md `reviewed: v0.36.9` → v0.36.14 or
  v0.36.15).
- 0 content inaccuracies.
- 0 broken dispatcher references (every `enum-X.sh` named in these pages
  exists under `aranumtoolkit/network/` or `standalones/*/`).

## Edits applied

None. The v0.36.7 stamp issue is a mechanical wiki-sync re-run (the block is
explicitly `DO NOT HAND-EDIT`), and the linux.md review stamp is a chore-doc
bump better carried in the v0.36.15 chore commit than handwritten here.

Scope-adjacent observation (not in-scope for this fork): a v0.36.15 commit
that runs `python3 scripts/wiki-sync-capabilities.py` across the 79 synced
wiki pages would refresh all capabilities blocks to v0.36.14/v0.36.15 in
one pass and close the slice-wide stamp lag identified above.
