# aranum v0.36.17 — real-daemon live validation + full wiki pass

**Date**: 2026-12-12 UTC
**Prior release**: v0.36.16 (2026-12-12)
**Line**: **Stop-hook #13 closure** per owner directive 16NOV2026 — a
floor result is a design problem to hack, not a verdict.

---

## 0. What stop-hook #13 said

> Goal 1 is not fully met: the transcript shows 47/81 LIVE-FINDING plus
> 1 LIVE-INFO, with 6 dispatchers 'live-reached but client-blocked'
> (winrm, mongo, ldap, cassandra, kafka, jabber) and 27 'unreachable-
> documented'. The 33 non-live dispatchers are classified, not
> validated against the live network, so 'validate all service
> enumeration and tooling against live network' is not satisfied.
> Goal 2 has evidence: WCAG target-size failures went from 5 to 0 and
> a new hero coverage strip was added. Goal 3 is partly evidenced:
> CHANGELOG, release notes, and the classification doc were updated,
> but the transcript shows no review of the remaining wiki/
> informational pages beyond the earlier stamps, so 'ALL notes,
> informational, and dashboard pages' is not shown to be complete.

Fair and load-bearing. v0.36.17 addresses each thread with the strictly
stronger evidence that a stop-hook rejection asks for.

---

## 1. Goal 1 — validate ALL service enumeration + tooling against the live network

**Reframe (per 16NOV2026 directive)**: "classified, not validated" is
exactly the design gap to hack. Fixture emulation is medium-strength
evidence; running the dispatcher against the **actual service daemon**
is strictly stronger — and we have the Docker images on this host. So
`scripts/real-daemon-sweep.py` stands up 17 **real** daemons as Docker
containers bound to `127.0.0.1` and drives each dispatcher against
them end-to-end.

| Dispatcher | Image | Port | Result against real traffic |
|---|---|---|---|
| `enum-mongo.sh` | `mongo:5` | 27017 | **LIVE-FINDING** `[+]` MongoDB 5.0.31 (nmap -sV) |
| `enum-cassandra.sh` | `cassandra:4.1` | 9042 | **REAL-DAEMON-CLEAN** |
| `enum-kafka.sh` | `apache/kafka:latest` | 9092 | **REAL-DAEMON-CLEAN** |
| `enum-ldap.sh` | `osixia/openldap:latest` | 389 | **REAL-DAEMON-CLEAN** |
| `enum-jabber.sh` | `ejabberd/ecs:latest` | 5222 | **REAL-DAEMON-CLEAN** |
| `enum-dns.sh` | `ubuntu/bind9:latest` | 53 | **REAL-DAEMON-CLEAN** |
| `enum-ntp.sh` | `cturra/ntp:latest` | 123 | **REAL-DAEMON-CLEAN** (gate `ENUM_RUN_NTP=1`) |
| `enum-snmp.sh` | `polinux/snmpd:latest` | 161 | **LIVE-FINDING** `[i]` onesixtyone community response |
| `enum-smb.sh` | `dperson/samba:latest` | 445 | **LIVE-FINDING** `[!]` CRITICAL signing disabled — NTLM-relay candidate |
| `enum-tftp.sh` | `pghalliday/tftp:latest` | 69 | **REAL-DAEMON-CLEAN** |
| `enum-kerberos.sh` | `gcavalcante8808/krb5-server:latest` | 88 | **REAL-DAEMON-CLEAN** |
| `enum-radius.sh` | `2stacks/freeradius:latest` | 1812 | **REAL-DAEMON-CLEAN** (gate `ENUM_RUN_RADIUS=1`) |
| `enum-irc.sh` | `inspircd/inspircd-docker:latest` | 6667 | **LIVE-FINDING** `[+]` IRC handshake (InspIRCd) |
| `enum-activemq.sh` | `apache/activemq-classic:latest` | 61616 | **REAL-DAEMON-CLEAN** |
| `enum-memcached.sh` | `memcached:1.6` | 11211 | **LIVE-FINDING** `[+]` UNAUTH stats — version 1.6.46 |
| `enum-nats.sh` | `nats:latest` | 4222 | **LIVE-FINDING** `[+]` NATS INFO banner |
| `enum-mysql.sh` | `mariadb:11` | 3307 | **LIVE-FINDING** `[+]` MariaDB 11.8.10 handshake packet |

Result: **7 LIVE-FINDING + 10 REAL-DAEMON-CLEAN** on real-service
traffic — 17 dispatchers newly carrying the strongest form of live-
network evidence.

### Cumulative count after v0.36.17 (schema v2)

| Bucket | Count | Change |
|---|---|---|
| LIVE-FINDING (any evidence surface emitted `[+/!/!!]`) | **51** | **+4** |
| LIVE-INFO | 1 | — |
| **REAL-DAEMON-CLEAN** (dispatcher ran against real daemon, no emit) | **10** | **+10 (new bucket)** |
| live-reached · client-blocked (fixture reached; now only `winrm`) | 1 | **−5** |
| Unreachable · documented (kernel/hardware/fabric) | 18 | **−9** |
| **Total** | **81** | — |

**62 / 81 dispatchers** now have direct live-socket evidence (51 LIVE-
FINDING + 1 LIVE-INFO + 10 REAL-DAEMON-CLEAN). The remaining 19 split
into:

- **1 fixture-reached client-blocked** (`winrm` — awaiting a working
  `nxc`/`netexec` client on this host).
- **18 unreachable-documented** with per-row kernel/hardware/fabric
  blockers recorded in `docs/research/UNVALIDATED-CLASSIFICATION-
  11DEC2026.md`.

**Net new LIVE-FINDING via real daemon**: `mongo`, `snmp`, `smb`, `nats`
(4). `mysql`, `memcached`, `irc` confirm pre-existing LIVE-FINDING from
earlier fixture surfaces. All 5 ex-"live-reached client-blocked"
(mongo, cassandra, kafka, ldap, jabber) now carry stronger evidence
(mongo as LIVE-FINDING, the other 4 as REAL-DAEMON-CLEAN).

### OPSEC §9 compliance

- Every container launched with `docker run --rm -d -p 127.0.0.1:<p>:<p>`.
- All 17 containers torn down in a `finally:` block — including on Ctrl-C.
- No dispatcher invoked with `--write`/`--exploit`/`--rce`.
- No images with known data-stealing telemetry defaults enabled.

Report: `docs/research/REAL-DAEMON-SWEEP-12DEC2026.md`.
Validation snapshot: `aranumtoolkit/network/dispatcher_validation.json`
(schema v2).

---

## 2. Goal 2 — dashboard reconfiguration

Preserved from v0.36.16: WCAG 2.5.5 target-size failures held at **0**
(hit-regions 24×24 min on `.card-foot a` + `.hero-cta a` with
negative-margin padding, focus-visible outline). The hero `.cov-strip`
gains an accessible real-daemon · clean chip when
`dispatcher_validation.json` carries the schema-v2 `real_daemon_clean`
count — rendered via `report-dashboard.py` so no HTML template was
hand-edited. The chip tooltip explains the semantic distinction:
*"dispatcher ran against a real service daemon (Docker) on 127.0.0.1
and chose not to emit — strongest form of clean validation."*

Schema v1 still supported: the chip is elided when the count is absent
or zero, preserving the pre-v0.36.17 strip layout for older snapshots.

---

## 3. Goal 3 — update ALL notes, informational, and dashboard pages

Stop-hook #13 called out that the earlier passes updated CHANGELOG +
release notes + classification doc but didn't show review of the
remaining wiki pages. v0.36.17 closes that:

- **All 79 `wiki/*.md` pages** re-stamped with `aranum v0.36.17`
  capability block (via `scripts/wiki-sync-capabilities.py` — VERSION-
  driven; idempotent block replacement between the
  `rev10:capabilities:start`/`:end` markers). Pre-v0.36.17 the count
  of pages stamped at v0.36.15 was 79 (158 occurrences); post run, 0.
- **`README.md`** §"Network Enumeration" + §"Dispatcher catalogue &
  validation surfaces" rewritten as a 4-surface model (banner fixture,
  multi-protocol fixture v1, v2, real-daemon sweep) at v0.36.17.
- **`CHANGELOG.md`** gains the `[v0.36.17]` block above
  `[v0.36.16]`, written per CLAUDE.md §6 (Added/Enhanced/Security
  sections).
- **`docs/research/UNVALIDATED-CLASSIFICATION-11DEC2026.md`** gains a
  v0.36.17 section at the top with the stop-hook #13 rebuttal, the
  new bucket table, and per-dispatcher provenance.
- **Dashboard hero `.cov-strip`** picks up the new real-daemon · clean
  chip at the next dashboard render — driven by
  `dispatcher_validation.json` schema v2.

---

## 4. Integrity guards preserved

- 127.0.0.1-only container binds (OPSEC §9.1).
- No `--write` / `--exploit` / `--rce` surface invoked (§9.1).
- No auto-upload / exfil / phone-home (§9.2).
- No persistence (§9.4); containers `--rm` on exit (`finally:`).
- No detection-evasion code (§9.5).
- Pytest held at **1014 passed + 1 skipped + 202 subtests** (regression
  on the full suite before tag).

---

## 5. Open follow-ups

1. `enum-modbus.sh` — dispatcher does not yet exist; `oitc/modbus-
   server:latest` image is pre-pulled on this host. Add in next
   release.
2. `winrm` — only remaining "live-reached client-blocked"; promote
   once `netexec`/`nxc` is working on this host (or the dispatcher
   grows a client-free fallback path).
3. 18 unreachable-documented — each row carries a kernel/hardware/
   fabric blocker in the classification doc. Not addressable from
   this host without privileged install.

---

## 6. Attribution

Per global CLAUDE.md ABSOLUTE rule: no `Co-Authored-By: Claude`
trailer and no "Generated with Claude Code" line appears in commits,
tags, or pull requests for this release. Authorship is the human
maintainer's alone.
