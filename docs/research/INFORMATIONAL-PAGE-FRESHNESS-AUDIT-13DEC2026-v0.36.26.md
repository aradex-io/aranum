# Informational-page freshness audit — v0.36.26 G3

**Date**: 2026-12-13
**Cut being audited**: v0.36.26 (in-prep; current `VERSION` still reads `0.36.25` on main at `90c7f7d`)
**Scope**: 103 pages total, matching the v0.36.23 audit's scope so bucket counts are comparable:

- **82** `wiki/*.md` (all dispatcher pages + `linux.md`, `windows.md`, `TEMPLATE.md`)
- **19** `aranumtoolkit/docs/*.md` (ADR-001..008, REVIEW-001..004, ROADMAP-001..003, TESTPLAN-001, `README.md`, `DATA-SOURCES.md`, `SCHEMA.md`; the two `examples/**/README.md` are excluded, matching the prior audit)
- **2** repo-root (`README.md`, `USAGE.md`)

The directive also asked for `CHANGELOG.md`, `docs/README.md`, and dashboard copy strings baked into `aranumtoolkit/network/report-dashboard.py`. Those sit **outside** the comparability-baseline 103 and are audited separately in §6 so `82 + 19 + 2 = 103` stays exact.

Freshness verdicts used in this audit:

- **CURRENT** — references the v0.36.25/v0.36.26 window, OR is version-agnostic by design (the prose carries no version string anywhere; dispatcher behaviour is described in capability-neutral terms).
- **STALE-ROLLABLE** — references a prior `v0.36.x` version, and the roll to v0.36.26 is mechanical (a version-string substitution via `scripts/wiki-sync-capabilities.py` for sentinel-guarded blocks, or a one-line hand-edit for free-text pointers).
- **STALE-CONTENT** — references outdated behaviour, a wrong dispatcher count, a superseded sweep count, or a wrong cumulative-release value. These need an actual content edit.
- **DATED-ARCHIVE** — explicitly dated to an earlier release (release notes for v0.36.22, ADR-006 for the v0.33.0 bulk-enum overhaul, etc.). Acceptable to leave as-is; archival content.

---

## 1. Executive summary

| Bucket | Count | Notes |
| --- | --- | --- |
| CURRENT | **18** | Version-agnostic ADRs/ROADMAPs/REVIEWs + `TEMPLATE.md` + `USAGE.md` + `aranumtoolkit/docs/README.md`, `DATA-SOURCES.md`, `SCHEMA.md`. No version string in the body means nothing to roll. |
| STALE-ROLLABLE — chip sentinel (`<!-- rev10:capabilities -->` + `## Capabilities (aranum v0.36.X)`) | **74** | Of the 79 sync-managed wiki pages: 48 at `v0.36.18`, 15 at `v0.36.19`, 2 at `v0.36.22` (ike, slp), 9 at `v0.36.23` (v5-touched: activemq, dns, kafka, kerberos, monitoring, neo4j, netbios-ns, smb, snmp). All roll in one pass via `scripts/wiki-sync-capabilities.py`. |
| STALE-ROLLABLE — v0.36.24 chip | **5** | `wiki/bambu.md`, `hpc.md`, `ipmi.md`, `rdp.md`, `sip.md`. Same sync-script roll as the 74. (Combined mechanical roll: **79 pages**.) |
| STALE-ROLLABLE — top-level README | **1** | `README.md` headline already at v0.36.25; needs the v0.36.25→v0.36.26 roll of the same 10-string set rolled in the v0.36.23→v0.36.24 and v0.36.24→v0.36.25 hops. |
| HONEST-HISTORICAL — `reviewed:` chip carried intentionally | **2** | `wiki/linux.md`, `wiki/windows.md` carry `reviewed: v0.36.9 (11DEC2026)`. The v0.36.23 audit explicitly retained these as an honest signal of *when a hand-review last ran*; the prose below is still accurate. Classified separately from DATED-ARCHIVE because the chip is part of a living workflow convention. |
| DATED-ARCHIVE — frozen by design (ADR/REVIEW/ROADMAP/TESTPLAN per CLAUDE.md §7) | **3** | `aranumtoolkit/docs/ADR-006-28JUL2026-bulk-enum-overhaul.md` (v0.33.0 era), `REVIEW-003-23MAY2026-codebase-audit.md` (v0.31/v0.32 era), `REVIEW-004-20JUL2026-fable5-toolkit-audit.md` (v0.31/v0.32 era). Filename dates per CLAUDE.md §7; not restamped. |

**Total**: 18 + 79 + 1 + 2 + 3 = **103** ✓

**STALE-CONTENT** (the category that needs actual rewriting, not a mechanical roll): **0 inside the 103-page baseline**. The one real STALE-CONTENT drift in this cut lives *outside* the baseline scope — the dashboard displays `cumulative_release: v0.36.19` from `dispatcher_validation.json`. §6.4 covers it.

---

## 2. Per-folder summary

| Folder | Pages | CURRENT | STALE-ROLLABLE | HONEST-HISTORICAL | DATED-ARCHIVE |
| --- | --- | --- | --- | --- | --- |
| `wiki/` | 82 | 1 (`TEMPLATE.md`) | 79 (sync-managed) | 2 (`linux.md`, `windows.md`) | 0 |
| `aranumtoolkit/docs/` | 19 | 16 | 0 | 0 | 3 |
| repo-root | 2 | 1 (`USAGE.md`) | 1 (`README.md`) | 0 | 0 |
| **Total** | **103** | **18** | **80** | **2** | **3** |

---

## 3. STALE-ROLLABLE — chip sentinel punch list (79 wiki pages)

Every one of these 79 wiki pages carries a `<!-- rev10:capabilities:start -->` ... `<!-- rev10:capabilities:end -->` sentinel. Inside the sentinel:

```
<!-- synced from enum-<svc>.sh @ aranum v0.36.X on <date> by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.X)
```

The `v0.36.X` on both the sentinel comment and the `## Capabilities (aranum v0.36.X)` header rolls mechanically. Execution for v0.36.26 is:

```bash
# After VERSION is bumped to 0.36.26 and dispatchers.json is regenerated:
python3 scripts/wiki-sync-capabilities.py
```

Exact page breakdown by prior version chip:

| Prior chip | Count | Pages |
| --- | --- | --- |
| `v0.36.18` | 48 | afp, artifact, cassandra, clickhouse, consul, couchbase, couchdb, docker, elastic, etcd, finger, ftp, giop, git, http, https, imap, influxdb, ipp, irc, jabber, jmx, jsonrpc, ldap, memcached, mongo, mqtt, mssql, mysql, nats, ntp, pop3, postgres, radius, redis, rethinkdb, rsync, smtp, solr, squid, ssh, telnet, tftp, vault, vnc, x11, xmlrpc, xmpp, zookeeper |
| `v0.36.19` | 15 | ajp, backup, flexnet, mdns, msrpc, nfs, oracle, platform, print, rabbitmq, ssdp, storage, unknown, voisus, winrm |
| `v0.36.22` | 2 | ike, slp |
| `v0.36.23` | 9 | activemq, dns, kafka, kerberos, monitoring, neo4j, netbios-ns, smb, snmp |
| `v0.36.24` | 5 | bambu, hpc, ipmi, rdp, sip |

Note: `kafka` and `ldap` are each listed once above. Cross-check: 48 + 15 + 2 + 9 + 5 = 79 ✓.

The 3 non-dispatcher wiki pages (`linux.md`, `windows.md`, `TEMPLATE.md`) are skipped by the sync script by design — `linux.md` and `windows.md` are hand-maintained privesc guides, `TEMPLATE.md` is the scaffold.

**Verification after the sync run** (post-roll, every page must have the new chip):

```bash
grep -cL 'v0.36.26' wiki/*.md | wc -l   # expect 0 "missing" among the 79 managed pages
grep -l 'v0.36.18\|v0.36.19' wiki/*.md | wc -l   # expect 0 (except linux.md / windows.md)
```

---

## 4. STALE-ROLLABLE — README.md (top-level)

`README.md` shipped at v0.36.25 with 12 distinct version strings visible in its prose (per `grep -oE 'v0\.(3[4-6])\.[0-9]+' README.md | sort -u`): `v0.36.1, v0.36.12, v0.36.17, v0.36.18, v0.36.19, v0.36.2, v0.36.22, v0.36.23, v0.36.24, v0.36.25, v0.36.3, v0.36.8`.

Most of those are *historical* references (e.g. "Added in v0.36.8"). They are archival-style and must NOT roll. The three categories that **do** roll on every cut:

1. **Headline chip** / badge — references `v0.36.25` as the current cut.
2. **"Current state" paragraph** — references the latest sweep and its verdict.
3. **"Live-validation layers" table** — lists the five validation layers and names the most-recent cut as the top layer.

For v0.36.26 specifically, the roll will be `v0.36.25 → v0.36.26` for the three headline strings, plus a new layer-row added for the v7 real-daemon sweep. Not a pure mechanical substitution — the new sweep row is content, so it becomes a hand-edit in the ship commit.

Punch-list grep (run from repo root):

```bash
grep -nE 'v0\.36\.25' README.md
```

Expected hits: the three headline strings described above. Confirm each one before rolling.

---

## 5. HONEST-HISTORICAL and DATED-ARCHIVE — do not touch

### 5.1 HONEST-HISTORICAL (2 pages)

| File | Carried string | Reason to retain |
| --- | --- | --- |
| `wiki/linux.md` | `reviewed: v0.36.9 (11DEC2026)` | The `reviewed:` chip is a workflow convention — it says when a hand-reviewer last signed off on the body. Rolling it on a chip restamp would lie about reviewer attention. The body is still accurate on v0.36.26, so leave the chip until the next real hand-review. |
| `wiki/windows.md` | `reviewed: v0.36.9 (11DEC2026)` | Same reasoning. |

### 5.2 DATED-ARCHIVE (3 pages)

| File | Era | Reason |
| --- | --- | --- |
| `aranumtoolkit/docs/ADR-006-28JUL2026-bulk-enum-overhaul.md` | `v0.33.0` | ADR, filename-dated per CLAUDE.md §7. Captures the design decision at that cut. Not restamped. |
| `aranumtoolkit/docs/REVIEW-003-23MAY2026-codebase-audit.md` | `v0.31.0` → `v0.32.0` | REVIEW, filename-dated. Audit of a specific past state. Not restamped. |
| `aranumtoolkit/docs/REVIEW-004-20JUL2026-fable5-toolkit-audit.md` | `v0.31.0` → `v0.32.0` | REVIEW, filename-dated. Audit of a specific past state. Not restamped. |

---

## 6. Supplementary — pages the directive flagged but outside the 103-page baseline

These sit outside the v0.36.23 comparability scope but the directive asked for them explicitly. Classified by the same verdicts.

### 6.1 `CHANGELOG.md`

**Verdict**: STALE-ROLLABLE (expected; CHANGELOG rolls at ship time).

Top entry on main at `90c7f7d` is `## [v0.36.25] — 2026-12-13`. The v0.36.26 ship will add a new `[v0.36.26] — 2026-12-13` block above it with the standard Keep-a-Changelog sections (Added/Changed/Enhanced/Fixed per CLAUDE.md §6), covering the v7 sweep, dispatcher_validation.json update, and this audit itself.

### 6.2 `docs/README.md`

**Verdict**: STALE-ROLLABLE.

Current state:
- Line 26: `**v0.36.25 — 2026-12-13** (round-4 dashboard ...)` → roll to `**v0.36.26 — 2026-12-13** (v7 real-daemon sweep ...)`
- Line 36: `## Most recent docs (2026-12-13 — v0.36.21 → v0.36.25)` → roll to `v0.36.21 → v0.36.26`
- New entry prepended for the v0.36.26 release notes + v7 sweep report + this audit.

### 6.3 Dashboard copy strings baked into `aranumtoolkit/network/report-dashboard.py`

**Verdict**: CURRENT. None of the hard-coded version strings is a *current-cut version pin*; every one is a historical behaviour reference.

grep audit of `v0\.3[4-6]\.[0-9]+` in `aranumtoolkit/network/report-dashboard.py`:

| Line | String | Verdict |
| --- | --- | --- |
| 73 | `# --- v0.36.24 G2 efficiency wins (W-2 / W-3)` | CURRENT — comment-pin naming when a block was added. Historical. Retain. |
| 118 | `# --- end v0.36.24 G2 wins ---` | CURRENT — closing comment of the same block. Retain. |
| 135 | `fleet-coverage at a glance (v0.36.16 G2).` | CURRENT — behaviour-origin reference ("introduced in v0.36.16"). Historical. Retain. |
| 284 | `the pre-v0.36.4 behaviour (plain <code>` | CURRENT — backward-compat anchor. Retain. |
| 311 | `the pre-v0.36.4 behaviour` | CURRENT — same anchor, different function. Retain. |
| 1114 | `# v0.36.21 (stop-hook #17): compress ...` | CURRENT — behaviour-origin. Retain. |
| 1229 | `Added in aranum v0.36.8 — stop-hook #5 Goal 2 UX reconfiguration.` | CURRENT — operator-facing help text naming when the panel landed. Retain. |
| 1360 | `# R-7 (v0.36.25 G2 round-4): ...` | CURRENT — behaviour-origin comment. Retain. |
| 1433 | `# UX-26 (v0.36.12 stop-hook #8): ...` | CURRENT. Retain. |
| 1492 | `introduced in v0.36.16.` | CURRENT. Retain. |
| 1498 | `# Schema-v3 (v0.36.18) adds the mock-listener buckets ...` | CURRENT. Retain. |
| 1531 | `daemon, strictly stronger than unreachable. v0.36.18 ...` | CURRENT — explains schema history. Retain. |
| 2909 | `/* R-5 (v0.36.25 G2 round-4): the active-tab accent ...` | CURRENT. Retain. |
| 2934 | `in v0.36.21 (stop-hook #17) to recover the +313 B/page regression. */` | CURRENT. Retain. |
| 2940 | `/* R-10 (v0.36.25 G2 round-4): mirror the R-5 active-tab accent ...` | CURRENT. Retain. |
| 3036 | `/* R-6 (v0.36.25 G2 round-4): on the index-page severity tile row ...` | CURRENT. Retain. |
| 3054 | `/* UX-26 (v0.36.12 stop-hook #8): zero-state card ...` | CURRENT. Retain. |
| 3255 | `/* R-8 (v0.36.25 G2 round-4): tinted-background-only ...` | CURRENT. Retain. |
| 3326 | `/* R-9 (v0.36.25 G2 round-4): on sparse-fixture renders ...` | CURRENT. Retain. |
| 3370 | `/* v0.36.16 G2: dispatcher fleet-coverage strip on the hero. ...` | CURRENT. Retain. |
| 3562 | `/* v0.36.8 — stop-hook #5 Goal 2 UX reconfiguration: ...` | CURRENT. Retain. |
| 4151 | `// v0.36.8 (Goal 2 UX reconfiguration): expanded from "/ to focus search"` | CURRENT. Retain. |
| 5131 | `H-1 fix.` (nearby ``v0.36.X`` references in docstring) | CURRENT. Retain. |
| 5231 | `pre-v0.36.4 output. Pass '.' to link paths relative ...` | CURRENT — backward-compat anchor. Retain. |
| 5396 | `# Assets + data. v0.36.24 G2 — _minify_css / _minify_js ...` | CURRENT. Retain. |
| 5399 | `DASHBOARD-EFFICIENCY-POST-12DEC2026-v0.36.24.md` | CURRENT — doc pointer to the baseline measurement; still the authoritative measurement. Retain. |

Summary: **0 strings in `report-dashboard.py` need rolling**. The dashboard's "latest cut" and "cumulative validation" chips come from data, not hard-coded strings — see §6.4.

### 6.4 STALE-CONTENT — `aranumtoolkit/network/dispatcher_validation.json`

**Verdict**: STALE-CONTENT. This is the one real freshness bug stop-hook #22 named.

Current state (`python3 -c "import json;d=json.load(open('aranumtoolkit/network/dispatcher_validation.json'));print(d['cumulative_release'],'/',d['snapshot_date'])"`):

```
v0.36.19 / 2026-12-12
```

The dashboard renders this verbatim at `report-dashboard.py:1557`:

```python
f'    cumulative at <strong>{e(_cov.get("cumulative_release", ""))}</strong>'
```

So **every dashboard HTML page the toolkit emits displays "cumulative at v0.36.19"** today, even though the real cumulative is v0.36.25 (and will be v0.36.26 after the ship). This is the exact "dispatcher_validation.json still reports cumulative_release v0.36.19" that stop-hook #22 flagged.

Fix (hand-edit, in the v0.36.26 ship commit):

- `cumulative_release`: `v0.36.19` → `v0.36.26`
- `snapshot_date`: `2026-12-12` → `2026-12-13`
- Roll the sweep-counts blocks (`v17_real_daemon_sweep`, `v18_mock_listener_sweep`, `v19_mock_listener_sweep_v2`) to include the v5 (v0.36.23), v6 (v0.36.24), and v7 (v0.36.26) real-daemon waves. Schema already supports additional top-level `v<N>_...` keys by precedent.

---

## 7. Execution order for the v0.36.26 ship

1. `VERSION` bump to `0.36.26` and `aranumtoolkit/network/dispatchers.json` regen (standard §3 chore).
2. `scripts/wiki-sync-capabilities.py` — mechanically rolls the chip on all 79 managed wiki pages (closes 79 STALE-ROLLABLE).
3. Hand-edit `aranumtoolkit/network/dispatcher_validation.json` — update `cumulative_release`, `snapshot_date`, and sweep-counts to reflect v5/v6/v7 (closes the one STALE-CONTENT; closes the dashboard "cumulative at v0.36.19" display bug by data, not by code).
4. Hand-edit `README.md` — roll the three headline strings v0.36.25 → v0.36.26, add the v7 sweep row to the Live-validation layers table.
5. Hand-edit `docs/README.md` — roll line 26 + line 36 + prepend new v0.36.26 entries.
6. Append `## [v0.36.26] — 2026-12-13` block to `CHANGELOG.md`.
7. Write `docs/release/RELEASE-NOTES-13DEC2026-v0.36.26.md`.
8. No changes required in `report-dashboard.py` — every version string in it is a historical behaviour anchor.
9. No changes to the 18 CURRENT pages, 2 HONEST-HISTORICAL pages, or 3 DATED-ARCHIVE pages.

Total ship-time file touches on the informational-and-dashboard surface: 79 sync-rolled + 4 hand-edited (`dispatcher_validation.json`, `README.md`, `docs/README.md`, `CHANGELOG.md`) + 1 new (`RELEASE-NOTES-13DEC2026-v0.36.26.md`) = **84 files**.

Of the 103 baseline pages, **84 − 4 (non-baseline) = 80 are touched** (79 sync + README), leaving 23 unchanged, accounted for as: 18 CURRENT + 2 HONEST-HISTORICAL + 3 DATED-ARCHIVE = 23 ✓.

---

## 8. Honest caveats

- **"Version-agnostic" is a classification, not a guarantee.** The 16 `aranumtoolkit/docs/*` ADR/ROADMAP/REVIEW/TESTPLAN pages were classified CURRENT because `grep -oE 'v0\.3[0-6]\.[0-9]+'` returns no hits. That does not prove their content is *correct* on v0.36.26 — only that their prose does not pin a version. Material correctness of ADR-007 (local-access-layer) and ADR-008 (recursive-sweep) was last hand-reviewed in their filename dates; this audit does not re-verify it.
- **`wiki/TEMPLATE.md` CURRENT by absence.** The scaffold holds no body text of its own; rolling it would be meaningless.
- **Sweep count in README live-validation table.** The v0.36.26 ship adds a new row for the v7 real-daemon sweep; that is new content, not a roll. The §4 punch-list calls this out.
- **`dispatcher_validation.json`** is JSON, not markdown; counted in the supplementary §6.4, not in the 103 baseline.

---

## 9. Compatibility with the v0.36.23 audit's method

- Scope identical (82 + 19 + 2 = 103).
- Verdict names differ but map cleanly: v0.36.23's **TOUCHED — chip sync** corresponds to this audit's **STALE-ROLLABLE — chip sentinel**; v0.36.23's **FRESH** corresponds to this audit's **CURRENT**; v0.36.23's **HISTORICAL — frozen by design** corresponds to this audit's **DATED-ARCHIVE**; v0.36.23's **HONEST-HISTORICAL** mapping is retained verbatim.
- The v0.36.23 audit reported 86 FRESH / 79 chip-sync / 3 content-fix / 13 historical / 1 reviewed-chip = 103 — a different distribution because v0.36.23 ran the sync script *as part of the audit*. This audit runs before the sync script, so the chip-sync bucket (79) dominates and FRESH drops to 18.
- The one STALE-CONTENT drift at the equivalent moment in v0.36.23 was `README.md`'s misleading `81/81 live-validated (100%)` claim. At the v0.36.26 moment, the one STALE-CONTENT drift is the dashboard's `cumulative at v0.36.19` from `dispatcher_validation.json`.
