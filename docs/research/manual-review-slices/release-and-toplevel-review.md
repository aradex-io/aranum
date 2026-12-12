# Release-notes + top-level manual review (v0.36.15 prep)

Reviewer slice: README, CHANGELOG, dashboard English-prose copy, all 14
`RELEASE-NOTES-*.md`. Grading baseline = v0.36.14 reality: 20/81
live-validated, 81-dispatcher catalogue, UX-26 zero-state card, `defer`
on both scripts, Export-button clip fix, four shipped commits
`ffdf7cc` / `e450fd2` / `7b29cb5` / `f60c3a6`.

Convention: `CHANGELOG.md` + every file under `docs/release/` is a
DATED SNAPSHOT; counts inside them are frozen past-tense fact. Only
genuinely factually wrong claims get flagged (an already-fixed
`enum-chef.sh` note in v0.36.5 was closed in v0.36.14 and is not
re-flagged here).

---

## /srv/share/dev/aranum/README.md

Hero + feature reference for the toolkit. The top-of-file dispatcher
count line and the "Dispatcher catalogue & validation surfaces" section
are the two version-sensitive claims.

- **Current:** 81-dispatcher count matches; three-audit block (multi-
  source, semantic, banner) is correct in substance; UX-26 zero-state
  card attribution to v0.36.12 is correct; Export dropdown / global
  search / AUTH chip version attributions all correct.
- **Stale claims:**
  - L433 (banner-fixture bullet): "validates `ftp`, `telnet`, `pop3`,
    `imap`, `memcached` against live sockets (all five emit `[+]`/`[i]`
    findings)" — v0.36.14 extended the sweep to **9 protocols** (added
    finger, nats, vnc, irc) and the live set is **20 of 81**, not five.
  - L427 section heading `(v0.36.13)` — technically the section was
    *introduced* in v0.36.13 and the catalogue has not changed since,
    so this is a soft lag rather than a factual error.
  - L96-100 dispatcher-count line reads "as of v0.36.11". Count is
    unchanged, so lagging but not wrong.
- **Suggested edit:**
  - L433: replace the bullet with:
    ```
    - **Banner-fixture sweep** — `scripts/banner-fixture-sweep.py` stands up
      minimal banner listeners on 127.0.0.1 and drives 9 dispatchers (`ftp`,
      `telnet`, `pop3`, `imap`, `memcached`, `finger`, `nats`, `vnc`, `irc`)
      against live sockets. Combined with the pre-existing live-validated
      dispatchers (deduped `vnc`), the live set is 20 of 81 real dispatchers
      as of v0.36.14. Report:
      `docs/research/BANNER-FIXTURE-SWEEP-11DEC2026.md`; classification of
      the remaining 61 in `docs/research/UNVALIDATED-CLASSIFICATION-11DEC2026.md`.
    ```
  - Optional L427: bump "(v0.36.13)" → "(v0.36.14)" if any content in
    the section is refreshed. Not load-bearing by itself.
- **Confidence:** high (banner-sweep edit). Fix applied in this pass.

## /srv/share/dev/aranum/CHANGELOG.md

Keep-a-Changelog-shaped history. `[Unreleased]` empty, `[v0.36.14]`
block at top.

- **Current:** `[v0.36.14]` Added/Enhanced/Fixed/Refactored sections
  accurately describe the four shipped commits — multi-banner-server
  extension (9 ports + stateful IRC), banner-fixture-sweep expansion,
  Playwright perf script, page-walkthrough audit, iconbtn min-width fix,
  v0.36.5 enum-chef footnote correction, sweep script's Rebuttal text
  corrected to 20/81 after vnc dedup. All earlier blocks are dated
  snapshots.
- **Stale claims:** none. The earlier historical mentions flagged by
  the v0.36.13 narrative audit (`enum-backup-engine.sh` renamed, and
  `enum-ot-untouched.sh` intentionally absent per ADR-005) remain
  correctly historical.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/aranumtoolkit/network/report-dashboard.py (English-prose copy only)

UI strings inside the generator template: topnav/button aria-labels,
footer legend line, zero-state cards, help dialog, search placeholder.

- **Current:** Footer legend (L1035) accurately names the 81-dispatcher
  catalogue, the five validation surfaces, and the semantic capability
  check. Zero-state cards (L1215/L1230) use the exact titles cited in
  the v0.36.12 release notes and the README ("Clean run — no findings"
  / "No run data captured"). Help dialog, search placeholder, Export
  button text (`⬇ Export`), theme-toggle (`◐`), help (`?`) all match
  the keyboard-shortcut documentation in the README. The Export button
  itself now renders without clipping after the v0.36.14 `.iconbtn`
  fix.
- **Stale claims:** none. The template does not quote dispatcher
  counts, so it does not drift when the catalogue grows.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-14SEP2026-v0.34.0.md

v0.34.0 quality-review close-out from 14SEP2026. Historical snapshot.

- **Current:** Describes R1/R2/R3 triad, pytest 416/5/100, unittest
  364/5, smoke 380/0/1 — all frozen past-tense for v0.34.0.
- **Stale claims:** none.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.1.md

Smart-fuzz introspection + severity-page KB roll-up + two rev3
fingerprint fallbacks. Dated 11DEC2026 snapshot.

- **Current:** Commit list (`5b77270`, `09d3644`, `3a60a3c`, `4241281`,
  `61548c5`), 42 dashboard tests, 11 smart-fuzz tests — all frozen.
- **Stale claims:** none.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.2.md

Dashboard H-2 + H-5 + M-13 + rev4/rev5 live-sweep reports. Snapshot.

- **Current:** 46 passing dashboard tests at release time; rev4 tally
  (8 LIVE-CONTAINER / 7 probed-no-hit / etc.); rev5 tally (11 /2 /4 /3).
  All historical.
- **Stale claims:** none.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.3.md

GIOP/MQTT stdlib probes, SNMP/FTP info-lines, H-3 Export + L-20/L-22.
Snapshot.

- **Current:** Audit status 19/24 at release; rev5 gap-close listed.
  Historical.
- **Stale claims:** none.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.4.md

Rev6 four-dispatcher re-validation + M-14 evidence-path linking.
Snapshot.

- **Current:** Audit status 20/24; 889 pytests at release. Historical.
- **Stale claims:** none.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.5.md

Rev7 (cassandra/rabbitmq/zookeeper/nats), M-18 print stylesheet,
PLAN-004 naming cleanup. Snapshot.

- **Current:** Live-validated count (24/37 at that release), 893
  pytests, audit 21/24 all frozen. The `enum-chef.sh` historical
  correction footnote (added in v0.36.14) is in place; dated artifact
  stays accurate.
- **Stale claims:** none post-v0.36.14 fix.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.6.md

Audit closed 24/24, rev8 70-pair sweep (8 new LIVE-CONTAINER, 32/81
cumulative), per-page wiki evidence review. Snapshot.

- **Current:** Historical counts frozen at that release.
- **Stale claims:** none.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.7.md

Rev9 reframe: 22 LIVE-CONTAINER + 28 LIVE-RESPONDER + 13 LIVE-NETWORK +
18 STRUCTURAL = 81. Snapshot. (Note: rev9's 28 LIVE-RESPONDER rows were
later retracted in v0.36.8 release notes — that retraction is
documented, which is the correct way to handle a reversed historical
claim.)

- **Current:** Historical. Rev9's optimism is correctly superseded by
  v0.36.8's retraction, not silently rewritten.
- **Stale claims:** none. The retraction chain is intact.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.8.md

Rev10 real-service sweep + rev9 retraction; PLAN-006 Feature A step 1 +
Feature B. Snapshot.

- **Current:** 914 pytests at that release; rev9 retraction stated
  explicitly. Historical.
- **Stale claims:** none.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.9.md

build-81-matrix + doc-freshness-audit — 27/23/31 tally for that run,
105/105 FRESH. Snapshot.

- **Current:** Historical.
- **Stale claims:** none.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.10.md

Live-crosscheck 11-row sample + capability-crosscheck; netbios-ns
promoted to LIVE-CONTAINER via `LIVE_CROSSCHECK_HITS`. Snapshot.

- **Current:** Historical. The override later carried a dual-
  observation corroboration requirement in v0.36.11 — the chain is
  intact.
- **Stale claims:** none.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.11.md

Full 81-dispatcher in-session run (7/2/3/5/64/0), all-page content
check 112/112, dual-observation netbios-ns. Snapshot.

- **Current:** Historical. The 64 CLEAN-NOOP rows later drove
  stop-hooks #8–#10 and were partially closed in v0.36.13 (5 banner
  rows) and v0.36.14 (4 more → 20/81).
- **Stale claims:** none.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.12.md

Multi-source validation (37/44/0), UX-26 zero-state card, semantic
capability check (46/35/0/0/0). Snapshot.

- **Current:** Historical. The UX-26 copy strings quoted here match the
  live generator template (verified at `report-dashboard.py:1215` and
  `:1230`).
- **Stale claims:** none.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.13.md

5-dispatcher banner sweep → 17/81; byte-level `defer` efficiency
measurement; narrative content audit (80/81/58). Snapshot.

- **Current:** Historical. v0.36.14 later lifted the banner count to
  20/81 (adding finger/nats/vnc/irc) and corrected the vnc double-count
  (v0.36.13 cited 21/81 which was dedup-wrong — the correction is in
  v0.36.14's CHANGELOG, honest-history-style).
- **Stale claims:** none post-correction.
- **Suggested edit:** none needed.
- **Confidence:** high.

## /srv/share/dev/aranum/docs/release/RELEASE-NOTES-11DEC2026-v0.36.14.md

Current release: 20/81 banner+container union + 61-row UNREACHABLE
classification; Playwright warm-up + 5-run median FCP/DCL deltas;
Export-button clip fix; 99-page walkthrough.

- **Current:** All four shipped commits map correctly to the Added /
  Enhanced / Fixed / Refactored sections. Classification bucket counts
  (20 + 6 + 8 + 10 + 25 + 2 + 10 = 81) sum exactly. The 20/81 figure
  and the vnc-dedup correction over v0.36.13's 21/81 are stated
  honestly.
- **Stale claims:** none.
- **Suggested edit:** none needed.
- **Confidence:** high.

---

## Tally

- **clean:** 14 pages (14/14 release-notes files + CHANGELOG +
  `report-dashboard.py` prose copy = 16 of 17 surfaces).
- **needs-edit:** 1 page (README.md — banner-fixture bullet is
  pre-v0.36.14; applied in this pass).
- **unsure:** 0.

## Edits applied

- `/srv/share/dev/aranum/README.md` line ~433 — banner-fixture bullet
  updated from "validates `ftp`, `telnet`, `pop3`, `imap`, `memcached`
  … (all five emit `[+]`/`[i]`)" to the 9-dispatcher/20-of-81 form
  with cross-reference to `UNVALIDATED-CLASSIFICATION-11DEC2026.md`.
  High-confidence factual correction. No tests, scripts, or git state
  touched.

Remaining soft-lag suggestions (README section heading "(v0.36.13)",
dispatcher-count line "as of v0.36.11") are left for the v0.36.15 ship
commit since the catalogue count itself is still 81 and neither phrase
is factually wrong today.
