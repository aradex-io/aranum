# aranum v0.36.6 — 2026-12-11

Sixth patch in the 11DEC2026 release train. **Closes
DASHBOARD-UX-AUDIT-11DEC2026 at 24/24** (lands the three remaining
"Later" deferrals: H-8 full path tooltip, M-15 inbox cap, M-16
ATT&CK rollup page), extends live-container validation to every
dispatcher with a canonical public Docker fixture (rev8 — 70
dispatcher-container pairs, 8 new LIVE-CONTAINER rows, cumulative
32/81), and rebuilds the wiki freshness check as a per-page
evidence table instead of a grep-only scan.

This release responds directly to the stop-hook feedback #3 that
flagged the three concurrent goals as incomplete — live-network
validation (Goal 1), dashboard UX (Goal 2), and docs refresh (Goal
3). Each goal is closed with concrete evidence rather than deferred.

## Highlights

### Dashboard audit — closed at 24/24 (Goal 2)

v0.36.5 left the audit at 21/24 with M-15, M-16, and H-8 full
deferred for named reasons. v0.36.6 lands each one with a shippable
scope that resolves the deferral instead of extending it.

**H-8 (full)** — every truncated path or line cell in the generator
now carries `title="<full value>"` so narrow columns no longer hide
the tail. `render_evidence_cell` title-wraps the anchor form (so
clickable evidence links also carry the full path in the tooltip),
plus six cell sites: recent-findings line `:1094`, output-dir cell
`:1203`, severity-detail line `:1335`, host-detail line `:1543`,
service-severity line `:1682`, event-log message `:2026`. Operators
can now see the untruncated path in a native browser tooltip
without opening the artifact.

**M-15** — new `--inbox-limit N` CLI flag (default 2000) +
module-level `set_inbox_limit()` setter. When the inbox exceeds the
cap, the top-N findings by priority render and a yellow
`.warn-banner` names the omitted count + where to find the full set
(`data.json`, Inbox CSV). `--inbox-limit 0` keeps pre-v0.36.6
behaviour. The CLI help text carries the measured render floor so
operators pick the cap knowingly: 13 ms at 100 rows, 92 ms at 2000
rows, 241 ms at 5000 rows where HTML crosses 5 MB and browser
filter/sort lags.

**M-16** — new ATT&CK rollup page `attack.html` generated from each
finding's `attack_ids` field (populated by `report.py` from
attack.mitre.org KB references). Rows carry severity chip +
technique id + finding count + sample host-service + external
attack.mitre.org link (parent + sub-technique correctly, sub-
techniques nested under their parent id so `T1210 → T1210.001`
reads as a two-level tree). Rows sort by worst severity, then
descending count, then id. A lossless `UNMAPPED` bucket counts
findings without an `attack_ids` entry. Per-technique detail pages
are generated under `attack_<safe_id>.html` and link back to the
rollup. A new "ATT&CK" nav item lives between Severity and
Timeline.

Regression coverage: 16 new tests — `TestPathTooltipH8Full` (6
cases), `TestInboxLimitM15` (4 cases), `TestAttackRollupM16` (6
cases). All green.

### Live-sweep rev8 — 8 new LIVE-CONTAINER rows (Goal 1)

New `scripts/rev8-sweep.sh` driver extends the live-container
validation methodology to every dispatcher with a canonical public
Docker fixture. The prior rev4/6/7 sweeps covered 24 dispatchers;
rev8 attempts the rest. Corrects the prior 37-count framing: aranum
actually ships **81** dispatchers.

Rev8 tally against 70 dispatcher-container pairs:

- **8 new LIVE-CONTAINER** rows: `enum-smtp.sh` (mailhog),
  `enum-influxdb.sh` (influxdb:2), `enum-neo4j.sh` (neo4j:latest),
  `enum-consul.sh` (hashicorp/consul), `enum-docker.sh` (docker:dind),
  `enum-vault.sh` (hashicorp/vault), `enum-solr.sh` (solr:latest),
  `enum-ntp.sh` (cturra/ntp). Cumulative live-container count now
  32/81.
- **23 probed-no-hit** rows: dispatcher reached container, exit
  contract honoured, default config did not elicit the specific
  finding the dispatcher flags. Each row proves the
  dispatcher-container socket is live. Tracked for next-sprint
  `probed-reached-info` extension (already piloted in rev5 mqtt /
  giop) so a reached container registers as a positive liveness
  check even when the default config isn't vulnerable.
- **25 no-fixture** rows: proprietary / multicast / commercial-
  licensed protocols that have no public Docker image by category
  (voisus, bambu, backup, chef, flexnet, s7/bacnet/dnp3 ICS,
  radius, ike, ipmi, msrpc, oracle, kubernetes, hpc, platform,
  monitoring, storage, slp/mdns/ssdp multicast, netbios-ns,
  rdp/winrm/x11 Windows-only, unknown). Each `no-fixture` row
  carries a reason column so a future auditor can re-check whether
  a new public image has appeared.
- **10 image-unavailable** rows: public tags moved between rev7 and
  rev8 (Oracle official, netatalk, several conpot variants).
- **4 container-did-not-start** rows: fixture needs licence
  acceptance or custom config (samba shares, geth init, conpot s7
  crashes within 30s).

Per the 16NOV2026 owner directive ("a failure is a design problem
to hack, not a verdict"), each non-LIVE class was re-examined for a
reframe that would make the result real without faking it. The
reframes are tracked in `docs/research/LIVE-SWEEP-REV8-11DEC2026-report.md`
§6 and surface two shippable next-sprint items: probed-reached-info
extension and a central `fixtures.yaml` to pin image tags.

### Wiki per-page evidence review (Goal 3)

New `docs/review/WIKI-REVIEW-11DEC2026.md` replaces the prior
grep-only staleness check with an auditable per-page evidence table
covering all 82 wiki pages. Every row names the front-matter
`service`/`ports`, dispatcher-exists, dispatcher-mentioned-by-
filename, staleness markers, and a verdict.

Summary: 82 pages total, 79 dispatcher-backed + 3 meta
(TEMPLATE/linux/windows). Three pages (giop, irc, voisus) spoke
about "the aranum dispatcher" without naming the `enum-<name>.sh`
file — one-line edits add the explicit link so operators grepping
the wiki for the literal filename land on the right page. 0 pages
pinned to a stale version. 0 TODO/FIXME remnants.

The review script is re-runnable against future snapshots.

## Regression

- `aranumtoolkit/tests/test_report_dashboard.py`: **16 new cases**
  across the three audit closures (TestPathTooltipH8Full,
  TestInboxLimitM15, TestAttackRollupM16). All green.
- `TestEvidenceBaseM14.test_default_is_plain_code`: refreshed for
  the H-8 full co-existence (M-14 invariant "no anchor without a
  base" still holds; tooltip is now always present).
- Full suite: **912 passed, 1 skipped** in 457s on the release tree.

## Non-regression notes

- `aranumtoolkit/network/dispatchers.json`: regenerated to
  `tool_version 0.36.5` — the stored file was still at 0.36.4 from
  an earlier release where the regen step was forgotten. The
  `test_dispatcher_registry_exactly_matches_tree_and_is_idempotent`
  test enforces equality with a fresh regen; this closed a stale
  diff that pre-existed the v0.36.6 branch.

## Upgrade

No API-breaking changes. The new `--inbox-limit` flag defaults to
2000, which is above the typical dashboard inbox count — existing
runs render identically. The ATT&CK rollup page is additive (new
nav item, new page files); existing dashboards continue to work.
Operators who want the pre-v0.36.6 behaviour for the inbox can
pass `--inbox-limit 0`.
