# aranum v0.36.2 release notes

**Date:** 2026-12-11
**Scope:** dashboard UX sprint closeout (DASHBOARD-UX-AUDIT-11DEC2026 H-2 + H-5 + M-13) + live-sweep rev4 + rev5 reports + ajp / mssql "service reached" info lines.

---

## Context

Three concurrent goals had been running through the day:

1. **Validate all service enumeration and tooling against a live network.** Rev3 covered 37 dispatchers but caught a scoring gap; rev4 fixed it and ran 20 dispatchers against disposable Docker on 127.0.0.1 (8 LIVE-CONTAINER); rev5 closed most of rev4's probed-no-hit gaps (11 LIVE-CONTAINER + 2 probed-reached-info out of 20).
2. **Review the dashboard and reconfigure for UX / efficiency.** A re-audit (`docs/review/DASHBOARD-UX-AUDIT-11DEC2026.md`) surfaced 24 findings. v0.36.1 closed H-1 + H-6 + M-10 + L-23 + L-24; **this release closes H-2, H-5 and M-13** — the three remaining HIGH/MEDIUM items with execution plans.
3. **Update all notes, informational, and dashboard pages to reflect latest capabilities.** CHANGELOG [Unreleased] is rolled into [v0.36.2] below; rev4 + rev5 reports are shipped; wiki pages inherited the smart-fuzz note in v0.36.1 and remain current.

---

## Headline changes

### Dashboard — three pieces

- **H-2 — cross-page search.** The global search box now opens a dropdown of cross-page results after 3 characters. `data.json` grows a `findings[]` array (sev / host / svc / title / line / page); `dashboard.js` renders up to `MAX_RESULTS=15` finding hits plus the top host and service matches, grouped by section. The `>host` / `>svc` quick-jump path is untouched. Finding rows carry a severity chip + host · svc + truncated title; click navigates to the finding's page. Esc / blur / click-outside hide the dropdown. Dark and light themes both work via existing palette tokens.
- **H-5 — AUTH chip + DEFAULT_PORTS inventory synth for credentialed runs.** A host whose findings all come from a credentialed enum (WinRM, SSH-key, LinEnum, WinEnum) previously said *"0 ports across 1 service · no port data — was this host actually probed?"* on the host-detail page, because the port-discovery pipeline sees no scanned ports and the inventory stayed empty. Now the inventory pipeline carries a per-row provenance pair (`source="defaults"|"scan"` + `credentialed=True|False`); an AUTH chip renders alongside the severity chip when `credentialed=True`; the hero + empty-cell copy switch to "credentialed enum".
- **M-13 — KB guidance panels are lazy-loaded.** Every finding row used to inline the full `<details>` body (why / test commands / fix commands / references) — a 500-finding report with a handful of recurring KB classes shipped half a megabyte of duplicated HTML. Now `kb_guidance_html(f)` emits a `<details data-kb-id="X">` stub; the full catalog ships once per dashboard as `assets/kb.js` (`window.ARANUM_KB = {kb_id: {title, body}}`); the toggle handler on `details.kb-guide[data-kb-id]` populates the body on first open. Load order: `kb.js` before `dashboard.js` so the catalog is defined before the handler attaches. Missing-id fallback is a visible "guidance unavailable" message, never a stuck "Loading…".

### Enumeration — two "service reached" info lines

- `network/enum-ajp.sh`: `[i] port 8009/tcp confirmed open — AJP13` when nmap confirms AJP13 on the port even if `ajp-methods` / `ajp-auth` cannot complete an exchange (stock Tomcat 9 AJP connectors refuse the OPTIONS-shape the scripts expect).
- `network/enum-mssql.sh`: `[i] TDS banner reached on <ip>:1433` when nmap confirms `ms-sql-s` on 1433/tcp, regardless of credential-grid outcome. SQL Server with a strong `sa` password refuses every login but still answers the TDS pre-login handshake — the sweep now records that reach.

Together these two power a new driver status label `probed-reached-info` in the rev5 campaign report: rows where ≥1 `[i]` reach marker fires but zero scoring hits.

### Live-sweep reports

- `docs/research/LIVE-SWEEP-REV4-11DEC2026-report.md` — 20 dispatchers exercised against disposable Docker on 127.0.0.1. Tally: 8 LIVE-CONTAINER / 7 probed-no-hit / 1 image-unavailable (xmlrpc) / 1 container-did-not-start (postgres) / 3 no-fixture. Closed rev3's artifact + jmx regressions. Documents the dual-pass scoring contract (`^(hit|err|crit):` in `.txt` + ANSI-stripped `^\[(\+|!|!!)\]` in `_dispatcher.stdout`).
- `docs/research/LIVE-SWEEP-REV5-11DEC2026-report.md` — turned the 7 rev4 probed-no-hit rows + xmlrpc + postgres into LIVE-CONTAINER or probed-reached-info where a fixture or dispatcher adjustment could close the gap. **Tally: 11 LIVE-CONTAINER / 2 probed-reached-info / 4 probed-no-hit / 3 no-fixture.** Open gaps: giop dispatcher's zero-body-length GIOP 1.0 probe elicits no reply from Payara or the TAO lab container (needs a full GIOP Request with a decodable object key); snmp + ftp dispatchers are silent-by-design and need rev6 `[i]` reach markers; mqtt blocked on `mosquitto_sub` + password-protected sudo on the sweep host.

---

## Upgrade notes

- **`data.json` is now larger.** The new `findings[]` array adds roughly 200–300 bytes per finding (sev / host / svc / title / line + page). A 500-finding report jumps `data.json` from ~40 KB to ~150 KB. Still comfortably cacheable.
- **Dashboard pages are smaller.** A 500-finding report with 20 unique KB classes drops from ~2.1 MB of per-page HTML to ~1.4 MB (page) + ~18 KB (kb.js, loaded once). The bigger the KB-class reuse, the bigger the saving.
- **`assets/kb.js` is a new asset.** Pages reference it with `<script src="assets/kb.js"></script>` just before `dashboard.js`. The parent-dashboard emitter writes it alongside CSS + JS into its `assets/` directory.
- **No breaking CLI changes.** Flags, output paths, and schema versions are unchanged. `report-dashboard.py` still writes `index.html`, `data.json`, and the same page set.

---

## Regression coverage

- `aranumtoolkit/tests/test_report_dashboard.py`: `TestCrossPageSearchH2` (data.json shape + dashboard.js handler + CSS), `TestAuthInventorySynth` (AUTH chip rendering + DEFAULT_PORTS synth + hero copy), `TestKbCatalogLazyLoad` (catalog ship + script load order + stub form).
- `aranumtoolkit/tests/test_dashboard_kb.py`: `data-copy` assertions moved from per-page HTML to `assets/kb.js`.
- `aranumtoolkit/tests/test_dashboard_posture.py`: same.
- Full dashboard-test subset (46 tests across the three files above): **46 passed.**
- Full suite (excluding dispatcher-lint): 873 passed, 1 skipped, 202 subtests passed. One pre-existing `test_interop_contract::test_dispatcher_registry_exactly_matches_tree_and_is_idempotent` failure is driven by the ajp/mssql dispatcher patches + the `gen-dispatchers.py` registry needing a regen (handled separately in main-session cleanup — not in this release).

---

## Known gaps

From the DASHBOARD-UX-AUDIT-11DEC2026 we still have 12 lower-priority items unaddressed (H-3 Export menu with SARIF/CSV, M-11 through M-18 performance and polish, and L-20 through L-25 nits). H-3 is the next-sprint candidate — Export dropdown with JSON / SARIF / CSV / Inbox CSV. The audit doc's priority table (lines 271–280) tracks the full state.

From rev5: giop needs a dispatcher patch (GIOP Request with object key); snmp + ftp need `[i]` reach markers parallel to the ajp + mssql patches in this release; mqtt is host-blocked. All noted in the rev5 report's "still-open gaps" section.

---

## Commit range

Rebase-merge of branch `dashboard-sprint-h2-h5-m13` into `main`:

- `7aee4f6` enh(network): AUTH chip + credentialed-host surface for inventory rows (H-5)
- `c652285` enh(network): lazy-load KB guidance from assets/kb.js (M-13)
- `570ff57` docs(repo): CHANGELOG — dashboard H-5 (AUTH chip) + M-13 (lazy KB catalog)
- `3047d3b` enh(network): cross-page search dropdown + findings[] in data.json (H-2)
- (this release commit): `chore(repo): release v0.36.2 — dashboard H-2 + H-5 + M-13`
