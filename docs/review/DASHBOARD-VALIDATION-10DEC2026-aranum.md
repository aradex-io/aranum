# Dashboard validation — aranum web report (`report-dashboard.py`)

**Date:** 2026-12-10
**Scope:** headless-browser validation of every page, button, and interactive
component of the generated security dashboard; "all buttons and components validated,
web dashboard polished" (session goal).
**Method:** real headless Chromium (Playwright, pre-installed `chromium-1228`), driving
the dashboard served over HTTP (`python3 -m http.server`, 127.0.0.1) — not `file://`,
because the search feature `fetch()`es `data.json` (CORS-blocked under `file://`).

## Fixtures

`report-dashboard.py` reads two different input-tree shapes, so two dashboards were
built and both driven end-to-end:

| Dashboard | Input | Pages | Drives |
| --- | --- | --- | --- |
| **A** auto-enum | `<svc>/<ip>_<port>/` service dirs + `run.log` + `_dispatcher.log` | 106 | index, hosts, host_*, services, service_*, inventory, inbox, guidance, categories, severity + all 5 `severity_*`, timeline, coverage, wiki/wiki_*, ad (findings/AD-CS side) |
| **B** bulk posture | `<host>/_meta.json` + `winenum/linenum` + `POSTURE\|` lines | 103 | posture (Host×group matrix + Checks-across-hosts), ad (confirmed domain context, domain posture, relay & coercion), host posture cards |

All 5 severities populated; AD, posture, timeline, coverage, inventory all non-empty.
Fixture builder + validator live under `/srv/share/dev/tmp/aranum-dash-validate/`
(`build_fixture.py`, `validate.js`, `sortcheck.js`).

## Clean results (209 pages, both dashboards)

- **console errors: 0**, console warnings: 0, **pageerror exceptions: 0**
- **HTTP responses ≥ 400: 0** (no favicon 404 either)
- **dangling / 404 internal `.html` links: 0** — every `<a href="*.html">` resolves on disk

### Components exercised and WORKING
- **Theme toggle** (`#themetoggle`): `data-theme` flips dark↔light, persists via
  `localStorage["aranum-theme"]` across reload.
- **Live search filter** (navbar `input[type="search"]`): hides non-matching rows
  (e.g. 42→7 on hosts), restores on clear.
- **Search Enter quick-jump**: `> host <ip>` / `> svc <name>` navigate to the correct
  page; `data.json` fetched over HTTP with zero errors.
- **Expand/collapse**: per-row `.expand-btn[data-toggle]` toggles `hidden`;
  `#expand-all-hosts` / `#collapse-all-hosts` show/hide all detail rows.
- **Sortable columns**: a per-column check clicked **every** `th[data-sort]` on the
  table-bearing pages and confirmed the header's **own labelled column** becomes
  monotonic (asc) with correct `asc`/`desc` indicator — 13/13 columns aligned,
  0 misaligned.

## Defects found and FIXED

### DEFECT 1 — sortable column-index misalignment (systemic, silent wrong result)
The embedded `assets/dashboard.js` sort handler used the header's index **among
`data-sort` headers** to read `row.children[colIdx]`. That aligns only when the
sortable columns are the leading contiguous columns; any non-sortable `<th>` before a
sortable one shifted every later mapping, so the header reordered a **different** column
than its label — while still toggling asc/desc, so it looked correct. Confirmed broken
on: `hosts.html` "Services" (sorted "Severity breakdown"), `severity_*.html`
"Host"/"Service", `service_*.html` "Host".

**Fix:** derive the column index from the header's real DOM position —
`Array.prototype.indexOf.call(th.parentNode.children, th)`. Re-validated per-column:
every labelled column now sorts itself (0 misaligned).

### DEFECT 2 — phantom empty-IP "unknown" host (run-scope findings)
Run-scope / unattributed findings (host `""`) were grouped under an empty host key,
producing a blank-labelled `hosts.html` row, an empty anchor
`<a href="host_unknown.html"></a>` (`safe_name("")` → `"unknown"`), and a malformed
`host_unknown.html` title — and, once the empty host was excluded, dangling links to a
page no longer generated.

**Fix (all sources):**
- `build_index`: `by_host` now requires a truthy host (still excludes `scope=="domain"`).
- `target_page` / `target_link`: a run-scope finding links to its severity page and
  renders a labelled **"run-scope"** chip — never `host_unknown.html`.
- `_is_run_scope`: a finding with **no host** is unattributed, so it can't seed a
  `("", svc)` inventory row (which fed `inventory.html`, `data.json`, and the AD DC list).
- AD findings-family table host cell routed through `target_link` (was a direct link).

Run-scope findings are **not dropped** — they still appear in service / severity / inbox
/ categories views, labelled as run-scope.

A **second** empty-host source (found in independent review) was the target-file parser
accepting a host-less line (bare `:80` / `[]:443`) in `_targets_*.txt`, which seeded a
`("", svc)` inventory row → `host_unknown.html` with no host page. **Fix:** reject target
records unless the host is non-empty and the port is in range (1–65535); valid lines
still produce their rows.

### DEFECT 3 — sorting corrupted nested host-detail tables (found in independent review)
The sort handler built its sort units from `tbody.querySelectorAll("tr")`, which also
selects the rows of each host's **nested** port table (rendered inside the hostdetail
row). Clicking any `hosts.html` header reparented those nested rows into the outer
`<tbody>` as stray top-level host rows, corrupting the table. The first browser check
missed it because it used the same descendant selection and only checked value
monotonicity, not DOM ownership.

**Fix:** build sort units from the tbody's **direct child** rows
(`Array.from(tbody.children)`), never descendants. Re-validated with a DOM-integrity
check: the outer tbody's direct-child row count is unchanged after every sort click
(e.g. hosts.html 10→10), and every labelled column still sorts its own column
(11/11, 0 misaligned, 0 DOM-integrity breaches).

### Polish — copy-to-clipboard button feedback
`[data-copy]` buttons already fall back `navigator.clipboard` → `execCommand`. The
`catch` was a **silent** no-op, so in a locked-down (e.g. non-secure `http://`) context a
click did nothing visible. Now flashes a visible `⚠` state + a "select the command and
copy manually" hint so the button never silently does nothing. (Clipboard write itself
is unverifiable in headless Chromium — confirm the `✓` path in a real browser.)

## Regression guards added (`test_report_dashboard.py::TestDashboardValidationFixes`)
- `target_page` / `target_link` / `_is_run_scope` pure-function behaviour for run-scope
  and domain findings.
- A string guard pinning the DEFECT-1 DOM-index expression (behavioural proof is the
  headless sort check above; no JS test runner in the local suite).
- End-to-end: a run-scope promoter produces **no** `host_unknown.html` page, link, blank
  anchor, or `data.json` leak, while still surfacing as a run-scope target.

## Residual / follow-up
- Clipboard `✓` success path needs a real-browser (secure-context) confirmation; headless
  cannot exercise it.
- Shipped in aranum **v0.35.5** (dashboard fixes), after independent review.
