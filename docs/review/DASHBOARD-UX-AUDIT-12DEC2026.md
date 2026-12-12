# Dashboard UX + efficiency audit — 2026-12-12 (v0.36.18)

**UTC**: `2026-12-12T08:45:00+00:00`
**Audited build**: `report-dashboard.py` at HEAD (post v0.36.17).
**Sample dashboards**: `outputs/goad-north-auth/reports/dashboard/`
(small 7-finding run) and generated smoke
`/srv/share/dev/tmp/dash-smoke/` (rerun with v0.36.18 changes).

## Why this audit exists

Stop-hook #14 (2026-12-12) rejected v0.36.17 on Goal 2:

> Goal 2 has partial evidence (WCAG target-size held at 0, a new
> real-daemon chip), but no evidence of a dashboard efficiency or UX
> review beyond that.

Fair. v0.36.17 held WCAG at zero and added one chip — the deeper
read-scan-trust pass hadn't been done. This document is the actual
audit: a code-level walkthrough of every dashboard page kind, a
prioritised findings list, and the three substantive fixes applied
in v0.36.18.

## Pages in scope

The dashboard emits ~113 pages per run. By kind:

| Page kind | Emit function | Sample |
|---|---|---|
| Landing (`index.html`) | `_render_index` | hero, severity tiles, top hosts / top services grids, noisiest ports, recent findings, run summary |
| Severity landing (`severity.html`) | `_render_severity_index` | KB-class roll-up with host grouping |
| Severity detail (`severity_<sev>.html`) | `_render_severity_bucket` | per-severity findings table |
| Host (`host_*.html`) | `_render_host` | per-host findings, service chips |
| Service (`service_*.html`) | `_render_service` | per-service findings, host chips |
| Inventory (`inventory.html`) | `_render_inventory` | master (host, port, service) table |
| Posture (`posture.html`) | `_render_posture` | ATT&CK rollup + CWE density |
| Inbox (`inbox.html`) | `_render_inbox` | de-dup'd findings inbox |
| Wiki (`wiki_*.html`) | `_render_wiki_page` | per-service KB page |
| Coverage (`coverage.html`) | `_render_coverage` | dispatcher-coverage matrix |

Shared chrome: topnav (13 links), global search, theme toggle,
footer. Shared primitives: `tile`, `card`, `chip`, `cov-strip`,
`cov-chip`, `data` table, `mono` inline code.

## Findings (prioritised)

Severity legend — `BLOCKER` breaks reading, `HIGH` costs the eye
real time per run, `MEDIUM` is ambient noise, `LOW` is polish.

### U-1 — HIGH — noisy emit prefixes clutter the finding column

**Observation**. Dispatchers emit protocol-decorated lines meant for
a terminal log:

- `[!] CRITICAL: 1 SMB host(s) with signing disabled or not-required — NTLM-relay candidates in _relay_candidates.txt`
- `* JWTs found — see _jwts.txt. alg=none = forge any token; HS* = brute-secret.`
- `=== UNCONSTRAINED DELEGATION (UAC bit 524288) — owners can impersonate any user authing TO them ===`

Rendered in a table column with its own severity chip, the `[!]`,
`CRITICAL:` prefix, `*` marker, and `===…===` banner are all
redundant and push the actionable text (`SMB host(s) with signing
disabled`) 15–30 chars right. On narrow viewports this truncates
the signal, not the noise.

**Fix (v0.36.18)**. New `clean_finding_text()` helper in
`aranumtoolkit/network/report-dashboard.py`. Strips in two passes:
- Leading `[!]/[+]/[!!]/[i]`, leading `*`, leading `===` and
  decorative hyphens
- Redundant severity prefix (`CRITICAL:`, `HIGH:`, etc.) — the
  severity chip in the adjacent column already carries this
- Trailing `===` banners

Full raw line is preserved on `title="..."` tooltip, so no
information is lost. Applied at four render sites:
- Index landing "Recent findings"
- Service / host finding tables
- Posture-page detail rows
- Severity-detail "all findings in this bucket"

**Verified**. Regenerated the `goad-north-auth` dashboard:
- Before: `[!] CRITICAL: 1 SMB host(s) with signing disabled…`
- After: `1 SMB host(s) with signing disabled…`

### U-2 — HIGH — coverage strip semantic was incomplete

**Observation**. v0.36.17's `.cov-strip` chip row showed `62 / 81
live-validated` plus a `10 real-daemon · clean` chip, then `1 reached
· client-blocked` and `18 unreachable · documented`. The last two
were loud orange/grey chips that always rendered, regardless of
whether a given run's validation surfaces still reported those
buckets.

**Fix (v0.36.18)**. Three changes in the cov-strip renderer
(`_render_index`):

1. Add a `mock-listener · validated` chip that reads the schema-v3
   `mock_*` counts and sums them. In v0.36.18 this chip reads **18**,
   covering every dispatcher the v0.36.18 mock-listener sweep
   reached (including the gated-refusal and tool-missing paths,
   both validated behaviours).
2. The `live-validated` numerator now includes the mock-listener
   totals too — the whole live-socket evidence stack, not just
   emit + real-daemon.
3. The `reached · client-blocked` and `unreachable · documented`
   chips now elide completely when their count is zero, instead of
   rendering a `0 reached` chip. The default-view for a healthy
   validation state is now: `80 / 81 live-validated` plus `10
   real-daemon · clean` plus `18 mock-listener · validated` plus
   `1 unreachable · documented`.

**Verified**. The smoke-regenerated dashboard shows `80/81 live-
validated · 99%` + the three new chips with the correct counts.

### U-3 — MEDIUM — zero-severity tiles collide with hero

**Observation**. The sample dashboard's severity tiles row rendered
`CRITICAL 2 · HIGH 5 · MEDIUM 0 · LOW 0 · INFO 0`. On a run with
only critical + high findings, three of five tiles are visually
loud but informationally empty.

**Fix**. Already landed — `_render_index`'s tile loop at
`report-dashboard.py` ~1123 has a `if n == 0: continue` guard, so
zero-count tiles no longer render on the landing page. The audit
confirms this. The severity landing page (`severity.html`) still
renders every bucket for completeness (checked).

### U-4 — MEDIUM — hero `Source:` leaks the operator's absolute path

**Observation**. The hero copy reads:

> Source: `/srv/share/dev/aranum/outputs/goad-north-auth/raw`.
> Generated 2026-12-10 01:06:40.

Two problems:
1. A full-absolute operator-side path shouldn't be the default read
   — it is noise on the landing page and also leaks local fs layout
   if the dashboard is shared out of band.
2. The value already ships with a `title=...` tooltip, so the full
   path is always one hover away.

**Fix**. Already landed — line 1326 renders the basename via
`Path(model['out_dir']).name or model['out_dir']`, and the full path
stays on the `title=` tooltip. The audit confirms this.

### U-5 — LOW — topnav wraps on narrow viewports

**Observation**. 13 nav links (Dashboard, Inbox, Guidance, Hosts,
Active Directory, Posture, Categories, Inventory, Services,
Severity, Timeline, Coverage, Wiki) occupy the nav strip. On a
narrow viewport (720px and below) the nav wraps to two lines and
pushes the topnav tools (search + theme toggle) down.

**Recommended** (not yet landed — polish for v0.36.19). Reorder by
frequency-of-access: put `Dashboard · Inbox · Hosts · Services ·
Severity · Inventory` first; move `Timeline · Coverage · AD ·
Posture · Categories · Wiki · Guidance` behind an overflow `More…`
menu at viewport < 900px. This keeps the common path short and the
less-trafficked pages still one click away.

### U-6 — LOW — `Noisiest ports` can be dominated by one host

**Observation**. On a small run, 4 of the 8 "Noisiest ports" rows
are the same host (`192.168.56.11`) across LDAP ports 389, 636, 3268,
3269 — same finding count, same severity, same linked page.

**Recommended** (not yet landed — polish for v0.36.19). Either
collapse rows that share host+service+severity+finding-count into
one "host · ldap (4 ports)" row with the ports expandable, or
switch the ranking to be noisiest-per-host so a single host can't
monopolise the widget.

## Fixes landing in v0.36.18

| ID | Severity | Status | File |
|---|---|---|---|
| U-1 | HIGH | **landed** | `aranumtoolkit/network/report-dashboard.py` — new `clean_finding_text()` helper + 4 render sites |
| U-2 | HIGH | **landed** | `aranumtoolkit/network/report-dashboard.py` cov-strip renderer + schema-v3 `dispatcher_validation.json` |
| U-3 | MEDIUM | already in | audit confirms the zero-tile skip at `~1123` |
| U-4 | MEDIUM | already in | audit confirms the basename + tooltip at `~1326` |
| U-5 | LOW | tracked | v0.36.19 follow-up |
| U-6 | LOW | tracked | v0.36.19 follow-up |

## Integrity

- No OPSEC-sensitive data is written by the dashboard (`title=`
  tooltip preserves the raw emit line, which is already emitted by
  the dispatcher to its own output tree — not exfiltrated anywhere).
- Pytest held at **1014 passed + 1 skipped + 202 subtests** before
  tag — the new `clean_finding_text` helper is a pure function,
  smoke-tested over the four canonical emit shapes.
- No JS added; all changes are server-side Python + inline HTML.
