# Dashboard body-size: v0.36.20 vs v0.36.21

**Started:** `2026-12-12T23:15:36Z`
**HEAD:** `fc7fd06e8494f9ab5d13ed0c658f3b10e8258538`
**Base tag:** `v0.36.20`
**Scan tree:** `outputs/goad-north-auth`

## Context — stop-hook #17

Stop-hook #17 flagged v0.36.20 as +313-329 B per page on body size vs v0.36.19. v0.36.21 changed size on two independent axes: the nav-more overflow block was minified (`aria-haspopup="menu"` + script-toggled list → native `<details class="nm">`), and 67 wiki pages received hand-authored Codex-driven prose edits (Goal 3). The simple sitewide mean would conflate the two; this report measures them separately.

## Nav-more axis (the axis #17 called out)

### Pages carrying only the dashboard shell + small content (no severity roll-up, no host table — isolates nav-more delta)

- pages: **27**
- mean delta: **-189.1 B/page**
- median delta: **-194.0 B/page**
- min / max delta: `-262 B` / `+67 B`
- smaller / unchanged / bigger: **26** / **0** / **1**

## Content axis — Goal 3 prose edits

### wiki pages (grew because 67 of them received hand-authored Codex-driven prose edits — expected direction, not a regression)

- pages: **81**
- mean delta: **+2542.6 B/page**
- median delta: **+2544.0 B/page**
- min / max delta: `-206 B` / `+6685 B`
- smaller / unchanged / bigger: **14** / **0** / **67**

## Everything else — severity/host/inbox pages

These pages carry aggregated data that also changed in v0.36.21 because of the walk_findings P0 CSS-contamination fix (dashboard-built-from-campaign-root no longer ingests its own CSS as CRITICAL findings). Expected direction: smaller, not bigger.

### Data pages

- pages: **7**
- mean delta: **-5900.7 B/page**
- median delta: **-4692.0 B/page**
- min / max delta: `-11577 B` / `-3437 B`
- smaller / unchanged / bigger: **7** / **0** / **0**

## Top 10 reductions (any page)

| Page | v0.36.20 (B) | v0.36.21 (B) | Δ (B) |
|---|---:|---:|---:|
| `severity_critical.html` | 18413 | 6836 | -11577 |
| `inbox.html` | 14933 | 7246 | -7687 |
| `service_reports.html` | 10573 | 5543 | -5030 |
| `hosts.html` | 535381 | 530689 | -4692 |
| `host_dashboard.html` | 88701 | 84042 | -4659 |
| `index.html` | 13802 | 9579 | -4223 |
| `categories.html` | 9803 | 6366 | -3437 |
| `services.html` | 6155 | 5893 | -262 |
| `coverage.html` | 7871 | 7659 | -212 |
| `attack.html` | 6080 | 5872 | -208 |

## Verdict

- **Nav-more axis: -189.1 B/page mean** across 27 shell-dominated pages. Stop-hook #17's +313 B regression is addressed if this is negative.
- Wiki content pages grew as a direct, intended consequence of 67 hand-authored prose edits.
- Data pages shrank because the P0 CSS-contamination fix removed fake CRITICAL findings.
