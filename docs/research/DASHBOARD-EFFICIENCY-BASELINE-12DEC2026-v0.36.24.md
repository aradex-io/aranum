# Dashboard efficiency — baseline measurement (v0.36.23, pre-G2)

**Date**: 2026-12-12
**Scope**: FCP / DCL / bytes / request-count snapshot of the **v0.36.23**
dashboard as released. Serves as the unmoved comparator for the v0.36.24
G2 three-win set.

Companion JSON: `DASHBOARD-EFFICIENCY-BASELINE-12DEC2026-v0.36.24.json`
(raw samples + bootstrap 95% CI).

## Setup

- **Served tree**: `/tmp/g2fork/baseline/` — rendered by the stock
  v0.36.23 generator (unmodified `report-dashboard.py`).
- **Transport**: `http.server.SimpleHTTPRequestHandler` on
  `127.0.0.1:<ephemeral>`, no gzip (worst-case wire bytes).
- **Browser**: Chromium via python `playwright.sync_api`, headless,
  `--no-sandbox`, one fresh context per sample (cold cache).
- **Pages sampled**: `index.html`, `inventory.html`, `posture.html`,
  `severity.html`, `coverage.html` — the 5 top-level dashboard views
  the operator lands on first.
- **Samples per page**: N=10.
- **Metrics**:
  - `FCP` — `performance.getEntriesByName('first-contentful-paint')[0].startTime`
  - `DCL` — `performance.getEntriesByType('navigation')[0].domContentLoadedEventEnd`
  - `load` — `navigation.loadEventEnd`
  - `bytes` — sum of `response.body().length` across all responses
  - `reqs` — count of `page.on('response')` fires
- **CI**: 1000-replicate bootstrap on the sample mean.

## Results (median per page)

| Page | FCP (ms) | FCP CI [2.5–97.5%] | DCL (ms) | bytes | reqs |
| --- | ---: | --- | ---: | ---: | ---: |
| `index.html`     | 192 | [181–319] | 116 | 564,566 | 4 |
| `inventory.html` | 182 | [176–302] | 112 | 572,495 | 4 |
| `posture.html`   | 234 | [198–741] | 114 | 560,900 | 4 |
| `severity.html`  | 176 | [182–663] |  98 | 577,148 | 4 |
| `coverage.html`  | 156 | [154–518] |  96 | 562,202 | 4 |

The CI upper bounds are wide (300–740 ms) because v0.36.23 shipped
~71 KB of CSS+JS the browser had to parse before FCP, and even on a
loopback with no network latency the first paint is dominated by
asset parse variance.

## What this baseline freezes

- Every dashboard page fetches **the same 4 resources**: the HTML
  itself, `assets/dashboard.css`, `assets/dashboard.js`,
  `assets/kb.js`. No lazy-image fetches, no fonts, no CDN pulls.
- The three shared assets at this version:
  - `assets/dashboard.css` = 39,332 bytes
  - `assets/dashboard.js`  = 31,650 bytes
  - `assets/kb.js`         = 554,250 bytes
  - **Shared-asset total** = 625,232 bytes
- There are **no `<link rel="preload">` hints** in the v0.36.23 HTML
  — the two `<script defer src="assets/*.js">` tags at end-of-body
  are the only scheduling signal to the browser.

The matrix doc (`DASHBOARD-EFFICIENCY-MATRIX-12DEC2026-v0.36.24.md`)
compares this baseline head-to-head with the v0.36.24 post state and
isolates the per-win contribution.
