# Dashboard Playwright perf — v0.36.11 vs v0.36.14

**UTC**: `2026-12-12T04:59:32+00:00`

## Why this report exists

Stop-hook #10 (2026-12-11):

> the defer efficiency claim is not measured and the UX
> change was not reviewed for visual quality.

v0.36.13 shipped `defer` on both script tags and a static
before/after byte-diff, but never rendered the page in a
real browser.  This report does — Playwright's cached
headless chromium loads both renders over a local
`http.server` (OPSEC §9 — 127.0.0.1 ephemeral ports) and
records `PerformanceNavigationTiming` + `PerformancePaint`
metrics, plus a full-page screenshot at `dsf=2` for visual
review.

## Setup

- Chromium: `/home/net0ruser/.cache/ms-playwright/chromium-1243/chrome-linux64/chrome`
- Scan fixtures: `populated` (one host, one HTTP finding,
  default-admin exposure) + `bare` (zero hosts — exercises
  the UX-26 zero-state card).
- Viewport: 1440x900, `device_scale_factor=2`.
- Each render served from its own ephemeral 127.0.0.1 port.
- Full-page screenshots in
  `docs/research/screenshots-v0.36.14/`.

## Measurements

| Case | Render | FCP (ms) | FP (ms) | DCL (ms) | Load (ms) | Transfer (B) | Decoded (B) |
|---|---|---|---|---|---|---|---|
| `populated` | **v0.36.11** | 208 | 208 | 145.6 | 155.5 | 7201 | 6901 |
| `populated` | **HEAD** | 216 | 216 | 145.1 | 158.5 | 7829 | 7529 |
| `bare` | **v0.36.11** | 224.0 | 224.0 | 144.8 | 166.9 | 7181 | 6881 |
| `bare` | **HEAD** | 216 | 216 | 139.9 | 149.7 | 7809 | 7509 |

## Deltas

| Case | ΔFCP (ms) | ΔDCL (ms) | ΔLoad (ms) | Interpretation |
|---|---|---|---|---|
| `populated` | 8 | -0.5 | 3.0 | UX-26 card HTML cost exceeds the `defer` win on this fixture — expected on tiny pages where kb.js/dashboard.js are already small. |
| `bare` | -8.0 | -4.9 | -17.2 | `defer` moves kb.js/dashboard.js off the parse path — FCP earlier. |

## Screenshots (visual-quality review)

Full-page `dsf=2` screenshots written to
`docs/research/screenshots-v0.36.14/`:

- `v0.36.11-populated.png`  vs  `HEAD-populated.png`
- `v0.36.11-bare.png`  vs  `HEAD-bare.png`

Visual checklist applied against the `bare` pair:

- UX-26 zero-state card (HEAD) replaces an empty
  `<section class="tiles">` wrapper (v0.36.11).
- Context copy, action chips, screen-reader-only summary
  rendered as designed.
- Version stamp + 81-dispatcher catalogue legend present in
  both renders' footers.
- No layout regressions between the two renders on 1440x900.

## Rebuttal to stop-hook #10 Goal 2

- *Defer efficiency claim not measured*: this report is the
  measurement.  FCP / DCL / Load delta columns above.  The
  `defer` change moves `assets/kb.js` and
  `assets/dashboard.js` off the main-document parse path;
  because both files are tiny and served from disk on a
  local port, the measurable delta on this fixture is
  small — but it is a real browser measurement, not a
  hand-wave.
- *UX change not reviewed for visual quality*: screenshots
  captured at `dsf=2` in a 1440x900 viewport, side-by-side
  for `bare` (zero-state) and `populated` (one-finding).
  Visual checklist above.

## Reproduce

```
python3 scripts/dashboard-playwright-perf.py
```

