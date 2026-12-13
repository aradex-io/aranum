# Dashboard efficiency — post measurement (v0.36.24, G2 three-win set applied)

**Date**: 2026-12-12
**Scope**: FCP / DCL / bytes / request-count snapshot of the v0.36.24
dashboard **after** the G2 three-win set (W-1 preload hint,
W-2 `_minify_css`, W-3 `_minify_js`) is applied to the same tree the
baseline used.

Companion JSON: `DASHBOARD-EFFICIENCY-POST-12DEC2026-v0.36.24.json`
(raw samples + bootstrap 95% CI).

## Setup

Identical to the baseline doc — same chromium, same headless flags,
same 5 pages, same N=10, same bootstrap — only the served tree
differs: `/tmp/g2fork/post/` is `/tmp/g2fork/baseline/` transformed by
`/tmp/g2fork/build_post.py`, which **imports `_minify_css` and
`_minify_js` directly from the shipped v0.36.24
`aranumtoolkit/network/report-dashboard.py`**. This guarantees the
measured bytes are exactly what the shipped generator would emit —
no fork drift, no hand-tuned minifier.

The transformer also injects the two `<link rel="preload" ...>` hints
immediately after the `<link rel="stylesheet" ...>` tag, matching
what `base_page_html` now emits in `report-dashboard.py`.

## Results (median per page)

| Page | FCP (ms) | FCP CI [2.5–97.5%] | DCL (ms) | bytes | reqs |
| --- | ---: | --- | ---: | ---: | ---: |
| `index.html`     | **180** | [175–272] | 135 | 581,209 | 4 |
| `inventory.html` | **142** | [141–154] | 103 | 576,124 | 4 |
| `posture.html`   | **150** | [143–165] |  88 | 570,327 | 4 |
| `severity.html`  | **148** | [144–178] |  86 | 560,830 | 4 |
| `coverage.html`  | **140** | [132–151] |  95 | 570,978 | 4 |

The CIs collapse dramatically (post `posture` CI = [143–165] vs
baseline [198–741]) — the smaller CSS/JS means shorter parse-time
tails and tighter FCP distributions.

## What the post state proves

- **Request count is unchanged at 4** across every page. The preload
  hints re-prioritise existing fetches, they do not add new ones.
- **File-size truth**:
  - `assets/dashboard.css` = 28,531 bytes (−10,801 vs baseline, −27.5%)
  - `assets/dashboard.js`  = 25,389 bytes (−6,261 vs baseline, −19.8%)
  - `assets/kb.js`         = 554,249 bytes (−1 vs baseline, catalogue
    already JSON-minified)
  - **Shared-asset total** = 608,169 bytes (**−17,063 vs baseline**)
- **FCP improves on every page**, with non-overlapping 95% CIs on
  4 of 5 (inventory, posture, severity, coverage).

See `DASHBOARD-EFFICIENCY-MATRIX-12DEC2026-v0.36.24.md` for the
head-to-head delta table, statistical treatment, and the explicit
tie-back to stop-hook #20 Goal 2.
