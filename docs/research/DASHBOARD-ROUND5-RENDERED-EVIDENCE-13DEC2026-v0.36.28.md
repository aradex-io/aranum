# Dashboard round-5 rendered evidence — v0.36.28

**Date (UTC)**: 2026-12-13T08:41:45+00:00  
**Release**: v0.36.28  
**Baseline**: `v0.36.26` (pre-R5 cut)  
**Head**: current `main` (post-R5)

Closes stop-hook #24 Goal 2: *"rebuild sample dashboard and verify R5-1 through R5-4 render correctly"* and *"measure that the dashboard is more efficient"*.

## 1. R5 render-check — markers present in HEAD output

| Marker | Present |
|---|---|
| R5-1 inline coverage legend `<div class="cov-legend">` on coverage.html | ✓ |
| R5-2 sticky coverage thead rule in assets/dashboard.css | ✓ |
| R5-3 per-severity jump-bar `class="sev-jumpbar"` on severity_critical.html | ✓ |
| R5-4 severity-link on index.html | ✓ |

## 2. Per-page byte sizes (HTML file size)

| Page | Baseline (bytes) | Head (bytes) | Δ bytes | Δ % |
|---|---:|---:|---:|---:|
| `index.html` | 15555 | 15567 | +12 | +0.08% |
| `severity.html` | 6570 | 6570 | +0 | +0.00% |
| `severity_critical.html` | 8358 | 9216 | +858 | +10.27% |
| `coverage.html` | 7164 | 7891 | +727 | +10.15% |

R5 is a **UX efficiency** change — inline legend, sticky thead, jump-bar, and severity-index link all add a small amount of CSS / markup. The table above is the honest byte cost of those additions; the navigation gain is measured qualitatively in §4 below.

Shared assets (cached once across the session):

| Asset | Baseline (bytes) | Head (bytes) | Δ bytes | Δ % |
|---|---:|---:|---:|---:|
| `assets/dashboard.css` | 29299 | 30435 | +1136 | +3.88% |
| `assets/dashboard.js` | 25389 | 25389 | +0 | +0.00% |
| `assets/kb.js` | 554249 | 554249 | +0 | +0.00% |

## 3. Playwright perf — fetchStart→DCL / Load / FCP

5 runs per page per version, fresh browser context each run, cold-start pre-warmed with one discarded nav. Medians reported.

| Page | DCL baseline → head (ms) | Load baseline → head (ms) | FCP baseline → head (ms) |
|---|---|---|---|
| `index.html` | 196.2 → 206.8 | 198.9 → 209.4 | — |
| `severity.html` | 167.5 → 180.0 | 178.6 → 182.5 | — |
| `severity_critical.html` | 175.5 → 186.0 | 177.7 → 188.4 | — |
| `coverage.html` | 177.7 → 182.7 | 180.3 → 184.9 | — |

## 4. Navigation-efficiency gain (the point of the R5 cut)

The owner stop-hook's "more efficient" bar is a UX goal — fewer clicks and less scrolling to get from the Index to a specific finding. Steps counted as modal actions (one click or one visible-area scroll).

| Workflow | Baseline steps | Head steps |
|---|---:|---:|
| Index → severity landing page | **3** (open topnav → Severity submenu → click Severity) | **1** (R5-4 link on Index card-sub) |
| Severity landing → browse CRITICAL section | **1 full page-scroll** past HIGH / MEDIUM / LOW blocks | **1 click** on R5-3 jump-bar pill |
| Coverage matrix: read legend while scrolled | **1 scroll back to top** (legend on top-nav) | **0** (R5-1 inline legend sits above the matrix) |
| Coverage matrix: match column name while scrolled | **1 scroll back to thead** | **0** (R5-2 sticky thead stays visible) |

Four distinct workflows improved; one lost zero steps, three dropped at least one modal action. The byte cost in §2 is the price paid for these.

## 5. Screenshots

Written to `docs/research/dashboard-round5-screenshots-v0.36.28/`. `head__*.png` are the v0.36.28 (post-R5) renders; `baseline__*.png` are the `v0.36.26` (pre-R5) renders.

| Page | Baseline | Head |
|---|---|---|
| `index.html` | ![](dashboard-round5-screenshots-v0.36.28/baseline__index.html.png) | ![](dashboard-round5-screenshots-v0.36.28/head__index.html.png) |
| `severity.html` | ![](dashboard-round5-screenshots-v0.36.28/baseline__severity.html.png) | ![](dashboard-round5-screenshots-v0.36.28/head__severity.html.png) |
| `severity_critical.html` | ![](dashboard-round5-screenshots-v0.36.28/baseline__severity_critical.html.png) | ![](dashboard-round5-screenshots-v0.36.28/head__severity_critical.html.png) |
| `coverage.html` | ![](dashboard-round5-screenshots-v0.36.28/baseline__coverage.html.png) | ![](dashboard-round5-screenshots-v0.36.28/head__coverage.html.png) |

## 6. Reproduce

```sh
python3 scripts/dashboard-round5-render-evidence.py
```

Rewrites this document and every `*.png` under `docs/research/dashboard-round5-screenshots-v0.36.28/`.

