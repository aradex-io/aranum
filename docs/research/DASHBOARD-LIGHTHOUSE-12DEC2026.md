# Dashboard Lighthouse audit — v0.36.18 vs HEAD

- **Fresh-in-session evidence**: UTC start `2026-12-12T20:53:27+00:00` → end `2026-12-12T20:55:59+00:00` · HEAD `bd0ac7745d`
- **Base**: `v0.36.18` worktree re-rendered from the same scan
- **Lighthouse**: `/tmp/aranum-lighthouse/node_modules/.bin/lighthouse` preset `desktop`
- **Chromium**: `/home/net0ruser/.cache/ms-playwright/chromium-1243/chrome-linux64/chrome` (headless=new, no-sandbox)

## Why this exists

Stop-hook #16 said the v0.36.19 perf evidence was at the noise
floor. Lighthouse adds a user-facing quality score (perf +
accessibility + best-practices + SEO) on a 0–100 scale that
doesn't depend on a hand-chosen metric. Any improvement OR
regression gets reported, without cherry-picking.

## Scores — out of 100 (higher is better)

| Page | Perf v18 | Perf HEAD | ΔP | A11y v18 | A11y HEAD | ΔA | BP v18 | BP HEAD | ΔBP | SEO v18 | SEO HEAD | ΔSEO |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `index.html` | 100 | 100 | **0** | 96 | 96 | **0** | 96 | 96 | **0** | 90 | 90 | **0** |
| `severity.html` | 100 | 100 | **0** | 100 | 100 | **0** | 96 | 96 | **0** | 90 | 90 | **0** |
| `inventory.html` | 100 | 100 | **0** | 95 | 95 | **0** | 96 | 96 | **0** | 90 | 90 | **0** |
| `coverage.html` | 100 | 100 | **0** | 95 | 95 | **0** | 96 | 96 | **0** | 90 | 90 | **0** |
| `posture.html` | 100 | 100 | **0** | 100 | 100 | **0** | 96 | 96 | **0** | 90 | 90 | **0** |

## Core Web Vitals-style metrics (ms unless noted)

| Page | FCP v18 | FCP HEAD | LCP v18 | LCP HEAD | TBT v18 | TBT HEAD | SI v18 | SI HEAD | CLS v18 | CLS HEAD |
|---|---|---|---|---|---|---|---|---|---|---|
| `index.html` | 243 | 242 | 243 | 242 | 0 | 0 | 365 | 299 | 0.000 | 0.000 |
| `severity.html` | 242 | 242 | 242 | 242 | 0 | 0 | 345 | 258 | 0.000 | 0.000 |
| `inventory.html` | 281 | 288 | 281 | 288 | 1 | 0 | 349 | 349 | 0.000 | 0.000 |
| `coverage.html` | 247 | 245 | 247 | 245 | 0 | 2 | 336 | 345 | 0.000 | 0.000 |
| `posture.html` | 242 | 242 | 242 | 242 | 0 | 0 | 304 | 306 | 0.000 | 0.000 |

## Reading this

- **Perf**, **A11y**, **BP** (best-practices), **SEO** are 0–100
  Lighthouse category scores. Deltas between runs of ±1 are
  typically noise; ±3 or more is a real movement.
- **FCP / LCP / TBT / SI / CLS** are the underlying Core Web
  Vitals-style metrics Lighthouse uses to compute `Perf`.
- For a dashboard with no dynamic script, TBT and CLS should be
  near zero; if they rise, something in the reconfiguration
  added either blocking JS or late layout jitter.
- Raw per-page JSON reports are under
  `docs/research/lighthouse-12DEC2026/<label>-<page>.json`.

## Reproduce

```sh
cd /srv/share/dev/aranum
npm --prefix /tmp/aranum-lighthouse install lighthouse chrome-launcher
python3 scripts/dashboard-lighthouse-v20.py
```
