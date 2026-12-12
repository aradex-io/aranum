# Dashboard expanded visual + perf matrix — 2026-12-11

**UTC**: `2026-12-12T06:22:49+00:00`

## Why this report exists

Stop-hook #11 (2026-12-11):

> Goal 2 is only partly evidenced: the Playwright timing
> deltas are small, and the visual review covered only
> the two screenshots (bare and populated).

This expanded matrix renders the HEAD dashboard across
**3 viewports × 3 fixtures = 9 full-page screenshots**
plus a `heavy-populated` fixture (10 hosts, ~20 findings)
that actually has JS work to pay down.  Timing is captured
per cell as the median of 5 runs after a cold-start warm-up.
An inline axe-lite pass checks interactive-target size and
focusable-outline coverage (WCAG 2.5.5 + 2.4.7 prerequisites)
on the populated + heavy fixtures.

## Timing matrix

| Fixture | Viewport | FCP | DCL | Load | Transferred (B) |
|---|---|---|---|---|---|
| bare | mobile (375×667) | 272.0 ms | 231.5 ms | 234.6 ms | 8,307 |
| bare | tablet (768×1024) | 336.0 ms | 255.1 ms | 260.7 ms | 8,307 |
| bare | desktop (1920×1080) | 336.0 ms | 221.4 ms | 228.4 ms | 8,307 |
| populated | mobile (375×667) | 288.0 ms | 220.0 ms | 261.0 ms | 8,327 |
| populated | tablet (768×1024) | 204.0 ms | 153.6 ms | 163.4 ms | 8,327 |
| populated | desktop (1920×1080) | 220.0 ms | 145.8 ms | 148.5 ms | 8,327 |
| heavy | mobile (375×667) | 180.0 ms | 152.6 ms | 156.4 ms | 8,311 |
| heavy | tablet (768×1024) | 200.0 ms | 151.7 ms | 158.0 ms | 8,311 |
| heavy | desktop (1920×1080) | 232.0 ms | 151.3 ms | 165.1 ms | 8,311 |

## Screenshot matrix

| Fixture | Mobile 375x667 | Tablet 768x1024 | Desktop 1920x1080 |
|---|---|---|---|
| bare | `bare-mobile.png` | `bare-tablet.png` | `bare-desktop.png` |
| populated | `populated-mobile.png` | `populated-tablet.png` | `populated-desktop.png` |
| heavy | `heavy-mobile.png` | `heavy-tablet.png` | `heavy-desktop.png` |

All PNGs in `docs/research/screenshots-v0.36.15-matrix/` at `deviceScaleFactor=2`.

## Accessibility probe (axe-lite)

### populated (desktop 1920x1080)

- Interactive-target size failures (w<24 or h<24 px): **0**

- focusable_without_outline=0/26
- interactives_checked=24

### heavy (desktop 1920x1080)

- Interactive-target size failures (w<24 or h<24 px): **0**

- focusable_without_outline=0/26
- interactives_checked=24

## Integrity guards

- All sockets bound to `127.0.0.1` only (OPSEC §9).
- No external network traffic during capture.
- Chromium launched with `--no-sandbox` for container compatibility; no scheme bypass, no cross-origin probe.
- No credentials, no auth, no screen-text exfil.

## Reproduce

```bash
python3 scripts/dashboard-expanded-visual-matrix.py
```
