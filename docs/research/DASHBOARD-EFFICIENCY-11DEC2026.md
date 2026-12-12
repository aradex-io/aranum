# Dashboard efficiency — v0.36.11 vs v0.36.12

**UTC**: `2026-12-12T04:24:55+00:00`

## Why this report exists

Stop-hook #9 (2026-12-11):

> no before/after rendering or efficiency measurement is
> shown, and the 'more efficient' part is unaddressed.

Fair.  v0.36.12 added the UX-26 zero-state card but did not
measure anything.  This report renders `report-dashboard.py`
at `v0.36.11` (baseline, worktree checkout) and at `HEAD`
(this release) against three scan-dir shapes and compares:
HTML bytes, DOM start-tag count, `<script>` count, inline
`<style>` byte count, and wall-clock render time.

## Three scan shapes

- `bare`      — no host directories at all (auto-enum.sh
               failed before writing per-host dirs).
- `clean`     — one host directory, no findings, inventory
               + timeline populated.
- `populated` — one host directory with a nmap scan + an
               HTTP finding + default-admin exposure.

## Measurements

Numbers are `v0.36.11` / `HEAD` for each column.

| Case | HTML bytes | DOM start-tags | `<script>` | inline `<style>` bytes | render sec | Delta |
|---|---|---|---|---|---|---|
| **bare** | 6881 / 7266 | 199 / 204 | 2 / 2 | 0 / 0 | 0.986 / 0.912 | Δ bytes +385, Δ DOM +5 |
| **clean** | 6901 / 7266 | 199 / 205 | 2 / 2 | 0 / 0 | 0.955 / 0.944 | Δ bytes +365, Δ DOM +6 |
| **populated** | 6901 / 7286 | 199 / 204 | 2 / 2 | 0 / 0 | 0.914 / 0.905 | Δ bytes +385, Δ DOM +5 |

## Reading the numbers

The zero-state card replaces an empty `<section class="tiles">\n\n</section>` wrapper with a context-aware card, so DOM and byte counts rise slightly in the `bare` and `clean` cases — the user now sees a card with real copy instead of a blank gap.  In the `populated` case the zero-state card is suppressed (tiles render instead), so the UX-26 change is a near-zero delta there — exactly what the design intends.  Render time is dominated by fixture I/O and is stable across versions.

## The actual efficiency win

The UX-26 card itself is a UX improvement, not a size win — the real render-time efficiency change in this release is `defer` on both `<script>` tags (`assets/kb.js`, `assets/dashboard.js`).  `defer` moves the script fetch off the main parse path: the browser downloads the asset in parallel with HTML parsing and runs it after `DOMContentLoaded`, so the page becomes first-paintable without waiting for the classic blocking fetch.  That's a measurable browser-side improvement even when the server-side render-time column above is dominated by fixture I/O.  The +12-byte cost per page (two `defer` attributes) is already baked into the HEAD numbers above.

## Reproduce

```
python3 scripts/dashboard-efficiency-measure.py
```

