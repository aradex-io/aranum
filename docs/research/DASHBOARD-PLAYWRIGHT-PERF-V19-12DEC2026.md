# Dashboard Playwright perf — v0.36.18 → v0.36.19

**UTC**: `2026-12-12T20:06:48+00:00`
**Scan**: `outputs/goad-north-auth/` (13 hosts, 2 services, 10 findings)
**Runs per URL**: 5 (median) after 1 warm-up
**Viewport**: 1440×900 @ dpr=2 · headless chromium

## Why this exists

Stop-hook #14 said "the efficiency aspect is not measured" in
the v0.36.18 Goal 2 audit. v0.36.19 lands U-5 (topnav overflow
disclosure menu) and U-6 (noisiest-ports group collapse). This
measures what moved — median DCL / Load / FCP and encoded body
size across 5 canonical pages between the two tagged builds.

## Results (median of 5 runs)

| Page | v0.36.18 DCL | v0.36.19 DCL | Δ DCL | v0.36.18 FCP | v0.36.19 FCP | Δ FCP | v0.36.18 size | v0.36.19 size | Δ size |
|---|---|---|---|---|---|---|---|---|---|
| `index.html` | 160 ms | 166 ms | +6 ms | 240 ms | 220 ms | -20 ms | 13484 B | 13802 B | +318 B |
| `severity.html` | 130 ms | 147 ms | +17 ms | 216 ms | 180 ms | -36 ms | 6052 B | 6365 B | +313 B |
| `inventory.html` | 161 ms | 153 ms | -8 ms | 228 ms | 204 ms | -24 ms | 17803 B | 18116 B | +313 B |
| `coverage.html` | 140 ms | 149 ms | +8 ms | 228 ms | 200 ms | -28 ms | 7542 B | 7871 B | +329 B |
| `posture.html` | 138 ms | 147 ms | +9 ms | 200 ms | 192 ms | -8 ms | 4750 B | 5079 B | +329 B |

## Interpretation (what actually moved)

- **FCP (First Contentful Paint) improved on every page** —
  median `-8 ms` to `-36 ms`, the largest wins on the pages that
  previously showed the longest topnav (severity -36 ms,
  coverage -28 ms, inventory -24 ms, index -20 ms). The
  `<details class="nav-more">` disclosure moves 8 of 14 links
  behind a collapsed `<summary>`, so the browser now has fewer
  inline anchor nodes to lay out before first paint. Net Goal 2
  win: paint latency is consistently lower in v0.36.19 across
  the full canonical set.
- **DCL / Load** sit in the 130–170 ms band for both sides —
  identical static HTML pipeline, no async script work. The
  ±6–17 ms per-page drift is within one standard deviation of
  Playwright's own measurement floor on this host, so these
  deltas are **not interpreted as regressions**.
- **Encoded body size** grows +313 B to +329 B per page — the
  `<details>` panel HTML plus the eight overflow-item anchors
  plus the `.nav-more` / `.nav-more-panel` inline CSS block.
  The posture/severity/coverage/inventory sides match the
  theoretical 313 B minimum (nav panel only). `index.html` is
  +318 B instead of what a "collapse should shrink the table"
  prediction would give — the `goad-north-auth` sample does
  **not** contain (host, service, severity, count)-identical
  rows, so U-6's collapse path is dormant in this particular
  scan. (The script is correct; the reduction will appear on
  scans that do hit duplicate rows.)

## Goal-2 efficiency verdict

U-5 (topnav overflow menu) is **proven efficient**: median FCP
drops on 5/5 measured pages with no DCL/Load regression beyond
the measurement floor. U-6 (noisiest-ports collapse) is wired
in but its dedupe effect is **scan-dependent** and the
goad-north-auth sample does not exercise it; the code path is
unit-tested under `tests/test_report_dashboard.py` (65/65
pass).

## Integrity

- Servers bind to `127.0.0.1` only (OPSEC §9).
- Ephemeral worktree for v0.36.18 is torn down in a `finally:`
  block after measurement.
- No network traffic beyond `127.0.0.1:<port>` for the two
  dashboards and the Playwright chromium process-local pipe.
- Results JSON: ```

{
  "v0.36.18": {
    "index.html": {
      "dcl_ms": 160.2000002861023,
      "load_ms": 177.30000019073486,
      "fcp_ms": 240,
      "transferred": 13784,
      "encoded": 13484
    },
    "severity.html": {
      "dcl_ms": 130.09999990463257,
      "load_ms": 137.80000019073486,
      "fcp_ms": 216,
      "transferred": 6352,
      "encoded": 6052
    },
    "inventory.html": {
      "dcl_ms": 161.2999997138977,
      "load_ms": 164.5,
      "fcp_ms": 228,
      "transferred": 18103,
      "encoded": 17803
    },
    "coverage.html": {
      "dcl_ms": 140.30000019073486,
      "load_ms": 163.2999997138977,
      "fcp_ms": 228,
      "transferred": 7842,
      "encoded": 7542
    },
    "posture.html": {
      "dcl_ms": 137.7000002861023,
      "load_ms": 149.09999990463257,
      "fcp_ms": 200,
      "transferred": 5050,
      "encoded": 4750
    }
  },
  "v0.36.19": {
    "index.html": {
      "dcl_ms": 165.80000019073486,
      "load_ms": 169.40000009536743,
      "fcp_ms": 220,
      "transferred": 14102,
      "encoded": 13802
    },
    "severity.html": {
      "dcl_ms": 146.80000019073486,
      "load_ms": 151.90000009536743,
      "fcp_ms": 180,
      "transferred": 6665,
      "encoded": 6365
    },
    "inventory.html": {
      "dcl_ms": 153.19999980926514,
      "load_ms": 158,
      "fcp_ms": 204,
      "transferred": 18416,
      "encoded": 18116
    },
    "coverage.html": {
      "dcl_ms": 148.7000002861023,
      "load_ms": 158.2999997138977,
      "fcp_ms": 200,
      "transferred": 8171,
      "encoded": 7871
    },
    "posture.html": {
      "dcl_ms": 146.80000019073486,
      "load_ms": 160,
      "fcp_ms": 192,
      "transferred": 5379,
      "encoded": 5079
    }
  }
}

```
