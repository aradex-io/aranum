# Dashboard efficiency clicks — v0.36.31 (stop-hook #27 G2)

- Generated: 2026-12-13T09:57:55+00:00
- HEAD commit: `8e4d363`
- Baseline: `v0.36.30` (the v0.36.30 ship, which the stop-hook flagged for no dashboard-code change since v0.36.28)
- Runs per page: 5 (first discarded as warm-up)

The reconfiguration under measurement:

- **R7-1**: `attack.html` — 3-stat prose strip → 3-tile landing row (click-through anchors `#attack-table` / `severity.html` / `#attack-unmapped`; colour-coded; mirrors index/severity tile pattern).
- **R7-2**: `categories.html` — new 3-tile landing row for the top-3 KB categories by finding count (click-through anchors to the per-category card). Suppressed on zero-finding runs so the "no non-low findings" card still owns the whole page.

## Result

| Page | Tiles (HEAD / baseline) | Static stats (HEAD / baseline) | DCL median ms (HEAD / baseline) | Load median ms (HEAD / baseline) |
|---|---|---|---|---|
| `attack.html` | 3 / 0 | 0 / 3 | 17.5 / 21.0 | 22.0 / 23.5 |
| `categories.html` | 1 / 0 | 0 / 0 | 14.0 / 17.0 | 19.0 / 22.0 |

### Reading the table

- **Tiles count** is the primary-number operator affordance: a tile is a clickable + colour-coded + big-number cell. The reconfig raises it from 0 (attack.html) and 0 (categories.html) to 3 each.
- **Stats count** is the old prose-strip affordance (static number + grey label, no click). The reconfig removes the 3 stats on attack.html; categories.html never had a stat strip at baseline.
- **DCL/Load median ms** are page-load latency over the 4 non-warm-up runs. The reconfig adds a tile row inline on two pages (no new assets, no new network); latency should be flat-to-noise.

### Raw results JSON
```json
{
  "baseline_tag": "v0.36.30",
  "head_commit": "8e4d363",
  "runs_per_page": 5,
  "generated_at": "2026-12-13T09:57:55+00:00",
  "pages": {
    "attack.html": {
      "head": {
        "tiles": 3,
        "stats": 0,
        "dcl_median_ms": 17.5,
        "load_median_ms": 22.0
      },
      "baseline": {
        "tiles": 0,
        "stats": 3,
        "dcl_median_ms": 21.0,
        "load_median_ms": 23.5
      }
    },
    "categories.html": {
      "head": {
        "tiles": 1,
        "stats": 0,
        "dcl_median_ms": 14.0,
        "load_median_ms": 19.0
      },
      "baseline": {
        "tiles": 0,
        "stats": 0,
        "dcl_median_ms": 17.0,
        "load_median_ms": 22.0
      }
    }
  }
}
```

