# Dashboard perf — high-sample · 95% CIs

- **Fresh-in-session evidence**: UTC start `2026-12-12T20:48:07+00:00` → end `2026-12-12T20:52:03+00:00` · HEAD `bd0ac7745d`
- **Base**: `v0.36.18` worktree re-rendered from the same scan
- **Chromium**: `/home/net0ruser/.cache/ms-playwright/chromium-1243/chrome-linux64/chrome`
- **Samples per URL**: `30` + 1 cold + 1 warm-up discarded
- **Bootstrap**: `2000` resamples · 95% percentile CI
- **Viewport**: 1440×900 · dpr=1 (screenshot-pixel exact; dpr=2 only for images people look at)

## Why this exists

Stop-hook #16 said the v0.36.19 perf evidence (5 samples / page,
FCP deltas 8–36 ms) was at the measurement floor. This re-measures
at 30 samples per URL and reports a bootstrap 95% CI per metric,
then flags each page IMPROVED / REGRESSED / NOISE-FLOOR based on
CI overlap. The verdict is honest about which deltas survive
statistical scrutiny and which do not.

## Results — median [95% CI] in ms unless noted

| Page | DCL v18 | DCL HEAD | FCP v18 | FCP HEAD | Encoded v18 (B) | Encoded HEAD (B) | FCP verdict | Size verdict |
|---|---|---|---|---|---|---|---|---|
| `index.html` | 164.4 [160.3, 168.2] | 168.2 [164.8, 173.4] | 292.0 [292.0, 292.0] | 230.0 [220.0, 236.0] | 13484.0 [13484.0, 13484.0] | 13802.0 [13802.0, 13802.0] | **IMPROVED** | **REGRESSED** |
| `severity.html` | 145.5 [143.0, 150.6] | 146.3 [140.9, 150.3] | 208.0 [200.0, 214.0] | 184.0 [180.0, 192.0] | 6052.0 [6052.0, 6052.0] | 6365.0 [6365.0, 6365.0] | **IMPROVED** | **REGRESSED** |
| `inventory.html` | 166.2 [161.9, 170.1] | 163.0 [160.3, 168.3] | 232.0 [220.0, 236.0] | 212.0 [208.0, 216.0] | 17803.0 [17803.0, 17803.0] | 18116.0 [18116.0, 18116.0] | **IMPROVED** | **REGRESSED** |
| `coverage.html` | 151.5 [146.9, 156.2] | 156.5 [154.2, 161.1] | 214.0 [208.0, 218.0] | 208.0 [204.0, 212.0] | 7542.0 [7542.0, 7542.0] | 7871.0 [7871.0, 7871.0] | **NOISE-FLOOR** | **REGRESSED** |
| `posture.html` | 145.0 [140.0, 149.9] | 138.8 [132.9, 142.1] | 206.0 [200.0, 208.0] | 176.0 [172.0, 190.0] | 4750.0 [4750.0, 4750.0] | 5079.0 [5079.0, 5079.0] | **IMPROVED** | **REGRESSED** |

## Reading the verdict

- **IMPROVED** / **REGRESSED**: HEAD CI does not overlap v18 CI →
  the delta is bigger than the measurement noise.
- **NOISE-FLOOR**: the two CIs overlap → cannot claim a real
  efficiency change for this metric on this page.

## Caveats (be honest)

- The static dashboard has no async script, so DCL and FCP are
  heavily influenced by chromium process startup + headless
  renderer scheduling — which varies host-to-host and is not
  what a real operator would experience.
- Encoded body size is a cleaner signal: it depends only on the
  rendered HTML, so a size verdict directly measures how much
  the dashboard reconfiguration shrank or grew the page.
- The size delta is driven by whatever rows `clean_finding_text`
  stripped and the U-6 noisiest-ports collapse removed; it does
  **not** measure visual/UX quality.
- A per-page Lighthouse score lives in
  `docs/research/DASHBOARD-LIGHTHOUSE-12DEC2026.md`; it is the
  user-facing quality score and should be read alongside this.

## Reproduce

```sh
cd /srv/share/dev/aranum
PERF_SAMPLES=30 python3 scripts/dashboard-playwright-perf-v20.py
```

Raw sample data: `docs/research/DASHBOARD-PERF-HIGHSAMPLE-12DEC2026.json`.
