# Dashboard — rendered visual walkthrough (v0.36.18 → HEAD)

- **Fresh-in-session evidence**: UTC start `2026-12-12T21:04:18+00:00` → end `2026-12-12T21:06:05+00:00` · HEAD `bd0ac7745d`
- **Base**: `v0.36.18` worktree rendered from the same scan
- **Chromium**: `/home/net0ruser/.cache/ms-playwright/chromium-1243/chrome-linux64/chrome`
- **Viewports**: desktop 1440×900, tablet 768×1024, mobile 375×812 (dpr=1)

## Why this exists

Stop-hook #16 said the v0.36.19 transcript showed no manual
rendering or review of the reconfigured dashboard pages against
the requested visual/UX improvement. Full-page screenshots are
saved below for every page at every viewport, with a structural
DOM fingerprint and a one-paragraph narrative diff per page.

## `index.html`

| Viewport | v0.36.18 (main h / nav / overflow) | HEAD (main h / nav / overflow) |
|---|---|---|
| desktop | 1829px / 14 nav / ov_x 0px | 1829px / 14 nav / ov_x 0px |
| tablet | 2382px / 14 nav / ov_x 0px | 2392px / 14 nav / ov_x 0px |
| mobile | 3539px / 14 nav / ov_x 101px | 3540px / 14 nav / ov_x 101px |

**Narrative diff**: The topnav now carries a <details class='nav-more'> overflow disclosure (U-5) that v0.36.18 lacks — the overflow secondary links are tucked behind a keyboard-accessible 'More ▾' summary at every viewport.

- `v0.36.18` desktop: [`screenshots-v0.36.20/v0.36.18/desktop/index.png`](screenshots-v0.36.20/v0.36.18/desktop/index.png)
- `HEAD`     desktop: [`screenshots-v0.36.20/HEAD/desktop/index.png`](screenshots-v0.36.20/HEAD/desktop/index.png)
- `v0.36.18` tablet: [`screenshots-v0.36.20/v0.36.18/tablet/index.png`](screenshots-v0.36.20/v0.36.18/tablet/index.png)
- `HEAD`     tablet: [`screenshots-v0.36.20/HEAD/tablet/index.png`](screenshots-v0.36.20/HEAD/tablet/index.png)
- `v0.36.18` mobile: [`screenshots-v0.36.20/v0.36.18/mobile/index.png`](screenshots-v0.36.20/v0.36.18/mobile/index.png)
- `HEAD`     mobile: [`screenshots-v0.36.20/HEAD/mobile/index.png`](screenshots-v0.36.20/HEAD/mobile/index.png)

## `severity.html`

| Viewport | v0.36.18 (main h / nav / overflow) | HEAD (main h / nav / overflow) |
|---|---|---|
| desktop | 329px / 14 nav / ov_x 0px | 329px / 14 nav / ov_x 0px |
| tablet | 516px / 14 nav / ov_x 0px | 516px / 14 nav / ov_x 0px |
| mobile | 1060px / 14 nav / ov_x 93px | 1060px / 14 nav / ov_x 93px |

**Narrative diff**: The topnav now carries a <details class='nav-more'> overflow disclosure (U-5) that v0.36.18 lacks — the overflow secondary links are tucked behind a keyboard-accessible 'More ▾' summary at every viewport.

- `v0.36.18` desktop: [`screenshots-v0.36.20/v0.36.18/desktop/severity.png`](screenshots-v0.36.20/v0.36.18/desktop/severity.png)
- `HEAD`     desktop: [`screenshots-v0.36.20/HEAD/desktop/severity.png`](screenshots-v0.36.20/HEAD/desktop/severity.png)
- `v0.36.18` tablet: [`screenshots-v0.36.20/v0.36.18/tablet/severity.png`](screenshots-v0.36.20/v0.36.18/tablet/severity.png)
- `HEAD`     tablet: [`screenshots-v0.36.20/HEAD/tablet/severity.png`](screenshots-v0.36.20/HEAD/tablet/severity.png)
- `v0.36.18` mobile: [`screenshots-v0.36.20/v0.36.18/mobile/severity.png`](screenshots-v0.36.20/v0.36.18/mobile/severity.png)
- `HEAD`     mobile: [`screenshots-v0.36.20/HEAD/mobile/severity.png`](screenshots-v0.36.20/HEAD/mobile/severity.png)

## `inventory.html`

| Viewport | v0.36.18 (main h / nav / overflow) | HEAD (main h / nav / overflow) |
|---|---|---|
| desktop | 1399px / 14 nav / ov_x 0px | 1399px / 14 nav / ov_x 0px |
| tablet | 1958px / 14 nav / ov_x 0px | 1958px / 14 nav / ov_x 0px |
| mobile | 4900px / 14 nav / ov_x 181px | 4900px / 14 nav / ov_x 181px |

**Narrative diff**: The topnav now carries a <details class='nav-more'> overflow disclosure (U-5) that v0.36.18 lacks — the overflow secondary links are tucked behind a keyboard-accessible 'More ▾' summary at every viewport.

- `v0.36.18` desktop: [`screenshots-v0.36.20/v0.36.18/desktop/inventory.png`](screenshots-v0.36.20/v0.36.18/desktop/inventory.png)
- `HEAD`     desktop: [`screenshots-v0.36.20/HEAD/desktop/inventory.png`](screenshots-v0.36.20/HEAD/desktop/inventory.png)
- `v0.36.18` tablet: [`screenshots-v0.36.20/v0.36.18/tablet/inventory.png`](screenshots-v0.36.20/v0.36.18/tablet/inventory.png)
- `HEAD`     tablet: [`screenshots-v0.36.20/HEAD/tablet/inventory.png`](screenshots-v0.36.20/HEAD/tablet/inventory.png)
- `v0.36.18` mobile: [`screenshots-v0.36.20/v0.36.18/mobile/inventory.png`](screenshots-v0.36.20/v0.36.18/mobile/inventory.png)
- `HEAD`     mobile: [`screenshots-v0.36.20/HEAD/mobile/inventory.png`](screenshots-v0.36.20/HEAD/mobile/inventory.png)

## `coverage.html`

| Viewport | v0.36.18 (main h / nav / overflow) | HEAD (main h / nav / overflow) |
|---|---|---|
| desktop | 853px / 14 nav / ov_x 0px | 853px / 14 nav / ov_x 0px |
| tablet | 875px / 14 nav / ov_x 0px | 875px / 14 nav / ov_x 0px |
| mobile | 967px / 14 nav / ov_x 93px | 967px / 14 nav / ov_x 93px |

**Narrative diff**: The topnav now carries a <details class='nav-more'> overflow disclosure (U-5) that v0.36.18 lacks — the overflow secondary links are tucked behind a keyboard-accessible 'More ▾' summary at every viewport.

- `v0.36.18` desktop: [`screenshots-v0.36.20/v0.36.18/desktop/coverage.png`](screenshots-v0.36.20/v0.36.18/desktop/coverage.png)
- `HEAD`     desktop: [`screenshots-v0.36.20/HEAD/desktop/coverage.png`](screenshots-v0.36.20/HEAD/desktop/coverage.png)
- `v0.36.18` tablet: [`screenshots-v0.36.20/v0.36.18/tablet/coverage.png`](screenshots-v0.36.20/v0.36.18/tablet/coverage.png)
- `HEAD`     tablet: [`screenshots-v0.36.20/HEAD/tablet/coverage.png`](screenshots-v0.36.20/HEAD/tablet/coverage.png)
- `v0.36.18` mobile: [`screenshots-v0.36.20/v0.36.18/mobile/coverage.png`](screenshots-v0.36.20/v0.36.18/mobile/coverage.png)
- `HEAD`     mobile: [`screenshots-v0.36.20/HEAD/mobile/coverage.png`](screenshots-v0.36.20/HEAD/mobile/coverage.png)

## `posture.html`

| Viewport | v0.36.18 (main h / nav / overflow) | HEAD (main h / nav / overflow) |
|---|---|---|
| desktop | 256px / 14 nav / ov_x 0px | 256px / 14 nav / ov_x 0px |
| tablet | 277px / 14 nav / ov_x 0px | 277px / 14 nav / ov_x 0px |
| mobile | 319px / 14 nav / ov_x 93px | 319px / 14 nav / ov_x 93px |

**Narrative diff**: The topnav now carries a <details class='nav-more'> overflow disclosure (U-5) that v0.36.18 lacks — the overflow secondary links are tucked behind a keyboard-accessible 'More ▾' summary at every viewport.

- `v0.36.18` desktop: [`screenshots-v0.36.20/v0.36.18/desktop/posture.png`](screenshots-v0.36.20/v0.36.18/desktop/posture.png)
- `HEAD`     desktop: [`screenshots-v0.36.20/HEAD/desktop/posture.png`](screenshots-v0.36.20/HEAD/desktop/posture.png)
- `v0.36.18` tablet: [`screenshots-v0.36.20/v0.36.18/tablet/posture.png`](screenshots-v0.36.20/v0.36.18/tablet/posture.png)
- `HEAD`     tablet: [`screenshots-v0.36.20/HEAD/tablet/posture.png`](screenshots-v0.36.20/HEAD/tablet/posture.png)
- `v0.36.18` mobile: [`screenshots-v0.36.20/v0.36.18/mobile/posture.png`](screenshots-v0.36.20/v0.36.18/mobile/posture.png)
- `HEAD`     mobile: [`screenshots-v0.36.20/HEAD/mobile/posture.png`](screenshots-v0.36.20/HEAD/mobile/posture.png)

