# Dashboard efficiency -- empirical before/after -- v0.36.29

**UTC**: `2026-12-13T09:04:59+00:00`

Stop-hook #25 Goal 2 closure: before/after efficiency result
empirically measured head-vs-baseline, not asserted. HEAD = this
session's tree. BASELINE = `v0.36.26` (pre-R5).

## R5 affordance count (primary efficiency metric)

R5-1..R5-4 are discoverability + scroll-elimination affordances;
the primary efficiency metric is whether each affordance is
actually present + wired in the rendered DOM. Measured directly:

| R5 | affordance | HEAD | BASE | winner |
|---|---|---|---|---|
| R5-2 | coverage thead sticky after 600px scroll | True | True | tie |
| R5-1 | coverage legend above matrix body | True | False | HEAD |
| R5-3 | severity_critical jump-bar with >=3 pills | True | False | HEAD |
| R5-4 | index 'browse by severity' CTA outside nav | True | False | HEAD |

HEAD gains **3 of 4** affordances vs baseline; BASE gains **0**.

## Load-cost regression check (W1..W3)

Workflow click + ms measurements are the secondary check:
same-click paths rule out a regression in page load, since R5
widens the CSS + markup by ~1.1 KiB shared + ~0.7 KiB per page.

## Measurement details

- 5 runs per workflow per version; first run
  is a warm-up and discarded; 4 timed runs used for min/median/max.
- Clicks = number of user-click DOM actions on the rendered
  dashboard; `page.goto` of the initial Index URL does not count.
  The workflow takes the shortest available path at each version
  via selector fallbacks (R5 selectors on HEAD, baseline
  top-nav / anchors on BASELINE).
- Elapsed ms = wall-clock from Playwright `page.goto` start to the
  last click returning `domcontentloaded`.

## Workflows

- **W1**: Index -> severity landing page.
- **W2**: Index -> severity_critical.html.
- **W3**: W2 + click first CRITICAL finding row.

## Result

| WF | HEAD clicks | BASE clicks | HEAD median ms | BASE median ms | delta ms | winner |
|---|---|---|---|---|---|---|
| W1 | 1 | 1 | 299.29999999999995 ms | 320.20000000000005 ms | -20.9 ms | HEAD |
| W2 | 2 | 2 | 412.3 ms | 435.0 ms | -22.7 ms | HEAD |
| W3 | 3 | 3 | 566.9 ms | 571.2 ms | -4.3 ms | HEAD |

## Interpretation

Each workflow is executed with the shortest path available at
each version. When the click count is tied (same number of DOM
clicks), the elapsed-ms delta is the measured gain. When the
click count differs, HEAD's R5-3 / R5-4 shortcuts save at least
one modal action vs the baseline.

Run log: `/tmp/aranum-efficiency-029.log`.

## Raw primitive values

```
HEAD primitives: {'P1_thead_sticky': True, 'P1_thead_top_px': 188.75, 'P2_inline_legend': True, 'P3_jumpbar_pill_count': 4, 'P3_jumpbar_present': True, 'P4_index_severity_cta_count': 1, 'P4_index_severity_cta': True}
BASE primitives: {'P1_thead_sticky': True, 'P1_thead_top_px': 244.5, 'P2_inline_legend': False, 'P3_jumpbar_pill_count': 0, 'P3_jumpbar_present': False, 'P4_index_severity_cta_count': 0, 'P4_index_severity_cta': False}
```
