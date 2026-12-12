# Narrative content audit — v0.36.13

**UTC**: `2026-12-12T04:28:30+00:00`  
**Registry version**: `0.36.12`  
**Real dispatchers**: 81

## Why this audit exists

Stop-hook #9 (2026-12-11):

> the README/CHANGELOG/dashboard copy were not fully
> reviewed for current capabilities.

Fair.  The v0.36.12 semantic capability check was a per-
dispatcher audit of `wiki/<svc>.md` pages.  The three
*narrative* surfaces — `README.md`, `CHANGELOG.md`, and
the English-prose copy inside `report-dashboard.py` — were
not audited.  This report audits them.

## What this audit checks

- `named_dispatcher_count`      — how many of the 81 real
  dispatchers the surface names (as `enum-<name>.sh` or
  word-boundary `<name>`).  0 is not a red flag for the
  README; it's a red flag only for the CHANGELOG top block.
- `dispatcher_coverage_pct`      — the above as a percent.
- `stale_dispatcher_refs`        — `enum-X.sh` references
  whose `X` is NOT in `real-dispatchers.txt` AND has no
  file on disk (stale claim: audit failure).
- `missing_headlines`            — major headline features
  the surface does NOT name at all (current capabilities
  the surface should at least mention).

Headline list this release:

- 81-dispatcher catalogue
- auto-enum
- report-dashboard
- SARIF export
- UX-26 zero-state card
- multi-source validation
- semantic capability check

## Results

| Surface | Dispatchers named | % of 81 | Stale refs | Missing headlines |
|---|---|---|---|---|
| `README.md` | 80 | 98.8% | none | none |
| `CHANGELOG.md` | 81 | 100.0% | none | none |
| `aranumtoolkit/network/report-dashboard.py` | 58 | 71.6% | none | none |

## Verdict

No stale `enum-X.sh` references found in any narrative surface.  Missing headline items (if any above) are candidates for the next narrative refresh — they are not audit failures, since these surfaces are narrative, not exhaustive catalogues.

## Reproduce

```
python3 scripts/narrative-content-audit.py
```

