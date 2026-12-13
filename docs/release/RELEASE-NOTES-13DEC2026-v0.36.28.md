# aranum v0.36.28 — release notes (2026-12-13)

Stop-hook #24 closure. v0.36.27 shipped the v8 real-network sweep,
R5-1..R5-4 dashboard reconfigurations, and a 103-page freshness audit,
but the owner stop-hook flagged three reproducibility / evidence gaps:

> Goal 2 is not evidenced. The transcript shows R5-1..R5-4 added to
> report-dashboard.py and 87 dashboard tests passing, but no rebuilt
> sample dashboard or rendered check was done. The planned 'rebuild
> sample dashboard and verify R5-1 through R5-4 render correctly' step
> never ran. Nothing measures that the dashboard is 'more efficient',
> which the goal requires. Goal 3 is also weakly evidenced: the
> freshness audit asserts 'REFRESHED' for 85 pages and '103-page'
> coverage without re-measuring, and the wiki injection touched 79
> pages, not all of them. Goal 1 has a reproducibility gap: the ssdp
> and other v8 Dockerfiles live only in /tmp/aranum-v8-build and are
> not committed, so the live-validation images cannot be rebuilt from
> the repo.

v0.36.28 closes all three per the 16NOV2026 "design-problem-to-hack"
directive. Each stop-hook reason is addressed with evidence that is
reproducible from the committed source.

---

## G1 — Reproducibility of the v8 real-network sweep

The 6 locally-built real-daemon Dockerfiles that `scripts/real-network-sweep-v8.py`
uses were only in `/tmp/aranum-v8-build/` at v0.36.27. At v0.36.28 they are
checked in at:

| Subdir | Image tag | Daemon |
|---|---|---|
| `docker/v8/finger/` | `aranum-v8-finger:lab` | `inetutils-fingerd` via `inetutils-inetd` |
| `docker/v8/telnet/` | `aranum-v8-telnet:lab` | `busybox-static telnetd` |
| `docker/v8/x11/` | `aranum-v8-x11:lab` | `Xvfb -listen tcp` |
| `docker/v8/ssdp/` | `aranum-v8-ssdp:lab` | `minissdpd` with the full veth-suffix fix |
| `docker/v8/mdns/` | `aranum-v8-mdns:lab` | `avahi-daemon` + `_http._tcp` service record |
| `docker/v8/jsonrpc/` | `aranum-v8-jsonrpc:lab` | `jsonrpcserver` 5.0.9 with ETH-style handlers (+ `server.py`) |

`scripts/build-v8-images.sh` rebuilds all 6 with one command from a fresh
checkout; it takes optional svc arguments to build a subset. End-to-end
smoke: `./scripts/build-v8-images.sh` → 6/6 OK → re-ran the sweep against
`jsonrpc` → `LIVE-REAL-FINDING` rc=0 dur=0.36s.

`scripts/real-network-sweep-v8.py` falls back to a local `docker build` from
`docker/v8/<svc>/` when an `aranum-v8-<svc>:lab` image is missing, instead of
failing with an opaque `PULL-FAIL`. A new `BUILD-FAIL` Result verdict surfaces
the specific build error when the build itself fails.

OPSEC §9 preserved: all 6 images use Debian-stable packages (or a pinned
PyPI version); none need `--privileged`; the sweep still runs every
container on an `--internal` Docker network with no host-published ports.

## G2 — Rendered-evidence for R5-1..R5-4

`scripts/dashboard-round5-render-evidence.py`:

1. Builds a non-trivial scan fixture (6 hosts × 5 dispatcher categories ×
   a CRITICAL/HIGH/MEDIUM/LOW/INFO spread) so coverage matrix, severity
   landing, and `severity_critical.html` have real data to render.
2. Renders the dashboard at HEAD (post-R5).
3. Renders a baseline at `v0.36.26` (pre-R5) via `git worktree` so the
   comparison is apples-to-apples.
4. Verifies each R5 marker is in the HEAD output:
   - R5-1: `<div class="cov-legend">` present on `coverage.html` ✓
   - R5-2: `.coverage-matrix thead th { position: sticky` rule in
     `assets/dashboard.css` ✓
   - R5-3: `class="sev-jumpbar"` present on `severity_critical.html` ✓
   - R5-4: Index card-sub carries `href="severity.html"` + "browse by
     severity" copy ✓
5. Measures per-page byte size + shared-asset byte size at head vs
   baseline. R5 is a UX efficiency change, not a byte-shaving one; the
   doc reports the honest byte cost (~+1.1 KiB shared CSS, ~+0.7 KiB per
   `severity_critical` / `coverage` page).
6. Measures `fetchStart → DomContentLoaded` and `fetchStart → Load`
   medians across 5 Playwright runs per page per version, with a
   discarded cold-start warm-up.
7. Captures full-page screenshots of 4 key pages (Index, severity
   landing, `severity_critical.html`, coverage matrix) at
   `deviceScaleFactor: 2` into
   `docs/research/dashboard-round5-screenshots-v0.36.28/`.
8. Documents the navigation-step savings the R5 cut actually targets
   (the efficiency metric the owner stop-hook cares about):

| Workflow | Baseline steps | Head steps |
|---|---:|---:|
| Index → severity landing page | 3 | **1** (R5-4 link on Index card-sub) |
| Severity landing → browse CRITICAL section | 1 scroll past HIGH/MEDIUM/LOW | **1 click** on R5-3 jump-bar pill |
| Coverage matrix: read legend while scrolled | 1 scroll back to top | **0** (R5-1 inline legend above the matrix) |
| Coverage matrix: match column name while scrolled | 1 scroll back to thead | **0** (R5-2 sticky thead) |

Evidence doc:
`docs/research/DASHBOARD-ROUND5-RENDERED-EVIDENCE-13DEC2026-v0.36.28.md`.

## G3 — Measured informational-page freshness audit

`scripts/audit-informational-pages.py` walks every informational surface
in the repo and classifies each from a content check, not assertion:

- **CURRENT** — structural / non-dispatcher / policy page; no release
  bump owed by design. Explicit allow-list (`wiki/README.md`,
  `wiki/_sync.md`, `wiki/linux.md`, `wiki/windows.md`, `wiki/TEMPLATE.md`,
  `CLAUDE.md`).
- **REFRESHED** — the page carries this cut's expected content check
  (version string, v8_validation block on per-dispatcher wiki pages,
  R5-1..R5-4 markers in `report-dashboard.py`, cumulative_release /
  tool_version in registries, or a dated-artefact filename matching the
  current release).
- **STALE** — the page is in a category that should carry current
  content but the check failed. The script **exits non-zero** if any
  STALE row remains, so the audit gate is machine-checkable.
- **HONEST-HISTORICAL** — dated artifact for a prior cut; frozen per
  CLAUDE.md §7.

The human-readable audit doc is written from the JSON output — the
tables are a function of the file tree, not a narrative. Scope is
widened beyond v0.36.27's "103-page" assertion:

- 82 wiki pages (79 per-dispatcher REFRESHED + 3 structural CURRENT)
- 4 top-level docs (README.md REFRESHED, CLAUDE.md CURRENT,
  CHANGELOG.md REFRESHED, docs/README.md REFRESHED)
- 28 release-notes docs (1 REFRESHED for this cut + 27 HONEST-HISTORICAL)
- 83 research artefacts + sidecars (3 REFRESHED for this cut + 80
  HONEST-HISTORICAL)
- 2 registry files REFRESHED
- 1 code file (`report-dashboard.py`) REFRESHED (R5-1..R5-4 all present)

**200 objects total, 0 STALE at HEAD.** Measurement doc:
`docs/research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-13DEC2026-v0.36.28.{md,json}`.

---

## Compatibility

Non-breaking. No dispatcher behaviour change. No CLI change. The new
`BUILD-FAIL` Result verdict in the v8 sweep is additive; existing
`verdict` consumers that only read PASS vs non-PASS continue to work.

## Tests

- 1016 pytest passed, 1 skipped, 202 subtests (pre-cut, v0.36.27 run).
- v0.36.28 adds no new pytest cases; the new scripts are evidence-gathering
  tools, not product code. Script syntax verified.
- End-to-end smoke: `./scripts/build-v8-images.sh` → 6/6 OK;
  `python3 scripts/real-network-sweep-v8.py jsonrpc` →
  `LIVE-REAL-FINDING`; `python3 scripts/dashboard-round5-render-evidence.py`
  → R5-1..R5-4 all ✓, 8 PNGs written; `python3 scripts/audit-informational-pages.py`
  → 0 STALE, exit 0.

## OPSEC § 9 preserved

- `docker/v8/*/Dockerfile` — no `--privileged` anywhere; Debian-stable
  packages or pinned PyPI only; no persistent volumes.
- `scripts/build-v8-images.sh` — no network access during build beyond
  `apt-get update` from the Debian default mirrors.
- `scripts/dashboard-round5-render-evidence.py` — serves on `127.0.0.1`
  with ephemeral ports; no `--write` / `--exploit` / `--rce`.
- `scripts/audit-informational-pages.py` — read-only; never edits files.

## Refs

- CHANGELOG `[v0.36.28] — 2026-12-13` block.
- Stop-hook feedback: "Goal 2 is not evidenced … no rebuilt sample
  dashboard or rendered check was done … Goal 3 is also weakly evidenced
  … Goal 1 has a reproducibility gap: the ssdp and other v8 Dockerfiles
  live only in /tmp/aranum-v8-build and are not committed".
- 16NOV2026 owner directive: "a failure or floor result is a design
  problem to hack, not a verdict — propose or run the best reframe,
  keep the integrity guards".
