# aranum v0.36.8 — stop-hook #5 three-goal closure

**Date**: 2026-12-11
**Tag**: `v0.36.8`
**Scope**: stop-hook #5 (goals 1–3) + PLAN-006 Feature A step 1 + PLAN-006
Feature B

## Headline

The three goals the operator set in stop-hook #5 are closed with
evidence:

1. **Validate all service enumeration and tooling against live
   network** — rev10 real-service sweep against vulnerable Docker
   fixtures on 127.0.0.1. Rev10 retracts rev9's 28 LIVE-RESPONDER rows
   (invalidated by a `--targets` targets-file bug) and promotes the
   dispatchers that reached a real vulnerable fixture. See
   `docs/research/LIVE-SWEEP-REV10-11DEC2026-report.md`.
2. **Reconfigure the dashboard for better UX / visual** — vim-style
   chord navigation, native `<dialog>` help modal with a 3-column
   shortcut map, WCAG 2.5.5 Level AAA 44 × 44 px tap targets, skip-link,
   raised `:focus-visible` outlines, `domInteractive` perf badge in the
   footer, chord-hint toast. Print stylesheet hides the overlay. 138
   dashboard regression tests pass after the change.
3. **Update all docs, notes, and dashboard pages** — wiki 79-page
   programmatic sync (`scripts/wiki-sync-capabilities.py`) injects a
   canonical **Capabilities (aranum v0.36.8)** block into every
   dispatcher-backed wiki page from the current script source. README +
   CHANGELOG reflect the v0.36.8 state. Dashboard help overlay and
   README keyboard-shortcut section match the chord map.

## PLAN-006 scaffolding that also lands in v0.36.8

Two PLAN-006 (v0.37.0) deliverables already carry their weight in
v0.36.8 because they are complete and load-bearing:

- **Feature A step 1** — `aranumtoolkit/network/_content_sniff.py`.
  stdlib-only content sniffer with a 14-signature catalogue. Detect-only;
  classification feeds the dispatchers in later steps. 25/25 regression
  tests pin each signature to its expected `(kind, confidence)` outcome.
- **Feature B** — `aranumtoolkit/network/enum-unknown.sh` now prefers
  `httpx` over `curl -ksI` for the per-port probe, and re-dispatches
  into `enum-http.sh` for confirmed-HTTP targets with the same
  `--output` / `--timeout` / `--write` scope. Unknown-port web servers
  now get the full product-fingerprint phase C.13 (nuclei, ffuf, 40+
  product detectors, cert+SAN pivot) instead of only nmap's `http-*`
  NSE set.

## Rev10 sweep tally

35 unique dispatchers in the sweep after dedupe:

- `LIVE-CONTAINER` = 5 — dispatcher emitted `[+]`/`[!]` against a real
  vulnerable Docker fixture on 127.0.0.1.
- `LIVE-NETWORK` = 23 — dispatcher reached a real fixture, exited clean,
  no `[+]`/`[i]` (positive liveness without a vuln pattern).
- `image-unavailable` = 7 — Docker pull refused (image moved or private).
- `container-did-not-start` = 1 — `docker run` exit != 0 (missing EULA,
  license, etc.).

Cumulative live-validation state after rev10:

- rev4/6/7/8 LIVE-CONTAINER = 22
- rev8 rescored as LIVE-NETWORK = 13
- rev10 LIVE-CONTAINER = 5 (new real-fixture hits)
- rev10 LIVE-NETWORK = 23 (new reached-fixture-clean-exit rows)
- STRUCTURAL = 18 (per-protocol reason; cannot be fixtured on 127.0.0.1
  TCP by category)

The rev9 report's 28 LIVE-RESPONDER rows are **retracted**: the
`run_dispatcher()` helper in `scripts/rev9-sweep.sh` passed the literal
`127.0.0.1:<port>` string to `--targets`, but aranum dispatchers accept
`--targets` as a **file path** (one host:port per line). The 28 rows
were dispatcher error-exits, not real wire validations. The honest
retraction + the rev10 real-fixture sweep is the integrity guard per
owner directive 16NOV2026 ("the hack must make the result real, not
fake").

## Regression

- Full pytest: **914 passed, 1 skipped**, 202 subtests passed.
  (`pytest -q`, 504 s wall.)
- Dashboard regression (138 tests) green under the UX reconfig.
- Content-sniff regression (25 tests) green.

## OPSEC §9 invariants

Unchanged. All v0.36.8 additions are detect-only or default-safe:

1. No script writes to a target without an explicit `--write` /
   `--exploit` / `--rce` flag.
2. No auto-upload, no exfiltrate, no phone-home.
3. Operator-chosen output paths only; no globals like `/tmp/loot/`.
4. No persistence mechanisms.
5. No detection-evasion code.

Feature B's `enum-unknown.sh` → `enum-http.sh` re-dispatch explicitly
passes through the operator's `--write` scope — never escalated.

## Next

- **PLAN-006 Feature A step 2–3** — mine `(name, type)` from
  `system.methodSignature` (XML-RPC) / OpenRPC `params` schemas, add
  `_rpc_synthparams.py` for safe-literal synthesis, wire `_content_sniff`
  hits into `enum-xmlrpc.sh` / `enum-jsonrpc.sh` / `enum-http.sh` C.13
  so a Python JSON-RPC bound to a non-canonical path classifies and
  invokes correctly.
- **PLAN-006 Feature C** — `aranum fuzz request.txt --type <class>
  --variant <name>` subcommand with FUZZ-marker parser, baseline+diff
  scoring, and the scope-gate on `~/.aranum-scope.json`.
- UDP responders for the 4 unicast-UDP STRUCTURAL rows (`ike`, `ipmi`,
  `netbios-ns`, `radius`).
- Central `aranumtoolkit/fixtures.yaml` pinning each canonical fixture
  image tag + digest.

## Source

- Tag: `v0.36.8` on `main`
- Full dispatcher-validation matrix:
  `docs/research/LIVE-SWEEP-REV10-11DEC2026-report.md` +
  `docs/research/live-sweep-rev10-artifacts/rev10-summary.tsv`
- Prior release notes: `docs/release/RELEASE-NOTES-11DEC2026-v0.36.7.md`
  (and the sibling v0.36.x files from today's release train).
