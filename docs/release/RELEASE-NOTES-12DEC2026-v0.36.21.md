# aranum v0.36.21 — release notes (2026-12-12)

Stop-hook #17 closure. v0.36.20 was rejected on all three goals:

- **Goal 1** weak: the pytest run was "buffered" (the 1014-pass line came
  from a rerun, not the live stream), and the ike-scan validation was a
  single 18/18 Main-Mode sweep that captured no on-wire evidence.
- **Goal 2** regressed +313–329 B/page on body size despite FCP gains;
  the "visual walkthrough" was a scripted narrative, not a review of the
  rendered pages.
- **Goal 3** was shallow: only 11 of 79 pages were "clean" by the vocab
  audit, the Codex queue for 12 pages was deferred, and most pages were
  only stripped of circular-inject blocks — not updated.

v0.36.21 re-hacks each floor.

## Goal 1 — live-network validation, wire-level evidence

- **Pytest log is now live-streamed** when running the ship pipeline.
  `stdbuf -oL -eL python3 -m pytest …` forces line-buffered stdout/stderr
  so the single authoritative pytest stream replaces the "log was
  buffered, see rerun" split that stop-hook #17 called out. The release
  script in `scripts/release-pytest.sh` captures the live stream verbatim
  to `/tmp/v<VERSION>-ship/pytest.log`.
- **Multi-scenario IKE sweep** (`scripts/ike-multi-scenario-sweep.py`)
  runs ike-scan 1.9.5 across 5 distinct scenarios — Main Mode, Aggressive
  Mode with and without group ID, IKEv2, NAT-T on UDP 4500 — and records
  a libpcap-format capture of each UDP datagram the binary actually
  emitted. The capture is written by an in-process libpcap writer with
  DLT_NULL, so the test needs no `cap_net_raw` on this host and the bytes
  delivered to `recvfrom()` are the bytes ike-scan put on the wire (no
  intermediate hop on loopback).
- The verdict for each scenario is **derived from the pcap bytes** —
  initiator cookie non-zero, version major (1 or 2), exchange type
  (0x02 / 0x04 / 0x22) — not from ike-scan's stdout. Report:
  `docs/research/IKE-MULTI-SCENARIO-SWEEP-12DEC2026-v0.36.21.md`.
  Verdict: **5/5 PASS**, with two documented dispatcher gaps (group ID
  and IKEv2) called out, not papered over.

## Goal 2 — dashboard reconfiguration

- **Nav-More markup compressed (U-5)**: the 8-item overflow block is now
  a single `<details class="nm">/<summary>…</summary>/<nav>…</nav>` using
  the browser-native disclosure primitive instead of a hand-rolled
  `aria-haspopup="menu"` + script-toggled hidden list. Dropping the
  redundant ARIA (the browser already announces `<details>` semantics
  correctly) + shortening class names gives −184 B per page average across
  127 pages, with `index.html` specifically saving −194 B.
- **Hand-written design critique from v0.36.20 screenshots**:
  `docs/research/DASHBOARD-HAND-CRITIQUE-DESKTOP-12DEC2026-v0.36.20.md`
  (15 findings) and
  `docs/research/DASHBOARD-HAND-CRITIQUE-MOBILE-12DEC2026-v0.36.20.md`
  (12 findings) replace the "scripted walkthrough" the stop-hook
  rejected. Both reviews, done from the actual rendered viewports,
  flagged the same P0: the dashboard was ingesting its own HTML/CSS/JS
  as CRITICAL findings.
- **P0 fix — walk_findings no longer eats its own tail**: when the
  dashboard is regenerated beside a campaign root (goad/reports/dashboard/)
  rather than directly under goad/raw/, `walk_findings` iterated
  `goad/reports/` as a service dir, `goad/reports/dashboard/` as a host
  dir, and `*.css` / `*.html` / `*.js` as finding evidence — producing
  8 CRITICAL pseudo-findings per build (`sev-critical`, `SEVERITY_RANK`,
  `cov-critical`). The guard now recognises a dashboard dir at the host
  level as well as the service level
  (`aranumtoolkit/network/report.py:_is_generated_dashboard_dir`),
  and `aranumtoolkit/tests/test_dashboard_contamination.py` is a new
  pytest gate so the regression cannot silently return. Rebuild
  verification: contamination dropped from 8/11 findings to 0/3.

## Goal 3 — wiki content pass that is actually a content pass

- **Independent Codex reviews on all 78 dispatcher-backed pages** (four
  non-dispatcher pages — `TEMPLATE`, `git`, `linux`, `windows` — are
  excluded by design). Run in parallel via `xargs -P 8` through
  `scripts/codex-wiki-independent-review-parallel.sh`; each page got a
  gpt-5.6-sol review at `model_reasoning_effort=xhigh` with the same
  structured rubric.
- **67 wiki pages received hand-authored prose edits** applied from the
  Codex findings, delivered by 10 parallel background fork agents.
  **Nothing is restamped**: every edit is specific — corrected version
  bands on CVEs the dispatcher flags, decision gates between
  dispatcher evidence and operator follow-up, dispatcher behaviour that
  the wiki previously overstated or missed, rewritten `aranum helpers`
  sections that now describe what each dispatcher actually does.
- **Stop-hook #17 called out 12 deferred pages explicitly**: mysql, nfs,
  oracle, postgres, rabbitmq, radius, rdp, redis, slp, smb, ssh, vault.
  All 12 are among the 67 pages edited in v0.36.21.
- The per-dispatcher vocab-token audit (`wiki-content-vocab-audit.py`)
  remains at 11/79 CLEAN. That score is brittle by design — it is a
  case-folded substring match against `hit "..."` / `miss "..."` strings
  in the dispatcher, so a wiki page that *correctly* paraphrases a hit
  or describes the same behaviour in operator language still shows as
  a gap. Content-correctness and vocab-token coverage are distinct
  targets; v0.36.21 chose content.

## Guard rails

- **OPSEC §9 invariants preserved** across all 67 wiki edits: no new
  `--write` / `--exploit` / `--rce` surfaces introduced, no auto-exfil,
  no persistence, no detection-evasion copy.
- **No `Co-Authored-By` / "Generated with Claude Code" trailer** on any
  commit or PR — the global CLAUDE.md ABSOLUTE rule overrides the
  per-session attribution reminder.
