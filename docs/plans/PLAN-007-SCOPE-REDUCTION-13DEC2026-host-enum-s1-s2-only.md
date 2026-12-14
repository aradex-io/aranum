# PLAN-007 scope reduction — v0.37.0 narrows to S1 + S2 only

**Date:** 13DEC2026
**Branch:** `dev/host-enum-cycle`
**Supersedes (scope only):** PLAN-007-PHASE2-13DEC2026-host-enum-sprint-scaffold.md (193460e), ADR-005 (d1b874e), ADR-006 (f203576), Codex round-1 (d9cae90), Codex round-2 (109eb41)
**Owner decision:** 13DEC2026 — scope-reduce to S1+S2 only (option A of four).

## Why

Two Codex xhigh REJECT verdicts on ADR-005 and ADR-006. Round-2 closed only 15/70 defects from round-1 and surfaced 15 new ones. The failure pattern was structural, not editorial: a lock-down ADR cannot stay faithful to §7-immutable sprint scaffolds that lock down acceptance criteria *before* any code exists, and attempting to ground-truth 39 oracle rows in one shot produces placeholders that each reviewer round catches as "not implementation-grade."

Per the owner's 16NOV2026 directive ("a failure or floor result is a design problem to hack, not a verdict"), the correct reframe is **cut the lock-down surface until Codex can ACCEPT it**, not another ADR iteration.

## Scope cut

### v0.37.0 — SHIPS

- **S1 (execution-result envelope)** — wrapper-authored `[RESULT]` records for every host-enum collector; four statuses; `report.py` parses and attaches to run.
- **S2 (OPSEC default-lane strip)** — `--unsafe` master + `--write` / `--harvest-fd` / `--imds-probe` gates; controller-side secret-ref store; metadata-only default lane; zero raw secrets in stdout; §9 invariants as test assertions.

### v0.37.0 — DEFERS to future cycles

- **S3 (Windows effective-rights ACL rewrite)** → v0.38.0
- **S4 (verdict / severity / confidence triplet + severity cap)** → v0.38.0
- **S5 (run topology + entry point fix)** → v0.37.1 (small polish)
- **S6 (finding schema + dedup key + ADR for oracle contract per script)** → v0.39.0 (large; needs its own cycle)
- **S7 (dashboard host-enum section + data.json search fix + ERR denominator)** → v0.39.0 (depends on S6 schema)

## Design artefacts for v0.37.0

| Artefact | Status | Path |
|---|---|---|
| Phase 0 gap analysis | Retained for ongoing reference | `docs/research/REVIEW-HOSTENUM-13DEC2026-v0.36.31-coverage.md` (1408ece) |
| Phase 0 Codex review | Retained | `docs/research/REVIEW-HOSTENUM-PEER-REVIEW-13DEC2026-codex.md` (9572e78) |
| Phase 1 PLAN-007 (ranked gaps + HONEST-SKIP) | Retained; scope-reduced here | `docs/plans/PLAN-007-13DEC2026-host-enum-cycle.md` (0802099) |
| Phase 2 PLAN-007-PHASE2 (full S1..S7 scaffold) | **Scope-superseded** by this file for v0.37.0; retained for v0.38.0+ reference | `docs/plans/PLAN-007-PHASE2-13DEC2026-host-enum-sprint-scaffold.md` (193460e) |
| Phase 3 research | Retained | `docs/research/RESEARCH-HOSTENUM-PRIOR-ART-13DEC2026-v0.37.0.md` (c8be55a) |
| ADR-005 (full-contract proposed) | Rejected by Codex round-1; retained as historical draft | `docs/adr/ADR-005-13DEC2026-host-enum-finding-contract.md` (d1b874e) |
| ADR-006 (full-contract v2 proposed) | Rejected by Codex round-2; retained as historical draft | `docs/adr/ADR-006-13DEC2026-host-enum-finding-contract-v2.md` (f203576) |
| **ADR-007 (scoped — S1+S2 only)** | **New — Phase 4c authoring** | `docs/adr/ADR-007-13DEC2026-host-enum-s1-s2-contract.md` |

Historical ADRs (005/006) stay §7-immutable as the record of the full-contract attempt; ADR-007 is the implementable one for v0.37.0.

## Phase-cycle revision

The 8-phase dev-methodology cycle for v0.37.0 is now:

- **P0–P3**: done (gap analysis → triage → sprint scaffold → research).
- **P4c**: author ADR-007 (small; S1+S2 only).
- **P4c gate**: Codex xhigh round-1 on ADR-007.
- **P5**: execute S1 + S2 only.
- **P6**: regression + new-behavior tests (execution-result envelope + OPSEC invariants).
- **P7**: prove benefit (default lane invariants hold on fixture; harvest-fd lane transports secrets opaquely; wrapper catches timeouts / missing-record failures that the current code hides).
- **P8**: ship v0.37.0.

## Deferred-work queue

Pre-queued for v0.37.1 / v0.38.0 / v0.39.0 when each opens its own cycle:

1. **v0.37.1** — S5 run topology + entry point fix (dedicated-scripts default vs composite; `auto-enum.sh --with-posture` text fix; `local-enum.py` wiring). Codex already identified this as straightforward.
2. **v0.38.0** — S3 effective-rights ACL rewrite (Windows). Needs Phase 3 Q2 research baked in (MS-DTYP §2.5.3.2 + AccessCheck P/Invoke). Scoped cycle, own ADR.
3. **v0.38.0** — S4 verdict/severity/confidence triplet + severity cap. Needs its own schema ADR; Codex-round-2 "candidates_consumed" question open.
4. **v0.39.0** — S6 full finding contract + dedup key + oracle contract per script. This is where ADR-005/006 attempted to live; split into (a) a schema ADR, (b) an oracle contract per-script ADR, and (c) a dedup algorithm ADR. Each gets its own Codex review.
5. **v0.39.0** — S7 dashboard host-enum section + data.json search fix + ERR denominator. Depends on S6 schema.

## Open questions this scope cut raises

- **DQ-1**: Does S1 have to hold a stable `[RESULT]` format that S4/S6 won't want to change? → Yes — four statuses + wrapper authority are forward-compatible; adding fields later is backward-safe.
- **DQ-2**: Does S2 secret-ref store need `secret_kind` taxonomy locked now, or can it defer? → Lock a minimal taxonomy in ADR-007 (`cpassword`, `laps-password`, `ssh-privkey`, `stored-cred`, `cloud-cred`, `other`); extensions add to the enum.
- **DQ-3**: What does v0.37.0 do about the 10 P0 items PLAN-007 §1 identified beyond S1+S2 (P0-D effective-rights, P0-E candidate/confirmed, P0-H dedup, P0-I per-host, P0-J ERR-in-denominator)? → All defer. They stay gaps; the cycle acknowledges the gap in release notes and queues them to v0.38.0/v0.39.0. The live sweep in Phase 5 for S1+S2 runs the existing (buggy) collectors against the new wrapper; it does not catch the P0-E-type optimism, but it DOES produce distinguishable completed/error/timeout/skip results, which is the S1 win.

## Done-when

- [ ] ADR-007 authored
- [ ] Codex xhigh round-1 ACCEPT or ACCEPT-WITH-NITS on ADR-007
- [ ] S1 implemented + tested
- [ ] S2 implemented + tested
- [ ] P6 regression green (existing 1016-test baseline + S1/S2 new tests)
- [ ] P7 benefit proof: OPSEC default-lane invariants hold on fixture
- [ ] v0.37.0 ships
