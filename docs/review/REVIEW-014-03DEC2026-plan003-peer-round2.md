# REVIEW-014 — PLAN-003 S2/S3 revised design, independent peer round 2 (03DEC2026)

**Reviewer:** Codex `gpt-daybreak-blue-latest` (cyber T2), `xhigh`, read-only, file handoff.
**Scope:** the S2/S3 revisions folded from REVIEW-013. **Verdict:** REVISE (round 2 of max 3).
All accepted and folded. S1 unaffected (still GREEN; under implementation).

## Round-1 closure (reviewer's assessment)
- **F3 harvester producer — CLOSED.** F4 cell adapter — **CLOSED.** F5 rediscover — **CLOSED.**
  F6 RED proofs — **CLOSED.**
- **F1 lockout — PARTIALLY-CLOSED.** Residual: D-S3.3 still lets the WinRM→SSH fallback
  happen *inside one engine call* without specifying reservation/journaling before each
  internal wire attempt. → **Fix folded:** in propagation the cell adapter dispatches **one
  transport per cell** (`--transport winrm`, then a separate `--transport ssh` cell),
  reserving + journaling **before each single-transport dispatch**; no opaque multi-
  transport fallback inside a propagation cell.
- **F2 resume — PARTIALLY-CLOSED.** Residual: the S3 sub-components block still said a
  corrupt ledger "starts fresh wave 0", contradicting D-S3.5's fail-closed. → **Fix folded:**
  corrupt journal under `--propagate` **refuses unless `--reset`** everywhere; the
  contradictory line removed.

## New findings (round 2) — all ACCEPTED
| # | Sev | Finding | Fold |
|---|-----|---------|------|
| N1 | BLOCKER | `HARVEST` carries `scope`, but the store/`Cred` discard it, and `password-scrape` tokens lack a bound principal — so S3 cannot build `(scope,account)` without inference. | Persist explicit `auth_scope` + normalized principal/local-authority in the store; **propagate ONLY records with a proven or operator-mapped identity**; unbound tokens are **evidence-only, never auto-tried** (D-S2.3 + D-S3.2 eligibility). |
| N2 | HIGH | A pipe-delimited single line cannot carry a complete multiline key or a delimiter-bearing secret, and tree-wide prefix parsing lacks record provenance. | Emit to a **versioned dedicated JSONL stream** (`_harvest.jsonl`), secret bytes **base64/length-bounded**, strict schema validation, with **forged / delimiter / multiline** tests (replaces the `HARVEST|`-pipe emission in D-S2.2). |
| N3 | HIGH | Secret-bearing output still duplicated in ordinary enum artifacts; only the promoted store got restrictive modes. | Create the sweep output tree **mode 0700 before collection**; after promotion, **redact the secret bytes from ordinary artifacts** (`linenum.txt` etc.) / keep raw secrets only in the mode-600 store (D-S2.3). |

## Gate decision (lead)
Round-2 fixes are **deterministic applications of the reviewer's own prescriptions** (not
open design debate), so I fold them and treat the S2/S3 design as settled for execution —
**no round-3 plan review**. The S2 and S3 **diff audits (Phase 6)** are the gate that
confirms the implementation honors them; if any of N1/N2/N3 or the F1/F2 residuals **recur
in a diff**, that escalates per the 3-round rule (change the design, not patch again).
Raw: `/tmp/codex-out/plan003-review2_20261203_022044_2092325.md`.
