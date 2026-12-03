# REVIEW-019 — PLAN-003 S3 re-audit (round 2) (03DEC2026)

**Auditor:** Codex `gpt-5.6-sol` (`xhigh`, read-only) on the S3 fix. **Lead:** me (Opus).
**Verdict:** FIX-FIRST. Raw: `/tmp/codex-out/s3-reaudit_20261203_050538_3499014.md`.
Round 2 of S3's diff review → round-3 fix dispatched (`.interop/S3-fix2-brief.md`).

| # | Status | Note / fix |
|---|--------|-----------|
| 1 journal validation | PARTIAL | A crafted *known* outcome (`AUTH_FAIL`→`UNREACHABLE`) still releases budget; `cred_id` not bound to account. → **Structural A:** release budget ONLY by reconciling the on-disk `_meta.json`, never the journal's mutable `outcome`; bind `(cred_id,scope,account,host,transport,wave,artifact)`. |
| 2 reconciliation | CLOSED | deterministic wave/artifact paths validated; unresolved reconciled before dispatch. |
| 3 run lock | PARTIAL | lock released before the report chain → a 2nd run can mutate the tree during reporting. → **E:** hold the lock for the whole command. |
| 4 resume scope | CLOSED | resume skips discovery, filters to persisted hosts; expansion only `--rediscover`. |
| 5 strict ownership | CLOSED | explicit status + host + transport match; malformed stays charged. |
| 6 durable rename | CLOSED | parent-dir fsync after `os.replace`. |
| 7 tests | PARTIAL | stubbed; miss known-enum/account corruption, CLI/report overlap, real-adapter defects. → **G.** |
| NEW-B1 | BLOCKER | A Linux SSH cell does preflight + enum = **two auths** (preflight continues after AUTH_FAIL) → one reservation ≠ one attempt, can exceed K−1. → **Structural B:** preflight disabled in propagation; one auth per cell. |
| NEW-B2 | BLOCKER | Linux `_meta.json` omits `transport` → finding-5's strict check **rejects every real Linux SSH cell** (functional break). → **C:** stamp `transport:"ssh"`. |
| NEW-H1 | HIGH | NT-hash creds support no propagation transport → silently yield no cells. → **D:** exec-route under `--win-exec`/`--use-smb-admin` else skip-with-warning. |
| NEW-H2 | HIGH | state finalized before owned artifacts copied → crash leaves host owned with missing evidence. → **F:** materialize before finalize / idempotent. |

**Note:** the journal is operator-local state (weaker threat than S2's target-controlled input),
but hardened structurally anyway so no edit grants fresh budget. If the budget-release/granularity
class recurs after round 3, escalate to a simpler design (e.g. operator-cred propagation only).
**Gate:** S3 blocked until round-3 fix + re-audit + regression.

## Round-3 fix + final re-audit (closure)
Round-3 fixes (`.interop/S3-fix2-brief.md`) applied; **round-3 re-audit (Codex-Sol)**:
B/C/D/E/F **CLOSED** — one transport/one-auth per cell, Linux `transport:"ssh"` stamped and
accepted, NT-hash gated-exec-or-skip-with-warning, run lock spans the whole command incl. report,
owned evidence materialized idempotently before finalization. Item **A PARTIAL**: the restore/
reconcile correctly ignores the journal `outcome` and conflicts fail closed, but the reservation
**roster** was still unanchored (deletion/re-key/duplication could erase a charge).

**A closed structurally (fix round 3b, `.interop/S3-fix3-journal-integrity-brief.md`):** the
journal gains a monotonic `reservations_charged` counter (a deleted entry → count mismatch → fail
closed), an append-only SHA-256 `prev`/`self` **hash chain** (re-key/reorder → chain break →
`CorruptStateError`, "pass `--reset`"), and duplicate `(cred_id,host,transport,wave)` rejection.
The demonstrated deletion/re-key/duplicate attacks now **fail closed**. 4 tamper tests RED→GREEN.

**Documented irreducible limit (threat model):** the journal is trusted operator-local state; the
counter+chain make naive tampering fail closed, but an adversary able to rewrite BOTH the roster
and recompute a consistent chain head already controls the operator's filesystem (operator-host
compromise) and is outside the lockout accountant's threat model — whose job is preventing
accidental / policy-violating over-spray in normal operation. This is the structural escalation
(3-round cap reached); no further patch rounds. Lead sign-off: me (Opus), verified directly.
