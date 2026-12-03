# REVIEW-018 — PLAN-003 S3 (recursion engine) independent diff audit (03DEC2026)

**Author:** Codex `gpt-daybreak-blue-latest`. **Auditor (independent):** Codex `gpt-5.6-sol`
(`xhigh`, read-only). **Lead:** me (Opus) — verified `lockout.py` fail-closed/K−1 + the
byte-identity-off proof directly; the auditor caught the crash/concurrency/semantic-corruption
state gaps my happy-path read missed. **Verdict:** FIX-FIRST — 3 BLOCKER + 4 HIGH, all accepted;
fix dispatched (`.interop/S3-fix-brief.md`). Raw:
`/tmp/codex-out/s3-audit_20261203_044432_3294593.md`. Round 1 of S3's diff review (patchable,
not a recurring class → fix round, not escalation).

| # | Sev | Finding | Fix |
|---|-----|---------|-----|
| 1 | BLOCKER | Semantically corrupt journal passes validation: invalid `auth_scope` drops a reservation; arbitrary `outcome` releases a charge → **fresh lockout budget**. | Validate normalized accounts + transport/outcome enums + derived-set consistency on load; unknown ⇒ fail closed (`--reset`); `restore()` never releases on an unknown outcome. |
| 2 | BLOCKER | Crash after `_meta.json` but before `journal.finalize()` loses an observed `AUTH_LOCKOUT`/`OK` → later cells hit that account/host. | Persist cell↔artifact identity; on resume reconcile unresolved entries against on-disk `_meta.json` **before** dispatch; crash-after-OK + crash-after-LOCKOUT tests. |
| 3 | BLOCKER | No process-level run lock → concurrent sweeps keep independent accountants, non-transactional RMW → **K−1 exceeded**. | Exclusive `flock` on `<out>/sweep.lock` for the whole run, before discovery/state load; a 2nd concurrent run refuses. |
| 4 | HIGH | Resume reruns discovery + unions current hosts even without `--rediscover` → a new host propagated through an off-by-default gate. | Resume consumes the persisted inventory; host-union only with explicit `--rediscover` (in-scope). |
| 5 | HIGH | Missing/unknown meta status defaults to `REMOTE_ERR` → false authenticated ownership. | Ownership needs explicit status ∈ {OK, REMOTE_ERR} + transport match; malformed ⇒ unresolved/charged, never owned. |
| 6 | HIGH | Journal rename fsyncs the file but not the parent dir → power loss recovers the pre-reservation journal → fresh budget. | `os.fsync` the parent dir fd after `os.replace()`. |
| 7 | HIGH | Safety RED tests don't falsify the above (concurrency uses different accounts; crash before metadata). | Same-account/process contention, two-run lock, semantic-corruption-refused, crash-after-meta (OK + LOCKOUT), dual-transport cell. |

**Confirmed correct (no change):** K=3 boundary, harvested-only-under-`--propagate-harvested`
gate, fixed-point stop, `--propagate`-off byte-identity to the S2 tip, non-sweep report behavior.

**Gate:** S3 blocked until the fix lands; re-audit (Sol) + authoritative regression before merge.
