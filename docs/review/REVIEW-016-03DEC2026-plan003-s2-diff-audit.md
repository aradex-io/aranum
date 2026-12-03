# REVIEW-016 — PLAN-003 S2 (battery + harvester) independent diff audit (03DEC2026)

**Author (implementer):** Codex `gpt-daybreak-blue-latest`. **Auditor (independent):** Codex
`gpt-5.6-sol` (`xhigh`, read-only). **Lead:** me (Opus) — manual §9 read corroborated the
scope finding and verified `harvest.py`'s strict-schema/N1/N3 structure (but missed the
TOCTOU, FD-aliasing, and per-record-abort gaps the auditor caught — the value of the gate).
**Verdict:** FIX-FIRST → 1 BLOCKER + 6 HIGH, all accepted; consolidated fix dispatched
(`.interop/S2-fix-brief.md`). No active dumping/exfil found. Raw:
`/tmp/codex-out/s2-audit_20261203_032415_2686254.md`.

| # | Sev | Finding | Fix (dispatched) |
|---|-----|---------|------------------|
| 1 | BLOCKER | N1 only syntactic: whitespace/mismatched identities pass; `domain` stored empty; **localhost DB/HTTP service creds marked usable `local` OS creds**. | Bound ⇒ normalized non-blank account + concrete authority (persist domain/machine; `local` only with OS-auth proof); **service creds stay evidence-only**. |
| 2 | HIGH | `_harvest.jsonl` rides shared stdout (FD 3 aliases stdout) → **target enum output can inject a forged `bound` record**; integration test bypasses via a real FD. | Dedicated producer-only channel (separate FD / separate remote file); source-host provenance; test the real payload→splitter→consumer chain + a non-promoted injection case. |
| 3 | HIGH | Wrong-type field (`"kind":[]`) raises `TypeError` → **outer catch aborts the whole harvest + redaction**; C1 controls + blank identities pass. | Type-check before set membership; reject all control/blank identities; **per-record failure isolation**; bad-row-then-valid-row test. |
| 4 | HIGH | N3 not link-safe: key/temp writes follow pre-planted symlinks; hardlinked ordinary artifacts **skipped and keep their secret**. | `O_NOFOLLOW\|O_EXCL` 0600 creation; validate link counts; hardlinked artifact atomically replaced by a private copy; symlink/hardlink tests. |
| 5 | HIGH | Secrets printed but not emitted as records are never redacted; **direct `bulk-enum-linux.sh --with-battery` never runs `harvest_tree()`** → secrets linger in `linenum.txt`. | Battery mode emits every secret as a record or provenance-only; bulk engine promotes+redacts before exit in battery mode. |
| 6 | HIGH | Out-of-scope DEFAULT behavior changes to existing standalones `imds-check.sh`, `namespaces-check.sh`, **and `creds-hunt.sh`**. | Restore each to the `ec333ab` default; battery-safe behavior only behind an explicit opt-in flag the payload passes, else drop the script from the battery set (+ test). |
| 7 | HIGH | RED proof vacuous (base note is an assertion, no runnable result); "forged" test only uses `auth_scope:"unknown"`. | Runnable base-collector→consumer falsifier; adversarial cases: identity mismatch, wrong-type, control/blank, symlink/hardlink, stdout-injection, service-cred-stays-unbound. |

**Gate:** S2 blocked until the fix lands; I re-audit (Sol) the fixed diff + run the
authoritative full regression before committing/merging S2. Round 2 of S2's diff review
(3-round cap); if any finding recurs in the re-audit, escalate (change design / to the user).
