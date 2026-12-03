# REVIEW-013 — PLAN-003 recursive-enum-sweep, independent peer round 1 (03DEC2026)

**Reviewer:** Codex `gpt-daybreak-blue-latest` (cyber Tier-2), `xhigh`, read-only,
file handoff (`/home/net0ruser/.claude/skills/dev-methodology/scripts/peer-review.sh`).
**Artifact reviewed:** `docs/plans/PLAN-003-03DEC2026-recursive-enum-sweep.md` (S1–S3).
**Verdict:** REVISE. 3 BLOCKER + 3 HIGH. All accepted — folded into the plan this round.

## Disposition (lead = me; orchestrator fold)

| # | Sev | Finding (abridged) | Disposition |
|---|-----|--------------------|-------------|
| F1 | BLOCKER | Lockout governor not lockout-safe: threshold off-by-one; parallel hosts + WinRM→SSH fallback mean one accountant decision ≠ one wire attempt; a guessed default of 3 isn't "safe" under zero inference. | **ACCEPT.** Revise D-S3.3: **fail-closed for unknown accounts**; `--lockout-threshold K` = the *known* AD policy, allow ≤ K−1 **failed** attempts/account; **reserve budget atomically before every real password/hash auth**; **serialize per-account** during propagation (cross-account parallelism still fine); gate/count at **wire-attempt** granularity incl. the WinRM→SSH fallback. New concurrency + fallback wire-attempt tests. |
| F2 | BLOCKER | Resume ledger `(host,account)` can't restore the accountant, suppresses a 2nd secret for a user, per-wave-only write leaves a crash window, corrupt→fresh re-hits hosts + resets lockout. | **ACCEPT.** Revise D-S3.5 to an **attempt journal**: write **before dispatch and after outcome**, fields = `cred_id, account scope/identity, host, transport, reservation, outcome, failure_count, owned_wave`. **Pessimistic** on unresolved reservations at resume. Corrupt state under `--propagate` **fails closed** (operator must `--reset`), never silent fresh. |
| F3 | BLOCKER | Chosen harvester (parse existing output) has **no matching producer**: battery omits `password-scrape.sh`; `juicy-files` prints filenames+samples, not full key blobs; `Invoke-PrivEscEnum` reports credential *presence*, not NT hashes/`$krb5*$`. Synthetic fixtures would pass vacuously. | **ACCEPT + §9 sharpening.** **Flip D-S2.2 to structured, framed collector emission** (`HARVEST\|<kind>\|…`): wire `password-scrape.sh` into the battery; add a **bounded multiline private-key extractor**; harvest only credentials **found in readable artifacts** (keys, scraped secrets, config/unattend-embedded creds/hashes). **Explicitly NOT** active credential dumping (no secretsdump/SAM/LSASS) — that is credential theft beyond aranum's §9 enumeration mandate, so the "NT-hash via Invoke-PrivEscEnum" claim is **dropped/rescoped** to hashes present in readable files. Test the *real* collector output through `harvest_tree()`. |
| F4 | HIGH | `local-enum` is fine for S1 single pass but not wholesale as the recursion executor: `resolve_cred` collapses multiple secrets/user to the first; `main()` returns 0 regardless of auth; repeat attempts overwrite the host artifact dir; targeting only SKIPPED(no-creds)+new **excludes unowned AUTH_FAIL hosts** (the prime reuse targets); **REMOTE_ERR = authenticated** → owned. | **ACCEPT.** Revise D-S3.1/3.2 to a **cred_id × unowned-host cell adapter**: one stable cred per cell, **isolated per-cell artifact dirs**, immediate `_meta.json` outcome ingestion, explicit **ownership predicate = {OK, authenticated REMOTE_ERR}**, retry **every** discovered-but-unowned host (incl. prior AUTH_FAIL) with each untried `cred_id`. |
| F5 | HIGH | "Newly discovered hosts" has no producer — discovery runs once in S1; nothing grows the `discovered` set. | **ACCEPT.** New-host discovery **default OFF**; optional `--rediscover` **rescans only the original authorized CIDR/list** (never outside the operator's declared scope) between waves and unions the inventory; in-scope candidate extraction rejects anything outside scope. Add a host-B-enters-later-wave test. |
| F6 | HIGH | RED proofs artificial/incomplete: a manufactured PLAN omission isn't an absent-capability proof; harvester fixtures don't prove producer compatibility; lockout test proves the wrong boundary; max-waves proves the cap not fixed-point; resume lacks crash/corrupt/multi-secret/concurrent cases. (PRE-2 handling correct.) | **ACCEPT.** All RED proofs → **base-SHA capability failures**; add **collector→harvester integration** RED; assert **exactly two** failing attempts allowed at K=3; assert the two-host fixture **stops on the first no-change wave before max-waves**; add crash / corrupt-ledger / multiple-secrets / concurrent-account resume tests. |

## Confirmed sound (no change)
- `nmap-parse.py --json` → `local-enum --from-inventory` genuinely connects (schema,
  port→pathway map, single-pass path).
- `local-enum.main(argv)` is sound for **S1's single pass**.
- Battery assembly `( <script> ) </dev/null` per segment is control-flow safe (contains
  inner `exit`).
- `--propagate` gate + `--max-waves` hard bound are sound; wave-based recursion stays
  preferred over an event queue once accounting/state are fixed.

## Gate outcome
- **S1 gate: GREEN** — no S1 design finding; only F6's S1 RED-proof method is fixed
  (use the base-SHA "sweep absent" capability failure, not a manufactured PLAN omission).
  **S1 proceeds to execution.**
- **S2 + S3 gate: revised this round, then re-reviewed** before their execution (the
  BLOCKERs were structural; a round-2 peer pass on the revised S2/S3 design confirms the
  fixes before any S2/S3 code). Raw review: `/tmp/codex-out/plan003-review_20261203_020805_1991013.md`.
