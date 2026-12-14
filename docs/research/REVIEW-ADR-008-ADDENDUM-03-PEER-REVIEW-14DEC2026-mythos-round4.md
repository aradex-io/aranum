# Round-4 peer review — ADR-008 as amended by ADDENDUM-01 + 02 + 03

**Date:** 14DEC2026
**Reviewer:** Daybreak Blue (Mythos) high (codex `gpt-daybreak-blue-latest`)
**Target:** ADR-008 (f7e1536) + ADDENDUM-01 (f40daf4) + ADDENDUM-02 (acc441f) + ADDENDUM-03 (947a2b2) + P5 rev4 brief (4d51e97)
**Verdict:** REJECT (one-defect — count math; substantive design ACCEPT)
**Immutability:** §7 — this review is not amended; corrections flow into a round-5 artefact

---

## Summary

**11 CLOSED / 2 NARROWED-CLOSED / 0 PARTIALLY CLOSED / 1 STILL OPEN / 0 DEFERRED / 1 CLEARED**

ADDENDUM-03 closes the substantive design defects (all 7 round-3 PARTIAL + all 4 contract contradictions + CLEARS the §9 cron-digest concern) without introducing any new OPSEC violation. The REJECT verdict is driven solely by RV-1: rev4's commit-count math is still wrong (lists 15 S1 commits, totals to 34, but header claims 33).

Trajectory: 19 → 10 → 7 PARTIAL → 1 STILL OPEN (a trivial count fix). The methodology is working; one count erratum stands between the brief and ACCEPT.

## Per-defect verdicts

### M-05 — Windows FileShare concurrency
**VERDICT: CLOSED**
**JUSTIFICATION:** ADDENDUM-03 §3.1 eliminates shared Windows writers by serializing wrappers per host-slug while allowing different hosts to use distinct sidecars.

### M-09 — Windows egress mechanism
**VERDICT: NARROWED-CLOSED**
**JUSTIFICATION:** ADDENDUM-03 §3.2 honestly defers Windows live-egress proof to v0.38.0 S3 and substitutes a decidable gated-source audit for v0.37.0.

### Q-03 — host-slug CON.txt + case-fold
**VERDICT: CLOSED**
**JUSTIFICATION:** ADDENDUM-03 §3.3 checks the basename stem so names such as `CON.txt` are rejected and uses `casefold()` for slug and metadata comparison.

### C-18 — host identity precision
**VERDICT: NARROWED-CLOSED**
**JUSTIFICATION:** ADDENDUM-03 §3.2 retains precise Windows gate requirements while explicitly inheriting M-09's live-egress-proof deferral.

### C-19 — raw-secret contract
**VERDICT: CLOSED**
**JUSTIFICATION:** ADDENDUM-03 §3.4 removes `digest=` and limits finding triggers to the path, finding class, and match count.

### P-01 — ABNF IPv6 + host binding
**VERDICT: CLOSED**
**JUSTIFICATION:** ADDENDUM-03 §3.5 adds an IPv6 production and explicitly distinguishes raw `--host`/BEGIN identity from the encoded on-disk host slug.

### CC-1 — Linux linenum.txt vs §3.9-7 wrapper-results.log
**VERDICT: CLOSED**
**JUSTIFICATION:** ADDENDUM-03 §3.6 makes RESULT recovery platform-conditional: Linux uses `linenum.txt`, Windows uses `wrapper-results.log`.

### CC-2 — encoded-host vs --host raw
**VERDICT: CLOSED**
**JUSTIFICATION:** ADDENDUM-03 §3.5 explicitly binds `--host` and BEGIN to the operator-supplied form while defining the disk slug as a separate encoded value.

### CC-3 — FileShare.Read vs concurrent writers
**VERDICT: CLOSED**
**JUSTIFICATION:** ADDENDUM-03 §3.1 makes `FileShare.Read` compatible with the design by prohibiting simultaneous writers to the same per-host sidecar.

### CC-4 — cron digest vs fingerprint removal
**VERDICT: CLOSED**
**JUSTIFICATION:** ADDENDUM-03 §3.4 removes the bare cron digest, restoring consistency with fingerprint-channel removal.

### §9-NEW (cron digest)
**VERDICT: CLEARED**
**JUSTIFICATION:** ADDENDUM-03 §3.4 removes the derived-secret digest and retains only non-derived operational metadata.

### RV-1 — rev4 commit count
**VERDICT: STILL OPEN**
**JUSTIFICATION:** Rev4's "Correction: commit count" enumerates 15 S1 commits, not 14, so the total remains 34 rather than the asserted 33 at the end of that section.

### RV-2 — C1 Linux sidecar
**VERDICT: CLOSED**
**JUSTIFICATION:** Rev4 S1-C1 specifies one Linux `linenum.txt` stream and expressly removes the Linux `wrapper-results.log` sidecar.

### RV-3 — C3 FileShare.Read concurrency
**VERDICT: CLOSED**
**JUSTIFICATION:** Rev4 S1-C3 retains `FileShare.Read` only with per-host serialization and no competing writer.

### RV-4 — C33 Windows egress infeasibility
**VERDICT: CLOSED**
**JUSTIFICATION:** Rev4 C33 replaces the infeasible Windows live-egress mechanism with `tests/opsec/windows_source_audit.py`, matching ADDENDUM-03 §3.2.

## §9 OPSEC audit on ADDENDUM-03 itself

- **New target-side write: NO** — evidence remains confined to the operator-selected run directory.
- **Exfiltration or phone-home: NO** — no upload mechanism is introduced, and the derived digest is removed.
- **Persistence: NO** — no service, scheduled task, run key, or equivalent persistence is added.
- **Global output path: NO** — outputs remain under `$ARANUM_RUN_DIR/<host-slug>/`.
- **Detection evasion: NO** — no AMSI, ETW, EDR, logging, or monitoring bypass is introduced.

## Final verdict

**REJECT.**

ADDENDUM-03 closes or appropriately narrows every scoped design and §9 item without introducing a new OPSEC violation. However, the round-4 criteria are conjunctive, and RV-1 remains open: rev4 itself lists 15 S1 commits and therefore still contains 34 total commits, despite concluding that the total and header should be 33. The execution brief needs a count-only erratum before P5 begins.
