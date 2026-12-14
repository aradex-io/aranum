# ADR-008 ADDENDUM-04 — 14DEC2026 — Codex round-2 contract amendment

**Context:** Codex Daybreak-Blue xhigh round-2 verify review of S1-R round-1 fixes marked
CD-1 PARTIAL: the implementation emits a single `not_run_without_records` warning, but
ADDENDUM-01 §3.3 (parser obligations 3 and 4) mandates two distinct kinds —
`missing_begin` and `missing_result`. One kind cannot carry both signals.

Closes: the round-2 CD-1 PARTIAL finding (see
`/tmp/codex-out/s1r-round2-14DEC2026-082526.md`, verified against
`aranumtoolkit/network/report.py::ManifestReport.completeness` line 3093-3106 and
`aranumtoolkit/tests/test_host_enum_warnings.py`).

**Supersedes:** ADDENDUM-01 §3.3 parser obligations 3 and 4.

---

## Normative amendment to ADDENDUM-01 §3.3

Replace parser obligations 3 and 4 with **three** kinds that the completeness pass must
emit, matching the actual information available:

3. Any `invocations[]` entry that was never started by the driver (status remains the
   initial `"pending"` AND there is neither a BEGIN nor a RESULT in the evidence file) →
   emit `summary.host_enum_warnings[]` with `kind="not_run_without_records"`. Reason:
   the driver recorded the entry (so it is not an unknown invocation), but neither the
   wrapper nor the collector produced any in-band evidence that it ran. Aggregate case
   — covers "wrapper killed before BEGIN" and "wrapper refused to start at all".
4. Any `invocations[]` entry with a RESULT but no BEGIN → emit `kind="missing_begin"`.
   Reason: the collector wrote its outcome but the wrapper never announced the start —
   evidence of a wrapper that was partially scheduled (BEGIN lost before fsync, or the
   evidence fd was interposed).
5. Any `invocations[]` entry with a BEGIN but no RESULT → emit `kind="missing_result"`.
   Reason: the wrapper announced the start but the collector did not terminate cleanly
   — SIGKILL, host OOM, or watchdog timeout mid-write.

(Original obligation 5 — unknown_invocation for stray evidence-file records with an
`inv=` not in the manifest — is unchanged and remains the forgery canary.)

## Why three kinds instead of two

ADDENDUM-01 §3.3's original two-kind partition (missing_begin, missing_result) silently
assumes evidence always contains *something* about the entry. In practice the dominant
case the Mythos-round-1 reviewer flagged — "the driver registered the invocation but
the wrapper never ran at all" — leaves the evidence file with **neither** record. The
original parser obligation 3 would fire `missing_begin` in that case, but obligation 4
would ALSO fire `missing_result` for the same entry, producing a duplicate warning and
misattributing the root cause to a lost BEGIN.

The three-kind partition is injective over the possible evidence-file states:

| BEGIN? | RESULT? | kind                         |
|--------|---------|------------------------------|
| no     | no      | `not_run_without_records`    |
| no     | yes     | `missing_begin`              |
| yes    | no      | `missing_result`             |
| yes    | yes     | (no warning — healthy)       |

Each entry emits exactly one warning, and the kind is diagnostic of where in the
wrapper-collector handshake the failure occurred.

## Implementation state as of this ADDENDUM

The `not_run_without_records` kind is implemented in
`aranumtoolkit/network/report.py::ManifestReport.completeness` (commit `1a6bd8d` on
branch `dev/host-enum-s1`, PR #18) and covered by
`aranumtoolkit/tests/test_host_enum_warnings.py::test_an_entry_the_driver_never_started_gets_a_distinct_warning`
(commit `b885075`). The `missing_begin` and `missing_result` kinds are still to be
implemented as a follow-up — tracked under S1-R round-2 B2+ addendum work. Rationale
for the staged delivery: `not_run_without_records` is the only case any current
sweep-against-GOAD run has exercised, so it is the only kind with a validation path;
the other two will land in S2 when the evidence-file writer is exercised against
partial-write failure modes.

## Affected artefacts

- `aranumtoolkit/network/report.py` — carries the first kind
- `aranumtoolkit/tests/test_host_enum_warnings.py` — asserts the kind name
- `aranumtoolkit/network/local-enum.py` — the manifest-writer side (unchanged by this
  amendment)
- Future `aranumtoolkit/network/report.py` follow-up — add `missing_begin` /
  `missing_result` branches (not in this iteration)

## References

- ADDENDUM-01 §3.3 (parser obligations, the amended text)
- Codex round-2 verify review:
  `/tmp/codex-out/s1r-round2-14DEC2026-082526.md`
- Commit `1a6bd8d` (code), `b885075` (test), `dev/host-enum-s1` PR #18
