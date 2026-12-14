# Round-3 peer review — ADR-008 as amended by ADDENDUM-01 + ADDENDUM-02

**Date:** 14DEC2026
**Reviewer:** Daybreak Blue (Mythos) high (codex `gpt-daybreak-blue-latest`)
**Target:** ADR-008 (f7e1536) + ADDENDUM-01 (f40daf4) + ADDENDUM-02 (acc441f) + PLAN-007 P5 brief rev3 (10734c1)
**Verdict:** REJECT
**Immutability:** §7 — this review is not amended; corrections flow into a round-4 artefact

---

## Summary

| Verdict | Count |
|---|---|
| CLOSED | 2 |
| NARROWED-CLOSED | 2 |
| PARTIALLY CLOSED | 7 |
| STILL OPEN | 0 |
| DEFERRED | 0 |

Trajectory: round-1 19 CONFIRMED/PLAUSIBLE → round-2 10 open → round-3 2 CLOSED + 2 NARROWED-CLOSED + 7 PARTIALLY CLOSED. Convergence slowed; each remaining defect is now a specific technical contract issue that needs a targeted fix rather than a scope reduction.

Additionally, round-3 surfaced **4 new contract contradictions** between ADR-008 + ADDENDUM-01 + ADDENDUM-02 and the P5 rev3 brief, plus **1 new §9.1 concern** (unsalted cron-body digest is a derived-secret metadata channel of exactly the kind ADDENDUM-01 §2.1 removed).

## Per-defect verdicts

### M-01 — ABNF `rc=int` rejects timeout `rc=-`

**VERDICT: CLOSED**
**JUSTIFICATION:** ADDENDUM-02 §3.1 defines `rc-value = int / "-"`, requires `rc=-` for timeout and launch failure, and binds the corresponding RESULT semantics.

### M-05 — Windows evidence topology contradiction (§3.4 vs §3.5)

**VERDICT: PARTIALLY CLOSED**
**JUSTIFICATION:** ADDENDUM-02 §3.2 cleanly separates the Windows control sidecar from the findings stream, but its `FileShare.Read` handle denies concurrent writers rather than serializing them, invalidating the stated "concurrent wrappers serializing writes to the same wrapper-results.log are safe on NTFS" guarantee.

### M-08 — env-scrub strips gate variables

**VERDICT: CLOSED**
**JUSTIFICATION:** ADDENDUM-02 §§3.3 and 3.8 preserve both authorized feature-gate variables, scrub only named control-plane variables, retain validated HOME semantics, and split remote versus local `Get-StoredCreds` work.

### M-09 — platform-split egress proof

**VERDICT: PARTIALLY CLOSED**
**JUSTIFICATION:** ADDENDUM-02 §3.4 moves Windows collectors into a real Windows VM, but `netsh advfirewall` does not provide DNAT functionality and the hosts file cannot redirect arbitrary DNS, LDAP, SMB, and IMDS destinations to loopback counters — the stated Windows capture path is mechanically incorrect.

### M-10 — raw-secret emitter list incomplete + no silencer commit

**VERDICT: CLOSED**
**JUSTIFICATION:** ADDENDUM-02 §3.5 expands the inventory to all 14 identified emitters and mandates one helper commit plus 14 emitter-specific silencer-and-test commits before the invariant test.

### Q-01 — same-UID attacker hostile-collector residue

**VERDICT: NARROWED-CLOSED**
**JUSTIFICATION:** ADDENDUM-02 §§3.6 and 4.1 explicitly limit v0.37.0 to output-channel forgery resistance and defer same-UID filesystem, `/proc`, and `ptrace` authority attacks to a privilege-boundary ADR (v0.38.0 S4, ADR-010).

### Q-03 — host-slug edge cases

**VERDICT: PARTIALLY CLOSED**
**JUSTIFICATION:** ADDENDUM-02 §3.7 handles exact device names, case collisions, empty names, dot components, and trailing dots, but still accepts Windows-reserved forms such as `CON.txt` and `com1.anything` (Windows treats these as device files), and its `urllib.parse.unquote(slug) == meta["host"].lower()` comparison fails for case-folded non-ASCII hosts.

### C-04 — wrapper-authority boundary

**VERDICT: NARROWED-CLOSED**
**JUSTIFICATION:** ADDENDUM-02 §3.6 establishes manifest-bound wrapper records for the stated stdout/stderr-forgery boundary while expressly excluding authority attacks that require same-UID isolation.

### C-18 — host identity precision

**VERDICT: PARTIALLY CLOSED**
**JUSTIFICATION:** ADDENDUM-02 §§3.3 and 3.8 repair gate propagation and composite-subcheck precision, but §3.4's nonfunctional Windows redirection leaves the promised direct-egress proof incomplete.

### C-19 — raw-secret contract

**VERDICT: PARTIALLY CLOSED**
**JUSTIFICATION:** ADDENDUM-02 §3.5 schedules every identified emitter rewrite, but regex-only filtering cannot guarantee suppression of arbitrary short or unpatterned secrets, and the cron finding emits a bare SHA-256 digest derived from secret-bearing content — this is itself a derived-secret metadata channel.

### P-01 — ABNF publication

**VERDICT: PARTIALLY CLOSED**
**JUSTIFICATION:** ADDENDUM-02 §3.1 publishes substantially complete ABNF, but it calls `host` a URL-encoded host-slug while §§3.1 and 3.9 describe `--host <host>` as the canonical input, leaving raw IPv6 and other non-grammar host values ambiguous.

## Coherence check (ADR + ADDENDUM-01 + ADDENDUM-02 + P5 rev3)

Four contract contradictions found:

1. **Linux control records split.** ADDENDUM-02 §3.2 places Linux control records in `linenum.txt` (same file as findings, `exec 3>>`), while §3.9-7 unconditionally directs manifest status recovery to `wrapper-results.log` — a file that exists on Windows but not Linux per §3.2's own binding.
2. **Encoded-host vs `--host` raw.** The §3.1 encoded-host grammar `host = 1*(ALPHA / DIGIT / "-" / "_" / "." / "%")` conflicts with the raw-looking `--host <host>` interface in §§3.1 and 3.9-6, which accepts `foo.example.com` (raw) rather than `foo.example.com` URL-encoded — IPv6 literals `[2001:db8::1]` and other non-grammar hosts are ambiguous.
3. **Windows concurrency claim vs mode.** The Windows concurrency guarantee in §3.2 ("concurrent wrappers serializing writes to the same `wrapper-results.log` are safe on NTFS") contradicts its own `FileShare.Read` open mode, which denies additional `Write` openers.
4. **Cron digest vs fingerprint removal.** Section 3.5's unsalted cron-body SHA-256 digest contradicts ADDENDUM-01 §§2.1 and 4.2's assertion that fingerprint/derived-secret metadata remains removed from v0.37.0.

## P5 rev3 brief consistency

Four problems in the rev3 brief:

1. **Commit count wrong.** The brief contains 34 actual commits, not 32: 15 S1 commits (C1–C14 numbered in the brief, but C6a/C6b/C6c expand C6 to three while C7 replaces C8, net 15), 3 S2 commits (C15–C17), 15 S2-R commits (C18–C32), and 1 invariant test (C33). Summary math is wrong.
2. **Linux sidecar in C1.** C1 creates a Linux `wrapper-results.log` sidecar, whereas ADDENDUM-02 §3.2 and brief C10 specify a single Linux `linenum.txt` stream (with wrapper-held FD 3). Two sources of truth; brief and ADR disagree.
3. **Windows FileShare.Read in C3.** C3 repeats the ADDENDUM-02 `FileShare.Read` concurrency bug — it cannot satisfy the contract's concurrent-wrapper behavior as written.
4. **C33 egress mechanism infeasible.** C33 maps to §3.4 but cannot implement the specified Windows attempt counters through the stated firewall/hosts-file mechanism — a real packet-filter driver or WFP sink is needed.

C18–C32 map clearly to §3.5, but inherit §3.5's regex-only guarantee and bare-digest problem.

## §9 OPSEC audit

- **New target-side writes: NO** — §3.5 changes emitted findings; §3.9 retains explicit gating for the three write probes.
- **New exfiltration/derived-secret path: YES** — §3.5 exports an unsalted SHA-256 digest of a secret-bearing cron body for the cron finding-trigger, recreating offline-verifier metadata of the kind ADDENDUM-01 §2.1 explicitly removed.
- **New persistence: NO** — no persistence mechanism is introduced.
- **New global output paths: NO** — evidence remains beneath the operator-provided run directory.
- **New evasion: NO** — suspended process creation remains a containment mechanism, not AMSI, ETW, or EDR bypass.

The §3.5 cron SHA-256 is the single new §9.1 concern.

## Final verdict

**REJECT.**

ADDENDUM-02 closes the rc grammar, gate-variable, emitter-inventory, and scoped output-forgery defects (M-01, M-08, M-10 CLOSED; Q-01, C-04 NARROWED-CLOSED — all four items that ADR-002's narrowed-closed acceptance criteria require), but seven defects remain partially closed (M-05, M-09, Q-03, C-18, C-19, P-01) with specific technical blockers in the Windows FileStream.Read concurrency contract, Windows egress mechanism, host-slug matching rules, regex-only redaction guarantee, derived-secret digest in cron output, and ABNF host-binding ambiguity.

The rev3 brief contradicts the amended Linux topology (C1 sidecar vs §3.2 single-stream) and contains 34 rather than 32 commits. ADDENDUM-02 introduces a new §9.1-adjacent derived-secret channel (cron digest).

The stated acceptance criteria require M-05, M-09 CLOSED (not PARTIALLY CLOSED), Q-03 CLOSED, C-18 CLOSED or NARROWED-CLOSED (currently PARTIALLY CLOSED), and no new §9 violation. They are not met.

Recommended next step: ADDENDUM-03 (or targeted scope reduction) to close the 7 PARTIALLY CLOSED defects + 4 contract contradictions + cron-digest OPSEC regression. Convergence is still real (19 → 10 → 0 STILL OPEN), but partial-closure count climbed; the pattern now is "deep design residue inside each defect", not "whole defects uncovered", which suggests the design space of §3.4 (Windows egress) and §3.2 (Windows concurrent writers) is genuinely larger than v0.37.0 scope can comfortably hold.
