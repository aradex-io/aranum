# PLAN-007 — host-enum cycle (v0.37.0)

**Date:** 13DEC2026
**Branch:** `dev/host-enum-cycle`
**Target release:** v0.37.0 (MINOR — new live-sweep lane for 21 Linux + 18 Windows host-enum scripts; parity with the network v8 sweep)
**Status:** Phase 1 triage (gaps ranked + HONEST-SKIP boundaries) — open

## Prior-phase inputs

- **Phase 0 gap analysis** (author): `docs/research/REVIEW-HOSTENUM-13DEC2026-v0.36.31-coverage.md` (25.7 KB, 24 items P0..P3). Commit `1408ece`.
- **Phase 0 → Phase 1 gate** (Codex xhigh peer review, independent): `docs/research/REVIEW-HOSTENUM-PEER-REVIEW-13DEC2026-codex.md`. Verdict **REJECT as-is** — 16 missing bug classes, 18 optimistic coverage claims refuted, 15 OPSEC violations in current Phase 5 run shape. Commit `9572e78`.

The Phase 1 ranked list below is the **author Phase 0 ranking re-scored against Codex's findings**. Where they disagree, Codex wins — the author doc is first-pass gap identification; Codex walked every script at xhigh and verified against actual source.

## Owner decisions in force (D1..D4)

| # | Decision | Status |
|---|---|---|
| D1 | v0.37.0 as cycle cut tag | approved |
| D2 | libvirt Win2022 Core VM — provisioned in this cycle | approved |
| D3 | Peer review (Codex xhigh) at both Phase 0 and Phase 4 | approved |
| D4 | Phase 0 first (gap analysis before PLAN-007 scaffold) | done — PLAN-007 is this file |

New owner decisions proposed at the end (D5..D8) ahead of Phase 2 sprint split.

---

## 1. Ranked gaps (merged + re-ranked post-Codex)

### P0 — must land before any Phase 5 live sweep

OPSEC/correctness blockers. If any P0 is unresolved, Phase 5 is blocked.

- **P0-A OPSEC §9 compliance — default target mutation.** Remove all default target writes:
  - `imds-check.sh` token-issuing HTTP `PUT` (lines 53–66) → gated behind explicit `--imds-probe` flag; default lane reads metadata only.
  - `Get-UnquotedServices.ps1` real file create/delete (lines 15–22) → gate behind `-ProbeWrite` flag; default ACL-only.
  - `Get-WritablePathDirs.ps1` real file create/delete (lines 11–18) → same treatment.
  - `Invoke-PrivEscEnum.ps1` PATH write probe (lines 215–225) → removed from composite or gated.
  - Source: Codex §7 (15 violations), author P0-4 (acknowledged two credential modes but did not pull them out of default lane).

- **P0-B OPSEC §9 compliance — automatic secret transfer.** No raw secret bytes in standard output or auto-transfer via `ARANUM_HARVEST_FD` by default:
  - `creds-hunt.sh` bare mode + `--battery-safe` harvest FD → metadata-only in default lane; harvest lane behind `--harvest` flag and documented secret-storage path.
  - `key-harvest.sh` → BEGIN+END validation, metadata-only result; no auto FD transfer.
  - `juicy-files-hunt.sh` → redact matching lines (print only key/path/hash, not value).
  - `linenum-fast.sh` → redact history/config matches.
  - `thickclient-hunt.sh` → redact FileZilla/VPN/DB/app config lines.
  - `Get-GPPCPassword.ps1` → redact `cpassword` (currently prints full decryptable value, lines 55–60).
  - `Get-LAPSPassword.ps1` → redact cleartext LAPS passwords.
  - `Get-StoredCreds.ps1` → redact AutoLogon, PuTTY, WinSCP, Wi-Fi, web.config, history (lines 39–101).
  - `Get-ThickClientEnum.ps1` → redact matching config-secret lines.
  - `Invoke-PrivEscEnum.ps1` → redact AutoLogon/app-config secrets.
  - Source: Codex §7 (14 of 15 violations), Codex §1 M1+M2 (missing bug classes).

- **P0-C Execution-result envelope — no silent `exit 0`.** Every collector emits a terminal `RESULT` record distinguishing:
  - `completed` (ran, clean or findings) · `skipped_not_applicable` · `skipped_dependency` · `error` · `timeout`
  - Replaces the `bulk-enum-linux.sh` forced `exit 0` at lines 378–391 (Codex M14).
  - Replaces the `host-posture.sh` collapse of `systemctl` errors to "inactive" (lines 69–76), the `Get-LAPSPassword.ps1` search-exception-to-"no LAPS-readable" (lines 68–106), and the `sudo-enum.sh` four-cases-into-one collapse.
  - Source: Codex §1 M14, §4 P0-must-add-2.

- **P0-D Effective-rights ACL correctness (Windows).** Rewrite allow-only substring ACL checks with real effective-rights evaluation (expand group SIDs, resolve deny-before-allow by ACE order *and* object scope, intersect with caller token):
  - `Get-ADCSMisconfig.ps1` "conservative deny-wins" (lines 46–65) — broad deny currently suppresses matching allows regardless of ACE order/scope.
  - `Get-NamedPipes.ps1` (lines 40–67) — allow-only; also fixes the **inverted impersonation model** (M7: writable client pipe ≠ privileged-server impersonation).
  - `Get-ScheduledTasks.ps1` (lines 27–51) — deny/effective-rights ignored, also parses `Action.Execute` only (M8: payload in `Arguments` missed).
  - `Get-ServiceMisconfig.ps1` (lines 71–78) — looks for raw `WD`/`BU`/`AU` substrings; does not decode `SERVICE_CHANGE_CONFIG` or apply deny ACEs.
  - `Get-UnquotedServices.ps1` / `Get-WritablePathDirs.ps1` — ACL not normalized; env vars not expanded.
  - Source: Codex §1 M5+M7+M8, §4 P0-must-add-3.

- **P0-E Candidate vs confirmed semantics.** Version/presence/policy-hint findings must be `verdict: candidate` (severity capped at medium), not `confirmed` critical:
  - `overlayfs-check.sh` currently prints `CRITICAL ... vulnerable` from hard-coded Ubuntu ABI ranges even when overlayfs/userns unavailable (lines 15–38).
  - `pwnkit-check.sh` version window; `looney-check.sh` version window; `io-uring-check.sh` surface candidate; `Get-PrintNightmare.ps1` policy-only (M10).
  - Author P0 list already mentions scoring but allows CRITICAL severity for version matches — Codex corrects: version/policy alone = candidate.
  - Source: Codex §1 M10, §4 P3-4-is-false.

- **P0-F Fix actual run topology — dedicated-script vs composite lanes.** Author Phase 0 undercounted composite coverage:
  - Linux `bulk-enum-linux.sh --with-battery` already runs 15 of 21 standalones (lines 57–74): pwnkit, looney, overlay, caps, writable, groups, sudo, SUID, cron, apt, io_uring, container, proc, creds, key-harvest. With default `linenum-fast.sh` + optional posture, 17/21 have a runner path. Only 4 truly orphan: IMDS, juicy, namespaces, thickclient.
  - Windows `bulk-enum-windows.py` default payload is `Invoke-PrivEscEnum.ps1` (lines 126–129), not ORPHAN. 16/18 dedicated scripts lack runner wiring.
  - Phase 5 run shape must choose: **A** dedicated-scripts lane (exclude composite) or **B** composite lane (exclude dedicated subset) — not both at once (otherwise findings duplicate). Codex recommends **A**: dedicated + posture; retain composite only as separate smoke lane.
  - Source: Codex §6 Wrong-1+Wrong-2.

- **P0-G Fix invalid `auto-enum.sh --with-posture` entry point.** `report-dashboard.py` advertises this command at line 5081; the actual parser in `auto-enum.sh` (lines 159–194) rejects the flag. `local-enum.py` is the real forwarder (lines 907–924, 937–960). Phase 5 doc must use the real entry point; dashboard text must be corrected.
  - Source: Codex §6 Wrong-7 (dashboard-integration-gap claim mislabeled as valid).

- **P0-H Dedup key — canonical identity.** Finding dedup key is:
  ```
  SHA256(scope_identity || class_id || entity_type || entity_key || public_evidence_fingerprint)
  ```
  **Keep host identity in the key** for host-scoped findings; strip it only when `scope == "domain"`. `entity_key` examples: canonical path, service name, scheduled-task path, cert-template DN, group/privilege name, CVE+package identity, socket path, AD GUID/DN.
  Dashboard grouping uses `(class_id, scope)` and computes the affected-host set from canonical per-host findings.
  Secrets must **never** participate as plaintext in the hash — use opaque `secret_ref` or a keyed fingerprint stored outside ordinary artefacts.
  - Source: Codex §8.2 (reworks author P0-2 "strip IP/hostname before compare").

- **P0-I Per-host vs grouped findings — persisted-truth = per-host.** Per-host/per-entity findings are the stored truth; grouped findings are a materialized dashboard view, not a separate persisted type. Grouping key is `(class_id, scope)`; the affected-host set is derived.
  - Source: Codex §8.1. This resolves the owner's "per-host results vs grouped results for shared findings" question definitively.

- **P0-J Script result accounting in dashboard — don't hide ERR.** Posture-%, oracle-%, and run-% must either include `error`/`timeout`/`skipped` in the denominator or publish separate counters. Current `report-dashboard.py` denominator at lines 4991–4999 counts only PASS/FAIL/WARN — one PASS + 40 ERRs reads 100% (M15).
  - Source: Codex §1 M15.

### P1 — must land before Phase 6 regression tests

Correctness/quality issues that block the "prove material benefit" phase but don't gate OPSEC.

- **P1-1 Host-only findings not in port table.** Host pages count findings but `linenum`/`winenum` findings have no port row and no finding-detail band (`report-dashboard.py` host renderer lines 1835–1899). Add dedicated host-enum section.
- **P1-2 Dashboard `data.json` search export drops evidence** (M16). Findings carry `line`; `data.json` exports `f.get("text")` — search returns empty-line matches. `report-dashboard.py` lines 2795–2806 vs `report.py` lines 591–606.
- **P1-3 Per-collector exit-code accounting** (M14). `bulk-enum-linux.sh` lines 378–391 forces `exit 0`; per-script exit code is lost. Run each collector in isolated wrapper with its own timeout/stdout/stderr/exit code.
- **P1-4 Parser/precedence defects** (M13). `proc-hardening-check.sh` lines 62–66: `[ -z "$ctx" ] || [ "$ctx" = unconfined ] && flag ...` can flag empty/unreadable context as unconfined. Cron/systemd path parsing discards quoted/space paths.
- **P1-5 Error-to-clean conversion** (M9). Beyond P0-C, document all current error-swallow paths: LAPS search → clean, `systemctl` error → inactive, missing SMB cmdlet → `$null` → signing-not-required, sudo errors → no-privileges.
- **P1-6 Structured metadata corruption.** `creds-hunt.sh` lines 188–216 resets `scope=unknown`/`domain=` before emission. Fix before routing creds-hunt into anything.
- **P1-7 Extractor completeness.** `key-harvest.sh` BEGIN-without-END accepted (lines 87–108); `MAX_FILES` truncation (lines 111–112) causes false negatives.
- **P1-8 Overlap matrix missing rows.** Codex §5 lists 12 overlap misses; of particular import: `host-posture.sh` overlaps sudo/linenum/cron/container/namespaces/proc_hardening; Windows AlwaysInstallElevated overlap row missing; `Invoke-PrivEscEnum.ps1` overlaps 8 dedicated scripts.
- **P1-9 ADR-005 finding contract.** Author P0-1 "marker registry" demoted — must come **after** semantic predicates fixed, otherwise you freeze false positives. Write ADR-005 with the schema from Codex §8.1 + oracle contract per script from §8.4.
- **P1-10 HONEST-SKIP boundary** (see §2 below). Author Phase 0 had HONEST-SKIP conflating clean/skip/error.

### P2 — must land before Phase 7 benefit proof

Coverage expansions, cross-cutting correctness. Don't gate release but close the loop on what the cycle is for.

- **P2-1 ACL provenance / effective-right reporting in find/stat output** (author P2-5 reworded per Codex — `-w` already uses kernel effective access).
- **P2-2 Named-pipe threat model doc** — rewrite `Get-NamedPipes.ps1` purpose + add candidate class covering attacker-owned-server + privileged-client coercion chain.
- **P2-3 Overlap-matrix misclassifications** — fix `Get-PrintNightmare.ps1` category (currently under "Kernel CVE triage"; belongs under Spooler/coercion/posture); separate PwnKit+Looney (userspace packages) from kernel CVEs.
- **P2-4 Fixture class specificity** (author P0-3 refined). Plants must be script-class-specific — a Linux cpassword-shaped file does **not** test the Windows GPP collector.
- **P2-5 ADCS exploitability prerequisites** — ESC1/2/4 checks need published-template evidence, approval/signature gate evaluation, current-user reachability (M6).
- **P2-6 Token-privilege exploitability map** — remove `SeShutdownPrivilege`, `SeChangeNotifyPrivilege` from exploitable set (Get-TokenPrivileges.ps1 lines 12–30); use locale-independent privilege state.
- **P2-7 SUID vs SGID separation** — `suid-gtfobins.sh` promotes SGID and non-root-owned binaries to root-SUID class (lines 14–24).
- **P2-8 `linenum-fast.sh` role decision** — either decompose into stable check IDs or exclude it when dedicated scripts run (currently overlaps thickclient, creds, juicy, keys).

### P3 — nice-to-have, can defer to v0.37.1

- **P3-1 Author P3-4 removed** — "specific" CVE scripts remain version heuristics; no promotion from heuristic to specific.
- **P3-2 Author P3-5 removed** — `Get-NamedPipes.ps1` already translates SIDs (lines 29–34); real defect is M7 (inverted threat model, P0-D).
- **P3-3 Author P3-6 partial** — `linenum-fast.sh` already disables color off-TTY (lines 15–21); keep for other scripts.
- **P3-4 Encrypted-LAPS wording in Phase 0 doc** — Codex notes Windows LAPS AD encryption uses CNG DPAPI against an authorized security principal, not a generic DPAPI backup key at the DC. Fix wording.
- **P3-5 Marker-to-rule documentation** (author P0-6 demoted). Document only once schemas + predicates settle.

---

## 2. HONEST-SKIP boundary (normalized per Codex §8.3)

The author Phase 0 doc conflated three states. PLAN-007 separates them:

### `skipped_not_applicable` — HONEST-SKIP

Genuinely inapplicable:

- ADCS/LAPS/GPP on a host confirmed **not domain-joined**.
- ADCS where the domain has no certificate-template / CA infrastructure.
- `imds-check.sh` on a host confirmed **not a cloud instance**.
- Platform-specific check on the wrong platform (e.g. Linux `suid-gtfobins.sh` on Windows fixture).

### `completed` with zero findings — CLEAN RESULT, not skip

The check ran, the predicate evaluated, nothing matched:

- No `cpassword` in reachable SYSVOL.
- No readable LAPS password after a **successful** LDAP search.
- No container / Kubernetes token.
- No thick-client applications.
- No writable pipe / task / service / file.
- Spooler stopped.
- No `SeImpersonatePrivilege`.
- No cloud credential file.
- User-namespaces unavailable.

### `error` or `timeout` — not skip, not clean

- Required command missing on a fixture **intended** to test that script.
- LDAP / SYSVOL access failure (connectivity, auth, binding).
- `systemctl` / CIM / SMB configuration query failure.
- Invalid / missing `ARANUM_HARVEST_FD` when the selected contract requires it.
- Timeout, parse failure, incomplete result framing.

### Candidate (not HONEST-SKIP)

Version-only / policy-only / presence-only signals land as `verdict: candidate`, not HONEST-SKIP, not confirmed.

---

## 3. Phase 2 sprint split (preview — scaffolded in next phase)

PLAN-007 phases map to tasks `#148..#154`. Proposed sprint split (owner to confirm at Phase 2 entry):

| Sprint | Scope | P-items | Est. commits |
|---|---|---|---|
| **S1** | Execution-result envelope + `exit 0` kill | P0-C, P1-3 | 6–10 |
| **S2** | Default-lane OPSEC strip (write-probe gating + raw-secret redaction) | P0-A, P0-B | 10–14 |
| **S3** | Windows effective-rights ACL rewrite | P0-D | 6–8 |
| **S4** | Candidate/confirmed semantics + severity cap | P0-E, P1-6, P1-7 | 4–6 |
| **S5** | Run topology + entry point fix | P0-F, P0-G, P1-8 | 3–5 |
| **S6** | Dedup key + per-host-vs-grouped contract + ADR-005 | P0-H, P0-I, P1-9 | 4–6 |
| **S7** | Dashboard: host-enum section, data.json search fix, ERR denominator | P0-J, P1-1, P1-2 | 4–6 |

P2/P3 items roll into v0.37.1 unless owner elects to expand scope.

---

## 4. New owner decisions requested (D5..D8)

Carried into Phase 2 — Phase 1 does not resolve these; it flags them.

| # | Question | Default recommendation |
|---|---|---|
| D5 | Default-lane shape — (A) dedicated scripts + posture, (B) composite only, (C) both (duplicate accepted)? | **A** per Codex §8.5 point 4. |
| D6 | OPSEC flag naming — `--probe-write`, `--harvest`, `--imds-probe`? | Match aranum §9 pattern: `--write`, `--exploit`, `--rce`. Use `--write` for write-probes; `--harvest-fd` for secret transfer; `--imds-probe` as new flag. |
| D7 | S2 redaction mechanism — redact in-script vs redact in post-processor? | **In-script** — otherwise the raw secret still exists on-disk/in-pipe between the collector and the redactor. |
| D8 | Scope-split within v0.37.0 — ship P0 only and defer P1 to v0.37.1, or ship P0+P1 as one cut? | **P0+P1 as one cut** — P1 includes dashboard pieces that depend on P0 schema changes; splitting creates a half-wired intermediate. |

---

## 5. Done-when (Phase 1 exit)

- [x] Codex xhigh peer review committed (`9572e78`).
- [x] Author Phase 0 ranking re-scored against Codex findings.
- [x] HONEST-SKIP / clean / error / candidate boundary normalized.
- [x] Sprint split preview sized.
- [x] D5..D8 flagged for owner at Phase 2 entry.
- [ ] Phase 2 — Phase 1 gate: author confirms the ranked list; owner rules on D5..D8; Phase 2 opens.

## 6. References

- `docs/research/REVIEW-HOSTENUM-13DEC2026-v0.36.31-coverage.md` — author Phase 0 (1408ece)
- `docs/research/REVIEW-HOSTENUM-PEER-REVIEW-13DEC2026-codex.md` — Codex xhigh peer review (9572e78)
- `CLAUDE.md` §9 (OPSEC invariants), §3 (commits), §7 (dated-artefact immutability)
- Global CLAUDE.md 16NOV2026 directive: "A failure or floor result is a design problem to hack, not a verdict."
