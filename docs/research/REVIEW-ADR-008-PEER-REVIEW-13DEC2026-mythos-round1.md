# Independent xhigh round-1 review — ADR-008 host-enum S1+S2 contract v2

**Review date:** 13DEC2026  
**Target:** `docs/adr/ADR-008-13DEC2026-host-enum-s1-s2-contract-v2.md`  
**Cycle:** v0.37.0 host-enum, Phase 4d  
**Gate verdict:** **REJECT**  
**Count:** **14 CONFIRMED defects; 5 PLAUSIBLE defects**  
**New CLAUDE.md §9 violation introduced:** **YES — §3.4 requires an ungated target-side secret temp file, violating §9.1**  
**Any ADR-007 defect still unclosed:** **YES — C-04, C-09, C-10, C-11, C-18, C-19, P-01, and P-03 remain unclosed or materially under-closed**

> **§7 immutability notice:** This is a dated review artefact. Do not amend it after publication; record corrections or re-review outcomes in a successor artefact.

## 1. Executive conclusion

ADR-008 correctly fixes several important ADR-007 failures: Bash exit-code capture, watchdog-vs-exit classification, the core PowerShell deadline sequence, slug canonicalization, bulk-enum tree detection, and the three current default write-probers. Removing the raw-secret transport is also a valid way to close C-12 through C-17 and P-04; this review does not reject the ADR for omitting a hardened replacement.

The ADR nevertheless must be rejected on its own §6 correctness grounds:

1. The purported nonce authority boundary does not exist. Both supplied wrappers launch collectors with inherited environment, and the Bash wrapper also leaves the result descriptor and its identifying environment variable available to the child. The collector therefore knows the nonce and can write the supposedly wrapper-only channel. The traceability row's “Sidecar-only” description is the opposite of the normative in-band design.
2. C-10 still has no expected-invocation manifest. The tree shows one run-level `invocation`, while §2.11 assumes three per-collector invocations are registered in `_meta.json`; no JSON shape or `invocations.json` exists. A wrapper that dies before BEGIN remains undetectable.
3. The report contract is mutually contradictory. §2.8 correctly places results under `summary.host_enum_results` and adds a dashboard projection; §§2.9 and 3.7 instead require new top-level keys, say `data.json` is untouched, and say the dashboard is untouched. The actual findings schema has `additionalProperties: false` at the envelope, so the top-level `host_enum_results` and `secret_refs` forms are invalid.
4. The six explicit LDAP/SYSVOL collectors are correctly identified, but four are composite/local collectors and must not exit 77 merely because their domain subchecks are disabled. The prescribed no-egress test can also pass vacuously because an egress-deny namespace itself prevents packets from leaving.
5. The “exhaustive” raw-secret regression list is not exhaustive, and its secondary grep is syntactically ineffective without ERE mode. `cron-enum.sh` prints cron file bodies and `Get-ScheduledTasks.ps1` prints action arguments; seeded secrets in either reach stdout.
6. The replacement fingerprint design writes raw secret bytes to a target-side 0600 temp and shreds it without `--write`. That is a newly introduced, confirmed CLAUDE.md §9.1 violation and contradicts “No raw bytes, anywhere.” Its canonicalization rules are also absent and internally inconsistent.

These are not objections to any §4.1-deferred schema-v2, dedup, verdict, dashboard-section, effective-rights, `principal_id`, `auth_context`, or `candidates_consumed` work. They are defects in the new S1/S2 contract itself.

## 2. Review basis and repository facts

The review read ADR-008 in full, the prior ADR-007 review, the R1–R4 reports, both wrapper prototypes, both wrapper test suites, the 39-collector audit artefacts, all 21 Linux and 18 PowerShell collector sources, `enum.bat`, `report.py`, `report-dashboard.py`, the findings schema, the bulk drivers, and CLAUDE.md §9.

The paths in the request and ADR that begin `aranumtoolkit/standalones/...` do not exist in this checkout. The actual collector roots are `standalones/linux/` and `standalones/windows/`. That is also why ADR-008's proposed `aranumtoolkit/standalones/timeouts.json` and its `aranumtoolkit/standalones/windows/enum.bat` citation are wrong implementation paths.

Relevant concrete facts:

- `report.py:1492-1504` detects a bulk tree only when a direct child contains `_meta.json` and `linenum.txt` or `winenum.txt`.
- `report.py:2718-2779` loads canonical identity from `_meta.json`; the proposed edit sites at 2943-2951, 3686-3702, 3823-3824, and 3861-3918 all exist.
- `report-dashboard.py:1064-1087` is the returned dashboard model and 2808-2865 is the `data.json` payload; those cited edit sites also exist.
- `aranumtoolkit/schemas/findings-2.schema.json:7` closes the top-level envelope, while `summary` is open at lines 16-24.
- The R1 report explicitly says C-04 is “only mitigated, not closed” unless the driver consumes `ARANUM_RESULT_FD`; the default stdout path remains forgeable.
- The R2 implementation and tests are sidecar-based. Its report states that 25 platform-independent checks passed and 24 Windows-gated checks were skipped; no Windows execution path was run.

## 3. CONFIRMED defects

### M-01 — The promised strict record grammar does not exist and the field contract contradicts every emitter

ADR §2.3 says explicit ABNF/regex is published and adds `invocation_id`, `host`, and `watchdog_fired`. No ABNF or regex appears in ADR-008. The only concrete BEGIN example uses `inv`, not `invocation_id`, and neither concrete prototype emits BEGIN, `inv`, `host`, or `watchdog_fired`.

The R1 Bash emitter at `/tmp/adr008-prep/wrap-collector.sh:184-189` and the R2 PowerShell emitter at `Invoke-WrappedCollector.ps1:169-175` still serialize only `collector status rc dur_ms bytes_out bytes_err record_version`. §2.6 then adds arbitrary opaque fields such as `oom_suspected=true` and says parsers tolerate unknown fields, which is not compatible with an unspecified “strict” grammar. P-01 is not closed.

### M-02 — The nonce is inherited by the collector, and the Bash result descriptor is collector-writable

§2.2 and §2.6 say only the wrapper sees `ARANUM_INVOCATION_ID`; §2.6 further says a local result FD makes forgery “structurally impossible.” The supplied implementations prove neither assertion:

- Bash launches `setsid "${cmd[@]}"` at `wrap-collector.sh:235-243` without unsetting `ARANUM_INVOCATION_ID`, `ARANUM_RESULT_FD`, or `ARANUM_DIAG_FD`. It closes only FDs 10–12. If the driver opens FD 4 and exports `ARANUM_RESULT_FD=4`, the collector inherits both the descriptor and its number and can emit an authoritative-looking record directly.
- PowerShell invokes `Start-Process @sp` at `Invoke-WrappedCollector.ps1:397-408` with the parent environment. There is no scrubbed child environment block, so `$env:ARANUM_INVOCATION_ID` is visible to the collector.

This defeats C-04 in both remote and local modes. It also makes ADR line 189's statement that the driver does not know the nonce false: the driver minted it.

### M-03 — There is no expected-invocation manifest, so wrapper bypass remains undetectable

§2.11 says the driver “registers 3 invocations in `_meta.json`,” and the traceability row says `invocations.json manifest`. Neither exists in §2.10's normative tree. `_meta.json` contains a single run-level `"invocation"`, while per-collector IDs are said to exist only inline in BEGIN records.

BEGIN can detect a RESULT missing after BEGIN. It cannot detect a wrapper that refuses, crashes, or is killed before BEGIN because the parser has no independent list of expected `(host, collector, invocation_id)` records. The exact ADR-007 C-10 bypass case therefore remains unimplementable.

### M-04 — Local `ARANUM_RESULT_FD` contradicts the sole in-band parser model

§2.8 makes `walk_findings_bulk` parse BEGIN/RESULT from `linenum.txt` or `winenum.txt`. §2.6 says local execution passes `ARANUM_RESULT_FD`, causing RESULT to leave stdout while BEGIN remains in the evidence log. No normative step reads that FD and appends its record to the evidence file or supplies it separately to `report.py`.

Consequently, every successful local invocation can look like BEGIN-without-RESULT and generate a false missing-result warning. R1's report calls out exactly this missing consumer. This is independent of the descriptor-forgery issue in M-02.

### M-05 — The Windows in-band block writer is an unsupported replacement for the tested sidecar design

ADR §2.6 requires the Windows wrapper to write `BEGIN + captured stdout + RESULT` directly to `winenum.txt`, but the cited prototype has no `winenum.txt`, BEGIN, nonce, or inline writer. It writes only `wrapper-results.log` at `Invoke-WrappedCollector.ps1:470-472`. Its tests validate that sidecar, including the forgery test at `test-wrap-collector.ps1:356-363`.

The ADR does not define how the wrapper receives the evidence-file path, locks it, serializes concurrent collector blocks, handles partial append/disk-full, or avoids interleaving. “Single-write + flush” cannot make an arbitrarily large BEGIN/output/RESULT block atomic. The C-04/C-10 behavior claimed for Windows is therefore not specified by the named pseudocode or proved by the named tests.

### M-06 — C-09/X-2/backward compatibility are internally contradictory and schema-invalid

§2.8 has the repository-correct shape: `summary.host_enum_results`, plus an explicit dashboard-owned projection into `data.json`. But:

- §2.9 says `findings.json` gets a top-level `host_enum_results`, `data.json` is untouched, and the dashboard is untouched.
- §3.5 says `secret_refs` is a top-level findings key.
- §3.7 says both keys are top-level and `data.json` is untouched.
- The trace row says “findings.json only; data.json untouched.”

Both top-level keys fail the current closed envelope schema. The text cannot simultaneously implement §2.8, §§2.9/3.7, and the no-schema-change promise. X-2 and C-09 are not closed; the backward-compatibility assertion is false.

### M-07 — The C-11 test prescription cannot establish fatal-path correctness for 39 collectors

§2.5 accurately reports widespread swallowed and accidental exits, but §3.9 Test 12 reduces proof to one generic `env -i PATH=/nonexistent` fault. That does not exercise LDAP permission/transport failures, inaccessible source files, PowerShell cmdlet terminating vs non-terminating errors, filesystem traversal errors, or most collector-specific fatal paths. On Windows, clearing PATH is not even a defined way to fault built-in cmdlets.

The obligation also permits either nonzero or 77 for the injected failure, so it does not distinguish an execution failure from inapplicability. A per-collector test count is not a per-fatal-path audit. C-11 remains materially under-addressed despite the useful R4 inventory.

### M-08 — “All six exit 77 without the domain gate” breaks four composite/local collectors

The six collectors with explicit LDAP/SYSVOL paths are a correct direct-traffic set. The required behavior at §3.3 line 256 and Test 11 is not correct:

- `Get-GPPCPassword` also scans the local Group Policy History cache.
- `Get-StoredCreds` has many local credential sources; only its SYSVOL block is remote.
- `Invoke-PrivEscEnum` has extensive local enumeration; only selected blocks are remote.
- `Invoke-HostPosture` already emits NA for disabled AD checks and completes the local posture set.

Those collectors should skip only domain subchecks and still complete local work. Only pure domain collectors may exit 77 wholesale. As written, `--allow-domain-reads` changes applicability and suppresses valid local enumeration, so C-18 is not closed.

### M-09 — The no-egress test can pass vacuously and does not cover acknowledged indirect DC traffic

The ADR correctly notes that `NTAccount.Translate`, `id`, and `sudo` can trigger implicit domain/NSS traffic outside the six direct LDAP/SYSVOL paths. Its test then runs collectors in a no-egress namespace or behind an egress-deny rule and asserts that zero packets leave. A deny policy guarantees that outcome even when a collector attempts the forbidden connection.

The test must observe attempts—e.g. packet capture before the drop point, policy counters, DNS/DC mock endpoints, or syscall/socket instrumentation—and must cover all 39 collectors, not only the six explicit ones. The stated method cannot prove the invariant it claims to close.

### M-10 — The raw-secret regression set is not exhaustive, `enum.bat` has no binding disposition, and the grep is ineffective

The ten named emitters are real leak paths, but not exhaustive under Test 1's own “seed a target secret and inspect stdout” rule:

- `standalones/linux/cron-enum.sh:6-26` prints `/etc/crontab`, `/etc/cron.d/*`, user crontabs, and anacrontab verbatim.
- `standalones/windows/Get-ScheduledTasks.ps1:33-56` prints action `Arguments`; a password/token placed in a task argument is emitted verbatim.

`enum.bat` is additionally left as three options plus a recommendation, not a normative deprecation/gate/registry decision, even though Test 1 expects it to be handled.

Finally, `grep -o '[A-Za-z0-9+/=]{20,}'` is a basic-regex invocation; unescaped `{20,}` is literal in the normal GNU grep mode. The check silently finds nothing unless `-E` (or escaped BRE braces) is used. C-19 is not closed.

### M-11 — Fingerprinting introduces a new default target write and retains raw secret bytes on disk

§3.4 directs Linux collectors to hash a “target-side 0600 temp” and `shred` it. Creating, writing, and deleting that file without `--write` directly violates CLAUDE.md §9.1 (“No script in this repo writes to a target without an explicit `--write` / `--exploit` / `--rce` flag”). It also contradicts §§3.2/3.5/4.2 statements that no raw bytes exist anywhere: the temp contains the raw secret.

This is a newly introduced OPSEC defect, not a request for a raw-secret transport. Existing files can be streamed directly into a hash; generated plaintext needs a bounded in-memory design that does not claim impossible erasure guarantees. The §3.9 writer list remains accurate for current checked-in code, but the ADR's own implementation would add unlisted default writers immediately.

### M-12 — Fingerprint canonicalization is absent and internally inconsistent

§3.2 gives “PEM-encoded key” as an example. Q9 instead requires base64-decoded DER. §3.4's `sha256sum < "$secret_path"` hashes whatever file representation exists, including line-ending/PEM formatting differences. §3.6 publishes only six kind names despite Q9 saying six per-kind canonical rules “must be locked” there. `other` cannot have one universal canonical form without additional metadata.

Cross-run/cross-platform deterministic fingerprints are therefore not implementable as specified. PowerShell's `[Array]::Clear` also clears one byte array, not prior immutable strings or directory/LDAP objects that held the plaintext, so “bytes are immediately overwritten” is too strong.

### M-13 — P-03 is claimed closed while Linux process-group escapees remain deliberately alive

The common `setsid`/process-group path and Job Object path are meaningful improvements. ADR §2.6 nevertheless explicitly defers Linux descendants that escape the process group and do not hold the FIFOs. Such a descendant can continue target activity after the wrapper reports timeout or completion. A `/proc` sweep catches the R1 fixture only because that fixture keeps the wrapper FIFO open.

The P-03 trace row unconditionally says “Process-tree not killed” is addressed. That closure claim is broader than the normative behavior; P-03 remains under-closed.

### M-14 — The timeout registry is named at a nonexistent repository path

§2.5.1 requires `aranumtoolkit/standalones/timeouts.json`, but no `aranumtoolkit/standalones/` directory exists. The repository collector root is `standalones/`. The same bad prefix appears in the `enum.bat` citation. An implementer following the ADR would create a registry where the existing bulk drivers and collector tree do not look for it.

## 4. PLAUSIBLE defects requiring proof or a tighter contract

### Q-01 — A same-UID hostile collector may recover a scrubbed nonce from its parent

Even after child-environment scrubbing, the wrapper retains the nonce. On ordinary Linux `/proc` configurations, a same-UID child can inspect parent process state, including environment/process memory subject to ptrace and hidepid policy. Because §2.11 explicitly treats a hostile collector as the forgery threat, a bare environment nonce is not obviously an authentication boundary. A wrapper-only descriptor or driver-authored structured return avoids making secrecy from the child the security premise.

### Q-02 — Windows Job Object assignment has a real pre-assignment escape race

The ADR admits that `AssignProcessToJobObject` occurs after `CreateProcess`. A child can spawn and exit before assignment, leaving a descendant outside the job. The claimed “<5 ms” mitigation is neither guaranteed nor measured on Windows. Prove containment or use suspended creation/assignment/resume semantics.

### Q-03 — Directory-name equality may be impossible for valid host identities

Requiring `<host-slug> == _meta.json["host"]` fixes the current flat dashboard split, but literal IPv6 addresses contain `:` and host strings can contain filesystem-unsafe or normalization-sensitive characters, especially when output is handled on Windows. The driver needs a supported host-character contract or the dashboard should key legacy bulk hosts from validated metadata.

### Q-04 — Unsalted deterministic secret hashes are offline password verifiers

For low-entropy LAPS, cpassword, stored credentials, and `other`, `sha256(secret)` lets anyone with `findings.json` test guesses offline. That may make `[SECRET-REF]` more sensitive than the ADR's “nothing sensitive crosses” assertion acknowledges. The threat and report-handling policy need an explicit decision; a run-scoped keyed digest would avoid cross-run equality but would change the stated dedup property.

### Q-05 — The 1800-second deep-walker values are not supported by the cited measurement

R4 reports that several collectors exceeded a 1500-second ceiling; it did not measure their completion time. Assigning 1800 seconds and calling it “measurements plus headroom” provides at most 20% above a censored lower bound and may still cause deterministic false timeouts. Representative completion measurements or a documented ceiling policy are needed.

## 5. C-01..C-20 traceability audit

| Defect | Result | Review of the named ADR text |
|---|---|---|
| C-01 | **Addressed** | §2.6's `{ wait $pid; }; rc=$?` is correct. The trace row is stale: it says external `timeout` and a flag file, while the design uses a builtin timer and race-token directory. The section still closes the underlying defect. |
| C-02 | **Addressed, inconsistent wording** | Watchdog state is authoritative and own 124/137 remain errors. §2.4's `/proc/<pid>/oom_kill_cnt`/dmesg description conflicts with §2.6's cgroup `memory.events`/global `/proc/vmstat`; use the latter prototype behavior. |
| C-03 | **Addressed at core timeout level** | Start without `-Wait`, then `WaitForExit(ms)` and terminate the tree. The inline record replacement is separately defective (M-05), and Windows execution remains unverified. |
| C-04 | **Not addressed** | The row falsely says “Sidecar-only”; the normative design is in-band. The nonce and result FD are inherited by the collector (M-02), and the supplied hostile-output tests prove only the discarded sidecar design. |
| C-05 | **Addressed** | Two explicit conventions plus the 39-entry registry remove the prior slug contradiction. `enum.bat` remains outside the registry by explicit choice, but its disposition is unresolved under C-19. |
| C-06 | **Addressed for the original defect** | Linux uses FIFOs under `$ARANUM_RUN_DIR`; Windows capture files are under the passed run directory and cleaned. The new secret temp in §3.4 is a distinct default-write regression (M-11). |
| C-07 | **Addressed** | Traps are actually armed before allocation, which is stronger than the trace row's “immediate post-alloc.” Wrapper-internal failure statuses are defined. |
| C-08 | **Addressed** | The driver produces the actual `_meta.json` + `linenum.txt`/`winenum.txt` tree and passes a directory. X-1 is closed. |
| C-09 | **Not addressed** | §2.8 is correct, but §§2.9/3.7 and the trace row contradict it and prescribe schema-invalid top-level keys (M-06). |
| C-10 | **Not addressed** | BEGIN framing improves attribution after BEGIN, but the independent expected-invocation manifest is missing. The trace row's `invocations.json` does not exist (M-03). |
| C-11 | **Under-addressed** | R4 inventories failures, but one PATH-clearing test per collector is not a fatal-path audit and does not drive all specific fixes (M-07). |
| C-12 | **Addressed by removal** | With no harvest endpoint, `--unsafe` cannot synthesize a missing endpoint. |
| C-13 | **Addressed by removal** | There is no harvest FD/pipe endpoint to validate. |
| C-14 | **Addressed by removal** | No raw transport means no framing/binding obligation. This review does not demand a replacement protocol. |
| C-15 | **Addressed by removal** | The contradictory Windows handle/name/client model is gone. |
| C-16 | **Addressed by removal** | The raw controller-store topology question is gone. Normal findings metadata still needs coherent findings/dashboard ownership under C-09. |
| C-17 | **Addressed as the original transport defect** | Arbitrary raw bytes are no longer transported through Bash variables. The new target temp/erasure/canonicalization defects are M-11/M-12, not a demand to restore raw transport. |
| C-18 | **Not addressed** | The direct six are identified, but wholesale exit 77 is wrong for composites and the dynamic proof is vacuous/incomplete (M-08/M-09). |
| C-19 | **Not addressed** | The claimed full list omits at least cron bodies and scheduled-task arguments, leaves `enum.bat` undecided, and contains a non-working grep expression (M-10). |
| C-20 | **Addressed for current checked-in writers; regressed by the ADR** | The three current default writers and four opt-in writers match source. Gating the three closes ADR-007's list error. §3.4 then introduces another ungated target writer (M-11), so the end-state invariant still fails. |

## 6. P-01..P-04 traceability audit

| Defect | Result | Review of the named ADR text |
|---|---|---|
| P-01 | **Not addressed** | “ABNF published” is false; required fields and optional fields disagree with all concrete emitters (M-01). |
| P-02 | **Addressed in design** | The host executable, quoting, shim, UTF-8 behavior, spaced paths, and runtime choices are described. Real Windows validation is still pending, as the ADR discloses. |
| P-03 | **Under-addressed** | Common grandchildren are contained, but Linux process-group escapees are explicitly deferred while the trace row claims unconditional closure (M-13); Windows also has Q-02. |
| P-04 | **Addressed by removal** | The raw secret store no longer exists, so its creation/concurrency/lifecycle hardening is not required. |

## 7. X-1..X-5 audit

| Item | Result | Review |
|---|---|---|
| X-1 | **Closed** | The exact bulk tree uses `_meta.json` plus `linenum.txt`/`winenum.txt`; this matches `_is_bulk_enum_dir`. |
| X-2 | **Not closed consistently** | §2.8 correctly uses `summary.host_enum_results`; §§2.9/3.7 and the trace text revert to forbidden top-level keys. See M-06. |
| X-3 | **Closed as a design obligation** | The cited redaction block exists and reconstructing/redacting host-keyed entries there is the correct integration point. |
| X-4 | **Closed for the current flat layout** | Exact directory/meta equality prevents the dashboard/finding split. Q-03 remains a path-validity concern. Missing-result warnings being non-fatal is also reasonable. |
| X-5 | **Explicitly not closed** | ADR §2.8 labels pair-artifact collision handling deferred and states v0.37 host-enum does not use pair artefacts. That is not a false closure claim, and this review does not reject it absent pair inputs in the v0.37 lane. |

## 8. Wrapper correctness findings by platform

### Linux

Accepted properties: real rc capture, watchdog race state, ordinary 124/137 classification, FIFO byte counting, allocation cleanup, result-after-drain ordering, and common process-group termination are sound in the R1 prototype.

Blocking properties:

- The prototype implements neither BEGIN nor nonce fields.
- It inherits the nonce, result-FD identifier, result FD, diagnostic-FD identifier, and diagnostic FD into the collector.
- Local result-FD mode removes RESULT from the only file `report.py` parses.
- OOM evidence and optional-field wording conflict across §§2.4/2.6 and the nonexistent grammar.
- Process-group escapees that close inherited FIFOs remain alive, despite the P-03 closure claim.

### Windows

Accepted properties: the nonblocking `Start-Process`/`WaitForExit` sequence, unsigned crash-code representation, explicit child host, argument quoting, UTF-8 shim intent, empty stdin, and Job Object design are reasonable.

Blocking properties:

- `Start-Process` inherits `ARANUM_INVOCATION_ID`; the ADR's child-env secrecy statement is false.
- The cited implementation is sidecar-only, while the ADR requires direct `winenum.txt` block writes; none of the new mechanics exists in code or tests.
- There is no evidence-file path, append-lock, concurrent-writer rule, or recovery rule for a partial block.
- Twenty-four Windows-gated tests were skipped, so “R2-verified” does not establish runtime correctness of launch, encoding, Job Objects, or the new in-band design.
- The post-create Job assignment race remains Q-02.

## 9. `report.py` / dashboard integration assessment

The cited line numbers all exist and are sensible edit locations:

- Add framing interception before `_classify_line` at `report.py:2943-2951`.
- Extend the trailing-default `Collection` fields at 3686-3702.
- Add the result index to the open `summary` object after summary construction.
- Exclude host-enum warnings from the `partial_diagnostics` calculation at 3823-3824 if they are also represented as report diagnostics.
- Redact host-keyed result/warning structures in the 3861-3918 redaction block.
- Project the field through the dashboard model at `report-dashboard.py:1064-1087` and payload at 2808-2865.

Those edits can work if §2.8 is made authoritative. They do not work under §§2.9/3.7, which demand top-level closed-envelope keys and no dashboard/data change. The parser also needs a concrete expected-invocation array/map in `_meta.json`; the current run-level `invocation` object is not that manifest.

## 10. Default-lane and test-list assessment

### Domain reads

The six-item set is complete for explicit direct LDAP/SYSVOL code paths found in the 39 PowerShell/Bash collectors. It is not the complete set of possible domain egress because account translation and NSS/SSSD can reach domain services indirectly; the ADR itself recognizes that. Correct behavior is subcheck-level gating for the four composites, not whole-collector exit 77.

The negative test must detect attempted traffic before a deny point. A network namespace with no route or a DROP rule plus only an “emitted packets” assertion is not proof.

### Raw-secret emitters

All ten named entries are defensible current leak paths (with `key-harvest.sh` becoming a raw emitter when the current bulk driver supplies its harvest FD), and `Get-DPAPIBlobs` is correctly a negative control. The list is nevertheless not exhaustive because `cron-enum.sh` and `Get-ScheduledTasks.ps1` can reproduce seeded secrets verbatim. `enum.bat` is another known leak but lacks a binding implementation choice. The grep needs `grep -Eo` or equivalent.

### Default writers

The three actual current default write-probers are accurately identified:

- `Get-WritablePathDirs.ps1`
- `Get-UnquotedServices.ps1`
- `Invoke-PrivEscEnum.ps1`

The four opt-in output writers are also accurate. But the new Linux fingerprint temp makes the proposed v0.37 implementation itself an additional default target writer, so the completed invariant would still fail.

## 11. §4.2 removal and CLAUDE.md §9 assessment

The §4.2 removal rationale is sufficient to close the exact ADR-007 C-14, C-15, C-16, C-17, and P-04 objections. Once raw bytes are not transported or stored by the controller, there is no raw framing, Windows pipe, SSH raw-topology, Bash NUL round-trip, or raw-store lifecycle to harden. This review expressly does **not** reject the ADR because a hardened raw channel is absent.

There is, however, a residual defect in the replacement design:

- **New confirmed §9.1 violation:** §3.4 creates and shreds a target-side raw-secret temp without `--write`.
- **No confirmed new §9.2 violation from raw transport:** the raw channel is removed. Q-04 records the separate risk that deterministic hashes can serve as offline verifiers; the ADR should classify their sensitivity explicitly.
- **No new §9.3, §9.4, or §9.5 violation found** beyond the unspecified temp location and the confirmed §9.1 write.

## 12. Scope exclusions honored

This rejection does not rely on absence of any of the following §4.1 work: finding schema v2, canonical finding dedup, verdict/severity/confidence triplet, dashboard host-enum section/search, effective-rights ACL rewrite, `principal_id`, `auth_context`, or `candidates_consumed`. It also does not rely on absence of raw-secret transport.

The schema defect above is narrower: ADR-008 explicitly promises zero schema change while prescribing keys that the current closed envelope rejects. It can be repaired within scope by choosing the already-open `summary` placement consistently, not by demanding schema v2.

## 13. Gate

**REJECT — 14 CONFIRMED, 5 PLAUSIBLE.**

At least eight ADR-007 findings remain unclosed or materially under-closed: **C-04, C-09, C-10, C-11, C-18, C-19, P-01, and P-03**. A new CLAUDE.md §9.1 violation is introduced by §3.4's target-side raw-secret temp.

The minimum next revision should make one record authority model normative and actually child-inaccessible; publish the complete grammar and `_meta.json` expected-invocation shape; make §2.8's summary/dashboard ownership consistent everywhere; gate domain subchecks rather than four whole composite collectors; replace the vacuous egress proof; complete the raw-output regression inventory; and remove the ungated target temp while publishing stable per-kind fingerprint rules.
