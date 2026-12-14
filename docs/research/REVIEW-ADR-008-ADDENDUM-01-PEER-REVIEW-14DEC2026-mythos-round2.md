# Independent xhigh round-2 peer review — ADR-008 as amended by ADDENDUM-01

**Review date:** 14DEC2026  
**Targets:** `docs/adr/ADR-008-13DEC2026-host-enum-s1-s2-contract-v2.md` + `docs/adr/ADR-008-ADDENDUM-01-14DEC2026-mythos-round1-defect-closure.md`  
**Supporting execution brief:** `docs/plans/PLAN-007-P5-EXECUTION-BRIEF-14DEC2026-sonnet-subagent-sequencing-rev2.md`  
**Cycle:** v0.37.0 host-enum, Phase 4d  
**Gate verdict:** **REJECT**  
**M defects:** **9 CLOSED; 4 STILL OPEN; 1 PARTIALLY CLOSED**  
**Q defects:** **3 CLOSED; 1 STILL OPEN; 1 PARTIALLY CLOSED**  
**ADR-007 C defects:** **16 CLOSED; 4 STILL OPEN**  
**ADR-007 P defects:** **2 CLOSED; 1 STILL OPEN; 1 PARTIALLY CLOSED**  
**New CLAUDE.md §9 violation introduced by ADDENDUM-01:** **NO confirmed new §9.1–§9.5 violation**

> **§7 immutability notice:** This is a dated review artefact. Do not amend it after publication; record corrections or re-review outcomes in a successor artefact.

## 1. Executive conclusion

ADDENDUM-01 makes real progress. It removes the v0.37.0 fingerprint channel and therefore removes the round-1 §9.1 regression, the absent canonicalization contract, and the offline-verifier problem. It also supplies a concrete expected-invocation manifest, chooses the schema-valid `summary.*` placement, corrects the repository paths, makes `enum.bat` deletion binding, fixes the grep mode, and replaces the incorrect whole-collector domain rule with the right subcheck-level semantics.

The amended contract is nevertheless not executable as written and does not close all of its named defects:

1. The ABNF rejects the ADR's own timeout and launch-failure records because `rc` is `int = 1*DIGIT`, while ADR-008 requires `rc=-`. The wrappers also have no defined source for BEGIN's required `host` field, and the rev2 driver step passes only `ARANUM_INVOCATION_ID`.
2. The Windows evidence contract remains contradictory. ADDENDUM §3.4 says there is exactly one in-band evidence file; §3.5 requires both `winenum.txt` and the `wrapper-results.log` sidecar, places captured stdout in the sidecar, and also says `winenum.txt` contains collector stdout. It does not say which copy is finding-authoritative or how duplicate ingestion is avoided.
3. The global environment scrub removes every `ARANUM_*` variable, while the same amended contract and rev2 brief use `ARANUM_IMDS_PROBE=1` and `ARANUM_ALLOW_DOMAIN_READS=1` as collector-side gates. The authorized lanes therefore cannot turn on. The Linux pattern also forces `HOME=/tmp`, causing collectors that intentionally enumerate the target user's home to inspect the wrong location.
4. The revised egress proof cannot run all 39 real collectors “inside a Linux network namespace”: the 18 Windows collectors require Windows APIs. Merely placing mock listeners on loopback also does not redirect arbitrary DC/IMDS destinations to them. The contract still does not prevent acknowledged indirect traffic such as `NTAccount.Translate`, NSS/SSSD `id`, and `sudo -n -l`.
5. The raw-secret list is still not exhaustive under its own seeded-secret rule. `Get-UnquotedServices.ps1:57-59` prints the full service command line, including arguments, and `sudo-enum.sh:50-55` prints the full `sudo -l` policy text, including command arguments. These are the same incidental argument-bearing class for which the addendum added `Get-ScheduledTasks.ps1`.
6. The same-UID hostile-collector problem is acknowledged but not contained. Mode 0700/0600 does not isolate a child running as the same UID, and the Windows prototype starts the child with the run directory as its working directory. Declaring same-UID write access out of scope conflicts with C-04's hostile-collector premise rather than closing it.
7. The rev2 brief has no implementation commit that silences the 12 named raw emitters. S2-18 only tests that they are silent. The current sources still emit the bytes, so the proposed commit sequence cannot make its own test pass.

These are contract-level correctness defects in S1/S2, not objections to deferred schema-v2, finding-dedup, verdict/severity/confidence, dashboard-section, effective-rights, identity, or fingerprint work.

## 2. Review basis and repository facts

This review read ADR-008, ADDENDUM-01, the immutable round-1 review, the rev2 P5 execution brief, the R1/R2 wrapper prototypes, the cited collector sources, the findings schema, and the requested `report.py` / `report-dashboard.py` regions. It did not use or modify Git state.

Relevant facts:

- `findings-2.schema.json:7` closes the envelope; `summary` remains open at lines 16-24. ADDENDUM §3.6's `summary.host_enum_results` and `summary.host_enum_warnings` placement is schema-valid.
- `report.py:2931-2964` currently reads only `linenum.txt` and `winenum.txt`. Sidecar support requires a new walker path, not only an `_is_bulk_enum_dir` detector change.
- `_is_bulk_enum_dir` at `report.py:1492-1504` currently requires `_meta.json` plus `linenum.txt` or `winenum.txt`.
- The R1 Bash prototype emits no BEGIN, carries no `inv` or `host`, permits `ARANUM_RESULT_FD`, and launches the child without an environment scrub at `wrap-collector.sh:232-243`.
- The R2 PowerShell prototype uses `Start-Process`, inherits the parent environment, assigns the Job Object after launch at lines 397-423, and writes only one RESULT line to `wrapper-results.log` at lines 470-472. It does not write a BEGIN/stdout/RESULT block.
- The R2 sidecar helper opens the sidecar by path for each line at lines 213-225. It does not keep one lifetime evidence fd as ADDENDUM §3.12 requires.
- `Get-StoredCreds.ps1:47-57` combines the remote SYSVOL path and local Group Policy History path in one array and loop. An implementation must split that block; wrapping the cited range wholesale would incorrectly suppress the local cache.
- `Invoke-PrivEscEnum.ps1:67-75` only defines `Get-SysvolRoot`; the actual SYSVOL access is at 198-211 and LDAP access at 306-329. The brief names both the helper and use sites, but the gate must be placed at the use sites.
- `Invoke-HostPosture.ps1` declares `-AdChecks` at lines 27-30, calls the AD-check dispatcher at lines 818-830, and already emits NA inside `Invoke-AdPostureChecks` at lines 659-667. Renaming with an alias must touch the parameter and call plumbing, not only lines 661-664.
- `cron-enum.sh:6-26` and `Get-ScheduledTasks.ps1:33-56` are correctly added as raw-output risks.
- The rev2 brief refers to `aranumtoolkit/network/driver.sh`, but that path does not exist. The actual orchestrator in this repository is `aranumtoolkit/network/local-enum.py`, plus the two bulk engines.

## 3. Round-1 CONFIRMED defects M-01..M-14

| ID | Verdict | Round-2 finding |
|---|---|---|
| M-01 | **STILL OPEN** | §3.1 finally publishes grammar, but it is inconsistent with the amended ADR and the emitters. `rc=int` rejects required `rc=-`; BEGIN requires `host` and `ts` although neither wrapper API nor P5-C9 supplies a canonical host to the wrapper; RESULT omits the base §2.3 `host` field; and `watchdog_fired` is optional even though timeout truth depends on it. See §3.1 below. |
| M-02 | **CLOSED** | The direct inheritance defect is addressed: Linux `env -i` and a Windows environment block that omits `ARANUM_*` remove the nonce/result/diagnostic variables from the child. Both prototypes require changes. The broader same-UID `/proc` issue remains Q-01, and the all-`ARANUM_*` scrub creates the separate gate contradiction in §8. |
| M-03 | **CLOSED** | `_meta.json["invocations"]` is now a concrete pre-spawn expected-invocation manifest. A wrapper killed before BEGIN produces `missing_begin`; a wrapper killed after BEGIN but before RESULT produces `missing_result`. The parser should additionally validate record `host` and `collector` against the manifest entry, but the original pre-BEGIN bypass is closed. |
| M-04 | **CLOSED** | §3.4 removes `ARANUM_RESULT_FD` and local-FD mode. The specific parser-consumer gap is gone. The Windows two-file contradiction is M-05, not a reason to retain M-04. |
| M-05 | **STILL OPEN** | Reverting to the R2 sidecar is a sound direction, but §3.5 does not define one coherent ingestion model. It puts BEGIN + captured stdout + RESULT in `wrapper-results.log`, also says `winenum.txt` is collector stdout, and tells the parser to read both without defining authoritative finding input or dedup. The “AppendAllText while a FileShare.Read lock is held” prescription also conflicts with §3.12's one-open-fd/no-path-reopen rule and is not the R2 helper's implementation. |
| M-06 | **CLOSED** | §3.6 makes `summary.host_enum_results` / `summary.host_enum_warnings` authoritative and explicitly forbids the invalid top-level keys. This matches the real schema. It also correctly restores the dashboard/data projection obligation. |
| M-07 | **CLOSED by scope reduction** | The invalid universal PATH-clearing proof is removed rather than presented as C-11 evidence. This closes M-07's false-proof defect. It does **not** close C-11: the per-collector fatal-path audit is explicitly deferred. The addendum's “8 Linux + 4 Linux + 4 Windows” wording is numerically wrong; the concrete set is 8 Linux N/A fixes + 4 Linux false-error fixes + 1 Linux capability fix + 3 Windows fixes. The rev2 list supplies the actual 16. |
| M-08 | **PARTIALLY CLOSED** | §3.7 has the right per-collector semantics and preserves local work on the four composites. However, the brief implements the pure-domain gates through `ARANUM_ALLOW_DOMAIN_READS=1`, while §3.2 removes all `ARANUM_*` variables from children. The positive lane cannot operate unless gate state is passed through a named safe parameter or allowlisted variable. `Get-StoredCreds` must also split its combined local/remote list rather than wrap lines 47-57 wholesale. |
| M-09 | **STILL OPEN** | Counting attempted connections is the right objective, but the prescribed setup cannot execute the 18 Windows collectors in their real environment. A Linux netns plus loopback mocks does not exercise Windows `NTAccount.Translate`, ADSI, CIM, or SMB behavior. The text also omits transparent routing/DNS configuration that would direct arbitrary LDAP/SMB/IMDS destinations to the loopback listeners. No design change prevents the acknowledged indirect traffic. |
| M-10 | **STILL OPEN** | The grep mode and `enum.bat` disposition are fixed, and the two round-1 omissions were added. The claimed 12-entry exhaustive list remains incomplete: `Get-UnquotedServices.ps1:57-59` prints the full service command line (including arguments), and `sudo-enum.sh:50-55` prints the full `sudo -l` policy text (including command arguments). Either can reproduce a seeded credential exactly. The rev2 brief also has no commit that performs the promised silencing. |
| M-11 | **CLOSED** | The fingerprint channel and its target-side temporary file are removed from v0.37.0. The newly introduced round-1 §9.1 violation is gone. |
| M-12 | **CLOSED** | No fingerprint ships, so v0.37.0 no longer needs a canonicalization contract. Deferral to a separately reviewed v0.38.0 keyed-digest design is coherent. |
| M-13 | **CLOSED as a claim correction** | §3.10 no longer claims unconditional Linux process-tree containment. Common process-group descendants are in scope; process-group escapees are explicitly deferred. The underlying P-03 guarantee remains partial, as the addendum itself states. |
| M-14 | **CLOSED** | §3.11 corrects every `aranumtoolkit/standalones/` prefix to the real `standalones/` root and gives binding paths. |

### 3.1 M-01: ABNF-to-emitter comparison

The grammar is not yet a valid wire contract:

| Contract point | ABNF | Existing/amended requirement | Result |
|---|---|---|---|
| Timeout rc | `rc=int`, `int=1*DIGIT` | ADR-008 §§2.6/2.11 require `timeout rc=-`; R1/R2 status helpers also emit `-` when no exit code exists | **Contradiction** |
| Invocation field | RESULT has `inv=<uuid>` | Both prototypes emit no `inv`; rev2 says only BEGIN must match the ABNF and does not explicitly require RESULT's new fields | **Emitter update underspecified** |
| BEGIN host | Required `host=<host>` | Wrapper APIs accept slug/timeout/collector; P5-C9 passes only `ARANUM_INVOCATION_ID` | **No canonical input source** |
| BEGIN timestamp | Second-resolution `YYYY-MM-DDTHH:MM:SSZ` | R1's timestamp helper emits millisecond form for metadata; no BEGIN emitter exists | **Prototype must change; chosen precision must be explicit** |
| Watchdog truth | Optional `watchdog_fired` | Timeout classification is defined as watchdog-authoritative | **Semantic validation absent** |
| Slug | First character may be `-` or `_` | Both wrapper prototypes require a leading alphanumeric | **Grammar wider than emitters** |
| Literal case | RFC 5234 quoted strings are case-insensitive by default | The parser rules describe strict field names and enums | **Case behavior unstated** |

At minimum, `rc` needs a distinct `rc-value = int / "-"`; wrapper inputs must define the canonical BEGIN host; RESULT's required/optional semantics must be reconciled with status; and both P5 wrapper commits must explicitly add every required field.

## 4. Round-1 PLAUSIBLE defects Q-01..Q-05

| ID | Verdict | Round-2 finding |
|---|---|---|
| Q-01 | **STILL OPEN** | §3.12 acknowledges that the nonce is not secret from a same-UID `/proc` reader, but its mitigation does not isolate the hostile collector. A mode-0700 directory and mode-0600 file remain readable/writable by a child with the same UID. On Windows, the R2 child working directory is the run directory, making the default sidecar name directly discoverable. “Same-UID writer is out of scope” contradicts C-04's hostile-collector threat rather than resolving it. Section 3.12 also forbids path reopens while §3.5 prescribes `AppendAllText` by path. |
| Q-02 | **CLOSED in design; prototype change required** | `CREATE_SUSPENDED` → assign to Job Object → resume structurally closes the pre-assignment execution race. The R2 prototype does not implement it and must be substantially changed. The implementation must also preserve the existing shim, redirected stdio, and scrubbed environment; create a real Unicode environment block (with `CREATE_UNICODE_ENVIRONMENT`), initialize `STARTUPINFO`, and restrict inheritable handles. The addendum's `$childEnv` argument is pseudocode, not a directly callable `CreateProcessW` value. |
| Q-03 | **PARTIALLY CLOSED** | URL-encoding closes the IPv6-colon case and most unsafe-character cases. It does not provide a complete Windows directory contract: `urllib.parse.quote(..., safe='')` leaves unreserved characters unchanged, so reserved device names such as `CON`/`NUL`, `.`/`..`, trailing dots, and case-insensitive collisions remain. It also does not reconcile existing endpoint/pair storage keys with the new host-only directory rule. |
| Q-04 | **CLOSED** | No bare digest or `[SECRET-REF]` ships in v0.37.0. The offline-verifier concern is removed from this release. |
| Q-05 | **CLOSED** | The addendum now labels 1800 seconds a policy ceiling and explicitly admits that completion times beyond the 1500-second censored observation are unknown. The phrase “slowest-measured + 20%” would be clearer as “largest observed lower bound + 20%, with a floor of 1800,” but the actual 1800-second policy and timeout classification are unambiguous. |

## 5. CLAUDE.md §9 audit

**No confirmed new §9 violation is introduced by ADDENDUM-01.** The prior round-1 violation is removed.

| Invariant | Verdict | Review |
|---|---|---|
| §9.1 writes | **No new violation** | The fingerprint temp is removed. The three current write probes remain required to sit behind explicit `--write`. Wrapper/evidence scratch remains under the operator-provided run/output path. |
| §9.2 exfiltration | **No new violation** | Raw-secret transport and fingerprint metadata are both absent from v0.37.0. |
| §9.3 output paths | **No confirmed new violation** | Evidence paths are under `$ARANUM_RUN_DIR`, not an auto-selected loot directory. `HOME=/tmp` is still a correctness and possible implicit-write hazard and should be removed, but the addendum does not itself prescribe a collector output there. |
| §9.4 persistence | **No violation found** | No persistence mechanism is added. Enumerating cron/tasks is not persistence. |
| §9.5 evasion | **No violation found** | `CREATE_SUSPENDED` is used for containment before Job assignment, not AMSI/ETW/EDR evasion. |

## 6. Rev2 P5 execution-brief consistency

### 6.1 Requested commit checks

| Check | Verdict | Detail |
|---|---|---|
| S2-15 subcheck gating | **PARTIAL / not executable as sequenced** | The six collectors and intended subcheck boundaries match ADDENDUM §3.7. The `Get-StoredCreds` range must be split because lines 47-57 mix SYSVOL and local History. `Invoke-PrivEscEnum`'s actual access sites are 198-211 and 306-329; lines 67-75 are only a helper. Most importantly, P5-C1/C3 scrub the `ARANUM_ALLOW_DOMAIN_READS` variable that S2-15 uses, so the enabled lane can never reach the collectors. |
| S2-18 egress-mock test | **PRESENT, but method remains defective** | Lines 111-112 include the ADDENDUM §3.8 attempt counters and all-39 coverage. It cannot exercise real Windows behavior from a Linux namespace and does not define redirection of arbitrary endpoints to the loopback mocks. |
| S2-18 `invocations[]` validation | **PRESENT** | Test 15 covers `missing_begin`, `missing_result`, `unknown_invocation`, and `extra_result`. It should also test host/collector mismatch for a valid invocation ID and duplicate BEGIN. |
| S2-18 dual-path parser | **PRESENT, but models the unresolved ambiguity** | Test 16 explicitly covers `_meta.json` + `linenum.txt` and `_meta.json` + `wrapper-results.log`. It does not resolve whether a normal Windows tree also contains `winenum.txt`, whether sidecar stdout is parsed as findings, or how duplicates are prevented. |
| S2-17 `enum.bat` | **YES — DELETE** | The brief binds deletion, migration of callers, documentation/test cleanup, and a `Removed` changelog entry. |
| Any P5 fingerprint implementation | **NO** | There is no fingerprint channel commit. S2-18 test 17 affirmatively rejects `[SECRET-REF]` output. This is consistent with ADDENDUM §2.1. |

### 6.2 Other material plan inconsistencies

1. **No raw-silencing implementation commit.** ADDENDUM §2.1 requires the emitters to stop emitting raw values. S2-18 tests that outcome, but S2-13 through S2-17 change flags, IMDS, domain gates, write probes, and `enum.bat`; none edits the 12 emitter paths to redact or suppress their raw-value output. Current sources therefore fail S2-18 Test 1 and Test 17.
2. **Gate propagation contradicts env scrubbing.** S1-C1/C3 strip all `ARANUM_*`; S2-C14 consumes `ARANUM_IMDS_PROBE`; S2-C15 consumes `ARANUM_ALLOW_DOMAIN_READS`. The brief needs a wrapper-to-collector safe-gate contract—prefer explicit collector parameters or a tiny named allowlist that excludes all nonce/result authority variables.
3. **BEGIN has no host input.** S1-C1/C3 must emit `host=` but S1-C9 passes only `ARANUM_INVOCATION_ID`. A canonical host argument or wrapper-only environment field is missing.
4. **RESULT updates are underspecified.** Starting from the prototypes requires adding `inv`, optional/required watchdog state, OOM state, and the corrected rc grammar. C1/C3 expressly call out BEGIN but not all RESULT changes.
5. **Windows C3 is not a port-plus-small-patch.** The R2 prototype uses `Start-Process`; switching to raw `CreateProcessW` requires new P/Invoke signatures, environment-block serialization, inheritable redirect handles, process/thread handle lifecycle, exit-code retrieval, and cleanup. The planned C4 observation “before ResumeThread” also needs an explicit test hook because the external test cannot naturally observe the synchronous interval between assignment and resume.
6. **Linux `HOME=/tmp` changes collector meaning.** `creds-hunt.sh`, `linenum-fast.sh`, and `thickclient-hunt.sh` intentionally use the target user's home. The scrub must preserve a validated original HOME (and any other required identity variables) without preserving the control-plane `ARANUM_*` authority variables.
7. **The named driver path is absent.** S2-C13 says `aranumtoolkit/network/driver.sh (or wherever the flags are owned)`. A binding execution brief should name `local-enum.py` and/or the exact bulk engines and define propagation.
8. **Commit 8 is not a valid single-scope Conventional Commit.** `fix(windows)` includes three Windows scripts and `standalones/linux/capabilities-enum.sh`. CLAUDE.md §3 requires one logical change per commit and a matching top-level scope. Split the Linux fix or use a justified cross-cutting commit; the advertised 18-commit count otherwise changes.
9. **Manifest status update has no source of truth.** The wrapper exits 0 whenever it emitted a RESULT, including collector error/timeout. C9 says the driver updates `invocations[].status` after wrapper exit but does not say how it obtains the RESULT status. Marking a wrapper crash `watchdog_fired=true` is also false; wrapper failure and collector deadline are distinct states.

## 7. Internal-contradiction audit requested by the owner

### 7.1 ADDENDUM §2.1 vs §3.9

**No fingerprint contradiction.** Section 2.1 removes `[SECRET-REF]` without replacement; §3.9 lists collectors whose raw output must be silenced and tested. A list of affected emitters is still necessary even when no derived metadata replaces their values.

There are two residual defects: the list is not exhaustive (M-10), and the P5 brief tests silencing without scheduling the implementation.

### 7.2 ADDENDUM §3.4 vs §3.5

**Contradiction confirmed.** Section 3.4 says “exactly ONE in-band evidence file per bulk run per host” and names `wrapper-results.log` for Windows. Section 3.5 calls it a sidecar, also retains `winenum.txt` for collector stdout, and puts captured stdout into the sidecar block. On Windows there are therefore two files and the RESULT path is not in-band with the retained `winenum.txt` stream.

One of these models must be binding:

- sidecar contains only wrapper control records; `winenum.txt` contains findings; parser joins them by manifest ID; or
- sidecar contains the entire BEGIN/output/RESULT block and is the sole Windows evidence stream; `winenum.txt` is absent or ignored.

The current amended text specifies both.

### 7.3 ADDENDUM §3.1 ABNF vs ADR-008 §2.6 / §2.11 examples

**Contradiction confirmed.** ADR-008 requires `timeout rc=-` and tests it. ADDENDUM's `rc=int` rejects the record. The grammar also requires BEGIN host/time fields absent from the base example and all prototypes. Because ADDENDUM §3.1 is intended to supersede the informal base format, the fix is to correct the ABNF and make the emitter inputs explicit, not to retain the shorter base example as another valid form.

### 7.4 Additional cross-section contradictions

- §3.2 removes every `ARANUM_*` child variable; ADR-008 §3.3.1 and P5 S2-14/S2-15 use `ARANUM_IMDS_PROBE` and `ARANUM_ALLOW_DOMAIN_READS` as child gates.
- §3.12 says the evidence fd is opened once and never path-reopened; §3.5 prescribes path-based `AppendAllText`, and the R2 helper path-opens on every record.
- §3.12 relies on 0700/0600 ownership against a child with the same UID, which those permissions do not isolate.
- §3.3 says a wrapper crash is recorded with `watchdog_fired=true`; the status taxonomy says watchdog truth means the collection deadline actually fired.
- §2.2 says “8 Linux + 4 Linux + 4 Windows” fixes, while the actual set and rev2 brief contain 13 Linux + 3 Windows fixes.

## 8. ADR-007 C-01..C-20 traceability after amendment

| Defect | Verdict | Amended-contract result |
|---|---|---|
| C-01 | **CLOSED** | The Bash wait/rc idiom remains correct. |
| C-02 | **CLOSED** | Watchdog state, not rc, determines timeout; the addendum trace makes the R1 cgroup/proc-counter behavior authoritative. The ABNF defect is P-01/M-01. |
| C-03 | **CLOSED** | Nonblocking launch plus bounded wait and tree termination remain normative. Suspended creation changes the containment sequence but not the deadline contract. |
| C-04 | **STILL OPEN** | Direct nonce inheritance is fixed, but same-UID hostile-child recovery/write is declared out of scope even though hostile collector output is the original threat. Same-UID mode bits and Windows working-directory placement do not create a wrapper-only authority boundary. |
| C-05 | **CLOSED** | The 39-slug registry and two documented conventions remain coherent. |
| C-06 | **CLOSED** | Wrapper scratch is under the operator run directory; the fingerprint temp regression is removed. |
| C-07 | **CLOSED** | Early traps and cleanup remain specified. |
| C-08 | **CLOSED in contract** | The driver/report input is a bulk directory; sidecar support requires the planned walker edit. The Windows evidence ambiguity is separately M-05. |
| C-09 | **CLOSED** | `summary.*` is authoritative and schema-valid; dashboard/data projection is restored. |
| C-10 | **CLOSED** | Pre-spawn `invocations[]` permits detection before BEGIN and after BEGIN. Parser should also bind collector/host, but the named bypass is closed. |
| C-11 | **STILL OPEN (explicitly deferred)** | The invalid universal test is gone, but the per-collector fatal-path audit and remaining swallowed failures move to v0.38.0. Deferral is not closure. |
| C-12 | **CLOSED by removal** | No raw endpoint can be implicitly enabled by `--unsafe`. |
| C-13 | **CLOSED by removal** | There is no harvest endpoint to validate. |
| C-14 | **CLOSED by removal** | No raw transport/framing obligation remains. |
| C-15 | **CLOSED by removal** | No Windows raw pipe remains. |
| C-16 | **CLOSED by removal** | No raw controller store/topology remains, and no `secret_refs` key ships. |
| C-17 | **CLOSED by removal** | No raw secret channel or fingerprint computation is in the v0.37.0 contract. |
| C-18 | **STILL OPEN** | Composite subcheck semantics are corrected, but the authorized gates are stripped by the wrapper and the all-39 proof cannot exercise Windows. Acknowledged indirect domain traffic is tested but not prevented by any design step. |
| C-19 | **STILL OPEN** | `enum.bat`/grep/two omissions are fixed, but the list is still incomplete and the rev2 sequence lacks the silencing implementation. |
| C-20 | **CLOSED** | The three current default writers remain the correct set, their write probes require `--write`, and the fingerprint-temp regression is gone. |

### 8.1 The six C defects named as not closed in round 1

- **C-04 — STILL OPEN:** the direct inheritance path is fixed, but same-UID authority is not.
- **C-09 — CLOSED:** the real schema accepts the new keys under `summary`.
- **C-10 — CLOSED:** the pre-spawn manifest detects missing BEGIN and RESULT.
- **C-11 — STILL OPEN / deferred:** the false proof is removed, not replaced with a complete audit.
- **C-18 — STILL OPEN:** subcheck semantics improved; gate transport and real cross-platform egress proof remain broken.
- **C-19 — STILL OPEN:** the raw-output inventory and P5 implementation are still incomplete.

## 9. ADR-007 P-01..P-04 traceability after amendment

| Defect | Verdict | Amended-contract result |
|---|---|---|
| P-01 | **STILL OPEN** | Concrete ABNF now exists, but it rejects `rc=-`, disagrees with prototype fields, and lacks a defined canonical host input. |
| P-02 | **CLOSED in design** | The explicit host executable, quoting, shim, UTF-8 behavior, and runtime choice remain specified. The raw `CreateProcessW` implementation needs the additional plumbing listed under Q-02. |
| P-03 | **PARTIALLY CLOSED** | Common process-group descendants and correctly assigned Windows Job descendants are covered. Linux escapees are explicitly deferred; the amended contract honestly makes no unconditional claim. |
| P-04 | **CLOSED by removal** | Neither raw store nor fingerprint store ships. |

### 9.1 The two P defects named as not closed in round 1

- **P-01 — STILL OPEN:** the grammar is concrete but self-invalidating for required records.
- **P-03 — PARTIALLY CLOSED:** the claim is narrowed to the containment actually provided; the escapee case remains deferred.

## 10. Required corrections before another gate

1. Correct the record grammar (`rc-value = int / "-"`), make literal case/slug semantics explicit, define when watchdog/OOM fields are required, and add a canonical wrapper input for BEGIN `host`.
2. Choose one Windows evidence topology. If retaining R2, use `winenum.txt` for findings and a control-record-only sidecar, or make the sidecar the sole stream. Define locking through the held stream, not simultaneous path reopen, and test concurrent blocks and partial writes.
3. Separate control-plane secret variables from safe collector feature gates. Scrub nonce/result/diagnostic/run-dir authority while passing domain/IMDS/write intent explicitly. Preserve a validated target-user HOME rather than forcing `/tmp`.
4. Replace the Linux-only all-39 egress test with platform-real tests: Linux netns/instrumentation for Linux collectors and a Windows VM/host connected to instrumented DNS/LDAP/SMB/IMDS mocks for Windows collectors. Define DNS/routing interception and fail on attempts.
5. Re-audit all 39 stdout paths using the seeded-secret criterion, including command-line-bearing outputs such as unquoted services and sudo policy. Add actual emitter-silencing commits before the invariant-test commit.
6. Reconcile the C-04 threat model. If hostile same-UID collectors remain in scope, nonce secrecy plus same-UID permissions are not an authority boundary; use a controller-owned channel or a privilege boundary the child cannot reopen.
7. Update the rev2 brief's driver path, split its mixed Windows/Linux commit, specify the Windows suspended-launch plumbing/test hook, and define manifest status updates without falsely setting `watchdog_fired` on wrapper crashes.

## 11. Gate

**REJECT — ADR-008 + ADDENDUM-01 is not yet a correct v0.37.0 S1+S2 contract.**

Final counts:

- **M-01..M-14:** 9 CLOSED; 4 STILL OPEN; 1 PARTIALLY CLOSED.
- **Q-01..Q-05:** 3 CLOSED; 1 STILL OPEN; 1 PARTIALLY CLOSED.
- **C-01..C-20:** 16 CLOSED; 4 STILL OPEN.
- **P-01..P-04:** 2 CLOSED; 1 STILL OPEN; 1 PARTIALLY CLOSED.
- **New CLAUDE.md §9 violation:** **NO**. The former fingerprint-temp §9.1 violation is removed; no new §9.1, §9.2, §9.3, §9.4, or §9.5 violation is confirmed.

The blocking amended-contract defects are M-01, M-05, M-09, M-10, partial M-08, Q-01, partial Q-03, C-04, C-11, C-18, C-19, P-01, and partial P-03. The next correction must be a successor ADDENDUM-02 because ADDENDUM-01 is §7-immutable.
