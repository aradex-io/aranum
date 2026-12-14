# Independent xhigh round-1 review — ADR-007 host-enum S1+S2 contract

**Review date:** 13DEC2026  
**Target:** `docs/adr/ADR-007-13DEC2026-host-enum-s1-s2-contract.md`  
**Review scope:** S1 execution-result envelope and S2 OPSEC gates/secret-ref store, bounded by ADR §6  
**Gate verdict:** **REJECT**

> **§7 immutability notice:** This is a dated review artefact. Do not amend it after publication; record corrections or re-review outcomes in a successor artefact.

## 1. Executive conclusion

ADR-007 is substantially better scoped than ADR-005/006, and this review does not revive any deferred schema, dedup, oracle, verdict, dashboard, effective-rights, principal/auth-context, or candidate-consumption work. The rejection is based only on correctness and implementation-readiness defects in S1 and S2 that ADR §6 expressly permits as rejection grounds.

The decisive problems are:

1. The Linux wrapper pseudocode records every non-zero collector exit as zero because it captures `$?` after `!`; timeout classification also conflates real exit 124, OOM/SIGKILL 137, and an actual watchdog expiry.
2. The PowerShell timeout sequence cannot enforce the stated timeout, and the `report.py`/`enum.log`/`data.json` integration claims do not match the current repository interfaces.
3. The secret channel is unframed and unbound, its Windows endpoint is described as both an integer handle and a named-pipe name, and the OPSEC tests omit current collectors that demonstrably leak secrets or write probe files in the default lane.

**Count:** 20 CONFIRMED defects, 4 PLAUSIBLE defects, 7 OUT-OF-SCOPE objection groups rejected under §6, and 10 ACCEPTED-as-stated confirmations.

## 2. Review basis and method

The review read the complete ADR and the requested implementation surface:

- all 21 `standalones/linux/*.sh` collectors;
- all 18 `standalones/windows/*.ps1` collectors;
- `aranumtoolkit/network/report.py`; and
- `aranumtoolkit/network/bulk-enum-linux.sh`.

Repository facts used below include:

- `report.py` accepts an output **directory**, auto-detects an auto-enum/bulk-enum/mixed directory layout, and writes `findings.json`; it does not accept a single `enum.log` and does not write `data.json`.
- `report-dashboard.py`, not `report.py`, owns dashboard `data.json` generation.
- `bulk-enum-linux.sh` composes battery scripts into a target-side SSH payload, forces the final payload status to zero, captures stdout in `linenum.txt` and stderr in `linenum.err`, and later promotes its existing harvest stream on the controller.
- Current default collector behavior includes raw-value output in `linenum-fast.sh`, `juicy-files-hunt.sh`, `thickclient-hunt.sh`, `Invoke-PrivEscEnum.ps1`, `Get-GPPCPassword.ps1`, `Get-LAPSPassword.ps1`, and `Get-StoredCreds.ps1`, plus write probes in `Get-WritablePathDirs.ps1`, `Get-UnquotedServices.ps1`, and `Invoke-PrivEscEnum.ps1`.

## 3. CONFIRMED defects

### C-01 — Bash negation destroys the collector exit code

- **ADR section:** §2.6, lines 106–110.
- **Problem:** The pseudocode uses `if ! timeout ...; then rc=$?; fi`. Inside the `then` branch, `$?` is the status of the negated `!` compound command, which is zero when the wrapped command failed. The collector's actual non-zero status is lost.
- **Failure scenario:** A collector exits 1, 77, 124, or 137. The `then` branch runs and assigns `rc=0`; the wrapper emits `status=completed rc=0`. Every S1 failure/skip/timeout test except the happy path fails.
- **Suggested fix:** Run the command without `!`, temporarily disable `errexit` if necessary, and capture its status immediately (`timeout ...; rc=$?`). Better, use a watchdog implementation that reports timeout via a separate state bit rather than inferring it from the child status.

### C-02 — Exit 124/137 cannot identify a timeout and misclassifies OOM/SIGKILL

- **ADR section:** §2.3 `rc`, §2.4 `timeout`, §2.6 classification, and §2.11 tests 4–5.
- **Problem:** The ADR classifies any observed 124 or 137 as `timeout`. Both are valid collector outcomes independent of the wrapper: a collector can deliberately exit 124, and 137 is the conventional shell result for SIGKILL, including OOM-killer or operator action. The same text says `rc=-` when “signal” applies, while §2.11-4 requires SIGSEGV to be `error rc=139`; signal semantics are therefore internally inconsistent too.
- **Failure scenario:** The kernel OOM-kills a memory-heavy collector before the deadline. GNU `timeout` returns 137 for the killed child, and the wrapper reports a timeout instead of an execution error/OOM-like signal. Conversely, a collector that exits 124 immediately is reported as timing out without consuming its budget.
- **Suggested fix:** Track “deadline fired” independently in the wrapper/watchdog and classify `timeout` only from that fact. Define one consistent signal contract, including whether a signal is represented as a shell-style rc, a separate signal field, or `rc=-`.

### C-03 — The PowerShell timeout sequence waits before it can time out

- **ADR section:** §2.6 PowerShell mirror and §5 Q2.
- **Problem:** The specified `Start-Process -Wait -PassThru ...` does not return until the collector exits, so a later `Wait-Process -Timeout` cannot enforce a deadline. In addition, Windows PowerShell 5.1—the default on many Windows 10 systems—does not provide the same `Wait-Process -Timeout` behavior assumed by the ADR.
- **Failure scenario:** A collector hangs. `Start-Process -Wait` blocks forever, the timeout branch is never reached, and no terminal `[RESULT]` is emitted. The §2.11-5 Pester mirror cannot pass.
- **Suggested fix:** Start without `-Wait`, retain the `Process` object, use `Process.WaitForExit(timeout_ms)` or an explicitly version-gated equivalent, kill the process tree on expiry, drain both redirected streams, and only then emit the result.

### C-04 — Collector output can forge the wrapper-authoritative `[RESULT]`

- **ADR section:** §2.2, §2.6, and §2.8.
- **Problem:** The wrapper forwards collector stdout verbatim and `report.py` parses every line for `[RESULT]`. Nothing distinguishes a wrapper-authored control record from a collector-authored or target-controlled line. This contradicts “wrapper is the sole authority.”
- **Failure scenario:** A collector, or a file being grepped by a collector, emits `[RESULT] collector=creds-hunt status=completed rc=0 ...`. The parser accepts the forged record before or after the real wrapper record; the dictionary entry is then first/last-writer dependent.
- **Suggested fix:** Keep control records on a separate wrapper-only sidecar/descriptor or have the driver construct them from structured wrapper return data. If they must share a text log, escape/tag untrusted collector lines and make the parser accept records only from an authenticated/framed wrapper channel.

### C-05 — Windows collector slug derivation is contradictory

- **ADR section:** §2.3 `collector` and §2.5 Windows collector contract.
- **Problem:** The slug is said to be lowercase, dash-separated, and to match the script basename sans extension. Those conditions cannot all hold for names such as `Get-ADCSMisconfig.ps1`; the ADR example is `get-adcsmisconfig`, which is neither the literal basename nor a specified CamelCase-to-dash transformation.
- **Failure scenario:** The driver uses `get-adcs-misconfig`, the wrapper uses `get-adcsmisconfig`, and parser/tests key expected results by `Get-ADCSMisconfig`. One invocation appears missing and another appears unknown.
- **Suggested fix:** Publish an explicit 39-entry basename-to-slug registry, or a deterministic normalization algorithm with collision checks and test vectors for every Windows basename.

### C-06 — Wrapper temp capture violates S2's own default no-write invariant

- **ADR section:** §2.6 versus §3.3 invariant 2.
- **Problem:** `mktemp` without a directory creates stdout/stderr files in the target's default temporary directory, outside `$ARANUM_RUN_DIR`. S2 says the default lane creates, modifies, or deletes no file outside `$ARANUM_RUN_DIR`. The files can also contain the raw secrets S2 is intended to keep out of ordinary artefacts.
- **Failure scenario:** A default invocation of a metadata-only collector still creates two files under `/tmp`; a leaking current collector writes a password or key into them. The no-write invariant fails before collector behavior is considered.
- **Suggested fix:** Reconcile the contracts. Prefer streaming capture through controller-owned pipes. If files are unavoidable, create them inside a mode-0700 run directory, document that exception, enforce restrictive permissions, and keep raw-secret-producing collectors off those streams.

### C-07 — Temp files and child state are not cleaned up on wrapper failure

- **ADR section:** §2.6.
- **Problem:** Cleanup is a final `rm -f`, not an EXIT/INT/TERM trap. Failures in timestamping, `wc`, `cat`, `printf`, the wrapper itself, or external cancellation can strand files. The wrapper also unconditionally exits zero even if forwarding or result emission fails.
- **Failure scenario:** The filesystem fills while forwarding stderr. The result line is absent or truncated, the wrapper returns zero, and raw collector output remains in the temp file.
- **Suggested fix:** Install cleanup traps immediately after allocation; check every capture/forward/write operation; emit a wrapper-error diagnostic through a reliable driver channel; and return a non-zero wrapper status to the driver even if the composed outer payload later normalizes its own status.

### C-08 — `report.py` cannot be invoked on `enum.log` “the same way it is today”

- **ADR section:** §2.8–§2.10.
- **Problem:** Current `report.py` takes an output directory, detects a repository-specific tree, and walks evidence files. It does not accept a standalone `enum.log`. The new driver specifies only `enum.log`, not the `_meta.json`/host directory structure required by the bulk walker or a new log-ingress adapter.
- **Failure scenario:** `run-host-enum.sh` writes `/run/enum.log` and invokes `report.py /run/enum.log`. `report.py` rejects it as “not a directory.” Passing `/run` instead yields no bulk host because the required metadata/layout markers are absent.
- **Suggested fix:** Define the exact artefact tree and add a normative `report.py` ingress path for it, including host identity, expected collector manifest, log path, parser ordering, diagnostics, and tests through `collect()` and `main()`.

### C-09 — `report.py` does not own or emit `data.json`

- **ADR section:** §2.8, §2.9, and §3.7.
- **Problem:** The ADR repeatedly says `report.py` adds `host_enum_results` and `secret_refs` to `data.json`. Current `report.py` writes `findings.json`; `report-dashboard.py` separately builds and writes `data.json`. This is a false compatibility/ownership assertion under §6.
- **Failure scenario:** An implementer adds both keys to `findings_json` in `report.py` and assumes the dashboard payload contains them. The dashboard rebuilds its own model and writes `data.json` without those keys, so consumers and ADR tests disagree.
- **Suggested fix:** Choose the actual canonical document. Specify additions to `findings.json` and, only if needed, an explicit later/parallel dashboard projection owned by `report-dashboard.py`. Update names, owners, and integration tests throughout §§2–3.

### C-10 — Host/collector correlation and wrapper-bypass warnings are unimplementable

- **ADR section:** §2.8 and §2.11 tests 10–11.
- **Problem:** `[RESULT]` has no host/run/invocation identifier, while the proposed merged `enum.log` has no normative host or collector framing. Current findings are derived from evidence path/service and generally do not carry the originating standalone collector slug. `report.py` therefore cannot emit exactly one warning per `(host, collector)` that had findings but no result.
- **Failure scenario:** `linenum-fast.sh` and `thickclient-hunt.sh` both emit a `THICKCLIENT-*` line into the same log and one wrapper crashes. The parser cannot determine which collector produced the finding or which `(host, collector)` result is absent.
- **Suggested fix:** Give every invocation a stable invocation id and explicit host/collector frame; include the driver's expected invocation manifest; associate findings and results with that frame before flattening; and define duplicate/missing record handling.

### C-11 — Current collector failures still become `completed`

- **ADR section:** §2.1, §2.4–§2.5, §2.11, and §7 implementation checklist.
- **Problem:** The wrapper can classify only the exit status it receives. Many current collectors swallow errors or fall through with zero: for example, `Get-LAPSPassword.ps1` catches a failed directory search, prints an error, and exits zero; `Get-GPPCPassword.ps1` continues after read errors; many Linux collectors currently use only `set -u`, not the promised `set -uo pipefail`. The delivery checklist names five `exit 77` conversions but no all-39 fatal-path audit, and tests use synthetic collectors only.
- **Failure scenario:** LDAP `FindAll()` fails due to permission or transport. The collector prints “Search failed,” returns zero, and S1 records `completed rc=0`—the exact false-clean failure §2.1 says S1 fixes.
- **Suggested fix:** Make the all-39 exit-semantics conversion an explicit S1 deliverable. Add fixtures for real collector fatal paths and assert non-zero/non-77 exits; do not limit coverage to wrapper stubs and five not-applicable examples.

### C-12 — `--unsafe` enables a harvest endpoint that may not exist

- **ADR section:** §3.2, §3.4–§3.5, and §3.9 tests 4–6.
- **Problem:** Both gate helpers return enabled for every gate when `UNSAFE_MASTER=1`, but §3.5 opens the harvest FD/pipe only when `--harvest-fd` is set. Linux then expands an unset `UNSAFE_HARVEST_FD` under `set -u`; Windows casts the missing value to an integer and may target handle 0. This contradicts the master-gate and store rules.
- **Failure scenario:** The operator runs `--unsafe` without `--harvest-fd`. A collector finds a secret. Linux aborts in the redirection, or Windows opens an invalid/stdin-like handle; the collector becomes `error` or corrupts an unrelated stream.
- **Suggested fix:** Treat the master flag as permission, not endpoint creation. `harvest-fd` must require both unsafe authorization and a separately validated endpoint. Update “enables all” tests to distinguish permission from configured capability.

### C-13 — Harvest endpoint validation is absent

- **ADR section:** §3.4–§3.5.
- **Problem:** Linux tests only whether `UNSAFE_HARVEST_FD` is non-empty; Windows casts whatever is present. There is no prohibition on FD 0/1/2, no open/writable check, no inheritance/ownership check, and no check that the endpoint is distinct from stdout, stderr, `enum.log`, and the target output tree.
- **Failure scenario:** `--harvest-fd 1` is accepted. Raw secret bytes are written to stdout and then into `enum.log`, directly violating the metadata-only default/harvest separation.
- **Suggested fix:** Validate numeric range and openness, reject stdin/stdout/stderr and aliases of ordinary output, establish endpoint ownership before launch, pass only a driver-created endpoint, and fail closed before any collector reads secret bytes.

### C-14 — The raw secret transport is unframed and cannot bind bytes to metadata

- **ADR section:** §3.4–§3.5.
- **Problem:** Collectors write `printf '%s\n' "$raw"` to one FD, while the driver is expected to create NDJSON records containing timestamp, host, collector, kind, fingerprint, length, and base64 data. The raw stream carries no length, invocation id, kind, fingerprint, or acknowledgement. Newline is not valid framing for arbitrary bytes.
- **Failure scenario:** Two secrets containing embedded newlines are emitted, or two parallel collectors share the pipe. Bytes concatenate/interleave, and the driver cannot determine record boundaries or which `[SECRET-REF]` metadata belongs to which bytes. It can silently attach one secret to another fingerprint.
- **Suggested fix:** Define a versioned, bounded binary framing protocol with invocation id, secret id, kind, declared length, digest, payload length, and explicit success/failure acknowledgement. Use one writer at a time or an atomic multiplexing layer and test partial writes, truncation, interleaving, cancellation, and digest mismatch.

### C-15 — The Windows endpoint is simultaneously a handle, a pipe name, and a client

- **ADR section:** §3.4, §3.5, and §5 Q4.
- **Problem:** `Write-SecretMetadata` casts `UNSAFE_HARVEST_FD` to `[int]` and constructs a `FileStream` from it. §3.5 says the value represents a named pipe, while Q4 says it carries `\\.\pipe\aranum-harvest-<run-id>` and the collector is the named-pipe client. A pipe name cannot be cast to an integer handle, and a client must connect with `NamedPipeClientStream` (or an opened safe handle), not the shown constructor.
- **Failure scenario:** The driver sets the documented pipe name. `[int]'\\.\pipe\...'` fails before any bytes are sent, so every Windows harvest becomes an error.
- **Suggested fix:** Choose one model. Prefer a driver-created named-pipe server with explicit ACLs and a collector `NamedPipeClientStream` using the validated pipe name, then layer the framed protocol from C-14 over it. Specify connect timeout, identity checks, disposal, and failure reporting.

### C-16 — “Controller-side” storage has no controller transport

- **ADR section:** §2.7, §2.10, §3.5, and §5 Q4.
- **Problem:** The host-enum driver launches local host collectors and is described as opening the harvest endpoint and writing `$ARANUM_RUN_DIR/secrets-harvest.ndjson`. In remote execution that driver is target-side, yet §2.7 says there is no transport change. A Windows local named pipe is also confined to the target. The ADR never specifies how raw frames cross to a controller-side writer.
- **Failure scenario:** `run-host-enum.sh` is sent through the existing SSH payload. It opens its FD and writes the store in its own run directory—on the enumerated target—contradicting §3.5's security rationale. On Windows the controller cannot consume a target-local named pipe through the unchanged transport.
- **Suggested fix:** Define the trust/location topology for local and remote runs. Reuse or replace the existing controller-side split channel explicitly, identify which process owns each endpoint, and prove that no raw store is created on the target. This transport detail is part of S2, not the deferred collector topology question.

### C-17 — The Linux helper cannot preserve arbitrary raw bytes or report byte length

- **ADR section:** §3.4–§3.6 and §3.9 test 6.
- **Problem:** Bash variables and command arguments cannot contain NUL bytes. `${#raw}` is a character count under multibyte locales, not necessarily a byte count, and `printf '%s\n'` appends an extra byte not reflected in `len`. “Raw bytes” and exact round-trip are therefore false for the specified helper.
- **Failure scenario:** A binary DPAPI/private-key artefact contains NUL or a non-ASCII sequence. The value truncates or changes before transport; the declared length and fingerprint no longer match `raw_b64`, and round-trip validation fails.
- **Suggested fix:** Never place raw bytes in shell variables. Have collectors stream a file/pipe segment or base64-encode with a specified byte-oriented tool and `LC_ALL=C`; compute length/digest over the exact source bytes; and make the framed protocol authoritative for length.

### C-18 — “No non-local egress across all 39” contradicts the Windows collectors

- **ADR section:** §3.3 invariant 3, §3.8, and §3.9 test 3.
- **Problem:** The invariant applies to all 39 collectors, but several Windows collectors require non-local domain traffic in their ordinary path: `Get-ADCSMisconfig.ps1` binds LDAP RootDSE/templates, `Get-LAPSPassword.ps1` performs LDAP searches, `Get-GPPCPassword.ps1` walks `\\domain\SYSVOL`, and `Invoke-PrivEscEnum.ps1` performs SYSVOL/LDAP work when domain-joined. Only IMDS has a network gate and only IMDS is tested.
- **Failure scenario:** A default Windows host-enum run on a domain member contacts a DC and SYSVOL. It violates the normative invariant even if all secret redaction changes are correct. Gating all such traffic would instead make those collectors non-functional without an unmentioned flag.
- **Suggested fix:** State the actual policy precisely. If all non-local egress is prohibited by default, add a separately named, explicit domain-query gate and applicability behavior. If authorized domain reads are intended, narrow the invariant and add destination/protocol/credential constraints plus tests for every network-capable collector.

### C-19 — Raw-secret tests omit current, known default-lane emitters

- **ADR section:** §3.1, §3.8, §3.9 test 1, and §7 S2 checklist.
- **Problem:** The required test names only seven collectors, yet current raw output also exists in collectors outside that set: `linenum-fast.sh` prints matching history/config lines; `juicy-files-hunt.sh` prints credential and weak-password samples; `thickclient-hunt.sh` prints FileZilla/VPN/DB/config values; and `Invoke-PrivEscEnum.ps1` prints AutoLogon and config-secret lines. The “7 collector rewrites” checklist cannot establish an invariant across 39 collectors.
- **Failure scenario:** All named §3.9-1 tests pass, but `linenum-fast.sh` emits `password=...` from shell history and `Invoke-PrivEscEnum.ps1` emits `DefaultPassword=...` in the very same default sweep.
- **Suggested fix:** Build the test matrix from the complete collector registry, seed each known leak source, and fail on raw sentinel bytes on **all** ordinary streams/artefacts. Include composites and dedicated collectors; make every known current violation a regression fixture before declaring the invariant closed.

### C-20 — No-write enforcement tests the wrong collectors and misses real write probes

- **ADR section:** §3.3 invariant 2, §3.8, and §3.9 tests 2 and 10.
- **Problem:** The required spot-check covers `creds-hunt`, `juicy-files-hunt`, and `Get-ADCSMisconfig`, but current default writes occur in `Get-WritablePathDirs.ps1`, `Get-UnquotedServices.ps1`, and `Invoke-PrivEscEnum.ps1`, each of which creates and deletes probe files in candidate target directories. The proposed static grep is about raw-secret emission and cannot prove control-flow guarding or no-write behavior.
- **Failure scenario:** CI observes zero writes from the three named collectors and passes. `Get-WritablePathDirs.ps1` then writes `.write_test_<guid>` into every writable PATH directory during an unflagged production run, directly violating CLAUDE.md §9.1 and ADR §3.3.
- **Suggested fix:** Replace write probes with effective-rights/read-only checks for this release or place them behind `--write`. Trace every collector in the default lane, assert allowed-path writes only, seed known writable directories, and add explicit regression tests for all three current writers and their composite copies.

## 4. PLAUSIBLE defects requiring resolution or proof

### P-01 — The “exact” result grammar disagrees with its emitter

- **ADR section:** §2.3 and §2.6.
- **Problem:** The normative example has two spaces between `rc` and `dur_ms`; the pseudocode emitter writes one. The prose says the record is exact and the parser is strict on ordering, but does not say whether arbitrary horizontal whitespace is accepted.
- **Failure scenario:** A literal parser built from the shown grammar rejects the wrapper's own output, or a permissive parser accepts malformed spacing that another consumer rejects.
- **Suggested fix:** Publish an ABNF/regex and canonical serialization. Prefer exactly one ASCII space between fields and tests that reject leading, trailing, duplicate, missing, and non-ASCII whitespace.

### P-02 — PowerShell script launch and encoding are underspecified

- **ADR section:** §2.6.
- **Problem:** `Start-Process` needs a real executable and argument list; a `.ps1` path is not uniformly directly executable. The ADR also requires UTF-8 records but does not choose Windows PowerShell versus `pwsh`, `-File` quoting, execution policy, or stdout/stderr encoding.
- **Failure scenario:** Windows PowerShell 5.1 emits UTF-16LE or cannot launch the script path, so byte counts and the UTF-8 one-line grammar diverge even though the collector itself is valid.
- **Suggested fix:** Specify the exact host executable/version negotiation, argument escaping, `-NoProfile`/policy behavior, and explicit UTF-8 stream encoding; add non-ASCII and spaced-path tests.

### P-03 — Timeout cleanup may leave descendant processes alive

- **ADR section:** §2.4 and §2.6.
- **Problem:** Linux describes signals but not the process-group/session contract; Windows says only `Stop-Process` on the launched process. Collectors can spawn children that inherit output or harvest handles.
- **Failure scenario:** The parent exceeds the deadline and dies, but a child continues enumerating or holding the pipe open. The wrapper either hangs while draining or emits `timeout` while target activity continues.
- **Suggested fix:** Define and test process-tree containment and termination on both platforms, including grandchildren that ignore TERM and inherit stdout/stderr/harvest handles.

### P-04 — Secret-store creation, concurrency, and lifecycle are not hardened

- **ADR section:** §3.5.
- **Problem:** The ADR does not specify restrictive creation mode/ACL, no-follow/exclusive creation, atomic append/rename, record-size limits, disk-full behavior, concurrent writer serialization, or a retention/purge default. `$ARANUM_RUN_DIR` may provide some protection, but the contract does not require it.
- **Failure scenario:** A pre-existing symlink or permissive run directory redirects/opens the secret store, or a partial disk-full write leaves valid-looking truncated NDJSON containing raw base64.
- **Suggested fix:** Specify exclusive no-follow creation, 0600/current-user ACL, bounded frames/store size, serialized durable writes, partial-write recovery, explicit retention choice, and auditable purge semantics.

## 5. OUT-OF-SCOPE objections rejected under ADR §6

These are not defects in the gate decision. Each is recorded so a later reviewer does not mistake deliberate deferral for an omission in this review.

| Group | Rejected objection | Why §6 rejects it |
|---|---|---|
| OOS-01 — finding schema v2 | ADR-007 does not publish host/service/line/evidence/rule/logical/category/KB schema-v2 fields or a JSON Schema. | §§1, 4, and 6 explicitly preserve the existing finding-object schema and defer schema v2 to v0.39.0; rejecting for its absence would exceed this review's S1/S2 scope. |
| OOS-02 — canonical finding dedup | ADR-007 does not define the prior full-contract dedup key, merge algebra, or cross-producer reconciliation. | §§1, 4, and 6 explicitly defer finding dedup to the v0.39.0 dedup/schema ADR. C-04/C-10 address S1 control-record authority/correlation, not deferred finding dedup. |
| OOS-03 — 39-row oracle contract | The ADR does not specify exact finding predicates, applicability, or expected findings for every collector. | §§1, 3.8, 4, and 6 explicitly defer detection correctness/oracles to v0.39.0. C-11/C-18–C-20 concern execution status and S2 invariants, not whether collectors detect the right vulnerabilities. |
| OOS-04 — verdict/severity/confidence triplet | The ADR lacks a new verdict model, candidate severity caps, and confidence policy. | §§1 and 4 defer these axes to v0.38.0, and §6 forbids rejection for their absence. |
| OOS-05 — dashboard | The ADR does not add a host-enum dashboard section, search, or ERR-denominator repair. | §§1, 2.9, 4, and 6 explicitly defer dashboard consumption to v0.39.0. C-09 is instead the in-scope false claim that `report.py` currently owns `data.json`. |
| OOS-06 — Windows effective-rights ACL | Current Windows collectors still use approximate ACL checks rather than `AccessCheck()`-grade effective rights. | §§1, 4, and 6 defer that rewrite to v0.38.0. C-20 addresses actual default writes, not the accuracy of ACL verdicts. |
| OOS-07 — principal/auth/consumption metadata | The ADR lacks `principal_id`, `auth_context`, and `candidates_consumed` bookkeeping. | §4 names `principal_id`/`auth_context` and `candidates_consumed` as v0.38.0 work; §6 disallows using those deferred identity/consumption fields as rejection grounds. |

## 6. ACCEPTED-as-stated confirmations

The following design statements are accepted on their own terms; the defects above require implementation corrections around them, not reversal of these decisions.

| ID | ADR section | Confirmation |
|---|---|---|
| A-01 | §§1, 4, 6 | The S1+S2 scope cut is explicit, reviewable, and appropriately separates named future ADR work from this gate. |
| A-02 | §2.2 | Making the wrapper, rather than each collector, the intended authority for the terminal execution record is the correct responsibility boundary. |
| A-03 | §2.4 | `completed` correctly means execution completed with rc 0; it does not claim a finding, clean result, or applicability. |
| A-04 | §2.4–§2.5 | A distinct affirmative `exit 77` not-applicable signal is preferable to inferring applicability from empty output. |
| A-05 | §2.7 | Preserving payload-level exit zero while carrying collector outcomes out-of-band is compatible with the existing sweep ownership model in principle. |
| A-06 | §2.3 | Versioning the minimal result record and including duration and byte counts is a useful additive execution envelope once authority, grammar, and timeout semantics are fixed. |
| A-07 | §2.5 | Treating `##COLLECTOR-CLAIM##` as logging-only and never as authoritative status is the right trust rule. |
| A-08 | §3.2–§3.5 | Raw-secret storage belongs on the controller, not as a persistent target-side global; the stated security boundary is correct even though its transport is incomplete. |
| A-09 | §3.5–§3.7 | Keeping raw bytes out of `enum.log`, findings, result records, and report metadata while exposing opaque metadata is the correct separation. |
| A-10 | §3.2 and §3.9 | Independent selective gates alongside an explicit master unsafe authorization are a reasonable operator model, provided the master does not synthesize missing endpoints and every endpoint is validated. |

## 7. Round-2 requirements and gate

Round 2 should not reopen deferred §4 work. It should demonstrate three focused repairs:

1. **Make the execution envelope truthful:** correct Bash rc capture; distinguish watchdog expiry from ordinary exits/signals/OOM; implement a real PowerShell deadline and process-tree cleanup; isolate wrapper control records from collector output.
2. **Define the actual report ingress:** publish the host/invocation artefact layout, collector/host correlation, missing/duplicate behavior, and a real `report.py` integration that writes the correct canonical document (`findings.json`, with any dashboard projection owned separately).
3. **Make S2 enforceable end to end:** define a framed, metadata-bound controller transport; choose a coherent Windows named-pipe API; validate endpoints; convert every known leaking/writing collector and composite path; and test all 39 default-lane invariants against the known violations.

**GATE: REJECT — top three must-fix blockers for round 2 are (1) truthful cross-platform exit/timeout classification, (2) repository-accurate `report.py`/artefact integration with wrapper-only record authority, and (3) a framed controller-side secret channel plus exhaustive OPSEC regression coverage for the collectors that currently leak or write.**
