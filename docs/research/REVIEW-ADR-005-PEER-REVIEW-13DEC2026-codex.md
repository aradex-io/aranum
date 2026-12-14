# Independent xhigh review — ADR-005 host-enum finding contract

## Gate verdict

**REJECT for Phase 4 → Phase 5 as written.**

The architecture is directionally right: separate execution status from finding verdict, retain per-host truth, add source-independent classes, redact default output, and make unsafe behavior opt-in. However, five contract areas are not yet safe to implement:

- The canonical key includes evidence text, so the three named cross-script scenarios generally do **not** deduplicate.
- The result record is collector-authored even though timeout, crash, signal, and missing-record outcomes can only be authoritatively produced by the wrapper.
- The finding object has no compatibility contract with the existing schema consumed by `report.py` and the dashboard.
- The OPSEC design has an unresolved target-side/controller-side secret-store boundary and incomplete raw-secret coverage.
- Every oracle row needs at least one correction, clarification, or KB migration rule before it is an implementation-grade predicate.

No files or git state were changed.

Counting convention: “oracle contract defects” counts one defect per affected script row, even when a row has several sub-defects. “Dedup collisions” includes both false merges and failures to merge the same canonical fact.

---

## 1. Schema correctness

### What is correct

The following decisions should remain:

- `verdict`, `severity`, and `confidence` as independent axes.
- Separate `class_id` from producer identity.
- Per-entity findings as persisted truth.
- `source_scripts` as plural provenance.
- A secret reference rather than raw sensitive bytes in ordinary findings.
- Separate execution records rather than encoding collector failure as a finding.

### Defects

| ID | Defect | Consequence | Required correction |
|---|---|---|---|
| SC-1 | No schema discriminator or coexistence adapter. The proposed object at [ADR-005 §1](/srv/share/dev/aranum/docs/adr/ADR-005-13DEC2026-host-enum-finding-contract.md:21) omits the existing `schema_version`, `host`, `service`, `line`, `evidence_path(s)`, `rule_id`, `logical_id`, `category`, and `kb_id` surface created by [report.py](/srv/share/dev/aranum/aranumtoolkit/network/report.py:577). | The dashboard currently indexes `host`, `service`, `line`, and `evidence_path`; host-enum findings cannot simply enter that pipeline. | Add `record_type` and `schema_version`, then define a normative adapter to the existing v2 finding. Either make the new schema a strict superset or persist a separate `host_enum_findings[]` collection with an explicit dashboard adapter. |
| SC-2 | `host_id` and domain identity are undefined. The key permits “domain SID / FQDN” as alternatives at [ADR-005:85](/srv/share/dev/aranum/docs/adr/ADR-005-13DEC2026-host-enum-finding-contract.md:85). | The same domain splits when one collector emits a SID and another emits an FQDN; hostname/IP/alias changes similarly split hosts. | Define one canonical identity type per scope, plus aliases: preferably asset UUID for hosts and domain SID for AD domains, with normalized FQDN only as fallback and a tagged identity representation. |
| SC-3 | Auth/principal context is absent. Existing ingestion already attaches `auth_context` at [report.py:1978](/srv/share/dev/aranum/aranumtoolkit/network/report.py:1978). | Sudo, token, LDAP, ADCS, LAPS, file-access, and effective-right findings from two principals can merge even though the truth is principal-dependent. | Add `principal_id` or canonical `auth_context`, with a per-class rule declaring whether it participates in identity. |
| SC-4 | The entity taxonomy covers only ten types and has no default canonicalization contract. | There is no identity definition for sudo rules, cron jobs, registry values, sysctls, applications, credential occurrences, systemd units, accounts, package records, or configuration properties. | Add every entity type used by §6 before implementation, including required components and normalization. Reject unknown types unless a versioned extension namespace is used. |
| SC-5 | `evidence_public` is shown as a string, but its fingerprint is described as “sorted keys” at [ADR-005:109](/srv/share/dev/aranum/docs/adr/ADR-005-13DEC2026-host-enum-finding-contract.md:109). | Canonicalization is undefined; semicolon concatenation is lossy, order-dependent, and not machine-readable. | Make public evidence an array of structured observations: `{source, predicate, value, locator, observed_at}`. Keep a derived display string only for compatibility. |
| SC-6 | `source_scripts[]` is plural while `collector_version` is singular. | A merged finding cannot say which version produced which observation. | Replace both with `observations[]`, each carrying `script_id`, `collector_version`, invocation ID, evidence, timestamp, and artifact reference. |
| SC-7 | `check_id` versus `class_id` is not defined, and several check IDs encode the verdict (`...-CANDIDATE`, `...-CONFIRMED`). | The same fact changes identity when its verdict improves; candidate-to-confirmed promotion cannot be a normal state transition. | Define `check_id` as the detector/predicate and `class_id` as the stable semantic finding class. Remove verdict words from both IDs. |
| SC-8 | `attack_chain` and `candidates_consumed` contain `check_id`s, which are neither occurrence-unique nor host/entity-specific. | Confirming one ESC1 could appear to consume every ESC1 candidate in the run. | Use canonical `finding_id` references or typed relation objects such as `{relation:"requires", finding_id:...}`. |
| SC-9 | `secret_ref` and `secret_kind` are scalars, and merge selects the first non-null pair. | A merged file containing two secrets loses one; independently chosen first values can pair the wrong kind with the wrong reference. | Use `secret_refs[]` with `{ref, kind, source_observation_id, locator}`. |
| SC-10 | Requiredness, nullable fields, enum validation, timestamps, and artifact provenance are unspecified. | Different scripts will serialize incompatible “valid” objects; old consumers may silently accept malformed records. | Publish a JSON Schema or equally strict validation table. Include `observed_at`, evidence artifact reference, required fields by scope/entity, compatibility rules, and unknown-field policy. |

`candidates_consumed` is not redundant in the current design because the faulty key will not merge differently identified candidate and confirmed records. After fixing identity, it should be removed for same-class promotion and replaced by typed relationships only for genuinely distinct prerequisite findings.

---

## 2. Execution-result envelope

**Verdict: incomplete and unsafe as the authoritative run record.**

The key design error is “every script emits exactly one terminal result” at [ADR-005:59](/srv/share/dev/aranum/docs/adr/ADR-005-13DEC2026-host-enum-finding-contract.md:59). A script cannot reliably report its own timeout, SIGKILL, interpreter crash, transport loss, or wrapper failure. The isolated wrapper must own the authoritative record.

| Scenario | Current behavior | Required behavior |
|---|---|---|
| Completed, zero findings | Covered. | Retain. Persist the run independently of findings. |
| Findings emitted, then crash | No partial state. A missing result becomes a parser error and may discard useful findings. | Preserve validated findings and record `status=error`, `completeness=partial`, plus emitted/accepted counts. |
| Non-zero exit, no result | Parser error only; no durable execution record is specified. | Wrapper synthesizes `error` with exit code, signal, and diagnostics reference. |
| Non-zero exit plus `completed` result | No reconciliation rule. | Wrapper outcome wins; contradictory collector result is retained as a diagnostic. |
| Hang exceeding timeout | A hung script cannot emit `timeout`. | Wrapper sends TERM, then KILL after a grace period, reaps descendants, and writes the result. An outer watchdog must protect the wrapper itself. |
| Two results from composite and child | “Exactly one in a run block” rejects legitimate nested invocations. | Give every invocation an `invocation_id` and optional `parent_invocation_id`; enforce exactly one result per invocation, not per concatenated file. |
| Duplicate result for one invocation | Parser error is appropriate, but no durable status remains. | Wrapper records `error`, reason `duplicate_result`, and preserves both raw records as diagnostics. |
| Result says `findings=3`, parser accepts 2 | Undefined. | Treat as partial/error; carry `emitted_findings`, `accepted_findings`, and rejected-record count. |
| Dependency absent | Meaning depends on a fixture “supposed to have it.” | `skipped_dependency` must describe the observed run. Fixture expectation is a test assertion, not part of production status semantics. |
| Truncation/budget exhausted | Currently misclassified as dependency failure in S4. | Record partial completion and a limitation such as `scan_budget_exhausted`. |

The space-delimited line also lacks safe encoding for reasons and future fields. Prefer a dedicated wrapper-owned JSON sidecar or `RESULT|<canonical JSON>` on a dedicated control descriptor. Ordinary collector stdout must not be able to spoof an authoritative result.

The Phase 2 wording “attach `execution_status` to each run’s finding set” at [Phase 2:33](/srv/share/dev/aranum/docs/plans/PLAN-007-PHASE2-13DEC2026-host-enum-sprint-scaffold.md:33) is insufficient: zero-finding runs have no finding to carry that state. Persist `collector_runs[]` separately.

---

## 3. Dedup key collisions and missed merges

**Verdict: the key does not accomplish source-independent deduplication.**

The core problem is `evidence_fingerprint` inside `finding_id`. Evidence is an observation about an identity, not part of the identity. Two collectors almost always phrase or structure evidence differently.

### Required identity split

Use two IDs:

```text
finding_id = SHA256(
  canonical_json({
    schema: "host-enum-finding-id-v1",
    scope_identity,
    class_id,
    entity_type,
    entity_key,
    principal_key_if_class_requires_it
  })
)

observation_id = SHA256(
  finding_id || invocation_id || source_script || canonical_evidence
)
```

### Seven concrete identity failures

| ID | Scenario | Actual result under ADR-005 | Correct result |
|---|---|---|---|
| D-1 | ADCS ESC1 from `Get-ADCSMisconfig.ps1` and `Invoke-PrivEscEnum.ps1` | Same template and class still split when their evidence strings differ. The composite also has no normative mapping to the dedicated class. | One domain/template/principal-scoped ESC1 finding with two observations, assuming both evaluated the same predicates. |
| D-2 | `host-posture.sh` NOPASSWD versus `sudo-enum.sh` | The posture check uses existing `LIN-ACCT-NOPASSWD`; sudo proposes per-rule IDs and entities, so they do not collide. | Do **not** merge the host summary indiscriminately with every rule. Persist the posture summary separately; merge only observations of the same normalized sudo rule and principal. |
| D-3 | Credential found by `creds-hunt.sh` and `linenum-fast.sh` | Different redacted evidence fails to merge. Conversely, two secrets in one file can merge if their redacted evidence is identical, and the first secret reference wins. | Entity identity must include a safe occurrence locator such as normalized path + store/key/XPath, never the secret bytes. |
| D-4 | Same host/entity observed under two users | Principal context is absent from the key. | Principal-dependent classes include canonical auth context. Principal-independent classes explicitly omit it. |
| D-5 | Domain SID versus FQDN, or host alias versus IP | Same asset splits because identity allows alternate forms without a canonical choice. | One tagged canonical identity with separately stored aliases. |
| D-6 | Candidate and confirmed variants | IDs such as `WIN-SVC-UNQUOTED-CANDIDATE` and `...-CONFIRMED` make the verdict transition a different check. | Stable class/check identity; verdict is mutable merged state. |
| D-7 | Merge then ingest again | The merge concatenates evidence, says to rehash it, but retains the pre-merge ID at [ADR-005:111](/srv/share/dev/aranum/docs/adr/ADR-005-13DEC2026-host-enum-finding-contract.md:111). The stored body therefore no longer hashes to its ID, and merge order changes output. | Evidence never affects `finding_id`. Union observations by `observation_id` and make merge associative, commutative, and idempotent. |

The current `report.py` already has special cross-source logic because evidence identity cannot collapse ADCS text and structured findings; see [report.py:2516](/srv/share/dev/aranum/aranumtoolkit/network/report.py:2516). ADR-005 should remove that class-specific necessity, not recreate it in a new key.

---

## 4. Verdict, severity, and confidence

### Ceiling verdict

The `informational ≤ low` ceiling is reasonable. The `candidate ≤ medium` ceiling is too tight.

Phase 3 recommended candidate-high at [research:28](/srv/share/dev/aranum/docs/research/RESEARCH-HOSTENUM-PRIOR-ART-13DEC2026-v0.37.0.md:28). Phase 2 is internally contradictory: its goal says medium at [Phase 2:132](/srv/share/dev/aranum/docs/plans/PLAN-007-PHASE2-13DEC2026-host-enum-sprint-scaffold.md:132), while its acceptance matrix allows candidate-high at [Phase 2:138](/srv/share/dev/aranum/docs/plans/PLAN-007-PHASE2-13DEC2026-host-enum-sprint-scaffold.md:138).

Use:

- `confirmed`: critical, high, medium, low, info
- `candidate`: high, medium, low
- `informational`: low, info

A high-impact, high-confidence condition missing one environmental prerequisite can legitimately be `candidate/high`; only `critical` should require confirmation.

### Findings that would incorrectly lose signal

- `Get-UnquotedServices.ps1` is forced to candidate unless an unsafe write probe runs. A correct `AccessCheck` plus exact loader-candidate analysis can confirm writability without target mutation.
- `Get-WritablePathDirs.ps1` has no confirmed class at all, even where a privileged consumer and effective write are proven.
- Effective access to a rootful Docker API can be a confirmed high-impact control primitive; filesystem socket presence alone remains candidate/informational.
- A readable, syntactically valid cleartext credential, GPP cpassword, LAPS value, or private key is a confirmed exposure even if the default output redacts the value.
- A complete ADCS template predicate may be candidate/high when CA reachability or current-principal enrollment cannot be established, rather than being flattened to medium.

### Incorrect candidate classifications

The following are inventory unless linked to a specific vulnerable predicate:

- io_uring syscall availability.
- User-namespace availability.
- Successful issuance of an AWS IMDSv2 token.
- An encrypted LAPS blob that the current principal cannot decrypt.
- An ordinary user-readable DPAPI store belonging to that same user.

### Confidence defect

The confidence rules at [ADR-005:139](/srv/share/dev/aranum/docs/adr/ADR-005-13DEC2026-host-enum-finding-contract.md:139) measure serialization technique, not oracle truth. Phase 0 explicitly found that structured JSON can still carry corrupted scope or a wrong predicate.

Confidence should describe predicate reliability and completeness:

- High: all required inputs successfully acquired and the class-specific predicate evaluated deterministically.
- Medium: evidence is complete enough for the verdict but includes a documented inference.
- Low: incomplete, heuristic, version-only, or ambiguous evidence.

Pattern matching can be high confidence; structured parsing can be low confidence.

Finally, max-merging verdict, severity, and confidence independently can manufacture a combination no producer asserted. Merge observations first, then re-evaluate the class policy over the merged predicate set.

---

## 5. OPSEC gate completeness

### Confirmed coverage

The three currently known Windows write probes are named, and IMDS token issuance has its own gate. This covers the Phase 0 target-write mechanisms.

### Five remaining gaps

| ID | Gap | Required correction |
|---|---|---|
| O-1 | The harvest table omits `Invoke-PrivEscEnum.ps1`, which currently prints AutoLogon and application configuration secrets. It also does not explicitly say whether `juicy-files-hunt.sh`, `linenum-fast.sh`, and `thickclient-hunt.sh` are permanently redacted or acquire a gated raw lane. | State normatively that these scripts are permanently metadata-only, or add them to the harvest gate. Add `Invoke-PrivEscEnum.ps1` to one of those two contracts even though it is outside the default lane. |
| O-2 | `--unsafe` cannot “atomically enable `--harvest-fd <N>`” without an FD value. | `--unsafe` may enable permission to harvest but must not invent a descriptor. Require an explicit valid harvest channel/store even when unsafe is set. |
| O-3 | No rule rejects FD 1 or 2. Existing collector logic accepts numeric open descriptors, so setting the harvest FD to stdout/stderr would put raw secrets into ordinary captured output. | Require a dedicated descriptor ≥3, verify it is open and controller-owned, and reject aliases of stdout/stderr and ordinary report files. |
| O-4 | The store’s execution location is ambiguous. If `secret_store_put()` runs inside a remotely executed collector, `./aranum-secrets-<run_id>` is created on the target. The default location is also not an operator-passed path, conflicting with CLAUDE §9.3. | Only the controller/wrapper may write the store. Require `--secret-store <path>` or equivalent whenever harvesting; do not create a default target-side directory. |
| O-5 | IMDS is contradictory: §5 says “GET-less provider sniff,” while §6 promises AWS/GCP/Azure provider findings that normally require provider-specific HTTP requests. | Choose and test one contract: route/DMI-only provider inference with no HTTP, or explicitly permitted bounded GET/header probes. Keep token-issuing PUT gated. |

Write probes must also report failed cleanup as an error and record the leftover path. A create-then-delete operation is not harmless if deletion fails.

---

## 6. Oracle contract per script

### KB namespace collision

The proposed uppercase IDs belong in the current `checks` namespace, whose syntax is enforced at [report.py:444](/srv/share/dev/aranum/aranumtoolkit/network/report.py:444). Existing KB entries already cover many of the same semantics:

- `WIN-AIE` at [finding-kb.json:7430](/srv/share/dev/aranum/aranumtoolkit/network/finding-kb.json:7430).
- `LIN-ACCT-NOPASSWD` at [finding-kb.json:5930](/srv/share/dev/aranum/aranumtoolkit/network/finding-kb.json:5930).
- `LIN-CRON-PERMS` at [finding-kb.json:6184](/srv/share/dev/aranum/aranumtoolkit/network/finding-kb.json:6184).
- `LIN-CTR-DOCKERSOCK` at [finding-kb.json:6361](/srv/share/dev/aranum/aranumtoolkit/network/finding-kb.json:6361).
- `LIN-SYSCTL-USERNS` at [finding-kb.json:5453](/srv/share/dev/aranum/aranumtoolkit/network/finding-kb.json:5453).
- Older regex classes for GPP, LAPS, ADCS, PrintNightmare, writable pipes, NOPASSWD, Docker, and thick-client secrets.

ADR-005 never defines `class_id ↔ kb_id/check_id` mapping or old-rule aliases. Without that, the same semantic fact appears twice in H-6 because the dashboard groups primarily by `kb_id` at [report-dashboard.py:2268](/srv/share/dev/aranum/aranumtoolkit/network/report-dashboard.py:2268).

### Linux — 21 defective rows

| Script | Verdict | Concrete defect and correction |
|---|---|---|
| `apt-source-check.sh` | Defect | `LIN-APT-CONFIG-INJECTABLE` is undefined. Current environment `APT_CONFIG` does not prove that a future privileged apt process preserves it. Require a configured privileged apt hook/consumer, exact referenced path, current-principal effective write, and execution context; do not classify cache/database directories as hooks. |
| `capabilities-enum.sh` | Defect | `LIN-FSCAP-<name>-*` is an unbounded dynamic ID. Define stable classes per abuse primitive and require exact path, root ownership where relevant, capability sets/effective bit, executable access, mount flags, and recipe predicates. Current broad set begins at [capabilities-enum.sh:5](/srv/share/dev/aranum/standalones/linux/capabilities-enum.sh:5). |
| `container-detect.sh` | Defect | Writable socket, host mount, and capability predicates are not defined. Distinguish path presence, effective connect/API authorization, rootful daemon identity, actual host-root mount access, exact `CapEff` bits, namespaces, and current UID. |
| `creds-hunt.sh` | Defect | `LIN-CRED-<store>-REF` lacks a safe occurrence identity, verdict policy, and store taxonomy. Define path + structured key/XPath/record locator, validation level, exposure principal, and secret kind. Preserve auth scope rather than the current reset path identified around [creds-hunt.sh:188](/srv/share/dev/aranum/standalones/linux/creds-hunt.sh:188). |
| `cron-enum.sh` | Defect | “Canonical job + payload path” does not repair quoted paths, interpreters, relative commands, shell indirection, or wildcard injection. A wildcard candidate also requires a writable working directory and a compatible command/options context. |
| `group-enum.sh` | Defect | “Usable privileged resource” is not an oracle. Define one stable class per group/resource pair and prove access to the actual socket/device/file/service, not membership alone. |
| `host-posture.sh` | Defect | “Existing IDs unchanged” freezes known bad semantics: service-active firewall, static SSH defaults, and literal NOPASSWD counts. Only the error issue is addressed. The oracle contract must correct these predicates, not just add `RESULT`. |
| `imds-check.sh` | Defect | `TOKEN-ISSUED` is not a confirmed vulnerability; it confirms IMDSv2 behavior. Provider identification conflicts with the GET-less default. Separate link-local reachability, provider inference, IMDSv1 unauthenticated metadata response, and gated token issuance. |
| `io-uring-check.sh` | Defect | A harmless successful syscall is informational surface, not a vulnerability candidate by itself. A candidate must name a CVE/class and include version/patch and mitigation predicates. |
| `juicy-files-hunt.sh` | Defect | “Secret metadata” has no validation or occurrence locator. Require a parsed assignment/format, normalized path and key name, false-positive exclusions, and permanent redaction. Filename presence stays informational. |
| `key-harvest.sh` | Defect | BEGIN+END is insufficient; Phase 0 required actual key parse validation. `MAX_FILES` exhaustion is partial/truncated, not `skipped_dependency`. |
| `linenum-fast.sh` | Defect | “Decomposed IDs matching dedicated scripts” is not an enumerated contract. List the exact classes and predicates or mark all of its findings non-ingestable smoke diagnostics. Excluding it from the default lane does not define its smoke-lane output. |
| `looney-check.sh` | Defect | Package/distro revision alone is insufficient; require a relevant root-SUID binary linked to the affected libc and an unpatched package revision. Candidate-only is safe but prevents confirmation even when all predicates are proven. |
| `namespaces-check.sh` | Defect | Availability is informational. A candidate needs a named exploit class and its other prerequisites. Also distinguish empirical `unshare` success from the existing sysctl posture check. |
| `overlayfs-check.sh` | Defect | `<n>` is not an enumerated check registry. Name each CVE/class and require empirical overlayfs/userns availability, exact distro kernel package/revision, backport state, and relevant mount capability before confirmation. |
| `proc-hardening-check.sh` | Defect | “One ID per property; per-property verdict” supplies neither IDs nor thresholds. Reuse or supersede the existing `LIN-SYSCTL-*`, `LIN-LSM-MAC`, and `LIN-MNT-*` entries and define read failures as unknown/error. |
| `pwnkit-check.sh` | Defect | Add root ownership, SUID bit, `nosuid` consideration, executable reachability, and unpatched package revision. Searching outside PATH alone is insufficient. |
| `sudo-enum.sh` | Defect | Dynamic rule IDs and “structured command/rule” do not capture principal, host/runas target, tags, allowed arguments, digests, `NOEXEC`, `SETENV`, wrapper writability, or authentication-required limitations. |
| `suid-gtfobins.sh` | Defect | Add exact path, root owner, SUID versus SGID mode, current execute access, `nosuid` mount status, and recipe applicability. Basename-only `<name>` IDs collide across different paths. |
| `thickclient-hunt.sh` | Defect | Generic `LIN-APP-INVENTORY` and credential metadata need per-application/per-artifact entity keys, validation levels, and verdict rules. Ordinary store presence is informational; validated readable cleartext can be confirmed. |
| `writable-files.sh` | Defect | `LIN-WORLDWRITABLE-ROOT-PATH` is misleading without a privileged consumer. Define unit scope, system versus user unit, service identity, startability, exact parsed `ExecStart`, current-principal write, and symlink/parent replacement semantics. |

### Windows — 18 defective rows

| Script | Verdict | Concrete defect and correction |
|---|---|---|
| `Get-ADCSMisconfig.ps1` | Defect | ESC1 omits PKINIT Client Authentication and Any Purpose from Phase 3’s accepted EKUs. ESC2 and ESC4 exact predicates are not enumerated, and ESC8 lacks HTTP/HTTPS, NTLM, EPA/channel-binding, and endpoint reachability. ESC4 must not inherit the published-template requirement. |
| `Get-AlwaysInstallElevated.ps1` | Defect | Predicate is correct, but `WIN-AIE-ENABLED` duplicates the existing stable `WIN-AIE`. Reuse `WIN-AIE` or publish an explicit alias/migration; require both DWORD values equal 1. |
| `Get-DPAPIBlobs.ps1` | Defect | User-readable presence of the user’s own encrypted DPAPI store is not a vulnerability candidate. Separate presence, unintended-principal ACL exposure, and successful decryptability. |
| `Get-GPPCPassword.ps1` | Defect | `AD-GPP-CPASSWORD-METADATA` understates a publicly decryptable cpassword. A syntactically valid cpassword in reachable SYSVOL is a confirmed exposure even when output remains redacted. Define GPO/file/XML locator and alias the existing GPP KB class. |
| `Get-LAPSPassword.ps1` | Defect | An opaque encrypted blob unavailable to the principal is inventory, not automatically a vulnerability candidate. Cleartext/readable and successful DPAPI-NG decryption are confirmed exposures; identity must include computer object and auth context. |
| `Get-NamedPipes.ps1` | Defect | `WIN-PIPE-WRITABLE-SERVER` conflates creating an attacker-owned server pipe with writing an existing server-owned client endpoint. The chain must reference an enabled SeImpersonate-capable token, a concrete privileged-client coercion vector, and the attacker-owned pipe endpoint. |
| `Get-PetitPotamSignals.ps1` | Defect | “Separate findings” does not name their IDs or exact predicates. Service state is only inventory; ESC8 HTTP enrollment belongs to the same stable endpoint class as ADCS, with missing cmdlets represented as unknown/error. |
| `Get-PrintNightmare.ps1` | Defect | Candidate/confirmed should not be separate IDs. Build number alone is insufficient without product/UBR/update mapping, and confirmation also needs relevant Spooler/reachability and policy conditions. Missing policy on patched builds is safe by default. |
| `Get-ScheduledTasks.ps1` | Defect | Add task enabled/state, run identity/elevation, trigger/startability, exact command-line parsing, interpreter payload, current-principal effective write, and parent replacement. Execute/Arguments parsing alone is insufficient. |
| `Get-ServiceMisconfig.ps1` | Defect | Use class-specific predicates. `SERVICE_CHANGE_CONFIG` can permit changing startability, while binary/key writability requires a privileged service account, exact image parsing, current-principal rights, and a usable start/trigger path. One blanket “startability” rule is wrong. |
| `Get-StoredCreds.ps1` | Defect | `WIN-CRED-<store>-METADATA` needs a closed store taxonomy, per-artifact identity, validation level, and separate inventory versus confirmed readable-secret semantics. |
| `Get-ThickClientEnum.ps1` | Defect | “Verified capture” is undefined. Define app/artifact identity, actual evidence predicates, and whether credential material is merely present, encrypted, readable, or validated. |
| `Get-TokenPrivileges.ps1` | Defect | The contract omits the conditional tier requested by Phase 0. Separate assigned, enabled, conditionally exploitable, and confirmed usable states; identity must include token/logon session. |
| `Get-UnquotedServices.ps1` | Defect | Unsafe write probing must not be required for confirmation. Exact Windows loader candidate ordering, current-principal effective create/replace access, service account, service state/control, and existing candidate-file blocking must be evaluated read-only. |
| `Get-WritablePathDirs.ps1` | Defect | A writable PATH directory is not a privesc candidate without a privileged consumer and command-search opportunity. Add consumer/process/service identity and command name/collision semantics. |
| `Invoke-HostPosture.ps1` | Defect | “Existing IDs” retains known false-clean paths beyond CIM/SMB: build-sensitive SMB1 defaults, zero-adapter NetBIOS, WinRM query failures, and other context discovery errors. All existing check semantics need audit, not two special cases. |
| `Invoke-PrivEscEnum.ps1` | Defect | “Must not duplicate dedicated scripts” conflicts with retaining it as a smoke lane. Either make it a non-ingested diagnostic or make it emit the exact same stable classes and child invocation provenance without running alongside dedicated collectors. |
| `Test-CoercedAuth.ps1` | Defect | If all required predicates are proven, the chain should be confirmed; if only service/DCOM/WebClient presence is known, those facts are informational/candidate. The required coercion target, privilege state, reachability, and endpoint must be enumerated. |

Thus the §6 table is a useful routing inventory, but not yet an oracle contract that implementations can safely serialize against.

---

## 7. Secret-ref store

### Equality leakage

Yes. `sha256(contents).bin` reveals that two captured values are identical:

- Across hosts in the same run.
- Across runs when store directories are comparable.
- Against an attacker’s dictionary of likely passwords or known key material.

A per-run HMAC prevents cross-run comparison but **still leaks equality across hosts within that run**.

### Recommended reference scheme

Use a random opaque object identifier, not a content hash:

```text
secret_ref = "secret:v1:<128-or-256-bit-random-base64url>"
filename   = "<random-id>.bin"
```

If integrity or local deduplication is desired:

- Store a keyed HMAC only in a mode-0600 internal manifest.
- Generate the HMAC key per run and never expose it in findings.
- Include `host_id` in the MAC input if equality must not be visible across hosts in the same run.
- Do not use the MAC as the externally visible filename/ref.

### Store lifecycle is currently absent

The ADR needs all of the following:

1. Controller-only writer boundary; no target-side directory creation.
2. Explicit `--secret-store <path>` and retention choice whenever harvest is enabled.
3. Atomic `O_CREAT|O_EXCL`, no symlink following, ownership verification, restrictive umask, and safe concurrent writes.
4. A manifest containing run ID, opaque ref, host, source observation, kind, creation time, and expiry—but no secret-derived value.
5. Cleanup on normal completion, interruption, and failed runs according to the selected retention policy.
6. A `purge --run-id` or equivalent lifecycle operation and bounded startup garbage collection.
7. Documented key rotation/encryption-at-rest policy if encryption is added.
8. A warning that filesystem deletion is not guaranteed secure erasure on copy-on-write or journaled storage.

“Mode 0700/0600” is necessary but not a complete store security or lifecycle contract.

---

## 8. HONEST-SKIP boundary

**Verdict: the partition is incomplete and mixes two dimensions.**

`candidate` is a finding verdict. `completed`, `error`, and `skipped_not_applicable` are execution outcomes. They must not be presented as one four-state partition.

The current §8 also folds dependency failure and timeout into `error`, contradicting the five statuses in §2.

### Missing real-world states

- Partial result: some entities evaluated before failure.
- Budget/truncation: `MAX_FILES`, output cap, or enumeration limit reached.
- Auth/privilege-limited: script ran, but some predicates could not be evaluated.
- Not selected by run policy: composite excluded, unsafe subcheck disabled.
- Cancelled/interrupted by operator.
- Optional dependency absent with a functioning fallback.
- Unknown/unassessable: no positive candidate evidence, but clean cannot be asserted.
- Transport loss after remote completion but before result retrieval.

Use independent dimensions:

```text
execution_status:
  completed | skipped_not_applicable | skipped_dependency |
  error | timeout | cancelled

completeness:
  complete | partial | none

limitations:
  [auth_required, permission_denied, budget_exhausted, optional_dependency_missing, ...]

finding.verdict:
  confirmed | candidate | informational
```

For multi-check scripts, retain per-check outcomes so one failed LDAP query does not invalidate unrelated local checks.

Two examples need special caution:

- Unreachable IMDS is not automatically “bare metal/not applicable”; it can be filtered or temporarily unavailable.
- An encrypted LAPS blob unreadable by the principal is not a candidate merely because positive data exists; it is generally informational unless another misconfiguration predicate is satisfied.

---

## 9. Rollout mapping

### Nine rollout gaps

| ID | Gap |
|---|---|
| R-1 | S1 asks for a separate companion result-envelope ADR at [Phase 2:29](/srv/share/dev/aranum/docs/plans/PLAN-007-PHASE2-13DEC2026-host-enum-sprint-scaffold.md:29), while ADR-005 now claims §2. The source of truth is ambiguous. |
| R-2 | No sprint owns most Linux oracle corrections: apt, capabilities, container, cron, groups, namespaces, proc hardening, sudo, SUID/SGID, and writable consumers. S2/S4 touch files but do not implement those predicates. |
| R-3 | No sprint owns Windows oracle corrections outside the six S3 ACL scripts and PrintNightmare in S4: DPAPI semantics, LAPS three-way logic, PetitPotam, token privilege tiers, coerced-auth predicates, and ADCS ESC8 remain unowned. |
| R-4 | S4 does not explicitly own confidence serialization or class-specific confidence policy, despite rollout saying it implements the triplet. |
| R-5 | S5/S6 acceptance requires all twelve overlap rows, but ADR-005 contains no overlap matrix or canonical `(class_id, producers)` table. |
| R-6 | No sprint owns production of `attack_chain`, relation validation, or replacement/removal of `candidates_consumed`. |
| R-7 | No sprint owns the full HONEST-SKIP/partial/unknown model or tests for partial, auth-limited, truncated, cancelled, and not-selected outcomes. |
| R-8 | S2 owns the store mechanically but not equality mitigation, controller-side architecture, explicit path selection, atomic writes, retention, cleanup, or purge. |
| R-9 | S6/S7 do not own schema-v2 adaptation, `class_id ↔ kb_id` migration, old rule aliases, or dashboard rendering of verdict/confidence/observations. Updating the capability roster is not a KB migration. |

The rollout line saying S3 implements “§6 Windows oracle contracts” is materially broader than S3’s actual six-script acceptance scope. Likewise, no sprint implements §6’s Linux table as a whole.

---

## 10. Required S1 acceptance-criteria changes

S1 should not implement the current one-line collector-authored contract. Replace its acceptance criteria with the following.

### Authority and persistence

- [ ] The isolated wrapper is the sole author of the authoritative result record.
- [ ] Collector output and wrapper control records use separate channels or sidecars.
- [ ] Results persist in `collector_runs[]`, independently of findings.
- [ ] Exactly one result is required per `invocation_id`, not per concatenated output file.
- [ ] Composite/child calls carry `parent_invocation_id`.

### Required result fields

- [ ] `record_type`, schema version, run ID, host ID, invocation ID, parent invocation ID, script ID, collector version.
- [ ] Start/finish timestamps and monotonic duration.
- [ ] Exit code, terminating signal, timeout/cancellation reason.
- [ ] Execution status, completeness, limitations.
- [ ] Emitted, accepted, and rejected finding counts.
- [ ] Stdout/stderr/diagnostic artifact references.

### Reconciliation rules

- [ ] Exit zero + one valid collector completion + matching counts may be `completed`.
- [ ] Non-zero exit cannot remain `completed`.
- [ ] Missing result becomes wrapper-synthesized `error`.
- [ ] Timeout becomes wrapper-synthesized `timeout`, even if the collector emitted findings first.
- [ ] Duplicate result for one invocation becomes `error:duplicate_result`.
- [ ] Findings emitted before failure are preserved with `completeness=partial`.
- [ ] Count mismatch or malformed finding records produce partial/error, not silent acceptance.
- [ ] Dependency status describes the observed dependency failure; fixture expectations remain test assertions.

### Timeout behavior

- [ ] Wrapper enforces wall-clock timeout.
- [ ] TERM then KILL after a bounded grace period.
- [ ] Descendant processes are killed/reaped.
- [ ] An outer watchdog covers wrapper failure.
- [ ] Timeout tests verify the durable result exists after forced termination.

### Tests

The proposed ten status/platform tests are inadequate. Add at least:

- [ ] Clean zero-result and clean multi-finding cases.
- [ ] Partial findings then non-zero exit.
- [ ] Non-zero with no result.
- [ ] Contradictory completed result plus non-zero exit.
- [ ] Missing, malformed, duplicate, and truncated result records.
- [ ] Finding-count mismatch.
- [ ] Timeout before and after findings.
- [ ] Process-tree/descendant timeout.
- [ ] Composite plus child results with distinct invocation IDs.
- [ ] Result-spoof text on ordinary stdout.
- [ ] Dependency absent, optional dependency absent with fallback, auth-required limitation.
- [ ] Zero-finding runs visible in the dashboard.
- [ ] Existing network-v8 schema/dashboard regression remains green.

Finally, update S1 to reference ADR-005 itself rather than creating the conflicting companion ADR, and do not describe “one-line emit at exit” as sufficient. Bash `EXIT` traps and PowerShell `finally` blocks remain useful collector diagnostics, but the wrapper must still synthesize the authoritative record.

SUMMARY: schema defects = 10, dedup collisions = 7, OPSEC gaps = 5, oracle contract defects = 39, rollout gaps = 9.