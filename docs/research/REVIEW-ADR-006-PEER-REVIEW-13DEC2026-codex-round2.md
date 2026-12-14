# Independent xhigh round-2 review — ADR-006 host-enum finding contract v2

**Review date:** 13DEC2026  
**Target:** [ADR-006](/srv/share/dev/aranum/docs/adr/ADR-006-13DEC2026-host-enum-finding-contract-v2.md)  
**Prior review:** [ADR-005 round-1 review](/srv/share/dev/aranum/docs/research/REVIEW-ADR-005-PEER-REVIEW-13DEC2026-codex.md)  
**Gate verdict:** **REJECT**

ADR-006 makes substantial progress, especially on evidence/identity separation, wrapper authority, candidate-high, opaque secret references, and independent execution/finding axes. It is still unsafe to open S1, however. The decisive blockers are:

- The actual Phase 2 scaffold still specifies collector-authored `[RESULT]` records and the old content-addressed, target-default secret store.
- The overlap matrix ADR-006 says is published does not exist.
- The claimed `report.py` “strict superset/pass-through” is not faithful to the current producer or dashboard pipeline.
- The wrapper-authoritative design defines no channel for the collector claims its reconciliation rules depend upon.
- Only 8 of 39 oracle rows are implementation-grade; the remainder still contain placeholders, unspecified registries, invalid verdicts, or contradictory predicates.

The workspace was mounted read-only, so I could not create the intended review file. No Git commands or repository mutations were performed. This is the complete review.

## 1. SC-* closure

| ID | Round-1 defect | Round-2 verdict | Residual / nit / confirmation |
|---|---|---|---|
| SC-1 | No discriminator or coexistence adapter to the existing v2 finding. | **RESIDUAL** | `record_type` is added, but existing network findings do not currently emit `record_type="network_finding"`. The example omits existing fields including `port`, `protocol`, `evidence_identity`, and `title`; uses incompatible `priority`/`triage_status` values; and the existing finalizer overwrites identity and KB fields. This is not a strict superset or pass-through. |
| SC-2 | Host/domain identity and canonical aliases were undefined. | **RESIDUAL** | The tagged identity is an improvement, but wrapper-assigned `asset_uuid` is not stable without a persistent reconciliation registry. Fallback FQDN and later UUID/SID still produce different keys. §1.2 says the key uses only `value`, while §3.1 says `kind+value`. |
| SC-3 | Principal/auth context absent. | **RESIDUAL** | Principal participation exists, but the class list is explicitly non-exhaustive and the promised complete registry does not exist. The example does not reuse `_auth_context()` verbatim: current `invocation` is an object, not `"interactive"`, and current `auth_method` does not produce `"logon_token"`. |
| SC-4 | Entity taxonomy and canonicalization incomplete. | **RESIDUAL** | Many types were added, but oracle rows do not normatively map classes to entity types. §3.2 references `principal`, which is absent from §1.6. Cron line-number identity is unstable; registry value names are case-insensitive but preserved; path symlink resolution can change identity with filesystem state; several class registries remain placeholders. |
| SC-5 | Public evidence was a lossy string. | **CLOSED** | `evidence_public[]` now has the required structured shape and a derived display form. Canonical serialization still needs definition for `observation_id`, but the SC-5 data-model defect is closed. |
| SC-6 | Plural producers paired with one collector version. | **RESIDUAL** | `observations[]` is correct directionally, but the example/formula/merge use `source_script` while §1.4 requires `script_id`. An implementation cannot know which field is canonical. |
| SC-7 | `check_id`/`class_id` undefined and verdict encoded in IDs. | **RESIDUAL** | The definitions are sound, but §6 reintroduces state/verdict identity through `host.token.{assigned,enabled,conditionally-exploitable,confirmed-usable}` and `informational.host.path-dir.writable`. |
| SC-8 | Attack-chain references used non-occurrence-unique check IDs. | **RESIDUAL** | Finding-ID references are adopted, but relation direction is undefined and the example is self-referential: the scheduled-task finding “requires” its own ID. There is no distinct task-existence prerequisite finding in the example. |
| SC-9 | Singular secret reference lost merged secrets. | **CLOSED** | The authoritative schema uses `secret_refs[]` with kind, observation, and locator, and unions by opaque ref. The singular `secret_ref` wording in the GPP row should be corrected as a documentation nit. |
| SC-10 | Requiredness, nullability, validation, timestamps, and provenance unspecified. | **NOT CLOSED** | The JSON Schema does not exist and the ADR still does not enumerate required/nullable fields by scope and class. §1.6 says it will be published during S1, while rollout assigns schema work to S6. Deferring the missing contract does not close this defect. |

**SC closed: 2/10.**

## 2. D-* closure

| ID | Round-1 defect | Round-2 verdict | Residual / nit / confirmation |
|---|---|---|---|
| D-1 | ADCS ESC1 from dedicated and composite producers split. | **RESIDUAL** | Evidence is correctly removed from identity, but the composite’s exact class map is still unpublished and Q9 leaves its ingestion model open. Same-class production therefore remains an assertion rather than a testable mapping. |
| D-2 | Host NOPASSWD summary could collide with individual sudo rules. | **CLOSED** | Host summary and per-rule entities are explicitly different classes and identities. |
| D-3 | Credential occurrences split on evidence or merged multiple secrets in one file. | **CLOSED** | `store:path#locator` plus plural secret refs supplies the required safe occurrence identity. The locator-normalization registry remains an implementation detail that must be included in the schema. |
| D-4 | Findings from different principals merged. | **RESIDUAL** | Participation is now possible, but the per-class list is incomplete and principal canonicalization/fallback rules are not specified. LAPS encrypted-readability, for example, is principal-dependent but is not listed in §3.4. |
| D-5 | SID/FQDN and hostname/IP aliases split one asset. | **RESIDUAL** | Aliases are removed from the key, but there is no durable method to reconcile fallback identities with subsequently assigned UUID/SID identities. The claim that the same asset “never splits” is unsupported. |
| D-6 | Candidate and confirmed variants used different identities. | **RESIDUAL** | General promotion is fixed, but token privilege states and the `informational.*` PATH class still encode state/verdict in class identity. |
| D-7 | Merge changed evidence but retained the old evidence-derived ID. | **RESIDUAL** | Evidence no longer affects `finding_id`, but the full merge is not associative/commutative/idempotent: no rules cover compatibility fields such as `line`, `evidence_path`, `check_id`, `kb_id`, `category`, `priority`, or `triage_status`, and union ordering is not specified. |

**D closed: 2/7.**

## 3. O-* closure

| ID | Round-1 defect | Round-2 verdict | Residual / nit / confirmation |
|---|---|---|---|
| O-1 | Raw-secret coverage omitted composite and several broad collectors. | **CLOSED** | The affected scripts are now either in the gated harvest lane or permanently redacted. `Invoke-PrivEscEnum.ps1` is explicitly permanently redacted. |
| O-2 | `--unsafe` could not invent a harvest FD. | **CLOSED** | ADR-006 correctly treats the master switch as permission only and still requires explicit FD/store values. |
| O-3 | FD 1/2 and output aliases were accepted. | **CLOSED** | Numeric range, writability, ownership, stdout/stderr identity, and output-tree checks are all required before collector launch. |
| O-4 | Target/controller store boundary and path ownership ambiguous. | **RESIDUAL** | Controller-only ownership and explicit path selection are now clear, but the transport is not implementable as written: no framed protocol lets one FD carry multiple secrets while binding each byte sequence to its opaque ref, observation, kind, and locator. |
| O-5 | GET-less IMDS contract contradicted provider HTTP detection. | **RESIDUAL** | The lane split is stated, but §5 requires `--imds-probe` plus `--imds-provider-get` for GETs, while the oracle row mentions only `--imds-provider-get`. More seriously, §4 says token issuance alone is informational while §6 marks it confirmed. |

**O closed: 3/5.**

## 4. Oracle contract — 39 rows

### Linux — 21 rows

| ID | Round-1 defect | Round-2 verdict | Residual / nit / confirmation |
|---|---|---|---|
| L-01 `apt-source-check.sh` | Undefined injectable configuration and no proven privileged consumer. | **RESIDUAL** | Enumerate the accepted apt hook keys/config sources and define exactly how privileged execution context and triggerability are proved. “Configured privileged hook/consumer” remains qualitative. |
| L-02 `capabilities-enum.sh` | Unbounded dynamic IDs and incomplete abuse predicates. | **RESIDUAL** | `<abuse-primitive>`, the ellipsis, and “recipe applicability” are not a closed registry. Publish every class/check ID and predicate set. |
| L-03 `container-detect.sh` | Socket, host-mount, capabilities, authorization, and daemon identity conflated. | **RESIDUAL** | Brace-expanded class names are placeholders, and “proven escape primitive” is not an executable policy. Define entity keys and exact confirmation rules for each class. |
| L-04 `creds-hunt.sh` | No safe occurrence identity, validation level, taxonomy, or auth-scope preservation. | **RESIDUAL** | Identity and store taxonomy are improved, but `syntactic`, `semantic`, and `authenticated` are undefined. Confirmation is incorrectly coupled to harvesting raw bytes rather than proven readability/validation. |
| L-05 `cron-enum.sh` | Quoting, interpreter, relative-path, indirection, and wildcard semantics incomplete. | **RESIDUAL** | Publish the parser/normalization algorithm and explicit wildcard state transition. The row says wildcard remains candidate “until” its full predicates are satisfied without defining the resulting verdict. |
| L-06 `group-enum.sh` | Membership was substituted for usable resource access. | **RESIDUAL** | `<name>` and the ellipsis are not a closed set, and each resource still lacks a concrete access predicate and entity-key rule. |
| L-07 `host-posture.sh` | Existing false-clean firewall, SSH, and NOPASSWD semantics retained. | **RESIDUAL** | “Corrected,” “audited,” and “per-property” do not publish exact check IDs, defaults, thresholds, or error outcomes. |
| L-08 `imds-check.sh` | Provider, reachability, v1, and token issuance conflated. | **RESIDUAL** | Token issuance is simultaneously informational in §4 and confirmed here; provider inference should normally be informational, not automatically candidate. Gate requirements also conflict with §5. |
| L-09 `io-uring-check.sh` | Availability was treated as a vulnerability candidate. | **RESIDUAL** | `<cve>` remains a placeholder and the promised closed CVE/mitigation registry is absent. |
| L-10 `juicy-files-hunt.sh` | No locator, validation, exclusions, or permanent-redaction rule. | **RESIDUAL** | Locator/redaction are addressed, but accepted formats, false-positive exclusions, and “validated capture” are not defined. Confirmation should depend on validated readability, not storage side effects. |
| L-11 `key-harvest.sh` | BEGIN+END was accepted without parsing; truncation was misclassified. | **IMPLEMENTATION-GRADE** | Structural parse requirements and budget-exhaustion outcome are explicit. Ensure the parser supports each declared key kind, including OpenSSH’s decoded `openssh-key-v1` form. |
| L-12 `linenum-fast.sh` | Its ingestible classes were not enumerated. | **RESIDUAL** | The row still says an explicit list exists without publishing it. Either publish the list now or make the entire smoke output diagnostic-only. |
| L-13 `looney-check.sh` | Version-only detection omitted SUID consumer, libc linkage, and backport state. | **IMPLEMENTATION-GRADE** | The row now supplies the necessary consumer, linkage, revision, and backport conditions. |
| L-14 `namespaces-check.sh` | Availability treated as vulnerability; empirical and sysctl states conflated. | **RESIDUAL** | `<cve>` and “prerequisites” remain unspecified. Publish the exploit-class registry and predicate sets. |
| L-15 `overlayfs-check.sh` | Placeholder CVE IDs and incomplete availability/build predicates. | **RESIDUAL** | Two examples are not the promised complete registry. Exact distro/kernel/backport mappings and class list must be normative. |
| L-16 `proc-hardening-check.sh` | IDs and thresholds absent; read failures could look clean. | **RESIDUAL** | Thresholds are still merely “published” elsewhere. `informational.unknown` is not a valid verdict, and one failed property should be a per-check unknown/error, not necessarily a whole-script error. |
| L-17 `pwnkit-check.sh` | Version-only signal omitted ownership, SUID, mount, reachability, and backport. | **IMPLEMENTATION-GRADE** | The complete confirmation predicate is present. |
| L-18 `sudo-enum.sh` | Dynamic rules omitted principal, runas, tags, args, digests, wrappers, and auth limitations. | **RESIDUAL** | Fields are listed, but the rule-normalization algorithm and closed known-escape policy are absent. “Known-escape class” cannot be implemented consistently. |
| L-19 `suid-gtfobins.sh` | Basename identity collided; SUID/SGID, owner, mount, access, and recipe predicates omitted. | **RESIDUAL** | `<name>` still creates dynamic semantic classes, and recipe applicability is undefined. Use stable classes with exact path/name as entity data and publish the recipe registry. |
| L-20 `thickclient-hunt.sh` | Generic app/credential records lacked per-artifact identity and validation. | **RESIDUAL** | The row does not enumerate supported applications, artifacts, locators, or their validation predicates. |
| L-21 `writable-files.sh` | World-writable paths were promoted without a privileged consumer. | **IMPLEMENTATION-GRADE** | Unit scope, identity, startability, command parsing, effective write, and replacement semantics are all required. |

### Windows — 18 rows

| ID | Round-1 defect | Round-2 verdict | Residual / nit / confirmation |
|---|---|---|---|
| W-01 `Get-ADCSMisconfig.ps1` | ESC prerequisites incomplete; ESC4 incorrectly tied to publication. | **RESIDUAL** | ESC1/ESC2 omit the Phase 3 requirement that the template be published. ESC2 omits the no-EKU case and does not restate approval/signature gates. ESC8 needs an exact endpoint/NTLM/EPA evaluation policy. |
| W-02 `Get-AlwaysInstallElevated.ps1` | Duplicated existing `WIN-AIE`; both DWORDs required. | **IMPLEMENTATION-GRADE** | The predicate and KB ID are exact. “Emit alias record” should mean a migration alias, not a second finding. |
| W-03 `Get-DPAPIBlobs.ps1` | Own-store readability incorrectly treated as candidate. | **IMPLEMENTATION-GRADE** | Presence, unintended-principal ACL exposure, and successful decryption are now separate classes and verdicts. |
| W-04 `Get-GPPCPassword.ps1` | Confirmed exposure understated; locator and KB alias missing. | **RESIDUAL** | Predicate and locator are sound, but the exact existing KB alias is not named even though multiple GPP-like KB classes exist. Replace singular `secret_ref` with `secret_refs[]`. |
| W-05 `Get-LAPSPassword.ps1` | Encrypted-unreadable data misclassified; cleartext and DPAPI-NG cases conflated. | **RESIDUAL** | The four-way result is improved, but encrypted readability is principal-dependent while §3.4 lists only decrypt-success. `v2-encrypted` cannot safely merge candidate/readable and informational/unreadable observations across principals. |
| W-06 `Get-NamedPipes.ps1` | Existing-server client access was confused with attacker-owned server impersonation. | **RESIDUAL** | The threat model is corrected, but the class/entity model remains unclear: ability to create a pipe is ubiquitous, the attacker endpoint may not exist during enumeration, and the relation between privilege, coercion, and endpoint findings is not formally specified. |
| W-07 `Get-PetitPotamSignals.ps1` | IDs and exact service/coercion/ESC8 predicates absent. | **RESIDUAL** | The row claims each predicate is named but does not name RPC methods/endpoints, signing/auth requirements, or the exact chain inputs. |
| W-08 `Get-PrintNightmare.ps1` | Candidate/confirmed identity split and build-only classification. | **RESIDUAL** | The boolean rule is ambiguous and conflicts with Phase 3: explicit policy value `0` on a patched build remains unsafe, rather than only below an unspecified “policy-safe UBR.” Product/build/UBR mapping is not published. |
| W-09 `Get-ScheduledTasks.ps1` | State, run identity, trigger, parsing, write, and replacement conditions missing. | **IMPLEMENTATION-GRADE** | The required read-only predicate set is explicit. |
| W-10 `Get-ServiceMisconfig.ps1` | Blanket predicate ignored class-specific rights and startability. | **RESIDUAL** | The binary and DACL paths are clearer, but “scheduled registry key” is undefined and each class still lacks exact start/control/effective-right transition rules. |
| W-11 `Get-StoredCreds.ps1` | Open store IDs and undefined validation/readability semantics. | **RESIDUAL** | Store taxonomy is closed, but the per-store validation levels and locators are not published. |
| W-12 `Get-ThickClientEnum.ps1` | “Verified capture” and artifact identity undefined. | **RESIDUAL** | The row says validation predicates are named but supplies none. |
| W-13 `Get-TokenPrivileges.ps1` | Assigned/enabled/conditional/usable tiers and token identity missing. | **RESIDUAL** | The tiers exist, but they are encoded as different semantic classes, violating SC-7 and preventing normal promotion on one token/right finding. |
| W-14 `Get-UnquotedServices.ps1` | Unsafe write probe incorrectly required for confirmation. | **IMPLEMENTATION-GRADE** | Read-only loader ordering, effective create/replace, blocking file, account, and startability predicates are complete. |
| W-15 `Get-WritablePathDirs.ps1` | Writable PATH directory promoted without a privileged consumer. | **RESIDUAL** | `informational.host.path-dir.writable` encodes a verdict in `class_id`. Consumer identity and command-search entity-key composition also need normative rules. |
| W-16 `Invoke-HostPosture.ps1` | Known false-clean cases retained outside CIM/SMB. | **RESIDUAL** | “All existing check semantics audited” is not a contract. Publish every affected check ID, platform default, failure outcome, and predicate. |
| W-17 `Invoke-PrivEscEnum.ps1` | Smoke-lane role conflicted with ingestible dedicated classes. | **RESIDUAL** | The exact class list remains unpublished and Q9 still asks whether the selected ingestion model is correct. |
| W-18 `Test-CoercedAuth.ps1` | Required target, privilege, reachability, and endpoint chain unspecified. | **RESIDUAL** | The row repeats the required categories but does not enumerate the exact predicates, class entity keys, or chain relations. |

**Oracle rows implementation-grade: 8/39.**

## 5. R-* closure

| ID | Round-1 defect | Round-2 verdict | Residual / nit / confirmation |
|---|---|---|---|
| R-1 | S1 had a conflicting companion ADR/result source of truth. | **NOT CLOSED** | ADR-006 says the Phase 2 reference is deleted, but [Phase 2 lines 25–35](/srv/share/dev/aranum/docs/plans/PLAN-007-PHASE2-13DEC2026-host-enum-sprint-scaffold.md:25) still require collector-authored `[RESULT]`, matching counts attached to finding sets, and ten old tests. |
| R-2 | Most Linux oracle corrections had no sprint owner. | **NOT CLOSED** | ADR-006 assigns 18 additional scripts to S6, but the actual S6 acceptance criteria remain dedup/ADR-only. There are no row-specific tests, files, estimates, or sequencing changes for this major scope expansion. |
| R-3 | Most Windows oracle corrections had no sprint owner. | **NOT CLOSED** | The same issue applies to the nine Windows scripts newly asserted under S6; the Phase 2 scaffold does not assign or test them. |
| R-4 | Confidence serialization and class policy had no owner. | **NOT CLOSED** | ADR-006 says S4 owns it, but the actual S4 criteria cover only verdict and severity. No confidence field/policy acceptance test exists there. |
| R-5 | Required overlap matrix absent. | **NOT CLOSED** | `docs/adr/ADR-006-overlap-matrix.json` is missing despite ADR-006 saying it is published alongside the ADR. |
| R-6 | No owner for `attack_chain` or `candidates_consumed` migration. | **NOT CLOSED** | Assignment appears only in ADR-006’s replacement rollout, not in the operative S6 scaffold, and relation semantics remain incomplete. |
| R-7 | No owner/tests for the complete execution/completeness/limitations model. | **NOT CLOSED** | The actual scaffold retains the old five-status collector line and lacks partial, cancellation, transport-loss, run-policy, and per-check acceptance criteria. |
| R-8 | Secret-store equality, controller boundary, lifecycle, and purge unowned. | **NOT CLOSED** | The actual S2 plan explicitly requires `sha256(contents)`, `$ARANUM_SECRET_STORE`, and a default target-relative store—the opposite of ADR-006—and has no retention/purge lifecycle. |
| R-9 | Schema adaptation, aliases, migration, and dashboard columns unowned. | **NOT CLOSED** | Actual S7 criteria cover host sections, search, and denominators only. They do not cover record discrimination, compatibility adaptation, KB aliases, observations, verdict filters, or confidence migration. |

**R closed: 0/9.**

## 6. Q6–Q14 verdicts

| ID | Round-1 defect | Round-2 verdict | Residual / nit / confirmation |
|---|---|---|---|
| Q6 | Finding-ID encoding and truncation length. | **Use full SHA-256 base32** | Specify unpadded lowercase RFC 4648 base32, 52 characters. A 160-bit truncation is already ample, but the full form eliminates the current hex/base32 ambiguity and avoids another format migration. |
| Q7 | Inline `collector_runs[]` versus sibling `runs.json`. | **Keep it in the canonical report document** | Put `collector_runs[]` beside `findings[]` in `findings.json`; export only a compact run-status projection to dashboard `data.json`. A sibling file creates cross-file atomicity and consistency problems. |
| Q8 | Whether linenum classes may be deferred. | **Do not defer an ingestible contract** | Either publish the exact class list now or mark all `linenum-fast` findings non-ingested. Preferred: diagnostic-only smoke output. |
| Q9 | Composite child ingestion versus diagnostic-only. | **Choose non-ingested smoke diagnostic** | Dedicated collectors are the canonical lane; diagnostic-only composite output avoids partial predicate parity and duplicate provenance. |
| Q10 | Closed versus extensible attack-chain relations. | **Use a closed enum now** | Keep `requires`, `enables`, `supersedes`, define direction precisely, and version the schema before adding new semantics. `prerequisite_of` duplicates the inverse of `requires`; `coerces` is too domain-specific. |
| Q11 | Secret retention default. | **Require an explicit choice** | Harvesting should fail unless `--secret-retention` is supplied. If a fallback must exist, use `delete-on-close`, not persistent-by-default storage. |
| Q12 | Unknown-class principal participation. | **Reject unknown classes** | Over-splitting is safer than merging, but accepting undeclared classes still leaves requiredness and identity undefined. Extension classes must register their participation rule. |
| Q13 | Category namespace extensibility. | **Closed built-ins plus `x-<namespace>.*`** | Also define a normative mapping to the current KB categories (`ad`, `winlocal`, `linlocal`, `creds`, etc.); the proposed dotted values are not pass-through-compatible. |
| Q14 | Dashboard verdict filter. | **Required in S7** | Severity alone cannot distinguish `candidate/high` from `confirmed/high`. Add verdict facets and show both by default with counts. |

## 7. New defects found in round 2

| ID | Round-1 defect | Round-2 verdict | Residual / nit / confirmation |
|---|---|---|---|
| ND-1 | New in ADR-006. | **BLOCKER — collector-claim channel absent** | The wrapper is sole author of sidecar/control FD and stdout control grammar is rejected, yet scenarios 4, 7, and 8 require collector completion claims, duplicate collector results, and collector-emitted counts. Define a separate untrusted collector-diagnostic channel and grammar. |
| ND-2 | New in ADR-006. | **BLOCKER — sidecar is not atomically durable** | `O_CREAT\|O_EXCL` prevents name races but does not make a JSON write atomic or durable. Use temp file, full write, `fsync`, atomic rename/link, directory `fsync`, and an invocation lock; define watchdog recovery from partial/reserved files. |
| ND-3 | New in ADR-006. | **MAJOR — run schema internally inconsistent** | `reason` is used repeatedly but is not a required field; `checks[]` appears only in §8; nullability for exit code/signal/timestamps is absent; `filtered` is used but not enumerated; `transport_loss` is both reason and limitation. |
| ND-4 | New in ADR-006. | **BLOCKER — claimed network discriminator does not exist** | Current network findings do not emit `record_type="network_finding"`. A mixed array therefore cannot be reliably discriminated without first migrating all existing records. |
| ND-5 | New in ADR-006. | **MAJOR — observation field-name split** | `script_id` is normative in §1.4, while the example, hash, merge, linenum row, and derived `source_scripts` use `source_script`. |
| ND-6 | New in ADR-006. | **BLOCKER — merge is incomplete** | Only new fields have merge rules. Existing compatibility fields can disagree and become order-dependent; union arrays also lack canonical sorting. The claimed associative/commutative/idempotent property is therefore false for the serialized record. |
| ND-7 | New in ADR-006. | **MAJOR — state/verdict reintroduced into semantic classes** | Token states and `informational.host.path-dir.writable` directly contradict the ADR’s own stable-class rule. |
| ND-8 | New in ADR-006. | **MAJOR — attack-chain sample is malformed** | The sample’s prerequisite reference points to itself, and the relation direction/source/target model is not defined. |
| ND-9 | New in ADR-006. | **BLOCKER — harvest protocol unframed** | A single FD cannot safely convey multiple arbitrary byte sequences without length framing, metadata binding, limits, partial-write handling, and controller acknowledgements. Otherwise secrets can concatenate or be attached to the wrong ref. |
| ND-10 | New in ADR-006. | **MAJOR — canonicalization is state-dependent** | Symlink resolution changes identity when a link target changes or is inaccessible; cron line number changes on unrelated edits; registry value-name case is incorrectly identity-significant; sudo name/SID fallback is unresolved. |
| ND-11 | New in ADR-006. | **MAJOR — hash format and canonical JSON undefined** | ADR-006 alternates between `sha256[:40]`, “base-32-truncated,” and Q6’s full base32. It also does not select a canonical-JSON standard, Unicode treatment, or byte framing for `observation_id`. |
| ND-12 | New in ADR-006. | **MAJOR — run-policy exclusion is mislabeled** | A composite excluded by policy is not “not applicable.” Use `not_selected`/`skipped_policy`, or omit a run record and represent the plan separately. |
| ND-13 | New in ADR-006. | **BLOCKER — IMDS oracle contradicts the verdict section** | §4 classifies token issuance alone as informational; §6 classifies it as confirmed. The two flag dependencies also disagree. |
| ND-14 | New in ADR-006. | **BLOCKER — rollout asserts nonexistent repository state** | ADR-006 says the old Phase 2 reference was deleted and the overlap matrix was published; neither is true. It also assigns JSON Schema publication to both S1 and S6. |
| ND-15 | New in ADR-006. | **MAJOR — retention is no longer explicit opt-in** | Round 1 required an explicit retention choice whenever harvesting. ADR-006 instead silently defaults to `keep-until-purge`, expanding at-rest exposure and permitting indefinite accumulation if purge is forgotten. |

**New defects: 15.**

## 8. Compatibility with `report.py` v2

The §1 and “Compatibility with report.py v2” claims are not faithful to [the current constructor](/srv/share/dev/aranum/aranumtoolkit/network/report.py:577), [finalizer](/srv/share/dev/aranum/aranumtoolkit/network/report.py:1917), or [dashboard collection path](/srv/share/dev/aranum/aranumtoolkit/network/report-dashboard.py:763).

| ID | Round-1 defect | Round-2 verdict | Residual / nit / confirmation |
|---|---|---|---|
| RP-1 `record_type` | Discriminator required. | **NOT FAITHFUL** | Existing findings have no per-finding `record_type`; the claimed `"network_finding"` value is invented by ADR-006. |
| RP-2 `schema_version` | Reuse existing v2. | **PARTIAL** | `"2"` is correct and current findings carry it, but `findings.json` also has a top-level schema version. Reusing the number does not make two incompatible identities one schema. |
| RP-3 `host` | Existing dashboard key. | **FAITHFUL** | Present in both. The schema must still specify string type and scope-specific meaning. |
| RP-4 `port`, `protocol` | Existing shape must remain a superset. | **NOT FAITHFUL** | Both are emitted by `_structured_finding()` and consumed throughout the dashboard, but absent from the ADR example/requiredness rules. Host findings should explicitly carry empty strings if not applicable. |
| RP-5 `service` | Existing dashboard key. | **FAITHFUL WITH MAPPING NEEDED** | Present, but the allowed host-enum service vocabulary is not specified. |
| RP-6 `line` | Existing display/search field. | **NOT FAITHFUL** | `report.py` emits a normalized string; ADR-006 shows integer `42`. The dashboard stringifies in some paths but indexes directly in others. |
| RP-7 `evidence_path(s)` | Existing evidence links. | **FAITHFUL** | Both forms are present. Artifact path normalization and redaction must still apply to nested observation artifacts. |
| RP-8 `evidence_identity` | Existing identity/dedup input. | **NOT FAITHFUL** | Omitted from ADR-006, while current `finalize_findings()` synthesizes and uses it. A real adapter must bypass the old identity algorithm for host-enum records. |
| RP-9 `finding_id` | Reuse `AR-2` prefix. | **NOT FAITHFUL** | Current finalization overwrites IDs using SHA-1 over service/host/port/protocol/severity/evidence. Merely supplying `AR-2-<sha256…>` does not preserve it. |
| RP-10 `logical_id` | Continue current seed set. | **NOT FAITHFUL** | Current finalization recomputes it from rule/evidence, host, port, service, top-level account label, and empty artifact ID. It does not automatically substitute `entity_type+entity_key`, nor read nested principal auth context. |
| RP-11 `rule_id`, `kb_id`, `check_id` | Keep H-6 grouping working. | **NOT FAITHFUL** | `_attach_kb()` derives and may overwrite `kb_id`/`category` from `rule_id`. Most §6 rows supply no exact check/KB ID, and many “new” IDs do not exist in `finding-kb.json`. |
| RP-12 `category` | Additive compatibility field. | **NOT FAITHFUL** | Current categories are values such as `ad`, `winlocal`, `linlocal`, and `creds`; ADR-006 proposes dotted namespaces such as `privesc.windows.*` and `cred.*`. Current KB subset/category pages will not treat these as registered categories. |
| RP-13 `title` | Existing finding field. | **NOT FAITHFUL** | Current findings carry `title`; ADR-006 omits it and provides no derivation rule. |
| RP-14 severity/confidence | Existing axes. | **MOSTLY FAITHFUL** | Values are compatible, but current confidence can be derived from severity and must be prevented from overwriting class-policy confidence. |
| RP-15 priority/triage | Existing inbox fields. | **NOT FAITHFUL** | Current priority is `P0..P3` or numeric; `"high"` is ignored and falls back to derived priority. Current triage states are `new`, `needs-validation`, `accepted`, `suppressed`; `"open"` is unranked/unrecognized. |
| RP-16 auth context | Claimed verbatim reuse. | **NOT FAITHFUL** | Current context is top-level, with a structured invocation object and limited auth-method values. ADR-006 nests it under `principal_identity` and shows incompatible example values. |
| RP-17 unknown fields/pass-through | Old consumers supposedly ignore new fields. | **NOT FAITHFUL** | The dashboard does not simply load a mixed findings array; it calls `report.collect()` and rebuilds findings from the output tree. The current finalizer mutates IDs, category, KB, scope, logical ID, and dedup state. |
| RP-18 observations/evidence display | New evidence supposedly compatible with an existing string column. | **NOT FAITHFUL** | The dashboard uses `line` and `evidence_path`; there is no existing `evidence_public_display` column. No nested-observation rendering or redaction path exists. |

**Compatibility conclusion:** §1 is not a faithful adapter. S1/S6 need a normative ingress branch that recognizes host-enum records before legacy finalization, validates them against the new schema, preserves their identity, maps compatibility fields explicitly, and passes a normalized mixed collection to the dashboard.

## 9. GATE verdict

| ID | Round-1 defect | Round-2 verdict | Residual / nit / confirmation |
|---|---|---|---|
| GATE | Phase 4b → Phase 5/S1 decision. | **REJECT** | S1 must not open against the contradictory current scaffold and incomplete execution contract. Phase 4c must rework the sections below and produce repository-consistent normative artifacts. |

Required rework:

1. **§1, §3, and Compatibility**
   - Publish the actual JSON Schema now, including requiredness/nullability.
   - Define the real `report.py` ingress adapter and legacy-field mappings.
   - Fix principal/scope fallback identity, canonicalization, observation naming, full merge rules, and ID encoding.
   - Publish exact `check_id ↔ class_id ↔ kb_id` registries.

2. **§2 and §8**
   - Define the untrusted collector-diagnostic channel that wrapper reconciliation consumes.
   - Publish a complete `collector_run` schema including `reason`, `checks[]`, nullability, and status/reason combinations.
   - Specify atomic durable sidecar creation and watchdog recovery.
   - Add a real run-policy state rather than misusing `skipped_not_applicable`.

3. **§5 and §7**
   - Specify framed, bounded, metadata-bound secret transport.
   - Require explicit retention selection or default to deletion.
   - Define partial-transfer, cleanup, purge, collision, and acknowledgement behavior.

4. **§6**
   - Replace the 31 residual rows with closed class/check registries and executable predicates.
   - Resolve the ADCS, IMDS, PrintNightmare, LAPS principal-participation, token-class, PATH-class, posture, and composite contradictions.

5. **Rollout**
   - Supersede or amend the actual Phase 2 scaffold; an assertion inside ADR-006 does not modify its acceptance criteria.
   - Publish the promised overlap matrix.
   - Re-estimate S6 after assigning 27 oracle rewrites to it, with row-specific tests and files.
   - Align S1/S4/S7 ownership with the schema, confidence, migration, and dashboard requirements.

SUMMARY: SC closed = 2/10, D closed = 2/7, O closed = 3/5, oracle rows implementation-grade = 8/39, R closed = 0/9, new defects = 15, GATE = REJECT.