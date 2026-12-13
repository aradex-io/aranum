# ADR-005 — Host-enum finding contract (v0.37.0)

**Date:** 13DEC2026
**Status:** Proposed (Phase 4 — awaiting Codex xhigh peer review)
**Cycle:** v0.37.0 host-enum
**Supersedes:** none (first ADR for host-enum)
**Related:** PLAN-007 (1408ece / 0802099 / 193460e), Codex peer review (9572e78), Phase 3 research (c8be55a)

## Context

aranum's network v8 sweep ships through a well-defined finding schema in `aranumtoolkit/network/report.py`. The 21 Linux + 18 Windows host-enum standalones under `standalones/` currently emit ad-hoc `[+]` text markers; `report.py` ingests them via scattered regex rules. Three consequences follow:

1. **No execution-result record.** A script that never ran, ran and crashed, ran and timed out, or ran clean all look the same: zero `[+]` matches. `bulk-enum-linux.sh` forces `exit 0` so per-script status is lost.
2. **Verdict is implicit in severity.** Version-matches + policy-matches + presence-matches all collapse into the same "critical finding" shape as effective-rights-proven exploits. Codex §1 M10, M11, M12 (16 missing bug classes).
3. **Dedup is source-coupled.** Different scripts emitting the same real finding stay separate. Codex §4 P0-5.

PLAN-007 §1 ranks 10 P0 blockers against the live-sweep gate. Six of those (P0-C, P0-E, P0-H, P0-I, P0-J, plus the schema half of P0-D) land as **schema contracts** rather than code fixes. This ADR captures those contracts.

## Decision

### 1. Finding object (new fields in bold)

```json
{
  "check_id": "WIN-TASK-WRITABLE-PAYLOAD",
  "class_id": "host.scheduled-task.writable-payload",
  "scope": "host",
  "entity_type": "scheduled_task",
  "entity_key": "\\Vendor\\TaskName",
  "verdict": "confirmed",
  "severity": "high",
  "confidence": "high",
  "evidence_public": "parent=C:\\ProgramData\\Vendor; effective_rights={WriteData, AppendData} for CALLER",
  "secret_ref": null,
  "secret_kind": null,
  "source_scripts": ["windows.get-scheduled-tasks"],
  "attack_chain": null,
  "candidates_consumed": null,
  "run_id": "...",
  "host_id": "...",
  "collector_version": "..."
}
```

**New / changed fields:**

- `verdict`: `confirmed | candidate | informational`. Replaces implicit severity escalation.
- `confidence`: `high | medium | low`. Independent of `severity`. Follows PrivescCheck / GhostPack convention per Phase 3 Q1. CVSS-environmental-adjacent but **not** CVSS: we don't publish CVSS vectors from host enum.
- `severity`: `critical | high | medium | low | info`. Enforced cap: `candidate` severity ceiling is `medium`; `informational` ceiling is `low`. Only `confirmed` findings may be `critical` or `high`.
- `scope`: `host | domain | process | session`. Determines dedup key composition (§3).
- `entity_type` / `entity_key`: canonical identity of the vulnerable thing, independent of script source. Per-type normalization rules in §4.
- `evidence_public`: redacted, non-secret description of the finding evidence. **Secrets never appear here.**
- `secret_ref`: opaque sha256 ref into `$ARANUM_SECRET_STORE` when `--harvest-fd` is set and a secret was captured. `null` in the default lane.
- `secret_kind`: taxonomy label for what the ref holds (`cpassword`, `laps-password`, `ssh-privkey`, `stored-cred`, `cloud-cred`, `history-secret`, `gpp-xml-blob`, etc.). Independent of `secret_ref` — can be non-null when `secret_ref` is null (metadata finding with no captured material).
- `source_scripts`: array (not scalar). When two scripts emit the same canonical finding, their provenance merges into this array.
- `attack_chain`: optional array of `check_id`s that compose into an attack chain. `null` for leaf findings. Used by coercion-chain, SeImpersonate+pipe, ADCS ESC chains.
- `candidates_consumed`: optional array of `check_id`s that this `confirmed` finding subsumes (e.g. a `confirmed` ADCS ESC1 subsumes earlier `candidate` template-enroll checks).

### 2. Execution-result envelope (per-script, per-run)

Separate from findings. Every script emits exactly one terminal `RESULT` record:

```
[RESULT] script=<id> status=<s> findings=<n> duration_ms=<ms> collector_version=<v>
```

Where `<s>` is one of:

| status | meaning |
|---|---|
| `completed` | Script ran to completion. May have 0..N findings. The absence of findings here is a **clean result**, not a skip. |
| `skipped_not_applicable` | Genuine inapplicability — the predicate under test does not exist on this host (e.g. ADCS on a non-domain-joined host, IMDS on a bare-metal host, Linux SUID check on Windows). |
| `skipped_dependency` | A required dependency is absent on a fixture that was supposed to have it (missing command, binary, module). Treated as an error against the fixture spec; not a clean result. |
| `error` | Runtime failure: parse error, unexpected exception, access denied where access should have worked, incomplete result framing. |
| `timeout` | Collector wall-clock exceeded its budget. |

**`report.py` MUST raise a parser error** when ingesting a run block without exactly one terminal `RESULT` record. Silent empty is no longer legal.

### 3. Canonical dedup key

```
finding_id = SHA256(scope_identity || class_id || entity_type || entity_key || evidence_fingerprint)
```

**scope_identity rules:**

| scope | scope_identity |
|---|---|
| `host` | `host_id` — always in the key; findings are per-host truth. |
| `domain` | domain SID / FQDN — stripped of host_id. |
| `process` | `host_id` + process identity (PID × start-time). |
| `session` | `host_id` + session identity (`SessionId`). |

**entity_key normalization per `entity_type`:**

| entity_type | normalization |
|---|---|
| `file_path` | absolute, symlink-resolved, lowercased on Windows, case-sensitive on Linux. |
| `service` | Windows service `name` (short); Linux systemd unit basename. |
| `scheduled_task` | full task path from `\`. |
| `cert_template` | distinguished-name of the template object. |
| `group_sid` | SID string. |
| `privilege_name` | locale-independent privilege constant (`SeImpersonatePrivilege`). |
| `cve_package_identity` | `<cve>::<package>@<version>`. |
| `socket_path` | absolute POSIX path. |
| `ad_object` | AD object GUID. |
| `pipe_name` | pipe name without server prefix (`\\.\pipe\foo` → `foo`). |

**evidence_fingerprint** is a SHA256 of `evidence_public` **after** per-type canonicalization (sorted keys, no whitespace variance). It does NOT include `secret_ref`, `secret_kind`, or `source_scripts`. Secrets never enter the hash — their presence would leak equality signals.

**Merge rule.** When two canonical `finding_id`s collide across scripts:
- `source_scripts` arrays union-merged.
- `evidence_public` fields concatenated with a `;` separator and canonicalized again (keeping the key stable requires re-hashing with the merged body after the merge; the MERGED record keeps the pre-merge `finding_id`).
- `verdict` takes the maximum per the lattice `informational < candidate < confirmed`.
- `severity` takes the maximum per the ordering above.
- `confidence` takes the maximum per `low < medium < high`.
- `secret_ref` + `secret_kind` take the first non-null.

### 4. Verdict / severity / confidence rules

**`confirmed`.** All exploitability prerequisites evaluated and present. For each check class, the required predicate set is enumerated in §6 (oracle contract). Examples:

- `host.scheduled-task.writable-payload`: `Action.Execute OR Action.Arguments` resolves to a path AND the current token has effective `WriteData|AppendData` on that path.
- `host.service.unquoted-takeover`: unquoted ImagePath AND at least one candidate directory has effective `CreateFile|AppendData|WriteData` for current token AND service start type ≠ disabled.
- `domain.adcs.esc1`: template `Published=true` at a reachable CA AND `EnrollRight` for current token or a group containing it AND `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` set AND EKU includes ClientAuth or SmartCardLogon AND `mspki-ra-signature=0` AND `mspki-enrollment-flag` does NOT include `CT_FLAG_PEND_ALL_REQUESTS`.

**`candidate`.** Partial preconditions satisfied. Severity capped at `medium`. Examples:

- `host.cve.overlayfs-abi-match`: kernel version in known-vuln ABI range but overlayfs availability + userns + distro backport state not verified.
- `host.cve.printnightmare-policy-missing`: policy value missing; build-floor not checked.
- `host.cred.laps-encrypted-blob`: `msLAPS-EncryptedPassword` present but not decryptable with current credentials.

**`informational`.** Attack surface or inventory, not a vulnerability. Severity capped at `low`. Examples:

- `host.container.detected`: host runs inside Docker/Kubernetes/LXC — informs scope, not a finding on its own.
- `host.privilege.granted`: current token has `SeShutdownPrivilege` — does not grant privesc.
- `host.pipe.writable-client-end`: writable client pipe — per Phase 3 Q4, the server impersonates the client, not the reverse; writable client is inventory.

**Confidence.** Independent of verdict:

- `high`: evidence is machine-oracle (structured output, deterministic parser).
- `medium`: evidence is pattern-match on well-known markers.
- `low`: heuristic (version window, keyword grep).

### 5. OPSEC gates (`--unsafe` family)

Per owner decision D6 (hybrid): `--unsafe` turns on the full §9-adjacent set; individual flags give granular opt-in. Implemented as single `unsafe_gate(name)` helper (bash + PowerShell).

| gate | enables |
|---|---|
| `--write` / `ARANUM_WRITE=1` | real write-probe actions (create-then-delete). Scripts: `Get-UnquotedServices.ps1`, `Get-WritablePathDirs.ps1`, `Invoke-PrivEscEnum.ps1`. |
| `--harvest-fd <N>` / `ARANUM_HARVEST_FD=<N>` | capture raw secret bytes to the secret-ref store via file descriptor `<N>`. Scripts: `creds-hunt.sh`, `key-harvest.sh`, `Get-GPPCPassword.ps1`, `Get-LAPSPassword.ps1`, `Get-StoredCreds.ps1`, `Get-ThickClientEnum.ps1`. |
| `--imds-probe` / `ARANUM_IMDS_PROBE=1` | enable the AWS IMDS v2 token-issuing `PUT`. Default lane does GET-less provider sniff only. |
| `--unsafe` / `ARANUM_UNSAFE=1` | atomic enable of all of the above (+ any future §9-adjacent flag that registers with `unsafe_gate`). |

**Default-lane invariants** (enforced by regression test):

- No collector writes to the target without an `--unsafe`-family flag.
- No collector emits raw secret bytes on stdout/stderr.
- No collector writes to `/tmp/loot/`, `~/.loot/`, or any global path not supplied by the operator.
- No collector issues an HTTP method other than GET without an `--unsafe`-family flag.

### 6. Oracle contract per script

Consolidated from Codex §8.4 + Phase 3 research findings. Each row names: (a) the `check_id`s the script may emit, (b) the `verdict` ceiling it may claim, (c) the structured-output contract.

#### Linux (21 scripts)

| Script | check_id(s) | verdict ceiling | Contract |
|---|---|---|---|
| `apt-source-check.sh` | `LIN-APT-WRITABLE-HOOK`, `LIN-APT-CONFIG-INJECTABLE` | `confirmed` only when effective write by current UID is proven on an executable hook path | result envelope + per-entity |
| `capabilities-enum.sh` | `LIN-FSCAP-<name>-EFFECTIVE`, `LIN-FSCAP-<name>-INVENTORY` | `candidate` unless the capability + binary + current-token predicate matches a known-exploit recipe | effective-flag required |
| `container-detect.sh` | `LIN-CTR-ENV`, `LIN-CTR-SOCKET-ACCESS`, `LIN-CTR-HOST-MOUNT`, `LIN-CTR-CAP` | `informational` for env/presence; `candidate` for writable socket; `confirmed` only with proven escape primitive | |
| `creds-hunt.sh` | `LIN-CRED-<store>-REF` | metadata-only in default; `secret_ref` only with `--harvest-fd` | scope + domain fields must survive to emission (P1-6 fix) |
| `cron-enum.sh` | `LIN-CRON-WRITABLE-PAYLOAD`, `LIN-CRON-WILDCARD-CANDIDATE` | `confirmed` for writable payload; `candidate` for wildcard | canonical job + payload path |
| `group-enum.sh` | `LIN-GROUP-<name>-INVENTORY`, `LIN-GROUP-<name>-ESCALATION` | `informational` default; `confirmed` only when group grants a usable privileged resource | |
| `host-posture.sh` | existing posture IDs | unchanged; add explicit `RESULT` record | `systemctl`/`sshd` errors emit `error`, not `inactive`/`default` |
| `imds-check.sh` | `LIN-IMDS-REACHABLE`, `LIN-IMDS-PROVIDER-AWS/GCP/AZURE`, `LIN-IMDS-TOKEN-ISSUED` | `informational` for reach; `candidate` for provider; `confirmed` for token only with `--imds-probe` | GET/PUT gating per §5 |
| `io-uring-check.sh` | `LIN-IOURING-SURFACE` | `candidate` always (surface, not vulnerability) | require empirical harmless syscall result |
| `juicy-files-hunt.sh` | `LIN-JUICY-PATH-PRESENT`, `LIN-JUICY-SECRET-METADATA` | `informational` for presence; redacted metadata only | no raw matches in default lane |
| `key-harvest.sh` | `LIN-KEY-<type>-METADATA` | BEGIN+END validated; metadata-only | fix extractor (P1-7); `MAX_FILES` truncation = `skipped_dependency` not silent drop |
| `linenum-fast.sh` | decomposed check IDs matching dedicated scripts | **excluded from default lane when dedicated scripts run** (per S5) | reserved for Phase 5 fallback |
| `looney-check.sh` | `LIN-CVE-2023-4911-CANDIDATE` | `candidate` always; package + distro revision required | never confirmed from upstream version |
| `namespaces-check.sh` | `LIN-USERNS-AVAILABLE` | `informational`/`candidate` surface only | |
| `overlayfs-check.sh` | `LIN-CVE-OVERLAY-<n>-CANDIDATE` | `candidate` without (overlayfs + userns + build + patch) predicate set | fixes current optimistic `CRITICAL` |
| `proc-hardening-check.sh` | one ID per sysctl/LSM/mount property | per-property verdict | fix precedence bug lines 62–66 |
| `pwnkit-check.sh` | `LIN-CVE-2021-4034-CANDIDATE` | `candidate`; locate pkexec outside PATH; distro-backport check | |
| `sudo-enum.sh` | `LIN-SUDO-<rule>-EXPLOIT`, `LIN-SUDO-<rule>-CANDIDATE`, dep/auth-required separately | separate results for dep-missing, auth-required, clean, finding, error | structured command/rule entity |
| `suid-gtfobins.sh` | `LIN-SUID-<name>-GTFO`, `LIN-SGID-<name>-GTFO` separately | root SUID required for root-escalation class; SGID is separate class | |
| `thickclient-hunt.sh` | `LIN-APP-INVENTORY`, `LIN-APP-CREDENTIAL-METADATA` | inventory `informational`; credential metadata only | no raw secret matches in default lane |
| `writable-files.sh` | `LIN-SYSTEMD-UNIT-WRITABLE-CONSUMER`, `LIN-WORLDWRITABLE-ROOT-PATH` | require canonical path + unit scope + privileged consumer | quoted `ExecStart` parsing |

#### Windows (18 scripts)

| Script | check_id(s) | verdict ceiling | Contract |
|---|---|---|---|
| `Get-ADCSMisconfig.ps1` | `AD-ADCS-ESC1`, `AD-ADCS-ESC2`, `AD-ADCS-ESC4`, `AD-ADCS-ESC8` + candidate variants | `confirmed` only with all precondition set per Phase 3 Q3 | effective-rights via `AccessCheck` per Phase 3 Q2 |
| `Get-AlwaysInstallElevated.ps1` | `WIN-AIE-ENABLED` | `confirmed` when both HKLM+HKCU values set | emit `completed` + 0 findings when clean |
| `Get-DPAPIBlobs.ps1` | `WIN-DPAPI-STORE-PRESENT`, `WIN-DPAPI-STORE-READABLE` | `informational` for presence; `candidate` for readable | errors MUST be `error`, not suppressed |
| `Get-GPPCPassword.ps1` | `AD-GPP-CPASSWORD-METADATA` (+ `secret_ref` with `--harvest-fd`) | reachable + clean = `completed` 0 findings; unreachable = `error` | redact cpassword (P0-B) |
| `Get-LAPSPassword.ps1` | `AD-LAPS-LEGACY-CLEARTEXT`, `AD-LAPS-V2-ENCRYPTED`, `AD-LAPS-V2-CLEARTEXT` **(three-class split per Phase 3 Q6)** | search exception = `error`, not clean | `$DomainController` MUST participate in LDAP bind |
| `Get-NamedPipes.ps1` | `WIN-PIPE-WRITABLE-SERVER` (candidate), `WIN-PIPE-ACL-INVENTORY` (informational), `WIN-COERCION-CHAIN-COMPLETE` (confirmed) **(three-class split per Phase 3 Q4)** | server-impersonates-client model; writable client = informational | fixes current inversion M7 |
| `Get-PetitPotamSignals.ps1` | separate signing / service / HTTP-enrollment findings | each `candidate` until coercion verified | missing cmdlets = `error`, not signing-not-required |
| `Get-PrintNightmare.ps1` | `WIN-CVE-2021-34527-CANDIDATE`, `WIN-CVE-2021-34527-CONFIRMED` | `confirmed` requires (build < patched-floor) OR (policy=0 on patched build) per Phase 3 Q5 | current script is wrong; use build gating |
| `Get-ScheduledTasks.ps1` | `WIN-TASK-WRITABLE-PAYLOAD`, `WIN-TASK-WRITABLE-ARGUMENT` | parse `Action.Execute` AND `Action.Arguments` | effective-rights via AccessCheck |
| `Get-ServiceMisconfig.ps1` | `WIN-SVC-DACL-CHANGE-CONFIG`, `WIN-SVC-BIN-WRITABLE`, `WIN-SVC-KEY-WRITABLE` | decode `SERVICE_CHANGE_CONFIG`/`WRITE_DAC`/`WRITE_OWNER`; apply deny ACEs | startability required for `confirmed` |
| `Get-StoredCreds.ps1` | `WIN-CRED-<store>-METADATA` | redacted metadata; `secret_ref` with `--harvest-fd` | no raw secret lines in default |
| `Get-ThickClientEnum.ps1` | `WIN-APP-INVENTORY`, `WIN-APP-CREDENTIAL-METADATA` | inventory `informational`; credential metadata only after verified capture | no unconditional RDP-cred finding (fix line 131) |
| `Get-TokenPrivileges.ps1` | `WIN-PRIV-<name>-ENABLED`, `WIN-PRIV-<name>-EXPLOITABLE` separately | `SeShutdownPrivilege`, `SeChangeNotifyPrivilege` = `informational` only | locale-independent privilege state |
| `Get-UnquotedServices.ps1` | `WIN-SVC-UNQUOTED-CANDIDATE`, `WIN-SVC-UNQUOTED-CONFIRMED` | ACL-only default; `confirmed` only with `--write` and real create-replace primitive | |
| `Get-WritablePathDirs.ps1` | `WIN-PATH-WRITABLE-CANDIDATE` | effective-ACL only default; `--write` opens real probe | normalize quotes + env expansion |
| `Invoke-HostPosture.ps1` | existing check IDs | `error` on CIM/SMB cmdlet failure, not silent default | distinguish default vs fine-grained AD policy |
| `Invoke-PrivEscEnum.ps1` | excluded from default lane (per S5) | retained as separate smoke lane | must not duplicate dedicated scripts |
| `Test-CoercedAuth.ps1` | separate privilege/service/DCOM/WebClient findings | chain = `candidate` until all required predicates present | DCOM inventory is `informational` |

### 7. Secret-ref store contract

Per D7 — opt-in raw channel only.

- Default path: `$ARANUM_SECRET_STORE` if set, otherwise `./aranum-secrets-<run_id>/` relative to operator CWD.
- Directory mode: `0700`. File mode: `0600`. Owner: current UID.
- Filename scheme: `<sha256-of-contents>.bin`. No metadata in filename.
- Dir is created by the first `secret_store_put()` call that needs it; never pre-created.
- Store is **outside the standard output tree**. It never participates in `data.json`, the dashboard, or any ZIP export.
- `secret_store_put()` returns a `sha256:<hex>` ref; findings carry only the ref + `secret_kind`.
- Decrypt/retrieve requires the operator to open the file by ref — no API in aranum retrieves stored bytes.

### 8. HONEST-SKIP boundary (normative)

Per PLAN-007 §2 + Codex §8.3:

- **`skipped_not_applicable`** = HONEST-SKIP: ADCS/LAPS/GPP on non-domain-joined host; IMDS on bare-metal; platform-wrong (Linux check on Windows).
- **`completed` + 0 findings** = CLEAN RESULT: no `cpassword` in reachable SYSVOL; no readable LAPS after successful bind; no writable pipe/task/service; Spooler stopped; no `SeImpersonatePrivilege`; no cloud cred file; userns unavailable.
- **`error`** = NOT skip, NOT clean: missing dep on a fixture that should have it; LDAP/SYSVOL access failure; `systemctl`/CIM/SMB query failure; missing harvest FD when required; timeout; parse failure.
- **`candidate` verdict** = version/policy/presence signal that does not satisfy full exploitability precondition set.

## Consequences

### Positive

- One schema across all 39 scripts. `report.py` has one parser, not scattered regex rules.
- Dedup actually deduplicates — two scripts finding the same cpassword yield one finding with two `source_scripts`.
- Clean results are distinguishable from failed runs. Codex M9, M14, M15 resolved.
- OPSEC §9 invariants become test assertions, not aspirations.
- Phase 7 benefit proof (seeded-bug catch-rate) has a measurable surface.

### Negative

- 39 scripts need output rewrites. ~37 commits across S1..S4.
- `report.py` parser needs a schema-aware ingestion path alongside the existing network-sweep path. Branch both; don't rip the existing one.
- Secret-ref store adds a new filesystem surface; operators without `--harvest-fd` never see it, but documentation + SOP update needed.

### Alternatives considered

1. **Freeze current `[+]` markers, document their semantics.** Rejected: Codex explicitly warned (§4) that freezing current markers stabilizes false positives. The author Phase 0 P0-1 suggested this; Codex demoted it to P1 and this ADR removes it entirely.
2. **Reuse network-sweep schema verbatim.** Rejected: network findings are port+service-keyed; host-enum findings are per-entity-keyed. Forcing one schema distorts both.
3. **CVSS-vectored finding schema.** Rejected: CVSS is for vulnerability disclosure, not enumeration output. We adopt CVSS environmental-metrics *philosophy* (confidence independent of severity) but not the vector string.
4. **Single `--unsafe` gate with no individuals.** Rejected: owner D6 explicitly requested granular opt-in alongside the master gate.

## Rollout

- **S1** implements §2 (execution-result envelope).
- **S2** implements §5 (OPSEC gates) + §7 (secret-ref store).
- **S3** implements §6 Windows oracle contracts with effective-rights via AccessCheck P/Invoke (Phase 3 Q2).
- **S4** implements §4 (verdict/severity/confidence triplet + severity cap).
- **S5** fixes run topology (dedicated vs composite) to match the §6 ceiling.
- **S6** implements §1 (finding object) + §3 (dedup key).
- **S7** wires the schema into the dashboard.

## Open questions for Codex review (Phase 4 gate)

- Is any check_id from §6 named ambiguously or overlapping with an existing network-sweep KB class?
- Does the dedup key §3 collide for any known multi-script scenario (e.g. ADCS ESC1 emitted by both `Get-ADCSMisconfig.ps1` and `Invoke-PrivEscEnum.ps1`)?
- Is `candidates_consumed` necessary, or does the lattice merge rule in §3 cover it?
- Does the secret-ref store §7 scheme (`sha256(contents).bin`) leak equality signals when two hosts yield the same cpassword? If so, add a per-run keyed HMAC.
- Should `source_scripts` carry `collector_version` per entry, or is the top-level `collector_version` enough for provenance?

## References

- PLAN-007 Phase 1: `docs/plans/PLAN-007-13DEC2026-host-enum-cycle.md` (0802099)
- PLAN-007 Phase 2: `docs/plans/PLAN-007-PHASE2-13DEC2026-host-enum-sprint-scaffold.md` (193460e)
- Phase 3 research: `docs/research/RESEARCH-HOSTENUM-PRIOR-ART-13DEC2026-v0.37.0.md` (c8be55a)
- Codex xhigh peer review (Phase 0 gate): `docs/research/REVIEW-HOSTENUM-PEER-REVIEW-13DEC2026-codex.md` (9572e78)
- aranum CLAUDE.md §3 (commits), §7 (dated artefacts), §9 (OPSEC invariants)
- Global CLAUDE.md 16NOV2026 directive on hacking the result real
