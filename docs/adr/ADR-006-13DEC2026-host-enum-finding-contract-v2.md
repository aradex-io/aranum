# ADR-006 — Host-enum finding contract v2 (v0.37.0)

**Date:** 13DEC2026
**Status:** Proposed (Phase 4 — awaiting Codex xhigh peer review round 2)
**Cycle:** v0.37.0 host-enum
**Supersedes:** ADR-005 (`docs/adr/ADR-005-13DEC2026-host-enum-finding-contract.md`) — ADR-005 remains the dated artefact of the Phase 4 round-1 proposal and is referenced here but no longer governs implementation.
**Related:** Codex xhigh review of ADR-005 (`docs/research/REVIEW-ADR-005-PEER-REVIEW-13DEC2026-codex.md`), PLAN-007 Phase 2 (`docs/plans/PLAN-007-PHASE2-13DEC2026-host-enum-sprint-scaffold.md`), Phase 3 research (`docs/research/RESEARCH-HOSTENUM-PRIOR-ART-13DEC2026-v0.37.0.md`), Codex Phase 0 peer review (`docs/research/REVIEW-HOSTENUM-PEER-REVIEW-13DEC2026-codex.md`).

## Context

Codex xhigh review of ADR-005 (round 1, Phase 4) rejected the contract with **70 numbered defects** across five sections: schema (10), dedup key (7), OPSEC (5), oracle contract (39), rollout (9). The review preserved the directional architecture — independent execution status vs finding verdict, per-entity truth, source-independent classes, redacted default output, opt-in unsafe — but identified five structural failures that would make ADR-005 unsafe to implement:

1. The canonical key includes evidence text, so the three named cross-script dedup scenarios do not merge.
2. The `[RESULT]` record is collector-authored even though timeout, crash, signal, and missing-record outcomes can only be authoritatively produced by the isolated wrapper.
3. The finding object has no compatibility contract with the existing v2 schema consumed by `report.py` and the dashboard.
4. The OPSEC design has an unresolved target-side/controller-side secret-store boundary and incomplete raw-secret coverage.
5. Every oracle row needs at least one correction, clarification, or KB migration rule before it is implementation-grade.

ADR-006 replaces ADR-005 in its entirety and integrates every numbered Codex correction. Inline references of the form *(per SC-N, D-N, O-N, R-N)* cite the Codex defect each decision closes.

## Decision

### 1. Finding object (v2, supersedes ADR-005 §1)

The host-enum finding is a **strict superset of the existing v2 report.py finding** (per SC-1), so the dashboard adapter remains a pass-through for fields `host`, `service`, `line`, `evidence_path(s)`, `rule_id`, `logical_id`, `category`, `kb_id`. New fields are additive; old consumers ignore unknown fields per the unknown-field policy (§1.6).

```json
{
  "record_type": "host_enum_finding",
  "schema_version": "2",

  "host": "fixture-win2022.lab.local",
  "service": "scheduled-task",
  "line": 42,
  "evidence_path": "artifacts/.../get-scheduled-tasks.stdout",
  "evidence_paths": ["artifacts/.../get-scheduled-tasks.stdout"],
  "rule_id": "WIN-TASK-WRITABLE-PAYLOAD",
  "logical_id": "AR-L-<sha256[:14]>",
  "category": "privesc.windows.scheduled-task",
  "kb_id": "WIN-TASK-WRITABLE-PAYLOAD",

  "check_id": "WIN-TASK-WRITABLE-PAYLOAD",
  "class_id": "host.scheduled-task.writable-payload",

  "scope": "host",
  "scope_identity": {
    "kind": "asset_uuid",
    "value": "550e8400-e29b-41d4-a716-446655440000",
    "aliases": [
      {"kind": "fqdn", "value": "fixture-win2022.lab.local"},
      {"kind": "ipv4", "value": "10.20.30.41"}
    ]
  },

  "entity_type": "scheduled_task",
  "entity_key": "\\Vendor\\TaskName",

  "principal_identity": {
    "kind": "sid",
    "value": "S-1-5-21-...-1001",
    "auth_context": {
      "account_label": "LAB\\lowuser",
      "scope": "domain",
      "scope_basis": "whoami",
      "domain": "LAB",
      "local_host": "FIXTURE-WIN2022",
      "auth_method": "logon_token",
      "invocation": "interactive"
    }
  },

  "verdict": "confirmed",
  "severity": "high",
  "confidence": "high",

  "finding_id": "AR-2-<sha256[:40]>",
  "observations": [
    {
      "observation_id": "<sha256[:40]>",
      "invocation_id": "inv-20261213T170001Z-abc123",
      "parent_invocation_id": null,
      "source_script": "windows.get-scheduled-tasks",
      "collector_version": "0.37.0-rc1",
      "observed_at": "2026-12-13T17:00:01Z",
      "evidence_artifact": {
        "path": "artifacts/.../get-scheduled-tasks.stdout",
        "offset": 1024,
        "length": 512
      },
      "evidence_public": [
        {"source": "accesscheck",
         "predicate": "effective_rights",
         "value": {"rights": ["WriteData", "AppendData"], "principal": "CALLER"},
         "locator": {"path": "C:\\ProgramData\\Vendor\\TaskName.exe"},
         "observed_at": "2026-12-13T17:00:01Z"}
      ]
    }
  ],

  "secret_refs": [],

  "attack_chain": [
    {"relation": "requires",
     "finding_id": "AR-2-<sha256[:40]>",
     "note": "writable payload path requires existing scheduled task entity"}
  ],

  "triage_status": "open",
  "priority": "high",
  "tags": ["privesc", "windows", "scheduled-task"],
  "next_actions": ["verify loader order", "capture replacement primitive"]
}
```

#### 1.1 Discriminators and compatibility (per SC-1, R-9)

- `record_type` is `"host_enum_finding"` (new) vs `"network_finding"` (existing).
- `schema_version` continues `"2"` to coexist with existing network findings. The `_FINDINGS_SCHEMA_VERSION = "2"` constant in `aranumtoolkit/network/report.py` is reused; a `host_enum_findings[]` collection may be emitted alongside `findings[]` if downstream filters require the split, but the default ingestion path is a single `findings[]` array distinguished by `record_type`.
- The dashboard groups primarily by `kb_id`; `rule_id == kb_id == check_id` for host-enum findings so existing H-6 severity-page roll-up keeps working.
- `category` namespace reserved: `privesc.linux.*`, `privesc.windows.*`, `privesc.domain.*`, `cred.*`, `cve.*`, `posture.*`.

#### 1.2 Canonical scope identity (per SC-2, D-5)

Exactly one canonical identity per scope, with aliases tagged and stored separately. The dedup key uses only `scope_identity.value` of the canonical `kind`; aliases do not participate.

| scope | canonical `kind` | fallback | notes |
|---|---|---|---|
| `host` | `asset_uuid` | `fqdn` (normalized lower-case + stripped trailing dot) | asset UUID assigned by wrapper when absent; stable across hostname/IP changes. |
| `domain` | `domain_sid` | `fqdn` | NEVER mix SID and FQDN in the key. |
| `process` | `host_asset_uuid + pid + process_start_time_utc` | — | immutable across the life of the process. |
| `session` | `host_asset_uuid + logon_session_id` | — | Windows SessionId / Linux systemd-logind session. |

#### 1.3 Principal identity and auth context (per SC-3, D-4)

`principal_identity` is REQUIRED on principal-dependent classes and FORBIDDEN on principal-independent classes. The per-class rule table lives in §3.4 (dedup key). `auth_context` reuses the shape already produced by `_auth_context()` in `report.py`: `{account_label, scope, scope_basis, domain, local_host, auth_method, invocation}`.

Principal-dependent classes (non-exhaustive): sudo rules, effective-rights, token-privilege state, LAPS decrypt, ADCS enroll-right, DPAPI readability, writable-pipe server identity.

Principal-independent classes (non-exhaustive): CVE presence, package version, published ADCS template EKU set, Spooler build number, firewall posture.

#### 1.4 Observations list (per SC-6, SC-10, D-7)

`observations[]` replaces the ADR-005 `source_scripts[]` scalar + `collector_version` scalar pair. Each observation carries `script_id`, `collector_version`, `invocation_id`, `observed_at` (RFC 3339 UTC), `evidence_artifact` (path + byte offset/length into the raw stdout/stderr capture), and `evidence_public[]` (structured observations, §1.5). A merged finding carries one observation per contributing script; merge is associative, commutative, idempotent (§3.3).

#### 1.5 Structured evidence (per SC-5)

`evidence_public` on each observation is an **array of structured records**:

```json
{"source": "<predicate-source>",
 "predicate": "<class-specific-predicate-name>",
 "value": <structured-json>,
 "locator": {"path": "...", "key": "...", "xpath": "...", "offset": 1024},
 "observed_at": "2026-12-13T17:00:01Z"}
```

A derived display string `evidence_public_display` is produced at serialization time for backwards compatibility with the existing dashboard string column. The structured array is authoritative.

#### 1.6 Taxonomy, requiredness, validation (per SC-4, SC-10)

The complete `entity_type` taxonomy enumerated by §6 oracle rows:

| entity_type | required components in `entity_key` |
|---|---|
| `file_path` | absolute path, symlink-resolved, case-folded per-OS |
| `directory_path` | absolute path, symlink-resolved, case-folded per-OS |
| `service` | Windows: service short-name; Linux: systemd unit basename |
| `scheduled_task` | full task path from `\` |
| `cron_job` | user × path × line-number within crontab |
| `systemd_unit` | unit basename + scope (`system`/`user`) |
| `cert_template` | distinguished name |
| `group_sid` | SID string |
| `privilege_name` | locale-independent privilege constant |
| `token_right` | token kind + right constant |
| `cve_package_identity` | `<cve>::<package>@<version>` |
| `socket_path` | absolute POSIX path |
| `pipe_name` | pipe name without server prefix |
| `named_pipe_server` | pipe name + server identity |
| `ad_object` | AD object GUID |
| `sudo_rule` | runas × target × normalized command |
| `registry_value` | hive\path\value-name |
| `sysctl` | key name |
| `app_record` | app id + version |
| `credential_occurrence` | store-kind + normalized path + key/record locator |
| `account` | SID (Windows) or UID × hostname (Linux) |
| `package_record` | distro × package name × version |
| `config_property` | config-source + key path |
| `kernel_feature` | feature name |

Unknown `entity_type` is REJECTED unless prefixed `x-<namespace>-` for versioned extensions. Required fields, nullable fields, enum validation, RFC 3339 timestamps, and the unknown-field policy (unknown fields are preserved on read, dropped on `--strict` write) are published as a JSON Schema alongside this ADR under `aranumtoolkit/network/schemas/host_enum_finding_v1.schema.json` during S1.

Critical fixes carried into this section from Codex:

- `check_id` is the **detector/predicate id**, `class_id` is the **stable semantic finding class**. Verdict words (`...-CANDIDATE`, `...-CONFIRMED`) are REMOVED from both ids (per SC-7, D-6). Verdict is mutable merged state, not identity.
- `attack_chain` and `candidates_consumed` reference stable `finding_id` values with a `relation` tag (`requires`, `enables`, `supersedes`) (per SC-8). `candidates_consumed` is REMOVED for same-class promotion; typed `attack_chain` covers inter-class prerequisite relations only.
- `secret_refs` is a plural array `[{ref, kind, source_observation_id, locator}]`; merges union by `ref` and preserve all kinds (per SC-9).

### 2. Execution-result envelope (wrapper-authored, supersedes ADR-005 §2)

**The isolated wrapper is the sole author of the authoritative execution record** (per §2 verdict, round-1 review). Collector-authored completion is a diagnostic only, never authoritative. Script crash, timeout, SIGKILL, interpreter failure, duplicate records, truncated results, and transport loss are observable only to the wrapper.

#### 2.1 Channels

- **Collector stdout/stderr** — ordinary finding/diagnostic output; parser rejects any line matching the control grammar on stdout (stdout cannot spoof an authoritative result).
- **Wrapper JSON sidecar** — `collector_runs[<invocation_id>].json`, written only by the wrapper, atomically (`O_CREAT|O_EXCL`).
- Optional **dedicated control descriptor** `--result-fd <N>` with grammar `RESULT|<canonical JSON>`, used when sidecars are not feasible (remote transport). Only the wrapper writes it.

#### 2.2 Required fields in each `collector_runs[]` record

- `record_type = "collector_run"`, `schema_version = "2"`.
- `run_id`, `host_id` (asset UUID), `invocation_id`, `parent_invocation_id`.
- `script_id`, `collector_version`.
- `start_at`, `finish_at` (RFC 3339 UTC), `duration_ms` (monotonic).
- `exit_code`, `terminating_signal`, `cancellation_reason` (`timeout | operator | watchdog | parent_exit`).
- `execution_status`, `completeness`, `limitations[]` (§8).
- `emitted_findings`, `accepted_findings`, `rejected_records`.
- `stdout_artifact`, `stderr_artifact`, `diagnostic_artifact` references (path + sha256).

#### 2.3 Reconciliation rules (10 scenarios, per §2 table and D-1..D-7 context)

| # | Scenario | Rule |
|---|---|---|
| 1 | Clean completion, zero findings | `execution_status=completed`, `completeness=complete`, findings persist independently. Persist the run even when 0 findings. |
| 2 | Findings emitted, then crash | Validated findings preserved. `execution_status=error`, `completeness=partial`, with emitted/accepted counts. |
| 3 | Non-zero exit, no result | Wrapper synthesizes `error` with exit code, signal, diagnostics artifact ref. |
| 4 | Non-zero exit plus collector `completed` | **Wrapper wins**: `execution_status=error`, contradictory collector record retained as `collector_claimed_status` diagnostic. |
| 5 | Hang exceeds timeout | Wrapper sends TERM, KILL after grace, reaps descendants, writes `execution_status=timeout`. Outer watchdog covers wrapper failure. |
| 6 | Two results (composite + child) | Each invocation carries its own `invocation_id`; composites carry `parent_invocation_id`. One result per invocation, not per concatenated file. |
| 7 | Duplicate result for one invocation | `execution_status=error`, `reason=duplicate_result`; both raw records retained as diagnostics. |
| 8 | Result says `findings=3`, parser accepts 2 | `execution_status=error`, `completeness=partial`; `emitted_findings=3`, `accepted_findings=2`, `rejected_records=1`. |
| 9 | Dependency absent | `execution_status=skipped_dependency` describes the **observed** run. Fixture expectation is a test assertion, not a production status axis. |
| 10 | Truncation / budget exhausted | `execution_status=completed`, `completeness=partial`, `limitations=["budget_exhausted"]` (not `skipped_dependency`). |

Transport loss after remote completion: `execution_status=error`, `reason=transport_loss`, preserves any partial findings retrieved.

#### 2.4 Timeout semantics

- Wrapper enforces wall-clock timeout per-script (default 300 s, configurable).
- TERM then KILL after bounded grace (default 5 s).
- Descendant processes killed and reaped (`setsid` on Linux, job-object on Windows).
- Outer `aranum run-watchdog` covers wrapper failure (crashed wrapper → `error:wrapper_crashed`).
- Durable result MUST exist after forced termination (tested in S1 regression).

Replaces the brittle space-delimited `[RESULT]` line of ADR-005 §2.

### 3. Canonical dedup key (identity split, supersedes ADR-005 §3)

Evidence is an observation about an identity; it is NOT part of the identity (per §3 verdict). ADR-005's inclusion of `evidence_fingerprint` in `finding_id` broke all seven named cross-script scenarios.

#### 3.1 Identity split

```text
finding_id = SHA256(canonical_json({
  schema: "host-enum-finding-id-v1",
  scope_identity:   <canonical kind+value only, aliases excluded>,
  class_id:         <stable semantic class>,
  entity_type:      <per-§1.6 taxonomy>,
  entity_key:       <canonicalized per §3.2>,
  principal_identity: <when class requires it per §3.4, else null>
}))

observation_id = SHA256(
  finding_id || invocation_id || source_script || canonical_evidence
)
```

The `AR-2-` prefix and 40-char base-32-truncated suffix follow the format already produced by `_structured_finding()` (`AR-2-<sha1[:14]>` becomes `AR-2-<sha256[:40]>` for the v2 host-enum lane — the new truncation length absorbs the additional entropy of principal-dependent identities).

#### 3.2 Entity canonicalization table (per SC-4, D-3, D-5)

| entity_type | canonicalization rule |
|---|---|
| `file_path` / `directory_path` / `socket_path` | absolute, symlink-resolved, trailing slash stripped; Windows: lower-cased; Linux: case-sensitive, trailing newline stripped |
| `service` | Windows short-name only (never display-name); Linux: systemd unit basename including `.service` |
| `scheduled_task` | task path leading `\`, each segment NFC-normalized, no trailing `\` |
| `cron_job` | user × resolved absolute path × 1-based line-number of the rule in the crontab |
| `systemd_unit` | basename + `scope` tag (`system`/`user`) |
| `cert_template` | DN with RFC 4514 normalization |
| `group_sid` / `principal` (SID) | SID canonical form `S-1-5-21-...` |
| `privilege_name` | locale-independent constant (`SeImpersonatePrivilege`) |
| `token_right` | token kind + right constant |
| `cve_package_identity` | `<cve-upper>::<package-lower>@<rpm/deb-version>` |
| `pipe_name` | name without `\\.\pipe\` prefix; NFC-normalized |
| `named_pipe_server` | pipe-name + server SID |
| `ad_object` | AD object GUID (string lower-case, dashed form) |
| `sudo_rule` | runas SID or name → canonical; target `ALL` preserved; command normalized through sudo's quoting + argv digest |
| `registry_value` | `HKLM\...\Value` with hive short-name, path case-folded, value-name case-preserved |
| `sysctl` | dotted key name |
| `app_record` | app id (vendor + product) + normalized version |
| `credential_occurrence` | `<store-kind>:<normalized-path>#<key-or-record-locator>`; the secret bytes NEVER participate |
| `account` | Windows: SID; Linux: `<hostname>:<uid>` |
| `package_record` | `<distro-id>:<package-name>@<version>` |
| `config_property` | `<config-source>:<normalized-key-path>` |
| `kernel_feature` | feature name (`io_uring`, `userns`) |

#### 3.3 Merge rule (associative, commutative, idempotent, per D-7)

Two findings with equal `finding_id` merge as:

- `observations[]` → union by `observation_id`.
- `secret_refs[]` → union by `ref`.
- `attack_chain[]` → union by `(relation, finding_id)`.
- `verdict` → class-policy re-evaluation over the merged observation set (NOT max of per-observation verdicts) (per §4 verdict).
- `severity` → class-policy re-evaluation over merged observations.
- `confidence` → class-policy re-evaluation (NOT max) (per §4 verdict).
- `source_scripts` is derived from `observations[].source_script`; no separate scalar.
- `tags[]`, `next_actions[]` → union.
- The merged record keeps its `finding_id` because evidence never participated in it.

#### 3.4 Principal participation per class

Principal identity IS part of `finding_id` for the following classes (Codex §3 required list): sudo rules (per-principal truth), effective-rights, token-privilege state per-session, LAPS decrypt-success, ADCS enroll-right, DPAPI readability, named-pipe writable-server (principal of the server), credential-occurrence where ACL is the point of the finding.

Principal identity is EXCLUDED for: CVE package presence, Spooler build, firewall posture, published template EKU set, kernel feature availability, container runtime inventory.

The per-class rule is published alongside the JSON Schema; unknown-class default is **participate** (fail-safe to over-split rather than over-merge).

#### 3.5 Resolution of the seven named collisions

| ID | ADR-005 result | ADR-006 result |
|---|---|---|
| D-1 | ADCS ESC1 from two scripts split on evidence text. | One domain/template/principal-scoped ESC1 finding with two observations; composite's observation carries a typed class map, not a free-text fingerprint. |
| D-2 | `host-posture` NOPASSWD merges with every sudo rule. | Posture-summary class (`host.sudo.nopasswd-present`) persists per-host; per-rule findings use `entity_type=sudo_rule` with distinct `entity_key` — no collision. |
| D-3 | Same cred file splits on redacted-evidence difference; two secrets in one file merge wrongly. | `entity_type=credential_occurrence` keys on `<store>:<path>#<locator>` — one occurrence per locator, two secrets at two locators are two findings. |
| D-4 | Same host/entity under two principals merges wrongly. | Principal-dependent classes include `principal_identity` in the key; two principals ≠ same finding. |
| D-5 | SID vs FQDN split. | Canonical `kind` per scope with aliases out of key; same asset never splits. |
| D-6 | Candidate vs confirmed differ by check_id. | Verdict is mutable merged state, not identity. Promotion is a normal state transition on the same `finding_id`. |
| D-7 | Merge rehashes evidence → stored body no longer hashes to id. | Evidence never participated; merge is a pure observation union. |

### 4. Verdict, severity, confidence (supersedes ADR-005 §4)

#### 4.1 Combination table (per §4 ceiling)

| verdict | allowed severities |
|---|---|
| `confirmed` | `critical`, `high`, `medium`, `low`, `info` |
| `candidate` | `high`, `medium`, `low` |
| `informational` | `low`, `info` |

`candidate` may be `high` when all exploitability predicates except one environmental prerequisite are proven. Only `critical` severity requires `confirmed`.

Carries Codex-corrected classifications:

- `Get-UnquotedServices.ps1`: read-only `AccessCheck` + loader-candidate analysis supports `confirmed` without `--write` (per §4.2 list).
- `Get-WritablePathDirs.ps1`: proven privileged consumer + effective write → `confirmed`. A writable PATH directory alone with no consumer is `informational`.
- Rootful Docker API effective access: `confirmed` high-impact; socket presence alone: `informational`/`candidate` (per §4.2).
- GPP cpassword readable in SYSVOL, LAPS cleartext/readable, validated readable key: `confirmed` exposure even when default lane redacts the value.
- ADCS predicates complete but CA reachability unverified: `candidate/high` (not flattened to medium).
- `io_uring` syscall availability alone, userns availability alone, IMDSv2 token issuance alone, encrypted LAPS unreadable by caller, user-readable DPAPI store owned by that user: `informational` (not `candidate`).

#### 4.2 Confidence (per §4 confidence defect)

Confidence describes **predicate reliability and completeness**, not serialization technique:

- `high`: all required class inputs successfully acquired, class predicate deterministically evaluated.
- `medium`: evidence complete enough for the verdict with a documented inference.
- `low`: incomplete, heuristic, version-only, or ambiguous evidence.

Pattern matching can be `high` (unambiguous marker); structured parsing can be `low` (output present but incomplete).

#### 4.3 Merge re-evaluation

Verdict/severity/confidence on a merged finding are computed by **re-running the class policy over the merged observation set**, not by independently max-merging the three axes. This prevents the ADR-005 defect where max-merging produced combinations no producer asserted.

### 5. OPSEC gates (supersedes ADR-005 §5)

The hybrid-gate decision holds (`--unsafe` is a master switch; individual flags give granular opt-in per owner D6). Per O-1..O-5 the following corrections apply:

| gate | enables | scripts covered |
|---|---|---|
| `--write` / `ARANUM_WRITE=1` | real write-probe actions (create-then-delete). Cleanup failure is logged as `limitations=["probe_cleanup_failed"]` with the leftover path, not silently dropped. | `Get-UnquotedServices.ps1`, `Get-WritablePathDirs.ps1`, `Invoke-PrivEscEnum.ps1` (write subchecks only). |
| `--harvest-fd <N>` / `ARANUM_HARVEST_FD=<N>` | capture raw secret bytes to the controller-side secret store (§7). | `creds-hunt.sh`, `key-harvest.sh`, `juicy-files-hunt.sh`, `linenum-fast.sh` (when in smoke lane), `thickclient-hunt.sh`, `Get-GPPCPassword.ps1`, `Get-LAPSPassword.ps1`, `Get-StoredCreds.ps1`, `Get-ThickClientEnum.ps1`, `Invoke-PrivEscEnum.ps1`. |
| `--imds-probe` / `ARANUM_IMDS_PROBE=1` | AWS IMDS v2 token-issuing `PUT`, plus bounded provider GET/header probes if `--imds-provider-get` is additionally set. Default lane remains route/DMI-only. | `imds-check.sh`. |
| `--unsafe` / `ARANUM_UNSAFE=1` | atomic enable of permission for each above gate. `--unsafe` does NOT invent FD values or paths (per O-2); a valid `--harvest-fd` and/or `--secret-store` MUST still be supplied explicitly when raw capture is desired. |

#### 5.1 Harvest-descriptor validation (per O-3)

The wrapper MUST verify, at setup time:

- Descriptor numeric value ≥ 3 (reject 0/1/2).
- Descriptor is open and writable.
- Descriptor is controller-owned (opened by the aranum driver before `execve`, inherited across the collector).
- Descriptor does NOT alias stdout/stderr (`fstat` comparison against stdout/stderr file-identity).
- Descriptor target is NOT an ordinary report file or any path under the standard output tree.

Any violation → `execution_status=error`, `reason=harvest_fd_invalid`, collector not started.

#### 5.2 Secret store boundary (per O-4)

**Only the controller/wrapper writes the secret store.** Target-side collectors stream bytes down the harvest FD; the FD on the controller side points into the controller-owned store (§7). No `./aranum-secrets-<run_id>/` directory is ever created on the target.

When `--harvest-fd` is requested, `--secret-store <path>` MUST also be supplied; no default target-side directory is implied (closes CLAUDE.md §9.3 conflict).

#### 5.3 IMDS contract (per O-5)

Default lane: route/DMI-only provider inference, no HTTP. Any GET/PUT requires `--imds-probe` (PUT) and additionally `--imds-provider-get` (bounded GETs with per-provider path allow-list). The §6 oracle rows below describe the resulting findings per lane.

#### 5.4 Harvest table — Invoke-PrivEscEnum (per O-1)

`Invoke-PrivEscEnum.ps1` historically prints AutoLogon and application configuration secrets. Default lane: `Invoke-PrivEscEnum.ps1` must either (a) suppress raw secret output and emit redacted `WIN-CRED-<store>-METADATA` findings, or (b) refuse to run without `--harvest-fd` when its raw-secret-emitting branches are enabled. ADR-006 selects (a): `Invoke-PrivEscEnum.ps1` is permanently redacted; raw captures require the dedicated collectors.

`juicy-files-hunt.sh`, `linenum-fast.sh`, `thickclient-hunt.sh` are permanently metadata-only in the default lane (closes O-1 ambiguity).

### 6. Oracle contract per script (supersedes ADR-005 §6)

Each row integrates the Codex-named corrections. `class_id` is stable semantic identity; `kb_id` aliases listed where existing `finding-kb.json` entries cover the same semantics (per R-9). `check_id` MAY equal `kb_id` or a predicate-specific suffix; verdict ceiling describes the HIGHEST verdict the class may reach.

#### 6.1 Linux (21 scripts)

| Script | class_id | kb_id alias | verdict ceiling | predicate / contract |
|---|---|---|---|---|
| `apt-source-check.sh` | `host.apt.privileged-hook-writable` | (new) | `confirmed` | require configured privileged apt hook/consumer, exact referenced path, current-principal effective write, execution context. Cache/database dirs explicitly EXCLUDED as hooks. (per §6 Linux `apt-source-check.sh`) |
| `capabilities-enum.sh` | `host.cap.<abuse-primitive>` — stable closed set (`cap-dac-override`, `cap-dac-read-search`, `cap-sys-admin-abuse`, `cap-sys-ptrace-abuse`, `cap-net-raw-abuse`, `cap-chown-abuse`, …) | (new) | `confirmed` where predicate set satisfied | exact path, root ownership where relevant, capability sets + effective bit, executable access, mount flags, recipe applicability. No unbounded `LIN-FSCAP-<name>-*` ids. |
| `container-detect.sh` | `host.container.{env, writable-socket, host-mount, cap-bits}` | `LIN-CTR-DOCKERSOCK` for writable socket | `informational` env; `candidate` writable-socket w/o auth proof; `confirmed` with proven escape primitive (API auth + rootful daemon + host-root mount or capability) | distinguish path presence, effective connect/API authorization, rootful daemon identity, host-root mount access, exact `CapEff` bits, namespaces, UID. |
| `creds-hunt.sh` | `host.credential-occurrence` | (new, per store taxonomy) | `candidate` (metadata); `confirmed` (raw validated with `--harvest-fd`) | occurrence identity = store-kind + normalized path + structured locator (key/XPath/record). Validation levels (`syntactic`, `semantic`, `authenticated`). Fix the scope/domain reset path identified around line 188. Store taxonomy closed enumeration: `aws`, `gcp`, `azure`, `ssh`, `shell-history`, `ci-token`, `db-conn`, `vcs-token`, `thickclient-config`, `env-dotenv`. |
| `cron-enum.sh` | `host.cron.writable-payload`, `host.cron.wildcard-exploit` | `LIN-CRON-PERMS` for payload | `confirmed` writable-payload; `candidate` wildcard until compatible command context + writable working-directory satisfied | repair quoted paths, interpreters, relative commands, shell indirection. Wildcard candidate requires writable working-directory + compatible command/options context. |
| `group-enum.sh` | `host.group.<name>.privileged-resource` — closed set (`docker`, `lxd`, `disk`, `shadow`, `sudo`, `wheel`, `kvm`, …) | (new) | `confirmed` only when access to actual socket/device/file/service proven | membership alone is `informational`; one class per group/resource pair; access predicate explicit. |
| `host-posture.sh` | `host.posture.{firewall-active, sshd-config, nopasswd-count}` | retained with corrected predicates | per-property | service-active firewall predicate corrected (active ≠ enforcing policy). SSHD defaults audited: `PermitRootLogin`, `PasswordAuthentication`, `KexAlgorithms`, `Ciphers`, `MACs` — distinguish distro default vs explicit setting. NOPASSWD count is `informational`; individual rules are per-rule findings via `sudo-enum.sh`. (per §6 Linux `host-posture.sh`) |
| `imds-check.sh` | `host.imds.{reachable, provider, v1-metadata-exposed, v2-token-issued}` | (new) | `informational` reach; `candidate` provider; `confirmed` v1 cleartext metadata; `confirmed` v2 token (only with `--imds-probe`) | separate link-local reachability, provider inference (DMI/route in default, GET if `--imds-provider-get`), IMDSv1 unauthenticated metadata, gated PUT. |
| `io-uring-check.sh` | `host.kernel.io-uring-cve-<cve>` — closed set per known CVE | (new) | `candidate` only when CVE class named + version/patch + mitigation predicates present | harmless syscall success alone is `informational.host.kernel.io-uring-available`. |
| `juicy-files-hunt.sh` | `host.juicy-file-presence`, `host.credential-occurrence` (metadata-only) | (new) | `informational` filename presence; `candidate` metadata with parsed assignment + false-positive exclusions; `confirmed` only via validated capture | permanent redaction; normalized path + key name; filename presence stays informational. |
| `key-harvest.sh` | `host.credential-occurrence` with `secret_kind=ssh-privkey/pgp-privkey/tls-privkey` | (new) | `candidate` metadata; `confirmed` on actual key parse + header integrity | BEGIN+END + base64 decode + ASN.1/PEM structural parse. `MAX_FILES` reached → `execution_status=completed`, `limitations=["budget_exhausted"]` (not `skipped_dependency`). |
| `linenum-fast.sh` | enumerated set matching dedicated-script classes, each tagged `observations[].source_script=linenum-fast` for provenance | (new) | class-ceiling per dedicated-script row | explicitly closed enumeration of linenum's output classes; otherwise mark it `non-ingested_smoke` (findings become diagnostics only). Default-lane exclusion continues per S5. |
| `looney-check.sh` | `host.cve.2023-4911` | (new) | `candidate` on package revision; `confirmed` on package revision + relevant root-SUID binary linked to affected libc + no backport | package + distro revision + SUID consumer required. |
| `namespaces-check.sh` | `host.kernel.userns-exploit-<cve>` or `informational.host.kernel.userns-available` | `LIN-SYSCTL-USERNS` for posture | `informational` availability; `candidate` only when CVE class named + prerequisites | empirical `unshare` success distinct from sysctl posture. |
| `overlayfs-check.sh` | `host.cve.<cve-id>` (per-CVE stable class, e.g. `host.cve.2023-0386`, `host.cve.2021-3493`) | (new) | `candidate` without (overlayfs + userns + build + patch); `confirmed` with full predicate set + relevant mount capability | enumerated CVE registry; no `<n>` placeholders; backport state required. |
| `proc-hardening-check.sh` | reuse `LIN-SYSCTL-*`, `LIN-LSM-MAC`, `LIN-MNT-*` KB classes | existing | per-property | thresholds published; read failures → `execution_status=error`, finding verdict `informational.unknown` not false-clean. |
| `pwnkit-check.sh` | `host.cve.2021-4034` | (new) | `candidate` on version; `confirmed` on version + root-owned SUID pkexec + no `nosuid` + executable-reachable + no backport | searching outside PATH alone is insufficient. |
| `sudo-enum.sh` | `host.sudo.rule` (entity per normalized rule) | (new, per-rule entity_type=sudo_rule) | `confirmed` on known-escape class with predicate set; `candidate` otherwise | principal, runas target, tags (`NOPASSWD`, `NOEXEC`, `SETENV`, `authenticate`), allowed arguments, digests, wrapper writability, authentication-required limitations. |
| `suid-gtfobins.sh` | `host.suid-gtfobin.<name>`, `host.sgid-gtfobin.<name>` separately | (new) | `confirmed` on root-SUID + executable + no `nosuid` + recipe applicability | exact path (not basename); root-owner; SUID vs SGID mode; `nosuid` mount status; current execute access. Basename-only ids collide and are forbidden. |
| `thickclient-hunt.sh` | `host.app.record`, `host.credential-occurrence` with `app_record` link | (new) | inventory `informational`; credential metadata `candidate`; validated readable cleartext `confirmed` | per-application entity keys; per-artifact locator; validation level; no raw matches in default. |
| `writable-files.sh` | `host.systemd-unit.writable-consumer`, `host.worldwritable.privileged-path` | (new) | `confirmed` only when privileged consumer proven | unit scope (system/user), service identity, startability, exact parsed `ExecStart`, current-principal write, symlink/parent-replacement semantics. `LIN-WORLDWRITABLE-ROOT-PATH` with no privileged consumer → `informational`. |

#### 6.2 Windows (18 scripts)

| Script | class_id | kb_id alias | verdict ceiling | predicate / contract |
|---|---|---|---|---|
| `Get-ADCSMisconfig.ps1` | `domain.adcs.esc1`, `domain.adcs.esc2`, `domain.adcs.esc4`, `domain.adcs.esc8` | (new, alias legacy regex classes where present) | `confirmed` with full precondition set | ESC1 EKU set includes ClientAuth / SmartCardLogon / PKINIT-Client-Auth / Any-Purpose (per Phase 3 accepted list); `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` set; `mspki-ra-signature=0`; `mspki-enrollment-flag` lacks `CT_FLAG_PEND_ALL_REQUESTS`; `EnrollRight` for current token or group; CA reachable. ESC2: Any-Purpose or SubCA + enroll. ESC4: writable template object ACL (DO NOT require `Published=true`). ESC8: HTTP/HTTPS enrollment endpoint reachable + NTLM allowed + EPA/channel-binding not enforced + endpoint reachable. |
| `Get-AlwaysInstallElevated.ps1` | `host.msi.always-install-elevated` | `WIN-AIE` (reuse existing) | `confirmed` when both HKLM + HKCU DWORDs equal 1 | REUSE `WIN-AIE`; emit alias record for migration. Clean host → `execution_status=completed`, 0 findings. |
| `Get-DPAPIBlobs.ps1` | `host.dpapi.{presence, acl-exposure, decryptable}` | (new) | `informational` presence + own user; `candidate` unintended-principal ACL exposure; `confirmed` successful decrypt | separate presence, ACL exposure to unintended principal, successful decrypt. User-readable own DPAPI = `informational`. |
| `Get-GPPCPassword.ps1` | `domain.gpp.cpassword` | (new, alias legacy GPP KB class) | `confirmed` exposure on syntactically valid cpassword in reachable SYSVOL | GPO + file + XML locator identity; default-lane evidence redacted; `secret_ref` only with `--harvest-fd`. |
| `Get-LAPSPassword.ps1` | `domain.laps.legacy-cleartext`, `domain.laps.v2-encrypted`, `domain.laps.v2-cleartext`, `domain.laps.decrypted` | (new) | `confirmed` legacy cleartext; `confirmed` v2 cleartext; `candidate` v2 encrypted readable but not decryptable by principal; `informational` v2 encrypted not readable by principal; `confirmed` DPAPI-NG decrypted (via `NCryptUnprotectSecret` + MS-GKDI) | identity = computer object + domain + principal; `$DomainController` participates in LDAP bind; **DPAPI-NG + GKDI**, not legacy DPAPI backup key. |
| `Get-NamedPipes.ps1` | `host.pipe.server-impersonates-client`, `host.pipe.acl-inventory`, `domain.coercion-chain` | (new) | `informational` writable-client-endpoint (per Phase 3 Q4: server impersonates client, not the reverse); `candidate` attacker-owned server pipe without chain; `confirmed` chain = SeImpersonate-capable token + coercion vector + attacker-owned endpoint | three distinct classes, not one conflated `WIN-PIPE-WRITABLE-SERVER`. |
| `Get-PetitPotamSignals.ps1` | `domain.coercion-chain`, `host.service.inventory`, `domain.adcs.esc8` | (new; ESC8 alias merges with Get-ADCSMisconfig) | `informational` service state; `candidate` unauthenticated-coercion endpoints unsigned; `confirmed` in chain | each predicate named; missing cmdlets → `execution_status=error`, not clean. ESC8 HTTP enrollment is the same class as ADCS §6. |
| `Get-PrintNightmare.ps1` | `host.cve.2021-34527` | (new) | `confirmed` only on (build < patched-floor UBR) OR (policy=0 AND build < policy-safe UBR) AND Spooler running AND reachable | single stable class; verdict is mutable merged state. Build number + product + UBR + update mapping. Policy missing on patched build → safe-by-default `informational`. |
| `Get-ScheduledTasks.ps1` | `host.scheduled-task.writable-payload`, `host.scheduled-task.writable-argument` | (new) | `confirmed` with effective-rights proven (read-only AccessCheck) | task enabled/state; run identity/elevation; trigger/startability; parsed command-line; interpreter payload; effective write on payload or writable argument substitution; parent-replacement semantics. |
| `Get-ServiceMisconfig.ps1` | `host.service.dacl-change-config`, `host.service.binary-writable`, `host.service.key-writable` | (new) | class-specific | `SERVICE_CHANGE_CONFIG` → startability path. Binary writable → privileged service account + exact image parsing + current-principal rights + usable start/trigger. Key writable → scheduled registry key + effective write. One blanket startability rule is forbidden. |
| `Get-StoredCreds.ps1` | `host.credential-occurrence` with closed store taxonomy (`cred-manager`, `vault-cmdkey`, `wifi-profile`, `rdg-file`, `putty-registry`, `winscp`, `filezilla`) | (new) | per-store validation levels; `confirmed` on validated readable cleartext | redacted metadata in default; `secret_refs[]` only with `--harvest-fd`. |
| `Get-ThickClientEnum.ps1` | `host.app.record`, `host.credential-occurrence` | (new) | inventory `informational`; metadata `candidate`; validated `confirmed` | app/artifact identity; validation predicates named; no unconditional RDP-cred finding (fix current line 131). |
| `Get-TokenPrivileges.ps1` | `host.token.{assigned, enabled, conditionally-exploitable, confirmed-usable}` | (new) | tiered per state | identity includes token + logon session. `SeShutdownPrivilege`, `SeChangeNotifyPrivilege` → `informational`. `SeImpersonatePrivilege` enabled + coercion target → `confirmed` (via chain). |
| `Get-UnquotedServices.ps1` | `host.service.unquoted-takeover` | (new) | `confirmed` from read-only AccessCheck + loader-candidate ordering + effective create/replace on a candidate path + no blocking file + startable service (per §4 "findings that would incorrectly lose signal") | unsafe write probe is OPTIONAL confirmation path; not required. |
| `Get-WritablePathDirs.ps1` | `host.path-dir.writable-with-consumer`, `informational.host.path-dir.writable` | (new) | `informational` writable-without-consumer; `confirmed` writable + proven privileged consumer + command-search opportunity | consumer identity + command name + collision semantics; normalize quotes + env expansion. |
| `Invoke-HostPosture.ps1` | existing posture classes, corrected | existing | per-property | CIM/SMB cmdlet failure → `error`, not silent default; SMB1 defaults; zero-adapter NetBIOS; WinRM query failures; all existing check semantics audited (not only CIM/SMB). |
| `Invoke-PrivEscEnum.ps1` | emits ONLY the exact dedicated-script `class_id`s via child invocations with `parent_invocation_id` pointing to the composite | (new) | class-ceiling per dedicated-script row | either (a) non-ingested smoke diagnostic, or (b) ingested with identical classes + child invocation provenance. ADR-006 selects (b); default-lane exclusion continues per S5. Permanent redaction per §5.4. |
| `Test-CoercedAuth.ps1` | `domain.coercion-chain`, `host.service.inventory`, `host.feature.webclient` | (new) | `confirmed` chain complete; `candidate` on predicates; `informational` service/DCOM/WebClient presence | coercion target + privilege state + reachability + endpoint enumerated. DCOM/WebClient inventory alone → `informational`. |

### 7. Secret-ref store (supersedes ADR-005 §7)

#### 7.1 Reference scheme (per §7 equality leak)

```text
secret_ref = "secret:v1:<256-bit-random-base64url>"
filename   = "<random-id>.bin"
```

**Random, not content hash.** `sha256(contents)` of ADR-005 leaks cross-host equality (identical cpasswords share a ref). Per-run HMAC leaks within a run. A random opaque reference leaks nothing to findings consumers. Optional integrity: a keyed HMAC in a mode-0600 internal manifest only; MAC key is per-run and never emitted in findings.

#### 7.2 Controller-side boundary (per O-4)

- Only the controller/wrapper writes the store. Collectors stream bytes to the harvest FD; the FD on the controller side points into the controller-owned store.
- No target-side `./aranum-secrets-<run_id>/` directory is ever created.
- `--harvest-fd` REQUIRES `--secret-store <path>`. There is no default path (closes CLAUDE.md §9.3 "no globals" conflict).
- Store directory mode 0700, file mode 0600, current UID owner, verified before write.
- Writes are atomic: `O_CREAT|O_EXCL`, no symlink following (`O_NOFOLLOW`), restrictive umask, bounded concurrent-write semantics.

#### 7.3 Manifest (per §7 lifecycle)

An internal manifest (not in `data.json`, not in any export) carries per entry: `run_id`, opaque `ref`, `host_id`, `source_observation_id`, `secret_kind`, `created_at`, `expires_at`. No secret-derived value.

#### 7.4 Lifecycle

- Cleanup on normal completion is governed by `--secret-retention {delete-on-close | keep-until-purge | keep-forever}`; default `keep-until-purge`.
- Interrupted and failed runs: wrapper best-effort cleanup; manifest entries marked `partial`.
- `aranum secret purge --run-id <id>` removes all refs for a run; bounded startup garbage collection sweeps expired entries.
- Key rotation / encryption-at-rest policy documented; the ADR does not mandate encryption at rest by default.
- The SOP warns that filesystem deletion is NOT guaranteed secure erasure on copy-on-write, journaled, or SSD-TRIM-asynchronous storage.

#### 7.5 Retrieval

Decrypt/retrieve requires the operator to open the file by ref outside aranum. No API in aranum returns stored bytes to a caller.

### 8. HONEST-SKIP recast as independent axes (supersedes ADR-005 §8)

Per §8 verdict: `candidate` is a finding verdict; `completed`/`error`/`skipped_not_applicable` are execution outcomes. ADR-005 conflated them into a four-state partition. ADR-006 separates them into **independent axes** and adds the eight missing states.

#### 8.1 Axes

```text
execution_status:
  completed | skipped_not_applicable | skipped_dependency |
  error | timeout | cancelled

completeness:
  complete | partial | none

limitations:
  [auth_required, permission_denied, budget_exhausted,
   optional_dependency_missing, transport_loss, operator_cancelled,
   unknown_unassessable, ...]  # open enumeration, extensible via x-* namespace

finding.verdict:
  confirmed | candidate | informational
```

Per-check records are retained for multi-check scripts so one failed LDAP query does not invalidate unrelated local checks (the `collector_runs[]` record carries a `checks[]` sub-array with per-check outcome).

#### 8.2 Edge cases

- Unreachable IMDS is NOT automatically "bare metal/not applicable"; it can be `error:transport_loss` or `limitations=[filtered]`.
- Encrypted LAPS blob unreadable by the principal is `informational` (not automatically `candidate`) unless another misconfiguration predicate is satisfied.
- Partial findings before failure → `execution_status=error`, `completeness=partial`.
- Budget exhaustion → `execution_status=completed`, `completeness=partial`, `limitations=[budget_exhausted]`.
- Operator cancel → `execution_status=cancelled`, `limitations=[operator_cancelled]`.
- Transport loss → `execution_status=error`, `reason=transport_loss`.
- Not-selected composite → `execution_status=skipped_not_applicable`, `reason=run_policy`.

#### 8.3 Verdict/outcome matrix

The four historical HONEST-SKIP states map to the axes as:

| ADR-005 state | execution_status | completeness | finding.verdict (if any) |
|---|---|---|---|
| HONEST-SKIP | `skipped_not_applicable` | `none` | n/a |
| Clean | `completed` | `complete` | n/a |
| Error | `error` / `timeout` / `cancelled` | `none` / `partial` | per-finding verdict preserved |
| Candidate | `completed` (usually) | `complete` | `candidate` |

## Rollout (supersedes ADR-005 Rollout; closes R-1..R-9)

Per R-1: this ADR is the single source of truth for both the finding contract and the execution-result envelope. PLAN-007 Phase 2 line 29 reference to a separate `ADR-005-13DEC2026-host-enum-result-envelope.md` is DELETED (S1 acceptance-criteria rewrite below).

| sprint | owns |
|---|---|
| **S1** | §2 execution-result envelope (wrapper-authored); `collector_runs[]` persistence; invocation_id/parent_invocation_id plumbing; the ten reconciliation scenarios of §2.3; the thirteen regression tests of §10 below; `record_type` + `schema_version` emission for both `host_enum_finding` and `collector_run`. Replaces the one-line collector-authored contract. |
| **S2** | §5 OPSEC gates with O-1..O-5 corrections; §7 secret-ref store with random opaque refs + controller-side boundary + lifecycle (closes R-8). |
| **S3** | §6 Windows oracle contracts for the six ACL-touching scripts + ADCS: `Get-ADCSMisconfig.ps1`, `Get-ServiceMisconfig.ps1`, `Get-UnquotedServices.ps1`, `Get-WritablePathDirs.ps1`, `Get-ScheduledTasks.ps1`, `Get-NamedPipes.ps1`. Read-only effective-rights via `AccessCheck` P/Invoke per Phase 3 Q2. |
| **S4** | §4 verdict/severity/confidence triplet with candidate-high ceiling; class-policy re-evaluation on merge; closes R-4 by owning class-specific confidence policy; `Get-PrintNightmare.ps1` single-class with build + policy + update gating; `Get-LAPSPassword.ps1` four-class split; `creds-hunt.sh` scope/domain reset fix; `key-harvest.sh` BEGIN+END + structural parse + budget-exhausted handling. |
| **S5** | Run topology: `linenum-fast.sh` and `Invoke-PrivEscEnum.ps1` excluded from default lane; enumerated class contract for both (closes §6 Linux `linenum-fast` row); overlap matrix published alongside this ADR as `docs/adr/ADR-006-overlap-matrix.json` listing every `(class_id, {producers})` tuple (closes R-5); composite/child invocation provenance plumbing. |
| **S6** | §1 finding object (v2 superset) + §3 dedup key (identity split); JSON Schema under `aranumtoolkit/network/schemas/`; entity canonicalization per §3.2; principal-participation table per §3.4; §6 Linux oracle rows not covered by S2/S4 — `apt-source-check.sh`, `capabilities-enum.sh`, `container-detect.sh`, `cron-enum.sh`, `group-enum.sh`, `host-posture.sh`, `imds-check.sh`, `io-uring-check.sh`, `juicy-files-hunt.sh`, `looney-check.sh`, `namespaces-check.sh`, `overlayfs-check.sh`, `proc-hardening-check.sh`, `pwnkit-check.sh`, `sudo-enum.sh`, `suid-gtfobins.sh`, `thickclient-hunt.sh`, `writable-files.sh` (closes R-2); §6 Windows oracle rows not covered by S3/S4 — `Get-AlwaysInstallElevated.ps1` (alias to `WIN-AIE`), `Get-DPAPIBlobs.ps1`, `Get-GPPCPassword.ps1`, `Get-PetitPotamSignals.ps1`, `Get-StoredCreds.ps1`, `Get-ThickClientEnum.ps1`, `Get-TokenPrivileges.ps1`, `Invoke-HostPosture.ps1`, `Test-CoercedAuth.ps1` (closes R-3); `attack_chain` typed relation object + relation validation + removal of `candidates_consumed` for same-class promotion (closes R-6); §8 HONEST-SKIP independent-axes model + tests for partial, auth-limited, truncated, cancelled, not-selected, transport-loss outcomes (closes R-7). |
| **S7** | Dashboard adapter for v2 host-enum superset: `rule_id`/`logical_id`/`category`/`kb_id` passthrough; H-6 severity-page roll-up works unchanged; verdict/confidence/observations columns rendered; `class_id ↔ kb_id` migration + legacy rule aliases (closes R-9); zero-finding runs visible in H-1 parent index via `collector_runs[]` enumeration. |

### Replacement S1 acceptance criteria (per Codex §10; replaces PLAN-007 Phase 2 lines 25-74)

**Authority and persistence**

- [ ] Isolated wrapper is sole author of the authoritative result record.
- [ ] Collector output and wrapper control records use separate channels/sidecars; stdout cannot spoof `RESULT`.
- [ ] Results persist in `collector_runs[]` independently of findings.
- [ ] Exactly one result required per `invocation_id`, not per concatenated output file.
- [ ] Composite/child calls carry `parent_invocation_id`.

**Required result fields** — `record_type`, `schema_version`, `run_id`, `host_id`, `invocation_id`, `parent_invocation_id`, `script_id`, `collector_version`, `start_at`, `finish_at`, `duration_ms`, `exit_code`, `terminating_signal`, `cancellation_reason`, `execution_status`, `completeness`, `limitations`, `emitted_findings`, `accepted_findings`, `rejected_records`, `stdout_artifact`, `stderr_artifact`, `diagnostic_artifact`.

**Reconciliation rules**

- [ ] Exit zero + one valid collector completion + matching counts → `completed`.
- [ ] Non-zero exit cannot remain `completed`.
- [ ] Missing result → wrapper-synthesized `error`.
- [ ] Timeout → wrapper-synthesized `timeout`, even if collector emitted findings first.
- [ ] Duplicate result for one invocation → `error:duplicate_result`.
- [ ] Findings emitted before failure are preserved with `completeness=partial`.
- [ ] Count mismatch / malformed records → `partial`/`error`, not silent accept.
- [ ] Dependency status describes observed run; fixture expectations are test assertions.

**Timeout behavior**

- [ ] Wrapper enforces wall-clock timeout.
- [ ] TERM then KILL after bounded grace.
- [ ] Descendants killed and reaped.
- [ ] Outer watchdog covers wrapper failure.
- [ ] Timeout tests verify durable result exists after forced termination.

**Tests (at least thirteen, per Codex §10)** — clean zero-result; clean multi-finding; partial findings then non-zero exit; non-zero with no result; contradictory completed result plus non-zero exit; missing/malformed/duplicate/truncated result records; finding-count mismatch; timeout before findings; timeout after findings; process-tree/descendant timeout; composite + child distinct invocation ids; result-spoof text on ordinary stdout; dependency absent + optional dependency absent with fallback + auth-required limitation; zero-finding runs visible in dashboard; existing network-v8 schema/dashboard regression remains green.

**References** — S1 references **this ADR** (ADR-006 §2), not a separate companion ADR.

## Open questions for Codex review round 2

Numbered continuation of ADR-005 open questions (closed where resolved inline above).

- **Q6** Is `AR-2-<sha256[:40]>` the right truncation length for `finding_id`, or should the base-32 encoding of `sha256()` (52 chars) be used to avoid collision-rate growth under principal-dependent keys?
- **Q7** Should `collector_runs[]` live in `data.json` alongside `findings[]`, or in a sibling file `runs.json`, to keep the main data blob proportional to findings on quiet hosts with large composite smoke lanes?
- **Q8** Does the §6 Linux `linenum-fast.sh` enumerated-class list require explicit publication now, or is "linenum-fast emits ONLY the dedicated-script class_ids" sufficient contract text to defer to S5?
- **Q9** For `Invoke-PrivEscEnum.ps1`, is child-invocation ingestion (b) the right choice, or should it remain a non-ingested smoke diagnostic (a) to avoid inconsistent coverage between composite and dedicated runs?
- **Q10** Should `attack_chain` `relation` values be a closed enum (`requires`, `enables`, `supersedes`), or should the ADR publish a small extensible set (adding `prerequisite_of`, `coerces`) during S6?
- **Q11** The secret store §7.4 default retention is `keep-until-purge`. Should the default be `delete-on-close` to minimize at-rest exposure, with `keep-until-purge` as an opt-in for engagements that need re-use?
- **Q12** For principal participation §3.4 unknown-class default `participate`: is the fail-safe-to-over-split direction preferred, or should unknown classes be rejected outright to force explicit decisions?
- **Q13** Is the `category` namespace (`privesc.linux.*`, `privesc.windows.*`, `privesc.domain.*`, `cred.*`, `cve.*`, `posture.*`) closed, or does it need an `x-*` extension namespace in v0.37.0?
- **Q14** Does the dashboard H-6 roll-up need a verdict filter (confirmed-only / candidate-only) in S7, or is the severity filter sufficient for engagement triage?

## Compatibility with report.py v2

- `_FINDINGS_SCHEMA_VERSION = "2"` is reused — no bump required.
- `_FINDING_ID_PREFIX = "AR-2"` is reused; host-enum findings use `AR-2-<sha256[:40]>` while network findings continue `AR-2-<sha1[:14]>`. The additional length is not ambiguous because `record_type` discriminates.
- `_CHECK_ID_RE = ^(?:LIN|WIN|AD)-[A-Z0-9][A-Z0-9-]*$` continues to accept all host-enum `check_id`s; verdict words are no longer part of the id, so no regex relaxation required.
- `_auth_context()` output shape is reused verbatim as `principal_identity.auth_context` (per §1.3).
- Existing `_logical_finding_id` includes rule_id/host/port/service/user/artifact_id; `logical_id` on host-enum findings continues with the same seed set, treating `entity_type` + `entity_key` as the `artifact_id` component.

## Consequences

### Positive (unchanged from ADR-005)

- One schema across all 39 scripts.
- Dedup actually deduplicates — the seven named cross-script scenarios each resolve to one finding (§3.5).
- Clean results distinguishable from failed runs.
- OPSEC invariants become test assertions, not aspirations.

### Positive (new vs ADR-005)

- Wrapper-authoritative result captures timeout/crash/signal/transport-loss outcomes that collector-authoritative cannot.
- Identity split (finding_id vs observation_id) makes merge associative, commutative, idempotent.
- Random opaque secret refs eliminate the cross-host and cross-run equality-leak surface.
- HONEST-SKIP independent axes represent partial, budget-exhausted, auth-limited, cancelled, transport-loss outcomes.
- Strict superset of existing v2 finding keeps dashboard adapters as pass-through.

### Negative

- 39 scripts need output rewrites (unchanged from ADR-005).
- Wrapper gains significant responsibility: timeout enforcement, descendant reaping, sidecar emission, result reconciliation. S1 scope grows ~30% vs ADR-005.
- JSON Schema publication under `aranumtoolkit/network/schemas/` adds a new artefact surface.
- Principal-participation per-class rule table adds one more place where class semantics live.

### Alternatives considered

1. **Freeze current `[+]` markers.** Rejected per ADR-005 (same rationale).
2. **Reuse network-sweep schema verbatim.** Rejected per ADR-005.
3. **Separate `host_enum_findings[]` collection in `data.json`.** Considered. Rejected in favor of strict-superset `findings[]` + `record_type` discriminator (§1.1) to minimize dashboard churn. Reconsider if H-6 severity-page roll-up performance degrades.
4. **Keep ADR-005 `evidence_fingerprint` inside `finding_id` with a per-run normalization pass.** Rejected: the seven dedup failures in §3.5 are not solvable by normalization alone (ADCS composite vs dedicated use incommensurate predicate vocabularies).
5. **Collector-authoritative result + wrapper-synthesized fallback for timeout/crash only.** Rejected: round-1 review explicitly identifies this as unsafe — non-zero-exit + `completed` collector claim (scenario 4) and duplicate-result (scenario 7) both require wrapper authority.

## References

- ADR-005 (round-1 proposal, superseded): `docs/adr/ADR-005-13DEC2026-host-enum-finding-contract.md`
- Codex xhigh review of ADR-005: `docs/research/REVIEW-ADR-005-PEER-REVIEW-13DEC2026-codex.md`
- PLAN-007 Phase 1: `docs/plans/PLAN-007-13DEC2026-host-enum-cycle.md`
- PLAN-007 Phase 2 (sprint scaffold): `docs/plans/PLAN-007-PHASE2-13DEC2026-host-enum-sprint-scaffold.md`
- Phase 3 research: `docs/research/RESEARCH-HOSTENUM-PRIOR-ART-13DEC2026-v0.37.0.md`
- Codex Phase 0 review: `docs/research/REVIEW-HOSTENUM-PEER-REVIEW-13DEC2026-codex.md`
- aranum CLAUDE.md §3 (commits), §7 (dated artefacts), §9 (OPSEC invariants)
- Global CLAUDE.md 16NOV2026 directive on hacking the result real
- Existing v2 shape: `aranumtoolkit/network/report.py:577` (`_structured_finding`), `aranumtoolkit/network/report.py:445` (`_CHECK_ID_RE`), `aranumtoolkit/network/report.py:209` (`_auth_context`)
- MS-GKDI / DPAPI-NG (LAPS v2 decrypt path, per Phase 3 correction)
- SpecterOps "Certified Pre-Owned" (ADCS ESC classes, Phase 3)
