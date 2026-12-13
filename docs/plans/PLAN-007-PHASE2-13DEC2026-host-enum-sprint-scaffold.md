# PLAN-007 Phase 2 — sprint scaffold (S1..S7)

**Date:** 13DEC2026
**Cycle:** v0.37.0 host-enum
**Prior:** `docs/plans/PLAN-007-13DEC2026-host-enum-cycle.md` (Phase 1, commit `0802099`)
**Branch:** `dev/host-enum-cycle`

## 0. Owner decisions resolved at Phase 2 entry

| # | Decision | Resolution |
|---|---|---|
| D5 | Default-lane shape | **Dedicated + posture.** Composite (`--with-battery`, `Invoke-PrivEscEnum.ps1`) retained as a separate smoke lane, not the default. |
| D6 | OPSEC flag naming | **Hybrid — `--unsafe` master + individual flags.** `--unsafe` enables the full set at once; individuals (`--write`, `--harvest-fd`, `--imds-probe`) give granular opt-in. Either path must be explicit — no default-on. |
| D7 | Redaction | **Opt-in raw channel only.** Collectors emit redacted metadata by default (in-script, at source). Raw bytes never land in standard stdout. The `--harvest-fd` lane writes to a **separate secret-ref store** (opaque local reference; tool emits only `secret_ref` in findings). |
| D8 | v0.37.0 scope | **P0 + P1 as one cut.** 20 items across S1..S7, ~45-55 commits. |

Per the `--unsafe` design in D6: `--unsafe` ⇒ (`--write` ∧ `--harvest-fd` ∧ `--imds-probe` ∧ any future §9-adjacent flag). Collectors implementing new behavior MUST register with the master switch; the implementation lives in a single `unsafe_gate()` helper (one bash sourceable + one PowerShell module function) so adding a §9-adjacent behavior is a single-line register call.

Per the secret-ref store in D7: the schema is `secret_ref = "sha256:<hex>"` keyed to a local file written to `$ARANUM_SECRET_STORE/<ref>` (default `./aranum-secrets-<run_id>/`, mode 0700). Findings carry only `secret_ref`, `secret_kind` (`cpassword`, `laps`, `ssh-privkey`, `stored-cred`, ...), and redacted public metadata. No raw bytes leave the collector unless `--harvest-fd` is set. The store is **outside the standard output tree**; it never participates in `data.json` or the dashboard.

---

## 1. S1 — Execution-result envelope + `exit 0` kill (closes P0-C, P1-3)

**Goal.** Every script emits a terminal `RESULT` record. Every collector runs in an isolated wrapper. No more `exit 0` on collector failure.

**Acceptance criteria.**

- [ ] Shared contract documented in `docs/adr/ADR-005-13DEC2026-host-enum-result-envelope.md` (companion to Phase 4 ADR; this ADR is the schema-only subset S1 ships against).
- [ ] Every host-enum script (21 Linux + 18 Windows) ends with a `[RESULT] script=<id> status=<completed|skipped_not_applicable|skipped_dependency|error|timeout> findings=<N> duration_ms=<n>` line.
- [ ] `bulk-enum-linux.sh` lines 378–391 no longer force `exit 0`; per-script exit code is captured in a per-script `.rc` file alongside stdout/stderr.
- [ ] `bulk-enum-windows.py` equivalent: per-script wrapper captures exit code, stdout, stderr, duration, status.
- [ ] `report.py` parses the new `[RESULT]` record and attaches `execution_status` to each run's finding set; findings without a matching `[RESULT]` line raise a parser error (not silent empty).
- [ ] Unit tests: one per status × platform (10 tests).
- [ ] Regression: existing network v8 sweep pytest baseline (1016 tests) still passes.

**Files touched (estimate).**

- `aranumtoolkit/network/bulk-enum-linux.sh` (remove `exit 0`, add per-collector wrapper)
- `aranumtoolkit/network/bulk-enum-windows.py` (add per-collector wrapper)
- `aranumtoolkit/lib/result_envelope.sh` (new; shared bash `emit_result()` helper)
- `aranumtoolkit/lib/ResultEnvelope.psm1` (new; shared PowerShell `Write-Result` cmdlet)
- 21 Linux scripts under `standalones/linux/` (one-line `emit_result` call at exit)
- 18 Windows scripts under `standalones/windows/` (one-line `Write-Result` call at exit)
- `aranumtoolkit/network/report.py` (parse `[RESULT]`; attach to finding set)
- `tests/host_enum/test_result_envelope.py` (new)
- `CHANGELOG.md` — one line under `[Unreleased] / Added`

**Commits.** ~8:
1. `feat(repo)`: add `result_envelope.sh` + `ResultEnvelope.psm1` shared helpers
2. `enh(linux)`: thread `emit_result` through 21 Linux host-enum scripts
3. `enh(windows)`: thread `Write-Result` through 18 Windows host-enum scripts
4. `fix(network)`: `bulk-enum-linux.sh` per-collector wrapper + drop forced `exit 0`
5. `fix(network)`: `bulk-enum-windows.py` per-collector wrapper
6. `feat(network)`: `report.py` parses `[RESULT]` + attaches `execution_status`
7. `test(repo)`: result-envelope coverage (10 unit tests)
8. `docs(repo)`: ADR-005 skeleton + CHANGELOG entry

---

## 2. S2 — Default-lane OPSEC strip (closes P0-A, P0-B)

**Goal.** No default target writes. No raw secrets in standard output. Per D6+D7: `--unsafe` master + individual flags; raw secrets only via `--harvest-fd` to a separate secret-ref store.

**Acceptance criteria.**

- [ ] `unsafe_gate()` bash helper + `Test-UnsafeGate` PowerShell cmdlet shipped in `aranumtoolkit/lib/`.
- [ ] `--unsafe` enables `{--write, --harvest-fd, --imds-probe, ...}` atomically; individual flags work on their own; env vars (`ARANUM_UNSAFE=1`, `ARANUM_WRITE=1`, `ARANUM_HARVEST_FD=N`) mirror.
- [ ] Every script's write-probe or raw-secret output is behind `unsafe_gate()`; without the flag, the behavior is removed from the default path.
- [ ] Secret-ref store implemented: `$ARANUM_SECRET_STORE/<sha256>.bin`, mode 0700 dir, 0600 files; store path NEVER in standard output tree; findings carry only `secret_ref`, `secret_kind`, redacted metadata.
- [ ] 15 §9 violations from Codex §7 remediated (one acceptance check per violation, named).
- [ ] Unit tests: one per gate (positive: flag set → behavior runs; negative: flag unset → behavior skipped with clean `RESULT`).
- [ ] Regression: `linenum-fast.sh` + `thickclient-hunt.sh` + `juicy-files-hunt.sh` outputs redacted; fixture test asserts no raw secret pattern (test password `TESTPASS-DO-NOT-REUSE`) appears in captured stdout.

**Files touched.**

- `aranumtoolkit/lib/unsafe_gate.sh` (new)
- `aranumtoolkit/lib/UnsafeGate.psm1` (new)
- `aranumtoolkit/lib/secret_store.sh` (new; `secret_store_put` emits sha256 ref)
- `aranumtoolkit/lib/SecretStore.psm1` (new)
- Edited scripts (15):
  - Linux: `imds-check.sh`, `creds-hunt.sh`, `key-harvest.sh`, `juicy-files-hunt.sh`, `linenum-fast.sh`, `thickclient-hunt.sh`
  - Windows: `Get-UnquotedServices.ps1`, `Get-WritablePathDirs.ps1`, `Invoke-PrivEscEnum.ps1`, `Get-GPPCPassword.ps1`, `Get-LAPSPassword.ps1`, `Get-StoredCreds.ps1`, `Get-ThickClientEnum.ps1`

**Commits.** ~12:
1. `feat(repo)`: `unsafe_gate` + `UnsafeGate` shared helpers
2. `feat(repo)`: secret-ref store (`secret_store_put` + `SecretStore.psm1`)
3. `sec(linux)`: `imds-check.sh` — gate PUT behind `--imds-probe`; default lane = GET-less provider sniff
4. `sec(linux)`: `creds-hunt.sh` — redact in default; `--harvest-fd` writes to secret-ref store; fix scope/domain reset (P1-6)
5. `sec(linux)`: `key-harvest.sh` — BEGIN+END validation; redact in default; metadata-only
6. `sec(linux)`: `juicy-files-hunt.sh` — redact matching lines; print path/key/hash only
7. `sec(linux)`: `linenum-fast.sh` — redact history/config matches
8. `sec(linux)`: `thickclient-hunt.sh` — redact FileZilla/VPN/DB config matches
9. `sec(windows)`: `Get-UnquotedServices.ps1` — gate write-probe behind `--write`
10. `sec(windows)`: `Get-WritablePathDirs.ps1` — gate write-probe behind `--write`
11. `sec(windows)`: `Get-GPPCPassword.ps1` + `Get-LAPSPassword.ps1` — redact cpassword/LAPS value; secret-ref for `--harvest-fd` lane
12. `sec(windows)`: `Get-StoredCreds.ps1` + `Get-ThickClientEnum.ps1` + `Invoke-PrivEscEnum.ps1` — redact + gate write-probe

---

## 3. S3 — Windows effective-rights ACL rewrite (closes P0-D, M7)

**Goal.** Replace allow-only substring ACL checks with real effective-rights evaluation. Fix the named-pipe threat-model inversion (M7).

**Acceptance criteria.**

- [ ] Shared `Get-EffectiveRights` cmdlet in `aranumtoolkit/lib/EffectiveRights.psm1`: expands group SIDs, resolves deny-before-allow by ACE order × object scope, intersects with the caller's token.
- [ ] 6 Windows scripts rewritten to use it: `Get-ADCSMisconfig.ps1`, `Get-NamedPipes.ps1`, `Get-ScheduledTasks.ps1`, `Get-ServiceMisconfig.ps1`, `Get-UnquotedServices.ps1`, `Get-WritablePathDirs.ps1`.
- [ ] `Get-NamedPipes.ps1` threat model corrected: writable **server** pipe + unprivileged client with coercion = candidate; writable client-end alone = informational. No more "SYSTEM impersonation from writable client pipe" findings.
- [ ] `Get-ScheduledTasks.ps1` parses `Action.Execute` AND `Action.Arguments` (payload in args captured).
- [ ] `Get-ServiceMisconfig.ps1` decodes `SERVICE_CHANGE_CONFIG`, `WRITE_DAC`, `WRITE_OWNER` from DACL rights; applies deny ACEs.
- [ ] `Get-ADCSMisconfig.ps1` ESC1/2/4 check template `Published` flag + CA; ESC2 evaluates manager-approval + RA-signature gates; ESC4 verifies current-user reachability via effective rights.
- [ ] Unit tests on synthetic ACL fixtures (12 tests: 2 per script).

**Files touched.**

- `aranumtoolkit/lib/EffectiveRights.psm1` (new)
- 6 Windows scripts (see above)
- `tests/host_enum/test_windows_acl.py` (new; invokes PowerShell against fixture ACLs via pythonnet or subprocess)

**Commits.** ~7:
1. `feat(windows)`: `EffectiveRights.psm1` shared cmdlet
2. `fix(windows)`: `Get-NamedPipes.ps1` — threat model inversion + effective rights
3. `fix(windows)`: `Get-ScheduledTasks.ps1` — Arguments parse + effective rights
4. `fix(windows)`: `Get-ServiceMisconfig.ps1` — DACL right decoding + deny ordering
5. `fix(windows)`: `Get-UnquotedServices.ps1` + `Get-WritablePathDirs.ps1` — effective-rights ACL default
6. `fix(windows)`: `Get-ADCSMisconfig.ps1` — ESC1/2/4 prerequisites + effective rights
7. `test(windows)`: synthetic ACL fixture tests

---

## 4. S4 — Candidate vs confirmed semantics + severity cap (closes P0-E, P1-6, P1-7)

**Goal.** Version/presence/policy signals land as `verdict: candidate` with severity capped at `medium`. Only full-exploit-prerequisite findings are `confirmed`.

**Acceptance criteria.**

- [ ] `verdict` field added to finding schema: `confirmed | candidate | informational`. Default for version/policy/presence signals: `candidate`.
- [ ] Severity cap enforced at serialization: `confirmed critical/high/medium/low`, `candidate high/medium/low` (critical banned), `informational low/info`.
- [ ] `overlayfs-check.sh` requires (feature available + userns + distro build + patch state) for `confirmed`; otherwise `candidate` even on ABI match.
- [ ] `pwnkit-check.sh`, `looney-check.sh`: version match alone → `candidate`.
- [ ] `io-uring-check.sh`: surface detection → `candidate`.
- [ ] `Get-PrintNightmare.ps1`: policy-only → `candidate`; policy + build + update state → `confirmed` only after full set.
- [ ] `creds-hunt.sh` scope/domain reset bug fixed (P1-6) — structured fields survive to emission.
- [ ] `key-harvest.sh`: BEGIN+END validation (P1-7) — unterminated keys → `candidate`; `MAX_FILES` truncation surfaced as `skipped_dependency` not silent drop.
- [ ] Unit tests: verdict-matrix per script (one test per `confirmed`/`candidate` branch).

**Files touched.**

- `aranumtoolkit/network/report.py` (verdict field + severity cap)
- Scripts edited: `overlayfs-check.sh`, `pwnkit-check.sh`, `looney-check.sh`, `io-uring-check.sh`, `Get-PrintNightmare.ps1`, `creds-hunt.sh`, `key-harvest.sh`
- `tests/host_enum/test_verdict_candidate.py`

**Commits.** ~6:
1. `feat(repo)`: finding schema gains `verdict` + severity cap enforcement
2. `fix(linux)`: `overlayfs-check.sh` — require all prerequisites before `confirmed`
3. `fix(linux)`: `pwnkit-check.sh` + `looney-check.sh` + `io-uring-check.sh` — version → candidate
4. `fix(windows)`: `Get-PrintNightmare.ps1` — policy → candidate; full chain → confirmed
5. `fix(linux)`: `creds-hunt.sh` scope/domain reset + `key-harvest.sh` extractor
6. `test(repo)`: verdict-matrix tests

---

## 5. S5 — Run topology + entry point fix (closes P0-F, P0-G, P1-8)

**Goal.** Resolve dedicated-vs-composite ambiguity per D5 (dedicated + posture). Fix invalid `auto-enum.sh --with-posture` entry point. Correct overlap matrix.

**Acceptance criteria.**

- [ ] `local-enum.py` becomes the documented host-enum entry point for Phase 5.
- [ ] `auto-enum.sh` learns `--with-posture` and `--with-battery` flags (parser lines 159–194), forwarding to `local-enum.py`. Alternatively the dashboard text is corrected to point at `local-enum.py` directly — simpler, preferred.
- [ ] Default lane = dedicated scripts + posture; `--battery` is opt-in; `Invoke-PrivEscEnum.ps1` excluded from default lane.
- [ ] Overlap matrix in finding dedup contract covers Codex §5 all 12 overlaps; `host-posture.sh` overlap surface documented.
- [ ] `report-dashboard.py` line 5081 updated with the correct entry point.
- [ ] Unit tests: `local-enum.py` end-to-end against fixture image emits expected run shape.

**Files touched.**

- `aranumtoolkit/network/local-enum.py`
- `aranumtoolkit/network/auto-enum.sh` (parser or dashboard text, chosen at S5 open)
- `aranumtoolkit/network/report-dashboard.py` line 5081
- `aranumtoolkit/network/bulk-enum-linux.sh` (battery scripts opt-in only)
- `aranumtoolkit/network/bulk-enum-windows.py` (Invoke-PrivEscEnum opt-in only)
- `tests/host_enum/test_local_enum_entry.py`

**Commits.** ~4:
1. `fix(network)`: correct dashboard entry-point text (`local-enum.py` not `auto-enum.sh --with-posture`)
2. `enh(network)`: `local-enum.py` default lane = dedicated + posture; composite opt-in
3. `enh(network)`: `bulk-enum-linux.sh` + `bulk-enum-windows.py` default no-longer composite
4. `test(network)`: local-enum entry-point end-to-end

---

## 6. S6 — Dedup key + per-host-vs-grouped contract + ADR-005 (closes P0-H, P0-I, P1-9)

**Goal.** Canonical dedup key honors host identity. Per-host findings = persisted truth. Grouped findings = dashboard view. ADR-005 captures the full host-enum finding contract (closes Phase 4 ADR requirement).

**Acceptance criteria.**

- [ ] ADR-005 committed: `docs/adr/ADR-005-13DEC2026-host-enum-finding-contract.md`. Captures schema, dedup key, scope rules, oracle contract per script (Codex §8.4 table).
- [ ] ADR-005 peer-reviewed by Codex xhigh (Phase 4 gate) BEFORE S7 opens. Review committed as `docs/research/REVIEW-ADR-005-PEER-REVIEW-<date>-codex.md`.
- [ ] Dedup key implemented in `report.py`: `SHA256(scope_identity || class_id || entity_type || entity_key || evidence_fingerprint)`. Host identity in key for `scope=host`; stripped for `scope=domain`.
- [ ] Per-host finding is the stored truth; dashboard `H-6` grouped view derives affected-host set from canonical per-host findings via `(class_id, scope)` grouping.
- [ ] `report.py` dedup contract no longer strips host identity for host-scoped findings (fixes current bug noted in Codex §6 Wrong-5).
- [ ] Overlap matrix encoded as `(class_id, [producing_script_ids])` provenance table; findings carry `source_scripts: [...]` array.
- [ ] Unit tests on dedup key with synthetic multi-host multi-script collisions (6 tests).

**Files touched.**

- `docs/adr/ADR-005-13DEC2026-host-enum-finding-contract.md` (new)
- `aranumtoolkit/network/report.py` (dedup key; verdict-aware grouping)
- `aranumtoolkit/network/report-dashboard.py` (grouped view derives from canonical)
- `tests/host_enum/test_dedup_key.py` (new)

**Commits.** ~5:
1. `docs(repo)`: ADR-005 skeleton
2. `docs(repo)`: ADR-005 — Codex xhigh peer review landed (Phase 4 gate)
3. `feat(network)`: dedup key honors host identity; per-host persisted truth
4. `feat(network)`: grouped dashboard view derived from canonical per-host
5. `test(network)`: dedup key coverage

---

## 7. S7 — Dashboard: host-enum section + search fix + ERR denominator (closes P0-J, P1-1, P1-2)

**Goal.** Dashboard surfaces host-enum findings in a dedicated section (currently invisible on host pages because `linenum`/`winenum` lack a port row). `data.json` search carries real evidence, not empty. Posture % includes ERR/NA in the denominator or publishes separate counters.

**Acceptance criteria.**

- [ ] `report-dashboard.py` host renderer gains a `host-enum-findings` section at lines 1835–1899 (currently port-only). Section lists per-script `[RESULT]` status + findings.
- [ ] `data.json` search exports `line` (actual match text) not `text`; search returns populated results for host-enum findings.
- [ ] `report-dashboard.py` lines 4991–4999 posture denominator: include ERR/NA OR publish a parallel `completeness` counter alongside posture-%.
- [ ] `report-dashboard.py` line 5081 entry-point text corrected (duplicates S5 scope — single fix landed in S5; S7 only asserts the new section renders correctly).
- [ ] Playwright render test: v0.37.0 host-page shows host-enum-findings section, search returns real matches.
- [ ] Capability-coverage audit roster bumped to include host-enum section categories.

**Files touched.**

- `aranumtoolkit/network/report-dashboard.py` (host renderer + data.json export + posture denominator)
- `scripts/capability-coverage-audit.py` (roster update)
- `tests/host_enum/test_dashboard_render.py` (new; Playwright harness)
- `tests/host_enum/test_data_json_search.py` (new)

**Commits.** ~5:
1. `feat(network)`: dashboard host-enum section
2. `fix(network)`: `data.json` search exports `line` not `text`
3. `fix(network)`: posture-% includes ERR/NA or publishes `completeness`
4. `test(network)`: dashboard render + search coverage
5. `chore(repo)`: capability-coverage audit roster bump

---

## 8. Cross-cutting

**Phase 3 (research) items that gate specific sprints:**

- S3 — real effective-rights algorithm: cite Microsoft "Checking Access Permissions" + verify against existing `Get-Acl` behavior on fixture.
- S6 — dedup key collision analysis: canonical entity-key normalization rules per `entity_type`.
- S7 — Playwright test harness reuse from existing `tests/dashboard/`.

**Phase 6 regression:** every sprint ships its own unit tests; S7 adds Playwright. Full baseline (1016 + new tests) must pass before Phase 7.

**Phase 7 benefit proof:** seeded-bug catch-rate measurement. Plant 20 known bugs across a synthetic fixture (cpassword in SYSVOL, writable scheduled task, overlay ABI match + userns-disabled, etc.); measure catch-rate pre-cycle vs post-cycle.

**Phase 8 ship:** VERSION bump 0.36.31 → 0.37.0; CHANGELOG `[Unreleased]` → `[v0.37.0] — <date>`; release notes; capability-coverage audit green; annotated tag; push `origin main --follow-tags`.

---

## 9. Sprint sequencing + parallelism

S1 → S2 → (S3 || S4 || S5) → S6 → S7 → Phase 6 → Phase 7 → Phase 8.

- **S1 is the critical path** — S2..S7 depend on the `[RESULT]` envelope.
- **S3, S4, S5 parallelizable** — independent script sets.
- **S6 depends on S4** (verdict field) and **S5** (run topology).
- **S7 depends on S6** (dedup key feeds grouped view).

**Commit cadence:** per CLAUDE §3 — one logical change per commit, Conventional Commit format, `Refs: PLAN-007 S<n>` in every body.

**Estimated total commits:** ~47 across S1..S7, +5 regression/benefit/ship = **~52 commits** for v0.37.0.

---

## 10. Phase 2 exit (gate to Phase 3)

- [x] Owner decisions D5..D8 resolved.
- [x] S1..S7 scoped with acceptance criteria + files + commit granularity.
- [x] Phase 3 research needs identified.
- [ ] Phase 3 opens: prior-art research doc (closes task #149).
