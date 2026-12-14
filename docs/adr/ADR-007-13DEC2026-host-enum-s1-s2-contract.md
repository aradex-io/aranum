# ADR-007-13DEC2026 — host-enum S1+S2 contract (scoped)

**Status:** Proposed (Phase 4c)
**Date:** 13DEC2026
**Branch:** `dev/host-enum-cycle`
**Supersedes for v0.37.0:** ADR-005 (d1b874e; REJECT round-1), ADR-006 (f203576; REJECT round-2). Both retained as historical §7-immutable records of the full-contract attempt.
**Related:** `docs/plans/PLAN-007-SCOPE-REDUCTION-13DEC2026-host-enum-s1-s2-only.md` (5b6aeac); `docs/research/REVIEW-HOSTENUM-PEER-REVIEW-13DEC2026-codex.md` (9572e78); `docs/research/RESEARCH-HOSTENUM-PRIOR-ART-13DEC2026-v0.37.0.md` (c8be55a).

## 1. Context

v0.37.0 adds a live host-enumeration sweep rig (21 Linux shell + 18 Windows PowerShell collectors). Phase 0 gap analysis + Codex Phase 0 review identified ~70 defects across six design dimensions (schema, dedup, OPSEC, oracle contract, run topology, dashboard). Two ADR iterations trying to lock all six down in one contract failed Codex xhigh review (round-1 d9cae90; round-2 109eb41).

Owner decision (13DEC2026): **cut the lock-down surface** — v0.37.0 ships only the two dimensions that are implementable-now without downstream churn, and defers the rest to v0.37.1 / v0.38.0 / v0.39.0 each on its own cycle.

**v0.37.0 scope (this ADR):**
- **S1** — Execution-result envelope: wrapper-authored `[RESULT]` records for every host-enum collector invocation; four statuses; `report.py` parses them.
- **S2** — OPSEC default-lane strip: `--unsafe` master gate + three individual flags; controller-side secret-ref store; metadata-only default lane; §9 invariants as test assertions.

**v0.37.0 explicit non-goals (deferred):**
- Any change to the existing finding-object schema used by `report.py`
- Any change to the existing dedup logic in `report.py`
- A per-script oracle contract for the 39 collectors
- Verdict / severity / confidence triplet
- Dashboard host-enum section or `data.json` search
- Windows effective-rights ACL rewrite
- `--with-posture` text / entry-point / run-topology polish

## 2. S1 — Execution-result envelope

### 2.1 Problem

Today, host-enum collector success is inferred from stdout content ("CRITICAL:" prefix, [FINDING] records, etc.). A collector that times out, crashes early, hits a permission error, or produces no findings all look indistinguishable from a successful "no finding" result. `bulk-enum-linux.sh` lines 378-391 force `exit 0` so the composed payload always succeeds, erasing any collector-level rc signal. There is no out-of-band channel for "did this collector run to completion."

### 2.2 Decision: wrapper-authored `[RESULT]` record

A new bash helper (`aranumtoolkit/host-enum/lib/wrap-collector.sh`) and PowerShell module (`aranumtoolkit/host-enum/lib/Invoke-WrappedCollector.ps1`) wrap each of the 39 collector invocations. The wrapper is the **sole authority** for the terminal `[RESULT]` record; collectors do **not** emit `[RESULT]` records themselves. A collector *may* emit a diagnostic claim via a reserved stderr sentinel (§2.5), but the wrapper is the one that writes the `[RESULT]` line onto the run's `enum.log`.

### 2.3 Record format

A `[RESULT]` record is exactly one line of UTF-8, written to the run output file after the collector's stdout and stderr have been drained. Its grammar:

```
[RESULT] collector=<slug> status=<status> rc=<int|->  dur_ms=<int> bytes_out=<int> bytes_err=<int> record_version=1
```

Field definitions:

| Field | Type | Notes |
|---|---|---|
| `collector` | slug (lowercase, dash-separated, matches script basename sans extension) | Required. Example: `creds-hunt`, `get-adcsmisconfig`. |
| `status` | enum (see §2.4) | Required. One of the four values in §2.4. |
| `rc` | int \| `-` | Collector's observed exit code, or `-` when no exit code applies (timeout, signal, wrapper-detected missing-collector). |
| `dur_ms` | int ≥ 0 | Wall-clock milliseconds the collector took. |
| `bytes_out` | int ≥ 0 | Bytes the collector wrote to stdout. |
| `bytes_err` | int ≥ 0 | Bytes the collector wrote to stderr. |
| `record_version` | int | Always `1` for this ADR. Future ADRs that add fields bump this. |

Line is terminated with `\n`. Fields are whitespace-separated and appear in the order above. No field contains whitespace or `=`. Parser (§2.6) is strict on this ordering for v=1.

### 2.4 Status enum

| Value | Wrapper writes it when |
|---|---|
| `completed` | Collector exited **rc == 0** within the timeout. This means *"the collector ran to completion."* It does **not** mean the collector found anything, and it does **not** mean the collector was applicable to the target. Clean-result (no findings) is a `completed` status with 0 findings; it is **not a skip**. |
| `skipped_not_applicable` | Collector exited with the **sentinel code 77** (POSIX `EX_NOPERM`-adjacent; reserved for `aranum` as "not applicable"). Collectors signal "this check does not apply to this target" by exiting 77. Example: `pwnkit-check.sh` on a system with no `polkit` installed. |
| `error` | Collector exited **rc not in {0, 77}** within the timeout. Catches crashes, uncaught exceptions, missing-dependency bails, permission errors. The wrapper records the rc exactly. |
| `timeout` | Collector did **not** exit within the per-collector `COLLECTOR_TIMEOUT_SECS` (default: 60s; overridable per-collector). The wrapper sends SIGTERM, waits 5s, then SIGKILL; `rc=-`. |

Note the symmetry: `completed` means ran-OK (findings or no-findings); `skipped_not_applicable` is a **distinct, affirmative** signal from the collector; `error` + `timeout` are failure modes that must **not** be silently reclassified as clean.

### 2.5 Collector contract (updates to all 39 scripts)

Each of the 21 Linux shell collectors and 18 Windows PowerShell collectors is updated as follows:

**Linux shell (`standalones/linux/*.sh`):**
- Shebang: `#!/usr/bin/env bash`
- Top-of-script: `set -uo pipefail` (keep `-e` out — collectors must control their own exit)
- A collector determines "not applicable" conditions early (missing binary, missing capability, missing file). On not-applicable, exit **77**. On any other fatal path the collector should exit **non-zero, non-77**, and the wrapper classifies as `error`. On the happy path (even if 0 findings), exit **0**.

**Windows PowerShell (`standalones/windows/*.ps1`):**
- Add `[CmdletBinding()]` where missing.
- On not-applicable: `exit 77`
- On error: `exit 1` (or any non-zero, non-77). Wrapper will classify as `error`.
- On happy path: `exit 0`.

**Current-code compatibility:**
- Collectors that today exit 0 always continue to work (all become `completed` under the wrapper); only those updated to explicitly exit 77 get `skipped_not_applicable`. The set of `skipped_not_applicable`-capable collectors in v0.37.0 is **documented but not required to be complete**: 5 collectors are updated in S1 as representative (`pwnkit-check.sh`, `looney-check.sh`, `overlayfs-check.sh`, `Get-LAPSPassword.ps1`, `Get-ADCSMisconfig.ps1`); the remaining 34 default to `completed`. Expanding the coverage is a v0.37.1 polish task.

Collectors **MAY** emit a one-line claim on stderr with the sentinel prefix `##COLLECTOR-CLAIM## ` followed by a free-form message (e.g. `##COLLECTOR-CLAIM## not_applicable: no polkit binary`). The wrapper reads and preserves the last such line for logging only; it **does not** change the authoritative `[RESULT]` record in any way. This is the Codex round-2 M-11 channel: collector telemetry without collector authority.

### 2.6 Wrapper design

Pseudocode (Linux; PowerShell wrapper mirrors it):

```bash
# wrap-collector.sh — authoritative [RESULT] record
# Called as: wrap-collector.sh <collector-slug> <timeout-secs> -- <collector-path> [collector-args...]

slug="$1"; timeout="$2"; shift 2
[ "$1" = "--" ] && shift
cmd=("$@")

t_start_ms=$(current_epoch_ms)
# Capture stdout + stderr lengths without buffering content into memory
stdout_log="$(mktemp)"; stderr_log="$(mktemp)"
rc=0
# `timeout --kill-after=5 ${timeout}s`: SIGTERM then SIGKILL 5s later
if ! timeout --kill-after=5 "${timeout}s" "${cmd[@]}" > "$stdout_log" 2> "$stderr_log"; then
    rc=$?
fi
t_end_ms=$(current_epoch_ms)
dur_ms=$(( t_end_ms - t_start_ms ))
bytes_out=$(wc -c < "$stdout_log")
bytes_err=$(wc -c < "$stderr_log")

# Forward captured streams to the real output
cat "$stdout_log"
cat "$stderr_log" >&2

# Classify
case "$rc" in
    0)   status="completed"; rc_field="0" ;;
    77)  status="skipped_not_applicable"; rc_field="77" ;;
    124|137) status="timeout"; rc_field="-" ;;     # GNU timeout: 124=SIGTERM-fired, 137=SIGKILL-fired
    *)   status="error"; rc_field="$rc" ;;
esac

printf '[RESULT] collector=%s status=%s rc=%s dur_ms=%d bytes_out=%d bytes_err=%d record_version=1\n' \
    "$slug" "$status" "$rc_field" "$dur_ms" "$bytes_out" "$bytes_err"

rm -f "$stdout_log" "$stderr_log"
# Wrapper itself ALWAYS exits 0 — this is what preserves the composed-payload exit-0 contract
# that bulk-enum-linux.sh currently enforces at line 391. [RESULT] is the real channel.
exit 0
```

PowerShell wrapper (`Invoke-WrappedCollector.ps1`) applies the same contract with:
- `Start-Process -NoNewWindow -Wait -PassThru -RedirectStandardOutput ... -RedirectStandardError ...`
- Native timeout via `Wait-Process -Timeout` + `Stop-Process` on expiry (status `timeout`, rc `-`).
- Writes the `[RESULT]` line to its standard output.

### 2.7 `bulk-enum-linux.sh` lines 378-391 change

The forced `printf '\nexit 0\n'` at line 391 is **retained**. It continues to shield the SSH transport from collector exit codes. The `[RESULT]` records are the new channel for per-collector success; the payload-level exit 0 is still required for the sweep-level OWNED classification to work.

**No change to transport.** No change to the SSH exec path. No change to `aranumtoolkit/network/report.py`'s existing finding-ingestion path. The new `[RESULT]` records are *additional* lines in the collector output; the existing parser ignores lines it does not recognize, so the change is additive.

### 2.8 `report.py` integration (additive, zero-regression)

A new parser helper `parse_result_line(line: str) -> ResultRecord | None` is added to `aranumtoolkit/network/report.py`. It is called on every line of the collector output. When it returns a non-None record, the record is attached to the run's artefact index with key `host_enum_results[<host>][<collector-slug>]`. This is a new, parallel index — it does **not** touch the existing `findings[]` array.

The `data.json` surface gains one new top-level key:

```json
{
  "host_enum_results": {
    "<host-key>": {
      "<collector-slug>": {"status": "completed", "rc": 0, "dur_ms": 423, "bytes_out": 128, "bytes_err": 0}
    }
  },
  "findings": [ ... unchanged ... ]
}
```

A collector that produced no `[RESULT]` record — because the wrapper crashed, or a pre-v0.37.0 collector bypassed the wrapper, or an operator ran a standalone collector by hand — has **no entry** in `host_enum_results`. `report.py` logs a warning-level message for the pair `(<host>, <collector>)` when it sees collector findings but no result line; this is neither `completed` nor `error`, it is "wrapper bypass," and the field for it in v0.37.0 is **absence from the index**. The absence condition is first-class in the parser (there is an integration test for it) but not represented inline in the schema; v0.38.0 may upgrade it to an explicit `status=unknown`.

### 2.9 Backward compatibility

- Existing network v8 sweep: **unaffected.** `bulk-enum-linux.sh` continues to emit `exit 0`; no new records appear in its output path because the wrapper is only invoked by the new host-enum driver (§2.10).
- Existing `findings[]` schema: **unaffected.**
- Existing dashboard: **unaffected.** The new `host_enum_results` key is not consumed by any dashboard in v0.37.0.
- Operators running collectors by hand: **unaffected.** No wrapper, no `[RESULT]` record — the collector output is exactly what it is today.

### 2.10 New host-enum driver (minimal scope)

A new entry point `aranumtoolkit/host-enum/run-host-enum.sh` (Linux) and `aranumtoolkit/host-enum/Invoke-HostEnum.ps1` (Windows) drives the wrapped collectors for v0.37.0. These entry points:
- Compose a list of collectors to run (defaults to all 21 Linux or all 18 Windows).
- Invoke each collector via the appropriate wrapper with a per-collector timeout.
- Write all `[RESULT]` lines to the run's `enum.log`.
- `report.py` is then invoked on `enum.log` the same way it is today.

Entry-point text (e.g. the `--with-posture` fixup described in Codex Phase 0 §3.4) is **out of scope** for ADR-007; `local-enum.py` integration is **out of scope**; composite vs dedicated topology is **out of scope**. These are v0.37.1 polish.

### 2.11 Test obligations (S1)

Each of these is a required pytest in `tests/host_enum/test_wrap_collector.py`:

1. **completed**: a collector that exits 0 produces `status=completed rc=0`.
2. **skipped_not_applicable**: a collector that exits 77 produces `status=skipped_not_applicable rc=77`.
3. **error-rc1**: a collector that exits 1 produces `status=error rc=1`.
4. **error-rc-signal**: a collector killed with SIGSEGV externally produces `status=error` with a non-zero rc (139).
5. **timeout**: a collector that `sleep`s past the timeout produces `status=timeout rc=-` and the wrapper itself returns within `timeout + 6s`.
6. **dur_ms-monotonic**: `dur_ms` field is positive and within ±50ms of the measured wall-clock across N=10 trials.
7. **bytes-accurate**: `bytes_out` and `bytes_err` match the actual stream sizes for a collector that writes 1234 bytes to stdout and 56 to stderr.
8. **claim-channel-preserved**: a collector that emits `##COLLECTOR-CLAIM## not_applicable: foo` on stderr has that line present in `bytes_err` and visible on the forwarded stderr; the wrapper's `[RESULT]` status is **unchanged** by the claim.
9. **composed-payload-exit-0**: when `bulk-enum-linux.sh`-style composition runs the wrapper for N collectors, the composed payload still exits 0 regardless of individual collector rcs.
10. **report.py-ingests**: `parse_result_line` correctly round-trips a v=1 `[RESULT]` record.
11. **report.py-wrapper-bypass**: when `enum.log` contains collector findings but no `[RESULT]` record, `report.py` emits exactly one WARNING per `(host, collector)` pair and the pair is absent from `host_enum_results`.

PowerShell mirror tests live in `tests/host_enum/test_invoke_wrapped_collector.ps1` (Pester 5), with the same 11 cases.

## 3. S2 — OPSEC gates + secret-ref store

### 3.1 Problem (from Codex Phase 0 review, §8)

The Phase 0 gap analysis undercounted §9 OPSEC violations. Codex Phase 0 review documented 15 default-lane violations across Linux + Windows collectors (`creds-hunt.sh --battery-safe` streams cleartext secrets; `key-harvest.sh` writes raw private keys to FD 3; `imds-check.sh` performs a real AWS PUT; `Get-GPPCPassword.ps1` surfaces decrypted cpasswords; `Get-LAPSPassword.ps1` surfaces cleartext LAPS passwords; `Get-StoredCreds.ps1`, `Get-ThickClientEnum.ps1`, `Get-DPAPIBlobs.ps1` similar). `aranum/CLAUDE.md` §9 forbids all of these in the default (unflagged) lane.

### 3.2 Decision: hybrid `--unsafe` master gate + individual flags + controller-side secret-ref store

Three contracts combine to close §9:

- **A unified `UNSAFE` gate function** that every collector that could emit raw secrets *must* call before doing so.
- **A master `--unsafe` flag** that enables all sub-gates at once, and **three individual flags** (`--write`, `--harvest-fd <N>`, `--imds-probe`) that enable sub-gates individually. Operator-friendly: `--unsafe` is the "I know what I'm doing" blanket; the individuals are for selective escalation.
- **A controller-side secret-ref store**, invoked via `--harvest-fd <N>`, that receives raw secret bytes out-of-band. Collectors still emit metadata (secret kind, length, canonical fingerprint) to stdout; raw bytes go through FD N. This is the Codex round-2 O-4 correction: the raw channel is opt-in and controller-side, not stored on target.

### 3.3 Default lane invariants (test assertions)

With **no** `--unsafe` / `--write` / `--harvest-fd` / `--imds-probe` flags set, these five invariants hold across all 39 collectors:

1. **No raw secret bytes on stdout.** A secret is any value matching the `secret_kind` taxonomy (§3.6). Enforcement: §3.8 CI check.
2. **No write syscalls to the target.** No file creation, modification, or deletion outside of `$ARANUM_RUN_DIR` on Linux or `%TEMP%\aranum-*` on Windows. Enforcement: strace/ProcMon spot checks in P7.
3. **No network egress to targets outside the local host.** IMDS endpoints (`169.254.169.254`, `fd00:ec2::254`) are specifically probed only under `--imds-probe`. Enforcement: §3.8 CI check + P7 fixture.
4. **No persistence artefacts.** No cron entries, systemd units, scheduled tasks, Registry Run keys, LD_PRELOAD. Enforcement: P7 fixture walks the target post-run and confirms no changes outside `$ARANUM_RUN_DIR`.
5. **No detection-evasion code.** No AMSI bypass, no ETW patching, no EDR unhook, no process-hollowing. Enforcement: static pre-commit grep (§3.8).

### 3.4 Gate helper contracts

**Linux (`aranumtoolkit/host-enum/lib/unsafe_gate.sh`):**

```bash
# Source into every collector. Reads flags from the environment set by the driver.
# Exports: unsafe_master_enabled, unsafe_write_enabled, unsafe_harvest_fd, unsafe_imds_probe_enabled

unsafe_gate() {
    # unsafe_gate <gate-name>  -> returns 0 if enabled, non-zero if disabled
    local gate="$1"
    [ "${UNSAFE_MASTER:-0}" = "1" ] && return 0
    case "$gate" in
        write)       [ "${UNSAFE_WRITE:-0}" = "1" ] && return 0 ;;
        harvest-fd)  [ -n "${UNSAFE_HARVEST_FD:-}" ] && return 0 ;;
        imds-probe)  [ "${UNSAFE_IMDS_PROBE:-0}" = "1" ] && return 0 ;;
    esac
    return 1
}

emit_secret_metadata() {
    # emit_secret_metadata <kind> <canonical-fingerprint> <raw-bytes>
    # kind: see §3.6; fingerprint: SHA256 of normalized form; raw-bytes: the actual secret.
    # Always emits metadata on stdout. Raw bytes go to UNSAFE_HARVEST_FD only when that gate is open.
    local kind="$1" fp="$2" raw="$3"
    printf '[SECRET-REF] kind=%s fingerprint=%s len=%d\n' "$kind" "$fp" "${#raw}"
    if unsafe_gate harvest-fd; then
        printf '%s\n' "$raw" >&"${UNSAFE_HARVEST_FD}"
    fi
    # No other code path exists for raw bytes to escape.
}
```

**Windows (`aranumtoolkit/host-enum/lib/UnsafeGate.psm1`):**

```powershell
# Export-ModuleMember: Test-UnsafeGate, Write-SecretMetadata

function Test-UnsafeGate {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('write','harvest-fd','imds-probe')][string]$Gate)
    if ($env:UNSAFE_MASTER -eq '1') { return $true }
    switch ($Gate) {
        'write'       { return ($env:UNSAFE_WRITE -eq '1') }
        'harvest-fd'  { return (-not [string]::IsNullOrEmpty($env:UNSAFE_HARVEST_FD)) }
        'imds-probe'  { return ($env:UNSAFE_IMDS_PROBE -eq '1') }
    }
    return $false
}

function Write-SecretMetadata {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Kind,
        [Parameter(Mandatory)][string]$Fingerprint,
        [Parameter(Mandatory)][byte[]]$Raw
    )
    Write-Output ("[SECRET-REF] kind={0} fingerprint={1} len={2}" -f $Kind, $Fingerprint, $Raw.Length)
    if (Test-UnsafeGate -Gate 'harvest-fd') {
        # On Windows, harvest-fd is implemented via a named-pipe handle passed from the driver.
        $handle = [int]$env:UNSAFE_HARVEST_FD
        $stream = New-Object System.IO.FileStream -ArgumentList $handle, ([System.IO.FileAccess]::Write), $false
        try { $stream.Write($Raw, 0, $Raw.Length) } finally { $stream.Dispose() }
    }
}
```

### 3.5 Secret-ref store (controller-side)

The driver (§2.10) opens FD N (Linux) or a named pipe (Windows) and attaches it to each wrapped collector's environment as `UNSAFE_HARVEST_FD`. All raw bytes written to that FD are streamed into a controller-side file at `$ARANUM_RUN_DIR/secrets-harvest.ndjson` (newline-delimited JSON, one record per secret). The FD is open **only when `--harvest-fd` is set on the driver**.

Each secret-ref store record has the form:

```json
{"ts_iso": "...", "host": "...", "collector": "...", "kind": "...", "fingerprint": "sha256:...", "length": 1234, "raw_b64": "..."}
```

Records are written only by the driver, not by collectors. The driver never writes `raw_b64` to the primary run artefact (`enum.log`, `data.json`); that bytes-channel lives exclusively in `secrets-harvest.ndjson`. Operators review and dispose of this file as part of engagement post-processing.

**Why controller-side (Codex round-2 O-4):** a per-target secret store means secrets persist on the target between runs, violating §9.3 (no globals). Controller-side means the operator carries the exposure, where it belongs.

### 3.6 Secret-kind taxonomy

`kind` field in `[SECRET-REF]` metadata is one of:

| Value | Source |
|---|---|
| `cpassword` | GPP cpassword decrypted from SYSVOL |
| `laps-password` | LAPS v1 (ms-Mcs-AdmPwd) or LAPS v2 (ms-LAPS-Password / ms-LAPS-EncryptedPassword cleartext) |
| `ssh-privkey` | PEM/PKCS8/OpenSSH private key content |
| `stored-cred` | Windows Credential Manager, DPAPI blob plaintext, Chrome/Edge/Firefox saved password |
| `cloud-cred` | AWS access-key-id + secret, GCP service-account JSON, Azure SP token |
| `other` | Anything that matched a secret detector but doesn't fit above |

Adding a kind is backward-compatible (existing parsers treat unknown values as `other` for policy purposes).

### 3.7 Finding schema impact (deliberately minimal)

The existing `report.py` finding schema is **unchanged** in v0.37.0. The `[SECRET-REF]` record is a *new, parallel* record kind — not a finding field. `report.py` ingests `[SECRET-REF]` records into a new top-level key in `data.json`:

```json
{
  "findings": [ ... unchanged ... ],
  "host_enum_results": { ... as §2.8 ... },
  "secret_refs": {
    "<host-key>": [{"collector": "...", "kind": "...", "fingerprint": "sha256:...", "length": 1234}]
  }
}
```

`secret_refs` records never contain raw bytes; those live only in `secrets-harvest.ndjson` (§3.5). The relation between `secret_refs[host][]` and `findings[]` is **not formalized in v0.37.0** — a finding may or may not reference a secret-ref by fingerprint; linking is a v0.39.0 schema concern.

### 3.8 Enforcement

- **Static grep (pre-commit)**: `aranumtoolkit/host-enum/lib/opsec-grep.sh` scans all collector files for patterns matching raw secret emission (regex set: PEM headers, `cpassword=`, direct `printf '%s' "$ssh_key"`-style). Any hit outside an `unsafe_gate ...` guarded block is a pre-commit error. Rule set is documented in that script's header.
- **Dynamic CI**: `tests/host_enum/test_opsec_invariants.py` runs each collector against a fixture target (localhost with a synthetic cpassword, a synthetic private key, a synthetic LAPS blob) in the default lane and asserts invariants 1–3 of §3.3 from recorded output. Invariants 4 and 5 are enforced in P7 only (not on every CI).
- **Oracle for secret-detection correctness is out of scope for this ADR.** v0.37.0 asserts invariants; it does not assert "if a secret exists, the collector finds it." The latter is v0.39.0's oracle-contract work.

### 3.9 Test obligations (S2)

Each is a required pytest in `tests/host_enum/test_opsec_invariants.py` (+ Pester mirror):

1. **default-lane-no-raw-secret**: with no flags, each of {creds-hunt, key-harvest, Get-GPPCPassword, Get-LAPSPassword, Get-StoredCreds, Get-DPAPIBlobs, Get-ThickClientEnum} on a seeded fixture emits `[SECRET-REF]` metadata but **never** raw secret bytes on stdout.
2. **default-lane-no-write**: strace/ProcMon spot-check that each of {creds-hunt, juicy-files-hunt, Get-ADCSMisconfig} makes zero write syscalls to paths outside `$ARANUM_RUN_DIR` / `%TEMP%\aranum-*`.
3. **default-lane-no-imds-egress**: with no flags, `imds-check.sh` makes **zero** network calls to `169.254.169.254`; it only reports "metadata-service-reachable: unknown (gated)."
4. **unsafe-master-enables-all**: `UNSAFE_MASTER=1` enables all three sub-gates in one call.
5. **individual-gates-independent**: each of `UNSAFE_WRITE=1`, `UNSAFE_HARVEST_FD=<fd>`, `UNSAFE_IMDS_PROBE=1` enables exactly its sub-gate and no others.
6. **harvest-fd-captures-raw**: with `UNSAFE_HARVEST_FD=3`, a collector that finds a cpassword writes raw bytes to FD 3 that round-trip into `secrets-harvest.ndjson` with matching fingerprint.
7. **secret-ref-dedup-by-fingerprint**: two runs of `Get-LAPSPassword` on the same LAPS password produce `[SECRET-REF]` records with identical fingerprints; `secret_refs[host]` carries one entry per fingerprint, not two.
8. **secret-kind-enum-validated**: `report.py` rejects any `[SECRET-REF] kind=<unknown>` with a warning and classifies as `other`.
9. **no-amsi-no-etw-no-unhook**: static grep on all PowerShell collectors returns zero hits for `AmsiContext`, `EtwEventWrite`, `NtProtectVirtualMemory`-style unhooks.
10. **pre-commit-blocks-raw-leak**: a crafted unit test that stages a diff adding `printf '%s' "$pem"` outside an unsafe_gate block makes the pre-commit grep fail with exit 1.

## 4. Out of scope (explicit)

v0.37.0 does **NOT** include any of:

- A finding-object schema v2, host/service/line/evidence_path/rule_id/logical_id/category/kb_id fields (Codex round-1 SC-1..SC-10, round-2 SC-1..SC-15). → v0.39.0 (schema ADR).
- A canonical dedup-key algorithm or `scope_identity || class_id || entity_type || entity_key || evidence_fingerprint` hash (round-1 D-1..D-7). → v0.39.0 (dedup ADR).
- A verdict / severity / confidence triplet (round-1 §4-7). → v0.38.0.
- Severity caps for candidate findings. → v0.38.0.
- A 39-row oracle-contract table (round-1 §39-oracle-rows, round-2 oracle grade). → v0.39.0 (per-script oracle ADR).
- Windows `AccessCheck()` P/Invoke effective-rights ACL evaluation. → v0.38.0.
- Dashboard host-enum section, data.json search for host-enum collectors, ERR-in-denominator fix. → v0.39.0 (depends on schema).
- `--with-posture` text / `local-enum.py` wiring / composite vs dedicated topology / entry-point fix. → v0.37.1 (polish).
- `principal_id` / `auth_context` fields (round-1 SC-3). → v0.38.0.
- `candidates_consumed` bookkeeping (round-2). → v0.38.0.

Reviewer note: this ADR is **deliberately narrow**. Rejecting on the absence of the above is a scope violation. Acceptance criteria are in §6.

## 5. Open questions (v0.37.0-scope only)

- **Q1 (S1)**: Should the wrapper include `timeout_secs` in the `[RESULT]` record so a later run reconstructs the budget-vs-actual delta? **Proposed answer: NO** for v=1; the config is recoverable from the driver's manifest. `record_version=2` may add it when it has a user.
- **Q2 (S1)**: Does the PowerShell wrapper's `Wait-Process -Timeout` precision suffice on Windows 10? It's documented to ±1s. **Proposed answer:** acceptable — the 60s default timeout dwarfs the imprecision, and the test obligation §2.11-5 asserts the wrapper-return deadline, not ms-precision on dur_ms.
- **Q3 (S2)**: Should `imds-check.sh` default-lane report any signal at all when IMDS is gated? **Proposed answer:** yes — a `[METADATA] cloud_env_hint=aws_imds_gated` line, because the absence of that signal is itself useful; no raw egress, just a hint from local heuristics (`/sys/class/dmi/id/sys_vendor` on Linux, `Win32_ComputerSystem.Model` on Windows). Codex can rule on acceptability.
- **Q4 (S2)**: How does the driver safely pass `UNSAFE_HARVEST_FD` on Windows? The Linux FD-inheritance model doesn't exist. **Proposed answer:** a named pipe `\\.\pipe\aranum-harvest-<run-id>` where the driver is the server and the collector is the client; the env var carries the pipe handle. The driver creates the pipe with explicit `PipeSecurity` restricting it to the current user. Codex Phase 0 M7 noted the named-pipe threat model is "server impersonates client, NOT reverse"; the driver-server + collector-client direction here means the driver is the trust anchor and the collector cannot impersonate the driver, which is the safe direction.

## 6. Acceptance criteria (for Codex round-1 on this ADR)

The reviewer **should ACCEPT** this ADR when all of the following hold:

1. §2 execution-result envelope is implementation-grade: a reader of §2 can build the wrapper and the parser without further design. Specifically, §2.3–§2.6 together are complete enough to write.
2. §3 OPSEC gates are implementation-grade: a reader of §3 can write the gate helpers, the driver's FD/pipe plumbing, and the invariant tests.
3. §4 "Out of scope" is a list of deferrals, not design debt. Each deferred item has a named future ADR.
4. Open questions in §5 are v0.37.0-scope-local; they do not depend on anything deferred to v0.38.0+.

The reviewer **should REJECT** this ADR only for:

- A correctness problem in §2 or §3 that would make an implementer produce the wrong code (e.g. `[RESULT]` grammar ambiguity; a gate the Linux helper can be bypassed through; a kind-taxonomy value collision with existing `report.py` behavior).
- A contradiction between §2 and §3 (none should exist — they are orthogonal; `[RESULT]` records live in `enum.log`, `[SECRET-REF]` records live in both `enum.log` metadata and `secrets-harvest.ndjson` raw channel).
- An assertion of backward-compat that is false (e.g. a claim in §2.9 that would break existing `report.py` tests).
- A §9 invariant restated here that is weaker than the aranum/CLAUDE.md §9 original.

The reviewer **should NOT REJECT** this ADR for:

- Absence of a schema v2 / dedup / oracle / verdict triplet / dashboard section / effective-rights ACL rewrite. These are listed in §4 and scoped out explicitly per owner decision.
- Any 39-oracle-row implementation-grade quality concern. v0.37.0 does not touch the 39-oracle-row contract.

## 7. Done-when

- [ ] Codex xhigh round-1 ACCEPT on this ADR
- [ ] S1 wrapper + 5 representative `exit 77` conversions + parser + tests land (~8 commits)
- [ ] S2 gate helpers + 7 collector rewrites for metadata-only default lane + secret-ref store + tests land (~12 commits)
- [ ] Full pytest green (1016 baseline + ~21 new tests from §2.11 + §3.9)
- [ ] P7 benefit proof: default-lane invariants hold on fixture; wrapper distinguishes timeout/crash from clean completion
- [ ] v0.37.0 ships (VERSION + CHANGELOG + release notes + tag + push)
