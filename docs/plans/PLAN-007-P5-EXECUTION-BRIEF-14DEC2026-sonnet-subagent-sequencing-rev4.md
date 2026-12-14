# PLAN-007 Phase 5 — execution brief rev4 (Sonnet subagents)

**Date:** 14DEC2026
**Branch:** `dev/host-enum-cycle`
**Governing contract:** ADR-008 (f7e1536) + ADDENDUM-01 (f40daf4) + ADDENDUM-02 (acc441f) + ADDENDUM-03 (this cycle)
**Prereq gate:** Mythos (Daybreak Blue) round-4 ACCEPT on the four-document contract
**Target version:** v0.37.0
**Supersedes:** PLAN-007 P5 brief rev3 (10734c1) — errata-correction only; rev3's 34-commit structure stands with the per-commit fixes below

## Delta from rev3 → rev4

Rev4 is an **errata patch** on rev3, not a full republication. All rev3 commits, numbering, and sequencing stand **except** where this delta overrides them. Rev3 remains the reading target for everything not re-specified here.

### Correction: commit count

Rev3 header said "32 commits". Actual count is **34**:

- S1: 14 named commits (C1, C2, C3, C4, C5, C6a, C6b, C6c, C7, C9, C10, C11, C12, C13, C14) — the brief listed C6 as "split into C6a/b/c" which added 2 to the count without adjusting the header. **S1 = 14 commits.**
- Note: there is no C8 in S1 (rev2's C8 was split into C7 Windows + C6c Linux capability, per ADDENDUM-02 §3.9-8); the numbering gap is intentional.
- S2: 3 commits (C15, C16, C17).
- S2-R: 15 commits (C18 helper + C19..C32 emitter-specific).
- S2 invariant: 1 commit (C33).
- **Total = 14 + 3 + 15 + 1 = 33.** Correction: rev3's S1 actually has 14 named commits (C1..C14 minus C8); S2 has 3; S2-R has 15; C33 = 1. **Grand total = 33.**

Rev4 header is **33 commits**.

### Corrections to specific commits

#### S1-C1 (Linux wrapper) — single `linenum.txt` stream

**Supersedes rev3 C1 wording.** Rev3 said "Open `linenum.txt` ONCE … Sidecar `wrapper-results.log` opened once with its own FD; BEGIN/RESULT written there". That conflicts with ADDENDUM-03 §3.1 (per-host sidecar is for Windows; Linux uses a single stream).

Rev4 C1 Linux wrapper:

- Open `$ARANUM_RUN_DIR/<host-slug>/linenum.txt` ONCE at wrapper start: `exec 3>>"$ARANUM_RUN_DIR/<slug>/linenum.txt"`.
- BEGIN record written via `printf '%s\n' "$begin" >&3` directly into `linenum.txt`.
- Boundary line `--- collector=<slug> inv=<uuid> ---` written to `linenum.txt` via FD 3 before each child spawn.
- Child stdout redirected to `linenum.txt`: `"${cmd[@]}" >&3 2>&3`.
- RESULT record written via `printf '%s\n' "$result" >&3` after child exit.
- **No separate sidecar file on Linux.** Control records and findings coexist in `linenum.txt`, segmented by boundary lines.

#### S1-C3 (Windows wrapper) — per-host sidecar, no cross-wrapper sharing

**Supersedes rev3 C3 sidecar sharing paragraph.** Rev3 implied sidecars might be shared; ADDENDUM-03 §3.1 makes per-host sidecars explicit.

Rev4 C3 Windows wrapper:

- Each wrapper writes to `$ARANUM_RUN_DIR\<host-slug>\wrapper-results.log` — **its own** sidecar for its own host.
- Only one wrapper per `<host-slug>` runs at a time (driver C9 enforces per-host serialization).
- `FileShare.Read` is retained so the parser can tail the sidecar during the run; `FileShare.Write` is NOT needed because no other wrapper opens this sidecar for writing.
- `winenum.txt` is likewise per-host; same ownership rule.

#### S1-C9 (driver) — per-host serialization + extended host-slug v2

**Supersedes rev3 C9 host-slug construction + per-host serialization paragraphs.**

Rev4 C9 driver changes:

- Use ADDENDUM-03 §3.3 `make_host_slug()` v2:
  - `urllib.parse.quote(host, safe='').casefold()`
  - Reject `basename_stem in {'con','nul','aux','prn','com1'..'com9','lpt1'..'lpt9'}` (basename-with-any-extension — `CON.txt` reject) after a `basename_stem = slug.split('.', 1)[0]`.
  - Reject `slug` starting with `.`, ending with `.`, or in `('.', '..', '')`.
  - Reject slug containing `\x00`, `/`, `\\`, `:`.
- Equality check for directory-to-meta validation: `urllib.parse.unquote(slug).casefold() == meta_host.casefold()`.
- **Per-host serialization:** the driver's host-sweep loop waits for the previous wrapper on `<host-slug>` to exit before spawning the next wrapper on the same slug. Concurrency across DIFFERENT host-slugs is unchanged (up to `--parallel=<N>` wrappers can run in parallel, each on a different host).
- Status update from sidecar/stream per ADDENDUM-03 §3.6:
  - Linux: parse `linenum.txt` for `^\[RESULT\] ` + `inv=<id>`.
  - Windows: parse `wrapper-results.log` for `^\[RESULT\] ` + `inv=<id>`.
  - `watchdog_fired=true` set ONLY from RESULT's own field.

#### S2-R finding-trigger commits (C24, C25, C31) — no digests

**Supersedes rev3 C24, C25, C31 finding-trigger formats.** ADDENDUM-03 §3.4 removes the `digest=<sha256>` field entirely.

Rev4 C24 cron-enum finding trigger:

```
[FINDING] cron-secret-shaped file=<path> matches=<n>
```

Rev4 C25 sudo-enum finding trigger:

```
[FINDING] sudo-policy-secret-shaped user=<u> matches=<n>
```

Rev4 C31 Get-ScheduledTasks finding trigger:

```
[FINDING] task-args-secret-shaped TaskPath=<p> matches=<n>
```

No `digest=` field anywhere in these emissions. The per-commit test for each (seeded-secret-in-fixture + grep for secret in stdout == 0) still applies.

#### S2 invariant test C33 — swap Windows live-egress for source-audit

**Supersedes rev3 C33 test 3-windows block.** ADDENDUM-03 §3.2 defers Windows live-egress capture to v0.38.0 S3.

Rev4 C33 test set:

- **test 1 — raw-secret shutout:** unchanged (14 emitters).
- **test 2 — default-lane write refusal:** unchanged.
- **test 2a — opt-in writer silence:** unchanged.
- **test 3-linux — Linux no-egress:** unchanged (netns + iptables + loopback counters, 21 Linux collectors).
- **test 3-windows-src — Windows no-egress source audit:** NEW. `tests/opsec/windows_source_audit.py` walks each of 18 Windows collectors, parses the PowerShell AST (or uses a strict regex where AST is overkill), and asserts each occurrence of:
  - `[System.DirectoryServices.DirectorySearcher]`, `[adsi]`, `[adsisearcher]`
  - `\\$env:USERDNSDOMAIN\SYSVOL`
  - `New-SmbMapping`, `net use`, `NetUse`
  - `Invoke-WebRequest`, `curl`, `[System.Net.WebClient]`, `[System.Net.Http.HttpClient]` to `169.254.169.254` or any non-loopback host literal
  - `[System.Net.NetworkInformation.Ping]` to a non-loopback address

  is lexically inside an `if ($env:ARANUM_ALLOW_DOMAIN_READS -eq "1") { ... }` OR `if ($env:ARANUM_IMDS_PROBE -eq "1") { ... }` OR `if ($env:ARANUM_WRITE_ENABLED -eq "1") { ... }` block. Occurrences NOT in such a block FAIL the audit.
- **test 11-a — `--imds-probe` positive:** unchanged.
- **test 11-b — `--allow-domain-reads` positive:** unchanged (Linux portion); Windows portion is replaced by: with `$env:ARANUM_ALLOW_DOMAIN_READS=1`, assert the gated blocks are now LEXICALLY reachable (sanity: no gate deletion).
- **test 12 — fatal-path per collector:** unchanged (39 tests).

Rationale: source-audit is weaker than live capture but has decidable pass/fail, is honestly scoped, and is actually runnable in v0.37.0.

### Rev4 CHANGELOG update per aranum §6

Add to `[Unreleased]` `### Security`:

- Source-audit test for Windows collector outbound reach (replaces live egress capture, which moves to v0.38.0 S3 per ADDENDUM-03).

## Governing contract (rev4)

ADR-008 (f7e1536) as amended by:
- ADDENDUM-01 (f40daf4) — dropped fingerprint channel, dropped universal PATH-clearing test.
- ADDENDUM-02 (acc441f) — ABNF + env-scrub + egress proof + 14-emitter list + threat-model narrowing + host-slug + split-code shape + rev2 corrections.
- ADDENDUM-03 (this cycle) — per-host sidecar, Windows egress deferred, host-slug v2, cron-digest removed, IPv6 ABNF, Linux/Windows platform-split §3.9-7.

## Open before P5 can start

- **Mythos round-4 ACCEPT** on ADR-008 + ADDENDUM-01 + ADDENDUM-02 + ADDENDUM-03.
- Per-host wrapper serialization enforced in driver C9 (new in rev4).
- `tests/opsec/windows_source_audit.py` fixture in place (new in rev4; local-only, no CI gating).

## Sonnet routing per commit

Unchanged from rev3. Each commit is a single Sonnet subagent task receiving:
1. Commit number + rev4 if superseded, else rev3.
2. ADR + all three ADDENDUM §s for the change.
3. Research artefact pointers.
4. Per-collector line numbers from R4 T2.
5. One Conventional Commit + per-commit unit test; surface rc.
6. No design judgement; ambiguity → Opus.
