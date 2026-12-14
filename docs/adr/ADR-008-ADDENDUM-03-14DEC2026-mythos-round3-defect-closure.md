# ADR-008 ADDENDUM-03 — Mythos round-3 defect closure

**Date:** 14DEC2026
**Status:** Normative amendment to ADR-008 + ADDENDUM-01 + ADDENDUM-02 for v0.37.0 host-enum
**Supersedes:** ADDENDUM-02 §3.2 (Windows concurrency claim), §3.4 (Windows egress mechanism), §3.5 (cron digest), §3.7 (host-slug regex), §3.9-7 (manifest-status source), §3.1 (host grammar)
**§7-immutable:** once published, this file is not amended; corrections land in ADDENDUM-04

---

## 1. Context

Mythos round-3 (REJECT, 14DEC2026) found 2 CLOSED + 2 NARROWED-CLOSED + 7 PARTIALLY CLOSED defects, 4 contract contradictions, and 1 new §9.1-adjacent concern (unsalted cron digest = derived-secret metadata channel of the kind ADDENDUM-01 §2.1 removed). Each remaining defect is now a specific technical fix or a targeted scope reduction, not a fundamental design hole. This addendum closes them.

## 2. Scope

**One new scope reduction in this addendum:**

- **Windows egress proof deferred to v0.38.0 S3** (closes M-09's infeasible-mechanism residue). v0.37.0 ships **Linux egress proof only**. Windows collectors' egress is governed by the same `ARANUM_ALLOW_DOMAIN_READS` + `ARANUM_IMDS_PROBE` gates as Linux (per ADDENDUM-02 §3.3), but we do NOT claim a verified-no-egress property for Windows in v0.37.0.

**No other scope reductions.** All v0.37.0 reductions from ADDENDUM-01 + ADDENDUM-02 stand.

## 3. Design corrections

### 3.1 (M-05 FileShare.Read concurrency contract) Per-host sidecar — one wrapper writes one sidecar

**Supersedes ADDENDUM-02 §3.2 concurrency paragraph.** The `FileShare.Read` open mode denies additional `Write` openers, which contradicts the stated "concurrent wrappers serializing writes are safe" claim. Simplest correct fix: **no wrappers share a sidecar**.

Normative:

- Each wrapper writes to **its own** `wrapper-results.log` under its own per-host slug directory:

  ```
  $ARANUM_RUN_DIR/<host-slug>/wrapper-results.log
  ```

  (Already the path specified in ADDENDUM-02 §3.2; the correction is semantic — each wrapper owns its sidecar in full.)
- Only ONE wrapper runs per `<host-slug>` at a time. The driver (ADDENDUM-02 §3.9-6 / rev4 brief C9) enforces this by serializing per-host wrapper launches.
- `FileShare.Read` is retained so the parser (post-run) can tail the sidecar while the wrapper is still writing, but no other wrapper will ever open that sidecar for writing.
- Concurrent wrappers running on **different** host-slugs write to **different** sidecar paths; no sharing, no contention, no NTFS sub-line interleave issue.

Parallel Linux implementation:

- Each wrapper opens `$ARANUM_RUN_DIR/<host-slug>/linenum.txt` once with `exec 3>>`, writes both control records (BEGIN/RESULT) and findings-with-boundaries into it. No sidecar on Linux; `linenum.txt` is the single stream.
- Per-wrapper, per-host: one `linenum.txt`, one open FD, no sharing.

### 3.2 (M-09 Windows egress mechanism) Platform-split egress proof — scope reduction

**Supersedes ADDENDUM-02 §3.4 Windows portion.** `netsh advfirewall` has no DNAT verb and the Windows `hosts` file cannot redirect arbitrary ports — the specified capture mechanism is infeasible.

Normative:

- **Linux egress proof (`tests/opsec/egress_linux.py`):** unchanged from ADDENDUM-02 §3.4 — netns + iptables NAT + loopback counters, exercises all 21 Linux collectors.
- **Windows egress proof: DEFERRED to v0.38.0 S3.** Rationale: a correct Windows attempt-counter path requires either a WFP (Windows Filtering Platform) packet-filter driver, a Hyper-V-managed NAT sinkhole with a real per-port counter, or a WinDivert-based userspace capture. All three are significantly more invasive than v0.37.0 scope accommodates.
- **v0.37.0 Windows OPSEC posture (documented):** Windows collectors' outbound reach is gated by the same `ARANUM_ALLOW_DOMAIN_READS` + `ARANUM_IMDS_PROBE` env variables as Linux (ADDENDUM-02 §3.3). Each of the 6 Windows domain-reach collectors + the write probers emits a NA (`exit 77`-equivalent) path when its gate is absent. We claim: **"default-lane Windows collectors do not perform LDAP, SMB/SYSVOL, or IMDS network operations"**, by source-code audit, not by live egress capture.
- **Source-code audit** (new test `tests/opsec/windows_source_audit.py`): asserts each of the 18 Windows collectors contains NO:
  - `[System.DirectoryServices.DirectorySearcher]`, `[adsi]`, `[adsisearcher]` outside a gated block
  - `\\$env:USERDNSDOMAIN\SYSVOL` outside a gated block
  - `New-SmbMapping`, `net use`, `NetUse` outside a gated/write-gated block
  - `Invoke-WebRequest`, `curl`, `[System.Net.WebClient]`, `[System.Net.Http.HttpClient]` targeting `169.254.169.254` or any non-loopback host outside a gated block
  - `[System.Net.NetworkInformation.Ping]` to a non-loopback address outside a gated block
- Gate recognition for the audit is purely syntactic: the audit walks each `.ps1` file, looks for the above tokens, and confirms each occurrence is lexically inside an `if ($env:ARANUM_ALLOW_DOMAIN_READS -eq "1") { ... }` block or an `if ($env:ARANUM_IMDS_PROBE -eq "1") { ... }` block or an `if ($env:ARANUM_WRITE_ENABLED -eq "1") { ... }` block. Occurrences not in such a block FAIL the audit.
- This is weaker than live capture, but it is a real test with a decidable pass/fail, honestly scoped.

Update to ADDENDUM-02 §4.1 deferrals (v0.38.0 S3):

- Windows live-egress-counter proof (WFP / Hyper-V NAT / WinDivert).
- `NTAccount.Translate`, NSS/SSSD, `sudo -n -l`, `Test-Path \\server\share`, `NetUse` indirect classes (already listed).

### 3.3 (Q-03 CON.txt bypass + non-ASCII comparison) Extended host-slug contract v2

**Supersedes ADDENDUM-02 §3.7.** Windows treats `CON.txt`, `COM1.anything`, etc. as device files (the reserved name, followed by any extension, is still a device). Also, `urllib.parse.unquote(slug).lower() == host.lower()` fails for case-folded non-ASCII because Python's `.lower()` and the slug's URL-encoded case differ.

Normative host-slug construction v2:

```python
_RESERVED_DEVICE_NAMES = frozenset({
    'con', 'nul', 'aux', 'prn',
    'com1','com2','com3','com4','com5','com6','com7','com8','com9',
    'lpt1','lpt2','lpt3','lpt4','lpt5','lpt6','lpt7','lpt8','lpt9',
})

def make_host_slug(host: str) -> str:
    # Step 1: URL-encode (RFC 3986 reserved-char set) and case-fold per Unicode
    slug = urllib.parse.quote(host, safe='').casefold()
    # Step 2: Reject reserved Windows device names — basename-with-any-extension
    #         Windows device-name rules: the stem (before first dot) alone is enough
    basename_stem = slug.split('.', 1)[0]
    if basename_stem in _RESERVED_DEVICE_NAMES:
        raise HostSlugInvalid(f"reserved Windows device basename: {basename_stem}")
    # Step 3: Reject degenerate names
    if slug in ('.', '..', '') or slug.endswith('.') or slug.startswith('.'):
        raise HostSlugInvalid(f"degenerate slug: {slug}")
    # Step 4: Reject slug with bytes Windows+Linux filesystems reject outright
    if any(c in slug for c in ('\x00', '/', '\\', ':')):
        raise HostSlugInvalid(f"invalid filesystem char in slug: {slug}")
    return slug
```

Changes from ADDENDUM-02 §3.7:

1. `basename_stem` (before first `.`) is the device-name match key — closes `CON.txt`, `COM1.anything`.
2. `.casefold()` (Unicode-aware) replaces `.lower()` — matches full case-folding semantics for non-ASCII.
3. Explicit filesystem-reserved-char reject (`NUL`, path separators, Windows-drive colon) — a URL-encoded slug could contain `%2F` which un-encodes to `/`, but the slug string itself is used as a path component, so `%2F` is safe; this guard is defense-in-depth against non-RFC-3986-compliant inputs.

Directory-to-meta equality check updated:

```python
def slug_matches_meta_host(slug_from_dir: str, meta_host: str) -> bool:
    return urllib.parse.unquote(slug_from_dir).casefold() == meta_host.casefold()
```

Both sides use `.casefold()` (not `.lower()`); comparison is Unicode-aware.

### 3.4 (C-19 cron digest) Remove derived-secret digest

**Supersedes ADDENDUM-02 §3.5 option (b) cron-enum, sudo-enum, and Get-ScheduledTasks finding-trigger formats.** The `digest=<sha256>` over secret-bearing content is a derived-secret metadata channel of the kind ADDENDUM-01 §2.1 explicitly removed.

Normative finding-trigger formats (updated, §9.1-safe):

```
[FINDING] cron-secret-shaped file=<path> matches=<n>
[FINDING] sudo-policy-secret-shaped user=<u> matches=<n>
[FINDING] task-args-secret-shaped TaskPath=<p> matches=<n>
```

- **No `digest=`.** The file path + match count + finding-class identifier are the only operational metadata.
- `matches=<n>` is the count of regex-pattern matches for the entropy / cpassword / token regexes from §3.5 — NOT a hash of the content.
- Rationale: the digest adds no operator value (the path + class is enough to pivot to a manual `--write`-authorized read), and the digest is itself a derived-secret metadata channel (an offline brute-forcer can confirm a guess against the digest).

The redact-helper (`standalones/_lib/redact.{sh,ps1}`) is unchanged — it still redacts matches in option-(a) emitters' outputs.

### 3.5 (P-01 ABNF IPv6 + host-encoding binding) Extended host grammar

**Supersedes ADDENDUM-02 §3.1 `host` production.** The current `host = 1*(ALPHA / DIGIT / "-" / "_" / "." / "%")` grammar rejects raw IPv6 literals (contain `:`), and the normative rule "wrapper receives the canonical host via `--host`" didn't say whether `--host` takes raw or URL-encoded form.

Normative:

```
host               = ipv4-literal / ipv6-literal / domain-form / encoded-host
ipv4-literal       = 1*3DIGIT 3( "." 1*3DIGIT )
ipv6-literal       = "[" 1*HEXDIG *( ":" 1*HEXDIG ) [ "%" 1*ALPHANUM ] "]"
                                                   ; "%" is zone-id separator, not URL-encode
domain-form        = 1*( ALPHA / DIGIT / "-" / "_" ) *( "." 1*( ALPHA / DIGIT / "-" / "_" ) )
encoded-host       = 1*( ALPHA / DIGIT / "-" / "_" / "." / "%" HEXDIG HEXDIG )
```

Normative input contract:

- The `--host <host>` CLI argument accepts raw host strings: a bare FQDN, a raw IPv4 literal, a raw IPv6 literal with square brackets, or any other operator-supplied host string.
- The wrapper writes the host into the BEGIN record **as-is**, enclosed by SP delimiters, so long as the host matches one of the four `host` productions.
- If the operator passes a host that does NOT match any of the four productions, the wrapper exits with `status=error rc=2` (per ADDENDUM-02 §3.7 invalid-slug handling) and the driver emits a `host_slug_invalid` warning.
- `encoded-host` is accepted so that a driver that has already URL-encoded a hairy host (e.g. one containing spaces, per ADDENDUM-02 §3.7 Step 1) can pass the encoded form through unchanged.
- The host-slug on disk (from §3.3 v2) IS the URL-encoded, case-folded form — distinct from the `host` field in the BEGIN record. These are two different concepts:
  - **BEGIN `host=`:** human-readable, operator-supplied canonical form (one of the four productions).
  - **Disk `<host-slug>`:** filesystem-safe, case-folded, URL-encoded slug used as a directory name.

The parser (report.py) matches BEGIN `host=` to the disk slug via `make_host_slug(begin_host) == dir_slug`, which implicitly handles the transform.

### 3.6 (Contract contradiction 1) Linux `linenum.txt` vs Windows `wrapper-results.log` — platform-conditional

**Supersedes ADDENDUM-02 §3.9-7.** The §3.9-7 clause unconditionally pointing to `wrapper-results.log` for manifest status recovery contradicts §3.2's Linux binding (which uses `linenum.txt` only). The §3.2 Linux binding is correct; §3.9-7 is the inconsistent clause.

Normative §3.9-7 v2 (replaces ADDENDUM-02 §3.9-7):

The driver updates `invocations[<id>].status` on wrapper-exit by parsing the RESULT record from the platform's sidecar/stream:

- **Linux:** read `$ARANUM_RUN_DIR/<host-slug>/linenum.txt`. Lines matching `^\[RESULT\] ` are control records; filter by `inv=<id>`.
- **Windows:** read `$ARANUM_RUN_DIR\<host-slug>\wrapper-results.log`. Lines matching `^\[RESULT\] ` are control records; filter by `inv=<id>`.

On found RESULT: `status = result.status`.
On missing RESULT + wrapper rc≠0: `status = "error"`, `wrapper_crashed = true`.
On missing RESULT + wrapper rc==0: `status = "error"`, `missing_result = true`.
`watchdog_fired=true` is set ONLY from the RESULT's own field; wrapper exit truthiness does not infer it.

### 3.7 Summary of ADDENDUM-03 closures

| Round-3 PARTIALLY CLOSED | ADDENDUM-03 § | Expected round-4 verdict |
|---|---|---|
| M-05 Windows concurrency | §3.1 (per-host sidecar) | CLOSED |
| M-09 Windows egress | §3.2 (defer + source-audit) | NARROWED-CLOSED |
| Q-03 CON.txt + case-fold | §3.3 (slug v2) | CLOSED |
| C-18 host identity precision | §3.1 + §3.2 (inherited) | NARROWED-CLOSED |
| C-19 cron digest | §3.4 (remove digest) | CLOSED |
| P-01 IPv6 + host binding | §3.5 (extended grammar) | CLOSED |
| Contract contradiction 1 (Linux vs wrapper-results.log) | §3.6 | CLOSED |
| Contract contradiction 2 (encoded-host vs --host) | §3.5 | CLOSED |
| Contract contradiction 3 (FileShare.Read vs concurrent writers) | §3.1 | CLOSED |
| Contract contradiction 4 (cron digest vs fingerprint removal) | §3.4 | CLOSED |
| §9 cron-digest regression | §3.4 | CLEARED |
| Rev3 brief wrong commit count + C1 sidecar + C3 FileShare + C33 egress | rev4 brief (separate commit) | CLOSED |

## 4. Scope & deferrals

### 4.1 Items deferred to v0.38.0 (updated)

Added:

- **Windows live-egress-counter proof** (M-09 PARTIAL residue): WFP / Hyper-V NAT / WinDivert — v0.38.0 S3.

Unchanged from ADDENDUM-02 §4.1:

- C-11 per-collector fatal-path audit + C-11 indirect-traffic classes.
- Q-01 privilege-boundary scope (v0.38.0 S4, ADR-010).
- Dedicated fingerprint channel for secret-refs (v0.38.0 S3, HMAC + in-memory).
- Universal fatal-path PATH-clearing test (v0.38.0 S3).
- Direct in-band Windows `winenum.txt` block writes.
- `/proc`-sweep for process-group escapees.

### 4.2 Items REMOVED from v0.37.0

Unchanged from ADDENDUM-02 §4.2. Fingerprint-channel remains removed; cron digest is additionally removed (§3.4).

## 5. Reviewer acceptance criteria (round-4)

Mythos round-4 reviews ADR-008 as amended by **all three** ADDENDUMs + the P5 rev4 brief. Accept criteria:

1. M-05 CLOSED (per-host sidecar).
2. M-09 NARROWED-CLOSED (Windows egress deferred; source audit replaces live capture for v0.37.0).
3. Q-03 CLOSED (slug v2 rejects `CON.txt`; equality uses casefold).
4. C-18 NARROWED-CLOSED (gate-var precision retained; Windows live-egress deferred per M-09).
5. C-19 CLOSED (cron digest removed; `matches=<n>` only).
6. P-01 CLOSED (extended ABNF handles IPv6; `--host` input semantics explicit).
7. Four contract contradictions all CLOSED.
8. No new CLAUDE.md §9 violation.
9. P5 rev4 brief has correct commit count, no Linux-sidecar inconsistency, FileShare semantics match §3.1, Windows egress test replaced with source-audit per §3.2.

## 6. Done-when

1. ADDENDUM-03 committed to `dev/host-enum-cycle`.
2. P5 rev4 brief committed (removes the three rev3 inconsistencies; adjusts C33 to source-audit test).
3. Mythos round-4 review launched via `/llm-bridge codex` against ADR-008 as amended by ADDENDUM-01 + ADDENDUM-02 + ADDENDUM-03.
4. Round-4 ACCEPT before P5 execution begins.

If Mythos round-4 returns REJECT: this addendum is §7-immutable; corrections flow into ADDENDUM-04 OR owner escalation checkpoint (4 REJECTs with slow trajectory = methodology review).
