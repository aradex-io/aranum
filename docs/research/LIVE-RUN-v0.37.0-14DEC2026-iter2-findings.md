# LIVE-RUN v0.37.0 — iter-2 findings (14DEC2026)

**Scope**: iteration 2 of the P7-live loop from PLAN-007 v0.37.0 — first
bug-fix pass on highest-confidence defects observed in iter-1 + iter-1-extra.
**Branch**: `dev/host-enum-iterdev` (sibling to `dev/host-enum-cycle`,
branched off `origin/main`; no overlap with S1-envelope worktree).
**Author artefact**: §7-immutable. iter-3 writes a successor.

---

## 1. Fixes landed

Six defects from the iter-1 + iter-1-extra candidate set, five commits,
0 breaking-change risk (all of these are stdout-only enum collectors with
no on-target writes).

| ID | Defect | Collector | Commit | LOC |
|---|---|---|---|---|
| F-08 | hard-crash on missing getcap → HONEST-SKIP + rc 0 | `capabilities-enum.sh` | `9f11263` | +5 |
| F-09 | 100+ FP: tutorial `.pem` under `/opt/*/examples` etc. → path exclusion | `creds-hunt.sh` | `d87a91a` | +9 |
| F-03 | `truncated_key` labeled "complete private key" → END-marker guard | `key-harvest.sh` | `3a54098` | +8 |
| F-01 | L1 strange-helper uncolored → `[?] unknown-SUID (root-owned)` callout | `suid-gtfobins.sh` | `a8fb118` | part |
| F-02 | SUID + SGID in same lane → split into two sections | `suid-gtfobins.sh` | `a8fb118` | part |
| F-04 | L6 UDS socket miss + scan-roots too narrow → +`/tmp /var/tmp /dev/shm /run /var/run` + `-type s` | `writable-files.sh` | `d2dfbf2` | +16 |

Total: ~43 LOC across 4 collectors. Five commits, one logical change per aranum §3.

---

## 2. Live measurement — against the plant container

Re-running the fixed collectors against `aranum-lab-target` as labuser
(same config as iter-1b): `docs/research/LIVE-RUN-v0.37.0-14DEC2026-iter2/plant-rerun/`.

| Plant | Collector | iter-1b | iter-2 |
|---|---|---|---|
| L1 strange-helper (unknown SUID root) | `suid-gtfobins` | ❌ MISS — line uncolored | ✅ **HIT** — `[?] unknown-SUID (root-owned): /opt/vuln-lab/strange-helper` with 3 triage commands |
| L6 `/tmp/vuln-lab.sock` (666 root UDS) | `writable-files` | ❌ MISS (type s + narrow roots) | ✅ **HIT** — listed in new `/tmp…/run` section |
| truncated_key (BEGIN w/o END) | `key-harvest` | ❌ MISS — `[+] complete private key` (lie) | ✅ **HIT** — `[?] partial private key … (BEGIN without END)` |
| chage/expiry/pam_extrausers_chkpwd (SGID shadow) | `suid-gtfobins` | ❌ mixed into SUID output | ✅ in dedicated `=== SGID binaries ===` section |

**Bonus**: F-04 also surfaced the L8 postgres socket `/run/postgresql/.s.PGSQL.5432`
(world-rw because the plant's pg_hba.conf set `trust` auth) — another
local-root-equivalence primitive that was silently invisible in iter-1.

Per-plant hit rate against the plant container:
- iter-1b: 5/9 (56%)
- iter-2:  6/9 (67%; L1 + L6 flipped to HIT; L4 + L5 + L2 + L3 + F still HIT)

The remaining 3 misses (L7 internal web, L8 internal postgres as
promotion-not-side-effect, L6 double-count from F-09 kill-rate) need a
new collector (F-05 `internal-listeners.sh`) — scheduled for iter-3.

---

## 3. Live measurement — against the real-world containers

### F-09 validation on `giop-final-lab-tao`

The highest-volume FP source in iter-1-extra was the tutorial `.pem` flood
from ACE+TAO's security examples. Re-running creds-hunt with the new filter:

| | iter-1d | iter-2 | delta |
|---|---|---|---|
| `=== High-value files by name ===` lines | 100 | 0 | **−100 FP** |
| `.pem` under /opt/*/examples etc. matches | 99 | 0 | **−99 FP** |
| creds-hunt total stdout bytes | ~10.3 KB | ~8.6 KB | −16% |

No real secrets were in that section in iter-1d (all paths were under
`/opt/ACE_wrappers/TAO/orbsvcs/{DevGuideExamples,tests}/Security/` which are
public upstream TAO fixtures), so **the kill is a pure FP drop**. Operator
can lift it with `ARANUM_CREDS_INCLUDE_TUTORIALS=1` for a scoped sweep
against a target they know is untrusted vendor code.

### F-08 validation

The plant container has libcap2-bin, so F-08 doesn't fire there — the
collector takes the normal path and dumps file-capabilities. Isolated
PATH=/nonexistent run (below) confirmed HONEST-SKIP + rc 0 behavior:

```
[HONEST-SKIP] getcap not installed — install libcap2-bin (Debian) or libcap (RHEL)
=== Current process capabilities ===
<fallback dump from /proc/self/status>
```

---

## 4. Still-open defects not touched in iter-2

| ID | Defect | Why deferred |
|---|---|---|
| F-05 | New collector `internal-listeners.sh` to catch L7/L8 class | 60+ LOC — belongs in a dedicated sprint, not a fix pass |
| F-06 | `creds-hunt` / `juicy-files-hunt` echo full secret cleartext (D-CREDS-01, D-JUICY-01) | Likely to collide with the S1-R envelope redact design; waiting on S1 land |
| F-07 | `imds-check.sh` makes 169.254.169.254 fetch; script §2 header says "no fetch" (D-IMDS-01) | Needs owner decision on default-opt-in policy; §9(2) scope question |
| F-01b | Known-distro-SUID allowlist to reduce F-01 noise on common hosts | Only if iter-3 shows the noise drowns real signal |
| F-03b | `key-harvest` matched-family BEGIN/END pairing (BEGIN RSA + END OPENSSH still passes) | Rare edge; folds into awk refactor |
| D-POSTURE-01 | As-root firewall-active check accepts without rule validation | Need systemd-as-pid1 target to measure |
| spurious rc=1 | `creds-hunt` and `juicy-files-hunt` return 1 on success | Needs harvest-mode FD traceback — defer |

---

## 5. State at end of iter-2

- Two sibling branches now live:
  - `dev/host-enum-cycle` at `0b1af80` (iter-1 + iter-1-extra artefacts)
  - `dev/host-enum-iterdev` at `d2dfbf2` (5 fix commits + iter-2 artefacts, not yet pushed)
- Sonnet S1 subagent `ab794eb2ccbaac224` still in its own worktree on
  envelope work — no overlap with iterdev's collector edits
- GOAD lab ready for iter-3 Windows sweep (5 VMs up, WinRM OPEN on all 5,
  LDAP OPEN on 3 DCs)
- Next iter-3 priorities:
  1. Linux: F-05 new collector against plant L7+L8
  2. Windows: GOAD sweep via winrm-stage (uses vagrant:vagrant extracted
     per lab-creds.md — plaintext NEVER in a committed file)
  3. Measure whether F-01's distro-SUID noise drowns real signal → decide
     F-01b allowlist

This doc is §7-immutable: iter-3 writes a successor, does not edit this.
