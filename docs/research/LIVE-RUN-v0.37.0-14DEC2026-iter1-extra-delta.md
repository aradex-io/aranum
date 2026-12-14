# LIVE-RUN v0.37.0 — iter-1-extra delta (14DEC2026)

Short delta over `LIVE-RUN-v0.37.0-14DEC2026-iter1-findings.md`. Two more
containers swept; two new collector bugs; one new high-FP class.

## 1. Targets

| Container | OS | User | Nature | iter-1 delta vs plant |
|---|---|---|---|---|
| `aranum-lintest` | Ubuntu 22.04 (4d up) | `op` (uid 1000) | **vanilla box** — no services beyond sshd, ambient apt state | baseline for FP rate on a boring host |
| `giop-final-lab-tao` | Ubuntu 24.04 (10d up) | `ubuntu` (uid 1000) | ACE+TAO CORBA box — large vendor tree in `/opt/ACE_wrappers/` | tests collector behavior on a long-lived service-heavy box |

**Skipped**: `shadowhex-pg` (postgres data vol mounted; real DB content) and
`kali-vr` (GOAD plan003 workup mounted; real engagement data). Running
collectors against them would risk committing real secrets to a public repo.
Deferred to iter-3 (which will add in-scanner redaction before commit).

## 2. New collector bugs (not in codex Phase-0 list)

| # | Collector | Symptom | Root cause |
|---|---|---|---|
| **F-08** | `capabilities-enum.sh` | `rc=1`, stdout = `getcap not installed — install libcap2-bin (Debian) or libcap (RHEL)`, no POSTURE row | script hard-exits 1 on missing dep instead of emitting an `[HONEST-SKIP]` marker and exiting 0 |
| **F-09** | `creds-hunt.sh` — "High-value files by name" | 100+ FP: every tutorial `.pem` under `/opt/ACE_wrappers/TAO/orbsvcs/{DevGuideExamples,tests}/Security/...` listed as high-value | pattern matches `*.pem` recursively with no vendor/tutorial exclusion; no mode or content pre-filter |

## 3. Validated codex defects on real-world boxes

- **D-POSTURE-01** (systemctl errors collapse to "inactive"): still NOT fired.
  On both lintest and giop-tao the container has systemctl unavailable, so the
  collector emits `NA|systemctl unavailable` — correct behavior. Need a target
  with systemd-as-pid1 and failed units to exercise the defect. Will try via
  GOAD jumpbox or a nested VM in iter-2+.

- **D-RC-01** (`sudo-enum` rc collapse): sudo-enum rc=0 on both lintest and
  giop-tao (`sudo not installed`). The rc=1 behavior seen on the plant run
  was specific to the "as-root with sudo installed" path. Narrow repro.

## 4. host-posture on real boxes — codex defect refutation

On `aranum-lintest` host-posture correctly emits **ERR** states:

```
POSTURE|LIN-FIREWALL|ERR|no firewall service active; raw ruleset needs root
POSTURE|LIN-ACCT-EMPTYPW|ERR|/etc/shadow not readable (run as root)
```

Codex said host-posture's firewall-active check "means PASS without validating
rules." The live behavior here is actually **ERR, not PASS**, because the
script correctly detects it can't read raw iptables as non-root. The codex
defect is still valid for the **as-root** path (where raw-ruleset IS readable
but the script accepts active-service as sufficient). Narrower repro than
codex implied.

## 5. iter-2 candidate set (updated)

Prepending the two new bugs to the iter-2 list:

| ID | Defect | Effort |
|---|---|---|
| F-08 | capabilities-enum graceful dep-missing (HONEST-SKIP + rc 0) | 3 lines |
| F-09 | creds-hunt .pem path exclusion (skip `/opt/*/examples`, `/opt/*/tests`, `/usr/share/doc`) | ~5 lines |
| F-01 | suid-gtfobins unknown-SUID callout | ~6 lines |
| F-02 | suid-gtfobins SUID/SGID lane split | ~8 lines |
| F-03 | key-harvest END-marker guard | ~6 lines |
| F-04 | writable-files scope broaden (+sockets, +/tmp etc) | ~10 lines |

Total iter-2 scope: ~38 lines across 4 files. Six single-logical-change
commits per aranum §3. All out of S1 (envelope) scope. Sibling branch
`dev/host-enum-iterdev`.
