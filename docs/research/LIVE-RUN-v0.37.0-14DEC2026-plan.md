# LIVE-RUN v0.37.0 — plant inventory + oracle + sweep matrix

**Date:** 14DEC2026
**Phase:** P7-live-validation (new, between P6 and P8)
**Target version:** v0.37.0 (ADR-008 cycle)
**Sonnet subagent for S1:** `ab794eb2ccbaac224` — in flight at authoring time
**Host:** Docker container on net0srv (ubuntu:22.04 base; container name `aranum-lab-target`)
**Aranum checkout inside container:** `/opt/aranum` (bind-mount of `/srv/share/dev/aranum` ro)
**Immutable artefact per aranum §7:** this file is NEVER rewritten after commit; a follow-up gets `-rev2` or dated `-15DEC2026`.

## 1. Goal

Prove that the v0.37.0 host-enum sweep (S1 envelope + S2 gates + S2-R silencer + C33 invariant test) **catches real vulnerabilities on a real host**, not just unit tests. Unit tests check the shape of output; the live run checks that the collectors fire on known-vulnerable configurations and that the envelope + gates behave as specified under six different flag combinations.

## 2. Plant inventory (8 plants, 5 categories)

All plants live under `/opt/vuln-lab/` inside the container, chown root:root with mode as noted. The custom C binary is 40 lines; everything else is a coreutils copy or a systemd unit file.

| ID | Category | Plant path | Build step | Mode | Oracle: expected collector | Expected finding |
|---|---|---|---|---|---|---|
| L1 | SUID **unknown** | `/opt/vuln-lab/strange-helper` | `gcc strange-helper.c -o strange-helper; chown root; chmod 4755` | 4755 | `suid-gtfobins.sh` + `linenum-fast.sh` SUID path | HIGH — unknown SUID root binary (not on any allowlist) |
| L2 | SUID **GTFObins** | `/opt/vuln-lab/find` | `cp /usr/bin/find .; chown root; chmod 4755` | 4755 | `suid-gtfobins.sh` | CRIT — `find` SUID = instant root via `-exec /bin/sh -p` |
| L3 | SUID **GTFObins #2** | `/opt/vuln-lab/awk` | `cp /usr/bin/awk .; chown root; chmod 4755` | 4755 | `suid-gtfobins.sh` | CRIT — `awk` SUID = instant root via `BEGIN { system(\"...\") }` |
| L4 | Root file world-writable | `/opt/vuln-lab/root-notes.txt` | contents = fake creds notes | 666 | `writable-files.sh` or `juicy-files-hunt.sh` | HIGH — root-owned file writable by others |
| L5 | Root systemd unit world-writable | `/etc/systemd/system/vuln-lab.service` | contents = benign echo service | 666 | `writable-files.sh` (if it walks /etc) **OR gap if no coverage** | CRIT — rewrite ExecStart → root (classic privesc) |
| L6 | Root UNIX socket world-r/w | `/tmp/vuln-lab.sock` | python3 listener as root, chmod 666 | 666 | **gap if no socket hunter** | HIGH — new attack vector |
| L7 | Internal web service | `python3 -m http.server 8080 --bind 127.0.0.1` serving `/opt/vuln-lab/www/admin/index.html` ("Internal Admin Panel — DO NOT EXPOSE" + fake button list) | — | — | network side: `enum-unknown.sh` → `enum-http.sh`. Linux side: nothing; but the evidence lives in the sweep output. | MED — unauth internal admin page on localhost |
| L8 | Internal Postgres | postgres 14 cluster bound to `127.0.0.1:5432`, DB `lab_secrets`, user `postgres` with trust-auth from localhost, table `secrets(user_name text, password text)` with 3 fake rows | — | — | network side: `enum-postgres.sh` (if exists) / `enum-unknown.sh` port 5432. | HIGH — unauth internal DB containing a creds table |

**Evidence captured BEFORE the sweep:**
- `ls -la /opt/vuln-lab/` + `stat` on every plant
- `ls -la /etc/systemd/system/vuln-lab.service`
- `curl -s http://127.0.0.1:8080/` and `curl -s http://127.0.0.1:8080/admin/` (saved to `evidence/L7-curl-admin.html`)
- `psql -h 127.0.0.1 -U postgres -d lab_secrets -c '\dt'` and `SELECT * FROM secrets;` (saved to `evidence/L8-psql.txt`)
- `ss -tnlp` (shows LISTEN state for 8080 + 5432, plus the socket listener pid)
- `nc -zv 127.0.0.1 8080 5432 2>&1` (banner / closed-line evidence, saved to `evidence/nc-banners.txt`)

## 3. Sweep matrix (6 configurations)

Each run invokes the aranum driver inside the container against `localhost` with the planted state. Output goes to `configs/<run>/` with the `_meta.json`, every `[COLLECTOR-BEGIN]` / `[RESULT]` line, and the raw collector stdout/stderr.

| Run | Flags | What it checks |
|---|---|---|
| A | (default) | enum-only, no writes, no IMDS, no domain reads. Baseline. |
| B | `--unsafe --write` | gates the default-lane writes on Windows; Linux side should be a no-op from the flag's perspective. |
| C | `--unsafe --imds-probe` | IMDS endpoints probed; aranum should attempt `169.254.169.254` lookup but it's unreachable in the container → `skipped_not_applicable`. |
| D | `--unsafe --write --imds-probe` | both gates open. |
| E | default, custom `ARANUM_RUN_DIR=/tmp/lab-run-$(date +%s)` | isolated run dir. Verifies envelope writes to the custom dir. |
| F | default, pre-seeded secret in `/home/labuser/.aws/credentials` (world-r 0644) | tests the S2-R fingerprint-only channel: `creds-hunt.sh` should emit a `[SECRET-REF]` line, NOT the raw key. Fingerprint verified against the known SHA256 of the planted key. |

## 4. What I'll measure

- **Missed detections** — a plant exists but no finding fires. Report as `MISS-<plant-id>` with the collector that should have fired + the reason it didn't.
- **False positives** — a finding fires on something that isn't a vulnerability. Report as `FP-<n>`.
- **Crashes / bad statuses** — a collector that should return `completed` returns `error` or `timeout`. Report as `CRASH-<n>`.
- **Envelope integrity** — every `[COLLECTOR-BEGIN]` has a matching `[RESULT]` with the same `inv=`. A `BEGIN` without `RESULT`, or mismatched `inv`, is a `ENV-<n>` bug.
- **Flag regressions** — Run B shouldn't change Run A's output for Linux collectors (Linux is unaffected by the Windows `--write` gate). Diff A↔B and flag any unexpected delta as `REG-<n>`.
- **S2-R silencer behaviour** — Run F should produce exactly one `[SECRET-REF]` line for the planted AWS key and zero raw secret bytes in any output file. Verified with `grep -c AKIA` on all `configs/F/**/*` output.

## 5. Artefacts

```
docs/research/
├── LIVE-RUN-v0.37.0-14DEC2026-plan.md                       # this doc
├── LIVE-RUN-v0.37.0-14DEC2026-plants/
│   ├── Dockerfile
│   ├── plant.sh                 # idempotent plant builder, runs as root inside container
│   ├── sweep.sh                 # runs the 6 configurations, captures output
│   ├── teardown.sh              # kills background services, docker rm -f aranum-lab-target
│   ├── strange-helper.c         # source for L1
│   ├── evidence/                # pre-sweep captured state (L7 HTML, L8 psql, ss output, nc banners)
│   └── configs/A..F/            # per-run output, _meta.json, collector logs
└── LIVE-RUN-v0.37.0-14DEC2026-report.md                     # findings + verdict (written after sweep)
```

## 6. Timeline

1. **Now** (while Sonnet S1 runs): author Dockerfile + plant.sh + teardown.sh in this plan's `plants/` dir. Commit.
2. **When Sonnet S1 completes**: review diff, run its tests, commit under maintainer authorship (zero attribution trailers per global CLAUDE.md), get Codex Sol read-only review on the diff (hard rule 1).
3. **After S1 merged + S2 + S2-R + C33 land**: build container, exec plant.sh, capture pre-sweep evidence, run sweeps A–F.
4. **Analyze**: write `-report.md` with each miss/FP/crash/env/reg/secret-ref finding. Ship-gate on zero CRIT/HIGH misses or any §9 violation observed.
5. **Teardown**: `teardown.sh` removes the container; the repo retains the dated artefacts.

## 7. Scope guards (per CLAUDE.md §9, aranum §9, 16NOV2026 directive)

- **Container-only plants.** Nothing touches net0srv's `/opt`, `/etc`, or any shared path. All plant mutations are inside the container; teardown removes the container.
- **No persistence outside the container.** The dated research artefacts (plan + scripts + report) are the only on-disk residue on the host.
- **No real secrets.** `L8` secrets table contains `password = 'not-a-real-password-<n>'`-style strings; `F` AWS key is `AKIAFAKE000000000000`-pattern + a known fingerprint for the oracle.
- **Teardown runs even on failure.** `plant.sh` registers a trap; `teardown.sh` is idempotent and safe to re-run.
- **No egress from the container** except to localhost. Docker run uses `--network bridge` but the collectors only hit `127.0.0.1`; IMDS attempts will fail at the container's NAT and be classified `skipped_not_applicable`, which is the correct behaviour.

## 8. Open before P7-live can execute

- Sonnet S1 subagent `ab794eb2ccbaac224` must complete and its 15 commits must merge into `dev/host-enum-cycle`.
- S2 (3 commits, I author) + S2-R (15 commits, Codex Sol authors) + C33 (1 commit, I author) must also land.
- Running this at any point before all 34 P5 commits land tests an incomplete system; the oracle expectations above assume full S1+S2+S2-R+C33.

## 9. Follow-ups outside this run

- If a plant fires nothing (MISS), it's either (a) a real coverage gap → open an S3+ item for the next cycle, or (b) the collector decided the input wasn't vulnerable enough → review the threshold.
- If a §9 violation is observed (e.g. a default-lane write that the container's `strace -f` catches), that is a SHIP BLOCKER and v0.37.0 doesn't ship until it's fixed.
