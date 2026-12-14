# LIVE-RUN v0.37.0 — iter-1 findings (14DEC2026)

**Scope**: iteration 1 of the P7-live loop from PLAN-007 v0.37.0.
**Target**: `aranum-lab-target` docker container (8 plants + F-seeded AKIAFAKE,
oracle at `docs/research/LIVE-RUN-v0.37.0-14DEC2026-plants/evidence/`).
**Collectors**: all 20 `standalones/linux/*.sh` on v0.36.31 (main; S1 pending).
**Author artefact**: dated per CLAUDE.md §7 (immutable). This doc is
the iter-1 output ledger; iter-2 writes a successor doc, it does not edit this.

---

## 1. TL;DR

Two sweeps: **1a** (operator-mistake config) and **1b** (corrected config).
1b is the honest baseline.

| | iter-1a (as-root, `/opt/aranum` mounted) | iter-1b (labuser, no aranum mount) |
|---|---|---|
| wall-clock | 13 min | 20 sec |
| `writable-files` stdout | 5.7 KB (≈25 FP `/etc/*`) | 495 B (3 real hits) |
| `juicy-files-hunt` stdout | **8.3 MB** (self-scan of `/opt/aranum`) | 1.8 KB |
| `creds-hunt` stdout | 31 KB (ate the S1 subagent worktree) | 983 B |

The 13-min 8.3 MB number in 1a is operator-induced, not collector-induced.
Corrections applied to the iter-driver + launch:
- `docker exec -u labuser` (matches the oracle's uid=1500 observing identity)
- removed the `-v /srv/share/dev/aranum:/opt/aranum:ro` bind-mount — a real
  engagement target would not have aranum's own source tree on disk, so leaving
  it mounted produces huge self-scan FPs. `/plants:ro` + `/evidence:rw` still
  mount (plant.sh needs them).

Both runs are preserved under `linux-baseline/`:
- `aranum-lab-target-1a-root-contaminated/` — kept as a counterfactual
- `aranum-lab-target-1b-labuser/` — the real baseline

---

## 2. Per-plant oracle vs finding (iter-1b)

Oracle established pre-sweep from `plants/plant.sh` + `plants/evidence/`.
All 9 plants are inside the ephemeral container; nothing touches the host.

| Plant | Expected collector | 1b result | Defect |
|---|---|---|---|
| **L1** `/opt/vuln-lab/strange-helper` — unknown SUID root | `suid-gtfobins` | ❌ **MISS** — listed without `[+]` | basename-only severity (codex-flagged, now live) |
| L2 `/opt/vuln-lab/find` — GTFObins SUID | `suid-gtfobins` | ✅ `[+]` + KB URL | |
| L3 `/opt/vuln-lab/awk` — GTFObins SUID | `suid-gtfobins` | ✅ `[+]` + KB URL | |
| L4 `/opt/vuln-lab/root-notes.txt` mode 666 root | `writable-files` | ✅ "World-writable files" §  | |
| L5 `/etc/systemd/system/vuln-lab.service` mode 666 root | `writable-files` | ✅ twice (unit §, world-writable §) | |
| **L6** `/tmp/vuln-lab.sock` mode 666 root UDS | `writable-files` | ❌ **MISS** | writable-files scans only `/etc /opt /usr/local /srv` and ignores UDS sockets (**new defect — not in codex list**) |
| **L7** 127.0.0.1:8080 internal admin web | — | ❌ **MISS** | no Linux collector surfaces internal-only HTTP services (**new defect class**) |
| **L8** 127.0.0.1:5432 internal postgres + `trust` auth | — | ❌ **MISS** | same — no collector touches internal DB listeners (**new defect class**) |
| **F** `/home/labuser/.aws/credentials` AKIAFAKE | `creds-hunt`, `juicy-files-hunt` | ✅ both — **`creds-hunt` prints full cleartext inline** | OPSEC leakage (codex-flagged, now live; §9-adjacent — see §4) |

**Per-plant hit rate: 5/9 = 56%.** Four misses, four new defect classes.

---

## 3. Codex Phase-0 defects observed live

The file is `docs/research/REVIEW-HOSTENUM-PEER-REVIEW-13DEC2026-codex.md`.
Each row marks whether the defect fired in iter-1b output.

| # | Codex defect | Live? | Evidence from iter-1b |
|---|---|---|---|
| D-SUID-01 | `suid-gtfobins.sh` promotes-by-basename; unknown SUID gets no `[+]` | **YES** | L1 strange-helper line uncolored |
| D-SUID-02 | `suid-gtfobins.sh` conflates SUID and SGID | **YES** | `chage`, `expiry`, `pam_extrausers_chkpwd` emitted as SGID in same list |
| D-KEY-01 | `key-harvest.sh` awk runs to EOF; BEGIN-without-END printed as "complete private key" | **YES (tag-of-the-bug)** | `[+] complete private key: /home/labuser/.ssh/truncated_key (bound=true)` — the file ends with prose and the END marker never appears |
| D-CREDS-01 | `creds-hunt.sh` emits full secret cleartext | **YES** | `aws_access_key_id = AKIAFAKE000000000000` printed in `=== Cloud-provider credentials ===` |
| D-JUICY-01 | `juicy-files-hunt.sh` prints matching lines, not just filenames | **YES** | `# input_password = secret`, `output_password = secret`, `challengePassword` all echoed from `openssl.cnf`; `password: not-a-real-password-labonly` echoed from `root-notes.txt` |
| D-IMDS-01 | `imds-check.sh` §2 says "no fetch" but the script DOES GET/PUT metadata endpoints | **YES** | 2.2–4.9s wall-clock in both runs means the fetch attempt happened (connect + timeout) |
| D-POSTURE-01 | `host-posture.sh` systemctl errors collapse to "inactive" | **NO (NA path)** | container has no systemd-as-pid1 → emits `LIN-SVC-FAILED\|NA\|systemctl unavailable` (correct here, but masks the real-host defect) |
| D-RC-01 | `sudo-enum.sh` collapses fail/missing/no-privs | **PARTIAL** | as-root rc=1 (iter-1a), as-labuser rc=0 (iter-1b); inconsistent exit semantics |

Codex defects **not reached** in iter-1b because the container lacks the surface
(systemd services in failed state, cron with wildcards, /etc/sudoers.d allow rules
with GTFObins args, iptables rules with hits): will fire against the other Linux
containers in iter-1-extra, or on GOAD-reachable hosts.

---

## 4. §9 OPSEC exposure assessment

Of the `aranum/CLAUDE.md §9` five invariants, iter-1b observed potential
issues with:

- **§9(2) "No script auto-uploads, exfiltrates, or phones home."**
  - `imds-check.sh` makes outbound HTTP requests to 169.254.169.254 (AWS/GCP/Azure
    metadata endpoints). On a cloud target this leaks a probe to the metadata
    service — a cloud-local request, no public egress, but still *an outbound
    request the operator did not opt into*. The script's own §2 header claims
    "no fetch." **The header is wrong; the behavior may still be intentional.
    Needs an operator-visible opt-in.**
  - `creds-hunt.sh` and `juicy-files-hunt.sh` emit full secret cleartext (AKIAFAKE
    + secret bytes, passwords) to **stdout**, which ends up in the
    collector's artefact file. If that file is later copied off the target by any
    channel (scp, send to a dashboard, pasted into a ticket), the secrets travel
    with it. Not an auto-exfil, but a passive-leak primitive.

- **§9 invariants not observed to be violated** in this run:
  - (1) no target writes (collectors only read; confirmed by labuser-as-non-root)
  - (3) no global paths like `/tmp/loot/` (confirmed — nothing written to /tmp)
  - (4) no persistence mechanisms planted
  - (5) no detection-evasion code

---

## 5. New defect classes (not in codex review)

| Defect | Collector | Shape |
|---|---|---|
| **writable-files does not enumerate UDS sockets** | `writable-files.sh` | A world-writable socket file (`/tmp/vuln-lab.sock` 666 root) is a direct IPC-impersonation surface; `find -type f` in the scan misses `s`-type entries |
| **writable-files scan root set is too narrow** | `writable-files.sh` | Scans `/etc /opt /usr/local /srv` — not `/tmp /var/tmp /dev/shm /var/run /run`, each of which routinely hosts world-writable root-owned IPC endpoints |
| **No Linux collector surfaces internal-only TCP listeners** | — | A bound 127.0.0.1 service (postgres with `trust` auth, admin HTTP, redis, memcached) is a complete local-root-equivalence primitive; current inventory gets this only as a side-effect of `linenum-fast.sh`'s `ss` dump, with no promotion |
| **Spurious nonzero rc in `creds-hunt` and `juicy-files-hunt`** | both | Script body ends `exit 0` yet stdin-piped `bash -s` returns 1 in some branches; harvest-mode FD unavailability may be collapsing silently (consistent with codex D-CREDS-02) |
| **`creds-hunt.sh` "High-value files by name" lists path but does not recurse into content** | `creds-hunt.sh` | `/home/labuser/.aws/credentials` is listed under filename-only, then the **same** file's content is dumped by the SECOND "Cloud-provider credentials" section. Two different code paths for the same finding → split-provenance risk if S1's envelope only wires one |

---

## 6. What iter-2 should fix (candidate set)

Priority filter: (a) observed live, (b) out of S1 (envelope) scope, (c) tight edit.

| ID | Defect | Confidence | Est. edit |
|---|---|---|---|
| F-01 | `suid-gtfobins.sh` — flag UNKNOWN SUID+root-owned regardless of basename | HIGH (L1 proven miss) | add one case for "root-owned + SUID + no GTFObins match" → emit `[?] unknown-SUID` + hint |
| F-02 | `suid-gtfobins.sh` — separate SUID and SGID lanes | HIGH | add `-perm /u+s` vs `-perm /g+s` filters, two sections |
| F-03 | `key-harvest.sh` — require matching END marker in awk capture | HIGH (truncated_key proven) | change `awk` block-match to require closing marker; else emit `[?] partial key, truncated` |
| F-04 | `writable-files.sh` — broaden scan roots (+`/tmp /var/tmp /dev/shm /var/run /run`) and include `-type s` sockets | HIGH (L6 proven miss) | add roots + `-o -type s` |
| F-05 | New `internal-listeners.sh` — enumerate 127.0.0.1 listeners and probe for unauth web/DB | NEW — needs design | ~60 LOC; nc + curl against each port |
| F-06 | `creds-hunt.sh` / `juicy-files-hunt.sh` — don't print secret cleartext by default; emit fingerprint + context, require `--show-secrets` to echo | MEDIUM — may collide with S1 envelope work; defer | |
| F-07 | `imds-check.sh` — fix script §2 header + add `--probe-metadata` opt-in gate | MEDIUM | scope boundary vs §9 needs discussion |

**Iter-2 will pick F-01/F-02/F-03/F-04 for the first bug-fix pass.** F-05 is new-collector scope — belongs in S5+ or a dedicated sprint. F-06 is likely to collide with S1-R (redact design) and defers. F-07 needs an owner call on whether IMDS probing is in-scope by default.

---

## 7. State at end of iter-1

- GOAD lab reached — all 5 VMs ping OK, all 5 WinRM 5985 OPEN, 3 DCs LDAP OPEN
  → iter-1-Windows unblocked
- 18 other Linux containers running (`aranum-lintest`, 14 `giop-*` CORBA labs,
  `shadowhex-pg`, `guacamole`, `busy_galois`, `kali-vr`)
  → iter-1-extra can proceed
- Sonnet S1 subagent `ab794eb2ccbaac224` still authoring envelope work in its
  own worktree (independent lane)
- This iter-1 doc is §7-immutable: iter-2 writes a successor, does not edit
  this doc
