# Gap analysis — robust, iterative, recursive enumeration sweep (03DEC2026)

**Effort:** add a single front-to-back network enumeration sweep to aranum:
`creds + (CIDR | nmap output | host list) → discover → per-host OS-aware access
→ privesc + posture enum saved locally → harvest credentials → propagate to not-
yet-owned / newly-discovered hosts → repeat to a fixed point → one report.`

**Base SHA:** `19beab776444f65debf4d675fbe2d8ac732adbf8` (main, clean, = HEAD).
**Governing contract:** `aranum/CLAUDE.md` — enumeration/validated-PoC only; §9
OPSEC invariants (no target-write without an explicit gate; no exfil/persistence/
detection-evasion); conventional commits (scope `network`); CHANGELOG in the same
commit; dated doc filenames; stdlib-only Python 3.9+; `set -uo pipefail` bash.
**Owner scope decisions (03DEC2026, recorded as constraints — not re-litigated):**
- **D1** "recursive" = **full credential propagation** (harvest creds found on
  owned hosts and re-attempt against skipped + newly-discovered hosts, to a fixed
  point).
- **D2** credential reuse is **gated** (explicit flag) and **lockout-aware**
  (stop at threshold-1 per account, halt on any observed lockout); honors §9.
- **D3** the entry point is a **new `aranum sweep` command** (thin orchestrator).
- **D4** the per-host **Linux privesc battery is expanded** on the remote sweep.

## Phase 1 — Objective + acceptance criteria

**Objective (capability acceptance, not a single scalar — this is new capability,
not a metric on existing behavior):**

| AC | Criterion |
|----|-----------|
| AC1 | One command accepts a **CIDR / host-range**, runs nmap discovery itself, and produces the inventory — no hand-run nmap. |
| AC2 | The same command also accepts an **existing nmap file** (.xml/.gnmap/.nmap) **or a plain host list**. |
| AC3 | Per host, the existing OS-aware transport ladder (linux `ssh`; windows `winrm→ssh→exec`) runs the privesc+posture collectors and **saves results per-host locally** (reuse `local-enum.py`). |
| AC4 | The **expanded Linux privesc battery** runs on remote Linux hosts, not only `linenum-fast.sh` + `host-posture.sh`. |
| AC5 | Credentials **discovered on owned hosts** (SSH private keys, scraped passwords/secrets, NT hashes) are harvested into a normalized store, and — behind an explicit `--propagate` gate — **re-attempted** against skipped + newly-discovered hosts, iterating until no new access is gained (**fixed point**). |
| AC6 | Credential reuse is **lockout-aware** (a lockout accountant: skip at threshold-1 attempts/account, halt that account on any observed lockout) and introduces **no new target-write** beyond aranum's existing gated transports (§9). |
| AC7 | The sweep is **resumable / idempotent**: a per-host + per-wave ledger means a re-run against the same output tree does not re-enumerate completed hosts and does not double-count. |
| AC8 | A **single report chain** is produced over the whole mixed output tree, with **honest per-wave accounting** (which hosts were owned in which wave, which creds propagated, which accounts were lockout-skipped). |

## Phase 1 — Gap inventory

Evidence provenance: `measured` = I ran/read it this session; `recorded` = cited
prior artifact/memory; `inferred` = reasoned.

| ID | Type | Evidence | Prov. |
|----|------|----------|-------|
| **G1** | gap — no CIDR front-door | `auto-enum.sh` usage is `-i <nmap-output>` (`.xml/.gnmap/.nmap`); grep for `cidr\|masscan\|run_nmap\|-sV` in `auto-enum.sh` finds only the parser call on a pre-existing file (`nmap-parse.py "$INPUT" --json`). No code runs nmap from a range. `nmap` **is** installed (`/usr/bin/nmap`); `masscan` is not. | measured |
| **G2** | gap — no host-list→discovery path | `local-enum.py --targets` consumes `[user@]host[:port] [os=] [via=]` lines but performs **no port/service discovery** (OS only via live SSH-banner at run time; `plan_host` skips a host with no offered pathway). `auto-enum.sh` needs an nmap file, not a bare list. A plain host list therefore has no discovery route today. | measured |
| **G3** | gap — no credential harvesting | `local-enum.py` credentials are operator-supplied only: `resolve_cred()` picks host-line → `*`-line → CLI defaults; nothing reads the enum **output** back into credentials. `linenum-fast.sh`/`juicy-files-hunt.sh`/`password-scrape.sh`/`ssh-key-triage.py` all emit loot, but no component parses that output into reusable `Cred`s. | measured |
| **G4** | gap — no recursion / fixed point | `local-enum.main()` runs `execute_plans()` **once**; there is no loop that re-plans with newly-obtained credentials or newly-discovered hosts. The ADR-007 backlog item **S4-BL-01** ("runtime cross-lane fallback / credential feedback") is explicitly deferred. | measured + recorded |
| **G5** | gap — no sweep-level lockout accounting | `bulk-enum-*` detect the `AUTH_LOCKOUT` **string** per host, and `report.py` has an `auth_outcomes` signal, but nothing **throttles** credential spraying across accounts/hosts before a lockout happens. The lockout-accountant pattern exists only in **purplesploit** (`core/reuse_campaign.py::LockoutAccountant`), not in aranum. | measured + recorded |
| **G6** | gap — privesc battery not wired to remote sweep | The remote Linux ssh engine (`run_linux_engine` → `bulk-enum-linux.sh --with-posture`) carries `linenum-fast.sh` + `host-posture.sh` only. The targeted battery (`pwnkit-check`, `looney-check`, `overlayfs-check`, `capabilities-enum`, `writable-files`, `group-enum`, `juicy-files-hunt`, `apt-source-check`, `io-uring-check`) is **not** run remotely. | measured |
| **G7** | gap — no resume/idempotency ledger | `local-enum` writes per-host `_meta.json`/`SKIPPED` records but has **no sweep-level state**: a re-run re-plans and re-runs every host; there is no record of waves, owned-set, or propagation attempts. | measured |
| **G8** | issue — `iterative-enum.sh` is an unintegrated partial | `iterative-enum.sh` already does a **second-pass** credential/FS-scrape (hostnames, SMB, default-creds, SSH juicy-file scrape) from an nmap/auto-enum tree — but it is output-mining, not the access-model recursion, uses its own `ENUM_*` env creds (the graph flagged `ENUM_USER/PASS/HASH` as weakly connected), and does not feed `local-enum`. A building block to mine, not the mechanism. | measured |
| **PRE-1** | pre-existing (not caused here) | Local branch `dev/desktop-transports` (PLAN-001 S5, unmerged, awaiting owner go) exists. **Out of scope**; do not touch. | recorded |

**Root cause:** aranum has excellent *per-host* access + enumeration machinery
(`local-enum.py`) and *per-service* discovery dispatch (`auto-enum.sh`), but the
two are only chained **once, forward** (`aranum run --local`). There is no
*front-door that starts from a range*, and no *feedback edge* that turns
enumeration output (creds, new hosts) back into new access attempts. The effort
adds the front-door (G1/G2), the feedback edge (G3/G4) with its safety governor
(G5) and state (G7), and deepens what each host yields (G6).

## Phase 2 — Triage

Relevance (1–5): movement toward the objective. Complexity (1–5): effort × blast
radius × uncertainty.

| ID | Relevance | Complexity | Tier | Lane | Note |
|----|-----------|-----------|------|------|------|
| G1 CIDR front-door | 5 | 2 | P0 | now S1 | nmap present; compose discover→parse→inventory. |
| G2 list/nmap-file front-door | 5 | 2 | P0 | now S1 | same entry; list → light nmap service scan. |
| G6 expanded privesc battery | 4 | 2 | P1 | now S2 | contained change to the linux payload; feeds G3 loot. |
| G3 credential harvesting | 5 | 3 | P0 | now S2 | parse ssh-keys/secrets/hashes from per-host output → store. |
| G4 recursion / fixed point | 5 | 4 | P0 | now S3 | the capstone wave loop; depends on G1–G3. |
| G5 lockout accountant | 5 | 2 | P0 | now S3 | gates G4; port purplesploit's count-based accountant. |
| G7 resume/idempotency ledger | 4 | 3 | P1 | now S3 | wave + owned-set state; also makes G4 safe to re-run. |
| G8 iterative-enum reuse | 3 | 2 | P2 | document-and-move-on | mine its scrape logic into the G3 harvester; don't re-wire the old script. |
| AC8 report accounting | 4 | 2 | P1 | ride-along S1+S3 | reuse existing report chain (S1); add wave accounting (S3). |

**Out-of-scope (declared; repeat in every delegated/review prompt):**
- Tool-hardening / compliance-control findings on aranum's own scripts (lab tooling).
- Desktop transports (rdp/vnc) — PLAN-001 S5, separate effort, `dev/desktop-transports`.
- New exploit/target-write behavior — §9 forbids it; the sweep only uses aranum's
  **existing** gated transports (ssh/winrm, and exec only behind `--win-exec`
  `--use-smb-admin`). Credential *reuse* is authentication, not a new write.
- Any masscan dependency (not installed) — nmap is the discovery engine; a missing
  chosen scanner fails loud (CLAUDE.md §8), never silently no-ops.
- Windows remote privesc *battery* expansion (AC4 is **Linux**-scoped per D4; the
  Windows compact-probe/`Invoke-PrivEscEnum` set is unchanged this effort).

## Phase 3 — Sprint map (skeleton; detail in the plan doc)

- **S1 — `aranum sweep` front-door + discovery** (G1, G2; AC1–AC3, AC8-report).
  New `sweep` subcommand: `creds + (CIDR|nmap-file|list) → nmap discovery (when
  needed) → inventory.json → local-enum (single pass, existing collectors) → one
  report chain`. No recursion, no new battery. Shippable/testable/revertable alone.
- **S2 — deeper per-host yield + credential harvesting** (G6, G3; AC4, AC5-harvest).
  Wire the expanded Linux privesc battery into the remote sweep; add a harvester
  that parses SSH keys / scraped secrets / NT hashes out of the per-host enum tree
  into a normalized, deduped, `chmod 600` credential store. No propagation yet —
  ships the store as an artifact.
- **S3 — recursion engine** (G4, G5, G7; AC5-propagate, AC6, AC7, AC8-waves).
  Fixed-point wave loop behind `--propagate`: re-plan skipped/new hosts with
  harvested creds, governed by a count-based lockout accountant, recorded in a
  resume ledger, until no new access. Capstone.

Each sprint: own branch off the previous integrated tip, own base-SHA baselines
(S1 at `19beab7`; S2/S3 deferred to their Phase 6 per Rule 3), own exit criteria,
test card, rollback. Detail, alternatives, test plans, and baselines go in
`docs/plans/PLAN-003-03DEC2026-recursive-enum-sweep.md`.
