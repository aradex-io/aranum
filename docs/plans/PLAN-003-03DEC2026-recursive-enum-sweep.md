# PLAN-003 — robust, iterative, recursive enumeration sweep (03DEC2026)

**Path:** full dev-methodology cycle (multi-item, cross-module, new CLI command,
§9-adjacent). Gap analysis: `docs/research/GAP-ANALYSIS-03DEC2026-recursive-enum-sweep.md`.
**Base SHA:** `19beab776444f65debf4d675fbe2d8ac732adbf8` (main). **Author:** `d0sf3t
<github@aradex.io>`; no attribution trailers; conventional commits scope `network`;
CHANGELOG same-commit; stdlib-only Python 3.9+; `set -uo pipefail` bash.
**Owner constraints (not re-litigated):** D1 full credential propagation · D2 gated
+ lockout-aware reuse · D3 new `aranum sweep` command · D4 expanded Linux battery.

## Phase 4 — Research (cited, on-disk first)

- **`local-enum.py`** (`aranumtoolkit/network/local-enum.py`) is the reusable per-host
  access engine: `load_inventory()` reads `nmap-parse.py --json` → `HostSpec`
  (ip, ports→`via`, inferred OS, winrm_port); `plan_host()` builds the ladder
  (linux `ssh`; windows `winrm→ssh→exec`); `resolve_cred()` picks host→`*`→default;
  `execute_plans()` groups by cred and runs `bulk-enum-linux.sh`/`-windows.py
  --with-posture`; per-host `_meta.json`/`SKIPPED` saved in the bulk layout. **Reuse
  wholesale** — the sweep orchestrates it, does not reimplement it. Its `main()` is
  importable (hyphenated filename → load via `importlib`, as it already loads its own
  siblings). **Verified** by read this session.
- **`auto-enum.sh`** requires `-i <nmap-output>`; it does **not** scan a CIDR. So the
  front-door runs nmap itself. `nmap` is installed (`/usr/bin/nmap`); `masscan` is
  **not** → nmap is the engine, missing scanner fails loud (CLAUDE.md §8). Verified.
- **`nmap-parse.py`** `<input> --json` → inventory envelope (`schema_version "1"`,
  `entries[]` of `{ip,port,proto,state,service,product,…}`) — exactly what
  `local-enum.load_inventory()` consumes. The discovery→access seam already exists;
  the sweep supplies the nmap run that produces `<input>`. Verified.
- **`bulk-enum-linux.sh`** `--with-posture` builds `_payload.sh` = `( <linenum-fast> )
  </dev/null` + `<host-posture>`, piped over SSH stdin (never lands on disk). The
  expanded battery (G6) plugs in here as additional stdin-isolated `( <script> )
  </dev/null` segments. Verified (lines 304–318).
- **Harvest sources (on disk):** `standalones/linux/juicy-files-hunt.sh` (finds
  readable keys/configs), `standalones/passwords/password-scrape.sh` (weak-pw +
  secret key-terms, TSV/CSV), `standalones/linux/*` battery, and the windows
  `winenum.txt` (`whoami /priv`, cached/LSA material). `ssh-key-triage.py` already
  inventories **operator-held** keys → reused as the *validator* for harvested keys,
  not the harvester.
- **Lockout accountant (recorded):** purplesploit `core/reuse_campaign.py::
  LockoutAccountant` — deterministic, **count-based**: skip a cell at threshold-1
  attempts/account, halt that account on an observed lockout string; zero inference.
  Port the pattern (not the code — different repo). aranum already recognizes the
  `AUTH_LOCKOUT` string set (`local-enum.AUTH_LOCKOUT_RE`, `report.py` auth_outcomes).
  See memory [[plan002-interop-state]].
- **`iterative-enum.sh` (G8)** — mine its default-cred/FS-scrape logic into the S2
  harvester; do not re-wire the old `ENUM_*`-env script (the graph flagged those vars
  as orphaned). document-and-move-on.
- **Online:** none required; discovery uses the installed nmap, verified by `--help`
  at run time rather than a doc's version claim.

## Phase 5 — Plan

### S1 — `aranum sweep` front-door + discovery  (closes G1, G2; AC1–AC3, AC8-report)

**Problem.** No single command takes `creds + (CIDR|nmap-file|list)` to a finished
per-host enumeration + report. Operators must hand-run nmap, then `aranum run --local`.

**Decisions (open → weighed):**
- **D-S1.1 Where discovery lives.** (a) a sweep-owned discovery step that shells to
  nmap → XML → `nmap-parse --json`; **(b)** teach `auto-enum.sh --cidr`. → **Choose
  (a).** auto-enum stays single-responsibility (service dispatch from an inventory);
  the sweep owns "range→inventory". *Flip if* operators want CIDR scanning available
  outside the sweep — then promote the step into a shared helper.
- **D-S1.2 Command surface.** (a) new module `aranumtoolkit/network/sweep.py` invoked
  by `aranum sweep`; (b) pure arg-munging inside `aranum.py`. → **Choose (a)** — a
  real, unit-testable module; `aranum.py` only adds the `sweep` dispatch row (mirrors
  every other subcommand). 
- **D-S1.3 nmap flag set.** Default `nmap -Pn -sV --top-ports 1000 -oX <xml>` over the
  CIDR/list (service/version needed for OS + `via` inference); operator override via
  `--nmap-args "<...>"` and `--ports`/`--top-ports`. Rationale: `-sV` is what
  `infer_os()`/`VIA_BY_PORT` consume; `-Pn` because engagement hosts often drop ping.
  *Alternative* `-sS` SYN (needs root) — not defaulted; passed through if the operator
  supplies it. **No host-discovery-only mode by default** (we need ports).
- **D-S1.4 list input.** A plain host list has no ports → run the same nmap service
  scan over the listed hosts (consistent with the CIDR path). A `.xml/.gnmap/.nmap`
  file skips scanning and parses directly. Input kind auto-detected (file exists +
  extension → nmap-file; contains `/` or a range → CIDR; else host list), overridable
  with `--input-kind {cidr,nmap,list}`.

**Sub-components / files / contracts / failure modes:**
- `aranumtoolkit/network/sweep.py` (new): `main(argv)`; input classify → `discover()`
  (shells nmap when needed, writes `<out>/discovery/scan.xml` + `inventory.json`) →
  invoke `local-enum.main(["--from-inventory", inv, "--creds"/-u/-p/..., "-o", out, …])`
  → invoke the existing report chain over `<out>`. **Contract:** output tree is the
  bulk layout `local-enum` already writes + `discovery/`. **Failure modes:** nmap
  missing → exit 2 loud; nmap exits nonzero → keep partial XML, surface rc, continue
  only if ≥1 host parsed; empty inventory → clear "no reachable services" message, rc 0.
- `aranum.py`: add `"sweep": ("python", _script_path("sweep.py"))` to `_COMMANDS` and
  a help row. **Contract:** additive; no existing subcommand changes.
- **§9:** discovery is read-only scanning; access uses only existing gated transports.
  No new write path. Creds never echoed (reuse `local-enum`'s masking).

**Test plan (Phase 7):**
- *Regression surface:* `aranum.py` dispatch tests, `test_nmap_parse.py`,
  `test_local_access.py` (unchanged behavior). 
- *New behavior (AC1–AC3):* hermetic `tests/test_sweep.py` — (i) `--input-kind nmap`
  with a fixture `.gnmap` + `--dry-run` drives discovery=skip and emits the
  `local-enum` PLAN rows (no socket opened); (ii) input classifier unit tests
  (cidr/nmap/list) ; (iii) nmap invocation is **built but not executed** under
  `--dry-run` and asserted (argv contains `-sV -oX`), with a **stubbed nmap** on PATH
  for a non-dry hermetic run that asserts `discovery/inventory.json` is produced and
  handed to `local-enum`. 
- *New gate (REVISED per REVIEW-013 F6):* the capability itself is the gate — proven RED
  by **base-SHA failure**: at `19beab7` `aranum sweep …` exits "unknown command" and the
  stubbed-nmap→inventory→`local` hand-off does not exist; the new `test_sweep.py` cases
  (4) + (6) **fail at base SHA and pass after**. Do **not** use a manufactured expected-PLAN
  omission as the RED proof (it is an artificial failure, not an absent-capability proof).
- *Failure mode:* stub a missing nmap (`PATH=`) → assert exit 2 + loud message.

**Baselines (captured at base SHA `19beab7`, before any code change — DONE):**
- Regression manifest: `python3 -I -m pytest aranumtoolkit/tests/ -v --tb=no` @
  `19beab7` → **672 passed / 5 skipped / 1 failed**; raw:
  `docs/test-strategy/raw/sweep-base-19beab7/pytest-verbose.txt`.
  **PRE-2 (pre-existing, out of scope):** `test_dispatcher_contract.py::
  TestDispatcherContract::test_hints_optional_dispatchers[winrm]` SUBFAILs **only under
  the contended full-suite run**; **passes in isolation** (19 subtests). Flaky under
  resource contention (`enum-winrm.sh`), present at base, not caused by this effort —
  compared by **signature** in Phase 7(a), never absorbed into a sprint.
- Benefit baseline: `aranum sweep` → "unknown command" (capability absent). measured.

**Rollback:** delete `sweep.py` + revert the one `aranum.py` row; purely additive.

### S2 — deeper per-host yield + credential harvesting  (closes G6, G3; AC4, AC5-harvest)

**Problem.** The remote Linux sweep runs only `linenum-fast` + `host-posture`, and
nothing turns enumeration output back into reusable credentials.

**Decisions (open → weighed):**
- **D-S2.1 Battery wiring (G6).** (a) extend `bulk-enum-linux.sh --with-posture` payload
  to append the battery segments; **(b)** a new `--battery` flag on `bulk-enum-linux.sh`
  selecting the extra scripts. → **Choose (b)** — keep `--with-posture` byte-stable
  (its contract is tested), add an **opt-in `--with-battery`** that appends read-only
  enumeration segments as `( <script> ) </dev/null`. Battery set (from
  `standalones/linux/`): `pwnkit-check, looney-check, overlayfs-check, capabilities-enum,
  writable-files, group-enum, sudo-enum, suid-gtfobins, cron-enum, apt-source-check,
  io-uring-check, namespaces-check, container-detect, proc-hardening-check, imds-check`,
  **plus the harvest producers** `creds-hunt` + the bounded key extractor and
  `password-scrape.sh` (which gains the `HARVEST|` emission — see D-S2.2). `sweep`/
  `local-enum` pass `--with-battery` through. *Flip if* payload size over SSH becomes a
  problem → ship a curated subset. The implementer **must verify each added segment is
  read-only** (no write/network syscalls) before including it — asserted in the battery
  test. **Each script already uses `set -uo pipefail`.**
- **D-S2.2 Harvest mechanism (G3) — FLIPPED per REVIEW-013 F3.** Original plan chose
  "(a) parse existing output". **Rejected on review evidence:** the existing collectors
  have **no matching producer** for reusable secrets — the battery omitted
  `password-scrape.sh`; `juicy-files-hunt.sh` prints *filenames + sample lines*, not
  complete private-key blobs (juicy-files-hunt.sh:52); and `Invoke-PrivEscEnum.ps1`
  reports credential *presence*, not NT hashes/`$krb5*$` (Invoke-PrivEscEnum.ps1:273).
  Parsing them would let synthetic fixtures pass while no real sweep ever produces the
  records. → **Choose (b): structured collector emission now — a versioned JSONL stream, NOT a
  pipe line (REVIEW-014 N2).** A `POSTURE|`-style pipe line cannot carry a complete
  multiline private key or a delimiter-bearing secret and has no record provenance. Each
  producer appends to a dedicated per-host **`_harvest.jsonl`** (schema `harvest-1`): one
  record `{kind: key|password|nthash, user, auth_scope, principal, secret_b64 (base64,
  length-bounded), source_host, source_path, confidence}` — secret **bytes base64-encoded**
  so multiline/binary/delimiter content is carried safely; strict schema validation on read.
  Emitted by:
  - `password-scrape.sh` **wired into the battery**, extended to append a `password` record
    for credential tokens it already finds (its TSV content is the source) **only when a
    principal can be bound** (else evidence-only, see D-S2.3/N1);
  - a **bounded multiline private-key extractor** (new, in `juicy-files-hunt.sh` or a small
    `creds-hunt.sh` sibling) that appends a `key` record with the **complete** key blob
    (base64, size-bounded) for keys the compromised user can read;
  - config/unattend-embedded creds/hashes found in **readable** files → `password`/`nthash`
    records.
  **§9 boundary (sharpened):** harvesting collects credentials **found lying in readable
  artifacts** only. It does **NOT** add active credential dumping — no secretsdump, no
  SAM/LSASS/DRSUAPI extraction. That is credential theft beyond aranum's enumeration
  mandate and is **out of scope**; the earlier "NT-hash via Invoke-PrivEscEnum" idea is
  dropped. `aranumtoolkit/network/harvest.py` reads + schema-validates the `_harvest.jsonl`
  records out of the enum tree (pure/deterministic/forgiving — a bad record is skipped,
  never raises) into the store — and a test drives the **real collector output** through
  `harvest_tree()` into a `Cred` the S3 adapter consumes (producer↔consumer proven, not
  stubbed), with forged / delimiter / multiline / oversized-secret cases asserted.
- **D-S2.3 Store format + identity binding + secret containment (REVIEW-014 N1/N3).** The
  promoted store `<out>/harvested/creds.jsonl` — one record per credential:
  `{kind, user, principal, auth_scope (local|domain|machine|unknown), secret_ref, domain,
  source_host, source_path, confidence, bound (bool), discovered_wave}`. **Untrusted
  provenance (REVISED — REVIEW-017 structural):** a host that may be compromised controls its
  producers' output, so **no producer-asserted field grants usability** — `harvest.py` strips
  the untrusted `credential_type`/`os_auth_proof`/`bound` claims and stores **every** harvested
  record as `usable=False` evidence with its `source_host`, deriving an account/authority
  *shape* only for classification. Nothing harvested is auto-tried by default; S3 consumes
  harvested creds only under the explicit `--propagate-harvested` gate (D-S3.2). Service/DB/
  HTTP/connection-string secrets are always evidence. (This supersedes the earlier `bound:true`
  label model, which the round-2 re-audit showed was forgeable.) **Secret containment
  (N3):** the whole sweep output tree is created **mode 0700 before collection**; key files
  are copied into `<out>/harvested/keys/<sha>` (mode 600), the store file is `chmod 600`;
  after promotion the harvester **redacts the raw secret bytes from the ordinary enum
  artifacts** (`linenum.txt`/`_harvest.jsonl` source lines) so a reusable secret lives only
  in the mode-600 store, not in world-/group-readable output. Store maps to the
  `local-enum.Cred` shape (+ `auth_scope`) so S3 loads bound records directly. Dedup on
  `(kind, principal, auth_scope, secret)`.

**Sub-components / files / contracts / failure modes:**
- `bulk-enum-linux.sh`: add `--with-battery` (payload append only; default off; posture
  payload unchanged when off). Contract additive. Failure mode: a battery script
  missing → warn + skip that segment, never abort the host.
- `aranumtoolkit/network/harvest.py` (new): `harvest_tree(out_dir) -> list[dict]`
  (pure/deterministic/forgiving — a malformed file yields `[]`, never raises; mirrors
  `report.py` promoter discipline). Writes `creds.jsonl`. **§9:** reads only files the
  sweep already produced; copies a discovered key into the operator's own output tree
  (not a target write, not exfil); no network.
- `local-enum.py`/`sweep.py`: pass `--with-battery` through; call `harvest_tree` after
  a wave (S2 ships it as a **post-run artifact**; S3 consumes it).

**Test plan (REVISED per REVIEW-013 F3/F6 — producer↔consumer proven):** seed a fixture
filesystem (`tests/fixtures/harvest/root/`) with a readable private key, a log line with
a scraped password, and a config file with an embedded cred. **Run the real collectors**
(`password-scrape.sh`, the key extractor) against it, capture their **actual `HARVEST|`
output**, and feed THAT through `harvest_tree()` → assert the exact `Cred` records
(kind/user/secret/scope/source). This is a collector→harvester **integration** test, not
a hand-authored fixture (closes the "vacuous fixture" gap). Also: a multiline key blob is
extracted whole (bounded); a malformed/empty file → `[]` no raise; dedup collapses the
same secret seen twice; the store file is mode 600, dir 0700. Battery:
`test_bulk_enum_linux_battery.py` asserts `--with-battery` appends the segments to
`_payload.sh`, `--with-posture` alone is byte-identical to base, and each segment is
read-only (no write syscall patterns). **New gate (base-SHA RED):** at the S2 base SHA no
`HARVEST|` producer exists and `harvest_tree()` yields 0 creds on the seeded tree;
after S2 it yields the key+password+embedded-cred records. RED = the base-SHA run.

**Baselines:** deferred to S2 Phase 6 (branches off S1 tip) per Rule 3 — capture the
pytest manifest at S1-integrated SHA + the harvest benefit baseline (0 creds harvested)
immediately before S2's first edit.

**Rollback:** revert branch; `--with-battery` default-off and `harvest.py` additive.

### S3 — recursion engine  (closes G4, G5, G7; AC5-propagate, AC6, AC7, AC8-waves)

**Problem.** The sweep is single-pass; harvested creds are never re-applied; there is
no lockout governor and no resumable state.

**Decisions (open → weighed; REVISED per REVIEW-013 F1/F2/F4/F5):**
- **D-S3.1 Recursion model.** **(a) wave-based fixed point** — plan→run→harvest→expand
  owned-set→re-plan→repeat until a wave gains no new owned host AND no new credential, or
  `--max-waves` hit; (b) event-driven queue. → **Choose (a)** — deterministic, bounded,
  resumable, testable. Termination is by **no-change detection** (owned-set and
  cred-set both unchanged), with `--max-waves` only a hard safety cap, not the stop
  condition.
- **D-S3.2 Execution model — NOT wholesale `local-enum` (F4).** The wave engine drives a
  **`cred_id × unowned-host` cell matrix**, each cell an **isolated** access attempt
  (its own artifact dir, so a retry never overwrites a prior host dir), with the cell's
  `_meta.json` outcome **ingested immediately**. **Ownership predicate = {`OK`,
  authenticated `REMOTE_ERR`}** (REMOTE_ERR means auth succeeded but the collector erred
  — the host IS owned). Targets = **every discovered-but-unowned host, including prior
  `AUTH_FAIL` hosts** (the prime reuse candidates) — not only `SKIPPED(no-credentials)`.
  Each cell uses **one stable credential** (no `resolve_cred` merge-to-first collapse);
  the matrix enumerates every untried `cred_id` per host. Owned hosts are never re-hit.
  **Eligibility (REVISED — REVIEW-017 structural):** operator-supplied creds (`--creds`/CLI)
  are the trusted auto-propagation set under `--propagate`. **Harvested creds are untrusted
  provenance** (a host that may be compromised controls what its producers emit, so no
  producer label/tag authenticates origin): `harvest_tree()` returns every harvested record
  as **`usable=False` evidence by default**, and they enter the cell matrix **only** under a
  separate explicit **`--propagate-harvested`** gate (off by default), tagged with their
  `source_host`, still lockout- and scope-bounded. This removes the forgeable-label→auto-spray
  class structurally (supersedes the earlier REVIEW-014-N1 `bound:true` label model). Service/
  DB/HTTP/connection-string secrets are always evidence-only. **One transport per cell (REVIEW-014 F1-residual):** a propagation
  cell dispatches a **single** transport (`--transport winrm`, then — if unowned — a
  separate `--transport ssh` cell), each reserved + journaled **before** dispatch; the
  engine's opaque multi-transport fallback is not used inside a propagation cell, so one
  cell = one wire attempt = one reservation.
- **D-S3.3 Lockout governor (G5) — fail-closed (F1).** Per **normalized `(scope,account)`**:
  `--lockout-threshold K` is the **operator-supplied, known** AD/local policy threshold;
  the accountant allows at most **K−1 failed** authentications/account and **halts** that
  account on any observed `AUTH_LOCKOUT` string. For an account whose threshold is
  **unknown, propagation fails closed** (that account is not sprayed) unless the operator
  passes an explicit threshold — there is **no guessed default** (zero inference means we
  do not invent a safe number). Budget is **reserved atomically before each real
  password/hash authentication**. Because each propagation cell is a **single transport**
  (D-S3.2), one cell = one reservation; the WinRM and SSH attempts against a host are two
  separate cells → two reservations, so the count matches real wire attempts without any
  opaque in-engine fallback. Propagation **serializes per account** (different accounts
  still run in parallel) so a reservation is always taken-then-resolved before the next
  attempt for that account. *Alternative* time-based backoff — rejected (can't read policy
  offline). Accountant lives in `aranumtoolkit/network/lockout.py` (pure).
- **D-S3.4 Gate + scope + new-host discovery (F5).** Propagation runs **only** under
  `--propagate`; without it the sweep is the S1+S2 single pass. New-host discovery is
  **default OFF**; `--rediscover` rescans **only the original authorized CIDR/list**
  between waves and unions the resulting inventory — candidate hosts are **rejected if
  outside the operator's original declared scope** (never widen scope). Harvested-cred
  auth uses only existing gated transports (§9 unchanged — authentication, not a write).
  `--max-waves` (default 4) + per-host `--host-timeout` bound wall-clock.
- **D-S3.5 Attempt journal + ledger (G7) — restorable + fail-closed (F2).** State is an
  **append-then-finalize attempt journal**, written **before dispatch** (reservation
  recorded) **and after outcome** (not only per wave): each entry
  `{cred_id, scope, account, host, transport, reserved:bool, outcome, failure_count,
  owned_wave}`, plus the derived `owned`, `lockout_halted`, `discovered` sets. On resume
  the accountant is **reconstructed from the journal**; an **unresolved reservation is
  treated pessimistically** (counted as a used attempt). A **corrupt journal under
  `--propagate` fails closed** (operator must pass `--reset` to start fresh) — never a
  silent fresh start that re-hits hosts and resets lockout history. Atomic writes.

**Sub-components / files / contracts / failure modes:**
- `sweep.py`: the wave loop + `--propagate`/`--max-waves`/`--lockout-threshold`.
  **Contract:** without `--propagate`, byte-identical to S1+S2 behavior.
- `aranumtoolkit/network/lockout.py` (new): `LockoutAccountant` (pure, count-based,
  `allow(account)->bool`, `record(account, outcome)`). Unit-tested in isolation.
- Journal read/write in `sweep.py` (atomic write helper reused). Failure mode
  (REVIEW-014 F2-residual): a corrupt journal under `--propagate` **refuses and exits**
  with a message to pass `--reset` — it never silently starts fresh (which would re-hit
  hosts and reset lockout history). Without `--propagate` there is no journal dependency.
- **AC8 report accounting:** emit a `sweep-summary.json` + a section the existing report
  renders (waves, owned-per-wave, propagated creds count, lockout-halted accounts).

**Test plan (REVISED per REVIEW-013 F1/F2/F4/F6):**
- `tests/test_lockout.py` (pure unit): at **K=3, exactly two** failing authentications
  are allowed and the **third is blocked** (K−1 boundary, not "4th"); an observed
  `AUTH_LOCKOUT` string **halts** the account immediately regardless of count; an account
  with **unknown threshold fails closed** (not sprayed); a reservation that is taken but
  whose outcome is unresolved counts as a **used** attempt. Concurrency: two accounts run
  in parallel but **one account's** WinRM-then-SSH fallback consumes **two** reservations
  (wire-attempt granularity), proven with a per-attempt reservation counter.
- `tests/test_sweep_recursion.py` (hermetic, stubbed cell executor): 2-host inventory, B
  initially **unowned/AUTH_FAIL**; wave 1 owns A (cred harvested), wave 2 reuses A's cred
  to own B (proving **AUTH_FAIL hosts are retried** and **REMOTE_ERR counts as owned**),
  wave 3 no-change → **fixed point detected and loop stops on the first no-change wave,
  strictly before `--max-waves`**; `--propagate` off → byte-identical single pass; each
  retry writes an **isolated** artifact dir (no overwrite); a user with **two secrets** is
  tried as two cells (no merge-to-first). `--rediscover`: a host absent from the initial
  inventory but in the authorized CIDR enters a later wave; an out-of-scope candidate is
  rejected.
- Resume (`tests/test_sweep_resume.py`): a journal written **before dispatch** lets a
  simulated crash mid-wave resume without re-sending a completed attempt; a **corrupt
  journal under `--propagate` fails closed** (requires `--reset`); the accountant's
  failure counts are **restored** from the journal on resume; owned hosts are skipped.

**New gates (base-SHA / falsification REDs, per F6):**
1. **Lockout cap** — RED by a mutation that lets the **third** failing attempt through at
   K=3 (the correct boundary falsifier), and separately by removing the unknown-threshold
   fail-closed (an unknown account then gets sprayed).
2. **Fixed-point detection** — RED by removing the no-change check: the two-host fixture
   must then run to `--max-waves` instead of stopping at the first no-change wave (assert
   the **wave count at stop < max-waves**, so the cap is not what stopped it).
3. **Resume integrity** — RED by (a) a re-run re-enumerating an owned host (missing
   owned-skip), and (b) a corrupt journal silently starting fresh instead of failing
   closed (missing fail-closed). Mutations run in a disposable worktree; record RED→GREEN.

**Baselines:** deferred to S3 Phase 6 (branches off S2 tip) per Rule 3.

**Rollback:** `--propagate` default-off; `lockout.py` + ledger additive; revert branch.

## Phase 5 — Peer-review gate

Independent cyber peer (Daybreak Blue `gpt-daybreak-blue-latest`, `xhigh`), file
handoff, non-interactive. Declared out-of-scope repeated in the prompt (tool-hardening,
desktop transports, new write behavior, masscan, Windows battery).

**Round 1: DONE — verdict REVISE, 3 BLOCKER + 3 HIGH, all accepted + folded above.**
Record: `docs/review/REVIEW-013-03DEC2026-plan003-peer-round1.md`. Outcome:
- **S1 gate GREEN** — no S1 design finding (nmap-parse→local-enum connection and
  `local-enum.main()` single-pass reuse confirmed sound); only F6's S1 RED-proof method
  was corrected. **S1 executes now.**
- **S2 + S3** — the BLOCKERs were structural (harvester-without-producer, lockout
  non-safety, non-restorable state, `local-enum`-as-recursion-executor). Revised above.

**Round 2: DONE — verdict REVISE; F3/F4/F5/F6 CLOSED, F1/F2 residuals + 3 new (1 BLOCKER,
2 HIGH) all folded.** Record: `docs/review/REVIEW-014-03DEC2026-plan003-peer-round2.md`.
New points folded: identity-binding so only `bound` creds propagate (N1); a versioned
`_harvest.jsonl` stream with base64 secret bytes instead of a pipe line (N2); 0700 output
tree + secret redaction from ordinary artifacts (N3); one-transport-per-cell reservation
(F1-residual); corrupt-journal fail-closed everywhere (F2-residual). **Decision:** round-2
fixes are deterministic applications of the reviewer's prescriptions, so the S2/S3 design
is **settled for execution — no round-3 plan review**; the S2/S3 **diff audits** are the
gate, and any recurrence of N1–N3/F1–F2 in a diff escalates per the 3-round rule. No
blocker/high unresolved before S2/S3 Phase 6.

## Phase 8 — Benefit (pre-registered)

Capability acceptance (this is new capability; the "metric" is AC coverage + the
recursion demonstration), measured on a hermetic multi-host fixture:

| metric | baseline @19beab7 | target | harness |
|---|---|---|---|
| `creds+CIDR` → report in one command | absent (no `sweep`) | AC1–AC3 pass | `test_sweep.py` + a stubbed-nmap hermetic run |
| remote Linux privesc battery depth | 2 collectors | +≥8 battery scripts on the wire | `test_bulk_enum_linux_battery.py` |
| creds harvested from enum output | 0 (no harvester) | key+password+nthash kinds parsed | `test_harvest.py` |
| recursion to fixed point | single pass | owns host B via host-A cred in a later wave; terminates | `test_sweep_recursion.py` |
| lockout safety | none | ≤threshold−1 attempts/account; halt on lockout | `test_lockout.py` |
| resume idempotency | re-runs everything | owned hosts skipped on re-run | `test_sweep_recursion.py` |

Regression gate (Phase 7a) vs the `19beab7` manifest, PRE-2 compared by signature.
Combined effort number re-measured after S1–S3 integrate. PR/merge per CLAUDE.md after
each sprint's Phase 8; record each merge SHA here.

## Goal extension (03DEC2026) — S4, S5, release

Session goal added items beyond the sweep mechanism (S1–S3): docs refresh, a manual
CLI walkthrough with UX/functionality improvements, and a release cut. These sequence
**after** S1–S3 (you cannot document or walk through commands that are not built yet).
Each gets its own Phase-6 independent diff audit regardless of this plan-level review.

### S4 — docs / help / README refresh  (short path)
**Problem.** README, `USAGE.md`, per-tool docs, and `aranum`/`local-enum`/`sweep`
`--help` must reflect the new `sweep` command, `--with-battery`, harvesting, and
`--propagate`/lockout/resume. CLAUDE.md §10 also requires touched sub-tool READMEs to
move with behavior.
**Scope.** `README.md` (add a "Recursive sweep" section + the one-command example),
`USAGE.md`, `aranumtoolkit/docs/` (an ADR-008 for the sweep + a short sweep guide),
`standalones/*/README.md` only where S2 changed behavior, and every new `--help`/epilog
string. No code-behavior change. **Exit:** docs describe the shipped behavior exactly;
every documented flag exists (a doc/flag cross-check script is the S4 gate); `make test`
green. **Audit:** codex doc-accuracy pass against the real `--help` output. **Rollback:**
revert branch (docs only).

### S5 — CLI walkthrough → UX / functionality improvements  (discovery → plan → implement)
**This sprint's content is discovered, not pre-specified.** Run every aranum subcommand
(`plan, run, report, dashboard, merge, iter, bulk-linux, bulk-windows, ssh-triage,
ssh-key-triage, local, sweep, queue, version, selftest, deps-check`) against the
hermetic fixtures / `--dry-run` / localhost `--self`, capture each command's real output,
and record friction in a dated walkthrough doc (`docs/reviews/CLI-WALKTHROUGH-<date>.md`)
as its own Phase-1 inventory (IDs, evidence = the captured output). Then triage those
findings (UX: confusing help, inconsistent flags, poor error messages, missing progress;
functionality: missing-but-expected capability), plan the worthwhile ones (VALUE GATE —
skip cosmetic churn), and implement them as sub-sprints with the same execute→audit→test
loop. **Exit:** walkthrough doc complete; every P0/P1 UX/functionality finding either
fixed+tested or explicitly deferred with a reason; `make test` green. **Delegation:** a
subagent runs the walkthrough and drafts the findings doc; I triage and gate; a subagent
implements accepted fixes; codex audits.

### Release cut (after S1–S5 integrate)
Per CLAUDE.md §5/§6 and memory [[aranum-fp-ad-local-effort]] (v0.35.0 was already the
pending next-minor): roll `[Unreleased]` CHANGELOG entries into a dated `[v0.35.0]`
block, bump `VERSION`, annotated tag `v0.35.0`, PR/merge, push tag. MINOR bump (new
`sweep` command + new capabilities, no breaking CLI change). Use the `/version-bump`-style
discipline but aranum has no plugin manifest — it is VERSION + CHANGELOG + tag. Final
effort-level Phase 8 benefit table (AC coverage across S1–S3 + UX deltas from S5) recorded
before the tag.

**Delegation DAG (orchestrator view):** S1 impl→audit→merge · S2 impl→audit→merge ·
S3 impl→audit→merge · S4 docs→audit→merge · S5 walkthrough→triage→impl→audit→merge ·
release. Author = Claude subagent; auditor = Codex (independent family); integrator = me.

## Phase 8 — OUTCOME (measured, 03DEC2026) + merge ledger

All five sprints shipped to `main` (local FF merges; pushed + tagged at release). Each
sprint: Codex-implemented → independent Codex-Sol diff audit (9 audit rounds total across
S1–S3, catching real §9/injection/lockout defects) → full regression verified by the lead
→ merged. Regression grew 672→768 passing (0 failures), PRE-2 (flaky winrm) compared by
signature throughout.

| AC | target | outcome |
|----|--------|---------|
| AC1 CIDR → report in one cmd | present | `aranum sweep <cidr>` runs nmap discovery → inventory (test_sweep) |
| AC2 nmap-file / host-list front door | present | input classifier + `--input-kind` (test_sweep) |
| AC3 OS-aware access + local save | present | reuses local-enum ladder; bulk layout per host |
| AC4 expanded Linux battery | +15 read-only collectors | `--with-battery` (test_bulk_enum_linux_battery) |
| AC5 harvest + propagate | present, **untrusted by default** | `_harvest.jsonl`→store; `--propagate` (operator creds), `--propagate-harvested` (off) |
| AC6 lockout-safe reuse | fail-closed K−1 | `lockout.py`; unknown policy sprays nothing (test_lockout) |
| AC7 resumable/idempotent | present | tamper-evident journal + run lock + reconcile (test_sweep_resume) |
| AC8 one report + wave accounting | present | shared report chain + `sweep-summary` section (report.py) |

Beyond-plan UX (S5): consistent `aranum <subcmd>` help with no install-path leak; `sweep`
showcased in top-level help.

**Merge ledger (rollback points):** S1 `ec333ab` · S2 `51247c7` (feat) `c124e5e` (docs) ·
S3 `10c2a05` (feat) `b558e95` (docs) · S4 `919ff52` · S5 `9e82afb` (feat) `10bd1f9` (docs) ·
release `v0.35.0`.

**Reviews:** REVIEW-013/014 (plan, 2 rounds) · 015 (S1) · 016/017 (S2, incl. structural
untrusted-harvest escalation) · 018/019 (S3, incl. structural journal tamper-evidence) ·
CLI-WALKTHROUGH (S5). All blocker/high resolved or structurally superseded; documented
residual = operator-local journal tampering (= host compromise, out of the accountant's
threat model).
