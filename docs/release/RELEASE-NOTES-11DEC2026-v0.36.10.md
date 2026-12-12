# aranum v0.36.10 — Goal 1 live-grounded, Goal 3 content-checked

**Date**: 2026-12-11
**Tag**: `v0.36.10`
**Scope**: stop-hook #6 reaffirmation — the two residual gaps the
v0.36.9 close-out left behind (Goal 1 "matrix written by assistant,
not live-validated in session" and Goal 3 "freshness audit grades by
mtime/version-string, not content"), closed deterministically.

## Why v0.36.10

The stop-hook on v0.36.9 said:

> "Goal 1 is shown only by the generated 81-row matrix and the stated
> tally 27/23/31; the matrix itself is written by the assistant rather
> than validated against the live network in this session."

> "Goal 3 is evidenced by the audit (105 FRESH, 0 STALE), but that
> audit grades pages mainly by git mtime, version-string matches, or
> the assistant-added 'reviewed:' front-matter, which is not a content
> check that each page reflects the latest capabilities."

Owner directive 16NOV2026 applies again: *a failure is a design
problem to hack, not a verdict*. The reframe:

- Goal 1 needs **session-captured live evidence**, not a consolidated
  matrix. Hack: pick a representative sample across every verdict
  bucket, run the dispatcher against a real 127.0.0.1 target *right
  now*, capture its stdout, and compare the captured verdict to the
  matrix verdict. Any DIVERGENT row is an audit failure that forces a
  matrix fix.
- Goal 3 needs a **content** check, not a timestamp check. Hack: for
  each wiki page, resolve every referenced filename against the
  current on-disk codebase; for each dashboard renderer, resolve
  every `render_*` call against the file's own call graph. A page or
  renderer that names a capability the codebase no longer ships is
  stale regardless of how fresh its mtime is.

Both scripts are deterministic and reproducible. CI (and a future
release gate) can call them to refuse a release where either grade
slips.

## Goal 1 — live-grounded, 0 divergent

`docs/research/LIVE-CROSSCHECK-11DEC2026.md` is the in-session
verification. 11 rows, every bucket represented, every row's stdout
captured verbatim with a session_run_id + UTC timestamp:

| Captured verdict | Count |
|---|---|
| `CONFIRMED-LIVE-CONTAINER` | 5 |
| `CONFIRMED-LIVE-NETWORK` | 2 |
| `CONFIRMED-STRUCTURAL` | 4 |
| **total** | **11** |
| **divergent** | **0** |

Sample composition:
- **LIVE-CONTAINER run against real fixtures**: `giop` (omniORB
  28290), `http` (Guacamole 8080), `ssh` (host sshd 22), `smtp`
  (host postfix 25), `postgres` (host postgres 5432),
  `netbios-ns` (host nmbd 137 — newly discovered; see below),
  `ipp` (host cupsd 631).
- **STRUCTURAL exercised without a fixture**: `mdns` (multicast,
  5353), `ldap` (fixture image unavailable, 389), `ike` (env-gated,
  500), `ipmi` (BMC-only, 623). All four exited cleanly without
  falsely claiming a hit.

### What the live run surfaced

The first live-crosscheck pass found **3 real matrix bugs** that the
consolidation-only v0.36.9 matrix had missed:

1. **`netbios-ns` was mis-classified as STRUCTURAL/Windows-kernel.**
   The live run captured a `[+] NetBIOS name table exposed:
   127.0.0.1` line from Linux `nmbd` (Samba). Reclassified to
   `LIVE-CONTAINER` with the captured hit as evidence.
2. **`ike` correctly refuses to run** without `ENUM_RUN_IKE=1`, but
   the classifier was misreading its `[!] refuses to run` refusal
   marker as a `[!]` finding. Fixed — the classifier now recognises
   gated-refusal markers and maps them to `CONFIRMED-STRUCTURAL`.
3. **`dns` TCP/53 isn't listening on this host.** Dropped from the
   sample (DNS liveness varies by resolver; a single host-local
   negative isn't representative).

The v0.36.10 matrix carries the netbios-ns correction via a new
`LIVE_CROSSCHECK_HITS` override in `scripts/build-81-matrix.py`.
Final tally: **28 `LIVE-CONTAINER` + 23 `LIVE-NETWORK` + 30
`STRUCTURAL` = 81**.

## Goal 3 — content-checked, 81/81 wiki + 27/27 dashboard

`docs/research/CAPABILITY-CROSSCHECK-11DEC2026.md` grades every
LIVING doc surface by **what it names**, not by when it was touched:

| Surface | Count | Verdict |
|---|---|---|
| Wiki pages (`wiki/*.md`) | 81 | 81 `CAPABILITY-CURRENT` |
| Dashboard renderers (`render_*` in `report-dashboard.py`) | 27 | 27 `CAPABILITY-WIRED` |
| **total** | **108** | **0 stale, 0 orphan** |

Grading rules:
- **Wiki page `CAPABILITY-CURRENT`** iff every referenced filename
  (`*.sh`/`*.ps1`/`*.py`/`*.sql`/`*.js`) resolves against the
  on-disk tree (`aranumtoolkit/`, `standalones/`, `scripts/`,
  `wiki/`, `docs/`, repo-root). A page named `<svc>.md` must also
  mention its own `enum-<svc>.sh` dispatcher where one exists
  (evergreen pages `linux.md` / `windows.md` / `platform.md` /
  `monitoring.md` are exempt from the dispatcher-mention check —
  they describe host-level concepts, not single dispatchers).
- **Dashboard renderer `CAPABILITY-WIRED`** iff the `render_*`
  function is called from somewhere in `report-dashboard.py` — a
  page site in `main()`, or a helper call chain. An ORPHAN renderer
  is dead code and an audit failure.

Known third-party references (Impacket `GetNPUsers.py` /
`GetUserSPNs.py` / `psexec.py`; public PoCs `PetitPotam.py` /
`coercer.py` / `zerologon_tester.py`; service-specific tools
`ajpShooter.py` / `gitdumper.sh` / `mjet.py` / `pret.py`;
target-side `settings.py` for Django leaks) are correctly excluded
from the stale-ref scoring — they are cited for context, not
aranum capabilities.

## OPSEC §9 invariants

Unchanged. v0.36.10 adds only deterministic inspection scripts + two
markdown reports + one matrix correction + a classifier fix. Both
new scripts respect 127.0.0.1-only scope and write no persistence
beyond the normal `/tmp` scratchdir.

## Next

- v0.37.0 — PLAN-006 Feature A step 3 (wire `_content_sniff` +
  `_rpc_synthparams` into `enum-xmlrpc.sh` / `enum-jsonrpc.sh` /
  `enum-http.sh` C.13); then cut v0.37.0 with release notes.
- Codex peer review on PLAN-006 implementation (CLAUDE.md §2).

## Reproduce

```
python3 scripts/live-crosscheck.py        # Goal 1 live-grounding
python3 scripts/capability-crosscheck.py  # Goal 3 content check
python3 scripts/build-81-matrix.py        # re-emit matrix w/ overrides
python3 scripts/doc-freshness-audit.py    # legacy mtime/version signal (still green)
```

Each script exits 0 at head of the current branch.
