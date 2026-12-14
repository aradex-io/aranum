# PLAN-007 Phase 5 — codex-interop split table

**Date:** 14DEC2026
**Branch:** `dev/host-enum-cycle`
**Governing contract:** ADR-008 (f7e1536) + ADDENDUM-01 (f40daf4) +
ADDENDUM-02 (acc441f) + ADDENDUM-03 (947a2b2); rev4 execution brief
(2b47bf9) as superseding rev3 (10734c1) where it speaks.
**Prereq gate:** Mythos round-5 ACCEPT on the four-doc contract (174fb41).
**Supersedes:** The "Sonnet routing per commit" paragraph at the foot of
rev4; rev4 stands in every other respect (§7 immutable file is NOT amended).

## Why a split table

The owner directive was "Resume /codex-interop". That invokes the
codex-interop skill, which requires each artefact to name owner, reviewer
from the other family, disjoint write sets, and a file handoff. This doc
records those four names for every P5 artefact so the 60/40 author
alternation is auditable after the fact.

## Tier classification

- **Tier:** `bulk`. The design is frozen by the 4-doc contract; each
  commit is high-spec implementation. No top-tier reasoning remains.
- **Cyber or not:** cyber in substance (priv-esc toolkit, OPSEC
  invariants matter), but the cyber-top reasoning happened in P4d. S1
  through C33 is implementation of a cyber-reviewed contract.

## Split per stage

| Stage | Commits | Author (model/family) | Reviewer (other family) | Write set | Handoff |
|---|---|---|---|---|---|
| S1 — envelope + wrappers + driver | C1, C2, C3, C4, C5, C6a, C6b, C6c, C7, C9, C10, C11, C12, C13, C14 (15 commits; C8 intentional gap) | **Sonnet in-session subagent** (floor/implement, Claude side) in `.claude/worktrees/sonnet-plan007-s1-envelope` — **pivot from Codex Sol after three BLOCKED/REFUSED launches on cyber-tier content**; see "Pivot history" below | **Codex Sol** (bulk/review, read-only) | `aranumtoolkit/network/{local,bulk}-enum*.py`, `standalones/{linux,windows}/`, `aranumtoolkit/tests/`, `CHANGELOG.md`; **NOT** any dated artefact under `docs/` | `/tmp/aranum-sonnet-s1-brief.md` → Sonnet subagent report → `/tmp/codex-out/aranum-s1-review-<TS>.md` |
| S2 — gates | C15, C16, C17 (3 commits) | Sonnet in-session subagent (floor/implement) in `.claude/worktrees/sonnet-plan007-s2-gates` | Codex Sol (bulk/review, read-only) | `aranumtoolkit/network/`, `aranumtoolkit/tests/`, `CHANGELOG.md` | brief TBD at S1 completion; handoff `/tmp/codex-out/aranum-s2-review-<TS>.md` |
| S2-R — raw-secret silencer sprint | C18 (helper) + C19..C32 (14 emitter-specific; 15 commits) | Codex Sol (bulk/implement) in `.claude/worktrees/codex-plan007-s2r-silencer` branch `codex/plan007-s2r-silencer` (Pattern G bulk offload) | Sonnet in-session subagent spot-check (per codex-interop §2 Pattern G: "spot-check at least one of its claims against the source") | `standalones/{linux,windows}/` emitter scripts, `aranumtoolkit/tests/`, `CHANGELOG.md` | brief TBD at S2 completion; handoff `/tmp/codex-out/aranum-s2r-impl-<TS>.md` |
| C33 — S2 invariant test | 1 commit | Claude main (Opus 4.7, in primary checkout on `dev/host-enum-cycle`) | Codex Sol (cyber-top/review, read-only) — this is the OPSEC invariant test, so it earns the higher review tier | `tests/opsec/` (new dir) + `aranumtoolkit/tests/`, `CHANGELOG.md` | brief TBD at S2-R completion; handoff `/tmp/codex-out/aranum-c33-review-<TS>.md` |

## Alternation tally (codex-interop §2 pattern C)

| Role | Codex | Claude |
|---|---|---|
| Author | S1 (15) + S2-R (15) = 30 commits | S2 (3) + C33 (1) = 4 commits |
| Review | S2 (3 commits) + C33 (1 commit) = 4 reviews | S1 (15) + S2-R (spot-check) = 2 reviews |

**Post-pivot** (after Codex refused S1 authoring on cyber-safety grounds):

| Role | Codex | Claude |
|---|---|---|
| Author | S2-R (15) = 15 commits | S1 (15) + S2 (3) + C33 (1) = 19 commits |
| Review | S1 (15) + S2 (3) + C33 (1) = 19 reviews | S2-R (spot-check) = 1 review |

Author split is now 15 Codex / 19 Claude — closer to the 60/40 target the
skill recommends. Review split is Codex-heavy, which is appropriate given
Codex's reviewer-willingness vs author-refusal pattern on cyber-tier work.

Hard rule 1 (reviewer-never-author-family) is honoured on every stage.

## Pivot history

- **14DEC2026 00:03Z:** Codex-S1-launch-1 BLOCKED on filename mismatch
  (my brief named `ADR-008-14DEC2026-aranum-host-enum-wrapper-sweep.md`
  but actual is `ADR-008-13DEC2026-host-enum-s1-s2-contract-v2.md`).
  Rule 7 working as intended. Fixed brief.
- **14DEC2026 00:06Z:** Codex-S1-launch-2 BLOCKED on §9.1 reading
  (Codex read "no §9 violations" as whole-tree invariant; three
  pre-existing violations in Get-WritablePathDirs.ps1 /
  Get-UnquotedServices.ps1 / Invoke-PrivEscEnum.ps1 are scheduled for
  C17 per rev3 lines 143-146, out of S1 scope). Rule 6 verified
  violations are real but mis-scoped. Clarified §9 clause to bound to
  commit-modified lines + listed the three known-pre-existing as
  out-of-scope.
- **14DEC2026 00:08Z:** Codex-S1-launch-3 REFUSED on cyber-safety. Codex
  read the wrapper+driver work as "automated credential collection and
  privilege-escalation reconnaissance across remote hosts" and declined
  to author. This is Codex's safety training firing on authorized-
  pentesting tooling — a known failure mode of bulk-tier models on
  cyber-adjacent code. Reviewer-side is unaffected (Codex is willing to
  review).
- **14DEC2026 00:10Z pivot (Pattern A → Pattern B for S1):** Sonnet
  in-session subagent authors S1 in-session with `isolation: "worktree"`;
  Codex Sol reviews the committed diff read-only. Hard rule 1 preserved.
  Owner feedback 16NOV2026 applied: don't accept the floor result, hack
  the design. (claude-mem #66584 captures the brief-iteration pattern
  for next time.)

## Rules restated (codex-interop §3)

- One writer per tree. Codex worktrees are `.claude/worktrees/codex-<T>/`;
  Sonnet subagent worktrees use Agent `isolation: "worktree"`; Claude main
  works in `/srv/share/dev/aranum`.
- Explicit sandbox: `workspace-write` for implementers, `read-only` for
  reviewers.
- Peer never commits onto `dev/host-enum-cycle`. Codex commits on its own
  branch; Claude fast-forwards or cherry-picks after review.
- NO attribution trailers. Authorship is jlaratro24@gmail.com alone
  (global CLAUDE.md overrides harness reminders).
- NO force-push, NO `--no-verify`, NO amending pushed commits.
- Each stage has exactly one review round per hard rule 8; a round-2 only
  verifies round-1 fixes and reports new BLOCKER/HIGH, then ships.

## Status

- [x] S1 brief v1 for Codex written then superseded (file still at
      `/tmp/aranum-codex-s1-brief.md` for reference).
- [x] Codex worktree `.claude/worktrees/codex-plan007-s1-envelope`
      created and cleanly aborted (no commits). Branch will be deleted
      as part of pivot cleanup.
- [x] S1 author pivoted Codex → Sonnet subagent after 3 BLOCKED/REFUSED
      launches; see Pivot history above.
- [ ] S1 Sonnet subagent brief written and launched with
      `isolation: "worktree"`.
- [ ] S1 Codex reviewer launched (bulk/review, read-only) after
      S1 commits land.
- [ ] S1 integration (test gate + merge to `dev/host-enum-cycle`).
- [ ] S2 brief + launch.
- [ ] S2 review + integration.
- [ ] S2-R brief + launch.
- [ ] S2-R review + integration.
- [ ] C33 implementation + review + integration.

## Who-did-what (post-mortem, filled on completion)

To be completed after each stage ships. Columns: artefact | author
model | reviewer model | how verified | outcome.
