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
| S1 — envelope + wrappers + driver | C1, C2, C3, C4, C5, C6a, C6b, C6c, C7, C9, C10, C11, C12, C13, C14 (15 commits; C8 intentional gap) | Codex Sol (bulk/implement) in `.claude/worktrees/codex-plan007-s1-envelope` branch `codex/plan007-s1-envelope` | Sonnet in-session subagent (Claude side, floor review); Claude main integrates | `aranumtoolkit/network/{local,bulk}-enum*.py`, `standalones/{linux,windows}/`, `aranumtoolkit/tests/`, `CHANGELOG.md`; **NOT** any dated artefact under `docs/` | `/tmp/aranum-codex-s1-brief.md` → `/tmp/codex-out/aranum-s1-impl-<TS>.md` |
| S2 — gates | C15, C16, C17 (3 commits) | Sonnet in-session subagent (floor/implement) in `.claude/worktrees/sonnet-plan007-s2-gates` | Codex Sol (bulk/review, read-only) | `aranumtoolkit/network/`, `aranumtoolkit/tests/`, `CHANGELOG.md` | brief TBD at S1 completion; handoff `/tmp/codex-out/aranum-s2-review-<TS>.md` |
| S2-R — raw-secret silencer sprint | C18 (helper) + C19..C32 (14 emitter-specific; 15 commits) | Codex Sol (bulk/implement) in `.claude/worktrees/codex-plan007-s2r-silencer` branch `codex/plan007-s2r-silencer` (Pattern G bulk offload) | Sonnet in-session subagent spot-check (per codex-interop §2 Pattern G: "spot-check at least one of its claims against the source") | `standalones/{linux,windows}/` emitter scripts, `aranumtoolkit/tests/`, `CHANGELOG.md` | brief TBD at S2 completion; handoff `/tmp/codex-out/aranum-s2r-impl-<TS>.md` |
| C33 — S2 invariant test | 1 commit | Claude main (Opus 4.7, in primary checkout on `dev/host-enum-cycle`) | Codex Sol (cyber-top/review, read-only) — this is the OPSEC invariant test, so it earns the higher review tier | `tests/opsec/` (new dir) + `aranumtoolkit/tests/`, `CHANGELOG.md` | brief TBD at S2-R completion; handoff `/tmp/codex-out/aranum-c33-review-<TS>.md` |

## Alternation tally (codex-interop §2 pattern C)

| Role | Codex | Claude |
|---|---|---|
| Author | S1 (15) + S2-R (15) = 30 commits | S2 (3) + C33 (1) = 4 commits |
| Review | S2 (3 commits) + C33 (1 commit) = 4 reviews | S1 (15) + S2-R (spot-check) = 2 reviews |

The author-count split is 30/4 Codex-heavy, not 60/40. This is deliberate:
S1 and S2-R are both large, mechanical, well-specified; they match
Pattern A (Codex implements) and Pattern G (Codex bulk offload) better
than Pattern B. The review split rebalances pressure: Codex reviews 4
artefacts, Claude reviews 2, so the cross-family verification is present
on every stage.

Hard rule 1 (reviewer-never-author-family) is honoured on every stage.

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

- [x] S1 brief written (`/tmp/aranum-codex-s1-brief.md`).
- [x] S1 worktree created (`.claude/worktrees/codex-plan007-s1-envelope`,
      branch `codex/plan007-s1-envelope` off `origin/dev/host-enum-cycle`).
- [x] S1 Codex launched (effort high, sandbox workspace-write, timeout
      5400 s).
- [ ] S1 integration (review diff, run tests, cherry-pick onto
      `dev/host-enum-cycle`).
- [ ] S1 cross-family review (Sonnet subagent).
- [ ] S2 brief + launch.
- [ ] S2 review + integration.
- [ ] S2-R brief + launch.
- [ ] S2-R review + integration.
- [ ] C33 implementation + review + integration.

## Who-did-what (post-mortem, filled on completion)

To be completed after each stage ships. Columns: artefact | author
model | reviewer model | how verified | outcome.
