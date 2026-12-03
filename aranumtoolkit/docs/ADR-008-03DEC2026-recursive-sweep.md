# ADR-008 — Recursive enumeration sweep

| | |
|---|---|
| **Status** | Accepted (2026-12-03) — S4 of PLAN-003 |
| **Plan** | [PLAN-003](../../docs/plans/PLAN-003-03DEC2026-recursive-enum-sweep.md) |
| **Related** | [REVIEW-017](../../docs/review/REVIEW-017-03DEC2026-plan003-s2-reaudit-escalation.md), CLAUDE.md §9 |

## Context

Operators with written authorization need one bounded workflow from credentials and
a CIDR, nmap file, or host list to host evidence and a consolidated report. The
workflow must reuse the existing OS-aware access layer, preserve credential provenance,
and never invent an account-lockout policy.

## Decision

`aranum sweep` composes four stages:

1. **Discover.** Classify the declared input, run read-only nmap discovery when needed,
   and normalize the result into the existing inventory contract.
2. **Access.** Use the existing richest-first pathways: Linux ssh; Windows
   winrm, then ssh, then explicitly gated exec. Privesc and posture output returns to
   the operator's local output tree.
3. **Harvest.** With `--with-battery`, readable-artifact producers emit structured
   records. The harvester validates them, stores secret material behind mode-600
   references, redacts ordinary artifacts, and marks every host-sourced credential as
   evidence with untrusted provenance.
4. **Propagate.** `--propagate` runs operator-supplied credentials in waves until a
   fixed point or `--max-waves`. In-scope `--rediscover` may add hosts between waves.
   `--propagate-harvested` is a separate, off-by-default acceptance of the risk that a
   compromised host forged the credential evidence. This implements REVIEW-017's
   decision that producer assertions can never establish trust.

## Lockout decision

Propagation is fail-closed. `--lockout-threshold K` supplies the operator-known policy
and limits each account to K-1 failed authentications. With no threshold, the accountant
grants no spray budget. Reservations are charged before a wire attempt; crashes,
unrecognized outcomes, or incomplete artifacts retain the charge. An observed lockout
halts that account. `--reset` is an explicit fresh-run action, not an inferred recovery.

## §9 boundary

The sweep remains enumeration-only and restricted to the operator-declared scope.
Collectors read artifacts available to the authenticated account; they do not dump
SAM, LSASS, DRSUAPI, or equivalent credential stores. Results and reports are written
locally, there is no persistence or phone-home path, and target-side writes remain
subject to the existing explicit exec-method gates.

## Consequences

The default run is a single pass. Recursion, rediscovery, and reuse of untrusted
host-sourced credentials each require explicit operator intent. This costs coverage
when policy or provenance is unknown, but preserves the lockout and trust boundaries
required by PLAN-003 and CLAUDE.md §9.
