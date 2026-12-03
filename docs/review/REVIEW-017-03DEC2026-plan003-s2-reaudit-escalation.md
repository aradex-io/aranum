# REVIEW-017 — PLAN-003 S2 re-audit (round 2) + structural escalation (03DEC2026)

**Auditor:** Codex `gpt-5.6-sol` (`xhigh`, read-only) — round 2 on the S2 fix. **Lead:** me
(Opus). **Verdict:** FIX-FIRST again; recurring class → **structural escalation** (3-round rule).
Raw: `/tmp/codex-out/s2-reaudit_20261203_034955_2881303.md`.

## Round-2 re-audit result
| # | Status | Note |
|---|--------|------|
| 1 N1 binding | **NOT-CLOSED (BLOCKER)** | os-auth proof gate is cosmetic — a `/etc/app.conf` password **labeled** `os-auth` is accepted as bound (reproduced). |
| 2 injection channel | **NOT-CLOSED (HIGH)** | FD-3 tag is disclosed in the remote payload → a hostile target can emit forged tagged records; a staged test even *expects* promotion. |
| 3 per-record isolation | PARTIAL | `kind:"\ud800"` → `ensure_ascii=False` reserialization raises, aborting split/redaction. |
| 4 link-safety | CLOSED | O_EXCL\|O_NOFOLLOW + link-count + private replacement cover the cases. |
| 5 containment | PARTIAL | malformed tagged JSON retained in `linenum.err`; invalid-UTF-8 filename leaves a secret uncontained. |
| 6 standalone defaults | CLOSED | imds/namespaces byte-identical to `ec333ab`, dropped from battery; bare creds-hunt preserved. |
| 7 RED/tests | PARTIAL | injection test covers only untagged stdout; another test endorses the tag-forgery path. |
| NEW | HIGH | splitter **fail-open**: malformed tagged records preserved, extraction failure logged-but-ignored. |

## Root cause + structural decision (lead, autonomous)
Findings 1 & 2 **recur** because each fix trusts something the (potentially compromised) target
controls — a `credential_type` label or an FD tag disclosed in the payload. **No signal emitted
by a host can authenticate the provenance of a credential harvested from that host.** Per the
3-round rule (prefer a structural guarantee over edge-case patching), the design changes:

- **Harvested credentials are untrusted provenance.** `harvest.py` no longer reads a producer
  trust label to grant usability; every harvested record is stored with `source_host` and is
  **evidence / `usable=False` by default**. Shape (account/authority) is computed structurally,
  for classification only — it never auto-grants use. Service/DB/HTTP/connection-string secrets
  are always evidence-only.
- **Auto-propagating harvested creds needs a NEW explicit gate `--propagate-harvested`** (distinct
  from `--propagate`, which sprays OPERATOR-SUPPLIED creds across discovered hosts = the core
  recursion, unchanged). Enabling it = the operator accepting that host-sourced creds are
  provenance-unverified; the lockout accountant + declared scope are the structural blast-radius
  bound. This **removes the forgeable-label→auto-spray class entirely** and is safe-by-default,
  while still honoring owner D1 (harvested-cred reuse remains possible, gated + off by default).
- **Fail-closed robustness:** surrogate/UTF-8-safe (un-encodable record discarded, never raises);
  malformed tagged records securely discarded + redacted (splitter fails closed), never retained;
  containment covers odd filenames; injection test asserts a tagged forged record is NOT usable.

**Plan impact:** PLAN-003 S2 (D-S2.2/2.3) + S3 (D-S3.2 eligibility) updated so S3 auto-propagation
consumes operator creds under `--propagate`, and harvested creds only under `--propagate-harvested`
— folded at S2 merge. Round 3 fix dispatched (`.interop/S2-fix2-structural-brief.md`); re-audit
before merge. If the class STILL recurs at round 3, the fallback is already the safe default
(harvested-cred auto-propagation simply stays unavailable).
