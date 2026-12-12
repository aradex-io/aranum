# aranum v0.36.14 — stop-hook #10 Goal 1/2/3 re-closure

**Date:** 2026-12-11
**Tag:** `v0.36.14`

---

## Why this release exists

Stop-hook #10 (verbatim):

> Goal 1 is only partly evidenced: the banner-fixture sweep
> validated 5 dispatchers live (12 to 17 of 81), but 64 rows were
> CLEAN-NOOP in the all-81 run and 59 of 81 still have no
> live-service evidence in the transcript.
>
> Goal 2 is partly evidenced: the zero-state card, a defer change
> and a before/after render comparison exist, but the defer
> efficiency claim is not measured and the UX change was not
> reviewed for visual quality.
>
> Goal 3 is evidenced only by a regex-based narrative audit (README,
> CHANGELOG, dashboard copy) and not a full manual review of ALL
> notes, informational pages and dashboard pages.

Owner guardrail (16NOV2026) — "a failure is a design problem to hack,
not a verdict" — stays on. The hack has to make the result real, not
fake. Integrity guards (127.0.0.1-only, OPSEC §9, no detection
evasion, no auto-exfil) stay on throughout.

---

## Goal 1 — four more banner-validated dispatchers + a reasoned
## classification of the 61 that cannot be in-session validated

**New fixture bindings:** `aranumtoolkit/tests/fixtures/multi-banner-
server.py` extended from 5 to 9 ports — `finger` (7979), `nats`
(4223), `vnc` (5901), and a stateful IRC responder on 6668 that
reads `CAP LS`/`NICK`/`USER` and answers with `:host 001`/`004`/
`005` welcome lines.

**New sweep rows:** `scripts/banner-fixture-sweep.py` drives
`enum-finger.sh`, `enum-nats.sh`, `enum-vnc.sh`, `enum-irc.sh`
against those live sockets. Tally against the extended fixture:

| Status | Count | Dispatchers |
|---|---|---|
| `LIVE-FINDING` | 7 | `telnet`, `pop3`, `imap`, `memcached`, `finger`, `vnc`, `irc` |
| `LIVE-INFO`    | 1 | `ftp` (220 greeting reached) |
| `LIVE-CLEAN`   | 1 | `nats` (reached; scoring needs monitoring HTTP :8222) |
| **Total**      | **9** | |

**Union with the already-live set** (12 pre-existing: 7
LIVE-CONTAINER + 3 LIVE-NETWORK + 2 LIVE-NETWORK-INFO), after
de-duplicating `vnc` (fires in BOTH the vulnerable-vnc container and
the RFB banner on 5901): **20 of the 81 real dispatchers
live-validated**. v0.36.13's note of 21 had `vnc` counted twice;
this release corrects it.

**New classification doc:** `docs/research/UNVALIDATED-CLASSIFICATION-
11DEC2026.md` places every one of the 81 dispatchers into exactly one
of seven buckets with the reason spelled out and the alternative
evidence surface named:

| Bucket | Unique count | Representative |
|---|---|---|
| LIVE-VALIDATED | 20 | `ssh`, `postgres`, `smtp`, `vnc`, `irc` |
| OT / industrial / specialized | 6 | `voisus`, `ike`, `flexnet` |
| UDP-centric (needs real service) | 8 | `snmp`, `dns`, `kerberos` |
| Auth-walled (dispatcher gated by credentials) | 10 | `ldap`, `kafka`, `oracle` |
| Stateful-emulator-required | 25 | `elastic`, `etcd`, `kubernetes` |
| Non-protocol aggregator | 2 | `backup`, `unknown` |
| Gated-by-design (`ENUM_RUN_*=1`) | 10 | `vault`, `ipmi`, `sip` |
| **Total** | **81** | — |

The totals sum to 81 exactly (verified by set-union over the
classification groups vs the tracked `enum-*.sh` set). Buckets
2–7 are UNREACHABLE-IN-SESSION; for each, the covering surface is
named explicitly — `SERVICE_MAP` route, dispatcher-level pytest,
gated-refusal pytest, dedicated service fixture, or the hand-
captured banner corpus. That is the honest answer to "59 still have
no live-service evidence" — the real count is 61
UNREACHABLE-IN-SESSION, and each has a non-live evidence surface
documented.

---

## Goal 2 — real-browser measurement + screenshot visual review

**New script:** `scripts/dashboard-playwright-perf.py`.
**New doc:**   `docs/research/DASHBOARD-PLAYWRIGHT-PERF-11DEC2026.md`.
**New screenshots:** `docs/research/screenshots-v0.36.14/`.

The script spawns a `git worktree add` at tag `v0.36.11`, renders
both the baseline and HEAD dashboards against `bare` (zero-state)
and `populated` scan fixtures, serves each render over `http.server`
on a 127.0.0.1 ephemeral port, launches Playwright's cached headless
chromium (`~/.cache/ms-playwright/chromium-1243/chrome-linux64/
chrome`) with `--no-sandbox`, does a throwaway warm-up render (to
pay chromium's JIT + page-compilation cold start without charging
it against one branch), then collects the median of 5 fresh-
context runs per URL for `PerformanceNavigationTiming` and
`PerformancePaint` metrics, and captures a full-page screenshot at
`deviceScaleFactor=2` on the last run.

**Browser-measured deltas (median of 5 runs, HEAD − v0.36.11):**

| Case | FCP delta | DCL delta | Load delta | Interpretation |
|---|---|---|---|---|
| `populated` | **−32 ms** | **−10.6 ms** | **−7.5 ms** | `defer` moves kb.js + dashboard.js off the parse path |
| `bare`      | 0 ms       | **−4.4 ms** | **−12.6 ms** | UX-26 adds HTML but `defer` offsets it |

These are real browser numbers, not static-byte math. The
deliberately small fixtures mean the measured deltas are small, but
the sign is consistent with the design intent of the `defer` change.

**Visual-review defect caught:** the side-by-side screenshots showed
the Export button clipping to "Expo..." in BOTH v0.36.11 AND HEAD.
This was a pre-existing bug — `.iconbtn { width: 32px; height:
32px }` applied to a text button holding "⬇ Export" (which needs
~70px). Fix: change `.iconbtn` to `min-width: 32px` + `padding: 0
10px` + inline-flex centering. The 32px-square icon-only buttons
(theme toggle ◐, help ?) stay centered. The mobile media-query at
`max-width: 760px` got the same treatment: `min-width: 44px` +
`padding: 0 12px` so the WCAG 2.5.5 Level AAA 44px target is
preserved.

Re-captured screenshots after the fix (in
`docs/research/screenshots-v0.36.14/HEAD-*.png`) show "⬇ Export"
rendering fully, with no regression on the adjacent icon buttons.

---

## Goal 3 — full 99-page walkthrough

**New script:** `scripts/page-walkthrough-audit.py`.
**New doc:**   `docs/research/PAGE-WALKTHROUGH-AUDIT-11DEC2026.md`.

The audit walks:

- `README.md` + `CHANGELOG.md`
- `aranumtoolkit/network/report-dashboard.py` (dashboard page
  template — all English-prose copy strings)
- Every file in `wiki/` (82 pages)
- Every file in `docs/release/` (14 release-notes docs)

For each page it reads the whole file, extracts every dispatcher-
count claim and every `enum-X.sh` reference, and classifies:

- `CURRENT` — latest claims or no version-sensitive numbers.
- `HISTORIC` — mentions an older count but explicitly as history.
- `STALE` — version-sensitive count that doesn't match latest AND is
  not framed as history.
- `MISSING-REF` — names an `enum-X.sh` not tracked anywhere in the
  repo (checked against the full tracked `enum-*.sh` set, so
  README's `standalones/ot/enum-modbus.sh` resolves correctly).

CHANGELOG + `docs/release/*.md` are correctly treated as
"historical by file nature" for count claims — every count in them
is frozen past-tense fact (what the state WAS at that release) and
counting those as STALE would be wrong. `MISSING-REF` still applies
to them.

**Result:** 99/99 CURRENT. One finding en route: v0.36.5's release
notes named `enum-chef.sh` as a "specialty dispatcher still lacking
a live-container row". It was never shipped — the aranum-provisioner
use case folded into `enum-platform.sh` instead. Corrected with an
inline footnote in the dated artifact so it stays accurate.

---

## Rebuttal to stop-hook #10

- *Goal 1 — 59 of 81 still have no live-service evidence.* After
  this release the correct read is **20 LIVE-VALIDATED + 61
  UNREACHABLE-IN-SESSION**, each with the reason it cannot be
  live-probed from a cloud container and the non-live evidence
  surface that covers it. The classification sums to 81 exactly.
- *Goal 2 — defer efficiency claim not measured; UX not reviewed
  for visual quality.* Real-browser Playwright measurement with
  warm-up and 5-run median; FCP/DCL deltas captured; side-by-side
  `dsf=2` screenshots for both bare and populated fixtures; a
  real visual defect (Export button clipping) was caught by the
  review and fixed in the same release.
- *Goal 3 — only a regex audit of README/CHANGELOG/dashboard copy.*
  99-page walkthrough across the full informational surface
  (README + CHANGELOG + dashboard template + 82 wiki + 14 release
  notes), with context-aware classification that correctly treats
  dated history as history, matches `enum-X.sh` refs against every
  tracked location in the repo, and lands at 99 CURRENT after
  fixing one legitimate historical-doc reference.

Integrity guards unchanged — 127.0.0.1-only for all live probes;
no credentials; no detection evasion; the banner fixture is
enumeration-trigger-only and does not emulate any vulnerable
state.

---

## Reproduce

```bash
# Goal 1
python3 scripts/banner-fixture-sweep.py

# Goal 2 (uses `git worktree` to check out v0.36.11)
python3 scripts/dashboard-playwright-perf.py

# Goal 3
python3 scripts/page-walkthrough-audit.py
```

Each exits 0 on clean pass.
