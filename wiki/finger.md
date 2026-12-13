---
service: finger
title: Finger
ports: 79
aliases: fingerd
---

# Finger — quick wins

**When you see it:** 79/tcp open. `finger @H` is one probe — the empty query that lists currently
logged-in users. Arbitrary-account disclosure is a *separate* test (`finger user@H`) and must be
run and interpreted on its own. Both read-only; both feed downstream spray lists.

> Authorized testing only. Commands assume you have written authorization for the
> target. Read-only triage first; anything that writes/changes state is marked ✏️.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-finger.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-finger.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `79`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `ssh`

### Phase catalog

- **1 / enumeration** — finger user query

### Risk & scope

- Tags: `legacy`, `user-enum`.
- Next action: Feed valid usernames into spray lists

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
finger @H                              # probe 1: list currently logged-in users
finger root@H                          # probe 2: confirm a specific account
# no finger client — raw:
printf 'root\r\n' | nc -w4 H 79
# control: pick a username that cannot exist and compare the response
finger "zzno$(date +%s)@H"
```
Only treat candidate accounts as **confirmed** when their response differs materially from
the nonexistent-user control. A dispatcher hit alone is *target-level* evidence — it tells
you finger is leaking something, not which probe or account produced the leak.

## Quick wins

### Enumerate logged-in users
```sh
finger @H
```
*Why:* the empty query returns everyone currently logged in (login, name, tty, idle, host) —
real usernames plus the hosts they're connecting *from*.

### Confirm / harvest specific accounts
```sh
for u in root admin test user guest oracle; do echo "== $u"; finger "$u@H"; done
# then the control
finger "zzno$(date +%s)@H"
```
*Why:* a valid account returns home dir, shell, last-login, and any `.plan`/`.project`; an
invalid or disabled account typically returns `no such user` or `Never logged in`. Compare
each candidate against the generated-nonexistent control before promoting names into
SSH/SMTP/RDP spray lists — matching responses are not confirmations.

## aranum helpers
- `aranumtoolkit/network/enum-finger.sh` — dispatcher. Concatenates one empty-query
  response plus five fixed account probes (`root`, `admin`, `test`, `user`, `guest`) into
  `finger_${port}.txt` and searches the combined output for `Login|Name|Directory|Never logged in|tty`.
  The hit is **target-level**: it does not tell you which probe or which account produced
  the match, and it performs no candidate-versus-nonexistent control comparison. Timeouts
  are hardcoded (8s/5s for the empty query, 6s/4s for each account probe); `--timeout` does
  not govern them. `timeout` is a runtime dependency alongside `nc`.

A finger daemon that responds on 79/tcp with any non-empty text is counted as a live service here — that liveness marker is what gates the shortlist of username probes that follow.


## Gotchas
- Many `fingerd` builds disable arbitrary-user lookups or `@` chaining — you may get logged-in users only, or nothing.
- Classic `user@host@target` relay chaining is blocked on modern daemons.
- No output ≠ closed; some daemons answer only a bare newline and stay silent on names.
- A dispatcher hit concatenates six probe responses into one file: re-read
  `finger_${port}.txt` to see which probe produced the leak before quoting a specific
  account as "confirmed".

## Sources
- HackTricks `79-pentesting-finger`; finger(1) / fingerd docs; aranum `enum-finger.sh` header.

<!-- rev10:capabilities:start -->
<!-- synced from enum-finger.sh @ aranum v0.36.18 on 12DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.18)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`host`, `nc`

<!-- rev10:capabilities:end -->
