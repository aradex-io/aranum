# aranum dispatcher validation matrix — 11DEC2026 (v0.35.6)

**Delta from `DISPATCHER-VALIDATION-MATRIX-10DEC2026.md` (v0.35.3→v0.35.4).**
Captured after the v0.35.6 dispatcher scan-time correctness + big-network throughput
sprint. Only rows whose validation status changes are listed; every other row is
unchanged from 10DEC2026 and still accurate.

## Summary

- **Detection proven: 42** (+1 from 41) — live container 27 (+1), GOAD 9,
  Linux-host 1, stub-test 5.
- **Reachable / tool-gap: 2** · **Imageable-deferred: 13** (−1) ·
  **Infeasible: 19** — unchanged.
- **Structural contract test: 76/76** — unchanged.

## Changed rows

| dispatcher | 10DEC2026 | 11DEC2026 | evidence |
|---|---|---|---|
| rsync | CONTRACT + deferred | **LIVE-CONTAINER** | alpine-rsync daemon on in-scope docker target emits 3 modules (`pub`, `etc`, `backup`), 2 of which (`etc`, `backup`) correctly surface as HIGH-VALUE flags. End-to-end proof under `vulnerability_research/vuln-research/aranum-validation-11DEC2026/evidence/rsync-live-validation/VERDICT.md` |

## v0.35.6 fixes behind the upgrade

Five prerequisite defects had to close before rsync could prove detection on a
wide-open daemon (see CHANGELOG `[v0.35.6]`):

- `_lib.sh` `split_ipport` no longer double-emits a bare IP as both host and
  port, so `enum-rsync.sh` no longer sends `--port=<IP>` to the probe.
- `enum-rsync.sh` now defaults the probe port to 873 when `split_ipport` returns
  an empty or non-numeric port, skips the `@RSYNCD:` / `@ERROR:` banner lines,
  parses modules regardless of rsync's own exit code, requires a TAB delimiter
  (rsync's wire format) in place of the former over-strict regex, and
  re-brackets IPv6 hosts as `rsync://[::1]/`.

## Other dispatchers touched in v0.35.6 — validation unchanged

- `enum-dns.sh` — status unchanged (LIVE-GOAD, 10DEC). The v0.35.6 edits are
  throughput-only (`+time=`/`+retry=` on every dig, per-host `xargs -P`
  fan-out, `dnsrecon` wall-clock + parallelize). Re-validated this sprint
  against GOAD `sevenkingdoms.local` DCs (192.168.56.{10,11,12}) with correct
  SOA `kingslanding.sevenkingdoms.local.` returned in <1 s wall-clock vs. the
  minutes-per-host serial baseline.
- `enum-http.sh` — status unchanged (LIVE-GOAD, 10DEC). The v0.35.6 edits are
  throughput + the `[000000]` curl-fallback status-code repair. The detection
  rules themselves are unchanged.

## Out of scope for this delta

A full 41-dispatcher live re-sweep is its own campaign (expected wall-clock
multiple hours across the GOAD, docker, and Linux targets); scheduling and
budget for that are tabled for the next sprint. Every row that was
detection-proven on 10DEC remains detection-proven on 11DEC — the v0.35.6
patches do not touch their detection rules, only their scan-time correctness
(rsync) and throughput (dns, http).

## Matrix source

The 10DEC2026 matrix at `docs/review/DISPATCHER-VALIDATION-MATRIX-10DEC2026.md`
remains the canonical row-by-row reference. This 11DEC2026 file is a delta
log; apply the rsync row swap and the counts summary above against the
10DEC2026 table to get the current state.
