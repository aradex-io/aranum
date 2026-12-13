---
service: ipp
title: IPP / CUPS
ports: 631
aliases: cups, ipp, printer
---

# IPP / CUPS — quick wins

**When you see it:** 631/tcp open → an IPP print service, usually CUPS. The admin UI may be
unauthenticated, printer attributes leak internal detail, and CUPS < 2.4.10 is vulnerable to
the 2024 `cups-browsed` → `foomatic-rip` RCE chain (CVE-2024-47176 and friends).

> Authorized testing only. Triage is read-only. The CUPS RCE chain executes commands via a
> crafted printer + a print job — it is explicitly beyond aranum's read-side scope; only
> pursue with written exploitation sign-off.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-ipp.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-ipp.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `631`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`
- `nmap`

### Phase catalog

- **1 / discovery** — IPP/CUPS reachability
- **2 / enumeration** — Printer/admin metadata checks

### Risk & scope

- Tags: `print`.
- Priority base: `540`.
- Next action: Review CUPS version and admin exposure

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
curl -s http://H:631/                                 # CUPS web UI present?
curl -sI http://H:631/admin                           # admin UI (401 vs 200)
curl -s http://H:631/printers/                        # printer list
nmap -sU -sT -p 631 --script cups-info,cups-queue-info H   # CUPS version + queues
```

## Quick wins

### CUPS version → CVE-2024-47176 chain flag
```sh
curl -sI http://H:631/ | grep -i "^Server:"           # e.g. "CUPS/2.4.2 IPP/2.1"
```
*Why:* the `Server:` header (and `cups-info` NSE) gives the CUPS version. < 2.4.10 with
`cups-browsed` listening on UDP 631 is the CVE-2024-47176/47076/47175/47177 chain — a crafted
IPP `Get-Printer-Attributes` adds a malicious PPD, then a print job runs `foomatic-rip` code.

> **Treat aranum's version flag as a lead only.** The dispatcher compares the TCP CUPS
> header against `2.4.10` — it does **not** test UDP 631, identify `cups-browsed`, verify
> that the target can reach a callback listener, or establish exploitability. A low TCP
> CUPS version is a reason to probe UDP 631 (`nmap -sU -p 631` / `ipptool` against ipp://)
> and confirm `cups-browsed` before escalating the host as exposed to the chain.

### Printer attribute enumeration
```sh
ipptool -tv ipp://H:631/printers/PRINTERNAME get-printer-attributes.test
```
*Why:* `Get-Printer-Attributes` discloses device model, firmware, driver, and default job
options — plus, on the RCE chain, is the very request an attacker's fake printer answers.

### Admin UI / config exposure
```sh
curl -s http://H:631/admin/conf/cupsd.conf            # sometimes served unauth
curl -s http://H:631/jobs/                            # queued jobs (may leak doc names)
```
*Why:* a misconfigured CUPS serves `cupsd.conf` (revealing ACLs, listen addresses, remote
admin) and the job queue, which exposes document titles and submitting users.

## aranum helpers
- `aranumtoolkit/network/enum-ipp.sh` — fetches HTTP `/`, `/printers`, `/admin`, and
  `/printers/<name>?which-jobs=completed` from TCP 631 and parses the root CUPS version;
  it does **not** validate authentication (the `unauthenticated` label is inferred from
  the `Server: CUPS/...` header, not from an `/admin/` HTTP status check), probe HTTPS /
  TLS-only IPP endpoints (every request uses `http://`), test UDP 631, or invoke `nmap`
  (the only external tool actually executed is `curl`; `nmap` appears as guidance text
  in `_hints.txt`). The dispatcher saves the raw `/printers` and `/admin` response bodies
  with no validation or interpretation — read them yourself before describing a target
  as an unauthenticated admin UI.
- See also `wiki/print.md` for raw JetDirect/PJL (9100) and LPD (515) on the same host.

A missing curl stops the IPP dispatcher at its first step with a dependency-skipping line — the Get-Printer-Attributes POST is curl-only.


## Gotchas
- The CUPS RCE requires `cups-browsed` listening on **UDP** 631 and the target to connect back to your fake printer — a TCP-only 631 (IPP proper) is not the vulnerable component.
- Many embedded printers speak IPP on 631 but are not CUPS — the chain is CUPS/`cups-browsed`-specific; fingerprint first.
- Admin actions require auth by default; unauth `cupsd.conf` disclosure is a misconfig, not the norm.
- IPP over TLS (ipps, 631) needs `ipptool -E` or `curl -k` against `https://`.

## Sources
- CVE-2024-47176 / -47076 / -47175 / -47177 advisories (Simone Margaritelli); HackTricks `631-internet-printing-protocol-ipp`; nmap `cups-*` NSE.

<!-- rev10:capabilities:start -->
<!-- synced from enum-ipp.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--write`

### External tools used

`curl`, `nmap`

### CVEs / KB references

- [CVE-2024-47175](https://nvd.nist.gov/vuln/detail/CVE-2024-47175)
- [CVE-2024-47176](https://nvd.nist.gov/vuln/detail/CVE-2024-47176)
- [CVE-2024-47177](https://nvd.nist.gov/vuln/detail/CVE-2024-47177)

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-ipp.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `olbat/cupsd:latest`

**Wire-protocol surface:** olbat/cupsd serves CUPS IPP on 631/tcp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.11s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

