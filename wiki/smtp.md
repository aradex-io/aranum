---
service: smtp
title: SMTP
ports: 25, 465, 587
aliases: sendmail, postfix, exim, exchange
---

# SMTP — quick wins

**When you see it:** 25/tcp (or 465/587) open, `220` banner → check EHLO capabilities
first, then VRFY/EXPN for user enum; open relay is the highest-impact finding.

> Authorized testing only. Running `enum-smtp.sh` is **not** read-only: its automatic
> nmap pass includes the `smtp-vuln-*` script family, which contains intrusive probes
> that may submit crafted DATA or deliberately fault the SMTP daemon. It also sends
> four external→external open-relay RCPTs per target as a smoke test (see
> `aranum helpers` below). Obtain explicit scope sign-off **before** the first run.
> Everything marked ✏️ in the quick wins is a further manual action on top of that.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-smtp.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-smtp.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `25, 465, 587`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_PARALLEL`

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`
- `openssl`

### Phase catalog

- **1 / discovery** — SMTP banner and options
- **2 / enumeration** — SMTP capability checks

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only — manual)
```sh
nc -nv H 25                                              # banner — note MTA + version
printf 'EHLO recon.local\r\nQUIT\r\n' | nc -nv H 25    # capability matrix (STARTTLS, AUTH, VRFY)
nmap -Pn -p25,465,587 --script smtp-commands,smtp-ntlm-info H
openssl s_client -connect H:587 -starttls smtp           # STARTTLS cert + version
# Dispatcher-equivalent full NSE pass (includes INTRUSIVE smtp-vuln-* and open-relay):
nmap -Pn -p25,465,587,2525 \
     --script 'smtp-commands,smtp-enum-users,smtp-open-relay,smtp-vuln-*,smtp-ntlm-info' H
```

Note: port 465 is implicit SMTPS — `nc` and plain `telnet` will not work. The dispatcher
tunnels every first-party probe on 465 through `openssl s_client -quiet`; do the same when
reproducing by hand.

### Decision gate after dispatcher evidence
Before running the ✏️ quick wins, read what the dispatcher saved:
- **`$OUT/<ip>_<port>/banner.txt`** + **`ehlo.txt`** — MTA family + advertised capabilities.
  Pick any CVE follow-up (below) using the banner family, not the port number.
- **`relay_probe.txt`** + **`_open_relay_candidates.txt`** — review the 2xx replies **per
  RCPT variant**. A 250 at RCPT is a **candidate**, not a confirmed relay, until a full
  DATA + end-of-data `.` is accepted and delivered. Use the standalones' 19-variant sweep
  on candidates only, not every host.
- **`vrfy_expn.txt`** + **`_vrfy_enabled.txt`** — the dispatcher writes a host here when
  it sees `^250.*root` **or** `^252`. A bare 252 is the "cannot verify / may forward"
  reply — ambiguous, not a confirmed enumeration primitive. Compare the response for a
  known user (`VRFY root`) against the nonexistent control (`VRFY nonexistent_xyzzy_user`)
  in the same file before escalating to bulk enumeration.
- **`nmap-smtp.{nmap,gnmap,xml}`** — any `smtp-vuln-*` output. Use banner/Nmap family
  matches to authorize targeted CVE verification; do not rerun intrusive probes
  against production MTAs without explicit sign-off.

## Quick wins

### VRFY / EXPN user enumeration
```sh
# Manual (one user):
printf 'EHLO recon.local\r\nVRFY root\r\nQUIT\r\n' | nc -nv H 25
printf 'EHLO recon.local\r\nEXPN staff\r\nQUIT\r\n'  | nc -nv H 25

# Bulk — repo helper:
standalones/smtp/smtp-user-enum.sh -t H -U WORDLIST -m VRFY
standalones/smtp/smtp-user-enum.sh -t H -U WORDLIST -m EXPN
```
*Why:* 250 = user exists, 550 = unknown. VRFY/EXPN are often disabled; fall through to
RCPT method below. Valid usernames feed password spray or phishing target lists.

### RCPT TO user enumeration (most reliable)
```sh
standalones/smtp/smtp-user-enum.sh -t H -U WORDLIST -m RCPT -f probe@DOMAIN
```
*Why:* RCPT TO must resolve recipients for mail delivery — even servers with VRFY/EXPN
disabled (Postfix, Exim defaults) distinguish valid from invalid users at RCPT stage.
Response-time timing is a secondary signal for catch-all servers.

### Open relay test ✏️
```sh
# Manual probe:
telnet H 25
EHLO attacker.com
MAIL FROM:<external@attacker.com>
RCPT TO:<external@victim.com>    # 250 here = relay CANDIDATE — not yet confirmed
DATA
Subject: relay test
Test.
.                                   # 250 after the end-of-data `.` = relay CONFIRMED open
# Verify delivery against a mailbox you control before scoring the finding.

# Full 19-variation sweep (repo helper):
standalones/smtp/smtp-relay-test.sh -t H --from-domain attacker.com --to-domain victim.com
```
*Why:* an open relay accepts and forwards mail from external senders to external
recipients. The relay test probes canonical and non-canonical RCPT forms (%-encoding,
!-bang path, source routing) because servers often block the obvious form but allow
an encoded variant.

### Phishing / spoof send via confirmed relay ✏️
```sh
standalones/smtp/smtp-phish-send.sh \
  --target H \
  --from "ceo@DOMAIN" --from-name "CEO Name" \
  --to "TARGET_USER@DOMAIN" \
  --subject "Urgent: action required" \
  --body-text "Click here: http://ATT/payload"
```
*Why:* gated helper — only sends when called explicitly. Use after `smtp-relay-test.sh`
confirms a relay path. Headers are written verbatim so SPF/DKIM analysis in the
`spf-dmarc-check.sh` output should inform spoofing feasibility first.

### SPF / DMARC posture check (read-only)
```sh
standalones/smtp/spf-dmarc-check.sh DOMAIN
```
*Why:* determines whether external spoofing of DOMAIN is viable. A missing or `~all`
(softfail) SPF record + absent DMARC = phishing emails will land in target inboxes.

### SMTP smuggling — CVE-2023-51764/51765/51766 ✏️
```sh
# Probe (sends a crafted message; version-specific):
python3 standalones/smtp/smtp-smuggling-test.py --target H --port 25 --from probe@attacker.com --to admin@DOMAIN
```
*Why:* exploits inbound/outbound MTA disagreement on end-of-data markers (`\n.\n` vs
`\r\n.\r\n`). A vulnerable inbound MTA lets you inject a second message that exits the
outbound with a spoofed internal sender — bypassing DMARC/SPF against the internal
domain. Affected: Postfix (51764), Sendmail (51765), Exim ≤4.97 (51766).
Version-specific: check banner and MTA before running.

## aranum helpers
- `aranumtoolkit/network/enum-smtp.sh` — dispatcher. Per target it runs seven steps:
  1. Banner grab (`QUIT` only) — saved to `banner.txt`. On port 465 this is tunneled
     through `openssl s_client -quiet -servername <ip>`; on 25/587/other it is plain `nc`.
  2. EHLO capability matrix — saved to `ehlo.txt`.
  3. VRFY `root` + a nonexistent user + EXPN `root` — saved to `vrfy_expn.txt`.
  4. STARTTLS cert grab — only if the EHLO advertises STARTTLS and the port is not 465;
     `openssl s_client -starttls smtp` saved to `starttls.txt`.
  5. Four-variant open-relay smoke test (canonical, null-sender, percent-hack,
     source-route) — saved to `relay_probe.txt`; any 250/251 at RCPT writes
     `_open_relay_candidates.txt`. **Writes real external-sender RCPTs to the target** —
     always, not gated by a flag.
  6. VRFY flag — fires on `^250.*root` **or** `^252` matched in `vrfy_expn.txt`, both
     promoted to "VRFY enabled — user enum possible". 252 is the SMTP "cannot verify /
     may forward" reply and is genuinely ambiguous; treat the 252-only artifact as a
     candidate, not a confirmed enumeration primitive, until the response differs from
     the nonexistent-user control.
  7. Fixed nmap pass over 25/465/587/2525 with
     `smtp-commands,smtp-enum-users,smtp-open-relay,smtp-vuln-*,smtp-ntlm-info` — saved
     to `nmap-smtp.{nmap,gnmap,xml}`. The `smtp-vuln-*` wildcard is **not pinned**; which
     CVE scripts are exercised depends on the installed Nmap NSE set (see below). The
     dispatcher **does not** invoke or pass data to the standalones in step 8–11; the
     hint line printed at the end just points operators at them.
- `standalones/smtp/smtp-user-enum.sh` — VRFY/EXPN/RCPT bulk user enumeration with
  timing-aware catch-all detection.
- `standalones/smtp/smtp-relay-test.sh` — 19-variation open relay sweep.
- `standalones/smtp/smtp-phish-send.sh` — spoofed send via confirmed relay (✏️ send gate).
- `standalones/smtp/smtp-smuggling-test.py` — CVE-2023-5176x probe (✏️ send gate).
- `standalones/smtp/spf-dmarc-check.sh` — SPF/DMARC/DKIM posture read-only analysis.

### CVEs covered by the dispatcher's `smtp-vuln-*` pass

The dispatcher contains no literal CVE IDs; coverage comes entirely from whichever
`smtp-vuln-*` scripts are installed on the host's Nmap NSE tree. In a current Kali/Nmap
distribution this typically includes:

| CVE | MTA | Script |
|---|---|---|
| CVE-2010-4344 | Exim <4.69 | `smtp-vuln-cve2010-4344` |
| CVE-2010-4345 | Exim ≤4.72 | `smtp-vuln-cve2010-4345` |
| CVE-2011-1720 | Postfix + vulnerable Cyrus SASL | `smtp-vuln-cve2011-1720` |
| CVE-2011-1764 | Exim 4.70–4.75 DKIM | `smtp-vuln-cve2011-1764` |

Pin the NSE set or verify the installed scripts before quoting dispatcher output as
evidence of a specific CVE. The SMTP smuggling CVEs (**CVE-2023-51764 / 51765 / 51766**)
are NOT part of this NSE wildcard — use `standalones/smtp/smtp-smuggling-test.py` (step
"SMTP smuggling" above) and gate it on the banner family (Postfix / Sendmail / Exim ≤4.97).

## Gotchas
- Many servers return 252 ("cannot verify") for VRFY to avoid enumeration while still
  technically implementing it; treat 250 as confirmed, 550 as not-found, 252 as ambiguous.
  The dispatcher writes a host to `_vrfy_enabled.txt` on any 252, so treat that artifact
  as a candidate list, not a confirmed enumeration primitive.
- Dispatcher relay step emits `OPEN RELAY CANDIDATE` on any 250/251 at RCPT. That is a
  **candidate** state; confirm by sending a real DATA + end-of-data `.` and watching for
  delivery to a mailbox you control. The 19-variant standalone sweep runs the same
  envelope-level check at larger coverage — still candidates, not confirmed delivery.
- `smtp-open-relay` NSE can produce false positives — always follow up with a manual
  `telnet` session to confirm the relay actually delivers.
- `smtp-vuln-*` in the dispatcher's nmap pass is a wildcard, not a pinned set; coverage
  shifts with the installed NSE tree. Record the Nmap version and the resolved script
  list (`nmap --script-help='smtp-vuln-*'`) alongside the finding.
- STARTTLS downgrade: if the server offers STARTTLS but doesn't enforce it, connect
  plaintext on 25 and credentials remain capturable on-path.
- Auth methods (LOGIN, PLAIN, CRAM-MD5) in EHLO output → credential spray with
  `hydra -l USER -P WORDLIST smtp://H`.
- Smuggling requires both an inbound (accepting) and outbound (forwarding) MTA in the
  path; it does not apply to a standalone MX with no smarthost relay.

## Sources
- HackTricks `25,465,587-pentesting-smtp`; Hackviser SMTP; pentestmonkey `smtp-user-enum`;
  LuemmelSec "Pentest Everything SMTP"; smtpsmuggling.com; CVE-2023-51764/51765/51766.

<!-- rev10:capabilities:start -->
<!-- synced from enum-smtp.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--quiet`
- `--targets`
- `--timeout`

### External tools used

`nc`, `nmap`, `openssl`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-smtp.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `greenmail/standalone:latest`

**Wire-protocol surface:** greenmail/standalone serves SMTP on 3025/tcp (standalone's default).

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `9.18s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

