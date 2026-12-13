---
service: irc
title: IRC / IRCd
ports: 194, 529, 994, 6660-6669, 6697, 7000, 7001
aliases: ircd, ircs, ngircd, unrealircd, inspircd, charybdis, ircd-hybrid, ircu
---

# IRC / IRCd — quick wins

**When you see it:** an IRC daemon on 6667/6697 (or any 666x port) answering an IRCv3
`CAP LS 302 → NICK/USER → CAP END` handshake. The 004 MYINFO line discloses the exact
product and version — UnrealIRCd 3.2.8.1, InspIRCd 3.x, ngIRCd, ircd-hybrid, ircu, and
Charybdis all have known pre-auth bugs on specific builds.

> Authorized testing only. Triage is read-only — no channel join, no privmsg, no oper
> login. The aranum dispatcher (`aranumtoolkit/network/enum-irc.sh`) completes the
> handshake, captures MYINFO, then `QUIT`s.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-irc.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-irc.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `194, 529, 994, 6660-6669, 6697, 7000, 7001`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `openssl`

### Phase catalog

- **1 / discovery** — IRC daemon handshake and product fingerprint
- **2 / enumeration** — Server banner and MYINFO parsing

### Risk & scope

- Tags: `chat`, `legacy`.
- Priority base: `500`.
- Next action: Review IRCd product/version and operator surface

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v17 real-daemon sweep (v0.36.17): confirmed LIVE-REAL-FINDING.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
# Plaintext IRC — send CAP block, pause so slow daemons (ngIRCd, hybrid)
# can emit 001/004/005 before the connection closes, THEN quit.
# Shoving QUIT into the same buffer as CAP END races the server and loses MYINFO.
(printf 'CAP LS 302\r\nNICK a\r\nUSER a 0 * :a\r\nCAP END\r\n'; sleep 0.5; printf 'QUIT :bye\r\n') \
    | nc -w 6 H 6667

# TLS-wrapped IRC (6697 / 994)
(printf 'CAP LS 302\r\nNICK a\r\nUSER a 0 * :a\r\nCAP END\r\n'; sleep 0.5; printf 'QUIT :bye\r\n') \
    | openssl s_client -quiet -servername H -connect H:6697 2>/dev/null

# Nmap script coverage
nmap -sV --script "irc-info,irc-botnet-channels,irc-unrealircd-backdoor" -p 6667,6697 H
```

A daemon is considered up on the handshake if it emits any one of a 001 welcome,
a 004 MYINFO, a 005 ISUPPORT, a `NOTICE AUTH` line, or a `CAP LS` reply — all five
count for fingerprinting even when a 004 version string never arrives.

## Quick wins

### UnrealIRCd 3.2.8.1 backdoor (CVE-2010-2075)
```sh
# Any version string containing "Unreal3.2.8.1" without a subsequent patch rev
# accepts "AB;" prefixed commands that execute as the ircd user.
```
*Why:* the 3.2.8.1 tarball on mirrors between Nov 2009 and Jun 2010 was trojaned. The
backdoor is triggered pre-auth by `AB;<shell-command>` and runs as the ircd user. Confirm
build date / `/INFO` output before concluding — many distros ship a clean rebuild.

### InspIRCd ≤ 2.0.17 — DNS-reply buffer overflow (CVE-2012-1836)
Version in MYINFO or the `InspIRCd-<ver>` fallback regex at or below 2.0.17 → a crafted
DNS reply overflows the server's resolver buffer and can crash the daemon pre-auth.
Record the version; let the engagement decide whether a deliberate crash is in scope.

### ircd-hybrid ≤ 8.2.10 — SSL/TLS cert bypass (CVE-2016-9013)
`ircd-hybrid-<ver>` fallback hit at or below 8.2.10 → certificate-verification flaw lets
an attacker complete a TLS-fingerprint-auth sequence with a mismatched client cert.
Relevant when the engagement covers IRC federation or SSL-backed oper authorization.

### CAP LS → SASL-PLAIN credential exposure
The dispatcher records the full `CAP LS 302` reply, which enumerates every SASL mechanism
the server advertises. A `sasl=PLAIN` token on a plaintext port (194 / 529 / 6660-6669 /
7000 / 7001 — anything that isn't `_irc_is_tls_port`) is a passive-sniff credential-exposure
finding: once a real client authenticates, the password travels in base64 cleartext. Note
it in the write-up — no additional probe traffic required.

## Avoid (don't do during triage)
- No channel join. `JOIN #<anything>` leaves a trace in server logs.
- No `OPER user pass` guessing. Most daemons log the attempt even if wrong.
- No PRIVMSG to live users. Treat the whole handshake as a probe.

## aranum helpers
- `aranumtoolkit/network/enum-irc.sh` — handshake probe over `nc` (plaintext) or
  `openssl s_client` (994 / 6697). Three decision points to be aware of:
  1. **TLS cert names**: on 994 / 6697 the dispatcher wraps through `openssl s_client`
     without recording the certificate — inspect the CN / SANs by hand
     (`openssl s_client -connect H:6697 -servername H </dev/null | openssl x509 -text`).
     IRC networks commonly embed federated hostnames of linked servers in the cert.
  2. **sasl=PLAIN on a plaintext port**: the dispatcher flags the raw `CAP LS 302`
     output but does not escalate the SASL mechanism itself — that's the operator's
     call to note in the report (see the Quick win above).
  3. **Legacy daemons that drop after CAP LS**: if `$OUT/<ip>/irc_<port>.txt` is empty
     or contains only a disconnect, retry the handshake without IRCv3 negotiation
     (`printf 'NICK a\r\nUSER a 0 * :a\r\n'; sleep 0.5; printf 'QUIT :bye\r\n'`) —
     some pre-IRCv3 ircds reject unknown `CAP` lines and never emit 001.
- Evidence lands at `$OUT/<ip>/irc_<port>.txt`; CVE follow-ups
  (CVE-2010-2075 / CVE-2012-1836 / CVE-2016-9013) are appended to `$OUT/_hints.txt`
  for the operator to triage against the captured version string.

An ircd that responds to the IRC handshake is marked as a reachable live service; the liveness hit is what gates the version-banner follow-up.


<!-- rev10:capabilities:start -->
<!-- synced from enum-irc.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--help`
- `--output`
- `--port`
- `--quiet`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`nc`, `openssl`

### CVEs / KB references

- [CVE-2010-2075](https://nvd.nist.gov/vuln/detail/CVE-2010-2075)
- [CVE-2012-1836](https://nvd.nist.gov/vuln/detail/CVE-2012-1836)
- [CVE-2016-9013](https://nvd.nist.gov/vuln/detail/CVE-2016-9013)

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-irc.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `inspircd/inspircd-docker:latest`

**Wire-protocol surface:** inspircd/inspircd-docker serves InspIRCd on 6667/tcp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.55s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

