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

## Triage (read-only)
```sh
# Plaintext IRC
(printf 'CAP LS 302\r\nNICK a\r\nUSER a 0 * :a\r\nCAP END\r\nQUIT\r\n'; sleep 1) \
    | nc -w 3 H 6667

# TLS-wrapped IRC (6697 / 994)
(printf 'CAP LS 302\r\nNICK a\r\nUSER a 0 * :a\r\nCAP END\r\nQUIT\r\n'; sleep 1) \
    | openssl s_client -quiet -servername H -connect H:6697 2>/dev/null

# Nmap script coverage
nmap -sV --script "irc-info,irc-botnet-channels,irc-unrealircd-backdoor" -p 6667,6697 H
```

## Quick wins

### UnrealIRCd 3.2.8.1 backdoor (CVE-2010-2075)
```sh
# Any version string containing "Unreal3.2.8.1" without a subsequent patch rev
# accepts "AB;" prefixed commands that execute as the ircd user.
```
*Why:* the 3.2.8.1 tarball on mirrors between Nov 2009 and Jun 2010 was trojaned. The
backdoor is triggered pre-auth by `AB;<shell-command>` and runs as the ircd user. Confirm
build date / `/INFO` output before concluding — many distros ship a clean rebuild.

### InspIRCd m_dnsbl / WHOIS crash (CVE-2023-51635)
Version in MYINFO ≤ 3.17.1 with m_dnsbl loaded — remote crash on malformed DNSBL reply.
Record the version and let the engagement decide if a crash is in scope.

### ngIRCd operator-password disclosure
```sh
# ngIRCd 24 with OperServ loaded exposes /oper over regular NICK/USER sessions.
# Dispatcher captures /INFO; operator user list disclosure is DoS-adjacent — stop here.
```

### Charybdis / ircd-hybrid `/STATS p` operator list
The dispatcher reports the detected family; unauth `/STATS` is read-only but discloses
operator nicks. Combine with password spraying only under written engagement scope.

## Avoid (don't do during triage)
- No channel join. `JOIN #<anything>` leaves a trace in server logs.
- No `OPER user pass` guessing. Most daemons log the attempt even if wrong.
- No PRIVMSG to live users. Treat the whole handshake as a probe.

<!-- rev10:capabilities:start -->
<!-- synced from enum-irc.sh @ aranum v0.36.18 on 12DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.18)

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

<!-- aranum:dispatcher-findings:start -->
## Dispatcher findings (emitted by `enum-irc.sh`)

This list is auto-generated from the dispatcher source
(`aranumtoolkit/network/enum-irc.sh`) — every `hit`
and `miss` category the dispatcher can write to `_findings.txt`.

### Finding categories (`hit` calls)

- ircd responds with banner: (…) — IRC daemon fingerprint
- ircd responds to IRC handshake: — unversioned IRC daemon

<!-- aranum:dispatcher-findings:end -->
