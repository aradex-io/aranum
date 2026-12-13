---
service: pop3
title: POP3
ports: 110, 995
aliases: pop3, pop3s
---

# POP3 — quick wins

**When you see it:** 110/tcp (POP3) or 995/tcp (POP3S) open — a mail-retrieval server. Value
is credential-driven: valid creds let you `RETR` every message (mail holds reset links, keys,
internal docs), and a banner that allows plaintext `USER`/`PASS` means creds are sniffable and
cheap to spray.

> Authorized testing only. Triage is read-only. A `USER`/`PASS` login (marked ✏️) authenticates
> against a real mailbox — confirm scope and watch lockout policy.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-pop3.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-pop3.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `110, 995`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_PASS`
  - `ENUM_USER`

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`
- `openssl`

### Phase catalog

- **1 / discovery** — POP3 banner/capability
- **2 / enumeration** — Auth posture checks

### Risk & scope

- Tags: `mail`.
- Priority base: `500`.
- Next action: Review plaintext auth and CAPA output

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nc -nv H 110                                          # greeting banner (server + product)
printf 'CAPA\r\n' | nc -w3 H 110                       # capabilities (USER, SASL, STLS)
openssl s_client -connect H:995 -quiet 2>/dev/null     # POP3S banner + cert
nmap -sV --script pop3-capabilities,pop3-ntlm-info -p 110,995 H
```

## Quick wins

### Capability / plaintext-auth check → TLS decision
```sh
printf 'CAPA\r\n' | nc -w3 H 110
# If STLS is advertised, upgrade before sending credentials:
openssl s_client -starttls pop3 -connect H:110
# ...then repeat CAPA and the authentication steps inside the TLS session.
```
*Why:* `CAPA` lists supported auth (`USER`, `SASL PLAIN/LOGIN`) and whether `STLS` is offered.
`USER` advertised **without** `STLS` on port 110 is a credential-exposure finding to validate —
it does **not** by itself prove that `USER`/`PASS` is accepted pre-TLS or that spraying is safe
from lockouts. If `STLS` *is* advertised, upgrade with `openssl s_client -starttls pop3` and
repeat CAPA inside the TLS session before any `USER`/`PASS` exchange; sending credentials to the
raw `nc` socket in that case puts them on the wire in cleartext. `pop3-ntlm-info` leaks the AD
domain/host.

### Authenticated mailbox read ✏️
```sh
# Only use raw nc if no STLS is advertised AND engagement scope accepts cleartext auth.
# Otherwise wrap the exchange inside openssl s_client -starttls pop3 -connect H:110.
{ printf 'USER %s\r\nPASS %s\r\nLIST\r\nRETR 1\r\nQUIT\r\n' "$U" "$P"; sleep 2; } | nc -w5 H 110
```
*Why:* `LIST` shows the message count and `RETR n` pulls a full message — mailboxes carry
password-reset emails, API keys, and internal correspondence, a fast lateral pivot from one
valid credential.

### Credential spray ✏️
```sh
nxc pop3 H -u users.txt -p passwords.txt        # or the dispatcher's ENUM_USER/PASS probe
```
*Why:* mail passwords are commonly reused for SSO/OWA; a small, lockout-aware spray against
harvested usernames frequently lands.

## aranum helpers
- `aranumtoolkit/network/enum-pop3.sh` — dispatcher. Runs a CAPA/reachability probe
  (`timeout` + `nc`/`openssl s_client`), **heuristically** flags `USER` without `STLS` on port 110
  (banner-only; it does not verify that `USER`/`PASS` is actually accepted before TLS), then,
  whenever `nmap` is available, **automatically runs both `pop3-capabilities` *and*
  `pop3-brute`** — i.e. active brute-force login attempts, regardless of whether reachability
  succeeded — followed by an optional single `ENUM_USER`/`ENUM_PASS` pair test (one
  `USER`/`PASS`/`STAT` exchange per target, not a list-based spray). Expect account lockouts on
  any host with a lockout policy. Runtime deps: `nc`, `nmap`, `openssl`, **and `timeout`**.
- `standalones/creds/spray-scheduler.py` — lockout-aware spray wrapper (the dispatcher itself
  is **not** lockout-aware — use this scheduler whenever you actually intend a spray).

The dispatcher's POP3 greeting hit is the liveness anchor — once the service responds the follow-up authentication check runs, and a USER/PASS pair that returns +OK is recorded as a successful auth with the account's credentials worked against cleartext POP3.


## Gotchas
- `pop3-brute` is active — the dispatcher kicks it off whenever `nmap` is installed, including
  after a failed reachability check, so expect lockouts and account-trail noise even on an
  apparently "read-only" run. Set `ENUM_RUN_POP3_BRUTE=0`-style gates at the call-site if you
  need a quieter probe.
- POP3 downloads and (by default) deletes-on-read only if the client issues `DELE` — read-only `RETR` leaves mail in place, but some servers auto-expunge; avoid `DELE`.
- `STLS` on 110 upgrades to TLS; a server offering only `STLS` (not enforcing it) is downgrade-MITM-able. The dispatcher's plaintext-auth flag is a banner heuristic — it does not prove the server actually accepts `USER`/`PASS` outside TLS, so treat it as a lead to confirm by hand (inside TLS where available).
- 995 is implicit TLS from byte one — use `openssl s_client`, not raw `nc`.
- Older Dovecot and Courier releases may expose username validity through `APOP` timing;
  identify the exact product/version from the banner and obtain explicit authorization before
  running any timing probe.
- POP3 only sees the INBOX (no folders) — for full mailbox access prefer IMAP (`wiki/imap.md`) when both are open.

## Sources
- HackTricks `110-995-pentesting-pop`; nmap `pop3-*` NSE; netexec POP3 module.

The POP3 dispatcher falls back to `openssl s_client` for the implicit-TLS leg on 995 — a missing openssl is logged as a skipping-dependency note and the TLS probe is dropped.

<!-- rev10:capabilities:start -->
<!-- synced from enum-pop3.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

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

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-pop3.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `greenmail/standalone:latest`

**Wire-protocol surface:** greenmail/standalone serves POP3 on 3110/tcp (standalone's default).

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.48s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

