---
service: imap
title: IMAP
ports: 143, 993
aliases: imap2, imaps
---

# IMAP — quick wins

**When you see it:** 143/tcp (IMAP) or 993/tcp (IMAPS) open — a mailbox server. The interest
is credential-driven: valid creds give full mailbox read (mail is a goldmine of secrets and
password-reset links), and a plaintext-auth-allowed banner means creds can be sniffed or
sprayed cheaply.

> Authorized testing only. The MANUAL triage commands below are read-only. The DISPATCHER
> (`enum-imap.sh`) is **not** read-only: whenever `nmap` is installed it invokes
> `imap-brute`, which attempts a dictionary login against the server. That can lock accounts
> even without `ENUM_USER`/`ENUM_PASS` being set — confirm scope and lockout policy before
> running `auto-enum.sh` against mail hosts.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-imap.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-imap.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `143, 993`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_PASS`
  - `ENUM_USER`

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`
- `openssl`

### Phase catalog

- **1 / discovery** — IMAP capability/banner
- **2 / enumeration** — Auth posture checks

### Risk & scope

- Tags: `mail`.
- Priority base: `520`.
- Next action: Review plaintext auth and LOGIN probe results

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nc -nv H 143                                          # banner (server + product)
printf 'a CAPABILITY\r\n' | nc -w3 H 143              # capabilities (AUTH mechs, STARTTLS)
openssl s_client -connect H:993 -quiet 2>/dev/null    # IMAPS banner + cert (SANs = usernames)
nmap -sV --script imap-capabilities,imap-ntlm-info -p 143,993 H
```

## Quick wins

### Capability / plaintext-auth check
```sh
printf 'a CAPABILITY\r\n' | nc -w3 H 143 | tr ' ' '\n' | grep -wi "AUTH\|LOGINDISABLED\|STARTTLS"
```
*Why:* a missing `LOGINDISABLED` token is a **necessary but not sufficient** signal — the
dispatcher only looks for the `LOGIN` substring and can mis-fire on `LOGINDISABLED` itself,
so decide by hand. `AUTH=NTLM` leaks the Windows domain/host via `imap-ntlm-info`.

**Decision gate after `CAPABILITY`:**
- `STARTTLS` advertised → open a TLS tunnel first:
  `openssl s_client -starttls imap -connect H:143 -quiet` and only then send `LOGIN`.
  The dispatcher's optional `ENUM_USER`/`ENUM_PASS` probe does **not** negotiate STARTTLS
  on 143 — it sends the password in the clear over `nc`.
- `LOGINDISABLED` advertised → do NOT attempt raw `LOGIN`; the server will refuse and you
  risk fail-count hits for no gain.
- Neither token → confirm cleartext auth really works with a single manual attempt before
  assuming the whole port is open for spraying.

### Authenticated mailbox read ✏️
```sh
openssl s_client -connect H:993 -quiet 2>/dev/null <<'EOF'
a LOGIN USER PASS
b LIST "" "*"                    # enumerate every folder, not just INBOX
c SELECT INBOX
d SEARCH ALL
e FETCH 1:5 (BODY[HEADER.FIELDS (FROM TO SUBJECT)])
f FETCH <n> BODY[]               # pull a full message when something looks interesting
g LOGOUT
EOF
```
*Why:* one valid login exposes every folder; mailboxes routinely hold password-reset emails,
API keys, VPN configs, and internal contact lists — often the fastest lateral pivot. The
dispatcher's auth probe only selects `INBOX` and fetches 5 header-sets; use the
`LIST "" "*"` + full-body steps above once you have a working credential.

### Single-pair credential test ✏️
```sh
nxc imap H -u users.txt -p passwords.txt        # real spray, lockout-aware
# The dispatcher's ENUM_USER/ENUM_PASS slot is a SINGLE-pair test, not a spray:
ENUM_USER=alice ENUM_PASS=Winter2026 ./aranumtoolkit/network/enum-imap.sh --targets t.txt
```
*Why:* mail creds are frequently reused for OWA/SSO. The dispatcher accepts exactly one
user/password pair and performs one `LOGIN` attempt per target — it is **not** a list-based
or lockout-aware spray. Use `nxc imap` or `standalones/creds/spray-scheduler.py` when you
need a real spray.

## aranum helpers
- `aranumtoolkit/network/enum-imap.sh` — dispatcher. Three phases per target:
  1. `CAPABILITY` banner via `nc` on 143 or `openssl s_client` on 993.
  2. `imap-capabilities,imap-brute` nmap scripts when `nmap` is present —
     **this will try credentials even with no `ENUM_USER` set**.
  3. Optional single-pair `LOGIN` test gated on `ENUM_USER` + `ENUM_PASS`.
     On 143 this test sends the password in the clear; the dispatcher
     does **not** negotiate STARTTLS first.
- `standalones/creds/spray-scheduler.py` — lockout-aware wrapper for any credential spray.

The IMAP greeting banner is the dispatcher's liveness anchor — it confirms the mailbox port is reachable — and then under `ENUM_USER`/`ENUM_PASS` a plaintext LOGIN that returns OK is logged as a successful auth with working credentials confirmed against the service.


## Gotchas
- STARTTLS on 143 upgrades the plaintext session — a server offering only STARTTLS (not `LOGINDISABLED`) can still be MITM-downgraded.
- Dovecot vs Cyrus vs Exchange changes folder names and quirks — read the banner before scripting `SELECT`.
- 993 requires TLS from the first byte (`openssl s_client`), unlike 143 — a raw `nc` to 993 gets you nothing.
- Lockout policy on mail servers is often aggressive (AD-backed) — spray slowly or you'll lock accounts.

## Sources
- HackTricks `143-993-pentesting-imap`; nmap `imap-*` NSE docs; netexec IMAP module.

If `openssl s_client` is not installed the IMAP dispatcher aborts the STARTTLS leg with a skipping-dependency note; install the openssl package to enable the authenticated mailbox walk.

<!-- rev10:capabilities:start -->
<!-- synced from enum-imap.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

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

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-imap.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `greenmail/standalone:latest`

**Wire-protocol surface:** greenmail/standalone serves IMAP on 3143/tcp (standalone's default).

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.51s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

