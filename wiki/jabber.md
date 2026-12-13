---
service: jabber
title: XMPP / Jabber
ports: 5222, 5223, 5269, 5280, 5281, 7070, 7443, 7777, 9090, 9091
aliases: xmpp, xmpp-client, xmpp-server
---

# XMPP / Jabber — quick wins

**When you see it:** 5222/tcp (client) or 5269/tcp (server-to-server) open → an XMPP server
(ejabberd, Prosody, Openfire). Check whether in-band registration (XEP-0077) is advertised
(free account) and whether the admin console is exposed — Openfire's console has a pre-auth
path-traversal→RCE (CVE-2023-32315).

> Authorized testing only. Triage is read-only; SASL user-enum is response-differential
> (creates nothing). Steps marked ✏️ modify target state (account creation, plugin upload) —
> the Openfire helper requires typed-FQDN confirm + cleanup.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-jabber.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-jabber.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `5222, 5223, 5269, 5280, 5281, 7070, 7443, 7777, 9090, 9091`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_XMPP_DOMAIN`

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`
- `openssl`

### Phase catalog

- **1 / discovery** — XMPP socket/banner check
- **2 / enumeration** — TLS, mechanisms, features, MUC, and admin API checks

### Risk & scope

- Tags: `xmpp`, `chat`, `identity`.
- Priority base: `620`.
- Next action: Review XMPP discovery output and admin API exposure

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v17 real-daemon sweep (v0.36.17): REAL-DAEMON-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nmap -sV --script xmpp-info -p 5222,5269 H            # version, stream features, TLS
standalones/jabber/jabber-admin-api-probe.sh --target H   # ejabberd /api/ + Openfire console exposure
curl -skI http://H:9090/ https://H:9091/              # Openfire admin console — 9091 is HTTPS, use -k for self-signed
```

**Decision gate before trusting SASL / IBR / disco negatives:** inspect
`$OUT/<ip>_<port>/derived_domain.txt` after the dispatcher runs. If the file holds an IP
address or a hostname unrelated to the real deployment (the dispatcher falls back to
SAN → CN → IP in that order), the `to=` attribute on the stream open is wrong and the
server likely refused the whole stream. Re-run with `ENUM_XMPP_DOMAIN=<real-domain>` set —
its value wins over any cert-derived domain.

## Quick wins

### Detect in-band registration (XEP-0077)
```sh
nmap -p 5222 --script xmpp-info H | grep -i register
```
*Why:* if `<register/>` is in the stream features, the server **advertises** XEP-0077 —
which is a necessary-but-not-sufficient signal. The dispatcher only string-matches the
advertisement in `stream_features.xml`; it does **not** attempt a registration IQ to prove
the surface is usable. Rate limits, captcha walls, and admin-only policies routinely
block real sign-up even when the feature is advertised. Confirm by hand before claiming
an "instant foothold".

### SASL username enumeration (read-only)
```sh
python3 standalones/jabber/jabber-user-enum.py --target H --domain DOMAIN --users users.txt
```
*Why:* the SASL response differs for valid vs invalid usernames — enumerate real accounts
without creating anything (no XEP-0077 conflict probe, which would create accounts).

### Single-credential validation
```sh
python3 standalones/jabber/jabber-validate.py --target H --jid user@DOMAIN --password PASS
```
*Why:* validates one credential via SCRAM-SHA-256→SHA-1→PLAIN with a single attempt — safe
confirmation of harvested/guessed creds without a lockout-triggering spray.

### Openfire console auth bypass → RCE — CVE-2023-32315 ✏️
```sh
python3 standalones/jabber/openfire-cve-2023-32315.py detect --target H     # read-only check
# exploit path (typed-FQDN confirm + operator-supplied JSP plugin + cleanup):
python3 standalones/jabber/openfire-cve-2023-32315.py exploit --target H
```
*Why:* Openfire admin console path traversal reaches setup pages without auth → create an
admin, upload a JSP plugin, get RCE. Vulnerable branches per the igniterealtime advisory
are `>=3.10.0,<4.6.8` and `>=4.7.0,<4.7.5`; 4.6.8 and 4.7.5 are fixed — do not treat
4.6.8 or 4.7.5 as in-scope on the strength of the broader "≤ 4.7.4" range cited in older
write-ups. `detect` is read-only; `exploit`/`cleanup` are gated per ADR-001.

## aranum helpers
- `aranumtoolkit/network/enum-jabber.sh` — dispatcher. Phase-by-phase and **port-scoped**:
  - **Banner (phase 1)** + **cert / SANs (phase 2)** run on every listed port. Phase 2 is
    the only phase that negotiates STARTTLS (`-starttls xmpp` on 5222/5269; plain
    `s_client` on 5223 and 9091; plain `s_client` on 5280/5281/7777 where TLS lands).
  - **Stream features (phase 3)** — SASL mechs, IBR-advertised, STARTTLS-advertised — uses
    a raw `nc` stream-open. It does **not** upgrade to STARTTLS before reading the
    features element. On servers that mandate STARTTLS before publishing SASL mechs,
    `sasl_mechs.txt` may read empty for a benign reason. Treat negatives as inconclusive
    and re-probe with a STARTTLS-aware client (e.g. `openssl s_client -starttls xmpp`).
  - **disco#info / disco#items (phase 4)** and **MUC on `conference.<domain>` (phase 5)**
    run **only when the target port is 5222**; a target list with just 5223 / 5269 / 5280
    will produce no `disco.xml` or `muc_items.xml`. Add 5222 explicitly when you need them.
  - **BOSH / WebSocket (phase 6)** fires **only when the port in the target line is 5280
    or 5281** — a scan of 5222 alone will not probe `/http-bind/` etc. Add 5280/5281 to
    the target file to exercise this phase.
  - **admin-API probe (phase 7)** runs once per host via `jabber-admin-api-probe.sh`.
- `standalones/jabber/jabber-user-enum.py`, `jabber-validate.py` — read-only enum / single-cred validation.
- `standalones/jabber/jabber-admin-api-probe.sh` — ejabberd/Prosody/Openfire admin-surface detection.
- `standalones/jabber/openfire-cve-2023-32315.py` — Openfire RCE (`detect`/`exploit`/`cleanup`, gated). Read `standalones/jabber/README.md` + ADR-001 first.

Of the four Jabber probe phases, phases 1/3/4 are skipping when nc is not installed and phase 2 is skipping when openssl is not installed, each with a per-phase dependency-missing line so a partially tooled host still produces usable evidence.


## Gotchas
- STARTTLS is usually mandatory on 5222 before SASL — the **standalone** enum tools
  (`jabber-user-enum.py` / `jabber-validate.py`) handle it, but `enum-jabber.sh`'s SASL,
  IBR, disco and MUC probes use raw `nc` and will silently see empty results if the
  server refuses pre-TLS queries.
- The dispatcher writes the effective XMPP domain to `derived_domain.txt` (priority:
  `ENUM_XMPP_DOMAIN` env → cert SAN → cert CN → the raw IP). Validate that file before
  trusting any negative — an IP-derived domain in the `to=` attribute makes many servers
  refuse the stream outright.
- 5223 (legacy SSL) and 5269 (s2s) speak the same XML but different roles; user-enum targets the client port.
- Openfire admin console is 9090 (HTTP) / 9091 (HTTPS); ejabberd/Prosody expose 5280/5281 (BOSH/HTTP) + their own admin APIs.
- Ports 7070 (HTTP-BOSH) and 7443 (HTTPS-BOSH) are listed in the metadata but the
  dispatcher has no dedicated endpoint handler for them today — expect only phase-1
  banner output on those ports and drive the BOSH probe by hand (`curl -ks
  https://H:7443/http-bind/`) if the engagement requires it.
- 7777 is Openfire's file-transfer proxy — the dispatcher pulls its cert but does no
  further probing; note the exposure and move on unless file-transfer abuse is in scope.
- XEP-0077 registration is often rate-limited or captcha-gated — advertised ≠ always usable.

## Sources
- CVE-2023-32315 (Openfire) advisories; XEP-0077 / XEP-0030 specs; `standalones/jabber/README.md`; ADR-001-19MAY2026-jabber-scope.

<!-- rev10:capabilities:start -->
<!-- synced from enum-jabber.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--help`
- `--port`
- `--targets`
- `--timeout`

### External tools used

`curl`, `host`, `nc`, `openssl`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-xmpp.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `rroemhild/ejabberd:latest`

**Wire-protocol surface:** rroemhild/ejabberd serves XMPP C2S on 5222/tcp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `2.27s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

