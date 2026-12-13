---
service: giop
title: CORBA / GIOP
ports: 535, 683, 684, 1049, 1050, 2809, 2810, 3528, 3529, 10500, 11111
aliases: iiop, corba, corba-iiop, nsiiops
---

# CORBA / GIOP — quick wins

**When you see it:** a port whose first four reply bytes are the ASCII magic `GIOP`
(`47494f50`). The dispatcher (`aranumtoolkit/network/enum-giop.sh`) accepts *any*
message type past that magic — Request (0x00), Reply (0x01), LocateReply (0x04),
MessageError (0x06), Fragment (0x07), and so on. There is no distinct `UserException`
frame type in GIOP; a user exception travels inside a Reply body. TAO, omniORB, JacORB,
and the legacy Sun ORB all have known pre-auth surface, including the anonymous naming
service. The former zero-body-length magic probe is silently dropped by modern ORBs
(Payara, newer TAO, recent OmniORB); since v0.36.3 the dispatcher uses the decodable
`_non_existent` probe (via `_giop_probe.py`) which every compliant ORB has to answer.
For ports **684** (corba-iiop-ssl) and **2810** (corbaloc TLS), the dispatcher wraps
the probe in TLS automatically — the manual probe command in this page's Triage block
must pass `--tls` on those ports.

> Authorized testing only. Triage is the `_non_existent` probe only — no further method
> invocation, no object-reference enumeration without engagement sign-off.
>
> First evidence to inspect: `OUT/<ip>/giop_<port>.txt` (printable-strings dump of the
> reply) and the hit line. The GIOP header version is the protocol version, **not** the
> ORB product release — do not treat `GIOP v0100` as a vendor version number.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-giop.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-giop.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `535, 683, 684, 1049, 1050, 2809, 2810, 3528, 3529, 10500, 11111`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `openssl`

### Phase catalog

- **1 / discovery** — GIOP magic probe and MessageError response
- **2 / enumeration** — ORB version and product fingerprint

### Risk & scope

- Tags: `corba`, `legacy`, `rpc`.
- Priority base: `600`.
- Next action: Review ORB product and anonymous naming-service surface

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
# Preferred: stdlib GIOP 1.0 Request probe (shipped as _giop_probe.py). Calls
# _non_existent on the standard INIT object key; captures the reply bytes to
# --out and emits a one-line verdict on stderr:
#   ok giop reply bytes=N   /  no-reply  /  not-giop  /  tcp-error
python3 -I aranumtoolkit/network/_giop_probe.py H 2809 \
    --timeout 3 --out giop_2809.bin
# For TLS-wrapped ports (684, 2810) you MUST pass --tls, matching what the dispatcher
# does automatically:
python3 -I aranumtoolkit/network/_giop_probe.py H 684 --tls \
    --timeout 3 --out giop_684.bin
xxd giop_2809.bin | head                          # first 4 bytes == 47494f50 (ASCII "GIOP")
                                                  # byte 6 = GIOP minor; byte 7 = msgtype
                                                  #   0 Request / 1 Reply / 4 MessageError / …

# Legacy fallback (only when python3 is unavailable; modern ORBs may drop it silently):
printf 'GIOP\x01\x00\x00\x00\x00\x00\x00\x00' | nc -w 3 H 2809 | xxd -p | head

# Nmap coverage for the common ORB ports (matches the dispatcher's covered set):
nmap -sV --script "iiop-info,giop-info" \
    -p 535,683,684,1049,1050,2809,2810,3528,3529,10500,11111 H
# 11211 is also probed when nmap already labelled the service CORBA/IIOP; otherwise
# it belongs to memcached and SERVICE_MAP sends it to that dispatcher instead.
```

The dispatcher writes three artifacts per endpoint:

- `OUT/<ip>/giop_<port>.bin` — raw reply bytes (first 256 B).
- `OUT/<ip>/giop_<port>.txt` — printable strings from the reply body (from `strings -n 6`).
- `OUT/<ip>/giop_<port>.probelog` — one-line verdict from `_giop_probe.py`
  (`ok` / `no-reply` / `not-giop` / `tcp-error`).

Inspect `giop_<port>.txt` and the hit line for a concrete product release string before
mapping to any CVE; an "unidentified ORB" hit is a protocol confirmation, not a product
identification.

## Quick wins

### Anonymous naming service — object reference inventory
```sh
# omniORB nameclt against the standard COSNaming root context on 2809:
nameclt list -ORBInitRef NameService=corbaloc:iiop:1.2@H:2809/NameService

# JacORB equivalent:
jacorb-nameclt -ORBInitRef NameService=corbaloc:iiop:1.2@H:2809/NameService list
```
*Why:* a stock-config naming service answers anonymously and discloses every registered
object, module, and interface — this is the "directory listing" of the ORB and feeds the
next step (IDL recovery / method enumeration). The dispatcher does not probe or enumerate
the naming service itself — these commands run only if a naming service is reachable.
Stop here unless the engagement authorizes method calls.

### Dispatcher-aligned ORB → CVE map

The dispatcher searches the reply body for a product release string (TAO, omniORB,
JacORB, or Sun ORB / JavaORB) via `strings -n 6` and four fixed signatures. If no
signature matches, the hit reads *"CORBA ORB (unidentified)"* — do **not** map a CVE
from GIOP version alone.

Once a release *is* identified, cross-check against the dispatcher's follow-up list in
`_hints.txt`:

- **TAO ≤ 3.1.2** → CVE-2020-11888 (buffer overflow in IOR parsing).
- **omniORB ≤ 4.2.4** → CVE-2014-1909 (TLS downgrade on corbaloc).
- **JacORB ≤ 3.9** → auth-bypass family across the 3.x line.
- **JBoss CORBA on 3528 / 3529** → multi-vendor serialization RCEs in the broader
  JBoss family; correlate with `enum-jmx.sh` and the `standalones/jmx` tooling.

### JacORB JNDI deserialization — escalation only
If a JacORB release lands in the JacORB-3.x auth-bypass window and an IIOP listener is
reachable, JNDI payload injection via a crafted IOR is a documented post-triage path.
Do NOT send the payload during triage — record the version and escalate.

## Avoid (don't do during triage)
- No `_narrow` / `bind` against discovered references — that's a method call, not a probe.
- No IOR submission with a remote `corbaloc` — ORBs will fetch the IOR and parse it.
- The dispatcher automatically performs its minimal TLS-wrapped probe on 684 and 2810;
  do **not** perform additional SSL/IIOP session negotiation unless the engagement covers it.

## Gotchas
- The capabilities block's external-tools list omits runtime dependencies the dispatcher
  needs: `xxd` (hex peek of the reply magic + msgtype / version extraction), `strings`
  (product-signature search), and `timeout` (all legacy fallback probes). `python3` is
  listed but is the preferred, not fallback, path.
- Port 11211 doubles as memcached. `enum-giop.sh` only probes it when nmap already
  labelled the service CORBA/IIOP; otherwise SERVICE_MAP routes it to the memcached
  dispatcher. If you see no GIOP output on 11211, check the memcached evidence file.
- Product identification is signature-matching against four printable-string patterns
  — any ORB that strips exception detail from the reply will show as "unidentified"
  even when the vendor is known from banner-adjacent evidence.

<!-- rev10:capabilities:start -->
<!-- synced from enum-giop.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--help`
- `--port`
- `--quiet`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`host`, `nc`, `nmap`, `openssl`, `python3`, `responder`

### CVEs / KB references

- [CVE-2014-1909](https://nvd.nist.gov/vuln/detail/CVE-2014-1909)
- [CVE-2020-11888](https://nvd.nist.gov/vuln/detail/CVE-2020-11888)

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-giop.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `giop-lab-tao:24.04`

**Wire-protocol surface:** giop-lab-tao serves TAO CORBA on 1050/tcp (local build from earlier research).

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.16s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

