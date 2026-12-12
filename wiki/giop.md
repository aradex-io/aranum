---
service: giop
title: CORBA / GIOP
ports: 535, 683, 684, 1049, 1050, 2809, 2810, 3528, 3529, 10500, 11111
aliases: iiop, corba, corba-iiop, nsiiops
---

# CORBA / GIOP — quick wins

**When you see it:** a port replying to a CDR-aligned GIOP 1.0 `Request` with any valid
GIOP frame (`Reply` / `LocateReply` / `MessageError` / `UserException`). That handshake
confirms an ORB — TAO, omniORB, JacORB, and the legacy Sun ORB all have known pre-auth
surface, including the anonymous naming service. The former zero-body-length magic probe
is silently dropped by modern ORBs (Payara, newer TAO, recent OmniORB); since v0.36.3
the dispatcher (`aranumtoolkit/network/enum-giop.sh`) uses the decodable
`_non_existent` probe (via `_giop_probe.py`) which every compliant ORB has to answer.

> Authorized testing only. Triage is the `_non_existent` probe only — no further method
> invocation, no object-reference enumeration without engagement sign-off.

## Triage (read-only)
```sh
# Preferred: stdlib GIOP 1.0 Request probe (shipped as _giop_probe.py). Calls
# _non_existent on the standard INIT object key; captures the reply bytes to
# --out and emits a one-line verdict on stderr:
#   ok giop reply bytes=N   /  no-reply  /  not-giop  /  tcp-error
python3 -I aranumtoolkit/network/_giop_probe.py H 2809 \
    --timeout 3 --out giop-reply.bin
xxd giop-reply.bin | head                         # first 4 bytes == 47494f50 (ASCII "GIOP")
                                                  # byte 6 = GIOP minor; byte 7 = msgtype
                                                  #   0 Request / 1 Reply / 4 MessageError / …

# Legacy fallback (only when python3 is unavailable; modern ORBs may drop it silently):
printf 'GIOP\x01\x00\x00\x00\x00\x00\x00\x00' | nc -w 3 H 2809 | xxd -p | head

# Nmap coverage for the common ORB ports
nmap -sV --script "iiop-info,giop-info" -p 2809,2810,1049,1050,3528,3529,10500 H
```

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
next step (IDL recovery / method enumeration). Stop here unless the engagement authorizes
method calls.

### TAO / omniORB version → known CVEs
The dispatcher parses the ORB product and GIOP version. TAO ≤ 2.5a is vulnerable to
CVE-2019-18213 (pre-auth deserialization). omniORB ≤ 4.1.6 drops IORs with
`corbaloc:iiop:` scheme accepting arbitrary endpoints — a gadget chain for SSRF-via-ORB.

### JacORB JNDI deserialization (CVE-2016-5002 family)
If version banner shows JacORB 3.6.x or earlier and an IIOP listener is reachable,
JNDI payload injection via a crafted IOR can cause arbitrary class load. Do NOT send
the payload during triage — record the version and escalate.

## Avoid (don't do during triage)
- No `_narrow` / `bind` against discovered references — that's a method call, not a probe.
- No IOR submission with a remote `corbaloc` — ORBs will fetch the IOR and parse it.
- No IIOP-over-SSL session negotiation unless the engagement covers it.

<!-- rev10:capabilities:start -->
<!-- synced from enum-giop.sh @ aranum v0.36.18 on 12DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.18)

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

<!-- aranum:dispatcher-findings:start -->
## Dispatcher findings (emitted by `enum-giop.sh`)

This list is auto-generated from the dispatcher source
(`aranumtoolkit/network/enum-giop.sh`) — every `hit`
and `miss` category the dispatcher can write to `_findings.txt`.

### Finding categories (`hit` calls)

- giop responds at : GIOP v… msgtype=… (…) — CORBA ORB fingerprint
- giop responds at : GIOP v… msgtype=… — CORBA ORB (unidentified)

<!-- aranum:dispatcher-findings:end -->
