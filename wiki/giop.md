---
service: giop
title: CORBA / GIOP
ports: 535, 683, 684, 1049, 1050, 2809, 2810, 3528, 3529, 10500, 11111
aliases: iiop, corba, corba-iiop, nsiiops
---

# CORBA / GIOP — quick wins

**When you see it:** a port accepting the GIOP 1.0 magic probe
`GIOP\x01\x00\x00\x00\x00\x00\x00\x00` and replying with a GIOP `MessageError` (message
type 0x06). That handshake confirms an ORB — TAO, omniORB, JacORB, and the legacy Sun
ORB all have known pre-auth surface, including the anonymous naming service.

> Authorized testing only. Triage is the magic-byte probe only — no method invocation,
> no object-reference enumeration without engagement sign-off.

## Triage (read-only)
```sh
# Magic probe + hex dump (dispatcher uses this exact sequence)
printf 'GIOP\x01\x00\x00\x00\x00\x00\x00\x00' | nc -w 3 H 2809 | xxd -p | head

# First 4 bytes of a healthy reply == 47494f50 (ASCII "GIOP")
# Byte 7 = 0x06 (MessageError) — expected response to a malformed probe
# Bytes 4-5 = ORB's GIOP major/minor version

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
