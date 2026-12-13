---
service: dns
title: DNS
ports: 53
aliases: named, bind, unbound, powerdns
---

# DNS — quick wins

**When you see it:** 53/tcp or 53/udp open → zone transfer is the first move; a
permissive server hands you the complete hostname inventory in one query.
AXFR requires reachable **TCP/53** specifically (UDP/53 alone is not
enough).

> Authorized testing only. These queries are read-only but **active**:
> AXFR attempts, record queries, and dictionary brute forcing are issued
> against the target and may be noisy and logged. "Read-only" is not
> "passive".

**Operator step first:** establish the in-scope zone apex, export
`ENUM_DOMAIN=<zone>`, resolve every authoritative NS, then test AXFR
against each NS with TCP/53 reachable. Without `ENUM_DOMAIN` the aranum
dispatcher only probes `version.bind` — the AXFR, SOA/NS/MX/TXT, and
dnsrecon steps are **all skipped**.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-dns.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-dns.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `53`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_DNS_`
  - `ENUM_DNS_BRUTE_LIST`
  - `ENUM_DNS_DIG_RETRY`
  - `ENUM_DNS_DIG_TIMEOUT`
  - `ENUM_DNS_PARALLEL`
  - `ENUM_DNS_RECON_PARALLEL`
  - `ENUM_DNS_RECON_TIMEOUT`
  - `ENUM_DOMAIN`

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `dns`

### Phase catalog

- **1 / discovery** — DNS responder probe
- **2 / enumeration** — Zone transfer and resolver checks

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v17 real-daemon sweep (v0.36.17): REAL-DAEMON-CLEAN.
- v5 real-network sweep (v0.36.23): **LIVE-REAL-CLEAN** against `127.0.0.1:1053` (rc=0) — real bind9 caching resolver; listener on high port to avoid host resolver conflict

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
dig @H version.bind chaos txt +short          # BIND version disclosure
dig @H DOMAIN SOA +short                      # confirms authoritative server
dig @H DOMAIN NS +short                       # name server list
dig @H DOMAIN ANY                             # any-record dump (often rate-limited)
nmap -Pn -sU -p53 --script dns-service-discovery,dns-nsid H
```

## Quick wins

### Zone transfer (AXFR)
```sh
dig axfr @H DOMAIN                            # full zone dump
host -l DOMAIN H                              # alternative if dig not available
dnsrecon -d DOMAIN -n H -t axfr
```
*Why:* a misconfigured server authorises AXFR to any client, returning every hostname,
IP, MX, TXT, and PTR record in the zone in a single query. One zone transfer replaces
days of subdomain bruting. Succeeds on old BIND installs and internal nameservers that
haven't restricted `allow-transfer`.

### Subdomain brute force
```sh
dnsrecon -d DOMAIN -n H -t brt -D WORDLIST
dnsenum --dnsserver H --enum -p 0 -s 0 -f WORDLIST DOMAIN
gobuster dns -d DOMAIN -r H:53 -w WORDLIST -t 50
```
*Why:* when AXFR is blocked, brute force resolves hostnames from a wordlist via the
target resolver. Use SecLists `subdomains-top1million-5000.txt` for broad coverage;
`subdomains-top1million-110000.txt` for deep coverage.

### Any-record dump
```sh
dig @H DOMAIN ANY
dig @H DOMAIN MX +short
dig @H DOMAIN TXT +short                      # SPF, DKIM selectors, cloud tokens
dig @H DOMAIN NS +short
```
*Why:* TXT records frequently contain sensitive data — SPF policy (`include:` chains
reveal third-party mail services), DKIM public keys, Google/Azure verification tokens,
and sometimes internal notes. MX records identify mail infrastructure.

### Cache snooping (non-recursive query)
```sh
dig @H DOMAIN +norecurse
dig @H TARGET_HOSTNAME A +norecurse
```
*Why:* if the resolver has a record cached (TTL < max), it returns it without going
upstream. Absence of a record (NXDOMAIN or TTL=0) on `+norecurse` suggests no recent
lookup — useful for determining whether a domain/host has been recently visited by
clients behind H.

### Reverse PTR sweep
```sh
dnsrecon -r SUBNET/CIDR -n H                  # e.g., 10.10.10.0/24
for i in $(seq 1 254); do dig @H -x 10.10.10.$i +short; done
```
*Why:* PTR records reveal hostnames for IPs you discovered during nmap; often exposes
naming conventions (e.g., `prod-db-01`, `dev-jenkins`) that guide further targeting.

### NSEC zone walking (DNSSEC-signed zones)
```sh
# NSEC: query a non-existent name; AUTHORITY section reveals next valid name in chain
dig @H nonexistent.DOMAIN NSEC +dnssec
ldns-walk @H DOMAIN                           # automated walk if ldns-utils installed
```
*Why:* DNSSEC with NSEC (not NSEC3) creates an ordered linked list of all zone names.
Walking the chain enumerates the full zone without AXFR. NSEC3 obscures names via
hashing but is still brute-forceable offline with hashcat if the iteration count is low
(use `dig @H randomname.DOMAIN +dnssec` to extract salt and iterations from the response).

## aranum helpers
- `aranumtoolkit/network/enum-dns.sh` — `version.bind` probe, AXFR attempt
  (`$ENUM_DOMAIN`), SOA/NS/MX/TXT lookups, dnsrecon `std,axfr,brt` sweep.
  Target IPs are taken from the targets file with any `:port` **stripped**
  — the dispatcher always queries DNS's default port (53) and offers no
  `--port` surface.
  - Without `ENUM_DOMAIN` only `version.bind` runs; AXFR, record queries,
    and dnsrecon are skipped.
  - The dnsrecon sweep ALSO requires the `dnsrecon` binary AND a
    reachable wordlist. If `dnsrecon` is missing, dnsrecon is skipped. If
    the wordlist is missing the dispatcher logs a miss and skips the
    entire `std,axfr,brt` invocation (not just the brute-force stage).
  - Operational tuning knobs (all optional):
    - `ENUM_DNS_DIG_TIMEOUT=2` / `ENUM_DNS_DIG_RETRY=1` per-dig
      `+time=`/`+retry=`
    - `ENUM_DNS_PARALLEL=32` host fan-out for `dig` (1–128)
    - `ENUM_DNS_RECON_PARALLEL=8` host fan-out for `dnsrecon` (1–32)
    - `ENUM_DNS_RECON_TIMEOUT=300` wall-clock cap on `dnsrecon` per IP;
      `timeout` is invoked with `--kill-after=10` and a hit on the cap
      writes a partial-output banner into `dnsrecon_<ip>.txt`.
    - `ENUM_DNS_BRUTE_LIST=<path>` override the default wordlist
      (default: `/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt`;
      the dispatcher silently falls back to the 5k / 20k SecLists files or
      `/usr/share/dnsrecon/subdomains-top1mil-5000.txt` if the 110k list
      is absent, so coverage may be smaller than you asked for).
  - Runtime tools actually invoked: `dig`, `xargs`, `bash`, optional
    `dnsrecon`, `timeout`. `host` is **not** called by this dispatcher.

## Gotchas
- The auto-generated **Capabilities** block below advertises
  `--kill-after`, `--port`, and `--timeout` and lists `host` as an
  external tool; these are artifacts of the wiki-sync-capabilities
  scanner — `--kill-after` is an internal arg passed to `timeout`,
  `--port` and `--timeout` are not dispatcher CLI options, and the
  dispatcher never invokes `host`. Trust the prose above over the
  sync block until the sync script learns to ignore internal-use
  tokens.
- `dig ANY` is increasingly answered with an empty `ANSWER` section on modern resolvers
  (RFC 8482); query individual record types instead.
- AXFR over UDP is not supported — TCP only. If `dig axfr @H DOMAIN` times out, confirm
  TCP 53 is reachable (`nmap -Pn -p53 -sT H`).
- Internal authoritative servers often allow AXFR from specific subnets only; if you are
  on the correct internal range it may succeed even when internet-facing does not.
- `+norecurse` cache snooping only works against open/recursive resolvers — authoritative-
  only servers will return REFUSED or NXDOMAIN regardless.
- `ldns-walk` requires `ldns-utils`; on Debian/Ubuntu: `apt install ldns`.

## Sources
- HackTricks `53-pentesting-dns`; Hackviser DNS; Pentest Partners "DNSSEC NSEC — the
  accidental treasure map"; PayloadsAllTheThings DNS; dnsrecon / dnsenum documentation.

AXFR success on an internet-facing authoritative is a high-value finding — the dispatcher tags it as critical because a full zone transfer is a confidentiality breach (internal hostnames, mail routes, split-horizon layout) and often enables follow-on takeover of orphaned sub-domain records.

<!-- rev10:capabilities:start -->
<!-- synced from enum-dns.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--kill-after`
- `--output`
- `--port`
- `--targets`
- `--timeout`

### External tools used

`dig`, `host`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-dns.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `ubuntu/bind9:latest`

**Wire-protocol surface:** ubuntu/bind9 serves ISC BIND 9 on 53/udp+tcp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.06s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

