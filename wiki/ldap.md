---
service: ldap
title: LDAP / Active Directory
ports: 389, 636, 3268, 3269
aliases: ldaps, globalcatalog, gc
---

# LDAP — quick wins

**When you see it:** 389/tcp open and `ldapsearch -x -H ldap://H -s base namingcontexts`
returns a `DC=` naming context → the base DN is identified but anonymous subtree
access is **not** proven by RootDSE alone. Confirm with one `(objectClass=user)`
query against the base DN; only on success does anonymous enumeration pay off.
On LDAPS ports (636, 3269) swap `ldap://` for `ldaps://` in every example on this
page — the aranum dispatcher does this automatically per port.

> Authorized testing only. Triage is read-only; steps marked ✏️ write to the target.

**Decision gate after RootDSE:** run one anonymous subtree read. If it succeeds,
proceed with the anonymous-bind commands below. If it is refused, supply domain
credentials (`ENUM_USER`/`ENUM_PASS` in the dispatcher's env) and — for full
BloodHound/Certipy collection — also set `ENUM_DC_IP`. Without a DC IP most of
the dispatcher's authenticated checks are recorded in `_skipped-checks.json`
and do not run.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-ldap.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-ldap.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `389, 636, 3268, 3269`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_AUTH_SCOPE`
  - `ENUM_DC_IP`
  - `ENUM_DOMAIN`
  - `ENUM_PASS`
  - `ENUM_USER`

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `impacket`
- `ldapsearch`
- `nxc`

### Phase catalog

- **1 / discovery** — Port probe and protocol handshake
- **2 / enumeration** — LDAP attribute and account-surface checks

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v17 real-daemon sweep (v0.36.17): REAL-DAEMON-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
ldapsearch -x -H ldap://H -s base namingcontexts          # anon — get base DN
ldapsearch -x -H ldap://H -b 'DC=DOMAIN,DC=LOCAL' '(objectclass=*)' | head -60
nxc ldap H -u '' -p ''                                    # null bind check via nxc
nmap -Pn -p389 --script ldap-rootdse H                    # banner + domain info
```

## Quick wins

### Anonymous / null dump of users and computers
```sh
BASE='DC=DOMAIN,DC=LOCAL'
ldapsearch -x -H ldap://H -b "$BASE" '(objectClass=user)' \
    sAMAccountName description memberOf
ldapsearch -x -H ldap://H -b "$BASE" '(objectClass=computer)' \
    dNSHostName operatingSystem
```
*Why:* An anonymous bind can expose every user, group membership, description field (often
contains credentials), and the full computer inventory — no credentials required.

### Description-field credential hunt
```sh
ldapsearch -x -H ldap://H -D "U@DOMAIN" -w P -b 'DC=DOMAIN,DC=LOCAL' \
    '(objectClass=user)' sAMAccountName description \
  | grep -i 'description:' | grep -viE 'built-in|system|service account'
```
*Why:* Administrators frequently store temporary passwords in the `description` field of
user and service accounts — these are world-readable by any authenticated user.

### Find accounts with `userPassword` / `unixUserPassword`
```sh
ldapsearch -x -H ldap://H -D "U@DOMAIN" -w P -b 'DC=DOMAIN,DC=LOCAL' \
    '(|(userPassword=*)(unixUserPassword=*))' sAMAccountName userPassword
```
*Why:* POSIX-extension attributes can store cleartext or weakly-hashed passwords on
mixed Windows/Linux environments (ADAM, Samba, RFC 2307 schema extensions).

### ASREPRoast targets via LDAP
```sh
ldapsearch -x -H ldap://H -D "U@DOMAIN" -w P -b 'DC=DOMAIN,DC=LOCAL' \
    '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
    sAMAccountName
```
*Why:* Filter returns users with `DONT_REQUIRE_PREAUTH` set — these can be AS-REP
roasted without their password (see `wiki/kerberos.md`).

### Kerberoastable SPN accounts via LDAP
```sh
ldapsearch -x -H ldap://H -D "U@DOMAIN" -w P -b 'DC=DOMAIN,DC=LOCAL' \
    '(servicePrincipalName=*)' sAMAccountName servicePrincipalName
```
*Why:* Any user account with an SPN can be Kerberoasted — request its TGS ticket and
crack offline. Cross-run with `GetUserSPNs.py` to get the actual hashes.

### nxc bulk enumeration + BloodHound collection
```sh
nxc ldap H -u U -p P -d DOMAIN --users --groups \
    --kerberoasting kerberoast.txt --asreproast asrep.txt
nxc ldap H -u U -p P -d DOMAIN --bloodhound --collection All \
    --dns-server DC
```
*Why:* Single-command output covers users, groups, Kerberoast/ASREPRoast hashes, and a
BloodHound ingestor run — fastest path to a full attack graph.

### AD CS template enumeration (ESC1–11)
```sh
certipy find -u U@DOMAIN -p P -dc-ip DC -text -json -output certipy
```
*Why:* Certipy audits every certificate template for misconfigurations (ESC1 =
enrollee-supplied SAN → arbitrary cert; ESC4 = write permissions). A single ESC1
template with default configuration is often a direct path to domain admin.
`standalones/windows/Get-ADCSMisconfig.ps1` provides a host-local variant.

### Unconstrained / constrained / RBCD delegation accounts
```sh
# Unconstrained (UAC bit 524288)
ldapsearch -x -H ldap://H -D "U@DOMAIN" -w P -b 'DC=DOMAIN,DC=LOCAL' \
    '(userAccountControl:1.2.840.113556.1.4.803:=524288)' \
    sAMAccountName dNSHostName
# Constrained (msDS-AllowedToDelegateTo set)
ldapsearch -x -H ldap://H -D "U@DOMAIN" -w P -b 'DC=DOMAIN,DC=LOCAL' \
    '(msDS-AllowedToDelegateTo=*)' sAMAccountName msDS-AllowedToDelegateTo
# RBCD (msDS-AllowedToActOnBehalfOfOtherIdentity set)
ldapsearch -x -H ldap://H -D "U@DOMAIN" -w P -b 'DC=DOMAIN,DC=LOCAL' \
    '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' sAMAccountName
```
*Why:* The three delegation modes require different follow-up — unconstrained
needs coerced DC authentication (PetitPotam/DFSCoerce); constrained can be
chained via S4U2Self→S4U2Proxy; RBCD lets an attacker-controlled computer act
*as* the target. The aranum ldap dispatcher enumerates all three.

### Pre-Windows 2000 computer-account candidates
```sh
# UAC bit 4096 = WORKSTATION_TRUST_ACCOUNT; combined with description=pre-Windows 2000
# marker indicates accounts whose password historically defaulted to the hostname.
ldapsearch -x -H ldap://H -D "U@DOMAIN" -w P -b 'DC=DOMAIN,DC=LOCAL' \
    '(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=4096))' \
    sAMAccountName description
```
*Why:* **Candidate signal only.** The filter returns machines whose password *may*
still be the hostname (pre-Win2k provisioning). The aranum dispatcher lists these
and emits an operator-gated validation command — it does not itself try to log
in with that guess.

## aranum helpers
- `aranumtoolkit/network/enum-ldap.sh` — runs ldapsearch RootDSE (anonymous),
  `nxc ldap`/`netexec`, authenticated ldapsearch, `GetUserSPNs.py` and
  `GetNPUsers.py` (no-password sweep only when a domain plus a pre-existing
  `$OUT/_users.lst` are both present), `bloodhound-python`/`bloodhound.py`,
  `certipy`/`certipy-ad`, the three delegation queries, and the pre-Windows-2000
  candidate query. Full BloodHound collection and Certipy both additionally
  require `ENUM_DC_IP`; local/no-domain scope skips most checks and records
  them in `_skipped-checks.json`. nxc's BloodHound mode is labelled
  LDAP-only; the dedicated Python collection uses the `Default` set
  (excluding `Session`), so SMB-session edges are not populated. External
  tools actually invoked: `ldapsearch`, `python3`, `nxc`/`netexec`,
  `GetUserSPNs.py`, `GetNPUsers.py`, `bloodhound-python`/`bloodhound.py`,
  `certipy`/`certipy-ad` (`hashcat` and `host` are **not** called by the
  dispatcher).
- `standalones/windows/Get-ADCSMisconfig.ps1` — host-local ADCS template auditor.

Without nxc/netexec installed the credentialed LDAP paths are dependency-skipping and only the anonymous-bind probes run — the skip line makes clear that any `--users` enumeration was dependency-aborted.


## Gotchas
- Port 3268 is the Global Catalog (GC) — it exposes data from all domains in the forest,
  not just the local domain; use `-b ''` (empty base) for cross-domain queries.
- LDAP signing (`ldapServerIntegrity = 2`) and channel binding block anonymous binds on
  Server 2019+ default policy; LDAPS (636) still works for authenticated queries.
- `namingcontexts` being returned does NOT guarantee full anonymous dump — many DCs allow
  root DSE but restrict subtree reads. Test with an actual `objectClass=user` query.
- Certipy `find` is noisy (many LDAP queries); run during a scheduled maintenance window
  or when detection tolerance allows.

## Sources
- HackTricks `pentesting-ldap`; The Hacker Recipes LDAP recon; PayloadsAllTheThings
  Active Directory — LDAP; Certipy by ly4k (ESC1–11); BloodHound CE docs.

<!-- rev10:capabilities:start -->
<!-- synced from enum-ldap.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--output`
- `--port`
- `--targets`
- `--write`

### External tools used

`hashcat`, `host`, `impacket`, `ldapsearch`, `python3`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-ldap.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `osixia/openldap:latest`

**Wire-protocol surface:** osixia/openldap serves OpenLDAP slapd on 389/tcp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `2.16s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

