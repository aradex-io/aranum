---
service: tftp
title: TFTP
ports: 69/udp
aliases: tftpd, trivial-ftp
---

# TFTP — quick wins

**When you see it:** 69/udp answers an RRQ with a DATA packet (opcode `0x0003`) → the file exists and
TFTP has **no auth**. A blind read of `running-config`/`startup-config` typically yields SNMP
communities, type-7 enable secrets, and VPN PSKs.

> Authorized testing only. Commands assume you have written authorization for the
> target. Read-only triage first; anything that writes/changes state is marked ✏️.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-tftp.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-tftp.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `69/udp`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`

### Phase catalog

- **1 / enumeration** — canonical config-name RRQ

### Risk & scope

- Tags: `udp`, `network-gear`.
- Next action: Pull readable device configs (SNMP/enable secrets)

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v17 real-daemon sweep (v0.36.17): REAL-DAEMON-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nmap -sU -p69 --script tftp-enum H            # brute a canonical filename wordlist
tftp H -c get running-config -                # DATA reply = file exists (no auth)
```

## Quick wins

### Blind config grab
```sh
for f in running-config startup-config config.text network-confg cisco.cfg system.cfg pxelinux.cfg/default bootstrap.cfg; do
  tftp H -c get "$f" "loot_${f//\//_}" && echo "GOT $f"
done
```
*Why:* TFTP has no directory listing, so you guess canonical names. Network-gear configs are the
jackpot — they hold SNMP RW communities, enable secrets (often reversible type-7), and tunnel PSKs.
This list mirrors what the aranum dispatcher probes (`running-config`, `startup-config`, `config.text`,
`network-confg`, `cisco.cfg`, `pxelinux.cfg/default`, `bootstrap.cfg`, `system.cfg`); extend with
device-specific names (`<hostname>-confg`, `<hostname>.cfg`) before giving up.

### PXE / boot artifacts
```sh
tftp H -c get pxelinux.cfg/default
tftp H -c get bootstrap.cfg
```
*Why:* PXE configs point at kernel/initrd/preseed images and sometimes embed install-time creds or
kickstart URLs — a foothold into the provisioning chain.

### After aranum runs — read the artefacts, then fetch
Decision gate before guessing more filenames:
1. Check `$OUT/<ip>/tftp_readable.txt` — the dispatcher records **names only**, not file contents,
   so you still need `tftp <ip> -c get <name>` to pull each one.
2. If that file is absent, open `$OUT/<ip>/tftp_nmap_<port>.txt` — `nmap --script tftp-enum` only
   runs when the Python probe records neither DATA nor ERROR, so its presence tells you the
   service never answered Python at all (vs a sleepy ERROR responder).
3. Only then expand to device-specific guesses.

## aranum helpers
- `aranumtoolkit/network/enum-tftp.sh` — dispatcher. Python RRQ for `running-config`,
  `startup-config`, `config.text`, `network-confg`, `cisco.cfg`, `pxelinux.cfg/default`,
  `bootstrap.cfg`, `system.cfg` with a fixed 3-second receive timeout. DATA (`0x0003`) writes the
  filename to `tftp_readable.txt` and raises a CRITICAL. ANY response (DATA or ERROR) writes
  `tftp_${port}.txt` so the Nmap fallback is suppressed — `nmap --script tftp-enum` runs only when
  Python saw nothing at all, and its output lands in `tftp_nmap_${port}.txt` without being parsed
  back into findings. The wiki's "External tools used" block lists `tftp`, but the dispatcher
  never invokes it; `tftp` is for the operator's follow-up fetch.

## Gotchas
- Read-only guessing game: no listing, so coverage depends on the filename list. Add device-specific
  names (`<hostname>-confg`, `<hostname>.cfg`).
- An ERROR reply (`0x0005`) proves a TFTP responder answered, but the dispatcher checks only the
  opcode — not the TFTP error code — so it does **not** prove the file is absent. The response could
  be "access denied", "unknown transfer ID", or another condition; verify with your own `tftp <ip>
  -c get <name>` before writing the host off.
- Firewalls often let the RRQ out but block the server's ephemeral-port DATA reply back — a get can
  hang; confirm return path.
- `tftp_readable.txt` is a name list only — fetching the files is a follow-up step, and the Nmap
  fallback's output in `tftp_nmap_<port>.txt` is not parsed into `tftp_readable.txt` or promoted as
  a finding, so skim it by hand when it exists.

## Sources
- HackTricks `69-udp-pentesting-tftp`; nmap `tftp-enum` docs; Cisco type-7 secret notes; aranum `enum-tftp.sh` header.

<!-- rev10:capabilities:start -->
<!-- synced from enum-tftp.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`nmap`, `python3`, `tftp`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-tftp.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `pghalliday/tftp:latest`

**Wire-protocol surface:** pghalliday/tftp serves tftpd-hpa on 69/udp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `24.52s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

