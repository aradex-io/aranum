# wiki slice-03 — manual review (17 pages)

Reviewer: slice-3 fork, 2026-12-12. Each page read in full, compared against v0.36.14 state (81 dispatchers, 20 live-validated, UX-26 + defer + Export fix, OT dispatchers under `standalones/ot/`).

**Batch note (all 17 pages):** every page carries a `<!-- rev10:capabilities:start -->` block labelled "synced from enum-X.sh @ aranum v0.36.7 on 11DEC2026 by scripts/wiki-sync-capabilities.py". The label is sync-script-maintained (`DO NOT HAND-EDIT this block`), so a hand-edit here is explicitly disallowed; the right fix is re-running `scripts/wiki-sync-capabilities.py` against v0.36.14 in a sync pass. **Not applied in this manual review** — flagged as a batch finding for the sync pass. Everything else below is prose-content review only.

---

## wiki/pop3.md
POP3 quick-wins page — triage, CAPA plaintext-auth check, auth'd `RETR 1`, spray.
**Current:** Yes — service facts + dispatcher behaviour match v0.36.14.
**Stale claims:** none in prose. Capability block sync label is v0.36.7 (batch note).
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/postgres.md
Postgres quick-wins — trust-auth, `pg_shadow` dump, `COPY FROM PROGRAM`, PL/pgSQL untrusted langs, dblink.
**Current:** Yes — CVE-2019-9193 framing, SCRAM-SHA-256 note, HBA caveat all accurate.
**Stale claims:** "mid-2025" offhand phrase in SCRAM caveat is accurate at the time of writing and still fine. Nothing stale.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/print.md
JetDirect/PJL/LPD — PRET fingerprint, FSDIRLIST, NVRAM capture.
**Current:** Yes — dispatcher two-evidence rule matches current `enum-print.sh`.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/rabbitmq.md
RabbitMQ — management API, queue read, hash crack (hashcat -m 1420), AMQP probe.
**Current:** Yes — aligns with rev7 live-validation of rabbitmq and current `enum-rabbitmq.sh`.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/radius.md
RADIUS — BlastRADIUS (CVE-2024-3596) precondition check, opt-in via `ENUM_RUN_RADIUS=1`/`--radius`.
**Current:** Yes — gated-by-design bucket in UNVALIDATED-CLASSIFICATION-11DEC2026 matches.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/rdp.md
RDP — NLA recon, BlueKeep (CVE-2019-0708), nxc cred check, xfreerdp PTH, screenshot.
**Current:** Yes — correctly separates BlueKeep from `smb-vuln-ms12-020` (DoS) still run by `enum-rdp.sh`.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/redis.md
Redis — authorized_keys write, cron shell, webshell, replication RCE (CVE-2022-0543 Lua escape), module load.
**Current:** Yes — standalone helpers (`redis-rogue-master.py`, `redis-rce-ssh.sh`, `redis-rce-module.sh`) all present.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/rethinkdb.md
RethinkDB — V0_4 driver handshake on 28015, unauth admin UI on 8080.
**Current:** Yes — dispatcher behaviour matches.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/rsync.md
Rsync — module list, pull, push to writable module, `auth users` brute.
**Current:** Yes. One nit: capability block's "External tools used: `host`" is suspect for an rsync dispatcher (should be `rsync`, possibly `nmap`, `nc`); this is sync-block scope so belongs to the batch-note sync pass.
**Stale claims:** none in prose.
**Suggested edit:** none needed (sync pass covers the tool list).
**Confidence:** high.

## wiki/sip.md
SIP/VoIP — vendor fingerprint, SIPVicious svwar/svcrack, extension enum.
**Current:** Yes — gated-by-noise rationale still correct.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/slp.md
SLP — CVE-2023-29552 (CallStranger-style amplification) precondition flag, opt-in via `--slp`/`ENUM_RUN_SLP=1`.
**Current:** Yes — capability-vocab block at tail is intentional and still reflects dispatcher wording.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/smb.md
SMB — null session, RID brute, GPP cpassword, NTLM relay (signing disabled), MS17-010, Zerologon check.
**Current:** Yes — standalone helpers (`Get-GPPCPassword.ps1`, `Get-PetitPotamSignals.ps1`, etc.) present; `enum-smb.sh` tool list matches.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/smtp.md
SMTP — VRFY/EXPN/RCPT enum, 19-variation open-relay sweep, SPF/DMARC check, smuggling (CVE-2023-51764/5/6).
**Current:** Yes — all `standalones/smtp/*` helpers exist.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/snmp.md
SNMP — community brute, full MIB walk, ARP/route recon, Cisco config exfil, SNMPv3 user enum.
**Current:** Yes — UDP-centric bucket in classification doc matches.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/solr.md
Solr — CVE-2019-17558 Velocity RCE, CVE-2023-50386 ConfigSet RCE, CVE-2017-12629, CVE-2021-27905.
**Current:** Yes — CVE references match dispatcher's KB block.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/squid.md
Squid / open proxy — pivot via `-x`, cachemgr config leak, `ENUM_PROXY_TEST_URL`.
**Current:** Yes — dispatcher env-var name matches.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

## wiki/ssdp.md
SSDP / UPnP — M-SEARCH, LOCATION descriptor fetch, CVE-2020-12695 CallStranger, opt-in via `--ssdp`/`ENUM_RUN_SSDP=1`.
**Current:** Yes — gated-by-design classification matches.
**Stale claims:** none.
**Suggested edit:** none needed.
**Confidence:** high.

---

## Tally

- Pages reviewed: 17/17.
- Fully CURRENT (prose): 17/17.
- Stale prose claims: 0.
- Missing dispatcher refs: 0 (each page cites only its own `enum-X.sh`, all present in tree).
- Batch finding: all 17 capability blocks carry `v0.36.7` sync label (now 7 releases behind). Next `scripts/wiki-sync-capabilities.py` run against v0.36.14 refreshes the label and resyncs flags/tools. Not hand-editable.
- Also noted: `wiki/rsync.md` capability block's tool list looks thin (only `host`) — sync pass should pick up the actual tool set from `enum-rsync.sh`.

## Edits applied

None. All 17 pages' prose is current for v0.36.14; the single batch finding (rev10 sync-label freshness across every page in the slice) is sync-script territory, not hand-edit territory.
