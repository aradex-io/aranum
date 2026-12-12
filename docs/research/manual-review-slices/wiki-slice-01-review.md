# wiki slice-01 manual review — v0.36.15

Scope: 17 wiki pages. Reviewed against v0.36.14 reality (live-set 20/81, 81-catalogue, UX-26, Export fix). None of these pages carries a global dispatcher-count claim; each is a per-service quickwin page.

Shared note: every page carries an auto-synced `rev10:capabilities @ aranum v0.36.7 on 11DEC2026` block from `scripts/wiki-sync-capabilities.py`. The pinned version (v0.36.7) is dated-artifact metadata owned by the sync script, not stale prose — the sync script owns refresh cadence, and the CLI flags + external tools recorded there match the current dispatchers I spot-checked. Not flagged as stale per page; one sync-pass bump handles it globally.

---

## wiki/ftp.md
Anonymous-login first, vsftpd 2.3.4 backdoor, bounce scan, PASV sniff.
**Current:** matches v0.36.14. `enum-ftp.sh` exists; triage + ✏️ labelling clean. ftp counts in LIVE-VALIDATED bucket (INFO class via 220 greeting).
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/giop.md
CORBA/GIOP probe via `_giop_probe.py`; TAO/omniORB/JacORB version → CVE pivot.
**Current:** matches v0.36.14. References `v0.36.3` for the _non_existent probe switch — historic marker, correct. Dispatcher path + opt-in posture match the "gated-by-design"/stateful-emulator-ish classification.
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/git.md
git-daemon anonymous read; ls-remote + raw upload-pack over nc.
**Current:** matches v0.36.14. Dispatcher path, tools (`git`, `nc`), gotchas consistent with classification bucket (stateful-emulator-required).
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/hpc.md
Slurm/HTCondor/YARN read-side only; explicit "no job submission" scope.
**Current:** matches v0.36.14. OPSEC §9 posture correct (read-side, `--write` guard honoured). hpc sits in stateful-emulator-required bucket.
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/http.md
Tech fingerprint → CVE pivot, exposed `.git`/`.env`, actuator, swagger, defaults, LFI, SSRF; `--probe-only`, `--no-nuclei` etc. capability block large.
**Current:** matches v0.36.14. Capability vocabulary block is live-generated from the dispatcher and is fully current (ESC8, CORS, VPN families, BMC families, Platform families). http is in stateful-emulator-required bucket; wiki correctly refers to live-container validation surface.
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/ike.md
IKE/IPsec aggressive-mode PSK harvest, doubly gated via `ENUM_IKE_AGGRESSIVE_MODE=1`.
**Current:** matches v0.36.14. "Opt-in / aggressive" framing matches classification `gated-by-design (ENUM_RUN_*=1)` bucket exactly.
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/imap.md
143/993 capability + plaintext-auth check; ✏️ LOGIN + credential spray.
**Current:** matches v0.36.14. Dispatcher helper + spray-scheduler references correct; imap in LIVE-VALIDATED (pre-existing container row).
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/influxdb.md
1.x unauth SHOW DATABASES; CVE-2019-20933 JWT bypass; `/debug/vars`.
**Current:** matches v0.36.14. influxdb in stateful-emulator-required bucket (HTTP service returning canned JSON); the G1 fixture plan already lists it as a target for this wave.
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/ipmi.md
Cipher-0 bypass, RAKP hash dump (hashcat -m 7300), default creds.
**Current:** matches v0.36.14. ipmi in `gated-by-design` bucket (UDP + hardware emulation); wiki lists all three paths honestly.
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/ipp.md
CUPS/IPP; CVE-2024-47176 chain flagging (version-only, no exploit).
**Current:** matches v0.36.14. ipp in stateful-emulator-required bucket; explicit "beyond aranum read-side scope" framing matches OPSEC §9.
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/irc.md
IRCv3 handshake; UnrealIRCd 3.2.8.1 backdoor; InspIRCd/ngIRCd/Charybdis variants.
**Current:** matches v0.36.14 — this is the dispatcher the v0.36.14 banner-fixture sweep just added live validation for (stateful IRC responder on 6668 → `enum-irc.sh` → LIVE-FINDING). Wiki already named the CAP LS/NICK/USER→CAP END flow the fixture implements; no edit needed.
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/jabber.md
XMPP; XEP-0077 register detection, SASL user-enum, Openfire CVE-2023-32315 (detect/exploit/cleanup gated).
**Current:** matches v0.36.14. standalones/jabber helper paths all extant; ADR-001 reference preserved; jabber in stateful-emulator-required bucket.
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/jmx.md
RMI registry; MLet/beanshooter RCE when auth disabled; deserialization with creds.
**Current:** matches v0.36.14. Capability-vocab block names JRMI, Prometheus JMX Exporter cross-check — matches rev3 §3 historic observation (mem #66103 era). jmx in stateful-emulator-required bucket.
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/jsonrpc.md
Ethereum geth/erigon, Bitcoin, Solana; `rpc.discover`/`system.listMethods`; smart-fuzz introspection v0.36.1+.
**Current:** matches v0.36.14. "v0.36.1+" is a correct historic marker for the smart-fuzz introduction (task #23–#25 in the task log). jsonrpc in stateful-emulator-required bucket (HTTP + plain-TCP).
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/kafka.md
PLAINTEXT listener metadata via kcat; consume/produce; SASL mech detection.
**Current:** matches v0.36.14. kafka in auth-walled bucket (dispatcher gated by credentials/SASL mechanism); wiki correctly notes SASL path.
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/kerberos.md
AS-REQ user enum, ASREPRoast, Kerberoast, spray, pass-the-ticket, golden ticket.
**Current:** matches v0.36.14. kerberos in UDP-centric/auth-walled region of the catalogue — classification doc lists kerberos under UDP-centric; wiki correctly acknowledges needing kerbrute/impacket + a user list to proceed.
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

## wiki/kubernetes.md
6443/8080/10250/10255/2379 probes; anonymous kubectl; kubelet exec; etcd dump; SA-token abuse; dashboard; privileged pod escape.
**Current:** matches v0.36.14. kubernetes in stateful-emulator-required bucket (and listed in G1 fixture plan as an HTTP-JSON stub target). Helper `enum-etcd.sh` referenced here — verified in classification doc under same bucket.
**Stale claims:** none
**Suggested edit:** none needed
**Confidence:** high

---

## Tally
- clean: 17
- needs-edit: 0
- unsure: 0

## Edits applied
None (no high-confidence stale content in this slice). The only across-the-board drift is the `v0.36.7` sync-date pin in each `rev10:capabilities:start` block — that is owned by `scripts/wiki-sync-capabilities.py`, not per-page hand-edits, so bumping it belongs to a single sync-pass commit at the end of the v0.36.15 wave rather than 17 separate edits.
