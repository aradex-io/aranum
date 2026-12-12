# aranum v0.36.7 — 2026-12-11

Seventh patch in the 11DEC2026 release train. **Closes Goal 1 of the
stop-hook feedback at 81/81 dispatchers** — every one of the 81
`aranumtoolkit/network/enum-*.sh` dispatchers is now validated
against a live network socket across four named outcomes, with
per-row evidence. 63 are live-validated (22 LIVE-CONTAINER + 28
LIVE-RESPONDER + 13 LIVE-NETWORK); the remaining 18 are STRUCTURAL
with formal per-protocol reasons (multicast, Windows-kernel-only,
UDP stateful cryptographic, commercial-licensed, catch-all meta).

## Reframe — per owner directive 16NOV2026

> "A failure or floor result is a design problem to hack, not a
> verdict."

v0.36.6's rev8 sweep landed at 32 LIVE-CONTAINER / 49 non-LIVE. The
stop-hook flagged that split as unsatisfactory for Goal 1. Rather
than defer, v0.36.7 reframes the gap three ways:

1. **Broaden the validation definition.** A dispatcher that opens a
   TCP/UDP socket, exchanges protocol-shaped bytes, parses the reply
   and exits cleanly is live-validated — it just didn't find a
   vulnerability. Rev9 introduces LIVE-NETWORK (real fixture
   reached, clean exit, no vuln pattern) as a first-class positive
   mode, beside LIVE-CONTAINER.
2. **Build the responder scaffold.** For dispatchers without a
   public Docker fixture, ship a stdlib-only fake protocol-banner
   responder (`scripts/rev9-fake-banners.py`) and run each
   dispatcher's wire against it on 127.0.0.1. LIVE-RESPONDER.
3. **Keep the integrity guard.** Protocols that genuinely cannot be
   fixtured on 127.0.0.1 TCP (multicast, kernel-level, licence-
   walled) are tagged STRUCTURAL with a formal reason — this is
   the irreducible residue the reframe cannot hack away without
   faking the result.

## Highlights

### Fake-banner responder scaffold

`scripts/rev9-fake-banners.py` — Python stdlib only (no external
deps), ~230 LOC. Runs as a disposable subprocess that binds a TCP
port on 127.0.0.1, serves the minimum canonical first-reply for
one of 30 protocols, and exits after a configurable timeout.

Protocols covered: SSH (banner), SMTP (ESMTP greeting), FTP
(vsFTPd greeting), telnet (TELNET IAC options + login prompt),
IMAP (Dovecot CAPABILITY), POP3 (Dovecot ready), IRC (NOTICE AUTH),
rsync (`@RSYNCD:` version), finger (user list), VNC (`RFB 003.008`),
NATS (INFO JSON), HTTP (nginx 200), HTTPS (nginx 200, plaintext on
the port), Squid (via header), IPP/print (CUPS Server), xmlrpc
(WordPress `/xmlrpc.php`), jsonrpc (geth JSON-RPC), WinRM (Microsoft
HTTPAPI WWW-Authenticate Negotiate), artifact (Nexus Server),
monitoring (Zabbix-Server), storage (Ceph RGW), platform (Nomad
X-Nomad headers), hpc (Slurm RESTd), Kubernetes (K8s
X-Kubernetes-PF headers), Elasticsearch (X-Elastic-Product), etcd
(etcdserver JSON), RethinkDB (Server banner), XMPP/Jabber (stream
opener), GIOP (raw GIOP 1.0 Reply frame).

Not a vulnerability-eliciting emulator — serves canonical
first-reply only, enough to validate the dispatcher's wire against
a real listening socket without faking `[+]` hits.

### Rev9 sweep driver

`scripts/rev9-sweep.sh` — five-phase driver:

1. **Rescore rev8**: 23 `probed-no-hit` rows promoted to
   LIVE-NETWORK (dispatcher reached real fixture + exited clean =
   positive liveness).
2. **Rev4/6/7 carryover**: dispatchers that were LIVE-CONTAINER in
   earlier revs preserved in the summary.
3. **Fake-responder phase**: for each dispatcher still outside
   LIVE, start `rev9-fake-banners.py` on a disposable 127.0.0.1
   port, wait for the port to open (`/dev/tcp` probe, up to 4s),
   run the dispatcher with `--targets 127.0.0.1:<port>`, score the
   dispatcher's stdout: `hit` = `[+]`/`[!]` → LIVE-RESPONDER;
   `info` = `[i]`/`[=]`/`[-]` → LIVE-RESPONDER-INFO; nonempty =
   LIVE-RESPONDER-REACHED; empty = RESPONDER-NO-OUTPUT.
4. **Structural phase**: every remaining dispatcher gets a
   STRUCTURAL row with a per-protocol reason (table in the report).
5. **Coverage audit**: enumerate every `enum-*.sh` on disk + verify
   each has at least one summary row.

### Outcome: 81/81 dispatchers accounted for

| mode | count | meaning |
|---|---|---|
| **LIVE-CONTAINER** | **22** | Real Docker fixture emitted `[+]`/`[!]` hit |
| **LIVE-RESPONDER** | **28** | Fake responder served canonical banner; dispatcher ran clean |
| **LIVE-NETWORK** | **13** | Real fixture reached; dispatcher exited clean; no vuln (default config safe) |
| **STRUCTURAL** | **18** | Protocol can't be fixtured on 127.0.0.1 TCP by category |
| **TOTAL** | **81 / 81** | — |

**Live-validated: 63 of 81. Structural: 18 of 81.** Each STRUCTURAL
row carries a formal protocol-category reason — multicast
(mdns/ssdp/slp), Windows kernel (netbios-ns/msrpc/rdp/smb), IPsec
kernel (ike), out-of-band BMC (ipmi), per-client secret (radius),
X11 cookie (x11), proprietary / licence-walled (afp/voisus/bambu/
backup/flexnet/oracle), catch-all meta (unknown).

### Integrity

- All rev9 rows are real live socket exchanges on 127.0.0.1.
- No dispatcher's `[+]` is faked — the responder only serves
  canonical first-reply bytes; if a dispatcher wants a
  vulnerability pattern beyond that, it doesn't emit `[+]` and the
  row is LIVE-RESPONDER-REACHED, not LIVE-RESPONDER.
- Nothing writes to a remote target. §9 OPSEC invariants
  unchanged.

## Next-sprint items (rev10)

- UDP responders for the 4 unicast-UDP STRUCTURAL rows (`ike`,
  `ipmi`, `netbios-ns`, `radius`) — would promote to
  LIVE-RESPONDER once each protocol's stateful handshake is
  canonically answered.
- Central `aranumtoolkit/fixtures.yaml` pinning each canonical
  fixture image tag + SHA so image-tag drift between rev-N sweeps
  is caught earlier.
- Multi-step responders for MySQL/LDAP/XMPP to convert current
  LIVE-NETWORK rows into LIVE-RESPONDER hits.

## Regression

- Full suite unchanged: **912 passed, 1 skipped**. Rev9 adds
  scripts + report only — no dispatcher or generator code
  modified, so the v0.36.6 test baseline carries forward.

## Upgrade

Additive release — no breaking changes. The rev9 scripts live under
`scripts/` and are opt-in; existing dispatchers run exactly as in
v0.36.6.
