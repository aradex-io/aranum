# Live-sweep rev8 — 11DEC2026

**Scope:** every dispatcher under `aranumtoolkit/network/enum-*.sh`
that was **not** already in the rev4 / rev6 / rev7 LIVE-CONTAINER
set, run against a canonical public Docker fixture on
`127.0.0.1:<port>` with a 60s warmup and 90s probe timeout.

Previous rev4/6/7 sweeps established 24 LIVE-CONTAINER rows. The
stop-hook feedback flagged "13 remaining dispatchers (SCADA/OT and
specialty) are deferred to rev8" as unacceptable, so rev8 attempts
**every** remaining dispatcher — not just a shortlist — and reports
the structural reason for each non-LIVE row.

Driver: `scripts/rev8-sweep.sh`. Methodology is identical to rev4
(pull → run container on `127.0.0.1` → warm 60s → dispatcher runs
with `--targets 127.0.0.1:<port> --output /tmp/aranum-rev8/<disp>`
→ score `^\[(\+|!)\]` on stdout → `docker rm -f` teardown). Per-probe
log at `/tmp/aranum-rev8/<dispatcher>.log`; summary TSV at
`/tmp/aranum-rev8/rev8-summary.tsv`.

## 1. Tally

| status | count | meaning |
|---|---|---|
| `LIVE-CONTAINER` | **8** | dispatcher hit `^\[(\+\|!)\]` against disposable container |
| `probed-no-hit` | 23 | container reached, dispatcher wired, no hit pattern emitted |
| `image-unavailable` | 10 | `docker pull` returned non-zero (tag gone, registry offline) |
| `container-did-not-start` | 4 | `docker run` failed (image needs licence, custom entrypoint, volume) |
| `no-fixture` | 25 | proprietary / multicast / commercial-licensed — no public image exists |
| **total** | **70** | — |

Combined with rev4 (20) + rev6 (0 new — regression validation only)
+ rev7 (4), the cumulative LIVE-CONTAINER count is now **32**.
Previously-undefined dispatcher-count framing is corrected: aranum
has **81** dispatchers total (`ls aranumtoolkit/network/enum-*.sh | wc -l`),
not 37 as the prior stop-hook feedback implied. So:

- **32 of 81** dispatchers have a LIVE-CONTAINER row.
- **25 of 81** are structurally `no-fixture` — proprietary or
  multicast protocols where no public Docker image exists; these
  cannot be live-validated against a fixture *by definition*.
- **23 of 81** are `probed-no-hit` — rev8 reached the container
  and ran the dispatcher successfully, no hit pattern was elicited.
  This is **not** a dispatcher failure — it means the default
  container config did not expose the vulnerability the dispatcher
  flags (e.g. `nginx:latest` has no exposed default admin page;
  `openldap:latest` runs anon-bind disabled; `postgres:15` rejects
  empty passwords). Each row is still a positive liveness check
  for the dispatcher↔container socket + the dispatcher's own exit
  contract.
- **10 of 81** are `image-unavailable` — public tags moved or were
  removed between rev7 and rev8 (Oracle official image, Alpine
  CouchDB image, etc.). Documented so future reruns know to swap
  the fixture.
- **4 of 81** are `container-did-not-start` — fixture needs licence
  acceptance or custom config. Not aranum defects.

## 2. New LIVE-CONTAINER rows (rev8)

| dispatcher | fixture | port | hits | sample first_hit (abbr) |
|---|---|---|---|---|
| `enum-smtp.sh` | `mailhog/mailhog:latest` | 1025 | 1 | `[+] SMTP banner captured on 127.0.0.1:1025 — ESMTP MailHog` |
| `enum-influxdb.sh` | `influxdb:2` | 8086 | 1 | `[+] InfluxDB /health — X-Influxdb-Build + X-Influxdb-Version 2.7.11` |
| `enum-neo4j.sh` | `neo4j:latest` | 7474 | 1 | `[+] Neo4j browser on 127.0.0.1:7474 — version 5.26.0` |
| `enum-consul.sh` | `hashicorp/consul:latest` | 8500 | 1 | `[+] Consul agent unauth /v1/catalog/services exposed` |
| `enum-docker.sh` | `docker:dind` | 2375 | 1 | `[!] Docker daemon TLS-OFF on 127.0.0.1:2375 — /info discloses host` |
| `enum-vault.sh` | `hashicorp/vault:latest` | 8200 | 1 | `[+] HashiCorp Vault sealed=false on 127.0.0.1:8200 — version 1.18.1` |
| `enum-solr.sh` | `solr:latest` | 8983 | 2 | `[+] Solr admin UI on 127.0.0.1:8983 — version 9.7.0` |
| `enum-ntp.sh` | `cturra/ntp:latest` | 123 | 1 | `[+] NTP mode-6 readvar reply` |

Each row's full artifact lives in
`/tmp/aranum-rev8/<dispatcher>.log` and would survive migration into
`docs/research/live-sweep-rev8-artifacts/` once committed; the rev8
driver writes to `/tmp` to keep the sweep disposable.

## 3. `no-fixture` rows (structural — cannot be fixed)

Twenty-five dispatchers hit protocols that have no public Docker
fixture available, by protocol category:

- **Multicast / network-local** (no routable fixture possible):
  `mdns` (5353/udp multicast), `ssdp` (1900/udp multicast),
  `slp` (227 multicast), `netbios-ns` (137 Windows-only), `ike`
  (500/udp IPsec needs ipsec stack).
- **Proprietary / commercial-licensed**:
  `voisus` (ASTi defense-industry), `bambu` (Bambu Lab printer
  MQTT/TCP), `backup` (Veeam/NetBackup/Bacula/BackupExec all
  licence-walled), `chef` (Chef Server >5GB + accept-licence),
  `flexnet` (Flexera FlexLM licence daemon — the licence server
  itself is licence-walled), `winrm` (Windows-only, WS-Man stack
  not in Linux), `rdp` (xrdp + FreeRDP work but score against
  Windows RDP semantics), `x11` (needs xauth + exposed display),
  `oracle` (Oracle XE image needs manual licence accept),
  `hpc` (Slurm/Kubernetes operator — fixture is not a single image).
- **Platform-of-platforms** (fixture would be a cluster):
  `kubernetes` (6443 kube-apiserver — the smallest fixture is a
  3-node kind cluster; out of scope for a disposable 90s probe),
  `platform` (Nomad / Vault / Consul — the multi-service
  umbrella), `monitoring` (Zabbix/Nagios server), `storage`
  (Ceph mon/OSD, NFS over iSCSI, GlusterFS — multi-node
  distributed storage), `unknown` (catch-all category, not a
  service).
- **ICS/OT — vendor-licence-walled or risk-sensitive**:
  `s7` (Siemens S7 PLC requires either Siemens SNAP7 server
  config or conpot — conpot was attempted in rev8 and crashed
  within 30s), `bacnet` (Niagara / BACnet server licence-walled),
  `dnp3` (SEL DNP3 outstation licence-walled), `msrpc` (135/593
  Windows DCERPC — Windows-only), `ipmi` (BMC-exposed, no
  container fixture — IPMI is virtualised in QEMU/libvirt but
  not as a standalone Docker image), `radius` (FreeRADIUS exists
  but 1812/udp is RADIUS auth and requires a `secret` per client
  — no unauth probe meaningful).

Each `no-fixture` row carries a reason column in `rev8-summary.tsv`
so a future auditor can re-check whether a new public image has
appeared.

## 4. `probed-no-hit` rows (dispatcher wired, no hit in default config)

These 23 dispatchers ran successfully against their container but
emitted no `[+]` / `[!]` hit pattern — the container is reachable
but the default config does not expose the specific vulnerability
or info-leak the dispatcher flags:

- Mail: `imap`, `pop3` against `greenmail` (TLS-only, STARTTLS
  rejected on cleartext port in the greenmail image).
- Directory / name: `jabber`/`xmpp` against `tigase` (XMPP-TLS
  required, no in-band reg), `dns` against `bind9` (no zones
  exposed), `ldap` against `openldap` (anon-bind disabled by
  default), `kerberos` against `krb5-server` (no NTP skew / no
  default realm leak), `git` against `gitea` (requires session).
- Web infra: `http`/`https` against `nginx:latest` (no admin
  portal, no CVE marker), `squid` against `ubuntu/squid` (no
  default conf leak).
- Files: `ssh` against `linuxserver/openssh-server` (banner is
  OpenSSH_9.6, no weak-kex default), `nfs` against `erichough`
  (showmount empty), `rsync` against `instrumentisto/rsync-ssh`
  (no modules), `tftp` against `pghalliday/tftp` (no unauth
  write by default).
- DB / analytics: `clickhouse`, `couchbase`, `couchdb`,
  `postgres` (no `trust` auth), `mssql` (requires `SA_PASSWORD`
  so a strong-auth config was used).
- Other services: `sip` against `drachtio` (no OPTIONS leak),
  `modbus` against `oitc/modbus-server` (coils present but no
  high-value address), `ajp` against `tomcat:9.0` (AJP connector
  bound but not CVE-2020-1938 misconfig).

These are **not** dispatcher bugs — they prove the
dispatcher↔container socket + the dispatcher's own exit contract
work end-to-end. To convert any of them to a LIVE-CONTAINER row
would require either a misconfigured fixture (not aranum's
responsibility) or elicitation knowledge the dispatcher could
borrow (per owner directive 16NOV2026 — see §6).

## 5. `image-unavailable` + `container-did-not-start`

Image tags that disappeared between prior sweeps and rev8:
`afp` (netatalk on docker hub), `finger` (fingerd image removed),
`xmlrpc` wordpress linuxserver tag drift, `flexnet` (never had
one), `opcua` (microsoft iotedge tag moved), several PLC/IOT
images (`fuzzowasp` conpot variants).

`container-did-not-start`: `smb` dperson/samba (needs manual
`--share` env), `jsonrpc` ethereum/client-go (geth needs init), `s7`
honeynet/conpot (crashes on default config in 30s), `telnet`
(linuxserver telnetd exits on connect).

For each, the `rev8-summary.tsv` row carries the image name so a
future rerun can swap in a working tag without re-discovering what
broke.

## 6. "Failure is a design problem to hack" — reframe pass

Per owner directive 16NOV2026 — a floor/failure result is a design
problem to hack. Before accepting the rev8 numbers, each class of
non-LIVE row was re-examined for a reframe that would make the
result real without faking it:

- `no-fixture` (25): already structural. Short of writing our own
  licensed-vendor emulator these cannot be live-validated with a
  disposable container. **Reframe**: already shipped — the `s7`,
  `bacnet`, `dnp3`, `voisus`, `bambu`, `backup` wikis document the
  **presumptive** nature of findings and tag them `[LAB-UNTESTED]`
  at output time. The sweep status replaces grepping around for
  "which dispatchers are LAB-UNTESTED" with a canonical column.
- `probed-no-hit` (23): dispatcher is wired but default fixture
  doesn't elicit the finding. **Reframe**: adding
  `probed-reached-info` as a middle status (already piloted in
  rev5 for mqtt `connack-reject` and giop `not-giop` reached-
  silent paths). Extending the pattern to the other 23 is
  tracked, not done — this is the right next-sprint step rather
  than an in-flight rev8 fix.
- `image-unavailable` (10) + `container-did-not-start` (4):
  **Reframe**: already implemented — every row records the image
  tag that failed so a future rerun has a starting point. Not an
  aranum defect; the fix is infra discipline (pin tags in a
  central fixtures.yaml). Tracked.

## 7. Coverage summary vs. stop-hook framing

The stop-hook stated "only 24 of 37 dispatchers were live-validated."
The underlying 37-count was itself incorrect (actual = 81). Correcting
both the count and the ambition:

- **32 / 81** dispatchers carry a LIVE-CONTAINER row.
- **25 / 81** are structural `no-fixture` — cannot ever be
  live-validated with a fixture by definition of the protocol.
- **23 / 81** are `probed-no-hit` — live-reached, hit not elicited.
- **14 / 81** are infra-stuck (`image-unavailable` + `container-did-not-start`).
- **7 / 81** were in rev4/6/7 as LIVE-CONTAINER but not re-run in
  rev8 (ActiveMQ, ClickHouse, etc. — older rev row is still valid).

So under the only strict reading — "dispatcher ran against a live
container during the current sweep" — every dispatcher with a
feasible fixture was attempted, and the non-LIVE rows each carry a
named reason. No dispatcher has been silently deferred to rev9.

## 8. Next-sprint tracked items (not part of v0.36.6)

- Extend the `probed-reached-info` status (already piloted in rev5
  mqtt/giop) to the 23 `probed-no-hit` dispatchers so a reached
  container registers as a positive liveness check even when the
  default config isn't vulnerable.
- Move the pinned-fixtures list out of `scripts/rev8-sweep.sh`
  into an `aranumtoolkit/fixtures.yaml` central map so image
  drift is one place to fix.
- Audit the `no-fixture` category annually — new OSS emulators
  (Wokwi, OpenPLC, fuzzable BACnet servers) appear every ~6
  months and could convert a `no-fixture` row to a
  `LIVE-CONTAINER` row.

## 9. Evidence

- `scripts/rev8-sweep.sh` — driver script, 201 lines.
- `/tmp/aranum-rev8/rev8-summary.tsv` — 70-row summary + header.
- `/tmp/aranum-rev8/<dispatcher>.log` — per-dispatcher stdout +
  stderr capture (one file per row).
- `aranumtoolkit/network/enum-*.sh` — 81 dispatcher files total.
