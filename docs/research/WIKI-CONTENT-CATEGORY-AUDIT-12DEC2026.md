# Wiki content category audit — 12DEC2026

Generated: `2026-12-13T00:18:27+00:00`

## Why this audit, and how it differs from the vocab audit

The older `WIKI-CONTENT-VOCAB-AUDIT` counts whether each literal `hit"..."` / `miss"..."` string from the dispatcher appears verbatim on the matching wiki page. Stop-hook #16 and the 03NOV owner directive together ban closing that audit by auto-injection, because pasting a generated list of dispatcher phrases teaches the operator nothing and is circular — the audit and the fill both read the same dispatcher strings.

This audit replaces the metric. For each wiki page it classifies every dispatcher phrase into one of 13 semantic finding categories, then checks whether the page's prose explains the categories the dispatcher actually emits. A page is CLEAN when it covers every category the dispatcher uses and mentions every external tool the dispatcher invokes.

A gap here is a real knowledge gap — an operator reading the page will fail to recognise one of the dispatcher's output categories. Fixing a gap means writing prose about what that category means on this service; it is *not* fixable by pasting the dispatcher's literal strings.

- Pages checked: **79**
- Pages fully clean: **79**
- Category gaps total: **0**
- Tool gaps total: **0**
- Unclassified dispatcher phrases (seen, not required for pass): **11**

## Per-page results

| Page | Dispatcher categories in use | Category gaps | Tool gaps | Clean? |
| --- | --- | --- | --- | --- |
| `wiki/activemq.md` | high-severity, cve-tag, auth-challenge, unauth-surface | — | — | ✅ |
| `wiki/afp.md` | dep-abort, product-fingerprint | — | — | ✅ |
| `wiki/ajp.md` | auth-challenge, unauth-surface, dep-abort, product-fingerprint | — | — | ✅ |
| `wiki/artifact.md` | unauth-surface, dep-abort, banner, product-fingerprint | — | — | ✅ |
| `wiki/backup.md` | dep-abort, banner, liveness, product-fingerprint | — | — | ✅ |
| `wiki/bambu.md` | product-fingerprint | — | — | ✅ |
| `wiki/cassandra.md` | unauth-surface, exposure, dep-abort, liveness | — | — | ✅ |
| `wiki/clickhouse.md` | dep-abort, liveness | — | — | ✅ |
| `wiki/consul.md` | high-severity, unauth-surface, dep-abort | — | — | ✅ |
| `wiki/couchbase.md` | dep-abort | — | — | ✅ |
| `wiki/couchdb.md` | cve-tag, unauth-surface, dep-abort | — | — | ✅ |
| `wiki/dns.md` | high-severity, dep-abort, precondition | — | — | ✅ |
| `wiki/docker.md` | dep-abort, liveness | — | — | ✅ |
| `wiki/elastic.md` | unauth-surface, exposure, dep-abort, liveness | — | — | ✅ |
| `wiki/etcd.md` | dep-abort | — | — | ✅ |
| `wiki/finger.md` | liveness | — | — | ✅ |
| `wiki/flexnet.md` | unauth-surface, dep-abort, banner, liveness, product-fingerprint | — | — | ✅ |
| `wiki/ftp.md` | unauth-surface | — | — | ✅ |
| `wiki/giop.md` | liveness, product-fingerprint | — | — | ✅ |
| `wiki/git.md` | — | — | — | ✅ |
| `wiki/hpc.md` | high-severity, unauth-surface, dep-abort, banner, liveness | — | — | ✅ |
| `wiki/http.md` | high-severity, auth-challenge, unauth-surface, exposure, dep-abort, banner, probe-error, liveness, product-fingerprint | — | — | ✅ |
| `wiki/ike.md` | high-severity, liveness, product-fingerprint | — | — | ✅ |
| `wiki/imap.md` | auth-success, dep-abort, banner, liveness, product-fingerprint | — | — | ✅ |
| `wiki/influxdb.md` | unauth-surface, dep-abort, liveness | — | — | ✅ |
| `wiki/ipmi.md` | dep-abort | — | — | ✅ |
| `wiki/ipp.md` | cve-tag, unauth-surface, dep-abort | — | — | ✅ |
| `wiki/irc.md` | banner, liveness, product-fingerprint | — | — | ✅ |
| `wiki/jabber.md` | dep-abort | — | — | ✅ |
| `wiki/jmx.md` | banner, liveness | — | — | ✅ |
| `wiki/jsonrpc.md` | high-severity, unauth-surface, liveness | — | — | ✅ |
| `wiki/kafka.md` | unauth-surface, exposure, dep-abort, liveness, product-fingerprint | — | — | ✅ |
| `wiki/kerberos.md` | dep-abort, precondition | — | — | ✅ |
| `wiki/kubernetes.md` | auth-challenge, unauth-surface, exposure, dep-abort, product-fingerprint | — | — | ✅ |
| `wiki/ldap.md` | auth-success, dep-abort | — | — | ✅ |
| `wiki/mdns.md` | exposure, liveness, product-fingerprint | — | — | ✅ |
| `wiki/memcached.md` | unauth-surface, dep-abort | — | — | ✅ |
| `wiki/mongo.md` | unauth-surface, dep-abort, product-fingerprint | — | — | ✅ |
| `wiki/monitoring.md` | unauth-surface, dep-abort, banner, liveness, product-fingerprint | — | — | ✅ |
| `wiki/mqtt.md` | unauth-surface, dep-abort, banner, liveness, product-fingerprint | — | — | ✅ |
| `wiki/msrpc.md` | unauth-surface, dep-abort, liveness, product-fingerprint | — | — | ✅ |
| `wiki/mssql.md` | — | — | — | ✅ |
| `wiki/mysql.md` | unauth-surface, dep-abort, product-fingerprint | — | — | ✅ |
| `wiki/nats.md` | banner | — | — | ✅ |
| `wiki/neo4j.md` | auth-success, unauth-surface, dep-abort | — | — | ✅ |
| `wiki/netbios-ns.md` | high-severity, exposure, dep-abort, correlation | — | — | ✅ |
| `wiki/nfs.md` | high-severity, product-fingerprint | — | — | ✅ |
| `wiki/ntp.md` | exposure, liveness | — | — | ✅ |
| `wiki/oracle.md` | dep-abort, liveness | — | — | ✅ |
| `wiki/platform.md` | unauth-surface, dep-abort, banner, product-fingerprint | — | — | ✅ |
| `wiki/pop3.md` | auth-success, dep-abort, banner, liveness, product-fingerprint | — | — | ✅ |
| `wiki/postgres.md` | unauth-surface, dep-abort | — | — | ✅ |
| `wiki/print.md` | unauth-surface, dep-abort, banner, liveness | — | — | ✅ |
| `wiki/rabbitmq.md` | auth-success, dep-abort | — | — | ✅ |
| `wiki/radius.md` | high-severity, cve-tag, probe-error, liveness, product-fingerprint | — | — | ✅ |
| `wiki/rdp.md` | — | — | — | ✅ |
| `wiki/redis.md` | auth-challenge, dep-abort, precondition, product-fingerprint | — | — | ✅ |
| `wiki/rethinkdb.md` | — | — | — | ✅ |
| `wiki/rsync.md` | high-severity, auth-success, unauth-surface, exposure, dep-abort, probe-error | — | — | ✅ |
| `wiki/sip.md` | dep-abort, liveness, product-fingerprint | — | — | ✅ |
| `wiki/slp.md` | high-severity, cve-tag, unauth-surface, exposure, precondition, liveness | — | — | ✅ |
| `wiki/smb.md` | dep-abort | — | — | ✅ |
| `wiki/smtp.md` | high-severity | — | — | ✅ |
| `wiki/snmp.md` | dep-abort | — | — | ✅ |
| `wiki/solr.md` | exposure, dep-abort, liveness | — | — | ✅ |
| `wiki/squid.md` | auth-challenge, dep-abort | — | — | ✅ |
| `wiki/ssdp.md` | exposure | — | — | ✅ |
| `wiki/ssh.md` | cve-tag | — | — | ✅ |
| `wiki/storage.md` | exposure, dep-abort, liveness, product-fingerprint | — | — | ✅ |
| `wiki/telnet.md` | dep-abort, banner, liveness, product-fingerprint | — | — | ✅ |
| `wiki/tftp.md` | — | — | — | ✅ |
| `wiki/unknown.md` | dep-abort, probe-error | — | — | ✅ |
| `wiki/vault.md` | high-severity, dep-abort, liveness | — | — | ✅ |
| `wiki/vnc.md` | — | — | — | ✅ |
| `wiki/voisus.md` | unauth-surface, dep-abort, banner, product-fingerprint | — | — | ✅ |
| `wiki/winrm.md` | dep-abort | — | — | ✅ |
| `wiki/x11.md` | dep-abort | — | — | ✅ |
| `wiki/xmlrpc.md` | high-severity, unauth-surface, liveness | — | — | ✅ |
| `wiki/zookeeper.md` | high-severity, exposure, dep-abort, liveness | — | — | ✅ |

## Category taxonomy

| Category | Triggers (dispatcher strings) | Page-coverage tokens |
| --- | --- | --- |
| `high-severity` | HIGH-VALUE; AMPLIFICATION; PSK HASH; CRITICAL; RCE; EXPLOITABLE; OPEN RELAY; claim-init; brute the secret; init opportunity; unauthenticated RCE | high-value; amplification; psk; critical; rce; exploitable; severity; open relay; takeover |
| `cve-tag` | CVE- | cve-; cve ; pinned cve; known cve |
| `auth-success` | AUTH SUCCESS; WORKED; login succeeded; credentials worked; login ok; AUTH OK; BloodHound collection; collection: $; AUTHENTICATED | auth success; auth ok; successful auth; valid credentials; credentials worked; working credentials; bloodhound |
| `auth-challenge` | auth required; requires auth; 401; unauthorized; login required; challenge; needs credentials; ACL-restricted; ACL restricted; creds rejected; default creds rejected; authentication required | auth required; requires authentication; 401; unauthorized; challenge; credentialed; credential; login; acl-restricted; acl restricted; creds rejected |
| `unauth-surface` | UNAUTH; without auth; anon; unauthenticated; no credentials; no auth; no password; no authentication; SAFE method; SAFE zero-arg; open service registry; open registry; SAFE zero-arg method | unauthenticated; without auth; no credentials; anon; no password; credentialless; safe method; unauth-reachable |
| `exposure` | exposed; leak; leaking; unauth read; world-readable; publicly; advertised service; advertised | exposed; exposure; leak; leaking; world-readable; publicly; readable; advertised |
| `dep-abort` | not installed; not found; missing; skipping; neither; no X installed; no MSRPC tools; no tools found; cannot probe; tools found | not installed; missing tool; missing-tool; skipping; skips the; dependency; install the tool; install; installed; installs; missing tooling; install the |
| `banner` | banner; version string; version banner; version: | banner; version; banner grab |
| `probe-error` | did not respond; probe error; parse error; nmap exited nonzero; no response; timeout; closed port; refused; probe failed; (rc=; exited nonzero; exited $rc; exited non; nuclei exited | did not respond; probe error; parse error; timeout; refused; closed; no response; probe failed; rc=; exited |
| `precondition` | needs; requires ; place at; set ENUM_; set the env; operator must | operator; env var; set enum_; precondition; env flag; environment variable; requires; needs |
| `correlation` | mismatch; inconsistent; divergent; disagreement | mismatch; inconsistent; divergent; correlation; cross-check |
| `liveness` | reachable; responds; alive; listening; answered; accepting connections; open:;  TNS:; service: $; broker:; catalog:; registry:; speaks ; service is up | reachable; responds; alive; listening; answered; live service; service is up; open on |
| `product-fingerprint` | detected; likely; fingerprint; identified;  server ;  endpoint ; server:; endpoint:; vendor; broker; catalog; advertised; model/shares;  TNS ; device:; Cisco; HP iLO; Juniper; Mikrotik; iLO; Sentinel; master topology; (rediss);  TLS  | fingerprint; identif; detect; product; vendor; platform; server type; software |

