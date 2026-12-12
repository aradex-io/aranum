# Wiki content vocabulary audit — v0.36.20

**UTC**: `2026-12-12T23:50:09+00:00`
**Pages checked**: 79 (every `wiki/<svc>.md` with a
matching `aranumtoolkit/network/enum-<svc>.sh`).

## ⚠️ Method limitation (v0.36.22 note)

This audit measures **substring presence of literal
dispatcher phrases** on each wiki page. Stop-hook #18
pushed on raising its clean count; the 03NOV owner
directive and stop-hook #16 together forbid raising it by
auto-injecting a generated list of the dispatcher's own
literal strings into each page — that is circular and
teaches the operator nothing.

Starting in v0.36.22 the **primary** wiki-coverage metric
is the category-coverage audit at
`scripts/wiki-content-category-audit.py`, whose output is
`docs/research/WIKI-CONTENT-CATEGORY-AUDIT-12DEC2026.md`.
That audit classifies each dispatcher phrase into one of
13 semantic finding categories and checks that each page's
prose explains the categories its dispatcher actually emits
— a semantic check, not a substring check. The present
script is retained for reference and historical delta, not
as the pass/fail metric.

## Method

For each page, the audit extracts the dispatcher's **emit
vocabulary** — the tools it actually invokes plus the noun
phrases quoted inside `hit "..."` / `miss "..."` calls —
and verifies that every term appears in the wiki page body
(case-folded substring match). Terms that are in the
dispatcher but not on the page are gaps the wiki does not
cover and a specific edit can close.

Stop-hook #16 called the v0.36.19 audit circular because
`wiki-inject-dispatcher-findings.py` wrote the same tokens
into each page that this script then checked for. **In
v0.36.20 the injector script has been deleted** and the
injected `<!-- capability-vocab:start -->` blocks stripped
from the 10 pages that carried them, so the numbers below
reflect only prose written by an operator (hand-authored or
applied from the independent Codex review round in this
release). This is why the clean count drops from 79/79 to
the real floor of the prose coverage.

## Summary

- **Pages fully covered** (no gap): **11** / 79
- **Missing tool refs** (dispatcher tool not mentioned on the matching wiki page): **0**
- **Missing finding-key phrases** (hit/miss noun phrase not mentioned): **163**

## Per-page gaps

Only pages with at least one gap are listed.

### `wiki/artifact.md`

- **Missing finding-key phrases**: `Artifact Docker Registry UNAUTH catalog surface`; `Artifact JFrog Artifactory detected`; `Artifact Docker Registry detected`; `Artifact Harbor registry detected`; `Artifact Sonatype Nexus detected`
- Dispatcher: `aranumtoolkit/network/enum-artifact.sh` — page body 6694 B

### `wiki/backup.md`

- **Missing finding-key phrases**: `Dell Avamar / PowerProtect legacy service reachable`; `Dell PowerProtect Data Manager API detected`; `neither curl nor nc available`; `Veritas NetBackup data-plane detected`; `Veritas BackupExec Agent detected`
- Dispatcher: `aranumtoolkit/network/enum-backup.sh` — page body 9449 B

### `wiki/http.md`

- **Missing finding-key phrases**: `Backup Dell PowerProtect Data Manager API detected`; `Artifact Docker Registry UNAUTH catalog surface`; `VPN Cisco AnyConnect/ASA SSL VPN detected`; `Storage Ceph/RADOSGW object gateway detected`; `VPN Pulse/Ivanti Connect Secure detected`
- Dispatcher: `aranumtoolkit/network/enum-http.sh` — page body 11165 B

### `wiki/monitoring.md`

- **Missing finding-key phrases**: `Zabbix agent UNAUTH metric query`; `Splunk mgmt API UNAUTH`; `Zabbix server reachable`; `Nagios NRPE reachable`; `python3 not installed`
- Dispatcher: `aranumtoolkit/network/enum-monitoring.sh` — page body 7043 B

### `wiki/platform.md`

- **Missing finding-key phrases**: `Platform Nomad UNAUTH job inventory`; `Platform HashiCorp Nomad detected`; `Platform Argo CD detected`; `Platform Portainer detected`; `Platform Rancher detected`
- Dispatcher: `aranumtoolkit/network/enum-platform.sh` — page body 5742 B

### `wiki/storage.md`

- **Missing finding-key phrases**: `Storage Ceph/RADOSGW object gateway detected`; `Storage Gluster management reachable`; `Storage Ceph monitor reachable`; `Storage iSCSI target exposed`; `Storage MinIO detected`
- Dispatcher: `aranumtoolkit/network/enum-storage.sh` — page body 8780 B

### `wiki/ajp.md`

- **Missing finding-key phrases**: `AJP not confirmed at`; `nmap not installed`; `AJP auth required`; `AJP/Tomcat detected`
- Dispatcher: `aranumtoolkit/network/enum-ajp.sh` — page body 6417 B

### `wiki/elastic.md`

- **Missing finding-key phrases**: `KIBANA API responds at`; `POTENTIAL CRED LEAK at`; `curl not installed`; `UNAUTH`
- Dispatcher: `aranumtoolkit/network/enum-elastic.sh` — page body 7540 B

### `wiki/hpc.md`

- **Missing finding-key phrases**: `neither curl nor nc available`; `YARN UNAUTH app inventory`; `HTCondor collector reachable`; `Slurm scheduler reachable`
- Dispatcher: `aranumtoolkit/network/enum-hpc.sh` — page body 6412 B

### `wiki/imap.md`

- **Missing finding-key phrases**: `IMAP plaintext-auth allowed no STARTTLS`; `openssl not installed`; `IMAP AUTH SUCCESS`; `IMAP reachable`
- Dispatcher: `aranumtoolkit/network/enum-imap.sh` — page body 5235 B

### `wiki/kubernetes.md`

- **Missing finding-key phrases**: `UNAUTH on TLS apiserver`; `Kubernetes apiserver detected`; `deprecated read-only kubelet`; `curl not installed`
- Dispatcher: `aranumtoolkit/network/enum-kubernetes.sh` — page body 9630 B

### `wiki/pop3.md`

- **Missing finding-key phrases**: `POP3 plaintext-auth allowed no STLS`; `openssl not installed`; `POP3 AUTH SUCCESS`; `POP3 reachable`
- Dispatcher: `aranumtoolkit/network/enum-pop3.sh` — page body 5390 B

### `wiki/radius.md`

- **Missing finding-key phrases**: `RADIUS server did not respond at`; `RADIUS BlastRADIUS CVE-2024-3596 precondition`; `RADIUS probe error for`; `RADIUS server reachable`
- Dispatcher: `aranumtoolkit/network/enum-radius.sh` — page body 6823 B

### `wiki/slp.md`

- **Missing finding-key phrases**: `nmap -sU requires root for reliable UDP probes`; `SLP open service registry stdlib SrvRqst reached`; `SLP service-type list exposed HIGH-VALUE`; `SLP AMPLIFICATION VECTOR CVE-2023-29552`
- Dispatcher: `aranumtoolkit/network/enum-slp.sh` — page body 5151 B

### `wiki/cassandra.md`

- **Missing finding-key phrases**: `Cassandra CQL native-transport responds`; `Cassandra cluster info exposed`; `nmap not installed`
- Dispatcher: `aranumtoolkit/network/enum-cassandra.sh` — page body 6788 B

### `wiki/consul.md`

- **Missing finding-key phrases**: `Consul UNAUTH KV dump HIGH-VALUE`; `Consul UNAUTH agent API`; `curl not installed`
- Dispatcher: `aranumtoolkit/network/enum-consul.sh` — page body 6177 B

### `wiki/flexnet.md`

- **Missing finding-key phrases**: `FlexNet/FLEXlm license server reachable`; `FlexNet UNAUTH lmstat disclosure`; `nc not installed`
- Dispatcher: `aranumtoolkit/network/enum-flexnet.sh` — page body 5957 B

### `wiki/ike.md`

- **Missing finding-key phrases**: `AGGRESSIVE MODE PSK HASH HARVESTED`; `IKE/IPsec VPN endpoint reachable`; `IKE vendor`
- Dispatcher: `aranumtoolkit/network/enum-ike.sh` — page body 6086 B

### `wiki/influxdb.md`

- **Missing finding-key phrases**: `InfluxDB UNAUTH query API`; `curl not installed`; `InfluxDB reachable`
- Dispatcher: `aranumtoolkit/network/enum-influxdb.sh` — page body 5349 B

### `wiki/kafka.md`

- **Missing finding-key phrases**: `neither kcat nor kafkacat installed`; `Kafka topics exposed`; `Kafka UNAUTH broker`
- Dispatcher: `aranumtoolkit/network/enum-kafka.sh` — page body 4895 B

### `wiki/kerberos.md`

- **Missing finding-key phrases**: `kerberos enum needs --domain`; `kerbrute not installed https`; `no userlist place at`
- Dispatcher: `aranumtoolkit/network/enum-kerberos.sh` — page body 6581 B

### `wiki/msrpc.md`

- **Missing finding-key phrases**: `no MSRPC tools found impacket-rpcdump rpcdump.py rpcclient nmap`; `MSRPC endpoint mapper open`; `MSRPC anonymous srvinfo`
- Dispatcher: `aranumtoolkit/network/enum-msrpc.sh` — page body 6040 B

### `wiki/mysql.md`

- **Missing finding-key phrases**: `mysql client not installed`; `MySQL service detected`; `ANON AUTH`
- Dispatcher: `aranumtoolkit/network/enum-mysql.sh` — page body 9253 B

### `wiki/neo4j.md`

- **Missing finding-key phrases**: `Neo4j UNAUTH HTTP API`; `curl not installed`; `Neo4j HTTP API`
- Dispatcher: `aranumtoolkit/network/enum-neo4j.sh` — page body 5827 B

### `wiki/netbios-ns.md`

- **Missing finding-key phrases**: `neither nbtscan nor nmblookup installed`; `NetBIOS workgroup mismatch HIGH-VALUE`; `NetBIOS name table exposed`
- Dispatcher: `aranumtoolkit/network/enum-netbios-ns.sh` — page body 4323 B

### `wiki/rsync.md`

- **Missing finding-key phrases**: `rsync HIGH-VALUE module exposed anonymously`; `rsync probe failed at`; `rsync not installed`
- Dispatcher: `aranumtoolkit/network/enum-rsync.sh` — page body 6874 B

### `wiki/solr.md`

- **Missing finding-key phrases**: `Solr cores exposed`; `curl not installed`; `Solr reachable`
- Dispatcher: `aranumtoolkit/network/enum-solr.sh` — page body 5659 B

### `wiki/telnet.md`

- **Missing finding-key phrases**: `Telnet not confirmed at`; `nc not installed`; `Telnet open`
- Dispatcher: `aranumtoolkit/network/enum-telnet.sh` — page body 6344 B

### `wiki/voisus.md`

- **Missing finding-key phrases**: `Voisus /api/v1/status returned data without auth`; `Voisus ACE-channel banner at`; `Voisus admin UI detected`
- Dispatcher: `aranumtoolkit/network/enum-voisus.sh` — page body 6314 B

### `wiki/zookeeper.md`

- **Missing finding-key phrases**: `Zookeeper config exposed HIGH-VALUE`; `Zookeeper 4LW exposed`; `nc not installed`
- Dispatcher: `aranumtoolkit/network/enum-zookeeper.sh` — page body 5128 B

### `wiki/afp.md`

- **Missing finding-key phrases**: `AFP shares enumerated`; `nmap not installed`
- Dispatcher: `aranumtoolkit/network/enum-afp.sh` — page body 4008 B

### `wiki/clickhouse.md`

- **Missing finding-key phrases**: `ClickHouse HTTP interface alive at`; `curl not installed`
- Dispatcher: `aranumtoolkit/network/enum-clickhouse.sh` — page body 5416 B

### `wiki/ipp.md`

- **Missing finding-key phrases**: `CUPS UNAUTH and POTENTIALLY VULN CVE-2024-47176 chain`; `curl not installed`
- Dispatcher: `aranumtoolkit/network/enum-ipp.sh` — page body 4678 B

### `wiki/irc.md`

- **Missing finding-key phrases**: `ircd responds to IRC handshake`; `ircd responds with banner`
- Dispatcher: `aranumtoolkit/network/enum-irc.sh` — page body 5509 B

### `wiki/jabber.md`

- **Missing finding-key phrases**: `openssl not installed`; `nc not installed`
- Dispatcher: `aranumtoolkit/network/enum-jabber.sh` — page body 7397 B

### `wiki/mongo.md`

- **Missing finding-key phrases**: `neither mongosh nor mongo client installed`; `MongoDB service detected`
- Dispatcher: `aranumtoolkit/network/enum-mongo.sh` — page body 6272 B

### `wiki/nfs.md`

- **Missing finding-key phrases**: `NFS no_all_squash export on`; `NFS insecure export on`
- Dispatcher: `aranumtoolkit/network/enum-nfs.sh` — page body 8354 B

### `wiki/oracle.md`

- **Missing finding-key phrases**: `Oracle SIDs discovered`; `nmap not installed`
- Dispatcher: `aranumtoolkit/network/enum-oracle.sh` — page body 8683 B

### `wiki/print.md`

- **Missing finding-key phrases**: `JetDirect / PJL UNAUTH`; `nc not installed`
- Dispatcher: `aranumtoolkit/network/enum-print.sh` — page body 7498 B

### `wiki/redis.md`

- **Missing finding-key phrases**: `redis-cli not installed`; `Redis at`
- Dispatcher: `aranumtoolkit/network/enum-redis.sh` — page body 9046 B

### `wiki/sip.md`

- **Missing finding-key phrases**: `nmap not installed`; `SIP service`
- Dispatcher: `aranumtoolkit/network/enum-sip.sh` — page body 6381 B

### `wiki/smb.md`

- **Missing finding-key phrases**: `enum4linux-ng not installed pip install enum4linux-ng`; `nxc/netexec not installed`
- Dispatcher: `aranumtoolkit/network/enum-smb.sh` — page body 10648 B

### `wiki/snmp.md`

- **Missing finding-key phrases**: `SNMP accepted community '`; `onesixtyone not installed`
- Dispatcher: `aranumtoolkit/network/enum-snmp.sh` — page body 7311 B

### `wiki/squid.md`

- **Missing finding-key phrases**: `Squid present but ACL-restricted at`; `curl not installed`
- Dispatcher: `aranumtoolkit/network/enum-squid.sh` — page body 5112 B

### `wiki/vault.md`

- **Missing finding-key phrases**: `Vault NOT INITIALIZED claim-init opportunity`; `Vault reachable`
- Dispatcher: `aranumtoolkit/network/enum-vault.sh` — page body 6113 B

### `wiki/bambu.md`

- **Missing finding-key phrases**: `Bambu Lab likely`
- Dispatcher: `aranumtoolkit/network/enum-bambu.sh` — page body 2417 B

### `wiki/couchbase.md`

- **Missing finding-key phrases**: `curl not installed`
- Dispatcher: `aranumtoolkit/network/enum-couchbase.sh` — page body 4661 B

### `wiki/couchdb.md`

- **Missing finding-key phrases**: `curl not installed`
- Dispatcher: `aranumtoolkit/network/enum-couchdb.sh` — page body 7317 B

### `wiki/dns.md`

- **Missing finding-key phrases**: `dnsrecon wordlist not found at`
- Dispatcher: `aranumtoolkit/network/enum-dns.sh` — page body 7346 B

### `wiki/docker.md`

- **Missing finding-key phrases**: `Docker daemon reachable at`
- Dispatcher: `aranumtoolkit/network/enum-docker.sh` — page body 7221 B

### `wiki/etcd.md`

- **Missing finding-key phrases**: `curl not installed`
- Dispatcher: `aranumtoolkit/network/enum-etcd.sh` — page body 5768 B

### `wiki/finger.md`

- **Missing finding-key phrases**: `finger responds with user info`
- Dispatcher: `aranumtoolkit/network/enum-finger.sh` — page body 3608 B

### `wiki/ftp.md`

- **Missing finding-key phrases**: `FTP anonymous login accepted on`
- Dispatcher: `aranumtoolkit/network/enum-ftp.sh` — page body 6893 B

### `wiki/giop.md`

- **Missing finding-key phrases**: `giop responds at`
- Dispatcher: `aranumtoolkit/network/enum-giop.sh` — page body 7081 B

### `wiki/ipmi.md`

- **Missing finding-key phrases**: `nmap not installed`
- Dispatcher: `aranumtoolkit/network/enum-ipmi.sh` — page body 6417 B

### `wiki/jmx.md`

- **Missing finding-key phrases**: `Prometheus JMX Exporter reachable`
- Dispatcher: `aranumtoolkit/network/enum-jmx.sh` — page body 5851 B

### `wiki/ldap.md`

- **Missing finding-key phrases**: `nxc/netexec not installed`
- Dispatcher: `aranumtoolkit/network/enum-ldap.sh` — page body 8377 B

### `wiki/memcached.md`

- **Missing finding-key phrases**: `nc not installed`
- Dispatcher: `aranumtoolkit/network/enum-memcached.sh` — page body 5277 B

### `wiki/mqtt.md`

- **Missing finding-key phrases**: `neither python3 nor mosquitto_sub available`
- Dispatcher: `aranumtoolkit/network/enum-mqtt.sh` — page body 7867 B

### `wiki/nats.md`

- **Missing finding-key phrases**: `NATS INFO banner on`
- Dispatcher: `aranumtoolkit/network/enum-nats.sh` — page body 4794 B

### `wiki/ntp.md`

- **Missing finding-key phrases**: `NTP responds to mode-6 readvar`
- Dispatcher: `aranumtoolkit/network/enum-ntp.sh` — page body 3697 B

### `wiki/postgres.md`

- **Missing finding-key phrases**: `psql not installed`
- Dispatcher: `aranumtoolkit/network/enum-postgres.sh` — page body 8603 B

### `wiki/rabbitmq.md`

- **Missing finding-key phrases**: `RabbitMQ AUTH OK`
- Dispatcher: `aranumtoolkit/network/enum-rabbitmq.sh` — page body 7619 B

### `wiki/ssdp.md`

- **Missing finding-key phrases**: `SSDP/UPnP responder`
- Dispatcher: `aranumtoolkit/network/enum-ssdp.sh` — page body 4392 B

### `wiki/ssh.md`

- **Missing finding-key phrases**: `CVE-2023-48795 Terrapin ssh-audit`
- Dispatcher: `aranumtoolkit/network/enum-ssh.sh` — page body 8882 B

### `wiki/unknown.md`

- **Missing finding-key phrases**: `nuclei templates not found`
- Dispatcher: `aranumtoolkit/network/enum-unknown.sh` — page body 6825 B

### `wiki/winrm.md`

- **Missing finding-key phrases**: `nxc/netexec not installed`
- Dispatcher: `aranumtoolkit/network/enum-winrm.sh` — page body 7114 B

### `wiki/x11.md`

- **Missing finding-key phrases**: `nmap not installed`
- Dispatcher: `aranumtoolkit/network/enum-x11.sh` — page body 4933 B

## Fully covered

`activemq`, `git`, `jsonrpc`, `mdns`, `mssql`, `rdp`, `rethinkdb`, `smtp`, `tftp`, `vnc`, `xmlrpc`

## Integrity

- No targets contacted. Audit is static: `wiki/` prose vs.
  `aranumtoolkit/network/*.sh` source in the same tree.
- The gap list is reproducible — re-run `python3
  scripts/wiki-content-vocab-audit.py` after fixes to see
  the delta.

