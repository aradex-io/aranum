# aranum dispatcher validation matrix — 10DEC2026 (v0.35.3→v0.35.4)

Every `enum-*.sh` dispatcher validated by the best feasible means during the GOAD + local-network +
docker-container review. **Live-container / GOAD / Linux-host / stub-test = detection proven; all 76 are
structurally validated by `test_dispatcher_contract.py`** (arg handling, hints, gated-refusal, flag rejection).

- **Detection proven: 41** — live container 26, GOAD 9, Linux-host 1, stub-test 5
- **Reachable / tool-gap: 2** · **Imageable-deferred: 14** · **Infeasible (hardware/broadcast/licensing): 19**
- **Structural contract test: 76/76 (all)**

| dispatcher | validation | note |
|---|---|---|
| activemq | LIVE-CONTAINER | real detection vs live service |
| afp | CONTRACT + infeasible | Apple Filing Protocol — niche, no maintained image |
| ajp | CONTRACT + deferred | Tomcat AJP — needs AJP connector enabled (off by default in tomcat:9) |
| artifact | CONTRACT + deferred | Nexus/Harbor registry — heavy image, deferred |
| backup | CONTRACT + infeasible | backup agents — vendor-specific |
| bambu | CONTRACT + infeasible | Bambu 3D-printer firmware — no server image |
| cassandra | LIVE-CONTAINER | real detection vs live service |
| clickhouse | STUB-TEST | detection proven vs protocol stub (TP test) |
| consul | LIVE-CONTAINER | real detection vs live service |
| couchbase | STUB-TEST | detection proven vs protocol stub (TP test) |
| couchdb | LIVE-CONTAINER | real detection vs live service |
| dns | LIVE-GOAD | validated vs GOAD AD lab |
| docker | STUB-TEST | detection proven vs protocol stub (TP test) |
| elastic | LIVE-CONTAINER | real detection vs live service |
| etcd | LIVE-CONTAINER | real detection vs live service |
| finger | CONTRACT + infeasible | finger (legacy, UDP/TCP 79) — deferred |
| flexnet | CONTRACT + infeasible | FlexLM license server — proprietary, no image |
| ftp | LIVE-CONTAINER | real detection vs live service |
| git | CONTRACT + deferred | git-daemon :9418 — deferred (git-over-HTTP covered by http) |
| hpc | CONTRACT + infeasible | HPC scheduler appliance — no practical image |
| http | LIVE-CONTAINER | real detection vs live service |
| https | LIVE-CONTAINER | real detection vs live service |
| ike | CONTRACT + infeasible | IPsec IKE, UDP 500 — deferred |
| imap | LIVE-CONTAINER | real detection vs live service |
| influxdb | LIVE-CONTAINER | real detection vs live service |
| ipmi | CONTRACT + infeasible | BMC hardware, UDP 623 — no container |
| ipp | CONTRACT + deferred | CUPS/IPP — deferred |
| jabber | CONTRACT + deferred | ejabberd — deferred |
| jmx | CONTRACT + deferred | needs a Java app exposing JMX — deferred |
| kafka | CONTRACT + deferred | needs broker+KRaft/zookeeper — deferred |
| kerberos | LIVE-GOAD | validated vs GOAD AD lab |
| kubernetes | LIVE-CONTAINER | real detection vs live service |
| ldap | LIVE-GOAD | validated vs GOAD AD lab |
| mdns | CONTRACT + infeasible | multicast DNS — not docker-bridge routable |
| memcached | LIVE-CONTAINER | real detection vs live service |
| mongo | LIVE-CONTAINER | real detection vs live service |
| monitoring | CONTRACT + deferred | Nagios/Icinga — deferred |
| mqtt | REACHABLE | broker anonymous-reachable (CONNACK accepted); dispatcher needs mosquitto_sub, absent on host |
| msrpc | LIVE-GOAD | validated vs GOAD AD lab |
| mssql | LIVE-GOAD | validated vs GOAD AD lab |
| mysql | LIVE-CONTAINER | real detection vs live service |
| nats | STUB-TEST | detection proven vs protocol stub (TP test) |
| neo4j | LIVE-CONTAINER | real detection vs live service |
| netbios-ns | CONTRACT + infeasible | NetBIOS-NS broadcast — not bridge routable |
| nfs | LIVE-CONTAINER | real detection vs live service |
| ntp | CONTRACT + deferred | NTP UDP — deferred |
| oracle | CONTRACT + infeasible | Oracle DB — licensing, no free image |
| platform | CONTRACT + infeasible | platform appliances — vendor-specific |
| pop3 | LIVE-CONTAINER | real detection vs live service |
| postgres | LIVE-CONTAINER | real detection vs live service |
| print | STUB-TEST | detection proven vs protocol stub (TP test) |
| rabbitmq | LIVE-CONTAINER | real detection vs live service |
| radius | CONTRACT + infeasible | RADIUS AAA, UDP — deferred |
| rdp | LIVE-GOAD | validated vs GOAD AD lab |
| redis | LIVE-CONTAINER | real detection vs live service |
| rethinkdb | LIVE-CONTAINER | real detection vs live service |
| rsync | CONTRACT + deferred | rsync daemon — deferred |
| sip | CONTRACT + infeasible | SIP telephony, UDP — deferred |
| slp | CONTRACT + infeasible | Service Location Protocol multicast — not bridge routable |
| smb | LIVE-GOAD | validated vs GOAD AD lab |
| smtp | LIVE-CONTAINER | real detection vs live service |
| snmp | CONTRACT + deferred | net-snmp + host snmpwalk — deferred |
| solr | LIVE-CONTAINER | real detection vs live service |
| squid | REACHABLE | reachable; default config denies proxying so no open-proxy finding (correct) |
| ssdp | CONTRACT + infeasible | SSDP multicast — not bridge routable |
| ssh | LIVE (docker Ubuntu) | ssh battery: 43 posture + privesc + harvest |
| storage | CONTRACT + infeasible | storage appliances — vendor-specific |
| telnet | CONTRACT + deferred | telnetd device — deferred |
| tftp | CONTRACT + deferred | TFTP UDP — deferred |
| unknown | LIVE-GOAD | validated vs GOAD AD lab |
| vault | LIVE-CONTAINER | real detection vs live service |
| vnc | CONTRACT + infeasible | VNC desktop — interactive, deferred |
| winrm | LIVE-GOAD | validated vs GOAD AD lab |
| x11 | CONTRACT + infeasible | X11 display server — desktop, no headless-service image |
| xmpp | CONTRACT + deferred | ejabberd — deferred |
| zookeeper | LIVE-CONTAINER | real detection vs live service |
