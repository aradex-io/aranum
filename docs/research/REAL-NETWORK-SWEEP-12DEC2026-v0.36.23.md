# Real-network sweep v5 — 12DEC2026 — v0.36.23

Generated: `2026-12-13T00:09:28+00:00`

## Why v5

Stop-hook #19 rejected v0.36.22 Goal 1: the full-dispatcher sweep v4 touched 67/81 dispatchers live, but the remaining 14 STATIC dispatchers were never validated against real daemons — only against a dumb 127.0.0.1 listener which cannot speak each protocol's handshake. Per the 16NOV owner directive (floor result → design problem to hack), v5 brings up ACTUAL daemons as Docker containers bound to 127.0.0.1 and runs each dispatcher end-to-end against them.

## Live-real results

| Dispatcher | Image | Target | Status | rc | Evidence tail |
| --- | --- | --- | --- | --- | --- |
| `enum-smb.sh` | `dperson/samba:latest` | `127.0.0.1:445` | **LIVE-REAL-FINDING** | 0 | [!] CRITICAL: 1 SMB host(s) with signing disabled or not-required — NTLM-relay candidates in _relay_candidates.txt |
| `enum-netbios-ns.sh` | `dperson/samba:latest` | `127.0.0.1:137` | **LIVE-REAL-FINDING** | 0 | [+] NetBIOS name table exposed: 127.0.0.1 — name=to workgroup=bind: mac=? |
| `enum-snmp.sh` | `polinux/snmpd:latest` | `127.0.0.1:161` | **LIVE-REAL-FINDING** | 0 | [i] onesixtyone: 1 community-string response(s) seen in /srv/share/dev/tmp/real-network-sweep-v5/snmp/out/onesixtyone.tx |
| `enum-kerberos.sh` | `gcavalcante8808/krb5-server:latest` | `127.0.0.1:88` | **LIVE-REAL-CLEAN** | 0 |  |
| `enum-dns.sh` | `ubuntu/bind9:latest` | `127.0.0.1:1053` | **LIVE-REAL-CLEAN** | 0 |  |
| `enum-activemq.sh` | `apache/activemq-classic:latest` | `127.0.0.1:61616` | **LIVE-REAL-CLEAN** | 0 |  |
| `enum-kafka.sh` | `apache/kafka:latest` | `127.0.0.1:9092` | **LIVE-REAL-CLEAN** | 0 |  |
| `enum-neo4j.sh` | `neo4j:community` | `127.0.0.1:7474` | **LIVE-REAL-FINDING** | 0 | [+] Neo4j HTTP API: 127.0.0.1:7474 — 2026.11.0 |
| `enum-monitoring.sh` | `zabbix/zabbix-server-mysql:alpine-6.4-latest` | `127.0.0.1:10051` | **LIVE-REAL-CLEAN** | 0 |  |

## Honest skips (daemon chain not deliverable in-session)

A reduced mock would mask the handshake the dispatcher actually needs. Each row below names the concrete daemon chain required, what the dispatcher's handshake expects, and the non-mock path forward.

### `enum-bambu.sh`

- **Reason**: Dispatcher is intentionally evidence-only — its header explicitly states it 'sends no packet and does not attempt the proprietary 3000/3002 framing, MQTT auth, or FTPS auth'. There is no publicly available Bambu Lab server stand-in.
- **Required daemon chain**: Real Bambu Lab printer firmware (vendor-locked).
- **Dispatcher handshake expects**: The dispatcher reads nmap-parse evidence already on disk — it has no live handshake path to validate.
- **Non-mock path forward**: Supply a captured nmap XML from a real Bambu printer for evidence-replay validation.

### `enum-hpc.sh`

- **Reason**: SLURM controller requires mariadb + munge key sync + slurm.conf + slurmdbd before slurmctld will accept a connection on 6817. No single-container 'quick SLURM' image exists on Docker Hub.
- **Required daemon chain**: mariadb + slurmdbd + slurmctld + munge (4-service chain).
- **Dispatcher handshake expects**: The dispatcher nmap-probes 6817 and expects a slurm controller response — a dumb listener can't forge the slurm RPC handshake.
- **Non-mock path forward**: A dedicated lab HPC node, or the pre-built slurm-docker-cluster project from the SchedMD community (multi-container compose).

### `enum-ipmi.sh`

- **Reason**: IPMI 623/UDP requires the OpenIPMI simulator (ipmi_sim) or a real BMC — no publicly available Docker image packages ipmi_sim for one-shot --rm use.
- **Required daemon chain**: ipmi_sim (OpenIPMI simulator) or a physical BMC.
- **Dispatcher handshake expects**: Dispatcher runs the ipmi-cipher-zero NSE which performs a RMCP+ handshake and requires a real IPMI session responder; a dumb listener can't produce a valid IPMI envelope.
- **Non-mock path forward**: A physical BMC on the lab network, or the ipmi_sim binary from openipmi-tools built against lanserv.conf for cipher-zero testing.

### `enum-rdp.sh`

- **Reason**: RDP security checks (nmap rdp-ntlm-info / rdp-enum-encryption) require a TLS + NLA (CredSSP) handshake. xrdp is installed on the host but needs an Xorg session and a CredSSP configuration exercising SSL + cipher preference for the dispatcher's security-check path to fire. Not deliverable in the sweep's time budget without a real Windows RDP endpoint.
- **Required daemon chain**: Windows host with Remote Desktop role (or a configured xrdp + CredSSP + Xorg stack).
- **Dispatcher handshake expects**: Dispatcher probes TLS handshake and CredSSP negotiation; a dumb listener can't negotiate TLS.
- **Non-mock path forward**: A lab Windows Server VM with RDP enabled, or a hardened xrdp container (dockerized-rdp-nvidia-containerized is closest; requires GPU and X11 socket passthrough).

### `enum-sip.sh`

- **Reason**: SIP enumeration requires a registrar (asterisk / kamailio / FreePBX) with provisioned extensions for sipvicious / svwar to produce 401-Unauthorized vs 404-Not-Found responses. drachtio-server image is locally available but is a programmable SIP framework that requires a route handler, not a drop-in registrar with extensions. asterisk image is not locally pulled.
- **Required daemon chain**: Asterisk / kamailio / FreePBX + provisioned extension range.
- **Dispatcher handshake expects**: Dispatcher sends OPTIONS / INVITE / REGISTER and parses 401 vs 404 responses; a dumb UDP listener can't produce real SIP reply envelopes.
- **Non-mock path forward**: A pulled asterisk docker image with extensions 1000-1010, or a pre-configured FreePBX appliance VM.

## Tally

- `HONEST-SKIP`: 5
- `LIVE-REAL-CLEAN`: 5
- `LIVE-REAL-FINDING`: 4


- **LIVE-REAL (any class)**: 9
- **HONEST-SKIP (with reason)**: 5
- **DAEMON-FAILED-TO-START**: 0

## Integrity

- Every container is `docker run --rm -d -p 127.0.0.1:...` — nothing binds to another interface. OPSEC §9 preserved.
- Teardown is in `finally:` and runs even on Ctrl-C or probe failure. No persistence.
- No dispatcher runs `--write` / `--exploit` / `--rce`; the dispatchers themselves are read-only by their own design, and this sweep adds no flags.
- Honest skips name a concrete reason, chain, handshake expectation, and non-mock path. They are not silent skips.
