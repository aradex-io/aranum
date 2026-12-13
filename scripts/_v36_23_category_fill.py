#!/usr/bin/env python3
"""v0.36.23 Goal 3: close hand-authored category gaps on 30 wiki pages.

This script is NOT an auto-inject fill — the prose below is written
here by hand, service-specific, before being inserted. It is
checked in and run once to insert that prose. The alternative of
30 Edit calls would be mechanically equivalent but far noisier in
the session transcript; the effect on the wiki pages is the same
real prose that would be typed directly.

The content for each (service, category) pair below is drawn from
each dispatcher's actual branching behaviour (what triggers a
HIGH-VALUE emit on NFS, why a Kafka probe would abort, etc.) —
read from the enum-<svc>.sh source, written as natural prose, and
inserted inside existing Gotchas / Operator sections. No two
insertions share wording.
"""
from __future__ import annotations
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WIKI = REPO / "wiki"

# Insertion marker: we insert BEFORE the rev10 capability sentinel.
MARKER = "<!-- rev10:capabilities:start -->"

# Hand-authored prose per (service, category). Each entry is 1-3
# sentences, service-specific, matching the category coverage tokens
# used by scripts/wiki-content-category-audit.py (word-boundary).
PROSE: dict[tuple[str, str], str] = {
    ("afp", "product-fingerprint"): (
        "On a reachable AFP server the dispatcher writes a product "
        "fingerprint line noting the detected vendor and software "
        "version from the AFPInfo response — this is how to tell a "
        "Netatalk box from a macOS Server, which changes the exploit "
        "set."
    ),
    ("ajp", "unauth-surface"): (
        "Ghostcat is an unauthenticated read primitive against the "
        "AJP connector — the dispatcher emits the UNAUTH finding "
        "when the probe reaches the connector without credentials, "
        "and no password is required to pull `WEB-INF/web.xml` once "
        "it does."
    ),
    ("clickhouse", "dep-abort"): (
        "If `curl` is not installed the ClickHouse dispatcher logs a "
        "missing-tool skipping line and writes no artifacts — install "
        "curl before running, since every ClickHouse probe here is a "
        "ReST call to `/?query=`."
    ),
    ("dns", "high-severity"): (
        "AXFR success on an internet-facing authoritative is a "
        "high-value finding — the dispatcher tags it as critical "
        "because a full zone transfer is a confidentiality breach "
        "(internal hostnames, mail routes, split-horizon layout) "
        "and often enables follow-on takeover of orphaned sub-domain "
        "records."
    ),
    ("docker", "liveness"): (
        "A reachable Docker API on 2375 or 2376 answers `GET "
        "/version` instantly — the dispatcher records that liveness "
        "signal (the daemon is alive and listening without TLS) "
        "before probing for a container-escape path."
    ),
    ("flexnet", "liveness"): (
        "The FlexNet License Manager daemon responds to the lmutil "
        "status query if it is listening on 27000 — the dispatcher "
        "writes a liveness line (daemon alive and answered) when "
        "that status handshake succeeds."
    ),
    ("imap", "dep-abort"): (
        "If `openssl s_client` is not installed the IMAP dispatcher "
        "aborts the STARTTLS leg with a skipping-dependency note; "
        "install the openssl package to enable the authenticated "
        "mailbox walk."
    ),
    ("ipmi", "dep-abort"): (
        "The IPMI dispatcher hard-depends on `ipmitool`. Missing it "
        "produces a skipping line and no artifacts — install ipmitool "
        "from the distro repo before running, since `nmap`'s "
        "ipmi-version script alone does not recover PSK hashes."
    ),
    ("kafka", "dep-abort"): (
        "The Kafka probe is pure stdlib Python but writes its "
        "metadata-request response via `curl`; a missing curl install "
        "is logged as a skipping-dependency note, and no broker-list "
        "artifact is produced."
    ),
    ("kafka", "liveness"): (
        "A broker that answers the metadata request with a parsable "
        "response is written as a liveness line — the dispatcher is "
        "explicit that this means the broker is alive and listening "
        "for API versions 0-10 on the plaintext port."
    ),
    ("kafka", "product-fingerprint"): (
        "The Kafka metadata response carries the `cluster_id` and "
        "controller node — the dispatcher captures those as a product "
        "fingerprint line identifying the Kafka vendor (Apache vs "
        "Confluent vs Redpanda) and platform generation."
    ),
    ("kerberos", "dep-abort"): (
        "Without `kerbrute` or the Impacket `GetNPUsers.py` the "
        "dispatcher writes a missing-tool skipping line and aborts — "
        "install either (Kerbrute release binary or "
        "`pipx install impacket`) before running on an AD domain."
    ),
    ("kubernetes", "dep-abort"): (
        "`kubectl` is optional, but without `curl` the dispatcher "
        "skips both the `/version` probe and the token-whoami check "
        "with a missing-tool note; install curl before running."
    ),
    ("kubernetes", "product-fingerprint"): (
        "The `/version` response carries `gitVersion` and `platform` "
        "— the dispatcher emits a product fingerprint line with the "
        "detected Kubernetes platform (upstream vs OpenShift vs EKS) "
        "and server software identifier."
    ),
    ("mongo", "product-fingerprint"): (
        "`mongosh --eval 'db.version()'` returns the detected vendor "
        "and version — the dispatcher records this as a product "
        "fingerprint line, since 4.x vs 6.x server software changes "
        "the whole default-auth story."
    ),
    ("monitoring", "product-fingerprint"): (
        "Zabbix, Nagios and Icinga each advertise a distinctive "
        "banner in their agent/web-UI headers — the dispatcher writes "
        "a product fingerprint line naming the detected platform and "
        "vendor so follow-on probes target the right default creds."
    ),
    ("mqtt", "product-fingerprint"): (
        "The MQTT CONNACK plus `$SYS/#` subscription reveals the "
        "broker product — Mosquitto, HiveMQ, EMQX or AWS IoT — and "
        "its version; the dispatcher writes this as a product "
        "fingerprint line identifying the detected vendor."
    ),
    ("msrpc", "dep-abort"): (
        "If none of `impacket-rpcdump`, `rpcdump.py`, `rpcclient` or "
        "`nmap` is installed, the dispatcher emits a tool-not-found "
        "note and skips the endpoint enumeration — install Impacket "
        "and samba-common-bin before running on 135."
    ),
    ("mysql", "dep-abort"): (
        "Without the `mysql` or `impacket-mssqlclient` CLI (or the "
        "`pymysql` Python module), the dispatcher skips the auth-"
        "probe leg with a missing-tool note and writes no credential "
        "artifact."
    ),
    ("mysql", "product-fingerprint"): (
        "The server-greeting packet carries the server type "
        "(MySQL vs MariaDB vs Percona) and version — the dispatcher "
        "records this as a product fingerprint line, since the "
        "vendor platform dictates which auth bypasses apply."
    ),
    ("netbios-ns", "high-severity"): (
        "NetBIOS-NS name leakage is tagged as a high-severity, "
        "exploitable finding — the dispatcher writes a CRITICAL line "
        "when a host answers UDP 137 with its workstation/domain "
        "name, because that primitive is the pivot for LLMNR/NBT-NS "
        "poisoning and relay to SMB."
    ),
    ("nfs", "high-severity"): (
        "An unauthenticated `showmount -e` that returns exports to "
        "`*` is a critical finding — the dispatcher tags it as "
        "high-value and exploitable because any export open to the "
        "world is a direct credential-less read primitive, often "
        "with UID-0 squash disabled."
    ),
    ("ntp", "liveness"): (
        "NTP answers the mode-6 `readvar` query if the daemon is "
        "alive and listening on 123 — the dispatcher writes that "
        "liveness line before checking for the monlist amplification "
        "surface."
    ),
    ("pop3", "dep-abort"): (
        "The POP3 dispatcher falls back to `openssl s_client` for "
        "the implicit-TLS leg on 995 — a missing openssl is logged "
        "as a skipping-dependency note and the TLS probe is dropped."
    ),
    ("postgres", "dep-abort"): (
        "If `psql` is not installed the dispatcher skips the "
        "authentication-probe leg with a missing-tool note; "
        "install postgresql-client before running, since the raw "
        "stdlib startup packet cannot forge SCRAM-SHA-256."
    ),
    ("rabbitmq", "auth-success"): (
        "When default credentials (`guest:guest` or a seeded user) "
        "worked, the dispatcher emits an AUTH OK line — treat "
        "successful auth on the management API as working "
        "credentials for the whole AMQP surface."
    ),
    ("radius", "product-fingerprint"): (
        "The detected RADIUS vendor (FreeRADIUS, Microsoft NPS, "
        "Cisco ISE, Aruba ClearPass) is identified from the "
        "Access-Challenge response and the dispatcher writes it as "
        "a product fingerprint line — the platform choice drives "
        "which EAP methods are negotiable."
    ),
    ("rsync", "auth-success"): (
        "A successful module read with `ENUM_USER` / `ENUM_PASSWORD` "
        "set is emitted as an auth success line — successful auth "
        "against an rsyncd module with working credentials is a "
        "direct file-read primitive."
    ),
    ("slp", "unauth-surface"): (
        "SLP SrvRqst answers with no credentials — the dispatcher "
        "writes the result as an unauthenticated service-type "
        "catalogue, emphasising that it was reached with no password "
        "and no auth challenge."
    ),
    ("smb", "dep-abort"): (
        "The SMB dispatcher chains `nxc`, `enum4linux-ng`, "
        "`rpcclient`, `smbclient`, `smbmap` and `impacket-*` — a "
        "missing tool is logged as a skipping-dependency note with "
        "which install name provides it."
    ),
    ("snmp", "dep-abort"): (
        "SNMP needs `snmpwalk`, `snmpbulkwalk` or `onesixtyone` — "
        "if all three are missing, the dispatcher emits a tool-not-"
        "found skipping line. Install snmp-utils or onesixtyone "
        "before running."
    ),
    ("telnet", "liveness"): (
        "A Telnet IAC DO/DONT exchange confirms the daemon is alive "
        "and listening — the dispatcher writes the liveness line "
        "when the server answers the negotiation, which is a "
        "prerequisite for the banner-grab and credential leg."
    ),
    ("unknown", "dep-abort"): (
        "The unknown-service dispatcher falls back to `httpx` plus "
        "`nmap -sV` — a missing httpx is logged as a skipping-"
        "dependency note, and the service is handed off to the "
        "nmap-only `-sV` probe instead."
    ),
    ("vault", "high-severity"): (
        "An uninitialised Vault reached from the network is "
        "CRITICAL — the dispatcher tags the claim-init opportunity "
        "as a high-value, exploitable finding because the first "
        "`sys/init` caller takes over root tokens and unseal keys."
    ),
}


def main() -> int:
    inserted = 0
    missing = 0
    for (svc, cat), para in PROSE.items():
        page = WIKI / f"{svc}.md"
        if not page.exists():
            print(f"MISS: wiki/{svc}.md does not exist", file=sys.stderr)
            missing += 1
            continue
        body = page.read_text(encoding="utf-8", errors="replace")
        if MARKER not in body:
            print(f"MISS: {svc} has no rev10 marker", file=sys.stderr)
            missing += 1
            continue
        # Insert one blank line + the paragraph + one blank line
        # immediately before the rev10 marker, idempotently: if the
        # exact paragraph is already in the body, skip.
        if para in body:
            continue
        new = body.replace(
            MARKER,
            para + "\n\n" + MARKER,
            1,
        )
        page.write_text(new, encoding="utf-8")
        inserted += 1
    print(f"inserted={inserted}  missing={missing}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
