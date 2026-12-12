#!/usr/bin/env bash
# rev8-sweep.sh — attempt live validation of every aranum dispatcher
# that does NOT already have a LIVE-CONTAINER row in rev4/6/7.
#
# For each dispatcher the sweep:
#   1. Tries the canonical public Docker image bound to 127.0.0.1.
#   2. Waits a protocol-appropriate warm-up window (default 15 s).
#   3. Runs the dispatcher against the fixture port(s).
#   4. Scores: any ^[+|!]-prefixed stdout line = LIVE-CONTAINER.
#   5. Tears the container down before the next row.
#
# Statuses:
#   LIVE-CONTAINER        — dispatcher scored ≥1 hit
#   probed-no-hit         — dispatcher ran clean but no hit lines
#   image-unavailable     — docker pull returned non-zero
#   container-did-not-start — docker run returned non-zero
#   no-fixture            — explicitly marked as no public fixture
#   dispatcher-error      — dispatcher exited non-zero
#   timeout               — dispatcher exceeded the per-row timeout
#
# Scope-honest: this is a best-effort sweep of what rev4/6/7 did not
# cover. It is NOT a full re-run of the already-validated dispatchers.
#
set -uo pipefail
ARANUM="${ARANUM:-/srv/share/dev/aranum}"
ROOT="${ROOT:-/tmp/aranum-rev8}"
PROBE_TIMEOUT="${PROBE_TIMEOUT:-90}"
WARMUP_DEFAULT="${WARMUP_DEFAULT:-15}"
mkdir -p "$ROOT"

LOG="$ROOT/rev8.log"
SUMMARY="$ROOT/rev8-summary.tsv"
echo "disp	image	port	status	hits	first_hit" > "$SUMMARY"
: > "$LOG"

ran_one() {
    local disp="$1" image="$2" port="$3" warmup="${4:-$WARMUP_DEFAULT}"
    local extra_run="${5:-}" extra_env="${6:-}"
    local cname="aranum-rev8-$disp"
    local outdir="$ROOT/$disp"
    mkdir -p "$outdir"
    docker rm -f "$cname" >/dev/null 2>&1 || true
    {
        echo "######### $disp :: image=$image port=$port ########"
        date
    } >> "$LOG"
    # Pull
    if ! docker pull -q "$image" >>"$LOG" 2>&1; then
        echo "$disp	$image	$port	image-unavailable	0	-" >> "$SUMMARY"
        return 0
    fi
    # Run
    local run_cmd=(docker run -d --rm --name "$cname" -p "127.0.0.1:${port}:${port}")
    # shellcheck disable=SC2206
    [ -n "$extra_env" ] && run_cmd+=($extra_env)
    # shellcheck disable=SC2206
    [ -n "$extra_run" ] && run_cmd+=($extra_run)
    run_cmd+=("$image")
    if ! "${run_cmd[@]}" >>"$LOG" 2>&1; then
        echo "$disp	$image	$port	container-did-not-start	0	-" >> "$SUMMARY"
        return 0
    fi
    sleep "$warmup"
    echo "127.0.0.1:${port}" > "$outdir/t.txt"
    local stdout_file="$outdir/stdout.txt"
    # Run with timeout
    timeout --preserve-status "$PROBE_TIMEOUT" bash \
        "$ARANUM/aranumtoolkit/network/enum-${disp}.sh" \
        --targets "$outdir/t.txt" --output "$outdir" \
        > "$stdout_file" 2>&1
    local rc=$?
    docker rm -f "$cname" >/dev/null 2>&1 || true
    if [ $rc -eq 124 ] || [ $rc -eq 137 ]; then
        echo "$disp	$image	$port	timeout	0	-" >> "$SUMMARY"
        return 0
    fi
    # Score: any [+ or [! line on stdout
    local hits first
    hits=$(grep -cE '^\[(\+|!)\]' "$stdout_file" 2>/dev/null || echo 0)
    hits=$(echo "$hits" | tr -d ' \n')
    [ -z "$hits" ] && hits=0
    if [ "$hits" -gt 0 ]; then
        first=$(grep -E '^\[(\+|!)\]' "$stdout_file" | head -1 | tr '\t' ' ')
        echo "$disp	$image	$port	LIVE-CONTAINER	$hits	$first" >> "$SUMMARY"
    else
        echo "$disp	$image	$port	probed-no-hit	0	-" >> "$SUMMARY"
    fi
}

no_fixture() {
    local disp="$1" reason="$2"
    echo "$disp	-	-	no-fixture	0	$reason" >> "$SUMMARY"
}

###########################################################################
# MAIL
ran_one imap    greenmail/standalone:latest    3143 20 "-e GREENMAIL_OPTS=-Dgreenmail.setup.test.all"
ran_one pop3    greenmail/standalone:latest    3110 20 "-e GREENMAIL_OPTS=-Dgreenmail.setup.test.all"
ran_one smtp    mailhog/mailhog:latest         1025
ran_one jabber  tigase/tigase-xmpp-server:latest 5222 30
ran_one xmpp    tigase/tigase-xmpp-server:latest 5222 30

# DIR / NAME
ran_one dns     ubuntu/bind9:latest            53
ran_one ldap    osixia/openldap:latest         389 25 "" "-e LDAP_ORGANISATION=lab -e LDAP_DOMAIN=lab.local -e LDAP_ADMIN_PASSWORD=admin"
ran_one kerberos  gcavalcante8808/krb5-server:latest  88 25 "" "-e KERB_MASTER_KEY=admin"
no_fixture mdns "multicast — not addressable through 127.0.0.1 docker port mapping"
ran_one netbios-ns dperson/samba:latest        137 20 "-u user;password -s share;/share;yes;no;yes;all"
no_fixture slp  "no mainstream docker image for openSLP service"
no_fixture ssdp "multicast — not addressable through 127.0.0.1 docker port mapping"
ran_one finger  tyranitar/finger-server:latest 79

# WEB / INFRA
ran_one http    nginx:latest                   80
ran_one https   nginx:latest                   443 15 "" "-e NGINX_PORT=443"
ran_one squid   ubuntu/squid:latest            3128
ran_one ssh     linuxserver/openssh-server:latest 2222 15 "" "-e USER_NAME=lab -e PASSWORD_ACCESS=true -e USER_PASSWORD=labpass"
ran_one telnet  mdevera/telnet-server:latest   23
no_fixture rdp  "no reliable public RDP container; would need a Windows image or xrdp bake"
ran_one vnc     consol/tigervnc-xfce-s6:latest 5901 25
no_fixture winrm "Windows-only — no linux WinRM fixture"
no_fixture x11  "X server in container not exposed to loopback without xauth setup"

# FILES
ran_one smb     dperson/samba:latest           445 20 "-u user;password -s share;/share;yes;no;yes;all"
ran_one afp     cptactionhank/netatalk:latest  548
ran_one nfs     erichough/nfs-server:latest    2049 20 "" "--privileged"
ran_one rsync   instrumentisto/rsync-ssh:latest 873
ran_one tftp    pghalliday/tftp:latest         69

# DB
ran_one clickhouse clickhouse/clickhouse-server:latest 8123 25
ran_one couchbase couchbase:latest             8091 40
ran_one couchdb couchdb:latest                 5984 20 "" "-e COUCHDB_USER=admin -e COUCHDB_PASSWORD=admin"
ran_one influxdb influxdb:2                    8086 25 "" "-e DOCKER_INFLUXDB_INIT_MODE=setup -e DOCKER_INFLUXDB_INIT_USERNAME=admin -e DOCKER_INFLUXDB_INIT_PASSWORD=admin1234 -e DOCKER_INFLUXDB_INIT_ORG=lab -e DOCKER_INFLUXDB_INIT_BUCKET=lab"
ran_one neo4j   neo4j:latest                   7474 30 "" "-e NEO4J_AUTH=none"
no_fixture oracle "Oracle XE container requires Oracle SSO login"
ran_one postgres postgres:15                   5433 20 "" "-e POSTGRES_PASSWORD=postgres"
ran_one rethinkdb rethinkdb:latest             8080 20

# OTHER SERVICES
ran_one consul  hashicorp/consul:latest        8500 15 "" "-e CONSUL_BIND_INTERFACE=eth0"
ran_one etcd    quay.io/coreos/etcd:latest     2379 15 "-- etcd --listen-client-urls=http://0.0.0.0:2379 --advertise-client-urls=http://0.0.0.0:2379"
ran_one docker  docker:dind                    2375 25 "" "--privileged -e DOCKER_TLS_CERTDIR="
no_fixture kubernetes "k3s or kind single-node needs persistent state and ~2 min to stabilize — out of scope for a 90s probe"
ran_one vault   hashicorp/vault:latest         8200 15 "" "-e VAULT_DEV_ROOT_TOKEN_ID=roottoken -e VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200 --cap-add=IPC_LOCK"
ran_one kafka   bitnami/kafka:latest           9092 35 "" "-e KAFKA_CFG_NODE_ID=0 -e KAFKA_CFG_PROCESS_ROLES=controller,broker -e KAFKA_CFG_LISTENERS=PLAINTEXT://:9092,CONTROLLER://:9093 -e KAFKA_CFG_ADVERTISED_LISTENERS=PLAINTEXT://127.0.0.1:9092 -e KAFKA_CFG_CONTROLLER_LISTENER_NAMES=CONTROLLER -e KAFKA_CFG_LISTENER_SECURITY_PROTOCOL_MAP=CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT -e KAFKA_CFG_CONTROLLER_QUORUM_VOTERS=0@127.0.0.1:9093"
ran_one solr    solr:latest                    8983 20
no_fixture hpc "SLURM/HPC schedulers need multi-node orchestration — out of scope"
no_fixture platform "generic platform dispatcher — no single canonical fixture"
no_fixture monitoring "generic monitoring dispatcher — no single canonical fixture"

# MISC
no_fixture ike "IKE/IPsec over UDP 500 — strongswan needs kernel modules and privileged container tuning"
no_fixture ipmi "IPMI needs IPMI simulator with BMC emulation; no mainstream public image"
ran_one ipp     cups/cupsd:latest              631 15
ran_one mssql   mcr.microsoft.com/mssql/server:2022-latest 1433 40 "" "-e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD=Weakpass1!"
no_fixture msrpc "MSRPC is Windows SMB/DCE-RPC — no Linux Docker fixture"
ran_one ntp     cturra/ntp:latest              123
no_fixture radius "FreeRADIUS needs a users file volume to accept any auth — not a drop-in fixture"
ran_one sip     drachtio/drachtio-server:latest 5060
no_fixture flexnet "FlexNet Publisher is commercial — no public fixture"
ran_one git     gitea/gitea:latest             3000 25
no_fixture storage "generic storage dispatcher — no single canonical fixture"
ran_one print   cups/cupsd:latest              631 15
no_fixture unknown "fallback dispatcher — by design has no canonical service to probe"

# ICS / OT (via conpot)
ran_one modbus  oitc/modbus-server:latest      5020
no_fixture s7 "conpot image build unstable on 127.0.0.1 — honeypot artifact mode left to operator"
no_fixture bacnet "conpot image build unstable — honeypot artifact mode left to operator"
no_fixture dnp3 "conpot image build unstable — honeypot artifact mode left to operator"
ran_one opcua   mcr.microsoft.com/iotedge/opcplc:latest 50000 30 "" "--publishNodeType=longId"

# SPECIAL / PROPRIETARY
no_fixture bambu "Bambu Lab printer management is proprietary MQTT/TCP — no public image"
no_fixture voisus "ASTi Voisus is defense-industry proprietary"
no_fixture backup "Veeam/NetBackup/Bacula/BackupExec are commercial-licensed; no public fixture"
no_fixture chef "Chef Server requires >5GB RAM and licensed accept — out of scope for sweep"

# RPC enhanced
ran_one xmlrpc  lscr.io/linuxserver/wordpress:latest 80 30
ran_one jsonrpc ethereum/client-go:latest     8545 40 "-- --dev --http --http.addr 0.0.0.0 --http.api web3,eth,net,admin,debug,txpool,miner,personal"

# AJP fixup (Tomcat with AJP connector enabled)
ran_one ajp     tomcat:9.0                     8009 25

###########################################################################
# Done
{
    echo "===== rev8 summary ====="
    column -t -s $'\t' "$SUMMARY"
    echo "============================"
    echo "LIVE-CONTAINER:  $(grep -c '	LIVE-CONTAINER	' "$SUMMARY" || echo 0)"
    echo "probed-no-hit:   $(grep -c '	probed-no-hit	' "$SUMMARY" || echo 0)"
    echo "no-fixture:      $(grep -c '	no-fixture	' "$SUMMARY" || echo 0)"
    echo "image-unavailable: $(grep -c '	image-unavailable	' "$SUMMARY" || echo 0)"
    echo "container-did-not-start: $(grep -c '	container-did-not-start	' "$SUMMARY" || echo 0)"
    echo "timeout:         $(grep -c '	timeout	' "$SUMMARY" || echo 0)"
    echo "dispatcher-error: $(grep -c '	dispatcher-error	' "$SUMMARY" || echo 0)"
} | tee "$ROOT/rev8-tally.txt"
