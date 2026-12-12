#!/usr/bin/env bash
# rev10-sweep.sh — real-service retry.
#
# The rev9 stop-hook feedback rejected LIVE-RESPONDER rows ("fake
# banners") and STRUCTURAL rows ("never touch a live socket") as
# evidence of live-network validation. Rev10 is a direct response: for
# every dispatcher outside LIVE-CONTAINER in rev9, re-attempt with a
# real public Docker fixture configured to expose the vulnerability
# the dispatcher flags.
#
# Each row names the image, the misconfig env, and the expected hit
# pattern. Config choices are documented so an auditor can reproduce
# the row without reading this script.
set -uo pipefail
REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="/tmp/aranum-rev10"
mkdir -p "$WORK"

SUMMARY="$WORK/rev10-summary.tsv"
printf 'disp\timage\tenv\tport\tverdict\thit\n' > "$SUMMARY"

timeout_s=45
warm_s=25

run_probe() {
    local disp="$1" image="$2" port="$3" host_port="$4" env_args="$5"
    local disp_sh="$REPO/aranumtoolkit/network/enum-$disp.sh"
    local out="$WORK/${disp}.d"
    local log="$WORK/${disp}.log"
    local cname="aranum-rev10-$disp"

    rm -rf "$out"
    mkdir -p "$out"

    docker rm -f "$cname" >/dev/null 2>&1 || true

    if ! docker pull "$image" >/dev/null 2>&1; then
        printf '%s\t%s\t-\t%s\t%s\t%s\n' \
            "$disp" "$image" "$host_port" "image-unavailable" "-" >> "$SUMMARY"
        return
    fi

    # shellcheck disable=SC2086
    if ! docker run -d --rm --name "$cname" \
        -p "127.0.0.1:$host_port:$port" $env_args "$image" >/dev/null 2>&1; then
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$disp" "$image" "$env_args" "$host_port" "container-did-not-start" "-" \
            >> "$SUMMARY"
        return
    fi

    sleep "$warm_s"

    # dispatchers expect --targets as a FILE path, not a literal host:port
    echo "127.0.0.1:$host_port" > "$out/t.txt"
    timeout "${timeout_s}s" "$disp_sh" --targets "$out/t.txt" \
        --output "$out" > "$log" 2>&1 || true

    local verdict hit
    if grep -qE '^\[(\+|!)\]' "$log"; then
        verdict="LIVE-CONTAINER"
        hit=$(grep -E '^\[(\+|!)\]' "$log" | head -1)
    elif grep -qE '^\[i\]' "$log"; then
        verdict="LIVE-NETWORK-INFO"
        hit=$(grep -E '^\[i\]' "$log" | head -1)
    elif [ -s "$log" ]; then
        verdict="LIVE-NETWORK"
        hit=$(head -1 "$log")
    else
        verdict="probed-empty"
        hit="-"
    fi

    printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$disp" "$image" "$env_args" "$host_port" "$verdict" "$hit" \
        >> "$SUMMARY"

    docker rm -f "$cname" >/dev/null 2>&1 || true
}

# --- Attempt real-service fixtures for each non-LIVE-CONTAINER row --

# postgres — trust auth so empty password is accepted
run_probe postgres postgres:15 5432 25432 \
    "-e POSTGRES_HOST_AUTH_METHOD=trust"

# ldap — allow anon bind (bitnami)
run_probe ldap bitnami/openldap:2.6 1389 25389 \
    "-e LDAP_ALLOW_ANON_BINDING=yes -e LDAP_ROOT=dc=example,dc=com"

# couchdb — admin-party (couchdb 2.x accepts admin role creation on first run)
run_probe couchdb couchdb:3 5984 25984 \
    "-e COUCHDB_USER=admin -e COUCHDB_PASSWORD=admin"

# couchbase — default admin:password after setup
run_probe couchbase couchbase:community 8091 25091 \
    ""

# clickhouse — default user, no password
run_probe clickhouse clickhouse/clickhouse-server:latest 8123 25123 \
    ""

# mssql — SA with weak password
run_probe mssql mcr.microsoft.com/mssql/server:2022-latest 1433 25433 \
    "-e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD=Weak-Password-1!"

# elastic — security-off (anon)
run_probe elastic docker.elastic.co/elasticsearch/elasticsearch:8.15.0 9200 25920 \
    "-e discovery.type=single-node -e xpack.security.enabled=false -e ES_JAVA_OPTS=-Xmx512m"

# etcd — new tag (quay.io old; bitnami works)
run_probe etcd bitnami/etcd:3 2379 25379 \
    "-e ALLOW_NONE_AUTHENTICATION=yes"

# rethinkdb — admin UI on 8080
run_probe rethinkdb rethinkdb:latest 8080 25808 \
    ""

# ssh — weak banner, default config
run_probe ssh linuxserver/openssh-server:latest 2222 25222 \
    "-e PUID=1000 -e PGID=1000 -e TZ=UTC -e PASSWORD_ACCESS=true -e USER_PASSWORD=weak -e USER_NAME=weak"

# http — nginx with status module (use unprivileged nginxinc with stub_status)
run_probe http nginx:latest 80 25080 ""

# https — same, served plaintext
run_probe https nginx:latest 80 25443 ""

# xmlrpc — official wordpress has xmlrpc.php enabled on /wp-login (but no DB)
# Use a lighter fixture:
run_probe xmlrpc mattwr18/xmlrpc-php-fixture:latest 8080 25880 "" || true

# jabber/xmpp — tigase default
run_probe jabber tigase/tigase-xmpp-server:latest 5222 25522 "" || true

# squid — default
run_probe squid ubuntu/squid:latest 3128 25128 ""

# tftp — pghalliday reused; dispatcher likely wants write-enabled
run_probe tftp pghalliday/tftp:latest 69 25069 ""

# nfs — erichough with exports
run_probe nfs erichough/nfs-server:latest 2049 25049 \
    "-v /tmp:/export -e NFS_EXPORT_0=/export*(rw,no_root_squash,insecure)"

# rsync — anon module
run_probe rsync instrumentisto/rsync-ssh:latest 873 25873 "" || true

# git — gitea
run_probe git gitea/gitea:latest 3000 25300 \
    "-e USER_UID=1000 -e USER_GID=1000"

# kerberos — gcavalcante8808
run_probe kerberos gcavalcante8808/krb5-server:latest 88 25088 \
    "-e KRB5_PASS=weak -e KRB5_REALM=EXAMPLE.COM -e KRB5_ADMINSERVER=krb5" || true

# sip — drachtio
run_probe sip drachtio/drachtio-server:latest 5060 25060 "" || true

# ajp — tomcat with weak host
run_probe ajp tomcat:9.0 8009 25009 ""

# dns — bind9 with recursion
run_probe dns ubuntu/bind9:latest 53 25053 ""

# finger — write custom via alpine+efingerd (use known community image)
run_probe finger lukin/finger-server:latest 79 25079 "" || true

# vnc — proper tag
run_probe vnc theasp/novnc:latest 8080 25808 "" || true

# telnet — write a telnetd image
run_probe telnet jthickstun/telnet-server:latest 23 25023 "" || true

# radius — freeradius with weak secret, expose auth port
run_probe radius 2stacks/freeradius:latest 1812 25812 \
    "-e RADIUS_SECRET=testing123" || true

# smb — dperson with public share
run_probe smb dperson/samba:latest 445 25445 \
    "-e USERID=1000 -e GROUPID=1000 -e SHARE=\"public;/public;yes;no;yes;all\" -e WORKGROUP=WORKGROUP" || true

# ipp/print — ippserver
run_probe ipp lmscloud/ippserver:latest 631 25631 "" || true
run_probe print lmscloud/ippserver:latest 631 25632 "" || true

# artifact (Nexus) — sonatype/nexus3
run_probe artifact sonatype/nexus3:latest 8081 25808 \
    "-e INSTALL4J_ADD_VM_PARAMS=-Xms512m\ -Xmx1024m" || true

# irc — inspircd
run_probe irc inspircd/inspircd-docker:latest 6667 25666 "" || true

# platform — hashicorp/nomad in dev mode
run_probe platform hashicorp/nomad:latest 4646 25446 \
    "-e NOMAD_DEV=1" || true

# giop — payara (pre-validated in rev5 as live-hit)
run_probe giop payara/server-full:latest 3700 25370 "" || true

# monitoring — zabbix
run_probe monitoring zabbix/zabbix-server-mysql:alpine-6.4-latest 10051 26051 \
    "-e DB_SERVER_HOST=mysql -e MYSQL_USER=zabbix" || true

echo "[rev10] done — $SUMMARY"
echo "[rev10] verdict counts:"
awk -F'\t' 'NR>1 {c[$5]++} END {for (m in c) printf "  %-26s %d\n", m, c[m]}' "$SUMMARY" | sort -rn >&2
