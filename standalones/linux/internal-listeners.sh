#!/usr/bin/env bash
# internal-listeners.sh — enumerate TCP/UDP/UDS listeners bound to loopback
# or a non-public interface, with the owning process where readable. Catches
# the class the writable-files + suid-gtfobins + creds-hunt lanes miss: a
# privileged service whose network surface is only reachable from the box,
# i.e. a local-side-channel privesc primitive (postgres trust auth, redis on
# 6379, mongo, docker.sock, cri-containerd.sock, an internal admin web app
# on 127.0.0.1:8080, ...).
#
# Read-only. No writes, no probes. HONEST-SKIP + rc 0 when ss, netstat and
# /proc/net are all unavailable.
set -u

C_RST=$'\033[0m'
C_HIT=$'\033[1;32m'
C_WARN=$'\033[1;33m'
C_HDR=$'\033[1;36m'
[ -t 1 ] || { C_RST=""; C_HIT=""; C_WARN=""; C_HDR=""; }

# Services whose local-only exposure is almost always a privesc or
# lateral-movement primitive: a writable UDS that bypasses the usual
# auth boundary, a DB that defaults to trust auth, an orchestration
# socket (docker, containerd, kubelet).
HIGH_VALUE_PORTS='^(5432|5433|3306|6379|27017|27018|9200|9300|11211|2375|2376|4243|10250|10255|10256|8500|8300|8080|8088|8008|5601|9090|9100|15672|5672|4369|9091|10000|16379|26379)$'
HIGH_VALUE_UDS='docker\.sock|cri-containerd\.sock|containerd\.sock|crio\.sock|libvirt-sock|kube.*sock|postgresql/\.s\.PGSQL|redis.*sock|mysql.*sock|mongodb.*sock|dbus-system|snapd\.socket'

printf "%s== Internal listeners (loopback + non-public) ==%s\n" "$C_HDR" "$C_RST"

# Classify an address as internal (loopback or RFC1918-wildcard-plus-firewall-
# unknown). We cannot see iptables as an unprivileged user, so "0.0.0.0" is
# reported as "wildcard, reachability depends on firewall" — not silently
# dropped. A pure-loopback bind is the strongest internal signal.
classify_addr() {
    local a="$1"
    case "$a" in
        127.*|'[::1]'|'::1')              echo "LOOPBACK" ;;
        169.254.*)                         echo "LINK-LOCAL" ;;
        10.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*|192.168.*)
                                           echo "RFC1918" ;;
        0.0.0.0|'[::]'|'::'|'*')          echo "WILDCARD" ;;
        *)                                 echo "OTHER" ;;
    esac
}

split_addr_port() {
    # "127.0.0.1:5432" -> ADDR="127.0.0.1" PORT="5432"
    # "[::1]:5432"     -> ADDR="[::1]"     PORT="5432"
    local s="$1"
    PORT="${s##*:}"
    ADDR="${s%:*}"
}

emit_tcp_line() {
    # args: proto local state pid prog
    local proto="$1" local_ep="$2" state="$3" pid="$4" prog="$5"
    local addr port klass tag
    split_addr_port "$local_ep"
    addr="$ADDR"; port="$PORT"
    klass=$(classify_addr "$addr")
    # Only emit internal-reachable rows. WILDCARD is noted (firewall-dependent)
    # but not suppressed, since on a firewall-less lab host it is an external
    # surface too; we tag it so the operator reads it correctly.
    case "$klass" in
        LOOPBACK|LINK-LOCAL) tag="[internal-only]";;
        RFC1918)             tag="[rfc1918 — internal LAN]";;
        WILDCARD)            tag="[wildcard — firewall-dependent]";;
        OTHER|*)             return 0 ;;
    esac
    local color="$C_WARN"
    if echo "$port" | grep -Eq "$HIGH_VALUE_PORTS"; then
        color="$C_HIT"
        tag="$tag [high-value]"
    fi
    printf "  %s%-4s %-28s %-12s %s%s  pid=%s prog=%s\n" \
        "$color" "$proto" "$local_ep" "$state" "$tag" "$C_RST" "${pid:--}" "${prog:--}"
}

emit_uds_line() {
    # args: type state inode path
    local typ="$1" state="$2" path="$3" pid="$4" prog="$5"
    [ -z "$path" ] && return 0
    # Only abstract or filesystem-visible UDS matter. Anonymous sockets (empty
    # path) carry no identifying surface and are dropped.
    local color="$C_WARN" tag="[uds]"
    if echo "$path" | grep -Eq "$HIGH_VALUE_UDS"; then
        color="$C_HIT"
        tag="[uds — high-value]"
    fi
    # Permissions (if filesystem path): world-writable is a direct impersonation
    # primitive, so we flag it.
    local perm_tag=""
    if [ -S "$path" ]; then
        if [ -w "$path" ] && stat -c '%A' "$path" 2>/dev/null | grep -q 'w..$'; then
            perm_tag=" [world-writable]"
            color="$C_HIT"
        fi
    fi
    printf "  %s%-4s %-30s %-10s %s%s%s  pid=%s prog=%s\n" \
        "$color" "$typ" "$path" "$state" "$tag" "$perm_tag" "$C_RST" "${pid:--}" "${prog:--}"
}

have_cmd() { command -v "$1" >/dev/null 2>&1; }

parsed=0

if have_cmd ss; then
    printf "\n%s-- via ss --%s\n" "$C_HDR" "$C_RST"
    # -H strips header, -t TCP, -u UDP, -l listening, -n numeric, -p process
    # ss emits one row per endpoint; -p may be empty when the owner is another
    # user and we are not root — that is fine, the endpoint is still reported.
    # Format columns differ between versions; we parse State, Local, Process.
    ss -Hltnp 2>/dev/null | while read -r state recvq sendq local peer prog_col; do
        pid=""; prog=""
        if [ -n "$prog_col" ]; then
            prog=$(echo "$prog_col" | sed -nE 's/.*users:\(\("([^"]+)".*/\1/p')
            pid=$(echo  "$prog_col" | sed -nE 's/.*pid=([0-9]+).*/\1/p')
        fi
        emit_tcp_line "tcp" "$local" "$state" "$pid" "$prog"
    done
    ss -Hlunp 2>/dev/null | while read -r state recvq sendq local peer prog_col; do
        pid=""; prog=""
        if [ -n "$prog_col" ]; then
            prog=$(echo "$prog_col" | sed -nE 's/.*users:\(\("([^"]+)".*/\1/p')
            pid=$(echo  "$prog_col" | sed -nE 's/.*pid=([0-9]+).*/\1/p')
        fi
        emit_tcp_line "udp" "$local" "$state" "$pid" "$prog"
    done
    ss -Hlxnp 2>/dev/null | while read -r netid state recvq sendq local peer prog_col; do
        pid=""; prog=""
        if [ -n "$prog_col" ]; then
            prog=$(echo "$prog_col" | sed -nE 's/.*users:\(\("([^"]+)".*/\1/p')
            pid=$(echo  "$prog_col" | sed -nE 's/.*pid=([0-9]+).*/\1/p')
        fi
        emit_uds_line "uds" "$state" "$local" "$pid" "$prog"
    done
    parsed=1
elif have_cmd netstat; then
    printf "\n%s-- via netstat (ss missing) --%s\n" "$C_HDR" "$C_RST"
    # netstat columns (Linux): Proto Recv-Q Send-Q Local Foreign State PID/Program
    netstat -tlnp 2>/dev/null | awk 'NR>2' | while read -r proto recvq sendq local peer state prog_col; do
        pid=$(echo "$prog_col" | sed -nE 's#^([0-9]+)/.*#\1#p')
        prog=$(echo "$prog_col" | sed -nE 's#^[0-9]+/##p')
        emit_tcp_line "tcp" "$local" "$state" "$pid" "$prog"
    done
    netstat -ulnp 2>/dev/null | awk 'NR>2' | while read -r proto recvq sendq local peer _unused prog_col; do
        pid=$(echo "$prog_col" | sed -nE 's#^([0-9]+)/.*#\1#p')
        prog=$(echo "$prog_col" | sed -nE 's#^[0-9]+/##p')
        emit_tcp_line "udp" "$local" "LISTEN" "$pid" "$prog"
    done
    netstat -xlnp 2>/dev/null | awk 'NR>2' | while read -r proto refcnt flags typ state inode prog_col path; do
        [ -z "$path" ] && continue
        pid=$(echo "$prog_col" | sed -nE 's#^([0-9]+)/.*#\1#p')
        prog=$(echo "$prog_col" | sed -nE 's#^[0-9]+/##p')
        emit_uds_line "uds" "$state" "$path" "$pid" "$prog"
    done
    parsed=1
elif [ -r /proc/net/tcp ]; then
    printf "\n%s-- via /proc/net (ss + netstat missing) --%s\n" "$C_HDR" "$C_RST"
    # /proc/net/tcp local addr is hex "HEXADDR:HEXPORT" little-endian for IPv4.
    # We cannot map inode→pid without /proc traversal under our uid, so the pid
    # column stays "-". The listener surface itself is what matters for the
    # local-service miss.
    awk '$4 == "0A"' /proc/net/tcp 2>/dev/null | while read -r _ local _rest; do
        hexa="${local%:*}"; hexp="${local#*:}"
        oct1=$((16#${hexa:6:2})); oct2=$((16#${hexa:4:2}))
        oct3=$((16#${hexa:2:2})); oct4=$((16#${hexa:0:2}))
        port=$((16#$hexp))
        emit_tcp_line "tcp" "$oct1.$oct2.$oct3.$oct4:$port" "LISTEN" "" ""
    done
    awk '$4 == "07"' /proc/net/udp 2>/dev/null | while read -r _ local _rest; do
        hexa="${local%:*}"; hexp="${local#*:}"
        oct1=$((16#${hexa:6:2})); oct2=$((16#${hexa:4:2}))
        oct3=$((16#${hexa:2:2})); oct4=$((16#${hexa:0:2}))
        port=$((16#$hexp))
        emit_tcp_line "udp" "$oct1.$oct2.$oct3.$oct4:$port" "LISTEN" "" ""
    done
    # /proc/net/unix columns: Num RefCount Protocol Flags Type St Inode Path
    awk 'NR>1 && $6=="01" && NF>=8 {print $7, $8}' /proc/net/unix 2>/dev/null | while read -r _inode path; do
        emit_uds_line "uds" "LISTEN" "$path" "" ""
    done
    parsed=1
fi

if [ "$parsed" -eq 0 ]; then
    echo "[HONEST-SKIP] no listener-enumeration tool available (ss, netstat, /proc/net/tcp all missing)"
    exit 0
fi

printf "\n%s== Legend ==%s\n" "$C_HDR" "$C_RST"
printf "  [high-value]   known privilege-adjacent service port or UDS name\n"
printf "  [internal-only]  loopback / link-local — only reachable from this host\n"
printf "  [rfc1918 …]      private LAN — reachable from peers on the segment\n"
printf "  [wildcard …]     0.0.0.0/:: — reachability depends on firewall (unknowable as non-root)\n"
printf "  [world-writable] UDS mode permits group/other write — impersonation primitive\n"
