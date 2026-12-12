#!/usr/bin/env bash
# enum-slp.sh — SLP (Service Location Protocol) UDP 427 discovery.
#
# AGGRESSIVE PROBE — requires explicit opt-in:
#   ENUM_RUN_SLP=1   enable this dispatcher (or use auto-enum.sh --slp)
#
# WARNING: SLP is CVE-2023-29552 amplification surface. Do NOT fire against
# internet-facing hosts or arbitrary addresses — you risk becoming a DDoS
# reflection source toward spoofed victims.
#
# Uses nmap NSE scripts (slp-discovery, slp-info) — slptool does not reliably
# take direct host:port arguments across distros.
#
# Required dep: nmap (with NSE scripts slp-discovery and slp-info)
#
# §9 invariants: enumeration-only; no writes to target.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/_lib.sh"

# ---- env-gate (exit 0 = documented default, not a failure) -------------------
if [ "${ENUM_RUN_SLP:-0}" != "1" ]; then
    err "enum-slp.sh refuses to run — set ENUM_RUN_SLP=1 (or use auto-enum.sh --slp) to enable aggressive UDP probes"
    exit 0
fi

parse_common_args "$@" || exit 1

log "slp: $(wc -l < "$TARGETS") targets -> $OUT"

HAVE_PY=0
HAVE_NMAP=0
have python3 && HAVE_PY=1
have nmap && HAVE_NMAP=1

if [ "$HAVE_NMAP" = "0" ] && [ "$HAVE_PY" = "0" ]; then
    err "neither nmap nor python3 found — install one to run slp dispatcher"
    exit 1
fi

# Detect if we have root for reliable UDP scans
IS_ROOT=0
[ "$(id -u)" = "0" ] && IS_ROOT=1

while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    mkdir -p "$OUT/$ip"

    log "slp: probing $ip:$port"

    slp_out="$OUT/$ip/slp_nmap_${port}.txt"
    slp_py_out="$OUT/$ip/slp_py_${port}.txt"

    # ---- Python stdlib SLP probe ------------------------------------------
    # nmap -sU requires root; when we are non-root, nmap bails before
    # sending any UDP packets. A plain stdlib UDP socket with an SLP
    # Service-Request PDU does not need root, speaks the SLP wire format,
    # and can be parsed for Service-Reply payloads. (RFC 2608 §8.1.)
    if [ "$HAVE_PY" = "1" ]; then
        timeout 10 python3 - "$ip" "$port" > "$slp_py_out" 2>/dev/null <<'PY' || true
import socket, sys, struct
ip, port = sys.argv[1], int(sys.argv[2])
# SLPv2 Service-Request PDU for service type "service:service-agent"
# (asks the host for every service type it registers).
# header: ver=2 fn=1 (SrvRqst) len=... xid=0x1234 lang="en"
svc_type = b"service:service-agent"
scope    = b"DEFAULT"
# SrvRqst body: <PR-list> <svc-type> <scope-list> <predicate> <SLP-SPI>
body = struct.pack("!H", 0) + b""                               # 0-length PRList
body += struct.pack("!H", len(svc_type)) + svc_type             # svc-type
body += struct.pack("!H", len(scope))    + scope                # scope-list
body += struct.pack("!H", 0) + b""                              # 0-length predicate
body += struct.pack("!H", 0) + b""                              # 0-length SLP-SPI
hdr_len  = 16 + 2 + 2 + 0                                       # includes lang
total    = hdr_len + len(body)
header = bytes([2, 1])                                          # ver, fn
header += struct.pack("!I", total)[1:]                          # 3-byte length
header += bytes([0, 0])                                         # flags, extoff[0]
header += bytes([0, 0, 0])                                      # extoff[1..3]
header += struct.pack("!H", 0x1234)                             # xid
header += struct.pack("!H", 2) + b"en"                          # lang-tag
pkt = header + body
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3.0)
try:
    s.sendto(pkt, (ip, port))
    try:
        d, _ = s.recvfrom(8192)
        # ver=2, fn=2 is SrvRply. Parse the error code at offset 14:
        if len(d) >= 18 and d[0] == 2 and d[1] == 2:
            err_code = struct.unpack("!H", d[14:16])[0]
            print(f"SLP-REPLY: ip={ip} port={port} xid=0x{int.from_bytes(d[10:12],'big'):04x} err={err_code} bytes={len(d)}")
    except socket.timeout:
        pass
except Exception as e:
    print(f"ERR {e}")
finally:
    s.close()
PY
        if grep -q "SLP-REPLY:" "$slp_py_out" 2>/dev/null; then
            hit "SLP open service registry (stdlib SrvRqst reached): $ip:$port"
        fi
    fi

    # ---- nmap NSE fallback (needs root for reliable results) --------------
    if [ "$HAVE_NMAP" = "1" ]; then
        # Non-root nmap UDP scans require privileged raw sockets; nmap will
        # bail out. We still try, because when root IS present this is the
        # most informative path.
        if [ "$IS_ROOT" = "0" ]; then
            miss "nmap -sU requires root for reliable UDP probes — relying on stdlib SrvRqst for $ip:$port"
            nmap_root_flag="--unprivileged"
        else
            nmap_root_flag=""
        fi

        # shellcheck disable=SC2046,SC2086  # optional nmap flags are intentionally split.
        timeout 30 nmap -sU -p "$port" \
            $nmap_root_flag \
            "${THROTTLE_NMAP_ARGS[@]}" \
            --script slp-discovery,slp-info \
            --script-timeout 15s \
            -oN "$slp_out" \
            "$ip" >/dev/null 2>&1 || true

        # Parse nmap NSE output for SLP results
        if grep -qE "^\|[_ ]+(slp-discovery|slp-info):" "$slp_out" 2>/dev/null; then
            hit "SLP open service registry: $ip:$port"

            # Count service types listed
            svc_count=$(grep -c "Service Type:" "$slp_out" 2>/dev/null || echo "0")
            svc_count="${svc_count:-0}"
            if [ "$svc_count" -ge 5 ]; then
                hit "SLP service-type list exposed (HIGH-VALUE): $ip:$port — $svc_count service types"
            fi
        fi

        # Amplification check: look for large response vs tiny request.
        # nmap reports response size in the NSE output when the script returns data.
        # If the script output block exists and has more than ~20 lines of service
        # data, treat it as an amplification indicator (rough proxy).
        if grep -qE "^\|[_ ]+(slp-discovery|slp-info):" "$slp_out" 2>/dev/null; then
            resp_lines=$(grep -cE "^\|" "$slp_out" 2>/dev/null || echo "0")
            resp_lines="${resp_lines:-0}"
            if [ "$resp_lines" -ge 20 ]; then
                hit "SLP AMPLIFICATION VECTOR (CVE-2023-29552): $ip:$port"
            fi
        fi
    fi

    throttle_sleep
done < "$TARGETS"

# ---- hints -------------------------------------------------------------------
cat >> "$OUT/_hints.txt" 2>/dev/null <<'EOF'

SLP / CVE-2023-29552 follow-ups:
  * Do NOT fire SLP probes indiscriminately against internet-facing hosts —
    the SLP amplification factor (up to 2200x) means you become a DDoS
    reflection source toward spoofed victim IPs.
  * Exposed SLP registries leak internal service topology (printers, storage,
    ESXi hosts, VMware vCenter). Review slp_nmap_*.txt for service types.
  * CVE-2023-29552 (SLP amplification): patch by disabling SLP on internet-
    facing interfaces or filtering UDP 427 at the perimeter.
EOF

log "slp dispatcher done."
