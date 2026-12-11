#!/usr/bin/env bash
# enum-xmlrpc.sh — XML-RPC-over-HTTP method enumeration.
# READ-ONLY: POSTs the XML-RPC introspection call `system.listMethods`
# to a known set of endpoints on each target; a `<methodResponse>`
# reply confirms the endpoint speaks XML-RPC and lists every exposed
# method. Useful for WordPress xmlrpc.php (pingback/user-enumeration),
# Supervisor XML-RPC admin, and legacy internal APIs.
#
# Dedicated ports covered: 602 (XML-RPC over BEEP, nmap label), 8834
# (Nessus XML-RPC). On the HTTP/HTTPS ports owned by the http/https
# SERVICE_MAP keys, the http dispatcher already handles base web
# enumeration — xmlrpc runs IN ADDITION to it only when auto-enum
# dispatches the xmlrpc category explicitly (service label was
# `xmlrpc` or the port set matched).
#
# Findings surfaced:
#   - endpoint path(s) that answered
#   - full method list from system.listMethods
#   - well-known dangerous methods (pingback.ping, wp.getUsersBlogs,
#     supervisor.readProcessStderrLog, etc.)
#
# Enumeration-only per §9 — no methodCall invokes anything beyond
# `system.listMethods`; the hints file points at follow-ups.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; . "$SCRIPT_DIR/_lib.sh"
parse_common_args "$@" || exit 1
log "xmlrpc: $(wc -l < "$TARGETS") targets -> $OUT"

# Endpoint paths to try in order. WordPress's xmlrpc.php is the most
# common legitimate XML-RPC endpoint on the public Web; /RPC2 is the
# Unix cron-approved convention; /xmlrpc is the Apache XML-RPC default.
_XMLRPC_PATHS=(
    "/xmlrpc.php"
    "/xmlrpc"
    "/RPC2"
    "/api/xmlrpc"
    "/openserver/xml-rpc.cgi"
    "/"
)

_xmlrpc_payload='<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params/></methodCall>'

# TLS detection: 443, 4443, 8443, 9443, 10443, and the explicitly
# labeled -ssl ports fall to https. Anything else gets plain http.
_xmlrpc_scheme_for_port() {
    case "$1" in
        443|4443|8443|9443|10443) echo "https" ;;
        *) echo "http" ;;
    esac
}

while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    [ -z "${ip:-}" ] && continue
    [ -z "${port:-}" ] && port=80
    mkdir -p "$OUT/$ip"
    scheme="$(_xmlrpc_scheme_for_port "$port")"

    # IPv6 target host needs brackets.
    case "$ip" in *:*) host="[$ip]";; *) host="$ip";; esac

    found_any=0
    for path in "${_XMLRPC_PATHS[@]}"; do
        # Sanitize the path for the filename.
        slug="$(printf '%s' "$path" | tr '/.' '__' | sed 's/^_//')"
        [ -z "${slug:-}" ] && slug="root"
        out="$OUT/$ip/xmlrpc_${port}_${slug}.xml"

        # curl defaults are fine; -s silent, -S error on fail, -k skip
        # TLS verify (engagement targets routinely self-sign). -m 8 is
        # the per-request wall clock.
        body="$(printf '%s' "$_xmlrpc_payload" | \
                timeout 10 curl -sSk -m 8 \
                    -X POST \
                    -H 'Content-Type: text/xml; charset=UTF-8' \
                    -H 'User-Agent: aranum-xmlrpc-probe/1.0' \
                    --data-binary @- \
                    "${scheme}://${host}:${port}${path}" 2>/dev/null)" || body=""

        # A real XML-RPC server replies with <methodResponse>. WordPress
        # also prepends an <?xml ...?> prolog. If we got that, keep the
        # response and extract the method list.
        if printf '%s' "$body" | grep -q '<methodResponse>'; then
            printf '%s' "$body" > "$out"
            found_any=1

            # Extract <value><string>…</string></value> entries — this
            # is the shape of system.listMethods' return array.
            methods="$(printf '%s' "$body" \
                | grep -oE '<string>[^<]*</string>' \
                | sed 's,<string>,,; s,</string>,,' \
                | sort -u)"
            n_methods="$(printf '%s' "$methods" | grep -cve '^$' || true)"

            hit "xmlrpc at $ip:$port$path answered system.listMethods: $n_methods method(s) returned — XML-RPC endpoint"

            # Call out the dangerous well-known methods by name.
            case "$methods" in
                *pingback.ping*)
                    hit "xmlrpc at $ip:$port$path exposes pingback.ping — WordPress SSRF primitive (CVE-2013-0235 class)"
                    ;;
            esac
            case "$methods" in
                *wp.getUsersBlogs*)
                    hit "xmlrpc at $ip:$port$path exposes wp.getUsersBlogs — WordPress username-enum + credential-brute oracle"
                    ;;
            esac
            case "$methods" in
                *supervisor.readProcessStderrLog*)
                    hit "xmlrpc at $ip:$port$path exposes supervisor.* methods — Supervisor XML-RPC admin surface"
                    ;;
            esac
            break   # first hit is enough; log the methods list and move on
        fi
    done

    if [ "$found_any" = "0" ]; then
        # No endpoint answered — record that we checked so the operator
        # knows the dispatcher ran and can rule it out.
        : > "$OUT/$ip/xmlrpc_${port}_no_match.txt"
    fi

    throttle_sleep
done < "$TARGETS"

cat >> "$OUT/_hints.txt" 2>/dev/null <<'EOF'

xmlrpc follow-ups:
  * WordPress /xmlrpc.php + pingback.ping — issue pingback to a
    controlled host to prove SSRF (RECON only; do NOT fire
    pingbacks at internal infra without authorization).
  * wp.getUsersBlogs with a candidate username/password is the
    canonical WordPress credential-stuffing surface — rate-limited
    per-IP by WAFs but often not at the application level.
  * Supervisor XML-RPC admin — supervisor.startProcess /
    supervisor.readProcessStderrLog can read arbitrary logs and
    start processes under the supervisor user.
  * Any method whose name matches `/\.(system|admin|exec|shell)\./`
    is worth a manual follow-up with system.methodHelp and
    system.methodSignature — XML-RPC leaks argument types that
    tell you exactly how to craft a next call.
  * methods like `system.multicall` let you pipeline calls; attackers
    bypass per-method rate limits with it.
EOF

log "xmlrpc dispatcher done."
