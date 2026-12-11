#!/usr/bin/env bash
# enum-jsonrpc.sh — JSON-RPC-over-HTTP / over-TCP enumeration + smart fuzzing.
#
# READ-ONLY by default:
#   1. For known chain TCP ports (Bitcoin, Ethereum, Solana, Polkadot),
#      POST a chain-specific identity probe to fingerprint the client.
#   2. For every HTTP endpoint path, POST the OpenRPC canonical
#      `rpc.discover`; parse the returned OpenRPC document (methods,
#      params, examples). Fall back to `system.listMethods` for servers
#      that do not implement OpenRPC.
#   3. Classify every method via the shared `rpc_classify` helper into
#      SAFE / UNSAFE / CRITICAL / UNKNOWN; surface CRITICAL methods
#      as findings, including specific Ethereum red flags.
#
# OPT-IN INVOCATION (project §9 invariant #1 — never writes by default):
#   When `ARANUM_RPC_INVOKE_SAFE=1`, every SAFE method is invoked with:
#     - the first example's params if the OpenRPC schema carries one;
#     - an empty params array if the method declares none;
#     - otherwise skipped (we never synthesize parameter values).
#   CRITICAL / UNSAFE / UNKNOWN are NEVER invoked, flag or no flag.
#
# Env knobs:
#   ARANUM_RPC_INVOKE_SAFE=1   — enable SAFE-method invocation (default: off)
#   ARANUM_RPC_FUZZ_LIMIT=N    — max SAFE invocations per endpoint (default: 25)
#   ARANUM_RPC_FUZZ_TIMEOUT=S  — per-invocation seconds (default: 6)
#
# Dedicated TCP ports: 8332/8333 (Bitcoin), 8545/8546 (Ethereum),
# 8899 (Solana), 9933 (Polkadot). HTTP paths: /rpc, /jsonrpc, /json-rpc,
# /api/jsonrpc, /api/v1/rpc, /.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/_lib.sh"
. "$SCRIPT_DIR/_rpc_classify.sh"
parse_common_args "$@" || exit 1
log "jsonrpc: $(wc -l < "$TARGETS") targets -> $OUT"

_JSONRPC_FUZZ_LIMIT="${ARANUM_RPC_FUZZ_LIMIT:-25}"
_JSONRPC_FUZZ_TIMEOUT="${ARANUM_RPC_FUZZ_TIMEOUT:-6}"

_JSONRPC_HTTP_PATHS=(
    "/rpc"
    "/jsonrpc"
    "/json-rpc"
    "/api/jsonrpc"
    "/api/v1/rpc"
    "/"
)

_jsonrpc_discover='{"jsonrpc":"2.0","method":"rpc.discover","id":1}'
_jsonrpc_listmethods='{"jsonrpc":"2.0","method":"system.listMethods","id":1,"params":[]}'
_jsonrpc_eth_version='{"jsonrpc":"2.0","method":"web3_clientVersion","id":1}'
_jsonrpc_btc_netinfo='{"jsonrpc":"1.0","method":"getnetworkinfo","id":1}'
_jsonrpc_sol_version='{"jsonrpc":"2.0","method":"getVersion","id":1}'

_jsonrpc_scheme_for_port() {
    case "$1" in
        443|4443|8443|9443|10443|8546) echo "https" ;;
        *) echo "http" ;;
    esac
}

_jsonrpc_is_chain_tcp_port() {
    case "$1" in 8332|8333|8545|8546|8899|9933|30303) return 0 ;; *) return 1 ;; esac
}

_jsonrpc_identity_for_port() {
    case "$1" in
        8332|8333) printf '%s' "$_jsonrpc_btc_netinfo" ;;
        8545|8546) printf '%s' "$_jsonrpc_eth_version" ;;
        8899)      printf '%s' "$_jsonrpc_sol_version" ;;
        *)         printf '%s' "$_jsonrpc_eth_version" ;;
    esac
}

_jsonrpc_post_http() {
    # $1=url  $2=payload
    local url="$1" payload="$2"
    timeout "$((_JSONRPC_FUZZ_TIMEOUT + 2))" curl -sSk -m "$_JSONRPC_FUZZ_TIMEOUT" \
        -X POST \
        -H 'Content-Type: application/json' \
        -H 'User-Agent: aranum-jsonrpc-probe/1.0' \
        --data-binary "$payload" \
        "$url" 2>/dev/null
}

# Build an OpenRPC-style invocation payload with ($1=method, $2=params-json).
# `params` must be a JSON array or object literal (already-serialized).
_jsonrpc_call_body() {
    local name="$1" params="${2:-[]}"
    printf '{"jsonrpc":"2.0","id":99,"method":%s,"params":%s}' \
        "$(printf '%s' "$name" | python3 -I -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
        "$params"
}

# ---------------------------------------------------------------------
# Parser helpers — python stdlib. Scripts are passed via `-c` so stdin
# stays free to carry the JSON body (the `python3 -I - <<PY` idiom
# collides with stdin piping).
# ---------------------------------------------------------------------

# From an rpc.discover (OpenRPC) OR system.listMethods response body,
# emit one record per method, TAB-separated:
#   name\tparam_count\thas_example\texample_params_json\tsummary
# If the body is a system.listMethods array, param_count is empty.
# If OpenRPC and the method has no params, param_count=0.
_JSONRPC_PY_METHODS='
import sys, json
def one_line(s): return " ".join((s or "").split())[:200]
raw = sys.stdin.read()
try:
    doc = json.loads(raw)
except Exception:
    sys.exit(0)
# JSON-RPC envelope: {"jsonrpc": ..., "id": ..., "result": ...} or {"error": ...}.
if not isinstance(doc, dict):
    sys.exit(0)
if "result" not in doc:
    sys.exit(0)
res = doc["result"]
# OpenRPC: result is a dict with "methods": [...]
if isinstance(res, dict) and isinstance(res.get("methods"), list):
    for m in res["methods"]:
        if not isinstance(m, dict): continue
        name = m.get("name","")
        if not name: continue
        params = m.get("params", []) or []
        pc = len(params) if isinstance(params, list) else 0
        examples = m.get("examples", []) or []
        has_ex = 0
        ex_params = []
        if isinstance(examples, list):
            for ex in examples:
                if not isinstance(ex, dict): continue
                ex_pars = ex.get("params", [])
                if isinstance(ex_pars, list):
                    # Each entry is {"name":.., "value":..}; collect values.
                    vals = []
                    for p in ex_pars:
                        if isinstance(p, dict) and "value" in p:
                            vals.append(p["value"])
                    has_ex = 1
                    ex_params = vals
                    break
        ex_json = json.dumps(ex_params)
        summary = one_line(m.get("summary") or m.get("description") or "")
        print("\t".join([name, str(pc), str(has_ex), ex_json, summary]))
# system.listMethods: result is a flat array of strings.
elif isinstance(res, list):
    for n in res:
        if isinstance(n, str) and n:
            print("\t".join([n, "", "0", "[]", ""]))
'

# Check whether a JSON-RPC response represents a successful result
# (i.e. no "error" key and "result" present). STDIN: JSON. Exit 0 = ok.
_JSONRPC_PY_RESULT_OK='
import sys, json
try:
    doc = json.loads(sys.stdin.read())
except Exception:
    sys.exit(1)
if not isinstance(doc, dict):
    sys.exit(1)
if "error" in doc:
    sys.exit(1)
if "result" not in doc:
    sys.exit(1)
sys.exit(0)
'

_jsonrpc_parse_methods() {
    python3 -I -c "$_JSONRPC_PY_METHODS"
}

_jsonrpc_result_ok() {
    python3 -I -c "$_JSONRPC_PY_RESULT_OK"
}

while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    [ -z "${ip:-}" ] && continue
    [ -z "${port:-}" ] && port=80
    mkdir -p "$OUT/$ip"

    case "$ip" in *:*) host="[$ip]";; *) host="$ip";; esac

    found_any=0

    # ------------------------------------------------------------------
    # Branch 1: known chain TCP ports — issue identity + discover probes.
    # ------------------------------------------------------------------
    if _jsonrpc_is_chain_tcp_port "$port"; then
        scheme="$(_jsonrpc_scheme_for_port "$port")"
        url="${scheme}://${host}:${port}/"

        identity_payload="$(_jsonrpc_identity_for_port "$port")"
        id_body="$(_jsonrpc_post_http "$url" "$identity_payload")"

        if printf '%s' "$id_body" | grep -qE '"jsonrpc"|"result"|"error"'; then
            out="$OUT/$ip/jsonrpc_${port}_identity.json"
            printf '%s' "$id_body" > "$out"
            found_any=1

            client="$(printf '%s' "$id_body" \
                | grep -oE '"(result|subversion|user_agent|solana-core|version)" *: *"[^"]+"' \
                | head -1 | sed 's/.*: *//; s/^"//; s/"$//' )"
            if [ -n "${client:-}" ]; then
                hit "jsonrpc at $ip:$port answered chain-identity probe — client=${client}"
            else
                hit "jsonrpc at $ip:$port answered chain-identity probe — JSON-RPC alive"
            fi
        fi
    fi

    # ------------------------------------------------------------------
    # Branch 2: HTTP path enumeration — rpc.discover + system.listMethods
    # fallback, classified + opt-in SAFE invocation.
    # ------------------------------------------------------------------
    scheme="$(_jsonrpc_scheme_for_port "$port")"
    for path in "${_JSONRPC_HTTP_PATHS[@]}"; do
        slug="$(printf '%s' "$path" | tr '/.' '__' | sed 's/^_//')"
        [ -z "${slug:-}" ] && slug="root"
        base_prefix="$OUT/$ip/jsonrpc_${port}_${slug}"
        url="${scheme}://${host}:${port}${path}"

        # Prefer OpenRPC; fall back to system.listMethods.
        body="$(_jsonrpc_post_http "$url" "$_jsonrpc_discover")"
        source_kind="openrpc"
        if ! printf '%s' "$body" | grep -q '"methods"'; then
            body2="$(_jsonrpc_post_http "$url" "$_jsonrpc_listmethods")"
            if printf '%s' "$body2" | grep -qE '"result" *: *\['; then
                body="$body2"
                source_kind="listmethods"
            fi
        fi

        # Must be a JSON-RPC envelope with a result to be worth parsing.
        if ! printf '%s' "$body" | grep -qE '"result"|"methods"'; then
            continue
        fi

        printf '%s' "$body" > "${base_prefix}.json"
        found_any=1

        methods_tsv="${base_prefix}_methods.tsv"
        printf '%s' "$body" | _jsonrpc_parse_methods > "$methods_tsv"
        n_methods="$(wc -l < "$methods_tsv" | tr -d ' ')"
        if [ "$n_methods" = "0" ]; then
            continue
        fi

        hit "jsonrpc at $ip:$port$path answered introspection (${source_kind}): $n_methods method(s) returned"

        classified="${base_prefix}_methods-classified.tsv"
        printf 'method\tclass\tparams\tsummary\n' > "$classified"

        safe_count=0; unsafe_count=0; critical_count=0; unknown_count=0
        invoked_count=0; invoked_ok=0
        fuzz_dir=""
        if rpc_invoke_safe_enabled; then
            fuzz_dir="${base_prefix}_fuzz"
            mkdir -p "$fuzz_dir"
        fi

        while IFS=$'\t' read -r m pcount has_ex ex_json summary; do
            [ -z "$m" ] && continue
            klass="$(rpc_classify "$m")"
            case "$klass" in
                SAFE)     safe_count=$((safe_count+1)) ;;
                UNSAFE)   unsafe_count=$((unsafe_count+1)) ;;
                CRITICAL) critical_count=$((critical_count+1)) ;;
                UNKNOWN)  unknown_count=$((unknown_count+1)) ;;
            esac
            printf '%s\t%s\t%s\t%s\n' "$m" "$klass" "${pcount:-?}" "${summary:-}" >> "$classified"

            case "$klass" in
                CRITICAL)
                    case "$m" in
                        admin_nodeInfo|admin_peers)
                            crit "jsonrpc at $ip:$port$path exposes $m — Ethereum admin surface (misconfigured RPC)" ;;
                        personal_*)
                            crit "jsonrpc at $ip:$port$path exposes $m — Ethereum unlocked-account surface" ;;
                        miner_*)
                            crit "jsonrpc at $ip:$port$path exposes $m — Ethereum control-plane RPC on a live node" ;;
                        eth_sendTransaction|eth_sendRawTransaction|eth_sign*)
                            crit "jsonrpc at $ip:$port$path exposes $m — chain state-change surface" ;;
                        debug_*|trace_*|txpool_*)
                            crit "jsonrpc at $ip:$port$path exposes $m — chain introspection/admin surface" ;;
                        *)
                            crit "jsonrpc at $ip:$port$path exposes $m — CRITICAL per rpc_classify (admin/exec/credential surface)" ;;
                    esac
                    ;;
            esac

            # Opt-in SAFE invocation.
            if [ -n "$fuzz_dir" ] && [ "$klass" = "SAFE" ] && \
               [ "$invoked_count" -lt "$_JSONRPC_FUZZ_LIMIT" ]; then
                _invoke_params=""
                if [ "$has_ex" = "1" ] && [ -n "$ex_json" ]; then
                    _invoke_params="$ex_json"
                elif [ "${pcount:-}" = "0" ] || [ -z "${pcount:-}" ]; then
                    # OpenRPC says zero params, OR source is listMethods
                    # (no schema at all) — zero-arg is the safest attempt.
                    _invoke_params="[]"
                fi
                if [ -n "$_invoke_params" ]; then
                    invoked_count=$((invoked_count+1))
                    safe_fname="$(printf '%s' "$m" | tr -c 'A-Za-z0-9._-' '_')"
                    call_body="$(_jsonrpc_call_body "$m" "$_invoke_params")"
                    resp="$(_jsonrpc_post_http "$url" "$call_body")"
                    printf '%s' "$resp" > "$fuzz_dir/${safe_fname}.json"
                    if printf '%s' "$resp" | _jsonrpc_result_ok; then
                        invoked_ok=$((invoked_ok+1))
                    fi
                fi
            fi
        done < "$methods_tsv"

        hit "jsonrpc at $ip:$port$path classified: SAFE=$safe_count UNSAFE=$unsafe_count CRITICAL=$critical_count UNKNOWN=$unknown_count"
        if [ -n "$fuzz_dir" ]; then
            hit "jsonrpc at $ip:$port$path smart-fuzz invoked $invoked_count SAFE method(s), $invoked_ok returned a result — see ${fuzz_dir#"$OUT/"}/"
        fi

        break   # first hit per target
    done

    if [ "$found_any" = "0" ]; then
        : > "$OUT/$ip/jsonrpc_${port}_no_match.txt"
    fi

    throttle_sleep
done < "$TARGETS"

cat >> "$OUT/_hints.txt" 2>/dev/null <<'EOF'

jsonrpc follow-ups:
  * Ethereum (8545/8546): if admin_* or personal_* appear in the method
    list, the node is misconfigured — these should NEVER be exposed on
    a public-reachable RPC. `admin_nodeInfo` reveals enode URL,
    `personal_listAccounts` lists managed wallet addresses,
    `miner_start` lets anyone kick a local miner.
  * Bitcoin Core (8332): `getnetworkinfo` returns subversion + protocol
    version; unauthenticated RPC on a mainnet node is rare — if it
    answers, the rpcauth line was forgotten.
  * Solana (8899): `getVersion` + `getIdentity` are the identity
    probes; a validator leaking cluster/version info is low-risk but
    fingerprintable.
  * The classified table (*methods-classified.tsv) lists every method's
    SAFE/UNSAFE/CRITICAL class, its param count, and its summary.
    UNKNOWN methods did not match the classifier's read/write pattern
    set — inspect the summary before invoking.
  * ARANUM_RPC_INVOKE_SAFE=1 re-runs this dispatcher with SAFE methods
    invoked (using an OpenRPC example when one exists, else zero-arg)
    and responses captured in jsonrpc_<port>_<path>_fuzz/. CRITICAL
    and UNSAFE are never invoked, flag or no flag — invocation of
    those stays operator-driven per §9 invariant #1.
  * Non-chain JSON-RPC (Django-RPC, python-jsonrpcserver, Rust
    `jsonrpsee`): system.methodHelp / rpc.describe are the follow-up
    introspection calls — the OpenRPC spec at the `rpc.discover` URL
    documents every exposed method including its parameter schema.
  * Record the method list in the writeup; it's a cheap, high-value
    primitive for later authenticated-replay testing.
EOF

log "jsonrpc dispatcher done."
