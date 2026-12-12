#!/usr/bin/env bash
# enum-mqtt.sh — MQTT broker enumeration (ports 1883, 8883).
#
# MQTT brokers without authentication allow any client to subscribe to
# ALL topics ("#") including $SYS/# which exposes broker version, connected
# client counts, and operational statistics. Permissive ACLs mean attackers
# can also publish to operational OT/IoT topics.
#
# Probe transport: prefers the stdlib Python helper _mqtt_probe.py (no
# package install required). Falls back to mosquitto_sub when python3 is
# unavailable — the old gate was mosquitto-clients, which the rev5
# sweep host couldn't install (password-protected sudo); this frees the
# dispatcher from that dependency.

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/_lib.sh"
parse_common_args "$@" || exit 1
log "mqtt: $(wc -l < "$TARGETS") targets -> $OUT"

_mqtt_probe_py="$SCRIPT_DIR/_mqtt_probe.py"

if ! have python3 && ! have mosquitto_sub; then
    miss "neither python3 nor mosquitto_sub available — mqtt dispatcher cannot probe"
    exit 0
fi

while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    mkdir -p "$OUT/$ip"

    out_txt="$OUT/$ip/sys_topics_${port}.txt"
    probe_log="$OUT/$ip/mqtt_${port}.probelog"

    # ---------- primary: stdlib Python CONNECT + SUBSCRIBE ----------
    if have python3 && [ -x "$_mqtt_probe_py" ]; then
        tls_flag=""
        [ "$port" = "8883" ] && tls_flag="--tls"
        python3 -I "$_mqtt_probe_py" "$ip" "$port" \
            --timeout 6 --duration 5 --max-msgs 50 \
            --out "$out_txt" $tls_flag \
            2> "$probe_log" || true

        verdict_line=$(head -1 "$probe_log" 2>/dev/null)
        case "$verdict_line" in
            "ok mqtt unauth connack=0"*)
                # Capture succeeded — broker accepted anon CONNECT and we
                # got at least one PUBLISH (possibly zero if $SYS/# is empty,
                # which is still a protocol hit worth flagging).
                hit "MQTT UNAUTH broker: $ip:$port"
                if [ -s "$out_txt" ] && grep -qE '^\$SYS/broker/version\b' "$out_txt" 2>/dev/null; then
                    version_line=$(grep -E '^\$SYS/broker/version\b' "$out_txt" | head -1)
                    hit "MQTT broker version: $ip:$port — $version_line"
                fi
                ;;
            "connack-reject"*)
                # Broker speaks MQTT but rejected the anon CONNECT. That's
                # still a reached-service signal (probed-reached-info in
                # the sweep driver's language). The reject code is a
                # defendable info-disclosure signal — code 5 == not
                # authorized, code 4 == bad user/pass, code 3 == server
                # unavailable, code 2 == identifier rejected, code 1 ==
                # unacceptable protocol version.
                printf "[i] MQTT broker reached on %s:%s but rejected anon CONNECT (%s)\n" \
                    "$ip" "$port" "$verdict_line"
                ;;
            "not-mqtt"*)
                printf "[i] mqtt: %s:%s answered but first bytes are not CONNACK (%s)\n" \
                    "$ip" "$port" "$verdict_line"
                ;;
            "no-reply"*)
                printf "[i] mqtt: no reply from %s:%s (TCP open, no bytes within timeout)\n" \
                    "$ip" "$port"
                ;;
            "tcp-error"*)
                printf "[i] mqtt: %s:%s tcp-error (%s)\n" "$ip" "$port" "$verdict_line"
                ;;
        esac
        throttle_sleep
        continue
    fi

    # ---------- fallback: mosquitto_sub (python-less host) ----------
    rc=0
    if [ "$port" = "8883" ]; then
        timeout 8 mosquitto_sub \
            -h "$ip" -p "$port" \
            -t '$SYS/#' -W 5 -C 50 \
            --tls-version tlsv1.2 --insecure \
            > "$out_txt" 2>&1 || rc=$?
    else
        timeout 8 mosquitto_sub \
            -h "$ip" -p "$port" \
            -t '$SYS/#' -W 5 -C 50 \
            > "$out_txt" 2>&1 || rc=$?
    fi

    # rc 0 = normal exit (got messages + time ran out cleanly)
    # rc 27 = timeout-after-success (mosquitto_sub internal timeout hit — treat as success)
    # rc 5 = auth required
    # rc 14 = host unreachable / connection refused
    if { [ "$rc" -eq 0 ] || [ "$rc" -eq 27 ]; } && \
       [ -s "$out_txt" ]; then
        hit "MQTT UNAUTH broker: $ip:$port"
        if grep -q '\$SYS/broker/version' "$out_txt" 2>/dev/null; then
            version_line=$(grep '\$SYS/broker/version' "$out_txt" | head -1)
            hit "MQTT broker version: $ip:$port — $version_line"
        fi
    elif [ "$rc" -eq 5 ]; then
        printf "[i] MQTT broker reached on %s:%s but rejected anon CONNECT (auth required)\n" \
            "$ip" "$port"
    fi

    throttle_sleep
done < "$TARGETS"

cat > "$OUT/_hints.txt" <<'EOF'
MQTT follow-ups:
  * Subscribe to all topics (full traffic capture):
    mosquitto_sub -h <ip> -p 1883 -t '#' -v
  * WARNING: do NOT publish to operational topics without explicit operator
    authorization. Publishing to an OT/ICS control topic (e.g. a setpoint
    or relay command) can cause physical harm.
  * Publish to a test topic (authorized lab only):
    mosquitto_pub -h <ip> -p 1883 -t 'test/aranum' -m 'probe'
  * Interesting $SYS topics: $SYS/broker/clients/connected,
    $SYS/broker/messages/received, $SYS/broker/subscriptions/count
  * Check broker ACL config: if no auth + no ACL -> any client reads/writes
    any topic. Flag as critical in OT/ICS environments.
  * MQTT over TLS (8883): check cert validity + cipher suite via
    openssl s_client -connect <ip>:8883
EOF

log "mqtt dispatcher done."
