---
service: mqtt
title: MQTT (Mosquitto)
ports: 1883, 8883
aliases: mosquitto, mqtt-broker
---

# MQTT — quick wins

**When you see it:** the dispatcher reports `[+] MQTT UNAUTH broker: H:1883` and (when
`$SYS/broker/version` publishes) a second `[+] MQTT broker version: … — <banner>` line.
`MQTT UNAUTH` means **the broker accepted an anonymous CONNECT and the dispatcher's
`$SYS/#` subscribe did not error**. It does **not** prove you can subscribe to `#`,
read application payloads, or publish — those are three separate ACL checks and the
dispatcher tests none of them. Confirm each by hand before claiming "reads all topics"
in the report.

An auth-required broker shows as `[i] MQTT broker reached … but rejected anon CONNECT
(connack-reject code=<N>)`. CONNACK codes map as:
- `1` = unacceptable protocol version (the broker answered but speaks a different MQTT dialect — try MQTT 5),
- `2` = identifier rejected (client ID clash or policy — retry with a different `-i` value),
- `3` = server unavailable (broker up but not serving yet; retry later),
- `4` = bad user/pass (anonymous disabled; credentials expected),
- `5` = not authorized (ACL blocks the anonymous client; credentials may or may not help).

Since v0.36.3 the triage pass runs via the stdlib `_mqtt_probe.py` helper, so
`mosquitto-clients` is no longer required on the probe host. `mosquitto_sub` remains
as a fallback when `python3` is not on PATH.

> Authorized testing only. Triage is read-only; steps marked ✏️ publish messages to the
> target broker — injecting to command/control topics can cause physical actuators to
> respond; get explicit sign-off before publishing.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-mqtt.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-mqtt.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `1883, 8883`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `openssl`

### Phase catalog

- **1 / discovery** — MQTT broker reachability
- **2 / enumeration** — Anonymous topic checks

### Risk & scope

- Tags: `iot`, `message-bus`.
- Priority base: `650`.
- Next action: Review anonymous subscribe output and broker version

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nmap -sV -p 1883,8883 H                           # confirm MQTT + version

# Stdlib substitute (shipped as aranumtoolkit/network/_mqtt_probe.py).
# CONNECT + SUBSCRIBE $SYS/#, captures PUBLISH frames for 5 s; prints a verdict
# on stderr: ok mqtt unauth connack=0 msgs=<N> / connack-reject code=<N> /
# not-mqtt / no-reply / tcp-error.
python3 -I aranumtoolkit/network/_mqtt_probe.py H 1883 \
    --timeout 5 --duration 5 --out mqtt-sys.txt

# Legacy fallback (only when python3 is unavailable). The dispatcher's own fallback
# only subscribes to `$SYS/#` with a 5 s / 50-message cap and forces TLS 1.2 on 8883 —
# the `#` sweep below is a MANUAL follow-up, not something the dispatcher ran.
mosquitto_sub -h H -t '#' -v                      # subscribe ALL topics; Ctrl-C after sampling (manual follow-up)
mosquitto_sub -h H -t '$SYS/#' -v                 # broker metadata: version, client count, uptime
mosquitto_sub -h H -t '$SYS/broker/version' -C 1  # single message, broker version string
```

> After a dispatcher hit, start with the files it actually produced:
> `sys_topics_<port>.txt` (captured topic/value pairs, if any) and
> `mqtt_<port>.probelog` (the Python helper's one-line verdict). Then test `#` using the
> exact reported port before deciding whether to pursue credentials or (separately
> authorized) publishes.

## Quick wins

### Anonymous connect — sniff all topics
```sh
mosquitto_sub -h H -t '#' -v 2>&1 | tee mqtt-capture.txt
```
*Why:* `#` is the MQTT multi-level wildcard; on misconfigured brokers with
`allow_anonymous true` and no ACL, this single command delivers every message from every
topic — sensor readings, device state, user commands, and sometimes plaintext credentials.

### System topic enumeration
```sh
mosquitto_sub -h H -t '$SYS/#' -v -C 20
```
*Why:* `$SYS` is a standardized topic tree that exposes broker internals (connected clients,
subscriptions, bytes in/out, uptime, build info) with no additional auth — useful for
scoping the deployment before diving into data topics.

### Publish / inject message ✏️
```sh
mosquitto_pub -h H -t TOPIC -m "MESSAGE"
# example: push a fake command to a device control topic
mosquitto_pub -h H -t devices/DEVICE_ID/cmd -m '{"cmd":"restart"}'
```
*Why:* if the broker has no ACL preventing clients from publishing, any anonymous client
can inject messages into command/control topics — IoT devices subscribed to those topics
will act on the injected payload.

### TLS broker (8883) — connect with no client cert
```sh
mosquitto_sub -h H -p 8883 --cafile /etc/ssl/certs/ca-certificates.crt -t '#' -v
# if self-signed and you want to skip cert verification:
mosquitto_sub -h H -p 8883 --insecure -t '#' -v
```
*Why:* 8883 adds transport encryption but does not imply authentication; many TLS MQTT
deployments still allow anonymous sessions — `--insecure` bypasses cert validation on
self-signed BMC/IoT certificates.

### Authenticated broker — credential brute / spray
```sh
# try common IoT defaults first
for CRED in "admin:admin" "mqtt:mqtt" "user:user" "test:test"; do
  U=${CRED%%:*}; P=${CRED##*:}
  mosquitto_sub -h H -u "$U" -P "$P" -t '$SYS/broker/version' -C 1 2>&1 | grep -v "Connection refused\|error"
done
```
*Why:* MQTT password files (`mosquitto_passwd`) are bcrypt but the IoT default credential
set is small; a short spray often hits before needing a full wordlist attack.

## aranum helpers
- `aranumtoolkit/network/enum-mqtt.sh` — dispatcher. Sends an anonymous CONNECT and
  subscribes to **`$SYS/#` only** for ≤5 s / ≤50 messages via `_mqtt_probe.py`, with
  `mosquitto_sub` as a fallback when `python3` is unavailable. It does **not** sweep
  `#`, spray credentials, or publish — all three are hinted as manual follow-ups in
  `_hints.txt`, not executed. TLS is **assumed** (not detected) when the target port is
  exactly `8883`; the TLS fallback forces TLS 1.2. Evidence lands in
  `sys_topics_<port>.txt` (captured topics) and `mqtt_<port>.probelog` (verdict line) —
  read both when the dispatcher looks quiet.

If neither python3 nor mosquitto_sub is installed the MQTT dispatcher exits at its dependency guard with a skipping line and no topic-inventory evidence.


## Gotchas
- `$SYS/#` topics are sometimes disabled (`sys_interval 0` in `mosquitto.conf`) — absence
  of `$SYS` output doesn't confirm auth is required.
- Some brokers allow anonymous subscribe but require auth to publish — test both directions
  independently before concluding on write access. The dispatcher's `MQTT UNAUTH` signal is
  the first of those three checks (`$SYS/#` subscribe); the `#` and publish checks are yours.
- High-frequency topics (sensor telemetry) can flood the terminal fast; pipe through
  `| head -100` or add `-C N` (capture N messages then exit) during triage.
- MQTT 5.0 adds `CONNACK` reason codes; a code `0x87` (Not Authorized) vs. `0x85` (Client
  Identifier Not Valid) distinguishes auth failure from config issues.
- ACLs are often per-topic prefix, not global — even on authenticated brokers, check whether
  your user can subscribe to `#` vs. only a narrow subtree.
- The dispatcher's port-equality TLS rule only fires on exactly `8883`. A broker running
  TLS on a non-standard port is probed as plaintext and will connack-reject or stay silent;
  re-run with `openssl s_client` or `mosquitto_sub --tls-version tlsv1.2 --insecure` by hand.
- When `mosquitto_sub` is the active transport (no `python3`), it is pinned to TLS 1.2 on
  8883 via `--tls-version tlsv1.2` — brokers that require TLS 1.3-only will not connect.

## Sources
- HackTricks `1883-pentesting-mqtt-mosquitto`; kh4sh3i/MQTT-Pentesting (GitHub);
  SecurityCafe "IoT Pentesting 101: How to Hack MQTT"; Airbus Protect "Whispers of the
  Machines"; Vaishali Nagori Medium MQTT pentesting guide.

The MQTT CONNACK plus `$SYS/#` subscription reveals the broker product — Mosquitto, HiveMQ, EMQX or AWS IoT — and its version; the dispatcher writes this as a product fingerprint line identifying the detected vendor.

<!-- rev10:capabilities:start -->
<!-- synced from enum-mqtt.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--help`
- `--port`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`host`, `mosquitto_pub`, `mosquitto_sub`, `openssl`, `python3`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-mqtt.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `eclipse-mosquitto:2.0`

**Wire-protocol surface:** eclipse-mosquitto serves MQTT on 1883/tcp with anonymous access.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.16s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

