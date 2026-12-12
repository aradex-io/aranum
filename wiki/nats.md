---
service: nats
title: NATS
ports: 4222, 8222, 6222
aliases: nats-client, nats-monitoring
---

# NATS — quick wins

**When you see it:** 4222/tcp open and the connect banner shows `"auth_required":false` →
anonymous publish/subscribe on the message bus. The 8222 monitoring port additionally serves
`/varz` (full config, unauthenticated). NATS carries inter-service messages, so anonymous
subscribe = read every message flowing through.

> Authorized testing only. Triage is read-only. Subscribing reads live messages; steps marked
> ✏️ publish to subjects — get sign-off before injecting.

> **Scan every NATS port separately.** The dispatcher only reads the `INFO` banner on a target
> whose port is exactly `4222`, and it only hits HTTP/HTTPS monitoring on the *supplied* port.
> A sweep that found only `H:4222` has **not** tested `H:8222` — add `H:8222` (and any
> non-default monitoring port the operator spots) as separate targets, and expect the
> dispatcher to try both `http://` and `https://` on each.

## Triage (read-only)
```sh
nc -w3 H 4222 </dev/null                     # INFO banner: version + auth_required
curl -s http://H:8222/varz  | python3 -m json.tool | grep -Ei "version|auth|max_payload"
curl -ks https://H:8222/varz | python3 -m json.tool | grep -Ei "version|auth|max_payload"
curl -s http://H:8222/connz                  # active clients
curl -s http://H:8222/routez                 # cluster peers (same info the dispatcher collects)
curl -s http://H:8222/subsz                  # subscription stats
```

## Quick wins

### Read the INFO banner (auth state)
```sh
printf '' | nc -w3 H 4222
```
*Why:* the server sends an `INFO {...}` JSON line on connect before any auth — it discloses
version, `auth_required`, `tls_required`, and `max_payload`. `auth_required:false` means
anonymous client operations below are worth trying, **but it says nothing about the 8222
monitoring surface** — `/varz` can be unauthenticated even when the client port requires a
token, and vice versa. Treat the two surfaces as independent findings.

### Anonymous subscribe — sniff all subjects ✏️
```sh
nats sub -s nats://H:4222 ">"              # ">" = full wildcard (needs the nats CLI)
# raw protocol fallback:
{ printf 'CONNECT {}\r\nSUB > 1\r\n'; sleep 5; } | nc H 4222
```
*Why:* `>` subscribes to every subject; on an unauth bus this streams every message —
service-to-service RPC, events, and any secrets carried in payloads. (Marked ✏️ as it opens a
subscription, though it does not modify data.)

### Config leak via /varz
```sh
curl -s http://H:8222/varz | python3 -m json.tool
```
*Why:* the monitoring `/varz` endpoint dumps the running config — listen addresses, cluster
routes (6222), auth settings, and often account/user structure — all unauthenticated.

### Publish / inject ✏️
```sh
nats pub -s nats://H:4222 SUBJECT 'aranum-test'
```
*Why:* if publish is allowed, you can inject messages that downstream consumers act on — a
logic/integrity abuse primitive. Sign-off required.

## aranum helpers
- `aranumtoolkit/network/enum-nats.sh` — dispatcher. On each supplied target it probes
  `/varz`, `/connz`, `/routez`, and `/subsz` over **both** `http://` and `https://` on the
  supplied port (so if the sweep gave it `:4222`, it fetches monitoring on 4222, not 8222);
  it performs the raw `INFO` banner read only when the supplied port is exactly `4222`.
  `/varz` 200 with a NATS fingerprint fires a CRITICAL; the dispatcher does **not** publish
  or subscribe, so an anonymous SUB `>` to confirm message exposure is still a manual follow-up.

## Gotchas
- `auth_required:true` in the banner means the client port needs a token/user — but `/varz` on 8222 is often *still* open and leaks the config.
- 6222 is the cluster route port — a leaked cluster auth token there lets you join as a routing node and see all traffic.
- The `nats` CLI is the cleanest client; the raw `CONNECT/SUB` protocol works over `nc` when it isn't installed.
- TLS-required servers (`tls_required:true`) need `--tlsca`/`-k`-style flags — the plaintext `nc` probe will be dropped after INFO.
- The dispatcher's `/varz` HTTPS attempt uses `curl -k`, so a self-signed cert does not
  silence the finding — but a NATS deployment that redirects HTTP → HTTPS on 8222 will
  only register under the `https` slot, not both.

## Sources
- NATS client protocol / monitoring (`/varz`, `/connz`) docs; HackTricks NATS notes; aranum `enum-nats.sh` header.

<!-- rev10:capabilities:start -->
<!-- synced from enum-nats.sh @ aranum v0.36.18 on 12DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.18)

### CLI flags

- `--port`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`curl`, `python3`

<!-- rev10:capabilities:end -->
