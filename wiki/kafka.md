---
service: kafka
title: Apache Kafka
ports: 9092, 9093
aliases: kafka-broker
---

# Kafka — quick wins

**When you see it:** 9092/tcp open and `kcat -L -b H:9092` returns broker metadata without
auth → a `PLAINTEXT` listener with no SASL on the metadata path. That proves anonymous
*metadata* access; topic visibility and READ/WRITE still require separate bounded tests,
because Kafka ACLs can grant `Describe` on the cluster while denying `Read`/`Write` on
individual topics. Topics that *are* readable commonly carry inter-service events, PII, and
sometimes credentials in the payloads, so prove READ on a low-risk topic before scoping.

> Authorized testing only. Triage is read-only. Consuming (`kcat -C`) reads messages; steps
> marked ✏️ produce to a topic — get sign-off before publishing.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-kafka.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-kafka.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `9092, 9093`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

`aranumtoolkit/network/dispatchers.json` records no external tool family for this dispatcher — it executes using only stdlib / kernel facilities (raw sockets, `/dev/tcp`, or a shelled builtin) and does not require a third-party binary on the operator's host.

### Phase catalog

- **1 / discovery** — Kafka broker reachability
- **2 / enumeration** — Broker metadata checks

### Risk & scope

- Tags: `message-bus`, `data`.
- Priority base: `730`.
- Next action: Review broker metadata and topic exposure

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v17 real-daemon sweep (v0.36.17): REAL-DAEMON-CLEAN.
- v5 real-network sweep (v0.36.23): **LIVE-REAL-CLEAN** against `127.0.0.1:9092` (rc=0) — real broker, KRaft, no auth

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
kcat -L -b H:9092                          # broker + topic/partition metadata (no auth = open)
kcat -L -J -b H:9092                        # same, JSON
kcat -L -b H:9093 -X security.protocol=SSL -X enable.ssl.certificate.verification=false  # TLS listener variant (match dispatcher: cert verify off)
nmap -sV -p 9092,9093 H
```

## Quick wins

### List topics and partitions
```sh
kcat -L -b H:9092 | grep -E "topic|broker"
```
*Why:* the metadata request needs no auth on a `PLAINTEXT` listener and reveals every topic,
partition count, and broker in the cluster — the map of what data flows through and which
other brokers to target.

### Consume messages from a topic
```sh
kcat -C -b H:9092 -t TOPIC -o beginning -c 50 -e
```
*Why:* `-o beginning -c 50` reads the first 50 messages of a topic; event streams frequently
contain user records, auth tokens passed between services, and internal API payloads.

### Produce / inject a message ✏️
```sh
echo '{"test":"aranum"}' | kcat -P -b H:9092 -t TOPIC
```
*Why:* if the listener allows writes, you can inject events that downstream consumers act on —
a data-integrity / logic-abuse primitive. Do this only with explicit sign-off.

### Check SASL mechanism on a secured listener
```sh
kcat -L -b H:9092 -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=PLAIN \
     -X sasl.username=test -X sasl.password=test
```
*Why:* the auth error names the required SASL mechanism (PLAIN/SCRAM/GSSAPI) → tells you
whether a credential spray or Kerberos ticket is the way in.

## aranum helpers
- `aranumtoolkit/network/enum-kafka.sh` — dispatcher. Picks `kcat` if present, else falls back to legacy `kafkacat`; no-ops only when *neither* is installed. Sends a single `kcat -L` metadata request per target with a hard 10-second timeout (the dispatcher's own `--timeout` is parsed but not consumed). TLS parameters are selected by **port equality**: exactly 9093 ⇒ `security.protocol=ssl` with cert verification off; every other port ⇒ plaintext. Hit fires only when metadata text and *at least one* `topic` line are both present in `$OUT/$ip/metadata_${port}.txt`.

## Gotchas
- `kcat` *or* `kafkacat` is required — the dispatcher no-ops without it. The two binaries speak the same protocol, so the legacy name is still safe on Debian/Ubuntu hosts.
- A silent run is **inconclusive**. Timeouts and `kcat` errors (SASL refusal, TLS handshake failure, host unreachable) are swallowed. When no hit fires, open `$OUT/$ip/metadata_${port}.txt` and read the error text before writing the target off.
- Protocol selection is hard-coded by port. A nonstandard TLS listener on 9094 will be probed as plaintext and fail; re-run the manual `kcat` line with `security.protocol=ssl` for those cases.
- `--timeout` on the dispatcher is cosmetic — both probes are pinned at 10 s regardless of the value you pass. `--port` is honoured by the helper but every triage command in this page hard-codes 9092/9093 for readability; substitute the real port when the target advertises something else.
- Advertised listeners matter: the broker may return internal hostnames in metadata that don't resolve from your position — map them via `/etc/hosts` or target the advertised IP.
- A broker can expose PLAINTEXT (9092) and SSL/SASL_SSL (9093) simultaneously — always test the plaintext port first.
- ZooKeeper (2181) often backs older Kafka clusters and stores config/ACLs unauthenticated — see `wiki/zookeeper.md`.
- The in-dispatcher follow-up hint says `kcat -C ... -c 50` reads the "last 50" messages, but `-c 50` without `-o <offset>` reads the *first* 50 from the current partition start. Use `-o -50 -e` if you really want the last 50.

## Sources
- `kcat` (edenhill) README; HackTricks `9092-pentesting-kafka`; Apache Kafka protocol/security docs.

The Kafka probe is pure stdlib Python but writes its metadata-request response via `curl`; a missing curl install is logged as a skipping-dependency note, and no broker-list artifact is produced.

A broker that answers the metadata request with a parsable response is written as a liveness line — the dispatcher is explicit that this means the broker is alive and listening for API versions 0-10 on the plaintext port.

The Kafka metadata response carries the `cluster_id` and controller node — the dispatcher captures those as a product fingerprint line identifying the Kafka vendor (Apache vs Confluent vs Redpanda) and platform generation.

<!-- rev10:capabilities:start -->
<!-- synced from enum-kafka.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-kafka.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `apache/kafka:3.7.0`

**Wire-protocol surface:** apache/kafka:3.7.0 KRaft mode on 9092/tcp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.02s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

