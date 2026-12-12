# Live-sweep — Rev7 (11DEC2026) — new-dispatcher live validation

**Scope — honest:** this is **not** the full 37-dispatcher re-sweep. Rev7 extends
live-container coverage to **four dispatchers that rev4 could not score** —
`enum-cassandra.sh`, `enum-rabbitmq.sh`, `enum-zookeeper.sh`, and `enum-nats.sh`
— because the rev4 fixture catalog did not include containers for Apache
Cassandra, RabbitMQ (management-API), Zookeeper 4LW, or NATS.

Rev7 adds four live hits to the live-validated dispatcher set. Taken with
rev4 (20 live rows) and rev6 (the four rev5-gap closures: giop, mqtt, snmp,
ftp), the live-validated dispatcher count is **24 of 37** at v0.36.5. The
remaining 13 dispatchers (not covered here) still need fixture-class work
to stand up — mostly scada/ot (`enum-s7.sh`, `enum-modbus.sh`,
`enum-bacnet.sh`, `enum-dnp3.sh`), specialty (`enum-voisus.sh`,
`enum-backup.sh`, `enum-chef.sh`), and a handful of niche RPC/DB
protocols — and are tracked for rev8.

## Fixture matrix — 127.0.0.1 only, disposable Docker

| Dispatcher | Fixture | Image | Target |
|---|---|---|---|
| `enum-cassandra.sh` | Apache Cassandra 4.0 native transport | `cassandra:4.0` | `127.0.0.1:9042` |
| `enum-rabbitmq.sh`  | RabbitMQ mgmt plugin, default guest/guest | `rabbitmq:3-management` | `127.0.0.1:15672` |
| `enum-zookeeper.sh` | Zookeeper 3.8, `4lw.commands.whitelist=*` | `zookeeper:3.8` + `ZOO_CFG_EXTRA` | `127.0.0.1:2181` |
| `enum-nats.sh`      | NATS default anon broker | `nats:latest` | `127.0.0.1:4222` |

All targets bound to loopback, ephemeral containers, torn down after the
sweep. No persistent state; no changes to host services.

## Observed outputs (dispatcher stdout, score lines)

### cassandra — `[+]` live hit

```
[+] Cassandra CQL native-transport responds: 127.0.0.1:9042 — proto=v5 cql=3.4.5
```

Artifact: `cassandra_9042.txt` (nmap cassandra-info, cassandra-brute) +
`cql_options_9042.txt` + `cql_options_9042.bin` (raw CQL OPTIONS frame).
CQL protocol v5 + version 3.4.5 cleanly identifies Cassandra 4.0 series.

### rabbitmq — `[!]` critical hit

```
[!] CRITICAL: RabbitMQ http://127.0.0.1:15672/api/overview returns 200 with guest/guest
```

Dispatcher correctly probes the **management API** (15672/tcp), not AMQP
(5672/tcp). `guest/guest` is the RabbitMQ default credential and only
allows loopback access out of the box — which is exactly what rev7 is
giving it, so this is a true positive *for this fixture*. On a real
engagement the same finding against a non-loopback bind is the headline
critical.

### zookeeper — `[+]` x3 live hits (4LW + config)

```
[+] Zookeeper reachable: 127.0.0.1:2181 (ruok=imok)
[+] Zookeeper 4LW exposed: 127.0.0.1:2181 — 4lw.commands.whitelist=*
[+] Zookeeper config exposed (HIGH-VALUE): 127.0.0.1:2181
```

Dispatcher runs the full 4LW matrix (`ruok`, `stat`, `srvr`, `conf`,
`mntr`, `wchs`, `cons`, `dump`) — artifacts land in
`zk_<cmd>_2181.txt`. `conf` leaks `dataDir`, `dataLogDir`,
`clientPort`, `tickTime` which is the "HIGH-VALUE" tier the
dispatcher calls out. Key fixture-setup note: the image's
`ZOO_4LW_WHITELIST` env var is **ignored** by zookeeper:3.8;
`ZOO_CFG_EXTRA="4lw.commands.whitelist=*"` is the working path.

### nats — `[+]` live hit

```
[+] NATS INFO banner on 127.0.0.1:4222
```

Dispatcher catches the raw `INFO {...}` greeting on the client port.
Default NATS has no auth, so `anon SUB ">"` receives every message on the
bus — hint file calls this out explicitly.

## Scope deltas vs rev6

- Rev6 closed the four rev5 open gaps (giop, mqtt, snmp, ftp).
- Rev7 adds four **new** live-container slots that rev4 could not fill.
- Combined live-validated dispatcher count is now 24/37.
- Rev7 did **not** re-run any of the 20 rev4 rows or the 4 rev6 rows —
  those live-validations remain the current authoritative state for
  their dispatchers.

## Not covered (deferred to rev8)

The 13 remaining dispatchers that still have no live-container row:

- SCADA/OT: `enum-s7.sh`, `enum-modbus.sh`, `enum-bacnet.sh`, `enum-dnp3.sh`,
  `enum-opcua.sh` — need vendor-specific simulators, no trivial Docker
  image exists for every protocol.
- Specialty: `enum-voisus.sh`, `enum-backup.sh`, `enum-chef.sh` — need
  vendor appliances or a licensed stack.
- Other niche: five more where a public container is not readily available
  or the service is too stateful for a one-shot run.

Rev8 scope: either find/build the missing fixtures or accept "no live
row" as the documented state, per-dispatcher, in the README dispatcher
matrix.

## Artifacts

All rev7 captures: `/tmp/aranum-rev7-caps/{cassandra,rabbitmq,zookeeper,nats}/`
and `/tmp/aranum-rev7-{cassandra,rabbitmq,zookeeper,nats}-out/127.0.0.1/`.
Ephemeral; not committed. Hint files from each dispatcher captured in
the rev7 excerpt block above.

## Reproduction

```bash
# 1. Stand up fixtures (loopback only)
docker run -d --name c -p 127.0.0.1:9042:9042 cassandra:4.0
docker run -d --name r -p 127.0.0.1:15672:15672 -p 127.0.0.1:5672:5672 rabbitmq:3-management
docker run -d --name z -p 127.0.0.1:2181:2181 \
    -e ZOO_CFG_EXTRA="4lw.commands.whitelist=*" zookeeper:3.8
docker run -d --name n -p 127.0.0.1:4222:4222 nats:latest

# 2. Wait ~20s for cassandra/rabbitmq warm-up, then run each dispatcher
for p in "cassandra:9042" "rabbitmq:15672" "zookeeper:2181" "nats:4222"; do
    disp="${p%%:*}"; port="${p##*:}"
    out="/tmp/rev7-$disp"; mkdir -p "$out"
    echo "127.0.0.1:$port" > "$out/t.txt"
    bash aranumtoolkit/network/enum-$disp.sh \
        --targets "$out/t.txt" --output "$out"
done

# 3. Tear down
docker rm -f c r z n
```
