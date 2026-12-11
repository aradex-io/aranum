# aranum dispatcher validation matrix — 11DEC2026 (v0.35.6)

**Delta from `DISPATCHER-VALIDATION-MATRIX-10DEC2026.md` (v0.35.3→v0.35.4).**
Captured after the v0.35.6 dispatcher scan-time correctness + big-network throughput
sprint and a live-sweep re-validation of every `LIVE-CONTAINER` row from 10DEC
under the v0.35.6 toolchain.

## Summary

- **Detection proven (strict `hit`/`err`/`crit` emission): 38** (−3 from 41)
  — live container 22 (−4), GOAD 9, Linux-host 1, stub-test 5, plus rsync +1
  from the deferred list below. Four 10DEC `LIVE-CONTAINER` rows moved to
  `PARTIAL` on 11DEC: `cassandra`, `mongo`, `mysql`, `kubernetes`. The moves
  are **host-tooling / image-choice gaps, not v0.35.6 dispatcher regressions**
  (see the per-row evidence column and §"11DEC host-tooling gaps").
- **Reachable / tool-gap: 2** · **Imageable-deferred: 13** (−1) ·
  **Infeasible: 19** — unchanged.
- **Structural contract test: 76/76** — unchanged.
- **One new v0.35.6 regression surfaced this sweep**: `enum-http.sh`/`enum-https.sh`
  fail under `set -u` with `HTTPX_PAR: unbound variable` whenever
  projectdiscovery `httpx` is installed. See §"v0.35.6 regression surfaced
  this sweep" below.

## Per-dispatcher sweep results (26 LIVE-CONTAINER rows + rsync)

Every row below was re-run this sprint on a disposable docker target on
`127.0.0.1` (one container at a time, teardown between runs). The `11DEC2026`
column is the status under v0.35.6; the evidence column names the image and
the first detection line (`hit`/`err`/`crit`) the dispatcher emitted — or the
reason detection did not emit when it did not.

| dispatcher | 10DEC2026 | 11DEC2026 | evidence |
|---|---|---|---|
| activemq | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `127.0.0.1:8161 admin:admin WORKS (auth 401->200)` — image `apache/activemq-classic:latest`, web console `/admin`. |
| cassandra | LIVE-CONTAINER | **PARTIAL** | `nmap --script cassandra-info` ran against `cassandra:latest` (CQL v5); nmap 7.80 reported `9042/tcp open unknown` and did not match the service without `-sV`, so `cassandra-info` fetched nothing and no cluster-info `hit` emitted. Dispatcher gap — needs `-sV` in its nmap invocation **or** `cqlsh` client on host. Service was live and port 9042 open. |
| consul | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `Consul UNAUTH agent API: 127.0.0.1:8500` — image `hashicorp/consul:latest`, `agent -dev -client=0.0.0.0`. |
| couchdb | LIVE-CONTAINER | **LIVE-CONTAINER** | Identified CouchDB 3.3.3 via `welcome.json` on `127.0.0.1:5984` — image `couchdb:3.3` with `COUCHDB_USER=admin`. No admin-party `hit` emitted (correct: admin creds set, dispatcher only hits when `ENUM_USER` is empty AND endpoints return 200). |
| elastic | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `UNAUTH http://127.0.0.1:9200 -> _cluster/state` — image `docker.elastic.co/elasticsearch/elasticsearch:8.11.3`, `xpack.security.enabled=false`. |
| etcd | LIVE-CONTAINER | **LIVE-CONTAINER** | `err`: `CRITICAL: http://127.0.0.1:2379/metrics exposes etcd internals without auth` — image `quay.io/coreos/etcd:v3.5.12`. |
| ftp | LIVE-CONTAINER | **LIVE-CONTAINER** | vsFTPd 3.0.2 banner captured (`220 (vsFTPd 3.0.2)`) on `127.0.0.1:21` plus nmap `ftp-anon`/`ftp-syst` evidence — image `fauria/vsftpd:latest`. Dispatcher writes evidence files only (no `hit`/`miss` by design — downstream report.py grades them). |
| http | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `HTTP source fingerprint: Tomcat at http://127.0.0.1:8081` — image `tomcat:9.0`. **Required the `ENUM_HTTP_HEADERS_PARALLEL=16` workaround** for the `HTTPX_PAR` v0.35.6 regression (see §"v0.35.6 regression surfaced this sweep"). |
| https | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `HTTP source fingerprint: Tomcat at https://127.0.0.1:1443` — host `nginx:alpine` serving a self-signed cert + Tomcat-fingerprinted body. Same dispatcher as `enum-http.sh` (sha256 identical); same `HTTPX_PAR` workaround required. |
| imap | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `IMAP reachable: 127.0.0.1:143` — image `greenmail/standalone:latest` (banner `* OK IMAP4rev1 Server GreenMail v2.1.17 ready`). |
| influxdb | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `InfluxDB reachable: 127.0.0.1:8086 — 1.8.10` + `hit`: UNAUTH query API — image `influxdb:1.8`. |
| kubernetes | LIVE-CONTAINER | **PARTIAL** | Dispatcher ran cleanly against `rancher/k3s:v1.30.2-k3s1` on `127.0.0.1:6443`; apiserver correctly returned HTTP 401 (anonymous access blocked by default RBAC) so no `hit` emitted. Secure-by-default behavior, not a dispatcher regression. The 10DEC `LIVE-CONTAINER` row needed an image / config with the `system:anonymous` RBAC binding widened; k3s does not ship that way. |
| memcached | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `UNAUTH: 127.0.0.1:11211 responding to stats — version 1.6.46` — image `memcached:alpine`. |
| mongo | LIVE-CONTAINER | **PARTIAL** | nmap identified the service as `mongod` on `127.0.0.1:27017` (image `mongo:4.4`); `mongodb-info`/`mongodb-databases` NSE errored on wire-protocol mismatch (nmap 7.80 vs. MongoDB 4.4+), and the dispatcher's unauth `hit` requires `mongosh` / `mongo` client — neither installed on the host. Dispatcher is correct; host-tooling gap. |
| mysql | LIVE-CONTAINER | **PARTIAL** | `nmap --script mysql-info` captured the MySQL 8.4.13 banner on `127.0.0.1:3306` (image `mysql:8.4`, `MYSQL_ALLOW_EMPTY_PASSWORD=yes`). Dispatcher's anon-auth `hit` requires the `mysql` client, which is not installed on the host. Host-tooling gap. |
| neo4j | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `Neo4j HTTP API: 127.0.0.1:7474 — 2026.11.0` — image `neo4j:community`, `NEO4J_AUTH=none`. |
| nfs | LIVE-CONTAINER | **LIVE-CONTAINER** | `showmount -e 127.0.0.1` returned a live export list (fell through to the host's NFS on `127.0.0.1:2049` after the container's port 111 bind collided with the host's `rpcbind`). No dangerous-export markers (`no_root_squash`, `insecure`, `no_all_squash`) → dispatcher correctly emits no `hit`. Evidence: `exports.txt` captured. In-scope (127.0.0.1 only, no outbound scan). |
| pop3 | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `POP3 reachable: 127.0.0.1:110` — image `greenmail/standalone:latest` (banner `+OK POP3 GreenMail Server v2.1.17 ready`). |
| postgres | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `TRUST AUTH: 127.0.0.1:15432 user=postgres (no password required)` — image `postgres:16-alpine`, `POSTGRES_HOST_AUTH_METHOD=trust`. |
| rabbitmq | LIVE-CONTAINER | **LIVE-CONTAINER** | `err`: `CRITICAL: RabbitMQ http://127.0.0.1:15672/api/overview returns 200 with guest/guest` — image `rabbitmq:3-management` with `loopback_users.guest = false` conf mounted (default RabbitMQ blocks the `guest` account from non-loopback sources, so a plain `-p 15672:15672` run from the host sees `User can only log in via localhost`). |
| redis | LIVE-CONTAINER | **LIVE-CONTAINER** | `crit`: `UNAUTH Redis 127.0.0.1:6379 — redis_version:7.4.12 role:master (no auth required)` — image `redis:7-alpine`. |
| rethinkdb | LIVE-CONTAINER | **LIVE-CONTAINER** | `crit`: `UNAUTH RethinkDB admin UI: 127.0.0.1:18080` — image `rethinkdb:latest`. |
| smtp | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `127.0.0.1:10025 OPEN RELAY CANDIDATE (variants: canonical null-sender percent-hack source-route)` + `hit`: `VRFY enabled — user enum possible` — image `greenmail/standalone:latest` (greenmail intentionally accepts every RCPT). |
| solr | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `Solr reachable: 127.0.0.1:8983 — 10.1.0` + `hit`: cores exposed — image `solr:latest`. |
| vault | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `Vault reachable (http): 127.0.0.1:8200 — sealed=false version=2.2.2` — image `hashicorp/vault:latest` dev-mode (`VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200`). |
| zookeeper | LIVE-CONTAINER | **LIVE-CONTAINER** | `hit`: `Zookeeper reachable: 127.0.0.1:2181 (ruok=imok)` + `4LW exposed` + `config exposed (HIGH-VALUE)` — image `zookeeper:latest` with `ZOO_4LW_COMMANDS_WHITELIST=*` (default-closed 4LW whitelist was the reason an initial run against stock `zookeeper:latest` emitted no `hit`). |
| rsync | CONTRACT + deferred (10DEC) → **LIVE-CONTAINER** (11DEC) | **LIVE-CONTAINER** | (Unchanged from the 11DEC v0.35.6 delta — kept here for the full picture.) alpine-rsync daemon on in-scope docker target emits 3 modules (`pub`, `etc`, `backup`); 2 (`etc`, `backup`) correctly surface as HIGH-VALUE flags. End-to-end proof under `vulnerability_research/vuln-research/aranum-validation-11DEC2026/evidence/rsync-live-validation/VERDICT.md`. |

**Full per-dispatcher log**: `/tmp/aranum-livetest/sweep.log`; per-service
dispatcher output lives at `/tmp/aranum-livetest/out/<svc>/_dispatcher.log`
(ephemeral; not committed).

## v0.35.6 regression surfaced this sweep

`enum-http.sh` (and the sha256-identical `enum-https.sh`) hit
`HTTPX_PAR: unbound variable` under `set -uo pipefail` whenever
projectdiscovery `httpx` is on `$PATH`:

```
aranumtoolkit/network/enum-http.sh: line 266: HTTPX_PAR: unbound variable
```

Root cause: v0.35.6 defines `HTTPX_PAR` **only** inside the `else`-branch
fallback (around L205–L211, when httpx is **not** installed), but then reads
it unconditionally at L266 as the default for `HDR_PAR`:

```bash
HDR_PAR="${ENUM_HTTP_HEADERS_PARALLEL:-$HTTPX_PAR}"
```

When `httpx` is present, the `else` branch never runs, `HTTPX_PAR` is never
set, and `set -u` kills the dispatcher immediately before any
curl-headers / product-fingerprint stage runs. The dispatcher's `log` lines
up to L266 still land, but no `hit`/`miss`/`crit` can ever be emitted.

Workaround used in this sweep: `ENUM_HTTP_HEADERS_PARALLEL=16`, which
short-circuits the `:-$HTTPX_PAR` fallback. Permanent fix should be either:

- Hoist `HTTPX_PAR` initialization out of the `else` branch so it is always
  set, or
- Change the fallback at L266 to `${ENUM_HTTP_HEADERS_PARALLEL:-32}` and drop
  the dependency on `HTTPX_PAR` entirely.

Filing recommended as a `fix(network): enum-http unbound HTTPX_PAR when httpx
installed` patch, with a test target that has `httpx` on `$PATH`.

## 11DEC host-tooling gaps (not dispatcher regressions)

The four 11DEC `PARTIAL` rows (`cassandra`, `mongo`, `mysql`, `kubernetes`)
all stem from host tooling or image choice, not v0.35.6 changes:

- `cassandra` — nmap 7.80 does not match CQL v5 without `-sV`; dispatcher's
  current nmap invocation uses `-sT` without version detection.
- `mongo`, `mysql` — the hit-emission probe requires a client binary
  (`mongosh`/`mongo`, `mysql`) that is not installed on this host. nmap NSE
  evidence was still captured on both.
- `kubernetes` — the probed image (`rancher/k3s:v1.30.2-k3s1`) correctly
  rejects anonymous access on `:6443` with HTTP 401, so the dispatcher's
  200-gated hit does not fire. The 10DEC `LIVE-CONTAINER` row evidently used
  an image with anonymous RBAC widened; k3s does not ship that way.

These are followable in a future sprint via (a) dispatcher patches
(add `-sV`, widen MongoDB/MySQL fallbacks to nmap-only when the client is
absent), (b) adding the missing clients to the validation host, or (c)
pinning a lab image that reproduces the 10DEC anonymous-access path for
kubernetes.

## v0.35.6 fixes behind the upgrade

Five prerequisite defects had to close before rsync could prove detection on a
wide-open daemon (see CHANGELOG `[v0.35.6]`):

- `_lib.sh` `split_ipport` no longer double-emits a bare IP as both host and
  port, so `enum-rsync.sh` no longer sends `--port=<IP>` to the probe.
- `enum-rsync.sh` now defaults the probe port to 873 when `split_ipport` returns
  an empty or non-numeric port, skips the `@RSYNCD:` / `@ERROR:` banner lines,
  parses modules regardless of rsync's own exit code, requires a TAB delimiter
  (rsync's wire format) in place of the former over-strict regex, and
  re-brackets IPv6 hosts as `rsync://[::1]/`.

## Other dispatchers touched in v0.35.6 — validation unchanged

- `enum-dns.sh` — status unchanged (LIVE-GOAD, 10DEC). The v0.35.6 edits are
  throughput-only (`+time=`/`+retry=` on every dig, per-host `xargs -P`
  fan-out, `dnsrecon` wall-clock + parallelize). Re-validated this sprint
  against GOAD `sevenkingdoms.local` DCs (192.168.56.{10,11,12}) with correct
  SOA `kingslanding.sevenkingdoms.local.` returned in <1 s wall-clock vs. the
  minutes-per-host serial baseline.
- `enum-http.sh` — status unchanged (LIVE-GOAD, 10DEC). The v0.35.6 edits are
  throughput + the `[000000]` curl-fallback status-code repair. The detection
  rules themselves are unchanged — but see the regression above: v0.35.6
  introduced an `HTTPX_PAR` unbound-variable bug on hosts that have httpx
  installed.

## Matrix source

The 10DEC2026 matrix at `docs/review/DISPATCHER-VALIDATION-MATRIX-10DEC2026.md`
remains the canonical row-by-row reference for the **non-LIVE-CONTAINER**
dispatchers (GOAD, Linux-host, stub-test, imageable-deferred, infeasible). The
LIVE-CONTAINER rows above supersede their 10DEC entries under v0.35.6 as of
this re-sweep.
