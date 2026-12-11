# aranum live-sweep rev3 — campaign report (11DEC2026)

- **Campaign dir:** `/srv/share/dev/vulnerability_research/vuln-research/aranum-livesweep-rev3-11DEC2026/`
- **Driver:** `run-sweep.sh` (per-dispatcher hard timeout 300 s + 60 s kill-after)
- **Worktree:** `/srv/share/dev/aranum/.claude/worktrees/live-sweep-rev3` (branch `worktree-live-sweep-rev3`)
- **Worktree HEAD:** `9efbeaa3e2e04640993093a140f8ab7da7a74953` (unchanged from `9efbeaa` — worktree is clean, no edits in the sweep)
- **aranum version:** v0.36.0 (`9efbeaa`)
- **Authorized target:** 127.0.0.1 only — each dispatcher ran against a disposable `docker` container bound to the loopback, torn down before the next row.
- **Driver window:** 2026-12-11T15:08:24-05:00 → 2026-12-11T15:14:33-05:00 (initial 10 rows + 1 substituted re-run of `kafka`) — ~6 min 9 s wall-clock, well under the 60 min abort budget.

## Status label glossary (as emitted by `run-sweep.sh`)

- `LIVE-CONTAINER` — container came up, dispatcher ran, and the driver counted ≥1 `^(hit|err|crit):` line in the evidence `.txt` corpus.
- `probed-no-hit` — container came up, dispatcher ran cleanly (rc=0) but emitted no `hit:`/`err:`/`crit:` prefixed lines; evidence files are still present but are not scored by the driver's grep contract.
- `image-unavailable` — `docker pull` returned non-zero before any container could start.
- `container-did-not-start`, `timeout`, `dispatcher-error-rc*` — not observed in this sweep.

## Summary table

| svc | image (effective) | status | hit-count | first hit line | wall-clock | notes |
|---|---|---|---|---|---|---|
| ajp | tomcat:9.0 | probed-no-hit | 0 | — | 17 s | nmap landed, port 8009/tcp confirmed open; ajp-methods script failed to parse response |
| artifact | sonatype/nexus3:latest | probed-no-hit | 0 | — | 1 m 51 s | Nexus up, four artifact-registry probes landed; emits `.headers`/`.json`/`.body` but no scored line |
| git | rockstorm/git-server:latest | probed-no-hit | 0 | — | 13 s | TCP/9418 reachable; `git ls-remote` got `Connection reset by peer` from empty server |
| ipp | openprinting/ipp-sample | image-unavailable | — | — | 1 s | `pull access denied; repository does not exist`; no public mirror found (see Gaps) |
| jabber | ejabberd/ecs:latest | probed-no-hit | 0 | — | 35 s | XMPP banner, stream features, disco, MUC items, raw cert all captured; server replied `host-unknown` (needed real vhost) |
| jmx | bitnami/jmx-exporter:latest | probed-no-hit | 0 | — | 22 s | nmap landed; `rmi-dumpregistry` / `rmi-vuln-classloader` emitted no lines, probably because jmx-exporter speaks HTTP/9999, not RMI |
| kafka | apache/kafka:latest | probed-no-hit | 0 | — | 22 s | image substituted (see per-dispatcher note); broker up on 9092, but host lacks `kcat`/`kafkacat` so dispatcher could not probe |
| ntp | cturra/ntp:latest | probed-no-hit | 0 | — | 9 s | dispatcher refused to run without `ENUM_RUN_NTP=1`; no probe was issued |
| snmp | polinux/snmpd:latest | probed-no-hit | 0 | — | 25 s | onesixtyone finished the community sweep but accepted none; `snmpwalk`/nmap scripts emitted no `hit:` lines |
| telnet | danielguerra/alpine-telnet:latest | image-unavailable | — | — | <1 s | `pull access denied; repository does not exist`; no public mirror found (see Gaps) |

**Tally:** `LIVE-CONTAINER = 0` · `probed-no-hit = 8` · `image-unavailable = 2` · `container-did-not-start / timeout / dispatcher-error = 0`.

A zero in the `LIVE-CONTAINER` column is a scoring artefact, not a "dispatcher didn't reach the service" verdict — see **Gaps surfaced §1** for what the evidence actually shows in each of the eight probed-no-hit rows.

---

## Per-dispatcher sections

Evidence file sizes are in bytes. Contents are not quoted except where load-bearing (first 10 lines of `_dispatcher.stdout`, any `stderr`). `rc=0` and `stderr=0` across all live rows except where noted.

### ajp — tomcat:9.0

- **Image digest:** `tomcat@sha256:8a0ffc533956a91eb95d7ec80b61dbcc98366e981625ac50d6eed150cb6f19e2` (Id `sha256:1dc5752a...`)
- **Evidence emitted:**
  - `127.0.0.1/ajp_8009.txt` (596)
  - `_dispatcher.stdout` (569) · `_dispatcher.stderr` (0)
  - `_docker-logs.txt` (6521) · `_docker-pull.log` (185) · `_docker-run.log` (65)
  - `_hints.txt` (743) · `_targets.txt` (15)
- **`_dispatcher.stdout` (first 10 lines):**
  ```
  [15:08:40] ajp: 1 targets -> .../evidence/ajp
  Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-11 15:08 EST
  Nmap scan report for 127.0.0.1
  Host is up (0.00022s latency).

  PORT     STATE SERVICE
  8009/tcp open  ajp13
  |_ajp-methods: Failed to get a valid response for the OPTION request

  Nmap done: 1 IP address (1 host up) scanned in 0.53 seconds
  ```
- **stderr excerpt:** none (file is empty).
- **Verdict:** Dispatcher reached a live AJP13 listener on 127.0.0.1:8009, but nmap's `ajp-methods` / `ajp-headers` / `ajp-auth` scripts did not return parsable output against this Tomcat 9 image, so no `hit:` line was emitted.

### artifact — sonatype/nexus3:latest

- **Image digest:** `sonatype/nexus3@sha256:a42004464801b1d873efade58fc8b9a974bd2855362b0fd034eed9102a92c94b` (Nexus 3.99.2-01)
- **Evidence emitted:**
  - `127.0.0.1/artifactory_http_8081.headers` (420), `artifactory_http_8081.json` (1357), `artifactory_https_8081.{headers,json}` (0, 0)
  - `127.0.0.1/harbor_http_8081.headers` (420), `harbor_http_8081.json` (1333), `harbor_https_8081.{headers,json}` (0, 0)
  - `127.0.0.1/nexus_http_8081.headers` (251), `nexus_http_8081.json` (0), `nexus_https_8081.{headers,json}` (0, 0)
  - `127.0.0.1/registry_http_8081.body` (1309), `registry_http_8081.headers` (420), `registry_https_8081.{body,headers}` (0, 0)
  - `_dispatcher.stdout` (173) · `_dispatcher.stderr` (0) · `_docker-logs.txt` (287 761) · `_docker-pull.log` (1646) · `_docker-run.log` (65) · `_hints.txt` (433) · `_targets.txt` (15)
- **`_dispatcher.stdout` (first 10 lines):**
  ```
  [15:10:30] artifact: 1 targets -> .../evidence/artifact
  [15:10:31] artifact dispatcher done.
  ```
- **stderr excerpt:** none.
- **Verdict:** All four artifact-registry probes landed and captured per-flavor header/body files (Nexus banner `Server: Nexus/3.99.2-01 (COMMUNITY)` recorded in `nexus_http_8081.headers`), but the dispatcher does not translate those captures into scored `hit:` lines, so the driver cannot distinguish a live Nexus from a flat 404.

### git — rockstorm/git-server:latest

- **Image digest:** `rockstorm/git-server@sha256:3feebab08edd2b0bf1632037c2ccda798e007c4573e9309d1d311944627aca51`
- **Evidence emitted:** `127.0.0.1/git_9418.txt` (44); `_dispatcher.stdout` (158), `_dispatcher.stderr` (0); `_docker-logs.txt` (487), `_docker-pull.log` (1335), `_docker-run.log` (65), `_hints.txt` (176), `_targets.txt` (15).
- **`_dispatcher.stdout` (first 10 lines):**
  ```
  [15:10:45] git: 1 targets -> .../evidence/git
  [15:10:45] git dispatcher done.
  ```
- **stderr excerpt:** none.
- **Verdict:** TCP/9418 was reachable; `git ls-remote` returned `fatal: read error: Connection reset by peer` (empty server has no repos exported). The dispatcher does not classify "connection reset after accept" as a `hit:` or `err:`, so it scores zero.

### ipp — openprinting/ipp-sample (image-unavailable)

- **Evidence emitted:** `_docker-pull.log` (210) only.
- **`_docker-pull.log` (full):**
  ```
  Using default tag: latest
  Error response from daemon: pull access denied for openprinting/ipp-sample, repository does not exist or may require 'docker login': denied: requested access to the resource is denied
  ```
- **Verdict:** Public Docker Hub has no `openprinting/ipp-sample` repository under that name; the upstream `ippsample/ippsample` namespace, `openprinting/cups`, and `ippserver/ippserver` were all probed via `docker manifest inspect` and all returned `manifest unknown`. No image substitution applied — row marked `image-unavailable` per rule.

### jabber — ejabberd/ecs:latest

- **Image digest:** `ejabberd/ecs@sha256:8ebff5b218e686d5dbd93850ea17556d5b70d4c15918c3613e9302a357798e0e`
- **Evidence emitted:**
  - `127.0.0.1_5222/_admin_probe.log` (248), `banner.txt` (53), `cert.pem` (0), `cert_raw.txt` (350), `derived_domain.txt` (10), `disco.xml` (281), `ibr_probe.txt` (79), `muc_items.xml` (280), `sasl_mechs.txt` (0), `starttls.txt` (90), `stream_features.xml` (281)
  - `_dispatcher.stdout` (236) · `_dispatcher.stderr` (0) · `_docker-logs.txt` (6554) · `_docker-pull.log` (1494) · `_docker-run.log` (65) · `_hints.txt` (650) · `_targets.txt` (15)
- **`_dispatcher.stdout` (first 10 lines):**
  ```
  [15:11:12] jabber: 1 targets -> .../evidence/jabber
  [15:11:12]   127.0.0.1:5222
  [15:11:12]     derived domain: 127.0.0.1
  [15:11:21] jabber dispatcher done.
  ```
- **stderr excerpt:** none.
- **Verdict:** XMPP speaker opened the stream, exchanged features/disco/MUC probes, and dumped the raw peer cert; every reply advertised `host-unknown` because `127.0.0.1` is not a configured ejabberd vhost. Dispatcher captures the evidence but emits no scored line.

### jmx — bitnami/jmx-exporter:latest

- **Image digest:** `bitnami/jmx-exporter@sha256:8b9e025bce25ddfe5214e97226b7e2a8fddee9e39e6ece296957efd26ff70e67`
- **Evidence emitted:** `127.0.0.1/rmi_handshake_9999.txt` (0); `nmap-jmx.nmap` (740), `nmap-jmx.gnmap` (717), `nmap-jmx.xml` (2432); `_nmap-targets.txt` (10); `_dispatcher.stdout` (222), `_dispatcher.stderr` (0); `_docker-logs.txt` (795), `_docker-pull.log` (347), `_docker-run.log` (65), `_hints.txt` (453), `_targets.txt` (15).
- **`_dispatcher.stdout` (first 10 lines):**
  ```
  [15:11:42] jmx/rmi: 1 targets -> .../evidence/jmx
  [15:11:42] nmap rmi-dumpregistry + rmi-vuln-classloader
  [15:11:42] jmx/rmi dispatcher done.
  ```
- **stderr excerpt:** none.
- **Verdict:** nmap scanned 1099, 7199, 9010, 11099 (closed) and 9999 (open) and the RMI scripts returned no NSE output because `bitnami/jmx-exporter` serves plain HTTP `/metrics`, not RMI. The dispatcher did not cross-check the HTTP surface, so the `rmi_handshake_9999.txt` capture is zero-byte and no `hit:` line was emitted.

### kafka — apache/kafka:latest (substituted from bitnami/kafka:latest)

- **Image digest:** `apache/kafka@sha256:77e3df9054047a88b520d0cc46e16696d3b22022e1d580aeccd2632df6532837` (Kafka 4.3.1)
- **Substitution note:** `bitnami/kafka:latest` returns `manifest unknown` (Bitnami retired the `latest` tag). `apache/kafka:latest` was probed via `docker manifest inspect`, then verified with a one-off `docker run` that showed the broker reaching STARTED on 9092 with no env vars required; `progress.json` and `logs/sweep.log` record the swap. All other alternatives probed (`bitnami/kafka:{3.7.0,3.8,3.9,latest-debian-11}`, `wurstmeister/kafka:latest`, `gettyimages/kafka:latest`, `confluentinc/cp-kafka:7.5.0`) either failed the manifest check or required Zookeeper; `apache/kafka:latest` was the cheapest viable KRaft broker.
- **Evidence emitted:** `_dispatcher.stdout` (238), `_dispatcher.stderr` (0); `_docker-logs.txt` (79 786); `_docker-pull.log` (196), `_docker-run.log` (65), `_hints.txt` (705), `_targets.txt` (15). **No `127.0.0.1*/` subdirectory** because the dispatcher aborted before probing.
- **`_dispatcher.stdout` (first 10 lines):**
  ```
  [15:14:33] kafka: 1 targets -> .../evidence/kafka
  [-] neither kcat nor kafkacat installed — kafka dispatcher cannot probe
  [15:14:33] kafka dispatcher done.
  ```
- **stderr excerpt:** none.
- **Verdict:** Broker was live (`BrokerServer id=1 Transition from STARTING to STARTED`, logged in `_docker-logs.txt`); the dispatcher short-circuited because the host image lacks `kcat`/`kafkacat`. This is a host-tooling gap, not an aranum bug.

### ntp — cturra/ntp:latest

- **Image digest:** `cturra/ntp@sha256:7224d4e7c7833aabbcb7dd70c46c8a8dcccda365314c6db047b9b10403ace3bc`
- **Evidence emitted:** `_dispatcher.stdout` (114), `_dispatcher.stderr` (0); `_docker-logs.txt` (380), `_docker-pull.log` (565), `_docker-run.log` (65), `_targets.txt` (14).
- **`_dispatcher.stdout` (first 10 lines):**
  ```
  [!] enum-ntp.sh refuses to run — set ENUM_RUN_NTP=1 (or use auto-enum.sh --ntp) to enable aggressive UDP probes
  ```
- **stderr excerpt:** none.
- **Verdict:** Dispatcher is behind an opt-in safety gate (`ENUM_RUN_NTP=1`) that the driver does not pass. Container came up but was never queried.

### snmp — polinux/snmpd:latest

- **Image digest:** `polinux/snmpd@sha256:8906f0a75fff1cda426f2c1ae06b16a7c282fd52164f8fd5b2739ac7f1833be1`
- **Evidence emitted:** `_communities.txt` (107), `onesixtyone.txt` (33), `_hosts.txt` (10); `_dispatcher.stdout` (288), `_dispatcher.stderr` (0); `_docker-logs.txt` (31), `_docker-pull.log` (541), `_docker-run.log` (65), `_targets.txt` (14).
- **`_dispatcher.stdout` (first 10 lines):**
  ```
  [15:12:09] snmp: 1 targets -> .../evidence/snmp
  [15:12:09] onesixtyone (community sweep)
  [15:12:16] snmpwalk on accepted communities
  [15:12:16] nmap snmp-info + snmp-sysdescr
  [15:12:16] snmp dispatcher done.
  ```
- **stderr excerpt:** none.
- **Verdict:** `onesixtyone` finished its 17-community scan with zero acceptances against this image on 127.0.0.1:1161 (host-side port map 1161→161/udp); `snmpwalk`/nmap snmp scripts emitted no lines. The container does respond to loopback traffic (`_docker-logs.txt` shows snmpd ready) but none of the default-communities list matched.

### telnet — danielguerra/alpine-telnet:latest (image-unavailable)

- **Evidence emitted:** `_docker-pull.log` (187) only.
- **`_docker-pull.log` (full):**
  ```
  Error response from daemon: pull access denied for danielguerra/alpine-telnet, repository does not exist or may require 'docker login': denied: requested access to the resource is denied
  ```
- **Verdict:** `danielguerra/alpine-telnet` was pulled from Docker Hub by the upstream fixture index but the namespace no longer exists; `linuxserver/telnet`, `tutum/telnet`, `mikenye/telnet:latest`, `balena/alpine-telnetd`, `itsobrien/telnet`, `bytexd/telnet-server:latest`, `ztajovsky/telnet-server`, and `mkenney/telnet-server` were all probed and all returned `manifest unknown`. No image substitution applied — row marked `image-unavailable` per rule.

---

## Gaps surfaced

### §1. Dispatchers that reached the service but emitted no scored hit line

These are the enhancement candidates: the dispatcher probed and captured evidence, but did not translate that evidence into `^(hit|err|crit):` lines, so the driver's grep-based scoring records zero.

| svc | what was captured but not scored |
|---|---|
| ajp | nmap confirms `8009/tcp open ajp13`; no `hit:` for "AJP connector reachable without secretRequired" |
| artifact | `Server: Nexus/3.99.2-01 (COMMUNITY)` header captured in `nexus_http_8081.headers`; no `hit:` for "Nexus Repository fingerprinted". Harbor/Artifactory/registry probes also returned bodies |
| git | TCP/9418 reachable; `git ls-remote` connection-reset recorded in `git_9418.txt`; no `err:` for "git-daemon up, empty repo list" |
| jabber | full XMPP handshake, features, disco, MUC, cert captured; server told the client `host-unknown` — not translated into a `hit:`/`err:` line |
| jmx | nmap confirms `9999/tcp open`; the RMI probes ran, got nothing, and the dispatcher never cross-checked whether the port is HTTP (jmx-exporter) rather than RMI |
| snmp | onesixtyone scanned 17 communities and accepted zero, but the dispatcher does not emit `err:` / summary line for "no community accepted"; nmap `snmp-info`/`snmp-sysdescr` output also unscored |

### §2. Dispatchers that failed for host-tooling / image / policy reasons (not aranum bugs)

| svc | failure | fix lives outside aranum |
|---|---|---|
| ipp | `openprinting/ipp-sample` doesn't exist on public Docker Hub, and none of the probed alternatives did either. Fixture index needs a working IPP server image. |
| telnet | `danielguerra/alpine-telnet` revoked; fixture index needs an in-tree Dockerfile or a different public telnet image (none of the 8 probed alternatives are reachable). |
| kafka | Dispatcher depends on `kcat`/`kafkacat` and the campaign host has neither; the dispatcher reports this clearly, which is correct behaviour. Host image, not dispatcher, is the gap. |
| ntp | Dispatcher is behind an `ENUM_RUN_NTP=1` opt-in gate; the sweep driver does not set it. This is a policy choice (aggressive UDP probing opt-in); to exercise the dispatcher the driver would have to set the env var deliberately. |

---

## Next sprint seeds (≤5 concrete items)

1. **Teach every "CONTRACT + deferred" dispatcher to emit `hit:`/`err:`/`crit:` summary lines** so the driver's scoring matches captured evidence. Anchor: all eight `probed-no-hit` rows above — pick `enum-artifact.sh` first, because the `nexus_http_8081.headers` capture already contains an unambiguous `Server: Nexus/...` banner that should produce `hit:artifact-nexus:v3.99.2-01`.
2. **Thread an opt-in env knob through the sweep driver for `enum-ntp.sh` and any future opt-in dispatchers.** Anchor: `evidence/ntp/_dispatcher.stdout` — the dispatcher's own hint text names `ENUM_RUN_NTP=1`. Add `authorized_opt_in_env` to each row in `progress.json` and have the driver export it before `timeout … bash enum-ntp.sh`.
3. **Give `enum-jmx.sh` an HTTP cross-check.** Anchor: `evidence/jmx/nmap-jmx.nmap` shows `9999/tcp open` against `bitnami/jmx-exporter`; one `curl /metrics` would fingerprint the Prometheus JMX exporter and distinguish it from a real RMI registry, which is the 90 % case on real hosts.
4. **Bundle a vendored IPP + telnet fixture Dockerfile** inside `aranumtoolkit/network/fixtures/` so the sweep stops depending on public images that upstream can delete. Anchor: `evidence/ipp/_docker-pull.log` and `evidence/telnet/_docker-pull.log` — both failed before any probe could start.
5. **Ship a small host-dependency manifest for aranum dispatchers** (`kcat`, `onesixtyone`, `snmpwalk`, nmap, `cupsctl`, etc.) and have `auto-enum.sh --doctor` print `[-]` lines for each missing binary before launching a sweep. Anchor: `evidence/kafka/_dispatcher.stdout` (`neither kcat nor kafkacat installed — kafka dispatcher cannot probe`) is the cleanest example of a dispatcher correctly self-reporting a missing dep; the gap is that the run-up driver has no way to check this before burning a pull + run + wait cycle.
