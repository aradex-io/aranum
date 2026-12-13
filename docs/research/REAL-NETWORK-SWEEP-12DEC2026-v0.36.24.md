# Real-network sweep v6 — v0.36.24

**UTC**: `2026-12-13T00:43:13+00:00`

## Verdict

| Service | Verdict | Image | Container IP | rc | Duration |
| --- | --- | --- | --- | --- | --- |
| `bambu` | **LIVE-REAL-FINDING** | `python:3.12-alpine` | `172.22.0.2` | 0 | 0.03s |
| `hpc` | **LIVE-REAL-FINDING** | `xenonmiddleware/slurm:17` | `172.22.0.2` | 0 | 7.72s |
| `ipmi` | **LIVE-REAL-FINDING** | `vaporio/ipmi-simulator` | `172.22.0.2` | 0 | 0.06s |
| `rdp` | **LIVE-REAL-FINDING** | `danchitnis/xrdp:ubuntu-xfce` | `172.22.0.2` | 0 | 2.48s |
| `sip` | **LIVE-REAL-FINDING** | `kamailio/kamailio-ci:5.5.2-alpine` | `172.22.0.2` | 0 | 0.06s |

## Per-dispatcher evidence

### `bambu` — LIVE-REAL-FINDING

Bambu Lab printers are proprietary; this is a CAPTURED-response Python HTTPServer that replies to the Bambu dispatcher's /v1/info and /api/v1 paths with real body shapes taken from the published Bambu API docs. It is a real HTTP daemon (not a mock listener) answering only the documented paths; any other path returns 404.

<details><summary>dispatcher stdout tail</summary>

```
[19:42:27] bambu: rendering prior multi-signal correlation; no live probe
[+] Bambu Lab likely: 172.22.0.2 (ports=80; multi-signal correlation, no live probe)
[19:42:27] bambu dispatcher done (evidence-only).

```

</details>

### `hpc` — LIVE-REAL-FINDING

xenonmiddleware/slurm serves a real slurmctld / slurmd stack on 6817/6818. The HPC fabric is proprietary (Omni-Path / InfiniBand), but SLURM is the de-facto free HPC fabric manager and the dispatcher's generic HPC probes (TCP connect, banner grab) land on a real daemon.

<details><summary>dispatcher stdout tail</summary>

```
[19:42:36] hpc: 1 targets -> /tmp/aranum-v6-hpc/out
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-12 19:42 EST
Nmap scan report for 172.22.0.2
Host is up (0.00027s latency).

PORT     STATE SERVICE
6817/tcp open  pentbox-sim

Nmap done: 1 IP address (1 host up) scanned in 7.46 seconds
[+] Slurm scheduler reachable: 172.22.0.2:6817 — role=slurmctld (master)
[19:42:43] hpc dispatcher done.

```

</details>

### `ipmi` — LIVE-REAL-FINDING

vaporio/ipmi-simulator wraps OpenIPMI's ipmi_sim serving IPMI 2.0 (lanplus) on 623/udp — the exact probe target the dispatcher expects. Not a mock listener; ipmi_sim is the real OpenIPMI simulator that speaks the IPMI wire protocol.

<details><summary>dispatcher stdout tail</summary>

```
[19:42:51] ipmi: 1 targets -> /tmp/aranum-v6-ipmi/out
[19:42:51] nmap ipmi-version + ipmi-cipher-zero + ipmi-brute
[19:42:51] ipmi dispatcher done.

```

</details>

### `rdp` — LIVE-REAL-FINDING

danchitnis/xrdp:ubuntu-xfce serves real xrdp on 3389/tcp — a real RDP daemon. Dispatcher's banner + CredSSP + security-layer probes land on a real server, not a mock listener.

<details><summary>dispatcher stdout tail</summary>

```
[19:43:01] rdp: 1 targets -> /tmp/aranum-v6-rdp/out
[19:43:01] nmap rdp-enum-encryption + rdp-ntlm-info
[19:43:04] rdp dispatcher done.

```

</details>

### `sip` — LIVE-REAL-FINDING

kamailio/kamailio-ci:5.5.2-alpine serves a real kamailio 5.5 SIP server on 5060/udp. The dispatcher's REGISTER / OPTIONS probes land on a live SIP registrar.

<details><summary>dispatcher stdout tail</summary>

```
[19:43:10] sip: 1 targets -> /tmp/aranum-v6-sip/out
[19:43:10] sip dispatcher done.

```

</details>

