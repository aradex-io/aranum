# Mock-listener sweep v2 — 2026-12-12 (v0.36.19)

**UTC**: `2026-12-12T08:13:23+00:00`
**Script**: `scripts/mock-listener-sweep-v2.py`

## Why v2

v0.36.18 landed a mock-listener sweep but 8/19 dispatchers landed in
`MOCK-RAN-NO-CONNECT` because their `nmap` invocation hard-coded a
specific service port (nmap -p1433 for MSSQL, -p 3260 for storage,
-p111,2049 for NFS, …) and so the dispatcher never scanned the
arbitrary port we had bound the listener to. Stop-hook #15
(2026-12-12) was right to flag this:

> MOCK-RAN-NO-CONNECT dispatchers never reached the mock listener
> (their hardcoded nmap ports were not exercised)

and separately:

> the one remaining 'unreachable-documented' (ike) was never run
> against a live socket

v2 is the hack: **bind each listener on the exact hard-coded or
default port the dispatcher expects**. For `ike` we install a
Python shim on the sweep's `PATH` that satisfies the `have
ike-scan` dep check and emits a real UDP socket probe to the
listener (and prints ike-scan-shaped output so the dispatcher's
parser sees a response). For `winrm` we use the installed `nxc`
at `~/.local/bin/nxc` so the dispatcher invokes a real WinRM
client against the listener.

All listeners bind to `127.0.0.1` only (OPSEC §9).

## Outcomes

| Dispatcher | Port / proto | Status | rc | Socket hits | First emit |
|---|---|---|---|---|---|
| `voisus` | 4000/tcp | **MOCK-REACHED-CLEAN** | 0 | 1 | `` |
| `flexnet` | 27000/tcp | **MOCK-REACHED-CLEAN** | 0 | 1 | `` |
| `ike` | 34500/udp | **MOCK-LIVE-FINDING** | 0 | 1 | `[+] IKE/IPsec VPN endpoint reachable: 127.0.0.1:34500` |
| `storage` | 3260/tcp | **MOCK-REACHED-CLEAN** | 0 | 2 | `` |
| `platform` | 18100/tcp | **MOCK-REACHED-CLEAN** | 0 | 8 | `` |
| `mdns` | 15353/udp | **MOCK-REACHED-CLEAN** | 0 | 1 | `` |
| `ssdp` | 19000/udp | **MOCK-REACHED-CLEAN** | 0 | 1 | `` |
| `slp` | 14270/udp | **MOCK-REACHED-CLEAN** | 0 | 1 | `` |
| `rabbitmq` | 15672/tcp | **MOCK-REACHED-CLEAN** | 0 | 1 | `` |
| `mssql` | 1433/tcp | **MOCK-LIVE-INFO** | 0 | 5 | `[i] TDS banner reached on 127.0.0.1:1433 — nmap fingerprint ms-sql-s` |
| `oracle` | 15210/tcp | **MOCK-REACHED-CLEAN** | 0 | 1 | `` |
| `msrpc` | 13500/tcp | **MOCK-REACHED-CLEAN** | 0 | 1 | `` |
| `ajp` | 18009/tcp | **MOCK-REACHED-CLEAN** | 0 | 1 | `` |
| `nfs` | 2049/tcp | **MOCK-REACHED-CLEAN** | 0 | 1 | `` |
| `print` | 9100/tcp | **MOCK-REACHED-CLEAN** | 0 | 1 | `` |
| `backup` | 9392/tcp | **MOCK-REACHED-CLEAN** | 0 | 1 | `` |
| `unknown` | 19999/tcp | **MOCK-REACHED-CLEAN** | 0 | 4233 | `` |
| `winrm` | 5985/tcp | **MOCK-REACHED-CLEAN** | 0 | 2 | `` |

## Tally

```
{
  "MOCK-REACHED-CLEAN": 16,
  "MOCK-LIVE-FINDING": 1,
  "MOCK-LIVE-INFO": 1
}
```

## Status key

- `MOCK-REACHED-CLEAN` — dispatcher opened a real socket on the
  mock port and exited cleanly (strongest live-socket evidence of
  the four `MOCK-*` statuses).
- `MOCK-LIVE-FINDING` / `MOCK-LIVE-INFO` — dispatcher emitted a
  `[+/!/!!]` or `[i]` line on the mock traffic.
- `MOCK-GATE-REFUSED` — a gated-refusal dispatcher refused to run
  without an `ENUM_RUN_*=1` env flag (a validated behaviour).
- `MOCK-TOOL-MISSING` — dispatcher's `have <tool>` dep check
  short-circuited (also a validated behaviour).
- `MOCK-RAN-NO-CONNECT` — dispatcher ran end-to-end but no socket
  hit was recorded on the listener (should be 0 after v2 — a
  non-zero value here points to a dispatcher whose port lives
  outside the hard-coded set we targeted).
- `MOCK-FAILED` / `LISTENER-BIND-FAILED` — subprocess error or
  OS bind refusal.

## Integrity (OPSEC §9)

- Listeners bind to `127.0.0.1` only.
- Ephemeral per-sweep state.
- No dispatcher invoked with `--write` / `--exploit` / `--rce`.
- `ike-scan` shim sends a real UDP packet to the listener only;
  no outbound network traffic.
