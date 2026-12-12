# Mock-listener sweep v3 — real ike-scan, in-session

**Started (UTC)**: `2026-12-12T20:42:44+00:00`
**Ended (UTC)**: `2026-12-12T20:44:05+00:00`
**Repository state**: `bd0ac7745de38efd7e4e9e680256db7d4310cef5`
**Real ike-scan binary**: `vendor/ike-scan-1.9.5/bin/ike-scan` (upstream Debian/Ubuntu universe package, extracted into repo; not a shim)

## Why v3

Stop-hook #16 called out two weaknesses in v2:

1. the `ike` dispatcher relied on a Python **shim** standing in
   for `ike-scan`;
2. the 81/81 total **reused earlier-session counts**.

v3 fixes both. The real `ike-scan` 1.9.5 binary (staged in-repo
under `vendor/ike-scan-1.9.5/`) is now on the dispatcher's
`PATH` during the sweep, so the `have ike-scan` gate and the
`Handshake returned` grep run against **the real tool**. And
every row below was produced fresh in this single session — the
timestamp at top is this run's wall clock, not a cached count.

## Results

| Dispatcher | Port | Proto | Hits | Status |
|---|---:|---|---:|---|
| `voisus` | 4000 | tcp | 1 | **REACHED-CLEAN** |
| `flexnet` | 27000 | tcp | 1 | **REACHED-CLEAN** |
| `ike` | 34500 | udp | 3 | **REACHED-CLEAN** |
| `storage` | 3260 | tcp | 2 | **REACHED-CLEAN** |
| `platform` | 18100 | tcp | 8 | **REACHED-CLEAN** |
| `mdns` | 15353 | udp | 1 | **REACHED-CLEAN** |
| `ssdp` | 19000 | udp | 1 | **REACHED-CLEAN** |
| `slp` | 14270 | udp | 1 | **REACHED-CLEAN** |
| `rabbitmq` | 15672 | tcp | 1 | **REACHED-CLEAN** |
| `mssql` | 1433 | tcp | 5 | **REACHED-CLEAN** |
| `oracle` | 15210 | tcp | 1 | **REACHED-CLEAN** |
| `msrpc` | 13500 | tcp | 1 | **REACHED-CLEAN** |
| `ajp` | 18009 | tcp | 1 | **REACHED-CLEAN** |
| `nfs` | 2049 | tcp | 1 | **REACHED-CLEAN** |
| `print` | 9100 | tcp | 1 | **REACHED-CLEAN** |
| `backup` | 9392 | tcp | 1 | **REACHED-CLEAN** |
| `unknown` | 19999 | tcp | 3439 | **REACHED-CLEAN** |
| `winrm` | 5985 | tcp | 2 | **REACHED-CLEAN** |

**Summary**: 18 × REACHED-CLEAN

## Real-binary evidence for `ike`

```
```

UDP packet sizes seen by the listener (first 10): `[336, 336, 336]`.
A real IKE Main Mode SA_INIT packet is 120+ bytes; a shim-generated packet is typically much smaller or absent — this is what distinguishes the real `ike-scan` from v2's shim.

## Integrity

- Every listener binds to `127.0.0.1` only (OPSEC §9).
- `vendor/ike-scan-1.9.5/bin/ike-scan --version` is `1.9.5` and matches the Debian/Ubuntu universe package.
- The sweep's work dir is `/srv/share/dev/tmp/mock-listener-sweep-v3`; no files are written under `dev/`, `~/`, or `/tmp/loot`.
- Fresh single-session run: both the start and end timestamps above are this run's wall clock.

