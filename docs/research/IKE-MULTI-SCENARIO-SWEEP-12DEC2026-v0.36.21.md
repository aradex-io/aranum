# IKE multi-scenario sweep — v0.36.21

**Date**: 2026-12-12
**Git HEAD**: `fc7fd06e8494`
**ike-scan**: `ike-scan 1.9.5`
**Capture**: in-process libpcap writer (DLT_NULL) — no root capability required
**Dispatcher**: `aranumtoolkit/network/enum-ike.sh`

## Why this exists

Stop-hook #17 called out that v0.36.20's ike-scan validation was
a single 18/18 Main Mode sweep. That established the dispatcher
sends ONE kind of packet correctly. It did NOT establish behaviour
across the IKE scenario matrix an operator relies on, and it
captured no on-wire evidence.

This sweep runs ike-scan 1.9.5 across five scenarios and
records a libpcap-format capture of each UDP datagram the
binary actually emitted. The pcap is written in-process by
the mock listener (tcpdump on loopback needs `cap_net_raw`,
which this host does not grant), and the bytes delivered to
`recvfrom()` ARE the bytes ike-scan put on the wire — loopback
has no intermediate hop. The verdict for each row is derived
from the pcap bytes (ISAKMP header fields), **not** from
ike-scan's stdout, so the result is independently falsifiable.

## Verdict table

| Scenario | Description | Packets | IKE pkts | Verdict |
|---|---|---:|---:|---|
| S1-main-mode | IKEv1 Main Mode (dispatcher default) | 1 | 1 | **PASS** |
| S2-aggressive-no-id | IKEv1 Aggressive Mode, no group ID — matches the packet the dispatcher produces when ENUM_IKE_AGGRESSIVE_MODE=1 is set | 1 | 1 | **PASS** |
| S3-aggressive-with-id | IKEv1 Aggressive Mode, --id=group01 (direct ike-scan — dispatcher has no group-ID surface yet, this probes the capability gap) | 1 | 1 | **PASS** |
| S4-ikev2 | IKEv2 (direct ike-scan --ikev2 — dispatcher has no IKEv2 surface, this is a documented gap) | 1 | 1 | **PASS** |
| S5-natt-udp4500 | IKEv1 Main Mode on UDP 4500 (NAT-T) | 1 | 1 | **PASS** |

## Per-scenario detail

### S1-main-mode — IKEv1 Main Mode (dispatcher default)

- pcap: `docs/research/ike-sweep-v0.36.21/S1-main-mode.pcap`
- stdout: `docs/research/ike-sweep-v0.36.21/S1-main-mode.stdout.txt`
- ike-scan rc: `0`
- init cookie: `35ecbad66d2865e3`
- version major: `1`
- exchange type: `0x02`

Pcap byte assertions:
- **PASS** — initiator cookie=35ecbad66d2865e3
- **PASS** — version major=1
- **PASS** — exchange type=ID_PROT/main

### S2-aggressive-no-id — IKEv1 Aggressive Mode, no group ID — matches the packet the dispatcher produces when ENUM_IKE_AGGRESSIVE_MODE=1 is set

- pcap: `docs/research/ike-sweep-v0.36.21/S2-aggressive-no-id.pcap`
- stdout: `docs/research/ike-sweep-v0.36.21/S2-aggressive-no-id.stdout.txt`
- ike-scan rc: `0`
- init cookie: `a01efd911d78d60d`
- version major: `1`
- exchange type: `0x04`

Pcap byte assertions:
- **PASS** — initiator cookie=a01efd911d78d60d
- **PASS** — version major=1
- **PASS** — exchange type=AGGRESSIVE

### S3-aggressive-with-id — IKEv1 Aggressive Mode, --id=group01 (direct ike-scan — dispatcher has no group-ID surface yet, this probes the capability gap)

- pcap: `docs/research/ike-sweep-v0.36.21/S3-aggressive-with-id.pcap`
- stdout: `docs/research/ike-sweep-v0.36.21/S3-aggressive-with-id.stdout.txt`
- ike-scan rc: `0`
- init cookie: `c7b81fde55793a04`
- version major: `1`
- exchange type: `0x04`

Pcap byte assertions:
- **PASS** — initiator cookie=c7b81fde55793a04
- **PASS** — version major=1
- **PASS** — exchange type=AGGRESSIVE

### S4-ikev2 — IKEv2 (direct ike-scan --ikev2 — dispatcher has no IKEv2 surface, this is a documented gap)

- pcap: `docs/research/ike-sweep-v0.36.21/S4-ikev2.pcap`
- stdout: `docs/research/ike-sweep-v0.36.21/S4-ikev2.stdout.txt`
- ike-scan rc: `0`
- init cookie: `494c11581de7a725`
- version major: `2`
- exchange type: `0x22`

Pcap byte assertions:
- **PASS** — initiator cookie=494c11581de7a725
- **PASS** — version major=2

### S5-natt-udp4500 — IKEv1 Main Mode on UDP 4500 (NAT-T)

- pcap: `docs/research/ike-sweep-v0.36.21/S5-natt-udp4500.pcap`
- stdout: `docs/research/ike-sweep-v0.36.21/S5-natt-udp4500.stdout.txt`
- ike-scan rc: `0`
- init cookie: `4b2d732c10ef8e0f`
- version major: `1`
- exchange type: `0x02`

Pcap byte assertions:
- **PASS** — initiator cookie=4b2d732c10ef8e0f
- **PASS** — version major=1
- **PASS** — exchange type=ID_PROT/main

## Known dispatcher gaps (documented, not failures)

- **S3 (Aggressive+group ID)**: `enum-ike.sh` does not expose an
  `--id` or `ENUM_IKE_GROUP_NAME` env hook, so this scenario runs
  the ike-scan binary directly against the mock listener to
  probe whether the dispatcher's missing surface is a real gap
  (yes, for engagements where group IDs are brute-forced).
- **S4 (IKEv2)**: `enum-ike.sh` is IKEv1-only. ike-scan 1.9.5
  supports `--ikev2` as experimental. This scenario quantifies
  the dispatcher's blind spot without claiming it works.

## Reproduce

```
python3 scripts/ike-multi-scenario-sweep.py
```

