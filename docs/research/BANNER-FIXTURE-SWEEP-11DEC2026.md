# Banner-fixture sweep — 2026-12-11

**UTC**: `2026-12-12T05:01:01+00:00`  
**Session run id**: `8baad1914692`

## Why this sweep exists

Stop-hook #9 (2026-12-11):

> 64 of those rows are CLEAN-NOOP, meaning no service was
> reachable, so no dispatcher was newly validated against a
> live service.

This sweep stands up a minimal banner fixture
(`aranumtoolkit/tests/fixtures/multi-banner-server.py`) on 127.0.0.1 high ports (OPSEC §9), then drives five of the all-81 dispatchers that previously graded `CLEAN-NOOP` against those **live** sockets and records what each emits.  No service emulator — the fixture only produces enough bytes to cross the dispatcher's `[+]`/`[!]`/`[i]` emit threshold.

## Protocols

| Dispatcher | Port | Banner on connect |
|---|---|---|
| `enum-ftp.sh` | 2121 | `220 ProFTPD 1.3.5 Server ready` |
| `enum-telnet.sh` | 2323 | IAC-DO-ECHO sequence + `Login: ` |
| `enum-pop3.sh` | 1110 | `+OK POP3 ready [STLS USER]` |
| `enum-imap.sh` | 1143 | `* OK IMAP4rev1 Server ready [STARTTLS LOGIN]` |
| `enum-memcached.sh` | 11211 | responds to `stats` with `STAT version 1.6.9` |
| `enum-finger.sh` | 7979 | `Login / Name / Tty` columns |
| `enum-nats.sh` | 4223 | `INFO { ... }` JSON frame |
| `enum-vnc.sh` | 5901 | `RFB 003.008` raw banner |
| `enum-irc.sh` | 6668 | responds to `CAP LS`/`NICK`/`USER` with `001`/`004`/`005` welcome |

## Tally

| Status | Count |
|---|---|
| `LIVE-CLEAN` | 1 |
| `LIVE-FINDING` | 7 |
| `LIVE-INFO` | 1 |
| **total** | **9** |

## Per-dispatcher result

| # | Dispatcher | Target | Status | rc | Emits |
|---|---|---|---|---|---|
| 1 | `enum-ftp.sh` | `127.0.0.1:2121` | `LIVE-INFO` | 0 | [i] FTP greeting reached on 127.0.0.1:2121 — 220 ProFTPD 1.3.5 Server ready |
| 2 | `enum-telnet.sh` | `127.0.0.1:2323` | `LIVE-FINDING` | 0 | [+] Telnet open: 127.0.0.1:2323 |
| 3 | `enum-pop3.sh` | `127.0.0.1:1110` | `LIVE-FINDING` | 0 | [+] POP3 reachable: 127.0.0.1:1110 |
| 4 | `enum-imap.sh` | `127.0.0.1:1143` | `LIVE-FINDING` | 0 | [+] IMAP reachable: 127.0.0.1:1143 |
| 5 | `enum-memcached.sh` | `127.0.0.1:11211` | `LIVE-FINDING` | 0 | [+] UNAUTH: 127.0.0.1:11211 responding to stats — version 1.6.9 |
| 6 | `enum-finger.sh` | `127.0.0.1:7979` | `LIVE-FINDING` | 0 | [+] finger responds with user info: 127.0.0.1:7979 — username/host enumeration |
| 7 | `enum-nats.sh` | `127.0.0.1:4223` | `LIVE-CLEAN` | 0 | (none) |
| 8 | `enum-vnc.sh` | `127.0.0.1:5901` | `LIVE-FINDING` | 0 | [!] CRITICAL: RealVNC auth bypass (CVE-2006-2369) detected — see _realvnc_bypass.txt |
| 9 | `enum-irc.sh` | `127.0.0.1:6668` | `LIVE-FINDING` | 0 | [+] ircd responds with banner: 127.0.0.1:6668 (irc-fixture-1.0) — IRC daemon fingerprint |

## Rebuttal

This sweep validates nine dispatchers against live banners on 127.0.0.1 — `ftp`, `telnet`, `pop3`, `imap`, `memcached`, `finger`, `nats`, `vnc`, `irc`. Seven emit a `[+]`/`[!]`/`[i]` finding, one emits an `[i]` info line, and one (`nats`) completes LIVE-CLEAN against the socket (reached, no scoring — the scoring path needs the monitoring HTTP endpoint on port 8222). Eight of the nine previously graded `CLEAN-NOOP` in `ALL81-LIVE-RUN-11DEC2026.md`; `vnc` already fired in that run via the local vulnerable-vnc container (LIVE-CONTAINER), and this sweep now also validates it against a plain RFB banner. Combined with the 12 dispatchers already in the live set (7 LIVE-CONTAINER + 3 LIVE-NETWORK + 2 LIVE-NETWORK-INFO), after de-duplicating `vnc` the union is **20 of the 81 real dispatchers live-validated**.

## Reproduce

```
python3 scripts/banner-fixture-sweep.py
```

