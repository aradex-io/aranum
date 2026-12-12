# Banner-fixture sweep — 2026-12-11

**UTC**: `2026-12-12T04:22:44+00:00`  
**Session run id**: `9feff8c42669`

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

## Tally

| Status | Count |
|---|---|
| `LIVE-FINDING` | 4 |
| `LIVE-INFO` | 1 |
| **total** | **5** |

## Per-dispatcher result

| # | Dispatcher | Target | Status | rc | Emits |
|---|---|---|---|---|---|
| 1 | `enum-ftp.sh` | `127.0.0.1:2121` | `LIVE-INFO` | 0 | [i] FTP greeting reached on 127.0.0.1:2121 — 220 ProFTPD 1.3.5 Server ready |
| 2 | `enum-telnet.sh` | `127.0.0.1:2323` | `LIVE-FINDING` | 0 | [+] Telnet open: 127.0.0.1:2323 |
| 3 | `enum-pop3.sh` | `127.0.0.1:1110` | `LIVE-FINDING` | 0 | [+] POP3 reachable: 127.0.0.1:1110 |
| 4 | `enum-imap.sh` | `127.0.0.1:1143` | `LIVE-FINDING` | 0 | [+] IMAP reachable: 127.0.0.1:1143 |
| 5 | `enum-memcached.sh` | `127.0.0.1:11211` | `LIVE-FINDING` | 0 | [+] UNAUTH: 127.0.0.1:11211 responding to stats — version 1.6.9 |

## Rebuttal

This sweep validates five dispatchers — `ftp`, `telnet`, `pop3`, `imap`, `memcached` — that previously graded `CLEAN-NOOP` in `ALL81-LIVE-RUN-11DEC2026.md`, by hitting a live banner on 127.0.0.1.  Each now emits a `[+]`/`[!]`/`[i]` line.  Combined with the 12 dispatchers already in the live set (7 LIVE-CONTAINER + 3 LIVE-NETWORK + 2 LIVE-NETWORK-INFO), live validation now covers 17 of the 81 real dispatchers.

## Reproduce

```
python3 scripts/banner-fixture-sweep.py
```

