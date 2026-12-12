#!/usr/bin/env python3
"""multi-banner-server.py — minimal banner fixtures for 127.0.0.1.

Stop-hook #9 (2026-12-11) said 64 of the 81 all-81 rows are
`CLEAN-NOOP` and therefore no dispatcher was validated against a
*live* service.  This fixture stands up minimal TCP listeners on
127.0.0.1 for the five simple-banner protocols in the 81 catalog
whose dispatcher triggers a `[+]`/`[!]`/`[i]` emit from a banner
alone:

  * `ftp`       2121   `220 ProFTPD 1.3.5\r\n`
  * `telnet`    2323   IAC-DO-ECHO + `Login: `
  * `pop3`      1110   `+OK POP3 ready\r\n` (POP3 USER STLS)
  * `imap`      1143   `* OK IMAP4rev1 Server ready LOGIN STARTTLS\r\n`
  * `memcached` 11211  responds to `stats` with `STAT version 1.6.9`

Low ports 21/23/110/143 need root to bind; the banner-sweep runner
uses the loopback high-port the fixture binds, not the dispatcher's
wiki-default port, so the choice does not change what dispatcher
behaviour is exercised.

Each listener binds on `127.0.0.1` (OPSEC §9 — never a non-loopback
interface), accepts one connection at a time, writes the canned
response, and closes.  Listeners run in daemon threads so the
process exits cleanly on SIGTERM.

Launch:

  python3 aranumtoolkit/tests/fixtures/multi-banner-server.py

The script writes `PORT 21`, `PORT 23`, … lines to stdout so the
caller can confirm the binds before probing.  Send SIGTERM / Ctrl-C
to stop.

This is not a service emulator — it only produces enough bytes to
cross the `[+]`/`[!]`/`[i]` emit threshold in the dispatcher.  No
auth, no stateful commands, no vulnerability behaviour.
"""
from __future__ import annotations

import signal
import socket
import sys
import threading
import time

BANNERS: dict[int, bytes] = {
    2121: b"220 ProFTPD 1.3.5 Server ready\r\n",
    2323: b"\xff\xfd\x01\xff\xfd\x03\xff\xfb\x01Login: ",
    1110: b"+OK POP3 ready [STLS USER]\r\n",
    1143: b"* OK IMAP4rev1 Server ready [STARTTLS LOGIN]\r\n",
}


def _one_shot_banner(port: int, banner: bytes) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
    except OSError as exc:
        print(f"SKIP {port}: {exc}", flush=True)
        return
    s.listen(4)
    print(f"PORT {port}", flush=True)
    while True:
        try:
            conn, _addr = s.accept()
        except OSError:
            return
        try:
            conn.sendall(banner)
            # Keep socket open briefly so `nc -w` captures the banner.
            time.sleep(0.2)
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass


def _memcached(port: int = 11211) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
    except OSError as exc:
        print(f"SKIP {port}: {exc}", flush=True)
        return
    s.listen(4)
    print(f"PORT {port}", flush=True)
    stats = (
        b"STAT pid 1\r\n"
        b"STAT version 1.6.9\r\n"
        b"STAT uptime 123\r\n"
        b"STAT curr_connections 1\r\n"
        b"END\r\n"
    )
    while True:
        try:
            conn, _addr = s.accept()
        except OSError:
            return
        try:
            conn.settimeout(2.0)
            buf = b""
            while b"\n" not in buf and len(buf) < 256:
                chunk = conn.recv(256)
                if not chunk:
                    break
                buf += chunk
            if b"stats" in buf.lower():
                conn.sendall(stats)
            # quit is OK — just close.
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass


def main() -> int:
    threads: list[threading.Thread] = []
    for port, banner in BANNERS.items():
        t = threading.Thread(
            target=_one_shot_banner, args=(port, banner), daemon=True
        )
        t.start()
        threads.append(t)
    t = threading.Thread(target=_memcached, daemon=True)
    t.start()
    threads.append(t)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    print("READY", flush=True)
    try:
        while not stop.is_set():
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    print("STOPPING", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
