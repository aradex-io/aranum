#!/usr/bin/env python3
"""MQTT 3.1.1 CONNECT + SUBSCRIBE probe — stdlib only.

Replaces the `mosquitto_sub` dependency that gates `enum-mqtt.sh`.
A host without the `mosquitto-clients` package was invisible to the
sweep until this helper landed; now `enum-mqtt.sh` prefers it when
`python3` is on PATH and falls back to `mosquitto_sub` only on a
python-less host.

Sends an MQTT 3.1.1 CONNECT with clean_session=1 and no credentials;
if the broker returns CONNACK with `return_code == 0` (accepted) it
registers as an unauthenticated broker — a critical misconfiguration.
On success the probe then issues SUBSCRIBE for `$SYS/#` (the standard
broker telemetry tree) and captures up to 50 PUBLISH packets or 5 s
worth of them, whichever comes first, so the dispatcher can extract
broker version / client count / message stats from the stream.

Usage:
    _mqtt_probe.py <host> <port> [--tls] [--timeout SEC]
                                 [--duration SEC] [--max-msgs N]
                                 [--out PATH]

Writes decoded topic/payload pairs to `--out` (default stdout) as
`<topic>\t<payload-as-utf8-or-hex>` lines, one per PUBLISH. Prints
a one-line verdict on stderr:
    ok mqtt unauth connack=0 msgs=<N>
    connack-reject code=<N>              (auth required / id rejected / …)
    not-mqtt bytes=<N> first=<HEX>       (first byte not a CONNACK fixed header)
    no-reply                             (TCP open, no CONNACK within timeout)
    tcp-error <errno>

Exit codes: 0 ok (unauth broker), 1 connack-reject, 2 not-mqtt or no-reply,
3 tcp-error.
"""
# Enumeration-only per aranum CLAUDE.md §9 — the probe is a read-only
# CONNECT + SUBSCRIBE flow. SUBSCRIBE to `$SYS/#` reads broker telemetry
# but writes nothing back to the target. No PUBLISH, no retained writes.
from __future__ import annotations

import argparse
import socket
import ssl
import struct
import sys
import time


CLIENT_ID = "aranum-probe"
TOPIC = "$SYS/#"


def _encode_varint(n: int) -> bytes:
    """MQTT remaining-length varint — 1 to 4 bytes, big-end first."""
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            byte |= 0x80
            out.append(byte)
        else:
            out.append(byte)
            return bytes(out)


def _decode_varint(sock: socket.socket) -> int:
    """Read an MQTT remaining-length varint off the wire."""
    multiplier = 1
    value = 0
    for _ in range(4):
        buf = sock.recv(1)
        if not buf:
            return -1
        digit = buf[0]
        value += (digit & 0x7F) * multiplier
        if digit & 0x80 == 0:
            return value
        multiplier *= 128
    return -1  # malformed (> 4 bytes)


def _build_connect(client_id: str = CLIENT_ID) -> bytes:
    """MQTT 3.1.1 CONNECT with clean_session=1, no creds, keepalive=60."""
    # Variable header
    protocol_name = b"\x00\x04MQTT"       # length-prefixed "MQTT"
    protocol_level = b"\x04"              # MQTT 3.1.1
    connect_flags = b"\x02"               # clean_session=1, no will, no auth
    keep_alive = struct.pack(">H", 60)
    var_header = protocol_name + protocol_level + connect_flags + keep_alive

    # Payload: client ID (length-prefixed)
    cid = client_id.encode("ascii")
    payload = struct.pack(">H", len(cid)) + cid

    body = var_header + payload
    fixed = b"\x10" + _encode_varint(len(body))
    return fixed + body


def _build_subscribe(topic: str = TOPIC, packet_id: int = 1) -> bytes:
    """MQTT 3.1.1 SUBSCRIBE QoS 0 to a single topic filter."""
    pkt_id = struct.pack(">H", packet_id)
    tbytes = topic.encode("utf-8")
    tf = struct.pack(">H", len(tbytes)) + tbytes + b"\x00"  # QoS 0
    body = pkt_id + tf
    # Fixed header: 0x82 (SUBSCRIBE, QoS 1 mandated bit in reserved nibble)
    fixed = b"\x82" + _encode_varint(len(body))
    return fixed + body


def _recv_connack(sock: socket.socket, timeout: float) -> tuple[int, bytes]:
    """Read one CONNACK. Returns (return_code, raw_first_bytes).

    Return code -1 if not MQTT shape, -2 on no-reply."""
    sock.settimeout(timeout)
    try:
        first = sock.recv(1)
        if not first:
            return -2, b""
        if first[0] != 0x20:  # CONNACK fixed header
            return -1, first
        remaining = _decode_varint(sock)
        if remaining < 2:
            return -1, first
        body = b""
        while len(body) < remaining:
            chunk = sock.recv(remaining - len(body))
            if not chunk:
                break
            body += chunk
        if len(body) < 2:
            return -1, first + body
        # body[0] = session-present flag, body[1] = return code
        return body[1], first + body
    except (socket.timeout, OSError):
        return -2, b""


def _recv_publishes(
    sock: socket.socket,
    duration: float,
    max_msgs: int,
) -> list[tuple[str, bytes]]:
    """Capture PUBLISH packets for at most `duration` seconds / max_msgs."""
    deadline = time.monotonic() + duration
    out: list[tuple[str, bytes]] = []
    sock.settimeout(1.0)
    while len(out) < max_msgs and time.monotonic() < deadline:
        try:
            first = sock.recv(1)
            if not first:
                break
            fh = first[0]
            remaining = _decode_varint(sock)
            if remaining <= 0:
                break
            body = b""
            while len(body) < remaining:
                chunk = sock.recv(remaining - len(body))
                if not chunk:
                    break
                body += chunk
            if (fh & 0xF0) != 0x30:  # PUBLISH
                continue
            if len(body) < 2:
                continue
            tlen = struct.unpack(">H", body[:2])[0]
            if len(body) < 2 + tlen:
                continue
            topic = body[2 : 2 + tlen].decode("utf-8", errors="replace")
            # QoS 0 → no packet ID in variable header, so payload is the rest.
            qos = (fh & 0x06) >> 1
            payload_start = 2 + tlen + (2 if qos > 0 else 0)
            payload = body[payload_start:]
            out.append((topic, payload))
        except socket.timeout:
            # keep polling until deadline
            continue
        except OSError:
            break
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--timeout", type=float, default=6.0)
    ap.add_argument("--duration", type=float, default=5.0,
                    help="seconds to listen for PUBLISH packets after SUBSCRIBE")
    ap.add_argument("--max-msgs", type=int, default=50)
    ap.add_argument("--out", default="-")
    args = ap.parse_args()

    try:
        sock = socket.create_connection((args.host, args.port), timeout=args.timeout)
    except OSError as e:
        print(f"tcp-error {e.errno}", file=sys.stderr)
        return 3

    try:
        if args.tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=args.host)

        sock.sendall(_build_connect())
        rc, raw = _recv_connack(sock, args.timeout)
        if rc == -2:
            print("no-reply", file=sys.stderr)
            return 2
        if rc == -1:
            print(f"not-mqtt bytes={len(raw)} first={raw.hex()}", file=sys.stderr)
            return 2
        if rc != 0:
            print(f"connack-reject code={rc}", file=sys.stderr)
            return 1

        # Accepted — subscribe to $SYS/# and capture PUBLISHes.
        sock.sendall(_build_subscribe())
        msgs = _recv_publishes(sock, args.duration, args.max_msgs)
    finally:
        try:
            sock.close()
        except OSError:
            pass

    out_fd = sys.stdout if args.out == "-" else open(args.out, "w", encoding="utf-8")
    for topic, payload in msgs:
        try:
            p = payload.decode("utf-8")
            # Keep payload on one line
            p = p.replace("\n", " ").replace("\r", " ")
        except UnicodeDecodeError:
            p = "hex:" + payload.hex()
        out_fd.write(f"{topic}\t{p}\n")
    if args.out != "-":
        out_fd.close()

    print(f"ok mqtt unauth connack=0 msgs={len(msgs)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
