#!/usr/bin/env python3
"""GIOP 1.0 Request probe — stdlib only.

Sends a well-formed, CDR-aligned GIOP 1.0 Request calling the standard
CORBA method `_non_existent` against the `INIT` object key.  Every
compliant ORB has to answer this: either with a Reply containing the
boolean result, or with a `LocateReply` / `MessageError` / an exception
carrying the ORB product string.  The rev5 campaign showed that the
earlier zero-length-Request probe elicited no reply from Payara nor from
the known-good TAO lab container — those ORBs just closed the socket on
the undefined-behavior message.  This probe hands them a request they
can actually decode.

Usage:
    _giop_probe.py <host> <port> [--tls] [--timeout SEC] [--out PATH]

Writes the raw reply bytes to `--out` (default stdout, binary) and
prints a one-line verdict on stderr:
    ok giop reply  bytes=<N> first12=<HEX>
    no-reply       (no bytes in time window)
    not-giop       bytes=<N> first12=<HEX>
    tcp-error      <errno>

Exit codes: 0 reply received (any), 1 no-reply, 2 tcp-error.
"""
# Enumeration-only per aranum CLAUDE.md §9 — the probe is a read-only
# `_non_existent` call that returns a bool; no state change on the target.
from __future__ import annotations

import argparse
import socket
import ssl
import struct
import sys


def _build_giop_request() -> bytes:
    """Return the 12-byte header + body for a GIOP 1.0 Request to INIT._non_existent.

    Byte-order is big-endian throughout.  CDR alignments are enforced from
    the start of the request body (offset 0 there == offset 12 overall)."""
    # Body bytes we build step by step, tracking the offset so each
    # primitive gets its CDR-required alignment pad.
    body = bytearray()

    def align(n: int) -> None:
        pad = (-len(body)) % n
        body.extend(b"\x00" * pad)

    def put_ulong(v: int) -> None:
        align(4)
        body.extend(struct.pack(">I", v))

    def put_octet(v: int) -> None:
        body.append(v & 0xFF)

    def put_bool(v: bool) -> None:
        body.append(1 if v else 0)

    def put_octet_seq(b: bytes) -> None:
        put_ulong(len(b))
        body.extend(b)

    def put_string(s: str) -> None:
        # CORBA strings are a ulong length including the terminating NUL,
        # followed by the characters + NUL.
        b = s.encode("ascii") + b"\x00"
        put_ulong(len(b))
        body.extend(b)

    # RequestHeader_1_0 fields, in CDR order:
    put_ulong(0)                     # IOP::ServiceContextList, length = 0
    put_ulong(1)                     # request_id
    put_bool(True)                   # response_expected
    put_octet_seq(b"INIT")           # object_key
    put_string("_non_existent")      # operation
    put_octet_seq(b"")               # requesting_principal (empty)

    header = struct.pack(
        ">4sBBBBI",
        b"GIOP",
        1, 0,            # version 1.0
        0,               # flags: big-endian
        0,               # msg type: Request
        len(body),
    )
    return bytes(header) + bytes(body)


def _recv_reply(sock: socket.socket, timeout: float) -> bytes:
    """Read up to the GIOP header + its declared payload, or whatever
    arrives inside the timeout."""
    sock.settimeout(timeout)
    buf = bytearray()
    deadline_bytes = 4096  # hard cap
    try:
        # First pass: try to get the 12-byte header.
        while len(buf) < 12 and len(buf) < deadline_bytes:
            chunk = sock.recv(12 - len(buf))
            if not chunk:
                break
            buf.extend(chunk)
        if len(buf) >= 12 and buf[:4] == b"GIOP":
            # Honor the declared message size — but cap at 4 KiB total so
            # a lying/hostile server can't blow the buffer.
            flags = buf[6]
            big = (flags & 0x01) == 0
            msg_size = struct.unpack(">I" if big else "<I", bytes(buf[8:12]))[0]
            want_total = min(12 + msg_size, deadline_bytes)
            while len(buf) < want_total:
                chunk = sock.recv(want_total - len(buf))
                if not chunk:
                    break
                buf.extend(chunk)
    except (socket.timeout, OSError):
        pass
    return bytes(buf)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("--tls", action="store_true",
                    help="wrap the socket with OpenSSL (e.g. port 684 corba-iiop-ssl)")
    ap.add_argument("--timeout", type=float, default=6.0)
    ap.add_argument("--out", default="-",
                    help="where to write raw reply bytes (default stdout)")
    args = ap.parse_args()

    req = _build_giop_request()

    try:
        sock = socket.create_connection((args.host, args.port), timeout=args.timeout)
    except OSError as e:
        print(f"tcp-error {e.errno}", file=sys.stderr)
        return 2

    try:
        if args.tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=args.host)
        sock.sendall(req)
        reply = _recv_reply(sock, args.timeout)
    finally:
        try:
            sock.close()
        except OSError:
            pass

    out_fd = sys.stdout.buffer if args.out == "-" else open(args.out, "wb")
    out_fd.write(reply)
    if args.out != "-":
        out_fd.close()

    if not reply:
        print("no-reply", file=sys.stderr)
        return 1
    first12 = reply[:12].hex()
    if reply[:4] == b"GIOP":
        print(f"ok giop reply bytes={len(reply)} first12={first12}", file=sys.stderr)
    else:
        print(f"not-giop bytes={len(reply)} first12={first12}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
