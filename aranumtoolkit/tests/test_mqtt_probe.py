#!/usr/bin/env python3
"""test_mqtt_probe.py — regression for `_mqtt_probe.py` + `enum-mqtt.sh`.

Covers the two live paths that matter to the sweep driver:
  * ok mqtt unauth connack=0 → dispatcher emits `[+] MQTT UNAUTH broker`
    + `[+] MQTT broker version: … — mosquitto version X.Y.Z` when a
    `$SYS/broker/version` PUBLISH arrives.
  * connack-reject code=5    → dispatcher emits `[i] MQTT broker reached on
    … but rejected anon CONNECT (connack-reject code=5)` (reached-info).

Uses a stdlib Python stub broker on loopback (no mosquitto install needed),
so the test is self-contained and cross-platform.
"""
from __future__ import annotations

import os
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
NET = REPO / "aranumtoolkit" / "network"
MQTT_PY = NET / "_mqtt_probe.py"
MQTT_SH = NET / "enum-mqtt.sh"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_listen(port: int, deadline_s: float = 3.0) -> None:
    end = time.time() + deadline_s
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"stub on :{port} never came up")


# ---------------------------------------------------------------------
# Stub MQTT broker — just enough protocol to exercise the two paths.
# ---------------------------------------------------------------------
def _encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _read_varint(sock: socket.socket) -> int:
    mult = 1
    val = 0
    for _ in range(4):
        buf = sock.recv(1)
        if not buf:
            return -1
        d = buf[0]
        val += (d & 0x7F) * mult
        if not (d & 0x80):
            return val
        mult *= 128
    return -1


class _MqttStubHandler(socketserver.BaseRequestHandler):
    """Reply with CONNACK, then on SUBSCRIBE publish one $SYS/broker/version."""

    # Overridden per-instance by the test
    connack_rc = 0
    version = "stub-mqtt 1.2.3"

    def handle(self) -> None:
        sock = self.request
        sock.settimeout(2.0)

        # CONNECT
        hdr = sock.recv(1)
        if not hdr or hdr[0] != 0x10:
            return
        remaining = _read_varint(sock)
        if remaining <= 0:
            return
        _ = sock.recv(remaining)

        # CONNACK: 0x20, remaining-length 2, session-present 0, return_code rc
        sock.sendall(bytes([0x20, 0x02, 0x00, self.connack_rc]))
        if self.connack_rc != 0:
            return

        # SUBSCRIBE
        hdr = sock.recv(1)
        if not hdr or hdr[0] != 0x82:
            return
        remaining = _read_varint(sock)
        if remaining <= 0:
            return
        body = sock.recv(remaining)
        # packet identifier is body[:2]
        pkt_id = body[:2]

        # SUBACK: 0x90, remaining-length 3, pkt_id (2), granted QoS 0
        sock.sendall(bytes([0x90, 0x03]) + pkt_id + bytes([0x00]))

        # PUBLISH $SYS/broker/version → <version>
        topic = b"$SYS/broker/version"
        payload = self.version.encode("utf-8")
        tf = struct.pack(">H", len(topic)) + topic + payload
        pub = bytes([0x30]) + _encode_varint(len(tf)) + tf
        sock.sendall(pub)

        # Let the probe drain quietly
        time.sleep(0.2)


class _ThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _start_stub(connack_rc: int, version: str = "stub-mqtt 1.2.3"):
    port = _free_port()
    handler = type(
        "_H",
        (_MqttStubHandler,),
        {"connack_rc": connack_rc, "version": version},
    )
    srv = _ThreadingTCPServer(("127.0.0.1", port), handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    _wait_listen(port)
    return srv, port


class TestMqttProbe(unittest.TestCase):
    def test_probe_captures_version_on_unauth_broker(self) -> None:
        srv, port = _start_stub(connack_rc=0, version="mosquitto version 2.1.4")
        try:
            with tempfile.NamedTemporaryFile("r", suffix=".txt", delete=False) as out:
                out_path = out.name
            try:
                proc = subprocess.run(
                    [
                        "python3", "-I", str(MQTT_PY),
                        "127.0.0.1", str(port),
                        "--timeout", "3", "--duration", "1",
                        "--max-msgs", "10",
                        "--out", out_path,
                    ],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                self.assertRegex(proc.stderr, r"ok mqtt unauth connack=0 msgs=\d+")
                captured = Path(out_path).read_text(encoding="utf-8")
                # One line per PUBLISH, tab-separated topic+payload.
                self.assertIn("$SYS/broker/version", captured)
                self.assertIn("mosquitto version 2.1.4", captured)
            finally:
                try:
                    os.unlink(out_path)
                except OSError:
                    pass
        finally:
            srv.shutdown()
            srv.server_close()

    def test_probe_reports_connack_reject(self) -> None:
        srv, port = _start_stub(connack_rc=5)
        try:
            proc = subprocess.run(
                [
                    "python3", "-I", str(MQTT_PY),
                    "127.0.0.1", str(port),
                    "--timeout", "3", "--duration", "1",
                ],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(proc.returncode, 1, msg=proc.stderr)
            self.assertIn("connack-reject code=5", proc.stderr)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_dispatcher_emits_unauth_hit_and_version_hit(self) -> None:
        srv, port = _start_stub(connack_rc=0, version="mosquitto version 2.1.4")
        try:
            with tempfile.TemporaryDirectory() as td:
                targets = Path(td) / "targets.txt"
                targets.write_text(f"127.0.0.1:{port}\n", encoding="utf-8")
                outdir = Path(td) / "out"
                outdir.mkdir()
                proc = subprocess.run(
                    [
                        "bash", str(MQTT_SH),
                        "--targets", str(targets),
                        "--output", str(outdir),
                    ],
                    capture_output=True, text=True, timeout=20,
                )
                self.assertIn(f"[+] MQTT UNAUTH broker: 127.0.0.1:{port}", proc.stdout)
                self.assertIn("MQTT broker version:", proc.stdout)
                self.assertIn("mosquitto version 2.1.4", proc.stdout)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_dispatcher_emits_info_reach_on_auth_required(self) -> None:
        srv, port = _start_stub(connack_rc=5)
        try:
            with tempfile.TemporaryDirectory() as td:
                targets = Path(td) / "targets.txt"
                targets.write_text(f"127.0.0.1:{port}\n", encoding="utf-8")
                outdir = Path(td) / "out"
                outdir.mkdir()
                proc = subprocess.run(
                    [
                        "bash", str(MQTT_SH),
                        "--targets", str(targets),
                        "--output", str(outdir),
                    ],
                    capture_output=True, text=True, timeout=20,
                )
                self.assertIn("[i] MQTT broker reached on", proc.stdout)
                self.assertIn("connack-reject code=5", proc.stdout)
                # Must NOT falsely claim an unauth hit.
                self.assertNotIn("[+] MQTT UNAUTH broker", proc.stdout)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
