#!/usr/bin/env python3
"""test_multi_protocol_fixture.py — smoke test for the multi-protocol
fixture server introduced in v0.36.15.

The fixture itself lives at
aranumtoolkit/tests/fixtures/multi-protocol-fixture-server.py and stands
up 14 in-process listeners on 127.0.0.1 ephemeral addresses for live
dispatcher validation (OPSEC §9 — localhost only, enumeration-trigger
state only).

These tests do NOT drive the full dispatcher fleet (that's the job of
scripts/multi-protocol-fixture-sweep.py). They assert:
  1. The fixture script exists and is syntactically valid Python.
  2. The sweep driver script exists and is syntactically valid Python.
  3. Starting the fixture binds every advertised port.
  4. HTTP fixtures return the documented shape on the documented path.

Keep this test fast: no dispatcher invocation, no nmap, no network.
"""
from __future__ import annotations

import json
import os
import py_compile
import socket
import subprocess
import time
import unittest
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FIXTURE = REPO / "aranumtoolkit" / "tests" / "fixtures" / "multi-protocol-fixture-server.py"
SWEEP = REPO / "scripts" / "multi-protocol-fixture-sweep.py"

# Ports the fixture advertises — mirrored from the file header comment.
HTTP_PORTS = {
    9200: ("/", "aranum-fixture"),  # elasticsearch
    2379: ("/version", "etcdserver"),  # etcd
    8500: ("/v1/status/leader", '"'),  # consul (returns a JSON string)
    8086: ("/ping", ""),  # influxdb — 204 No Content
    5984: ("/", "couchdb"),  # couchdb
    8123: ("/ping", "Ok."),  # clickhouse
    2375: ("/version", "Version"),  # docker
    10255: ("/healthz", "ok"),  # kubelet read-only
    8081: ("/", "RethinkDB"),  # rethinkdb
    8983: ("/solr/", "Solr"),  # solr
    8091: ("/pools", "implementationVersion"),  # couchbase
}
TCP_PORTS = [6379, 8010, 10050]  # redis, ajp, zabbix


def _port_free(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", port))
    except OSError:
        return False
    finally:
        s.close()
    return True


class MultiProtocolFixtureTest(unittest.TestCase):

    def test_01_fixture_file_exists(self):
        self.assertTrue(FIXTURE.exists(),
                        f"multi-protocol fixture missing: {FIXTURE}")
        py_compile.compile(str(FIXTURE), doraise=True)

    def test_02_sweep_script_exists(self):
        self.assertTrue(SWEEP.exists(),
                        f"multi-protocol sweep script missing: {SWEEP}")
        py_compile.compile(str(SWEEP), doraise=True)

    def test_03_fixture_binds_and_serves(self):
        # Skip if ANY advertised port is already occupied on the host
        # (common on dev machines with real services running).
        occupied = [p for p in list(HTTP_PORTS.keys()) + TCP_PORTS
                    if not _port_free(p)]
        if occupied:
            self.skipTest(f"ports occupied on host: {occupied}")

        proc = subprocess.Popen(
            ["python3", str(FIXTURE)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            # Give listeners ~2s to come up.
            time.sleep(2.0)
            self.assertIsNone(proc.poll(),
                              "fixture exited early — see stderr")

            # HTTP probe: verify each HTTP port returns the documented
            # anchor somewhere in the response body (or 204 for influxdb).
            for port, (path, anchor) in HTTP_PORTS.items():
                url = f"http://127.0.0.1:{port}{path}"
                try:
                    r = urllib.request.urlopen(url, timeout=3)
                    body = r.read().decode("utf-8", "replace")
                    status = r.status
                except Exception as exc:
                    self.fail(f"HTTP fixture {port} unreachable: {exc}")
                if anchor:
                    self.assertIn(anchor, body,
                                  f"{port}{path} missing anchor {anchor!r}")
                else:
                    self.assertIn(status, (200, 204),
                                  f"{port}{path} unexpected status {status}")

            # TCP probe: just verify the sockets accept a connection.
            for port in TCP_PORTS:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3)
                try:
                    s.connect(("127.0.0.1", port))
                finally:
                    s.close()
        finally:
            try:
                os.killpg(os.getpgid(proc.pid), 15)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), 9)
                except ProcessLookupError:
                    pass


if __name__ == "__main__":
    unittest.main()
