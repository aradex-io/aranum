#!/usr/bin/env python3
"""test_rpc_smart_fuzz.py — regression for the XML-RPC and JSON-RPC
smart-fuzz introspection pass in enum-xmlrpc.sh / enum-jsonrpc.sh.

Both dispatchers must:
  * classify every discovered method via the shared `rpc_classify`
    helper into SAFE / UNSAFE / CRITICAL / UNKNOWN,
  * raise a `[!!]` crit on every CRITICAL method,
  * emit a classified TSV with one row per method,
  * invoke SAFE methods ONLY when ARANUM_RPC_INVOKE_SAFE=1, and
  * never invoke CRITICAL or UNSAFE methods regardless of opt-in
    (§9 invariant #1: default is enumeration-only).

The tests stand up a stub XML-RPC and a stub JSON-RPC server on
loopback, run the real dispatcher scripts against them, and assert
the above properties on the on-disk artifacts.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import time
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
NET = REPO / "aranumtoolkit" / "network"
XMLRPC_SH = NET / "enum-xmlrpc.sh"
JSONRPC_SH = NET / "enum-jsonrpc.sh"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_listen(port: int, deadline_s: float = 5.0) -> None:
    end = time.time() + deadline_s
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"stub on :{port} never came up")


# ---------------------------------------------------------------------
# XML-RPC stub — SAFE + UNSAFE + CRITICAL + well-known primitives.
# ---------------------------------------------------------------------
_XMLRPC_STUB = r'''
from xmlrpc.server import SimpleXMLRPCServer, SimpleXMLRPCRequestHandler
import sys
PORT = int(sys.argv[1])
class H(SimpleXMLRPCRequestHandler):
    rpc_paths = ("/", "/RPC2", "/xmlrpc", "/xmlrpc.php")
    def log_message(self, fmt, *a): pass
srv = SimpleXMLRPCServer(("127.0.0.1", PORT), requestHandler=H,
                         logRequests=False, allow_none=True)
srv.register_introspection_functions()
srv.register_multicall_functions()
srv.register_function(lambda: "v1", "getVersion")
srv.register_function(lambda: ["a","b"], "listUsers")
srv.register_function(lambda uid: True, "setUser")
srv.register_function(lambda uid: True, "deleteAccount")
srv.register_function(lambda src,tgt: "ok", "pingback.ping")
srv.register_function(lambda u,p: [], "wp.getUsersBlogs")
srv.register_function(lambda: True, "admin.shutdown")
srv.register_function(lambda c: "no", "shell_exec")
srv.serve_forever()
'''


# ---------------------------------------------------------------------
# JSON-RPC stub (OpenRPC) — SAFE + UNSAFE + CRITICAL.
# ---------------------------------------------------------------------
_JSONRPC_STUB = r'''
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json, sys
PORT = int(sys.argv[1])
DOC = {
    "openrpc": "1.2.6",
    "info": {"title": "stub", "version": "0.1.0"},
    "methods": [
        {"name":"eth_blockNumber","params":[],"examples":[{"name":"z","params":[]}]},
        {"name":"net_version","params":[],"examples":[{"name":"z","params":[]}]},
        {"name":"getStatus","params":[]},
        {"name":"setUser","params":[{"name":"uid","required":True,"schema":{"type":"string"}}]},
        {"name":"deleteAccount","params":[{"name":"uid","required":True,"schema":{"type":"string"}}]},
        {"name":"admin_nodeInfo","params":[]},
        {"name":"personal_listAccounts","params":[]},
        {"name":"miner_start","params":[]},
        {"name":"eth_sendTransaction","params":[{"name":"tx","required":True}]},
    ],
}
METHODS = {
    "rpc.discover": lambda p: DOC,
    "eth_blockNumber": lambda p: "0x1",
    "net_version":    lambda p: "1",
    "getStatus":      lambda p: {"ok": True},
    "setUser":        lambda p: True,
    "deleteAccount":  lambda p: True,
    "admin_nodeInfo": lambda p: {"enode":"stub"},
    "personal_listAccounts": lambda p: [],
    "miner_start":    lambda p: True,
    "eth_sendTransaction": lambda p: "0xtx",
}
class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        req = json.loads(body or b"{}")
        mid, meth, params = req.get("id"), req.get("method",""), req.get("params", [])
        if meth in METHODS:
            try:
                r = {"jsonrpc":"2.0","id":mid,"result":METHODS[meth](params)}
            except Exception as e:
                r = {"jsonrpc":"2.0","id":mid,"error":{"code":-32603,"message":str(e)}}
        else:
            r = {"jsonrpc":"2.0","id":mid,"error":{"code":-32601,"message":"not found"}}
        out = json.dumps(r).encode()
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)
srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
srv.serve_forever()
'''


class _StubProcess:
    """Spawn a stub server as a subprocess, kill it on __exit__."""
    def __init__(self, script: str, port: int):
        self.port = port
        with tempfile.NamedTemporaryFile(
                mode="w", suffix=".py", delete=False,
                dir="/tmp", prefix="aranum-stub-") as f:
            f.write(script)
            self._path = Path(f.name)
        self.proc = subprocess.Popen(
            ["python3", "-I", str(self._path), str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        _wait_listen(port)

    def close(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()
        try:
            self._path.unlink(missing_ok=True)
        except TypeError:   # py3.7
            self._path.unlink()

    def __enter__(self): return self
    def __exit__(self, *a): self.close()


def _read_tsv(path: Path) -> list[dict]:
    rows = []
    with path.open() as f:
        header = f.readline().strip().split("\t")
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            vals = line.split("\t")
            while len(vals) < len(header):
                vals.append("")
            rows.append(dict(zip(header, vals)))
    return rows


class TestXmlrpcSmartFuzz(unittest.TestCase):
    def setUp(self):
        self.port = _free_port()
        self.stub = _StubProcess(_XMLRPC_STUB, self.port)
        self.tmp = Path(tempfile.mkdtemp(prefix="aranum-xmlrpc-out-"))
        self.tgt = self.tmp / "tgt.txt"
        self.tgt.write_text(f"127.0.0.1:{self.port}\n")

    def tearDown(self):
        self.stub.close()
        subprocess.run(["rm", "-rf", str(self.tmp)], check=False)

    def _run(self, env_extra: dict | None = None) -> None:
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        r = subprocess.run(
            ["bash", str(XMLRPC_SH),
             "--targets", str(self.tgt),
             "--output", str(self.tmp)],
            env=env, capture_output=True, text=True, timeout=60,
        )
        self.stdout = r.stdout
        self.stderr = r.stderr
        self.assertEqual(r.returncode, 0, r.stderr)

    def _tsv(self) -> list[dict]:
        matches = list((self.tmp / "127.0.0.1").glob(
            f"xmlrpc_{self.port}_*_methods-classified.tsv"))
        self.assertEqual(len(matches), 1, matches)
        return _read_tsv(matches[0])

    def test_default_enumeration_only(self):
        self._run()
        self.assertIn("answered system.listMethods", self.stdout)
        # CRITICAL findings fire for the known-bad names.
        for lit in ("pingback.ping", "wp.getUsersBlogs", "admin.shutdown",
                    "shell_exec", "system.multicall"):
            self.assertIn(lit, self.stdout)
        # Classified TSV has correct verdicts.
        rows = {r["method"]: r["class"] for r in self._tsv()}
        self.assertEqual(rows["getVersion"], "SAFE")
        self.assertEqual(rows["listUsers"], "SAFE")
        self.assertEqual(rows["setUser"], "UNSAFE")
        self.assertEqual(rows["deleteAccount"], "UNSAFE")
        self.assertEqual(rows["pingback.ping"], "CRITICAL")
        self.assertEqual(rows["wp.getUsersBlogs"], "CRITICAL")
        self.assertEqual(rows["admin.shutdown"], "CRITICAL")
        self.assertEqual(rows["shell_exec"], "CRITICAL")
        self.assertEqual(rows["system.multicall"], "CRITICAL")
        # No fuzz dir without opt-in.
        fuzz = list((self.tmp / "127.0.0.1").glob("*_fuzz"))
        self.assertEqual(fuzz, [],
            "fuzz dir should be absent without ARANUM_RPC_INVOKE_SAFE=1")

    def test_opt_in_invokes_only_safe(self):
        self._run({"ARANUM_RPC_INVOKE_SAFE": "1"})
        self.assertIn("smart-fuzz invoked", self.stdout)
        fuzz = list((self.tmp / "127.0.0.1").glob("*_fuzz"))
        self.assertEqual(len(fuzz), 1)
        files = {p.stem for p in fuzz[0].iterdir()}
        # SAFE invoked
        self.assertIn("getVersion", files)
        self.assertIn("listUsers", files)
        # CRITICAL / UNSAFE never invoked, flag or no flag.
        for banned in ("pingback.ping", "wp.getUsersBlogs", "admin.shutdown",
                       "shell_exec", "system.multicall",
                       "setUser", "deleteAccount"):
            self.assertNotIn(banned, files,
                f"{banned} must NEVER be invoked (§9 invariant #1)")


class TestJsonrpcSmartFuzz(unittest.TestCase):
    def setUp(self):
        self.port = _free_port()
        self.stub = _StubProcess(_JSONRPC_STUB, self.port)
        self.tmp = Path(tempfile.mkdtemp(prefix="aranum-jsonrpc-out-"))
        self.tgt = self.tmp / "tgt.txt"
        self.tgt.write_text(f"127.0.0.1:{self.port}\n")

    def tearDown(self):
        self.stub.close()
        subprocess.run(["rm", "-rf", str(self.tmp)], check=False)

    def _run(self, env_extra: dict | None = None) -> None:
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        r = subprocess.run(
            ["bash", str(JSONRPC_SH),
             "--targets", str(self.tgt),
             "--output", str(self.tmp)],
            env=env, capture_output=True, text=True, timeout=60,
        )
        self.stdout = r.stdout
        self.stderr = r.stderr
        self.assertEqual(r.returncode, 0, r.stderr)

    def _tsv(self) -> list[dict]:
        matches = list((self.tmp / "127.0.0.1").glob(
            f"jsonrpc_{self.port}_*_methods-classified.tsv"))
        self.assertEqual(len(matches), 1, matches)
        return _read_tsv(matches[0])

    def test_default_enumeration_only(self):
        self._run()
        self.assertIn("answered introspection (openrpc)", self.stdout)
        for lit in ("admin_nodeInfo", "personal_listAccounts",
                    "miner_start", "eth_sendTransaction"):
            self.assertIn(lit, self.stdout)
        rows = {r["method"]: r["class"] for r in self._tsv()}
        self.assertEqual(rows["eth_blockNumber"], "SAFE")
        self.assertEqual(rows["net_version"], "SAFE")
        self.assertEqual(rows["getStatus"], "SAFE")
        self.assertEqual(rows["setUser"], "UNSAFE")
        self.assertEqual(rows["deleteAccount"], "UNSAFE")
        self.assertEqual(rows["admin_nodeInfo"], "CRITICAL")
        self.assertEqual(rows["personal_listAccounts"], "CRITICAL")
        self.assertEqual(rows["miner_start"], "CRITICAL")
        self.assertEqual(rows["eth_sendTransaction"], "CRITICAL")
        fuzz = list((self.tmp / "127.0.0.1").glob("*_fuzz"))
        self.assertEqual(fuzz, [],
            "fuzz dir should be absent without ARANUM_RPC_INVOKE_SAFE=1")

    def test_opt_in_invokes_only_safe(self):
        self._run({"ARANUM_RPC_INVOKE_SAFE": "1"})
        self.assertIn("smart-fuzz invoked", self.stdout)
        fuzz = list((self.tmp / "127.0.0.1").glob("*_fuzz"))
        self.assertEqual(len(fuzz), 1)
        files = {p.stem for p in fuzz[0].iterdir()}
        self.assertIn("eth_blockNumber", files)
        self.assertIn("net_version", files)
        self.assertIn("getStatus", files)
        for banned in ("admin_nodeInfo", "personal_listAccounts",
                       "miner_start", "eth_sendTransaction",
                       "setUser", "deleteAccount"):
            self.assertNotIn(banned, files,
                f"{banned} must NEVER be invoked (§9 invariant #1)")
        # Spot-check captured responses are real JSON-RPC replies.
        for ok_name in ("eth_blockNumber", "net_version", "getStatus"):
            body = (fuzz[0] / f"{ok_name}.json").read_text()
            d = json.loads(body)
            self.assertIn("result", d,
                f"{ok_name} response should carry a result: {body}")


if __name__ == "__main__":
    unittest.main()
