#!/usr/bin/env python3
"""test_new_dispatchers_tp.py — true-positive tests for the REVIEW-004 HTTP
dispatchers: each must DETECT its own service (emit the CRITICAL marker) when
pointed at a stub that mimics that service. Complements the FP harness (which
proves dispatchers don't fire on the wrong service). Self-contained http.server
stubs on an ephemeral port — no external deps, skips cleanly if curl is absent.
"""
from __future__ import annotations

import http.server
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
NET = REPO / "aranumtoolkit" / "network"
_REPORT_PATH = NET / "report.py"


def _load_report():
    spec = importlib.util.spec_from_file_location("report_mod_tp", _REPORT_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_R = _load_report()


def _scannable_files(out: Path) -> list[Path]:
    """Every file under `out` the report walker would line-scan, decided by
    report.py's OWN predicates (_SKIP_SCAN_SUFFIXES / _SKIP_SCAN_NAMES) so the
    test tracks the real walker, not a copy of its rules."""
    files = []
    for fp in out.rglob("*"):
        if not fp.is_file():
            continue
        if fp.suffix.lower() in _R._SKIP_SCAN_SUFFIXES:
            continue
        if fp.name in _R._SKIP_SCAN_NAMES:
            continue
        files.append(fp)
    return files


class _ExactRoutes(http.server.BaseHTTPRequestHandler):
    """Exact-path routing (unlike the prefix-matching _Stub): only the listed
    paths return a body; every other path 404s with no body, so a unique body
    sentinel can be confined to exactly the path(s) under test."""

    routes: dict = {}

    def log_message(self, *a):  # quiet
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in self.routes:
            code, body = self.routes[path]
            self.send_response(code)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


def _serve_exact(routes):
    handler = type("HE", (_ExactRoutes,), {"routes": routes})
    srv = http.server.HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _run_http_dispatcher(routes, timeout=120):
    """Run enum-http against an exact-route stub; return (stdout+stderr, out_dir).
    The caller owns `td` via the returned out_dir.parent; use within a
    TemporaryDirectory context."""
    srv, port = _serve_exact(routes)
    td = tempfile.mkdtemp()
    tgt = Path(td) / "t.txt"
    tgt.write_text(f"127.0.0.1:{port}\n")
    out = Path(td) / "out"
    try:
        r = subprocess.run(
            ["bash", str(NET / "enum-http.sh"), "--targets", str(tgt),
             "--output", str(out)],
            capture_output=True, text=True, timeout=timeout,
            env={**os.environ, "NO_COLOR": "1", "NO_NUCLEI": "1"})
    finally:
        srv.shutdown()
        srv.server_close()
    return r.stdout + r.stderr, out


class _Stub(http.server.BaseHTTPRequestHandler):
    routes: dict = {}

    def log_message(self, *a):  # quiet
        pass

    def do_GET(self):
        for prefix, (code, body) in self.routes.items():
            if self.path.startswith(prefix):
                self.send_response(code)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(body)
                return
        self.send_response(404); self.end_headers()


def _serve(routes):
    handler = type("H", (_Stub,), {"routes": routes})
    srv = http.server.HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


@unittest.skipUnless(shutil.which("curl"), "curl required for HTTP dispatcher TP tests")
class TestNewDispatcherTruePositives(unittest.TestCase):
    def _run_dispatcher(self, script, port):
        with tempfile.TemporaryDirectory() as td:
            tgt = Path(td) / "t.txt"; tgt.write_text(f"127.0.0.1:{port}\n")
            out = Path(td) / "out"
            r = subprocess.run(
                ["bash", str(NET / script), "--targets", str(tgt), "--output", str(out)],
                capture_output=True, text=True, timeout=60)
            return r.stdout + r.stderr

    def test_clickhouse_detected(self):
        routes = {
            "/ping": (200, b"Ok.\n"),
            "/?query": (200, b"default\nsystem\n"),
        }
        srv, port = _serve(routes)
        try:
            out = self._run_dispatcher("enum-clickhouse.sh", port)
        finally:
            srv.shutdown()
        self.assertIn("UNAUTH ClickHouse", out, out)

    def test_couchbase_detected(self):
        routes = {"/pools": (200, b'{"implementationVersion":"7.2.0-enterprise","pools":[]}')}
        srv, port = _serve(routes)
        try:
            out = self._run_dispatcher("enum-couchbase.sh", port)
        finally:
            srv.shutdown()
        self.assertIn("UNAUTH Couchbase", out, out)

    def test_elastic_unauth_detected_via_get_not_head(self):
        # REVIEW-020 follow-up (docker validation): Elasticsearch returns 405 for
        # HEAD on its JSON APIs, so a HEAD status-gate misses an unauth cluster.
        # The _Stub implements do_GET only (HEAD -> 501), so this fixture passes
        # ONLY if enum-elastic probes with GET. Verified live: ES 8.11.3 returns
        # HEAD=405 / GET=200 on _cluster/state and _cat/indices.
        routes = {
            "/_cluster/state": (200, b'{"cluster_name":"docker-cluster"}'),
            # dispatcher now requests _cat/indices?format=json (prefix match)
            "/_cat/indices": (200, b'[{"index":"critical-logs","status":"open"}]'),
            "/_cluster/health": (200, b'{"status":"green"}'),
            "/": (200, b'{"version":{"number":"8.11.3"}}'),
        }
        srv, port = _serve(routes)
        try:
            out = self._run_dispatcher("enum-elastic.sh", port)
        finally:
            srv.shutdown()
        self.assertIn("UNAUTH", out, out)
        self.assertIn("_cluster/state", out, out)

    # REVIEW-020 follow-up: these REST/JSON services answer GET but return 405 for
    # HEAD, so a HEAD status-gate missed them (confirmed live: etcd /version
    # HEAD=405/GET=200). The _Stub implements do_GET only (HEAD -> 501), so each
    # passes ONLY if the dispatcher probes with GET.
    def test_etcd_unauth_detected_via_get_not_head(self):
        routes = {
            "/version": (200, b'{"etcdserver":"3.5.12","etcdcluster":"3.5.0"}'),
            "/v2/keys/?recursive=true": (200, b'{"action":"get","node":{"key":"/","dir":true}}'),
            "/v2/keys": (200, b'{"action":"get","node":{"key":"/","dir":true}}'),
        }
        srv, port = _serve(routes)
        try:
            out = self._run_dispatcher("enum-etcd.sh", port)
        finally:
            srv.shutdown()
        self.assertIn("etcd v2 unauth read", out, out)

    def test_etcd_v2_disabled_does_not_false_positive(self):
        # REVIEW-020 follow-up: etcd 3.5 defaults --enable-v2=false (removed in
        # 3.6), so /v2/keys answers HTTP 404 "404 page not found" — a non-empty
        # body with no auth phrase. Requiring 200 + the etcd v2 JSON envelope must
        # keep that from falsely reporting "etcd v2 unauth read". /version is 200
        # (reachable); /v2/keys has no route -> stub 404.
        routes = {"/version": (200, b'{"etcdserver":"3.5.12"}')}
        srv, port = _serve(routes)
        try:
            out = self._run_dispatcher("enum-etcd.sh", port)
        finally:
            srv.shutdown()
        self.assertNotIn("etcd v2 unauth read", out, out)

    def test_docker_daemon_detected_via_get_not_head(self):
        routes = {"/version": (200, b'{"Version":"24.0.7","ApiVersion":"1.43","Os":"linux"}')}
        srv, port = _serve(routes)
        try:
            out = self._run_dispatcher("enum-docker.sh", port)
        finally:
            srv.shutdown()
        self.assertIn("Docker daemon", out, out)

    def test_nats_detected_via_get_not_head(self):
        routes = {"/varz": (200, b'{"server_id":"NABC","version":"2.10.7","port":4222}')}
        srv, port = _serve(routes)
        try:
            out = self._run_dispatcher("enum-nats.sh", port)
        finally:
            srv.shutdown()
        self.assertIn("NATS", out, out)

    def test_http_idrac_not_falsely_detected_on_path_echoing_404(self):
        # REVIEW-020 follow-up: enum-http's Dell iDRAC probe matched the literal
        # "restgui" anywhere in the /restgui/start.html response. A generic 404
        # page that echoes the requested URI (e.g. ZooKeeper's embedded Jetty
        # AdminServer on :8080, seen live) therefore falsely flagged iDRAC. The fix
        # requires a 200 + a real iDRAC marker. Serve a Jetty-style 404 that echoes
        # the path and confirm no false iDRAC detection.
        class _Jetty(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                if self.path == "/":
                    body = b"<html><body>ZooKeeper AdminServer</body></html>"
                    self.send_response(200)
                else:  # Jetty-style 404 echoes the requested URI in the body
                    body = (b"<html><head><title>Error 404 Not Found</title></head>"
                            b"<body><h2>HTTP ERROR 404 Not Found</h2><tr><th>URI:</th>"
                            + self.path.encode() + b"</tr></body></html>")
                    self.send_response(404)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)
        srv = http.server.HTTPServer(("127.0.0.1", 0), _Jetty)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]
        try:
            with tempfile.TemporaryDirectory() as td:
                tgt = Path(td) / "t.txt"; tgt.write_text(f"127.0.0.1:{port}\n")
                out = Path(td) / "out"
                r = subprocess.run(
                    ["bash", str(NET / "enum-http.sh"), "--targets", str(tgt),
                     "--output", str(out)],
                    capture_output=True, text=True, timeout=120,
                    env={**__import__("os").environ, "NO_COLOR": "1", "NO_NUCLEI": "1"})
                combined = r.stdout + r.stderr
        finally:
            srv.shutdown()
        self.assertNotIn("iDRAC", combined, combined)

    def test_http_idrac_restgui_body_not_scanned_into_a_finding(self):
        # Positive side + non-persistence proof (re-review bzazbvkqd F2/F3,
        # superseding the earlier filename-only check). /restgui/start.html returns
        # 200 + a real iDRAC marker and a unique sentinel that ALSO contains the word
        # "CRITICAL". Detection must fire, and because the body is held in memory
        # (never written), the sentinel must appear in NO report-scannable artifact
        # — verified against report.py's own skip predicates, so a regression that
        # wrote the body to a scanned artifact (e.g. capture.txt / idrac_body.txt)
        # would be caught. (A skip-scanned .html is proven separately by the
        # root-body test below.)
        sentinel = "ZZIDRACSENTINELZZ"
        routes = {
            "/restgui/start.html":
                (200, f"<title>iDRAC</title> {sentinel} <span>CRITICAL alarms</span>".encode()),
            "/": (200, b"<html><body>benign login portal</body></html>"),
        }
        combined, out = _run_http_dispatcher(routes)
        try:
            self.assertIn("BMC Dell iDRAC detected", combined)
            leaked = [str(fp) for fp in _scannable_files(out)
                      if sentinel in fp.read_text(errors="replace")]
            self.assertEqual(leaked, [],
                             f"iDRAC restgui body sentinel leaked into scannable artifact(s): {leaked}")
        finally:
            shutil.rmtree(out.parent, ignore_errors=True)

    def test_http_idrac_root_body_html_is_skip_scanned(self):
        # The surviving root-body FP path (re-review bzazbvkqd F1). GET / returns the
        # iDRAC root marker + a unique sentinel + "CRITICAL"; section-7a saves that
        # raw / body to source_*.html. Detection fires off the root marker, the raw
        # body IS persisted as source_*.html (sanity), yet .html is now skip-scanned
        # so the sentinel appears in NO report-scannable artifact. A regression that
        # re-enabled .html scanning — or any other scannable capture of the root
        # body — fails here.
        sentinel = "ZZROOTSENTINELZZ"
        body = (f"<html><head><title>iDRAC</title></head><body>"
                f"Integrated Dell Remote Access Controller {sentinel} "
                f"<span>CRITICAL alarms</span></body></html>").encode()
        routes = {"/": (200, body)}
        combined, out = _run_http_dispatcher(routes)
        try:
            self.assertIn("BMC Dell iDRAC detected", combined)
            html_hits = [fp for fp in out.rglob("source_*.html")
                         if sentinel in fp.read_text(errors="replace")]
            self.assertTrue(html_hits,
                            "expected the raw / body to be persisted as source_*.html")
            leaked = [str(fp) for fp in _scannable_files(out)
                      if sentinel in fp.read_text(errors="replace")]
            self.assertEqual(leaked, [],
                             f"root body sentinel leaked into scannable artifact(s): {leaked}")
        finally:
            shutil.rmtree(out.parent, ignore_errors=True)

    def test_couchdb_admin_party_detected_via_get_not_head(self):
        routes = {
            "/": (200, b'{"couchdb":"Welcome","version":"3.3.3"}'),
            "/_all_dbs": (200, b'["_replicator","_users","secrets"]'),
        }
        srv, port = _serve(routes)
        try:
            out = self._run_dispatcher("enum-couchdb.sh", port)
        finally:
            srv.shutdown()
        self.assertIn("UNAUTH", out, out)
        self.assertIn("admin party", out, out)


if __name__ == "__main__":
    unittest.main()
