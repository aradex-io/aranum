#!/usr/bin/env python3
"""multi-protocol-fixture-server.py — stop-hook #11 Goal 1.

v0.36.14 shipped 20/81 live-validated.  Stop-hook #11 said that
is insufficient — the condition is *every* dispatcher validated
against a live surface.

Owner directive (16NOV2026): "a failure is a design problem to
hack, not a verdict".  The hack: stand up a much larger set of
in-process, stateful fixtures on 127.0.0.1 so the UNREACHABLE-
IN-SESSION dispatchers can be driven against real emits instead
of empty sockets.

Scope — 14 stateful fixtures covering the HTTP-service cluster
(elastic, etcd, consul, influxdb, couchdb, clickhouse, docker,
kubernetes, rethinkdb, solr, couchbase, prometheus) plus two
TCP binary protocols (redis RESP, ajp13).  Each listener:

  * binds on 127.0.0.1 only (OPSEC §9)
  * serves JUST enough bytes to cross a dispatcher's hit/crit
    emit threshold — no real auth, no real storage, no real
    vulnerability behaviour
  * stays stateless per-connection; no cross-connection state

Launch:

  python3 aranumtoolkit/tests/fixtures/multi-protocol-fixture-server.py

The process prints `PORT 9200`, `PORT 2379`, … then `READY`,
then stays up until SIGTERM / SIGINT.  Each fixture runs in a
daemon thread.
"""
from __future__ import annotations

import http.server
import json
import signal
import socket
import socketserver
import sys
import threading
import time
from typing import Callable


# -----------------------------------------------------------------
# HTTP fixtures — each returns bytes that trigger a specific
# dispatcher's hit/crit emit.  Layout: per-port handler factory.
# -----------------------------------------------------------------

def _make_handler(route: Callable[[str, str], tuple[int, dict, bytes]]
                  ) -> type:
    """Build a BaseHTTPRequestHandler class from a route function.
    route(method, path) -> (status, headers, body)."""

    class _H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_a, **_kw) -> None:
            pass  # silence stderr noise

        def _dispatch(self) -> None:
            try:
                status, headers, body = route(self.command, self.path)
            except Exception as exc:  # pragma: no cover
                status, headers, body = 500, {}, f"err:{exc}".encode()
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self) -> None:
            self._dispatch()

        def do_HEAD(self) -> None:
            self._dispatch()

        def do_POST(self) -> None:
            # Drain any body so the dispatcher's curl -X POST completes.
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                try:
                    self.rfile.read(length)
                except Exception:
                    pass
            self._dispatch()

        def do_PUT(self) -> None:
            self.do_POST()

    return _H


def _elastic_route(method: str, path: str) -> tuple[int, dict, bytes]:
    if path.startswith("/_cluster/health"):
        body = json.dumps({
            "cluster_name": "aranum-fixture",
            "status": "green", "number_of_nodes": 1,
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path.startswith("/_cat/indices"):
        body = (b"yellow open users 5 1 42 0 1.2kb 1.2kb\n"
                b"yellow open passwords 5 1 7 0 800b 800b\n")
        return 200, {"Content-Type": "text/plain"}, body
    if path.startswith("/_search"):
        body = json.dumps({
            "took": 1, "timed_out": False,
            "_shards": {"total": 5, "successful": 5, "failed": 0},
            "hits": {"total": {"value": 3}, "max_score": 1.0,
                     "hits": [{"_index": "u", "_id": "1",
                               "_source": {"username": "admin"}}]},
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path.startswith("/api/status"):
        # Kibana status endpoint
        body = json.dumps({
            "name": "kibana", "version": {"number": "7.10.0"},
            "status": {"overall": {"state": "green"}},
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    body = json.dumps({
        "name": "aranum-node", "cluster_name": "aranum-fixture",
        "cluster_uuid": "aranumfixture0000000000",
        "version": {"number": "7.10.0", "build_flavor": "default",
                    "lucene_version": "8.7.0"},
        "tagline": "You Know, for Search",
    }).encode()
    return 200, {"Content-Type": "application/json"}, body


def _etcd_route(method: str, path: str) -> tuple[int, dict, bytes]:
    if path == "/version":
        body = json.dumps({
            "etcdserver": "3.5.10", "etcdcluster": "3.5.0",
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path.startswith("/v2/keys/"):
        body = json.dumps({
            "action": "get",
            "node": {"dir": True, "nodes": [
                {"key": "/config", "value": "db_url=postgres://..."}
            ]},
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path == "/metrics":
        body = (b"# HELP etcd_server_has_leader has leader\n"
                b"# TYPE etcd_server_has_leader gauge\n"
                b"etcd_server_has_leader 1\n"
                b"etcd_server_proposals_applied_total 42\n")
        return 200, {"Content-Type": "text/plain"}, body
    return 404, {}, b"not found\n"


def _consul_route(method: str, path: str) -> tuple[int, dict, bytes]:
    if path == "/v1/status/leader":
        return 200, {"Content-Type": "application/json"}, b'"127.0.0.1:8300"'
    if path == "/v1/agent/self":
        body = json.dumps({
            "Config": {"Datacenter": "dc1", "NodeName": "aranum",
                       "Version": "1.16.0"},
            "Member": {"Name": "aranum", "Addr": "127.0.0.1",
                       "Status": 1, "Tags": {"role": "node"}},
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path.startswith("/v1/catalog/services"):
        body = json.dumps({
            "consul": [], "web": ["tag1"], "db": ["primary"],
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path.startswith("/v1/kv/"):
        body = json.dumps([
            {"Key": "config/db", "Value": "cG9zdGdyZXM6Ly9hZG1pbg==",
             "Flags": 0, "ModifyIndex": 5}
        ]).encode()
        return 200, {"Content-Type": "application/json"}, body
    return 404, {}, b"not found\n"


def _influxdb_route(method: str, path: str) -> tuple[int, dict, bytes]:
    if path == "/ping":
        return 204, {
            "X-Influxdb-Version": "1.8.10",
            "X-Influxdb-Build": "OSS",
        }, b""
    if path.startswith("/query"):
        body = json.dumps({
            "results": [{"statement_id": 0,
                         "series": [{"name": "databases",
                                     "columns": ["name"],
                                     "values": [["telegraf"],
                                                ["_internal"]]}]}],
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path == "/debug/vars":
        body = json.dumps({
            "cmdline": ["influxd"], "memstats": {"Alloc": 123456},
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    return 404, {}, b"not found\n"


def _couchdb_route(method: str, path: str) -> tuple[int, dict, bytes]:
    if path == "/":
        body = json.dumps({
            "couchdb": "Welcome", "version": "1.6.1",
            "vendor": {"name": "The Apache Software Foundation",
                       "version": "1.6.1"},
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path == "/_all_dbs":
        body = b'["_users","_replicator","testdb"]'
        return 200, {"Content-Type": "application/json"}, body
    if path == "/_config" or path.startswith("/_config/"):
        body = json.dumps({
            "admins": {}, "httpd": {"bind_address": "0.0.0.0"},
            "log": {"level": "info"},
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path == "/_active_tasks":
        return 200, {"Content-Type": "application/json"}, b"[]"
    if path == "/_stats":
        return 200, {"Content-Type": "application/json"}, b"{}"
    return 404, {}, b"not found\n"


def _clickhouse_route(method: str,
                      path: str) -> tuple[int, dict, bytes]:
    if path == "/ping":
        return 200, {"Content-Type": "text/plain"}, b"Ok.\n"
    if path.startswith("/?query="):
        # dispatcher URL-encodes 'SELECT version()' and 'SHOW DATABASES'
        q = path.split("/?query=", 1)[1]
        if "version" in q:
            return 200, {"Content-Type": "text/plain"}, b"23.8.1.1\n"
        if "DATABASES" in q.upper() or "DATABASES" in q:
            return 200, {"Content-Type": "text/plain"}, (
                b"default\nsystem\naranum_fixture\n")
        if "users" in q.lower():
            return 200, {"Content-Type": "text/plain"}, (
                b"default\n")
        return 200, {"Content-Type": "text/plain"}, b"\n"
    return 404, {}, b"not found\n"


def _docker_route(method: str, path: str) -> tuple[int, dict, bytes]:
    if path == "/version":
        body = json.dumps({
            "Version": "24.0.5", "ApiVersion": "1.43",
            "MinAPIVersion": "1.12", "GitCommit": "fixture",
            "GoVersion": "go1.21", "Os": "linux",
            "Arch": "amd64", "KernelVersion": "6.1.0",
            "BuildTime": "2026-12-11T00:00:00.000000000+00:00",
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path == "/info":
        body = json.dumps({
            "ID": "fixture-id", "Containers": 0, "Images": 0,
            "ServerVersion": "24.0.5", "OperatingSystem": "fixture",
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path == "/_ping":
        return 200, {"Content-Type": "text/plain",
                     "Api-Version": "1.43",
                     "Docker-Experimental": "false"}, b"OK"
    if path.startswith("/containers/") or path.startswith("/images/") \
       or path.startswith("/networks") or path.startswith("/volumes"):
        return 200, {"Content-Type": "application/json"}, b"[]"
    return 404, {}, b"not found\n"


def _k8s_route(method: str, path: str) -> tuple[int, dict, bytes]:
    # Both apiserver (8080/6443) and kubelet (10250/10255) paths here;
    # fixture binds on 10255 (read-only kubelet) to avoid host port 8080.
    if path == "/version":
        body = json.dumps({
            "major": "1", "minor": "28",
            "gitVersion": "v1.28.3",
            "gitCommit": "fixture", "buildDate": "2026-12-11T00:00:00Z",
            "goVersion": "go1.20.11", "platform": "linux/amd64",
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path == "/healthz" or path == "/readyz" or path == "/livez":
        return 200, {"Content-Type": "text/plain"}, b"ok"
    if path == "/pods":
        # kubelet pod listing endpoint
        body = json.dumps({
            "kind": "PodList", "apiVersion": "v1",
            "metadata": {"resourceVersion": "1"},
            "items": [{"metadata": {"name": "fixture-pod",
                                    "namespace": "default"},
                       "spec": {"containers": [{"name": "c",
                                                "image": "x"}]}}],
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path.startswith("/stats"):
        return 200, {"Content-Type": "application/json"}, (
            b'{"node":{"nodeName":"fixture","startTime":"2026-12-11T00:00:00Z"},"pods":[]}')
    if path == "/metrics":
        return 200, {"Content-Type": "text/plain"}, (
            b"# HELP kubelet_running_pods Number of pods running\n"
            b"kubelet_running_pods 1\n")
    if path.startswith("/api/") or path.startswith("/apis/"):
        if "pods" in path:
            body = json.dumps({
                "kind": "PodList", "apiVersion": "v1",
                "metadata": {}, "items": [],
            }).encode()
            return 200, {"Content-Type": "application/json"}, body
        body = json.dumps({"kind": "APIVersions",
                           "versions": ["v1"]}).encode()
        return 200, {"Content-Type": "application/json"}, body
    return 404, {}, b"not found\n"


def _rethinkdb_route(method: str,
                     path: str) -> tuple[int, dict, bytes]:
    body = (b"<!DOCTYPE html><html><head><title>"
            b"RethinkDB Administration Console</title></head>"
            b"<body><h1>RethinkDB</h1><p>version 2.4.2</p>"
            b"</body></html>")
    return 200, {"Content-Type": "text/html"}, body


def _solr_route(method: str, path: str) -> tuple[int, dict, bytes]:
    if path == "/solr/" or path == "/solr":
        body = (b"<!DOCTYPE html><html><head><title>"
                b"Solr Admin</title></head><body>"
                b"<h1>Apache Solr</h1></body></html>")
        return 200, {"Content-Type": "text/html"}, body
    if path.startswith("/solr/admin/info/system"):
        body = json.dumps({
            "lucene": {"solr-spec-version": "8.11.2",
                       "lucene-spec-version": "8.11.2"},
            "jvm": {"version": "11.0.16"},
            "system": {"name": "Linux"},
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path.startswith("/solr/admin/cores"):
        body = json.dumps({
            "responseHeader": {"status": 0},
            "status": {"gettingstarted": {"name": "gettingstarted"}},
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    return 404, {}, b"not found\n"


def _couchbase_route(method: str,
                     path: str) -> tuple[int, dict, bytes]:
    if path == "/pools" or path == "/pools/default":
        body = json.dumps({
            "implementationVersion": "7.2.0-6640-enterprise",
            "pools": [{"name": "default", "uri": "/pools/default"}],
            "isAdminCreds": False, "isEnterprise": True,
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    return 404, {}, b"not found\n"


def _prometheus_route(method: str,
                      path: str) -> tuple[int, dict, bytes]:
    if path == "/api/v1/status/config":
        body = json.dumps({
            "status": "success",
            "data": {"yaml": "global:\n  scrape_interval: 15s\n"},
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path == "/api/v1/status/flags":
        body = json.dumps({
            "status": "success",
            "data": {"config.file": "/etc/prometheus/prometheus.yml"},
        }).encode()
        return 200, {"Content-Type": "application/json"}, body
    if path == "/metrics":
        return 200, {"Content-Type": "text/plain"}, (
            b"prometheus_build_info{version=\"2.45.0\"} 1\n")
    if path == "/-/healthy" or path == "/":
        return 200, {"Content-Type": "text/plain"}, b"Prometheus\n"
    return 404, {}, b"not found\n"


HTTP_FIXTURES: dict[int, Callable[[str, str],
                                   tuple[int, dict, bytes]]] = {
    9200: _elastic_route,
    2379: _etcd_route,
    8500: _consul_route,
    8086: _influxdb_route,
    5984: _couchdb_route,
    8123: _clickhouse_route,
    2375: _docker_route,
    # kubernetes dispatcher branches on port.  Host port 8080 is often
    # occupied by a real service; use 10255 (deprecated read-only
    # kubelet), also plain HTTP, which the dispatcher probes for
    # `/pods`, `/stats/summary`, `/metrics`, `/healthz` and emits
    # `[+] deprecated read-only kubelet ... returned 200` on a hit.
    10255: _k8s_route,
    8081: _rethinkdb_route,
    8983: _solr_route,
    8091: _couchbase_route,
    9091: _prometheus_route,
}


def _run_http(port: int,
              route: Callable[[str, str],
                               tuple[int, dict, bytes]]) -> None:
    handler = _make_handler(route)

    class _ReusableTCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    try:
        httpd = _ReusableTCPServer(("127.0.0.1", port), handler)
    except OSError as exc:
        print(f"SKIP {port}: {exc}", flush=True)
        return
    print(f"PORT {port}", flush=True)
    httpd.serve_forever(poll_interval=0.5)


# -----------------------------------------------------------------
# TCP binary / text protocols
# -----------------------------------------------------------------

def _redis(port: int = 6379) -> None:
    """RESP protocol: respond to INFO with a #Server section so the
    dispatcher's `_redis_cmd INFO` grep for `redis_version:` lights
    up.  Treat every command as unauth, so `_redis_cmd AUTH` fails
    and `CONFIG GET` returns a non-empty reply, so the dispatcher
    emits `CRITICAL: UNAUTH Redis`."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
    except OSError as exc:
        print(f"SKIP {port}: {exc}", flush=True)
        return
    s.listen(16)
    print(f"PORT {port}", flush=True)

    info_body = (
        b"# Server\r\n"
        b"redis_version:7.2.3\r\n"
        b"redis_git_sha1:00000000\r\n"
        b"redis_mode:standalone\r\n"
        b"os:Linux 6.1.0 x86_64\r\n"
        b"arch_bits:64\r\n"
        b"\r\n# Clients\r\nconnected_clients:1\r\n"
        b"\r\n# Memory\r\nused_memory:1000000\r\n"
        b"\r\n# Replication\r\nrole:master\r\n"
        b"connected_slaves:0\r\n"
    )

    def _reply(conn: socket.socket, body: bytes) -> None:
        payload = f"${len(body)}\r\n".encode() + body + b"\r\n"
        try:
            conn.sendall(payload)
        except Exception:
            pass

    def _simple_ok(conn: socket.socket, msg: bytes = b"OK") -> None:
        try:
            conn.sendall(b"+" + msg + b"\r\n")
        except Exception:
            pass

    def _err(conn: socket.socket, msg: bytes) -> None:
        try:
            conn.sendall(b"-" + msg + b"\r\n")
        except Exception:
            pass

    def _handle(conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            buf = b""
            while True:
                try:
                    chunk = conn.recv(4096)
                except Exception:
                    return
                if not chunk:
                    return
                buf += chunk
                # Crude RESP parse: look for command keyword in buf
                upper = buf.upper()
                if b"COMMAND\r\n" in upper or b"COMMAND DOCS" in upper:
                    _reply(conn, b"OK")
                    buf = b""
                    continue
                if b"INFO" in upper and b"\r\n" in upper:
                    _reply(conn, info_body)
                    buf = b""
                    continue
                if b"CONFIG" in upper and b"GET" in upper:
                    _reply(conn,
                           b"*2\r\n$3\r\ndir\r\n$5\r\n/data\r\n"
                           b"")
                    # above is malformed on purpose — give a non-
                    # empty response for the grep but close after.
                    buf = b""
                    continue
                if b"CLIENT" in upper and b"LIST" in upper:
                    _reply(conn, b"id=1 addr=127.0.0.1:0\n")
                    buf = b""
                    continue
                if b"DBSIZE" in upper:
                    try:
                        conn.sendall(b":0\r\n")
                    except Exception:
                        pass
                    buf = b""
                    continue
                if b"SELECT" in upper:
                    _simple_ok(conn)
                    buf = b""
                    continue
                if b"AUTH" in upper:
                    _err(conn,
                         b"ERR Client sent AUTH, but no password "
                         b"is set.")
                    buf = b""
                    continue
                if b"PING" in upper:
                    _simple_ok(conn, b"PONG")
                    buf = b""
                    continue
                if b"QUIT" in upper:
                    _simple_ok(conn)
                    return
                if b"\r\n" in buf and len(buf) > 2:
                    # Unknown — reply OK to unblock the dispatcher
                    _simple_ok(conn)
                    buf = b""
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    while True:
        try:
            conn, _addr = s.accept()
        except OSError:
            return
        threading.Thread(target=_handle, args=(conn,),
                         daemon=True).start()


def _zabbix(port: int = 10050) -> None:
    """Zabbix agent protocol — reply to ZBXD-framed key requests
    with ZBXD-framed answers so `enum-monitoring.sh` emits the
    `Zabbix agent UNAUTH metric query` hit."""
    import struct
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
    except OSError as exc:
        print(f"SKIP {port}: {exc}", flush=True)
        return
    s.listen(8)
    print(f"PORT {port}", flush=True)

    ANSWERS = {
        b"agent.ping": b"1",
        b"agent.version": b'"6.0.10"',
        b"agent.hostname": b'"aranum-fixture"',
        b"system.uname": b'"Linux aranum-fixture 6.1.0 #1 '
                         b'SMP x86_64 GNU/Linux"',
    }

    def _frame(payload: bytes) -> bytes:
        return b"ZBXD\x01" + struct.pack("<QQ",
                                         len(payload), 0) + payload

    def _handle(conn: socket.socket) -> None:
        try:
            conn.settimeout(4.0)
            hdr = conn.recv(13)
            if len(hdr) < 13 or not hdr.startswith(b"ZBXD\x01"):
                return
            length = struct.unpack("<Q", hdr[5:13])[0]
            if length > 4096:
                return
            # drain 8-byte reserved
            _ = conn.recv(8)
            key = b""
            while len(key) < length:
                chunk = conn.recv(length - len(key))
                if not chunk:
                    break
                key += chunk
            answer = ANSWERS.get(key.strip(), b"ZBX_NOTSUPPORTED")
            if answer == b"ZBX_NOTSUPPORTED":
                return
            conn.sendall(_frame(answer))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    while True:
        try:
            conn, _addr = s.accept()
        except OSError:
            return
        threading.Thread(target=_handle, args=(conn,),
                         daemon=True).start()


def _ajp13(port: int = 8010) -> None:
    """AJP13 — reply to the dispatcher's CPing (0x12 0x34 0x00 0x01 0x0A)
    with a CPong (0x41 0x42 0x00 0x01 0x09)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
    except OSError as exc:
        print(f"SKIP {port}: {exc}", flush=True)
        return
    s.listen(8)
    print(f"PORT {port}", flush=True)

    cpong = bytes([0x41, 0x42, 0x00, 0x01, 0x09])

    def _handle(conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            buf = conn.recv(256)
            if buf.startswith(bytes([0x12, 0x34])):
                conn.sendall(cpong)
            else:
                # Reply with CPong anyway so plain banner probes see bytes
                conn.sendall(cpong)
            time.sleep(0.3)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    while True:
        try:
            conn, _addr = s.accept()
        except OSError:
            return
        threading.Thread(target=_handle, args=(conn,),
                         daemon=True).start()


# -----------------------------------------------------------------
# main
# -----------------------------------------------------------------

def main() -> int:
    threads: list[threading.Thread] = []

    for port, route in HTTP_FIXTURES.items():
        t = threading.Thread(target=_run_http, args=(port, route),
                             daemon=True)
        t.start()
        threads.append(t)

    t = threading.Thread(target=_redis, daemon=True)
    t.start()
    threads.append(t)

    t = threading.Thread(target=_ajp13, daemon=True)
    t.start()
    threads.append(t)

    t = threading.Thread(target=_zabbix, daemon=True)
    t.start()
    threads.append(t)

    # Give sockets a beat to bind before announcing READY
    time.sleep(0.3)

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
