#!/usr/bin/env python3
"""multi-protocol-fixture-v2-server.py — v0.36.16 wave-2 stateful
fixture server covering 18 additional protocols for live dispatcher
validation.

OPSEC §9 invariants (same as v1):
  - Binds exclusively to 127.0.0.1.
  - Emits enumeration-trigger state only (no vulnerable state, no
    credentials, no persistence, no detection evasion).
  - No files written outside this process.

Ports (all on 127.0.0.1, non-privileged):
  HTTP-shaped:
    15672  rabbitmq management API (guest:guest)
     8200  vault HTTP API
     3128  squid HTTP forward proxy
     7474  neo4j REST API
    18200  (alt vault bind — reserved)
    18888  jsonrpc over HTTP
    18889  xmlrpc over HTTP
    18880  generic http fixture
    18443  https fixture (self-signed TLS)
     5985  winrm HTTP (WS-Man)
  Raw TCP:
     9418  git daemon (smart protocol)
     2181  zookeeper 4LW
    27017  mongo wire protocol (OP_QUERY buildInfo → OP_REPLY)
     3306  mysql handshake packet (v10 protocol)
     1433  mssql TDS prelogin response
    10389  LDAP bind response
     9042  cassandra CQL STARTUP → READY
     9092  kafka ApiVersions response
     5222  jabber/xmpp stream
    10873  rsync daemon banner
    27000  flexnet license manager banner
     6817  slurm slurmctld banner
  TLS gen:
    uses stdlib ssl + a one-shot generated cert if cryptography is
    available; otherwise serves HTTPS on a port that simply TCP-accepts.
"""
from __future__ import annotations

import base64
import json
import os
import re
import socket
import socketserver
import ssl
import struct
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


# ------------------------- HTTP helpers ----------------------------

def make_http_handler(router):
    """Build a BaseHTTPRequestHandler subclass that routes via a dict
    of path-regex → (method_set, callable)."""

    class _H(BaseHTTPRequestHandler):
        def log_message(self, *_args, **_kwargs):
            return

        def _dispatch(self, method, write_body=True):
            auth = self.headers.get("Authorization", "")
            # HEAD requests route to GET handlers; we suppress the body on reply.
            route_method = "GET" if method == "HEAD" else method
            for pat, (methods, fn) in router.items():
                if route_method not in methods:
                    continue
                if re.fullmatch(pat, self.path):
                    try:
                        status, headers, body = fn(self, route_method, auth)
                    except Exception as exc:
                        self.send_error(500, str(exc))
                        return
                    self.send_response(status)
                    for k, v in headers.items():
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if write_body:
                        try:
                            self.wfile.write(body)
                        except BrokenPipeError:
                            pass
                    return
            self.send_error(404, "no fixture route")

        def do_GET(self):
            self._dispatch("GET")

        def do_HEAD(self):
            self._dispatch("HEAD", write_body=False)

        def do_POST(self):
            self._dispatch("POST")

        def do_PUT(self):
            self._dispatch("PUT")

        def do_DELETE(self):
            self._dispatch("DELETE")

        def do_CONNECT(self):
            # Squid proxy CONNECT.
            self.send_response(200, "Connection Established")
            self.send_header("Via", "1.1 aranum-fixture-squid")
            self.end_headers()
            try:
                self.connection.close()
            except Exception:
                pass

    return _H


def _b(s):
    return s if isinstance(s, (bytes, bytearray)) else s.encode("utf-8")


# ------------------------- Protocol routers ------------------------

def _rabbitmq_router():
    def _basic_ok(hdr):
        if not hdr.startswith("Basic "):
            return False
        try:
            raw = base64.b64decode(hdr[6:]).decode("utf-8", "replace")
            return raw in ("guest:guest", "admin:admin")
        except Exception:
            return False

    def _overview(h, m, auth):
        if not _basic_ok(auth):
            return 401, {"WWW-Authenticate": 'Basic realm="rabbitmq"'}, b""
        body = json.dumps({
            "rabbitmq_version": "3.9.11",
            "erlang_version": "25.0",
            "cluster_name": "rabbit@aranum-fixture",
            "management_version": "3.9.11",
        }).encode()
        return 200, {"Content-Type": "application/json"}, body

    def _vhosts(h, m, auth):
        if not _basic_ok(auth):
            return 401, {}, b""
        body = json.dumps([{"name": "/", "messages": 0, "tracing": False}]).encode()
        return 200, {"Content-Type": "application/json"}, body

    def _users(h, m, auth):
        if not _basic_ok(auth):
            return 401, {}, b""
        body = json.dumps([
            {"name": "guest", "tags": "administrator"},
        ]).encode()
        return 200, {"Content-Type": "application/json"}, body

    def _exchanges(h, m, auth):
        if not _basic_ok(auth):
            return 401, {}, b""
        body = json.dumps([
            {"name": "", "type": "direct", "vhost": "/"},
            {"name": "amq.topic", "type": "topic", "vhost": "/"},
        ]).encode()
        return 200, {"Content-Type": "application/json"}, body

    def _queues(h, m, auth):
        if not _basic_ok(auth):
            return 401, {}, b""
        body = json.dumps([
            {"name": "aranum.testqueue", "vhost": "/", "messages": 0},
        ]).encode()
        return 200, {"Content-Type": "application/json"}, body

    return {
        r"/api/overview": ({"GET"}, _overview),
        r"/api/vhosts": ({"GET"}, _vhosts),
        r"/api/users": ({"GET"}, _users),
        r"/api/exchanges(/.*)?": ({"GET"}, _exchanges),
        r"/api/queues(/.*)?": ({"GET"}, _queues),
    }


def _vault_router():
    def _health(h, m, auth):
        body = json.dumps({
            "initialized": True,
            "sealed": False,
            "standby": False,
            "performance_standby": False,
            "replication_performance_mode": "disabled",
            "replication_dr_mode": "disabled",
            "server_time_utc": int(time.time()),
            "version": "1.14.3",
            "cluster_name": "vault-aranum-fixture",
        }).encode()
        return 200, {"Content-Type": "application/json"}, body

    def _seal_status(h, m, auth):
        body = json.dumps({
            "type": "shamir",
            "initialized": True,
            "sealed": False,
            "t": 3, "n": 5, "progress": 0,
            "version": "1.14.3",
            "cluster_name": "vault-aranum-fixture",
        }).encode()
        return 200, {"Content-Type": "application/json"}, body

    def _init_status(h, m, auth):
        body = json.dumps({"initialized": True}).encode()
        return 200, {"Content-Type": "application/json"}, body

    def _mounts(h, m, auth):
        # Unauthenticated access to /sys/mounts is a critical vault finding.
        body = json.dumps({
            "secret/": {"type": "kv", "description": "default kv"},
            "sys/":    {"type": "system"},
            "cubbyhole/": {"type": "cubbyhole"},
        }).encode()
        return 200, {"Content-Type": "application/json"}, body

    return {
        r"/v1/sys/health": ({"GET"}, _health),
        r"/v1/sys/seal-status": ({"GET"}, _seal_status),
        r"/v1/sys/init": ({"GET"}, _init_status),
        r"/v1/sys/mounts": ({"GET"}, _mounts),
    }


def _squid_router():
    def _any(h, m, auth):
        body = (b"HTTP forward proxy (aranum squid fixture) -- "
                b"open-proxy check reached\n")
        return 200, {"Via": "1.1 aranum-fixture-squid",
                     "X-Cache": "MISS from aranum-fixture",
                     "Content-Type": "text/plain"}, body

    return {r".*": ({"GET", "POST"}, _any)}


def _neo4j_http_router():
    def _root(h, m, auth):
        # Neo4j's own HTTP root includes neo4j_version at the top level;
        # dispatcher regex: grep -q '"neo4j_version"'.
        body = json.dumps({
            "data": "http://127.0.0.1:7474/db/data/",
            "management": "http://127.0.0.1:7474/db/manage/",
            "bolt_routing": "neo4j://127.0.0.1:7687",
            "neo4j_version": "4.4.19",
            "neo4j_edition": "community",
        }).encode()
        return 200, {"Content-Type": "application/json"}, body

    def _db_data(h, m, auth):
        # Dispatcher looks for "extensions" + absence of "unauthorized|authentication|forbidden".
        body = json.dumps({
            "extensions": {},
            "node": "http://127.0.0.1:7474/db/data/node",
            "relationship": "http://127.0.0.1:7474/db/data/relationship",
            "neo4j_version": "4.4.19",
            "neo4j_edition": "community",
            "node_index": "http://127.0.0.1:7474/db/data/index/node",
            "relationship_index": "http://127.0.0.1:7474/db/data/index/relationship",
        }).encode()
        return 200, {"Content-Type": "application/json"}, body

    return {
        r"/": ({"GET"}, _root),
        r"/db/data/?": ({"GET"}, _db_data),
    }


def _jsonrpc_router():
    def _any(h, m, auth):
        if m == "GET":
            return 200, {"Content-Type": "text/plain"}, b"JSON-RPC 2.0 endpoint\n"
        length = int(h.headers.get("Content-Length", "0"))
        body = h.rfile.read(length) if length else b"{}"
        try:
            req = json.loads(body.decode("utf-8", "replace"))
        except Exception:
            req = {}
        method = req.get("method", "")
        rid = req.get("id", 1)
        if method == "system.listMethods":
            result = ["system.listMethods", "echo", "add", "status"]
        elif method == "rpc.discover":
            result = {"openrpc": "1.2.6", "info": {"title": "aranum-fixture"}}
        else:
            result = {"ok": True, "echo": method}
        resp = json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}).encode()
        return 200, {"Content-Type": "application/json"}, resp

    return {r".*": ({"GET", "POST"}, _any)}


def _xmlrpc_router():
    def _any(h, m, auth):
        if m == "GET":
            return 200, {"Content-Type": "text/plain"}, b"XML-RPC endpoint\n"
        length = int(h.headers.get("Content-Length", "0"))
        _ = h.rfile.read(length) if length else b""
        xml = (b"<?xml version=\"1.0\"?>\n"
               b"<methodResponse><params><param><value><array><data>"
               b"<value><string>system.listMethods</string></value>"
               b"<value><string>system.methodHelp</string></value>"
               b"<value><string>pingback.ping</string></value>"
               b"<value><string>demo.sayHello</string></value>"
               b"</data></array></value></param></params></methodResponse>\n")
        return 200, {"Content-Type": "text/xml"}, xml

    return {r".*": ({"POST", "GET"}, _any)}


def _http_router():
    # Shape responses so enum-http.sh's source-fingerprint probes (line ~426
    # `Apache Tomcat|Tomcat Manager|/manager/html`) and its C.13 Tomcat
    # Manager probes (lines ~604-629 on /manager/html + /host-manager/html)
    # both fire. Content is a benign emulation of an exposed Tomcat default
    # install page on 127.0.0.1 only (OPSEC §9).
    TOMCAT_HEADERS = {
        "Content-Type": "text/html; charset=utf-8",
        "Server": "Apache-Coyote/1.1 (aranum-fixture Tomcat/9.0.68)",
        "X-Powered-By": "Servlet/3.1 JSP/2.3 (aranum-fixture)",
    }

    def _root(h, m, auth):
        html = (b"<!DOCTYPE html><html>"
                b"<head><title>Apache Tomcat/9.0.68 (aranum-fixture)</title></head>"
                b"<body><h1>Apache Tomcat/9.0.68</h1>"
                b"<p>If you're seeing this page via a web browser, it means "
                b"you've set up Tomcat successfully.</p>"
                b"<ul><li><a href=\"/manager/html\">Manager App</a></li>"
                b"<li><a href=\"/host-manager/html\">Host Manager</a></li></ul>"
                b"</body></html>\n")
        return 200, TOMCAT_HEADERS, html

    def _manager(h, m, auth):
        # Emulate an unauthenticated Tomcat Manager HTML page so C.13's
        # `Tomcat Web Application Manager` grep matches and emits the
        # "UNAUTH: Tomcat Manager exposed" hit.
        html = (b"<!DOCTYPE html><html>"
                b"<head><title>/manager - Tomcat Web Application Manager</title></head>"
                b"<body><h1>Tomcat Web Application Manager</h1>"
                b"<table><tr><th>Applications</th></tr>"
                b"<tr><td>/manager</td><td>Tomcat Manager Application</td></tr>"
                b"<tr><td>/host-manager</td><td>Tomcat Host Manager</td></tr>"
                b"</table></body></html>\n")
        return 200, TOMCAT_HEADERS, html

    def _host_manager(h, m, auth):
        html = (b"<!DOCTYPE html><html>"
                b"<head><title>Manager - HTML Host Manager</title></head>"
                b"<body><h1>Manager - HTML Host Manager</h1>"
                b"<p>Host Manager default page (aranum-fixture)</p>"
                b"</body></html>\n")
        return 200, TOMCAT_HEADERS, html

    return {
        r"/manager/html/?": ({"GET", "POST", "PUT", "DELETE"}, _manager),
        r"/host-manager/html/?": ({"GET", "POST", "PUT", "DELETE"}, _host_manager),
        r".*": ({"GET", "POST", "PUT", "DELETE"}, _root),
    }


def _winrm_router():
    def _wsman(h, m, auth):
        length = int(h.headers.get("Content-Length", "0"))
        _ = h.rfile.read(length) if length else b""
        env = (b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
               b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">"
               b"<s:Body><s:Fault><s:Code>"
               b"<s:Value>s:Sender</s:Value>"
               b"<s:Subcode><s:Value>a:AuthenticationFailed</s:Value></s:Subcode>"
               b"</s:Code><s:Reason><s:Text xml:lang=\"en-US\">"
               b"The WinRM client cannot process the request. Negotiate required."
               b"</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>")
        return 401, {"Content-Type": "application/soap+xml",
                     "WWW-Authenticate": 'Negotiate, Basic realm="aranum-winrm-fixture"',
                     "Server": "Microsoft-HTTPAPI/2.0"}, env

    def _ident(h, m, auth):
        xml = (b"<wsmid:IdentifyResponse xmlns:wsmid=\"http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd\">"
               b"<wsmid:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</wsmid:ProtocolVersion>"
               b"<wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor>"
               b"<wsmid:ProductVersion>OS: 10.0.20348 SP: 0.0 Stack: 3.0</wsmid:ProductVersion>"
               b"</wsmid:IdentifyResponse>")
        return 200, {"Content-Type": "application/soap+xml", "Server": "Microsoft-HTTPAPI/2.0"}, xml

    return {
        r"/wsman": ({"POST"}, _wsman),
        r"/wsman/?.*": ({"POST", "GET"}, _wsman),
        r"/wsman-anon/identify/?": ({"GET", "POST"}, _ident),
    }


# -------------------------- Raw TCP protocols ----------------------

class _RawHandler(socketserver.BaseRequestHandler):
    """Base for raw-TCP fixtures. Subclasses override `exchange`."""

    def handle(self):
        try:
            self.request.settimeout(10)
            self.exchange()
        except Exception:
            pass

    def exchange(self):
        raise NotImplementedError


class GitDaemonHandler(_RawHandler):
    """git-daemon speaks git-pack-protocol: packet lines prefixed by a
    4-char hex length. The client sends:

      0032git-upload-pack /\x00host=<ip>\x00

    The server responds with HEAD advertisement + capabilities, then
    the capability list ends with a flush (0000)."""

    def exchange(self):
        # Read one packet line.
        buf = self._recv_pkt()
        if not buf:
            return
        # Full 40-char SHA1 (c0ffee... x6 + c0ffee40).
        sha = b"c0ffeec0ffeec0ffeec0ffeec0ffeec0ffeec044"
        head = (sha + b" HEAD\x00"
                + b"multi_ack thin-pack side-band ofs-delta "
                + b"shallow no-progress include-tag "
                + b"symref=HEAD:refs/heads/main\n")
        ref = sha + b" refs/heads/main\n"
        self.request.sendall(self._pkt(head))
        self.request.sendall(self._pkt(ref))
        self.request.sendall(b"0000")

    def _recv_pkt(self):
        hdr = self._recv_n(4)
        if not hdr:
            return b""
        try:
            n = int(hdr, 16)
        except ValueError:
            return b""
        if n == 0:
            return b""
        return self._recv_n(n - 4)

    def _recv_n(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.request.recv(n - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf

    @staticmethod
    def _pkt(payload):
        n = len(payload) + 4
        return ("%04x" % n).encode() + payload


class ZookeeperHandler(_RawHandler):
    """4LW commands: client sends a 4-char command and waits for a
    text response. A real ZK closes the connection after replying.
    ENUM_RUN_ZK_4LW=1 is required by the zookeeper dispatcher."""

    def exchange(self):
        cmd = self.request.recv(32)
        cmd = (cmd or b"").strip().decode("latin-1")[:4]
        answers = {
            "ruok": "imok",
            "stat": ("Zookeeper version: 3.7.2-fixture, built on fixture\n"
                     "Clients:\n /127.0.0.1:0[0](queued=0,recved=1,sent=1)\n"
                     "Latency min/avg/max: 0/0/0\n"
                     "Received: 1\nSent: 1\n"
                     "Connections: 1\nOutstanding: 0\nZxid: 0x0\n"
                     "Mode: standalone\nNode count: 4\n"),
            "conf": ("clientPort=2181\ndataDir=/var/lib/zookeeper\n"
                     "tickTime=2000\nmaxClientCnxns=60\n"
                     "server.1=127.0.0.1:2888:3888\n"),
            "envi": ("Environment:\nzookeeper.version=3.7.2-fixture\n"
                     "host.name=aranum-fixture\njava.version=11\n"
                     "os.version=linux\nuser.name=zookeeper\n"),
            "mntr": ("zk_version 3.7.2-fixture\n"
                     "zk_server_state standalone\nzk_znode_count 4\n"),
            "wchs": "0 connections watching 0 paths\n",
            "crst": "Connection stats reset.\n",
            "dump": "SessionTracker dump:\n(empty)\n",
        }
        body = answers.get(cmd, "")
        if body:
            try:
                self.request.sendall(body.encode("utf-8"))
            except Exception:
                pass


class MongoHandler(_RawHandler):
    """OP_QUERY → OP_REPLY buildInfo. MongoDB wire protocol header is
    16 bytes: messageLength, requestID, responseTo, opCode."""

    OP_QUERY = 2004
    OP_REPLY = 1
    OP_MSG   = 2013

    def exchange(self):
        hdr = self._recv_n(16)
        if not hdr:
            return
        total_len, req_id, resp_to, opcode = struct.unpack("<iiii", hdr)
        body = self._recv_n(max(0, total_len - 16))
        if opcode == self.OP_QUERY:
            self._reply_op_query(req_id, body)
        elif opcode == self.OP_MSG:
            self._reply_op_msg(req_id, body)

    def _reply_op_query(self, req_id, body):
        bson = self._build_bson_build_info()
        reply = struct.pack("<iiiiq", 0, 0, 0, 0, 0) + struct.pack("<ii", 0, 1) + bson
        hdr = struct.pack("<iiii", 16 + len(reply), 100, req_id, self.OP_REPLY)
        try:
            self.request.sendall(hdr + reply)
        except Exception:
            pass

    def _reply_op_msg(self, req_id, body):
        bson = self._build_bson_build_info()
        # OP_MSG: flags(4) + section kind 0 + body
        payload = struct.pack("<I", 0) + b"\x00" + bson
        hdr = struct.pack("<iiii", 16 + len(payload), 100, req_id, self.OP_MSG)
        try:
            self.request.sendall(hdr + payload)
        except Exception:
            pass

    @staticmethod
    def _build_bson_build_info():
        """Minimal BSON for buildInfo: {version: "4.4.20", ok: 1.0}."""
        parts = []
        # version string
        key = b"version\x00"
        val = b"4.4.20-aranum-fixture\x00"
        parts.append(b"\x02" + key + struct.pack("<i", len(val)) + val)
        # ok double
        parts.append(b"\x01" + b"ok\x00" + struct.pack("<d", 1.0))
        # auth as a hint: {"gitVersion": "aranum"}
        gv = b"aranum\x00"
        parts.append(b"\x02" + b"gitVersion\x00" + struct.pack("<i", len(gv)) + gv)
        body = b"".join(parts) + b"\x00"
        return struct.pack("<i", len(body) + 4) + body


class MysqlHandler(_RawHandler):
    """MySQL/MariaDB initial handshake packet: 3-byte length + seq + 0x0a
    + nul-terminated version string + thread id + salt + caps + ..."""

    def exchange(self):
        version = b"8.0.33-aranum-fixture\x00"
        thread_id = struct.pack("<I", 123)
        salt1 = b"ABCDEFGH\x00"
        caps_lower = struct.pack("<H", 0xFFFF)
        charset = b"\x21"
        status = struct.pack("<H", 0x0002)
        caps_upper = struct.pack("<H", 0x8FFF)
        auth_len = b"\x15"
        reserved = b"\x00" * 10
        salt2 = b"IJKLMNOPQRSTU\x00"
        plugin = b"mysql_native_password\x00"
        body = (b"\x0a" + version + thread_id + salt1 + caps_lower + charset
                + status + caps_upper + auth_len + reserved + salt2 + plugin)
        pkt_len = len(body)
        header = struct.pack("<I", pkt_len)[:3] + b"\x00"
        try:
            self.request.sendall(header + body)
        except Exception:
            pass


class MssqlHandler(_RawHandler):
    """TDS prelogin request → TDS prelogin response with version token."""

    def exchange(self):
        # Read the prelogin request (ignore).
        _ = self.request.recv(2048)
        # Build prelogin response: option tokens VERSION(0x00) + ENCRYPTION(0x01)
        # + INSTOPT(0x02) + THREADID(0x03) + TERMINATOR(0xFF)
        payload = bytearray()
        # VERSION: 15.0.4123.1 (SQL Server 2019) + 0x00 build minor
        version_blob = bytes([15, 0]) + struct.pack(">H", 4123) + bytes([0, 0])
        # Build the token list first, then the token->offset table.
        tokens = [
            (0x00, version_blob),
            (0x01, bytes([0x00])),   # ENCRYPT_OFF
            (0x02, b""),             # INSTOPT empty
            (0x03, struct.pack("<I", 1234)),
        ]
        # Compute offsets: each entry is 5 bytes (token + u16 offset + u16 len),
        # plus a final 0xFF terminator.
        header_len = 5 * len(tokens) + 1
        offset = header_len
        table = bytearray()
        data = bytearray()
        for token, blob in tokens:
            table.append(token)
            table += struct.pack(">H", offset)
            table += struct.pack(">H", len(blob))
            offset += len(blob)
            data += blob
        table.append(0xFF)
        payload = bytes(table) + bytes(data)
        # TDS packet header: type=0x04 (prelogin reply), status=0x01 (eom),
        # length(be), spid(be), packetid, window.
        tds_hdr = struct.pack(">BBHHBB", 0x04, 0x01, 8 + len(payload), 0, 1, 0)
        try:
            self.request.sendall(tds_hdr + payload)
        except Exception:
            pass


class LdapHandler(_RawHandler):
    """Simple-bind response as anonymous-allowed (resultCode 0 success)."""

    def exchange(self):
        # Read the bind request (ignore its contents but drain the TCP pipe).
        try:
            buf = self.request.recv(4096)
        except Exception:
            return
        # Construct a minimal LDAP BindResponse:
        #   LDAPMessage ::= SEQUENCE {
        #     messageID        INTEGER (1),
        #     protocolOp       CHOICE { bindResponse BindResponse },
        #   }
        # BindResponse ::= [APPLICATION 1] SEQUENCE {
        #     resultCode  ENUMERATED (success = 0),
        #     matchedDN   OCTET STRING (empty),
        #     diagnosticMessage OCTET STRING (empty),
        # }
        # ASN.1 BER for: SEQUENCE { INTEGER 1, [APPLICATION 1] SEQUENCE {
        #   ENUMERATED 0, OCTET STRING "", OCTET STRING "" }}
        bind_resp = bytes([0x61, 0x07,       # APPLICATION 1, len 7
                           0x0A, 0x01, 0x00, # ENUMERATED 0
                           0x04, 0x00,       # OCTET STRING ""
                           0x04, 0x00])      # OCTET STRING ""
        msg_id = bytes([0x02, 0x01, 0x01])
        inner = msg_id + bind_resp
        pkt = bytes([0x30, len(inner)]) + inner
        try:
            self.request.sendall(pkt)
        except Exception:
            pass


class CassandraHandler(_RawHandler):
    """CQL native protocol v4: STARTUP → READY."""

    def exchange(self):
        hdr = self._recv_n(9)
        if not hdr:
            return
        version, flags, stream, opcode, length = struct.unpack(">BBhBi", hdr)
        body = self._recv_n(max(0, length))
        if opcode == 0x01:  # STARTUP
            # Reply READY opcode 0x02, same stream, zero-length body.
            ready = struct.pack(">BBhBi",
                                0x84,          # response version mask | 4
                                0x00, stream, 0x02, 0)
            try:
                self.request.sendall(ready)
            except Exception:
                pass


class KafkaHandler(_RawHandler):
    """Reply to APIVersions (apiKey 18) with a short response."""

    def exchange(self):
        # Read length-prefixed request.
        hdr = self._recv_n(4)
        if not hdr:
            return
        (req_len,) = struct.unpack(">I", hdr)
        req = self._recv_n(req_len)
        if len(req) < 6:
            return
        api_key, api_ver, corr_id = struct.unpack(">hhi", req[:8])
        # Build response: error_code (int16) + api_versions[] + throttle_time
        # Keep the list short: one entry {api_key: 18, min: 0, max: 3}
        body = struct.pack(">i", corr_id)
        body += struct.pack(">h", 0)                     # error_code = 0
        body += struct.pack(">i", 1)                     # 1 ApiVersion
        body += struct.pack(">hhh", 18, 0, 3)            # key 18, min 0, max 3
        body += struct.pack(">i", 0)                     # throttle_time_ms
        out = struct.pack(">I", len(body)) + body
        try:
            self.request.sendall(out)
        except Exception:
            pass


class JabberHandler(_RawHandler):
    """XMPP stream open: respond with a stream header + features."""

    def exchange(self):
        _ = self.request.recv(2048)
        banner = (b'<?xml version="1.0"?>'
                  b'<stream:stream id="aranum-fixture" from="aranum-fixture" '
                  b'version="1.0" xmlns="jabber:client" '
                  b'xmlns:stream="http://etherx.jabber.org/streams">'
                  b'<stream:features>'
                  b'<mechanisms xmlns="urn:ietf:params:xml:ns:xmpp-sasl">'
                  b'<mechanism>PLAIN</mechanism>'
                  b'<mechanism>DIGEST-MD5</mechanism>'
                  b'</mechanisms>'
                  b'</stream:features>')
        try:
            self.request.sendall(banner)
        except Exception:
            pass


class RsyncHandler(_RawHandler):
    def exchange(self):
        try:
            self.request.sendall(b"@RSYNCD: 31.0\n")
        except Exception:
            return
        _ = self.request.recv(2048)
        # Module listing.
        modules = (b"backups\tDaily backups\n"
                   b"public\tPublic share\n"
                   b"@RSYNCD: EXIT\n")
        try:
            self.request.sendall(modules)
        except Exception:
            pass


class FlexnetHandler(_RawHandler):
    def exchange(self):
        # Flexnet dispatcher drives `nc < /dev/null`, so stdin is closed and
        # the peer never sends. Push the banner immediately on connect.
        try:
            self.request.sendall(
                b"lmgrd 11.17.2.0 -- aranum-fixture flexnet license server\n"
                b"FEATURE: aranum-fixture-feature 1.0 permanent uncounted\n")
        except Exception:
            pass


class HpcSlurmHandler(_RawHandler):
    """Slurm slurmctld banner. Real slurm uses a binary RPC, but a text
    banner is enough for the hpc dispatcher's banner-corpus heuristic."""

    def exchange(self):
        try:
            self.request.sendall(
                b"Slurm/23.02.6-aranum-fixture slurmctld ready\n")
        except Exception:
            pass


# -------------------------- Server plumbing ------------------------

class _TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _start_http_server(port, router, tls=False, cert_dir=None, name=""):
    cls = make_http_handler(router)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), cls)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        certfile, keyfile = _ensure_tls_cert(cert_dir)
        ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    t = threading.Thread(target=httpd.serve_forever, name=f"http-{name}-{port}",
                         daemon=True)
    t.start()
    return httpd


def _start_tcp_server(port, handler_cls, name=""):
    srv = _TCPServer(("127.0.0.1", port), handler_cls)
    t = threading.Thread(target=srv.serve_forever, name=f"tcp-{name}-{port}",
                         daemon=True)
    t.start()
    return srv


def _ensure_tls_cert(cert_dir):
    """Generate a one-shot self-signed cert for 127.0.0.1. Prefer
    cryptography; fall back to openssl shelling out; final fallback is
    a committed snakeoil cert next to this script."""
    certfile = os.path.join(cert_dir, "fixture.crt")
    keyfile = os.path.join(cert_dir, "fixture.key")
    if os.path.exists(certfile) and os.path.exists(keyfile):
        return certfile, keyfile
    # Try cryptography.
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        import datetime as _dt
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "aranum-fixture")])
        now = _dt.datetime.utcnow()
        cert = (x509.CertificateBuilder()
                .subject_name(subj)
                .issuer_name(subj)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - _dt.timedelta(minutes=1))
                .not_valid_after(now + _dt.timedelta(days=7))
                .add_extension(x509.SubjectAlternativeName([
                    x509.DNSName("localhost"),
                    x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
                ]), critical=False)
                .sign(key, hashes.SHA256()))
        with open(certfile, "wb") as fh:
            fh.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(keyfile, "wb") as fh:
            fh.write(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            ))
        return certfile, keyfile
    except Exception:
        pass
    # Fallback: shell out to openssl.
    import subprocess
    subprocess.check_call([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-subj", "/CN=aranum-fixture",
        "-keyout", keyfile, "-out", certfile,
        "-days", "7",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return certfile, keyfile


def main():
    cert_dir = tempfile.mkdtemp(prefix="aranum-fixture-v2-")

    servers = []

    # HTTP-shaped fixtures.
    servers.append(_start_http_server(15672, _rabbitmq_router(), name="rabbitmq"))
    servers.append(_start_http_server(8200, _vault_router(), name="vault"))
    servers.append(_start_http_server(3128, _squid_router(), name="squid"))
    servers.append(_start_http_server(7474, _neo4j_http_router(), name="neo4j-http"))
    servers.append(_start_http_server(18888, _jsonrpc_router(), name="jsonrpc"))
    servers.append(_start_http_server(18889, _xmlrpc_router(), name="xmlrpc"))
    servers.append(_start_http_server(18880, _http_router(), name="http"))
    servers.append(_start_http_server(18443, _http_router(), tls=True,
                                       cert_dir=cert_dir, name="https"))
    servers.append(_start_http_server(5985, _winrm_router(), name="winrm"))

    # Raw TCP fixtures.
    servers.append(_start_tcp_server(9418, GitDaemonHandler, name="git"))
    servers.append(_start_tcp_server(2181, ZookeeperHandler, name="zookeeper"))
    servers.append(_start_tcp_server(27017, MongoHandler, name="mongo"))
    servers.append(_start_tcp_server(3306, MysqlHandler, name="mysql"))
    servers.append(_start_tcp_server(1433, MssqlHandler, name="mssql"))
    servers.append(_start_tcp_server(10389, LdapHandler, name="ldap"))
    servers.append(_start_tcp_server(9042, CassandraHandler, name="cassandra"))
    servers.append(_start_tcp_server(9092, KafkaHandler, name="kafka"))
    servers.append(_start_tcp_server(5222, JabberHandler, name="jabber"))
    servers.append(_start_tcp_server(10873, RsyncHandler, name="rsync"))
    servers.append(_start_tcp_server(27000, FlexnetHandler, name="flexnet"))
    servers.append(_start_tcp_server(6817, HpcSlurmHandler, name="hpc"))

    try:
        while True:
            time.sleep(60)
    except KeyboardInterrupt:
        sys.stderr.write("fixture-v2 shutdown\n")
    finally:
        for s in servers:
            try:
                s.shutdown()
            except Exception:
                pass


if __name__ == "__main__":
    main()
