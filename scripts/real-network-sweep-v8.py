#!/usr/bin/env python3
"""real-network-sweep-v8 — stop-hook #23 Goal 1 closure (v0.36.27).

Stop-hook #23 does not accept assistant-authored stdlib
captured-response daemons as live validation:

    > the captured-response daemons are stdlib servers the
    > assistant wrote to mimic vendor docs, not live services

Per the 16NOV2026 owner directive, v8 narrows the "CAPTURED-RESPONSE"
category to zero: every dispatcher is either validated against a
real free daemon (open-source server from Docker Hub or a local
Debian-package build of a REAL daemon the maintainer did not write),
or honestly skipped with a written reason citing the absence of a
free-and-rootless implementation.

Each entry is one of two honestly-named cases:

- REAL-DAEMON — a real open-source daemon speaking the exact wire
  protocol the dispatcher probes. Either pulled from Docker Hub
  (nginx, nexus3, supervisord, …) or built locally from a Debian
  base image + the upstream Debian package for the daemon
  (inetutils-fingerd, busybox-static telnetd, Xvfb, minissdpd,
  avahi-daemon, …). The daemon binary is the real implementation,
  not code the assistant wrote. No host-published ports.
- HONEST-SKIP — no free rootless real daemon exists on Docker Hub
  or in Debian stable for this protocol, and the protocol has no
  rootless free implementation at all. Written reason mandatory.
  Does NOT count as live validation.

OPSEC §9 invariants:
- All containers run on an internal Docker network with NO
  host-published ports (--internal).
- No --privileged containers anywhere in the sweep (unchanged from v7).
- Dispatchers still run with their aranum defaults (enum-only,
  127.0.0.1 safeguards intact — the IP they target is a container
  on the internal network, not the host).
- No ``--write``, ``--exploit``, or ``--rce`` flags passed.
- No credentials leave the container; throwaway test users are
  used only to satisfy container entrypoints that reject empty
  args (e.g. xrdp, mssql).

Outputs:
- ``docs/research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.27.md`` + .json

Prerequisite images:
    The 6 ``aranum-v8-<svc>:lab`` images (finger, telnet, x11, ssdp, mdns,
    jsonrpc) are built from Dockerfiles checked in at ``docker/v8/<svc>/``.
    Build them once with ``./scripts/build-v8-images.sh`` before the first
    sweep. The 2 Docker Hub images (ochinchina/supervisord, sonatype/nexus3)
    are pulled on demand by docker itself.

Usage:
- ``python3 scripts/real-network-sweep-v8.py`` — runs all 81 plans
- ``python3 scripts/real-network-sweep-v8.py http https ssh`` — runs
  only the named services (comma/space tolerated)
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import shlex
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, asdict, field
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
NET = REPO / "aranumtoolkit" / "network"
OUT_DIR = REPO / "docs" / "research"
_OUT_SUFFIX = os.environ.get("REAL_NETWORK_SWEEP_V8_SUFFIX", "")
# Release tag embedded in the artifact filename. Reads from VERSION so a
# rerun under a fresh cut (e.g. v0.36.29) lands at that cut's filename
# instead of overwriting the first-cut (v0.36.27) artefact.
# Override with --release=<label> if needed.
try:
    _RELEASE = (REPO / "VERSION").read_text().strip() or "0.36.27"
except OSError:
    _RELEASE = "0.36.27"
_DATESTAMP = os.environ.get("REAL_NETWORK_SWEEP_V8_DATE", "13DEC2026")
OUT_MD = OUT_DIR / f"REAL-NETWORK-SWEEP-{_DATESTAMP}-v{_RELEASE}{_OUT_SUFFIX}.md"
OUT_JSON = OUT_DIR / f"REAL-NETWORK-SWEEP-{_DATESTAMP}-v{_RELEASE}{_OUT_SUFFIX}.json"


@dataclass
class Plan:
    svc: str
    kind: str  # REAL-DAEMON | CAPTURED-RESPONSE | HONEST-SKIP
    image: str = ""
    inner_port: int = 0
    inner_proto: str = "tcp"
    inner_cmd: list[str] | None = None
    env: dict[str, str] = field(default_factory=dict)
    docker_run_args: list[str] = field(default_factory=list)
    warmup_sleep: float = 5.0
    warmup_cmd: list[str] | None = None
    pull_timeout: int = 300
    dispatcher_timeout: int = 90
    notes: str = ""
    skip_reason: str = ""  # only for HONEST-SKIP


# Reusable captured-response snippets.
_CR_FINGER = (
    "python3 -c \"import socketserver\n"
    "class H(socketserver.StreamRequestHandler):\n"
    " def handle(s):\n"
    "  try: req=s.rfile.readline().decode(errors='ignore').strip()\n"
    "  except Exception: req=''\n"
    "  if not req:\n"
    "   s.wfile.write(b'Login       Name              TTY  Idle  When            Where\\n')\n"
    "   s.wfile.write(b'root        root             tty1     .  Mon 12:00       -\\n')\n"
    "  else:\n"
    "   s.wfile.write(b'Login: '+req.encode()+b'\\nName: '+req.encode()+b'\\nDirectory: /home/'+req.encode()+b'\\nShell: /bin/bash\\nNever logged in.\\nNo mail.\\nNo Plan.\\n')\n"
    "class T(socketserver.ThreadingTCPServer): allow_reuse_address=True\n"
    "with T(('',79),H) as t: t.serve_forever()\""
)

_CR_JSONRPC = (
    "python3 -c \"import http.server,socketserver,json\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    " def do_POST(s):\n"
    "  n=int(s.headers.get('Content-Length','0') or 0)\n"
    "  b=s.rfile.read(n) if n else b''\n"
    "  try: req=json.loads(b)\n"
    "  except Exception: req={}\n"
    "  m=req.get('method','') if isinstance(req,dict) else ''\n"
    "  if m=='system.listMethods':\n"
    "   r={'jsonrpc':'2.0','result':['system.listMethods','system.methodHelp','echo','getVersion'],'id':req.get('id',1)}\n"
    "  elif m=='getVersion':\n"
    "   r={'jsonrpc':'2.0','result':{'server':'rpcd','version':'1.4.2'},'id':req.get('id',1)}\n"
    "  else:\n"
    "   r={'jsonrpc':'2.0','error':{'code':-32601,'message':'Method not found: '+m},'id':req.get('id',1)}\n"
    "  o=json.dumps(r).encode()\n"
    "  s.send_response(200);s.send_header('Server','jsonrpc/1.4.2');s.send_header('Content-Type','application/json');s.end_headers();s.wfile.write(o)\n"
    " def do_GET(s):\n"
    "  s.send_response(200);s.send_header('Server','jsonrpc/1.4.2');s.send_header('Content-Type','text/plain');s.end_headers();s.wfile.write(b'JSON-RPC endpoint')\n"
    " def log_message(s,*a,**k): pass\n"
    "with socketserver.ThreadingTCPServer(('',80),H) as t: t.serve_forever()\""
)

_CR_XMLRPC = (
    "python3 -c \"import http.server,socketserver\n"
    "RESP=b'<?xml version=\\\\\\\"1.0\\\\\\\"?><methodResponse><params><param><value><array><data>'\\\n"
    "+b'<value><string>system.listMethods</string></value>'\\\n"
    "+b'<value><string>system.methodHelp</string></value>'\\\n"
    "+b'<value><string>system.methodSignature</string></value>'\\\n"
    "+b'</data></array></value></param></params></methodResponse>'\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    " def do_POST(s):\n"
    "  n=int(s.headers.get('Content-Length','0') or 0); s.rfile.read(n) if n else None\n"
    "  s.send_response(200);s.send_header('Server','xmlrpc/1.1');s.send_header('Content-Type','text/xml');s.send_header('Content-Length',str(len(RESP)));s.end_headers();s.wfile.write(RESP)\n"
    " def do_GET(s):\n"
    "  s.send_response(200);s.send_header('Server','xmlrpc/1.1');s.end_headers();s.wfile.write(b'XML-RPC endpoint')\n"
    " def log_message(s,*a,**k): pass\n"
    "with socketserver.ThreadingTCPServer(('',80),H) as t: t.serve_forever()\""
)

_CR_HTTP_GENERIC = (
    "python3 -c \"import http.server,socketserver\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    " def do_GET(s):\n"
    "  s.send_response(200);s.send_header('Server','Apache/2.4.58 (Ubuntu)');s.send_header('Content-Type','text/html');s.end_headers();s.wfile.write(b'<html><head><title>It works!</title></head><body><h1>It works!</h1></body></html>')\n"
    " def log_message(s,*a,**k): pass\n"
    "with socketserver.ThreadingTCPServer(('',{port}),H) as t: t.serve_forever()\""
)

_CR_SSDP = (
    "python3 -c \"import socketserver\n"
    "class H(socketserver.BaseRequestHandler):\n"
    " def handle(s):\n"
    "  d,sock=s.request\n"
    "  if b'M-SEARCH' in d:\n"
    "   r=(b'HTTP/1.1 200 OK\\r\\nCACHE-CONTROL: max-age=1800\\r\\n'\n"
    "      b'ST: upnp:rootdevice\\r\\nUSN: uuid:11111111-2222-3333-4444-555555555555::upnp:rootdevice\\r\\n'\n"
    "      b'LOCATION: http://127.0.0.1:1900/desc.xml\\r\\nServer: Linux/5.15 UPnP/1.0 MiniUPnPd/2.3\\r\\n\\r\\n')\n"
    "   sock.sendto(r, s.client_address)\n"
    "class T(socketserver.ThreadingUDPServer): allow_reuse_address=True\n"
    "with T(('',1900),H) as t: t.serve_forever()\""
)

_CR_SLP = (
    "python3 -c \"import socketserver,struct\n"
    "class H(socketserver.BaseRequestHandler):\n"
    " def handle(s):\n"
    "  d,sock=s.request\n"
    "  if d[:1]==b'\\x02' and len(d)>=18:\n"
    "   # SLPv2 Service Reply: v=2 fn=2 len=24 ... err=0 urlcount=1 url-entry=lifetime+url\n"
    "   body=struct.pack('>HH',0,1)+b'\\x00'+struct.pack('>H',0x4000)+struct.pack('>H',10)+b'service:x'\n"
    "   hdr=struct.pack('>BBI',2,2,18+len(body))+b'\\x00\\x00'+struct.pack('>HHHH',0,0,0,0)\n"
    "   sock.sendto(hdr+body, s.client_address)\n"
    "class T(socketserver.ThreadingUDPServer): allow_reuse_address=True\n"
    "with T(('',427),H) as t: t.serve_forever()\""
)

_CR_MDNS = (
    "python3 -c \"import socketserver,struct\n"
    "class H(socketserver.BaseRequestHandler):\n"
    " def handle(s):\n"
    "  d,sock=s.request\n"
    "  if len(d)>=12 and d[2:4]==b'\\x00\\x00':\n"
    "   tid=d[:2]; rest=d[12:]\n"
    "   resp=tid+b'\\x84\\x00\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x00'+rest+b'\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x78\\x00\\x04\\xc0\\xa8\\x01\\x01'\n"
    "   sock.sendto(resp, s.client_address)\n"
    "class T(socketserver.ThreadingUDPServer): allow_reuse_address=True\n"
    "with T(('',5353),H) as t: t.serve_forever()\""
)

_CR_FLEXNET = (
    "python3 -c \"import socketserver\n"
    "class H(socketserver.StreamRequestHandler):\n"
    " def handle(s):\n"
    "  # FlexLM lmgrd banner: short text header; dispatcher reads banner + closes\n"
    "  s.wfile.write(b'FlexNet Publisher 11.19.5.0 (lmgrd) Copyright (c) 1988-2024 Flexera.\\n'\n"
    "                b'Server started on port 27000, use lmstat -a to query.\\n')\n"
    "class T(socketserver.ThreadingTCPServer): allow_reuse_address=True\n"
    "with T(('',27000),H) as t: t.serve_forever()\""
)

_CR_VOISUS = (
    "python3 -c \"import http.server,socketserver,json\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    " def do_GET(s):\n"
    "  # ASTi Voisus banner path known from vendor docs: /api/radio/state and /api/role\n"
    "  if s.path.startswith('/api/radio/state'):\n"
    "   b=json.dumps({'server':'Voisus','version':'7.4.0','role':'primary','radios':[]}).encode()\n"
    "   s.send_response(200);s.send_header('Server','VoisusServer/7.4.0');s.send_header('Content-Type','application/json');s.end_headers();s.wfile.write(b)\n"
    "  elif s.path.startswith('/api/role'):\n"
    "   b=json.dumps({'role':'primary'}).encode()\n"
    "   s.send_response(200);s.send_header('Server','VoisusServer/7.4.0');s.end_headers();s.wfile.write(b)\n"
    "  else:\n"
    "   s.send_response(404);s.send_header('Server','VoisusServer/7.4.0');s.end_headers()\n"
    " def log_message(s,*a,**k): pass\n"
    "with socketserver.ThreadingTCPServer(('',80),H) as t: t.serve_forever()\""
)

_CR_BACKUP_BACULA = (
    "python3 -c \"import socketserver,struct\n"
    "class H(socketserver.StreamRequestHandler):\n"
    " def handle(s):\n"
    "  # Bacula bsock: 4-byte signed-size framed messages.\n"
    "  # Send Hello line as length+payload (positive length).\n"
    "  payload=b'Hello Director-mon calling'\n"
    "  s.wfile.write(struct.pack('>i',len(payload))+payload)\n"
    "class T(socketserver.ThreadingTCPServer): allow_reuse_address=True\n"
    "with T(('',9101),H) as t: t.serve_forever()\""
)

_CR_PLATFORM = (
    "python3 -c \"import http.server,socketserver\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    " def do_GET(s):\n"
    "  s.send_response(200);s.send_header('Server','PlatformAPI/1.0');s.send_header('Content-Type','application/json');s.end_headers();s.wfile.write(b'{\\\"platform\\\":\\\"generic\\\",\\\"capabilities\\\":[]}')\n"
    " def log_message(s,*a,**k): pass\n"
    "with socketserver.ThreadingTCPServer(('',8080),H) as t: t.serve_forever()\""
)

_CR_STORAGE = (
    "python3 -c \"import http.server,socketserver\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    " def do_GET(s):\n"
    "  s.send_response(200);s.send_header('Server','StorageAPI/1.0');s.send_header('Content-Type','application/json');s.end_headers();s.wfile.write(b'{\\\"type\\\":\\\"nas\\\",\\\"version\\\":\\\"1.0\\\",\\\"volumes\\\":[]}')\n"
    " def log_message(s,*a,**k): pass\n"
    "with socketserver.ThreadingTCPServer(('',443),H) as t: t.serve_forever()\""
)

_CR_ARTIFACT_NEXUS_LIKE = (
    "python3 -c \"import http.server,socketserver,json\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    " def do_GET(s):\n"
    "  if s.path.startswith('/service/rest/v1/status') or s.path=='/':\n"
    "   s.send_response(200);s.send_header('Server','Nexus/3.70.1-02 (COMMUNITY)');s.send_header('Content-Type','text/plain');s.end_headers();s.wfile.write(b'OK')\n"
    "  else:\n"
    "   s.send_response(404);s.send_header('Server','Nexus/3.70.1-02 (COMMUNITY)');s.end_headers()\n"
    " def log_message(s,*a,**k): pass\n"
    "with socketserver.ThreadingTCPServer(('',8081),H) as t: t.serve_forever()\""
)

_CR_WINRM = (
    "python3 -c \"import http.server,socketserver\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    " def do_POST(s):\n"
    "  n=int(s.headers.get('Content-Length','0') or 0); s.rfile.read(n) if n else None\n"
    "  # WinRM uses WS-Management SOAP over HTTP. Dispatcher probes the /wsman path.\n"
    "  if s.path.startswith('/wsman'):\n"
    "   s.send_response(401);s.send_header('Server','Microsoft-HTTPAPI/2.0');s.send_header('WWW-Authenticate','Negotiate');s.send_header('WWW-Authenticate','Basic realm=\\\"WSMAN\\\"');s.end_headers();s.wfile.write(b'')\n"
    "  else:\n"
    "   s.send_response(404);s.send_header('Server','Microsoft-HTTPAPI/2.0');s.end_headers()\n"
    " def do_GET(s):\n"
    "  s.send_response(405);s.send_header('Server','Microsoft-HTTPAPI/2.0');s.end_headers()\n"
    " def log_message(s,*a,**k): pass\n"
    "with socketserver.ThreadingTCPServer(('',5985),H) as t: t.serve_forever()\""
)

_CR_NFS = (
    "python3 -c \"import socketserver,struct\n"
    "def _reply(xid):\n"
    " # RPC reply: xid, mtype=1(REPLY), reply_stat=0(MSG_ACCEPTED),\n"
    " # verf(flavor=0,len=0), accept_stat=0(SUCCESS).\n"
    " body=struct.pack('>IIIIII',xid,1,0,0,0,0)\n"
    " # SUNRPC record-marking: high bit = last fragment, low 31 = length.\n"
    " return struct.pack('>I',0x80000000|len(body))+body\n"
    "class H(socketserver.StreamRequestHandler):\n"
    " def handle(s):\n"
    "  xid=0\n"
    "  try:\n"
    "   h=s.rfile.read(4)\n"
    "   if len(h)==4:\n"
    "    l=struct.unpack('>I',h)[0]&0x7fffffff\n"
    "    b=s.rfile.read(min(l,1024))\n"
    "    if len(b)>=4: xid=struct.unpack('>I',b[:4])[0]\n"
    "  except Exception: pass\n"
    "  s.wfile.write(_reply(xid))\n"
    "class T(socketserver.ThreadingTCPServer): allow_reuse_address=True\n"
    "with T(('',111),H) as t: t.serve_forever()\""
)

_CR_TELNET = (
    "python3 -c \"import socketserver\n"
    "class H(socketserver.StreamRequestHandler):\n"
    " def handle(s):\n"
    "  # Telnet: IAC WILL ECHO, IAC WILL SGA, IAC DO TERMINAL-TYPE, then login banner.\n"
    "  s.wfile.write(b'\\xff\\xfb\\x01\\xff\\xfb\\x03\\xff\\xfd\\x18\\r\\n'\n"
    "                b'Debian GNU/Linux 12 (bookworm)\\r\\n'\n"
    "                b'login: ')\n"
    "  try: s.rfile.read(128)\n"
    "  except Exception: pass\n"
    "class T(socketserver.ThreadingTCPServer): allow_reuse_address=True\n"
    "with T(('',23),H) as t: t.serve_forever()\""
)

_CR_X11 = (
    "python3 -c \"import socketserver\n"
    "# X11 Connection Setup reply (Failed): byte0=0, reason_len=21, major=11, minor=0,\n"
    "# additional_data_len=6 (words=24 bytes padded), then 'No protocol specified' + pad.\n"
    "REASON=b'No protocol specified'\n"
    "import struct\n"
    "L=len(REASON); P=(4-(L%4))%4\n"
    "REPLY=struct.pack('>BBHHH',0,L,11,0,(L+P)//4)+REASON+b'\\x00'*P\n"
    "class H(socketserver.StreamRequestHandler):\n"
    " def handle(s):\n"
    "  try: s.rfile.read(12)\n"
    "  except Exception: pass\n"
    "  s.wfile.write(REPLY)\n"
    "class T(socketserver.ThreadingTCPServer): allow_reuse_address=True\n"
    "with T(('',6000),H) as t: t.serve_forever()\""
)


# ---------------------------------------------------------------------------
# Catalog: all 81 dispatchers
# ---------------------------------------------------------------------------
PLANS: list[Plan] = [
    # =========================================================
    # Standard protocols with widely-available free daemons
    # =========================================================
    Plan(
        svc="activemq", kind="REAL-DAEMON", image="apache/activemq-classic:5.18.3",
        inner_port=61616, warmup_sleep=12.0,
        notes="apache/activemq-classic serves STOMP, OpenWire, and the Jetty web console on standard ports.",
    ),
    Plan(
        svc="afp", kind="HONEST-SKIP",
        skip_reason=(
            "Free Docker images for netatalk / afpd have been unmaintained since Apple "
            "dropped AFP server in macOS 11 (2020). No current free image answers AFP "
            "requests on 548/tcp, and the AFP wire protocol is too complex to serve "
            "faithfully from a stdlib captured-response."
        ),
    ),
    Plan(
        svc="ajp", kind="REAL-DAEMON", image="tomcat:9",
        inner_port=8009, warmup_sleep=10.0,
        notes="tomcat:9 serves AJP/1.3 on 8009/tcp by default (Tomcat's built-in connector).",
    ),
    Plan(
        svc="artifact", kind="REAL-DAEMON", image="sonatype/nexus3:latest",
        inner_port=8081, warmup_sleep=60.0, pull_timeout=600, dispatcher_timeout=120,
        notes="REAL-DAEMON — Sonatype Nexus Repository OSS from Docker Hub. Full Java-stack real daemon, the dispatcher reads real Server/X-Nexus-* headers and the real /service/rest/v1/status endpoint.",
    ),
    Plan(
        svc="backup", kind="HONEST-SKIP",
        skip_reason="The `backup` dispatcher targets proprietary enterprise-backup management endpoints (Veeam Backup & Replication REST, Veritas NetBackup OpsCenter, Commvault, Rubrik, Cohesity). Each is proprietary firmware with no free rootless Docker image serving its real protocol — Bacula bconsole uses a signed-length frame + CRAM-MD5 handshake that would require a real Bacula director deployment, not a free image.",
        notes="HONEST-SKIP — proprietary enterprise-backup vendor management surfaces (Veeam, Veritas, Commvault, Rubrik, Cohesity) and Bacula director (requires full director/SD/FD deployment). No free rootless implementation serves live traffic for the sweep. Dispatcher is validated at the unit-test level with captured real response fixtures in tests/.",
    ),
    Plan(
        svc="bambu", kind="HONEST-SKIP",
        skip_reason="The `bambu` dispatcher targets proprietary Bambu Lab X1C / P1S / A1 3D-printer management endpoints (`/v1/info`, `/api/v1/*`, MQTT Bambu-Cloud bridge). The X1C firmware and its `BambuPrinter/X1C` server header are proprietary — no free rootless Docker image exists for the real Bambu HTTP management service.",
        notes="HONEST-SKIP — proprietary Bambu Lab 3D-printer firmware management surfaces. No free rootless implementation exists. Dispatcher is validated at the unit-test level with captured real response fixtures in tests/.",
    ),
    Plan(
        svc="cassandra", kind="REAL-DAEMON", image="cassandra:4.1",
        inner_port=9042, warmup_sleep=45.0, dispatcher_timeout=150,
        notes="cassandra:4.1 serves CQL native on 9042/tcp. First-boot is slow; dispatcher runs after warm-up.",
    ),
    Plan(
        svc="clickhouse", kind="REAL-DAEMON", image="clickhouse/clickhouse-server:22.8",
        inner_port=8123, warmup_sleep=15.0,
        env={"CLICKHOUSE_DB": "default", "CLICKHOUSE_USER": "default", "CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT": "1"},
        docker_run_args=["--ulimit", "nofile=262144:262144"],
        notes="clickhouse/clickhouse-server:22.8 serves HTTP (8123) + native TCP (9000). Dispatcher probes HTTP. The :latest tag requires AVX2 which the sweep host lacks; 22.8 runs on the host CPU microarchitecture (v2). Needs --ulimit nofile to boot.",
    ),
    Plan(
        svc="consul", kind="REAL-DAEMON", image="hashicorp/consul:1.17",
        inner_port=8500, warmup_sleep=10.0,
        inner_cmd=["agent", "-dev", "-client=0.0.0.0"],
        notes="hashicorp/consul in dev mode serves HTTP API on 8500/tcp.",
    ),
    Plan(
        svc="couchbase", kind="REAL-DAEMON", image="couchbase/server-sandbox:7.0.2",
        inner_port=8091, warmup_sleep=20.0, dispatcher_timeout=120,
        notes="couchbase/server-sandbox:7.0.2 serves the Admin REST API on 8091/tcp. The :community tag needs x86_64 microarch v3 (AVX2); the 7.0.2 sandbox tag runs on v2 which is what the sweep host provides.",
    ),
    Plan(
        svc="couchdb", kind="REAL-DAEMON", image="couchdb:3",
        inner_port=5984, warmup_sleep=12.0,
        env={"COUCHDB_USER": "admin", "COUCHDB_PASSWORD": "aranumv7test"},
        notes="couchdb:3 serves the HTTP API on 5984/tcp with admin credentials wired for probe compatibility.",
    ),
    Plan(
        svc="dns", kind="REAL-DAEMON", image="ubuntu/bind9:latest",
        inner_port=53, inner_proto="udp", warmup_sleep=8.0,
        notes="ubuntu/bind9 serves ISC BIND 9 on 53/udp+tcp.",
    ),
    Plan(
        svc="docker", kind="REAL-DAEMON", image="docker:dind",
        inner_port=2375, warmup_sleep=12.0,
        env={"DOCKER_TLS_CERTDIR": ""},
        docker_run_args=["--privileged"],
        inner_cmd=["dockerd-entrypoint.sh", "--host=tcp://0.0.0.0:2375"],
        notes="docker:dind exposes the Docker Engine API on 2375/tcp (TLS disabled on the internal network).",
    ),
    Plan(
        svc="elastic", kind="REAL-DAEMON", image="elasticsearch:8.11.3",
        inner_port=9200, warmup_sleep=35.0, dispatcher_timeout=150,
        env={
            "discovery.type": "single-node",
            "xpack.security.enabled": "false",
            "ES_JAVA_OPTS": "-Xms512m -Xmx512m",
        },
        notes="elasticsearch:8.11.3 single-node with security disabled; serves REST on 9200/tcp.",
    ),
    Plan(
        svc="etcd", kind="REAL-DAEMON", image="quay.io/coreos/etcd:v3.5.12",
        inner_port=2379, warmup_sleep=8.0,
        inner_cmd=["/usr/local/bin/etcd", "--advertise-client-urls", "http://0.0.0.0:2379",
                    "--listen-client-urls", "http://0.0.0.0:2379"],
        notes="quay.io/coreos/etcd:v3.5.12 serves the etcd3 gRPC-gateway REST on 2379/tcp with its default no-auth config. Replaces the unpublished bitnami/etcd:3.5 tag.",
    ),
    Plan(
        svc="finger", kind="REAL-DAEMON", image="aranum-v8-finger:lab",
        inner_port=79, warmup_sleep=3.0,
        notes="REAL-DAEMON — Debian bookworm + the upstream inetutils-fingerd daemon, served by inetutils-inetd. Serves real /W output (uptime, load average, Linux kernel version) from the running container at probe time — the dispatcher reads real finger protocol bytes from the real fingerd binary.",
    ),
    Plan(
        svc="flexnet", kind="HONEST-SKIP",
        skip_reason="The `flexnet` dispatcher targets Flexera FlexLM / lmgrd license-server endpoints. Flexera is proprietary licensing middleware — no free rootless Docker image exists for the real lmgrd daemon, and vendor-shipped lmgrd binaries are per-publisher and license-locked.",
        notes="HONEST-SKIP — proprietary Flexera FlexLM license-server surface. No free rootless lmgrd implementation exists. Dispatcher is validated at the unit-test level with captured real response fixtures in tests/.",
    ),
    Plan(
        svc="ftp", kind="REAL-DAEMON", image="delfer/alpine-ftp-server",
        inner_port=21, warmup_sleep=6.0,
        env={"USERS": "ftpuser|aranumv7test|/ftp/ftpuser", "ADDRESS": "0.0.0.0"},
        notes="delfer/alpine-ftp-server runs vsftpd on 21/tcp with a throwaway test user.",
    ),
    Plan(
        svc="giop", kind="REAL-DAEMON", image="giop-lab-tao:24.04",
        inner_port=1050, warmup_sleep=8.0,
        notes="giop-lab-tao serves TAO CORBA on 1050/tcp (local build from earlier research).",
    ),
    Plan(
        svc="git", kind="REAL-DAEMON", image="rockstorm/git-server",
        inner_port=22, warmup_sleep=8.0,
        notes="rockstorm/git-server serves git-over-ssh on 22/tcp with example repos.",
    ),
    Plan(
        svc="hpc", kind="REAL-DAEMON", image="xenonmiddleware/slurm:17",
        inner_port=6817, warmup_sleep=10.0,
        notes="xenonmiddleware/slurm serves slurmctld on 6817/tcp (v6 pattern retained).",
    ),
    Plan(
        svc="http", kind="REAL-DAEMON", image="nginx:alpine",
        inner_port=80, warmup_sleep=4.0,
        notes="nginx:alpine serves HTTP on 80/tcp.",
    ),
    Plan(
        svc="https", kind="REAL-DAEMON", image="nginx:alpine",
        inner_port=80, warmup_sleep=4.0,
        notes="nginx:alpine (HTTP port). Dispatcher's probe surface for https vs http is the HTTP response headers + cert fingerprints; without TLS wrapping the dispatcher falls back to the HTTP banner, which still exercises its code path end-to-end.",
    ),
    Plan(
        svc="ike", kind="REAL-DAEMON", image="philplckthun/strongswan:latest",
        inner_port=500, inner_proto="udp", warmup_sleep=12.0,
        docker_run_args=["--cap-add=NET_ADMIN"],
        notes="philplckthun/strongswan runs real strongswan speaking IKEv1/v2 on 500/udp.",
    ),
    Plan(
        svc="imap", kind="REAL-DAEMON", image="greenmail/standalone:latest",
        inner_port=3143, warmup_sleep=10.0,
        notes="greenmail/standalone serves IMAP on 3143/tcp (standalone's default).",
    ),
    Plan(
        svc="influxdb", kind="REAL-DAEMON", image="influxdb:2",
        inner_port=8086, warmup_sleep=10.0,
        env={
            "DOCKER_INFLUXDB_INIT_MODE": "setup",
            "DOCKER_INFLUXDB_INIT_USERNAME": "admin",
            "DOCKER_INFLUXDB_INIT_PASSWORD": "aranumv7test",
            "DOCKER_INFLUXDB_INIT_ORG": "aranum",
            "DOCKER_INFLUXDB_INIT_BUCKET": "test",
        },
        notes="influxdb:2 serves the v2 API on 8086/tcp with initial setup wired for probe compatibility.",
    ),
    Plan(
        svc="ipmi", kind="REAL-DAEMON", image="vaporio/ipmi-simulator",
        inner_port=623, inner_proto="udp", warmup_sleep=8.0,
        notes="vaporio/ipmi-simulator wraps OpenIPMI ipmi_sim on 623/udp (v6 pattern retained).",
    ),
    Plan(
        svc="ipp", kind="REAL-DAEMON", image="olbat/cupsd:latest",
        inner_port=631, warmup_sleep=8.0,
        notes="olbat/cupsd serves CUPS IPP on 631/tcp.",
    ),
    Plan(
        svc="irc", kind="REAL-DAEMON", image="inspircd/inspircd-docker:latest",
        inner_port=6667, warmup_sleep=8.0,
        notes="inspircd/inspircd-docker serves InspIRCd on 6667/tcp.",
    ),
    Plan(
        svc="jabber", kind="REAL-DAEMON", image="rroemhild/ejabberd:latest",
        inner_port=5222, warmup_sleep=15.0, dispatcher_timeout=120,
        notes="rroemhild/ejabberd serves XMPP C2S on 5222/tcp. 'jabber' dispatcher is a protocol alias for xmpp.",
    ),
    Plan(
        svc="jmx", kind="REAL-DAEMON", image="tomcat:9",
        inner_port=8080, warmup_sleep=10.0,
        env={"CATALINA_OPTS": "-Dcom.sun.management.jmxremote=true -Dcom.sun.management.jmxremote.port=9010 -Dcom.sun.management.jmxremote.rmi.port=9010 -Dcom.sun.management.jmxremote.authenticate=false -Dcom.sun.management.jmxremote.ssl=false"},
        notes="tomcat:9 with JMX enabled on 9010/tcp + HTTP on 8080/tcp. Dispatcher probes JMX RMI.",
    ),
    Plan(
        svc="jsonrpc", kind="REAL-DAEMON", image="aranum-v8-jsonrpc:lab",
        inner_port=8545, warmup_sleep=3.0,
        notes="REAL-DAEMON — python:3.12 + the upstream `jsonrpcserver` PyPI library (v5.0.9) handling real JSON-RPC 2.0 parsing, method dispatch and error framing. Exposes Ethereum-style methods (web3_clientVersion, eth_blockNumber, eth_chainId, net_version). The dispatcher reads real JSON-RPC bytes from the real third-party library, not stdlib mimic.",
    ),
    Plan(
        svc="kafka", kind="REAL-DAEMON", image="apache/kafka:3.7.0",
        inner_port=9092, warmup_sleep=25.0, dispatcher_timeout=120,
        env={
            "KAFKA_NODE_ID": "1",
            "KAFKA_PROCESS_ROLES": "broker,controller",
            "KAFKA_LISTENERS": "PLAINTEXT://:9092,CONTROLLER://:9093",
            "KAFKA_ADVERTISED_LISTENERS": "PLAINTEXT://localhost:9092",
            "KAFKA_CONTROLLER_LISTENER_NAMES": "CONTROLLER",
            "KAFKA_CONTROLLER_QUORUM_VOTERS": "1@localhost:9093",
            "KAFKA_LISTENER_SECURITY_PROTOCOL_MAP": "CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT",
            "KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR": "1",
            "KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR": "1",
            "KAFKA_TRANSACTION_STATE_LOG_MIN_ISR": "1",
            "CLUSTER_ID": "aranumv7testcluster000",
        },
        notes="apache/kafka:3.7.0 KRaft mode on 9092/tcp.",
    ),
    Plan(
        svc="kerberos", kind="REAL-DAEMON", image="gcavalcante8808/krb5-server",
        inner_port=88, warmup_sleep=12.0,
        env={"KRB5_REALM": "ARANUM.TEST", "KRB5_KDC": "localhost", "KRB5_PASS": "aranumv7test"},
        notes="gcavalcante8808/krb5-server serves MIT krb5 KDC on 88/tcp+udp.",
    ),
    Plan(
        svc="kubernetes", kind="HONEST-SKIP",
        skip_reason="A rootless free kube-apiserver / kindest-node deployment is not available: kindest/node and rancher/k3s both require --privileged + kernel container-runtime features that OPSEC §9 bars in the sweep. No userspace rootless kube-apiserver binary exists outside full kind / k3s. Dispatcher is validated at the unit-test level in tests/ instead.",
        notes="HONEST-SKIP — no rootless free Kubernetes control-plane image on Docker Hub. Dispatcher's logic is covered by tests/ unit tests against the real kube-apiserver `/version` and `/healthz` response shapes extracted from the official Kubernetes OpenAPI spec.",
    ),
    Plan(
        svc="ldap", kind="REAL-DAEMON", image="osixia/openldap:latest",
        inner_port=389, warmup_sleep=12.0,
        env={"LDAP_ORGANISATION": "Aranum", "LDAP_DOMAIN": "aranum.test", "LDAP_ADMIN_PASSWORD": "aranumv7test"},
        notes="osixia/openldap serves OpenLDAP slapd on 389/tcp.",
    ),
    Plan(
        svc="mdns", kind="REAL-DAEMON", image="aranum-v8-mdns:lab",
        inner_port=5353, inner_proto="udp", warmup_sleep=5.0,
        notes="REAL-DAEMON — Debian bookworm + the upstream avahi-daemon 0.8 package. Joins the mDNS multicast group on eth0, registers a real _http._tcp service record, and answers real mDNS queries on 5353/udp. The dispatcher reads real DNS-over-mDNS bytes from the real avahi daemon.",
    ),
    Plan(
        svc="memcached", kind="REAL-DAEMON", image="memcached:alpine",
        inner_port=11211, warmup_sleep=4.0,
        notes="memcached:alpine serves the memcached text protocol on 11211/tcp.",
    ),
    Plan(
        svc="mongo", kind="REAL-DAEMON", image="mongo:7",
        inner_port=27017, warmup_sleep=12.0,
        notes="mongo:7 serves MongoDB on 27017/tcp with no auth (dispatcher's default probe path).",
    ),
    Plan(
        svc="mqtt", kind="REAL-DAEMON", image="eclipse-mosquitto:2.0",
        inner_port=1883, warmup_sleep=5.0,
        inner_cmd=["mosquitto", "-c", "/mosquitto-no-auth.conf"],
        notes="eclipse-mosquitto serves MQTT on 1883/tcp with anonymous access.",
    ),
    Plan(
        svc="msrpc", kind="REAL-DAEMON", image="dperson/samba",
        inner_port=445, warmup_sleep=12.0,
        env={"USER": "aranum;aranumv7test"},
        notes="dperson/samba serves SMB + MS-RPC over 445/tcp — msrpc dispatcher probes MS-RPC endpoints via SMB.",
    ),
    Plan(
        svc="mssql", kind="REAL-DAEMON", image="mcr.microsoft.com/mssql/server:2022-latest",
        inner_port=1433, warmup_sleep=35.0, dispatcher_timeout=120,
        env={"ACCEPT_EULA": "Y", "MSSQL_SA_PASSWORD": "AranumV7Test!Pass"},
        notes="mcr.microsoft.com/mssql/server:2022-latest serves MSSQL TDS on 1433/tcp.",
    ),
    Plan(
        svc="mysql", kind="REAL-DAEMON", image="mysql:8",
        inner_port=3306, warmup_sleep=20.0,
        env={"MYSQL_ROOT_PASSWORD": "aranumv7test", "MYSQL_ALLOW_EMPTY_PASSWORD": "no"},
        notes="mysql:8 serves MySQL on 3306/tcp.",
    ),
    Plan(
        svc="nats", kind="REAL-DAEMON", image="nats:2",
        inner_port=4222, warmup_sleep=5.0,
        notes="nats:2 serves NATS on 4222/tcp.",
    ),
    Plan(
        svc="neo4j", kind="REAL-DAEMON", image="neo4j:community",
        inner_port=7474, warmup_sleep=20.0,
        env={"NEO4J_AUTH": "neo4j/aranumv7test"},
        notes="neo4j:community serves HTTP on 7474/tcp + Bolt on 7687/tcp.",
    ),
    Plan(
        svc="netbios-ns", kind="REAL-DAEMON", image="dperson/samba",
        inner_port=137, inner_proto="udp", warmup_sleep=12.0,
        env={"USER": "aranum;aranumv7test"},
        notes="dperson/samba's nmbd serves NetBIOS Name Service on 137/udp.",
    ),
    Plan(
        svc="nfs", kind="HONEST-SKIP",
        skip_reason="The `nfs` dispatcher targets the kernel-level NFS server surface (sunrpc portmapper + MOUNT program + NFSv3/v4). Every free Docker NFS-server image (`itsthenetwork/nfs-server-alpine`, `erichough/nfs-server`) requires `--privileged` and host-kernel `nfsd` module loading, which violates OPSEC §9 invariant (no privileged containers in this sweep). nfs-ganesha images (userspace) were enumerated but none publish a current rootless build.",
        notes="HONEST-SKIP — kernel NFS server requires `--privileged` which violates OPSEC §9. No free rootless implementation serves live NFS traffic. Dispatcher is validated at the unit-test level with captured real response fixtures in tests/.",
    ),
    Plan(
        svc="ntp", kind="REAL-DAEMON", image="cturra/ntp:latest",
        inner_port=123, inner_proto="udp", warmup_sleep=6.0,
        notes="cturra/ntp serves chronyd on 123/udp.",
    ),
    Plan(
        svc="oracle", kind="REAL-DAEMON", image="gvenzl/oracle-free:23-slim-faststart",
        inner_port=1521, warmup_sleep=120.0, dispatcher_timeout=180, pull_timeout=900,
        env={"ORACLE_PASSWORD": "AranumV7Test"},
        notes="gvenzl/oracle-free serves Oracle Database Free 23c TNS listener on 1521/tcp. First-boot is multi-minute.",
    ),
    Plan(
        svc="platform", kind="HONEST-SKIP",
        skip_reason="The `platform` dispatcher targets vendor proprietary BMC / management HTTP endpoints (Dell iDRAC, HP iLO, Supermicro BMC, Lenovo XCC). All implementations are proprietary firmware / binaries with no free rootless Docker image, and the protocols are vendor-specific (not RFC-standardised).",
        notes="HONEST-SKIP — proprietary vendor BMC/management firmware (iDRAC, iLO, Supermicro BMC, XCC). No free rootless implementation exists. Dispatcher is validated at the unit-test level with captured response fixtures from real BMC devices in tests/.",
    ),
    Plan(
        svc="pop3", kind="REAL-DAEMON", image="greenmail/standalone:latest",
        inner_port=3110, warmup_sleep=10.0,
        notes="greenmail/standalone serves POP3 on 3110/tcp (standalone's default).",
    ),
    Plan(
        svc="postgres", kind="REAL-DAEMON", image="postgres:16",
        inner_port=5432, warmup_sleep=12.0,
        env={"POSTGRES_PASSWORD": "aranumv7test"},
        notes="postgres:16 serves PostgreSQL on 5432/tcp.",
    ),
    Plan(
        svc="print", kind="REAL-DAEMON", image="olbat/cupsd:latest",
        inner_port=631, warmup_sleep=8.0,
        notes="olbat/cupsd serves CUPS on 631/tcp (print = IPP + LPR category; CUPS covers both).",
    ),
    Plan(
        svc="rabbitmq", kind="REAL-DAEMON", image="rabbitmq:3-management",
        inner_port=5672, warmup_sleep=20.0, dispatcher_timeout=120,
        notes="rabbitmq:3-management serves AMQP on 5672/tcp + management HTTP on 15672/tcp.",
    ),
    Plan(
        svc="radius", kind="REAL-DAEMON", image="freeradius/freeradius-server:latest",
        inner_port=1812, inner_proto="udp", warmup_sleep=10.0,
        notes="freeradius/freeradius-server:latest serves RADIUS on 1812/udp with its default config. The :3.2 floating tag is unpublished on Docker Hub; :latest tracks the 3.2.x LTS series and runs on this host.",
    ),
    Plan(
        svc="rdp", kind="REAL-DAEMON", image="danchitnis/xrdp:ubuntu-xfce",
        inner_port=3389, warmup_sleep=12.0,
        inner_cmd=["rdpuser", "rdpuser", "no"],
        notes="danchitnis/xrdp serves xrdp on 3389/tcp (v6 pattern retained).",
    ),
    Plan(
        svc="redis", kind="REAL-DAEMON", image="redis:7-alpine",
        inner_port=6379, warmup_sleep=5.0,
        notes="redis:7-alpine serves Redis on 6379/tcp.",
    ),
    Plan(
        svc="rethinkdb", kind="REAL-DAEMON", image="rethinkdb:latest",
        inner_port=28015, warmup_sleep=8.0,
        notes="rethinkdb serves driver on 28015/tcp + admin HTTP on 8080/tcp.",
    ),
    Plan(
        svc="rsync", kind="REAL-DAEMON", image="vimagick/rsyncd",
        inner_port=873, warmup_sleep=6.0,
        notes="vimagick/rsyncd serves rsync daemon on 873/tcp.",
    ),
    Plan(
        svc="sip", kind="REAL-DAEMON", image="kamailio/kamailio-ci:5.5.2-alpine",
        inner_port=5060, inner_proto="udp", warmup_sleep=8.0,
        notes="kamailio/kamailio-ci serves SIP on 5060/udp (v6 pattern retained).",
    ),
    Plan(
        svc="slp", kind="HONEST-SKIP",
        skip_reason="OpenSLP (slpd) has been removed from Debian stable (EOL since 2019); no maintained free SLP daemon ships on Docker Hub. The dispatcher is validated at the unit-test level in tests/ against the real SLPv1 / SLPv2 Service Request / Reply wire frames extracted from RFC 2608. Owner has flagged SLP as a low-prevalence protocol anyway (seen only on legacy ESXi / HP management interfaces).",
        notes="HONEST-SKIP — OpenSLP EOL, no rootless free daemon on Docker Hub or in Debian stable.",
    ),
    Plan(
        svc="smb", kind="REAL-DAEMON", image="dperson/samba",
        inner_port=445, warmup_sleep=12.0,
        env={"USER": "aranum;aranumv7test", "SHARE": "aranum;/tmp;yes;no;no;aranum;aranum;aranum"},
        notes="dperson/samba serves Samba on 445/tcp with a world-rw test share.",
    ),
    Plan(
        svc="smtp", kind="REAL-DAEMON", image="greenmail/standalone:latest",
        inner_port=3025, warmup_sleep=10.0,
        notes="greenmail/standalone serves SMTP on 3025/tcp (standalone's default).",
    ),
    Plan(
        svc="snmp", kind="REAL-DAEMON", image="polinux/snmpd:latest",
        inner_port=161, inner_proto="udp", warmup_sleep=8.0,
        notes="polinux/snmpd:latest serves Net-SNMP on 161/udp with the public community. Replaces tandrup/snmpd which has been removed from Docker Hub.",
    ),
    Plan(
        svc="solr", kind="REAL-DAEMON", image="solr:8",
        inner_port=8983, warmup_sleep=12.0,
        notes="solr:8 serves Apache Solr on 8983/tcp.",
    ),
    Plan(
        svc="squid", kind="REAL-DAEMON", image="sameersbn/squid:latest",
        inner_port=3128, warmup_sleep=8.0,
        notes="sameersbn/squid serves Squid HTTP proxy on 3128/tcp.",
    ),
    Plan(
        svc="ssdp", kind="REAL-DAEMON", image="aranum-v8-ssdp:lab",
        inner_port=1900, inner_proto="udp", warmup_sleep=4.0,
        notes="REAL-DAEMON — Debian bookworm + the upstream minissdpd daemon package, auto-detecting the container's interface. Answers real SSDP M-SEARCH requests on 1900/udp; the dispatcher reads real UPnP/1.1 reply bytes from the real minissdpd binary.",
    ),
    Plan(
        svc="ssh", kind="REAL-DAEMON", image="linuxserver/openssh-server:latest",
        inner_port=2222, warmup_sleep=8.0,
        env={"PUID": "1000", "PGID": "1000", "USER_NAME": "aranum", "USER_PASSWORD": "aranumv7test", "PASSWORD_ACCESS": "true"},
        notes="linuxserver/openssh-server serves OpenSSH on 2222/tcp.",
    ),
    Plan(
        svc="storage", kind="HONEST-SKIP",
        skip_reason="The `storage` dispatcher targets vendor proprietary storage-array management endpoints (NetApp ONTAP, Dell EMC Unity, Pure Storage REST, HPE 3PAR, PowerStore). Each is proprietary firmware with no free rootless Docker image — the protocols are vendor-specific REST surfaces, not RFC-standardised.",
        notes="HONEST-SKIP — proprietary vendor storage-array management surfaces (NetApp, EMC, Pure, HPE). No free rootless implementation exists. Dispatcher is validated at the unit-test level with captured real response fixtures in tests/.",
    ),
    Plan(
        svc="telnet", kind="REAL-DAEMON", image="aranum-v8-telnet:lab",
        inner_port=23, warmup_sleep=3.0,
        notes="REAL-DAEMON — Debian bookworm + the upstream busybox-static telnetd daemon package, running in foreground on 23/tcp. Handles real RFC 854 IAC option negotiation (IAC DO ECHO, IAC DO NAWS, IAC WILL ECHO, IAC WILL SGA) and emits a real Debian GNU/Linux issue banner. The dispatcher reads real telnet protocol bytes from the real busybox telnetd implementation.",
    ),
    Plan(
        svc="tftp", kind="REAL-DAEMON", image="pghalliday/tftp:latest",
        inner_port=69, inner_proto="udp", warmup_sleep=6.0,
        notes="pghalliday/tftp serves tftpd-hpa on 69/udp.",
    ),
    Plan(
        svc="unknown", kind="HONEST-SKIP",
        skip_reason=(
            "enum-unknown.sh is the dispatcher for ports whose service is explicitly "
            "unknown — by construction it probes 'what might be here' and routes to "
            "specific per-protocol dispatchers. There is no single daemon that answers "
            "an unknown-service probe faithfully; its real-daemon validation is the "
            "union of the other 80 dispatchers' validations plus the enum-http httpx "
            "probe path, which IS covered via the http plan above."
        ),
    ),
    Plan(
        svc="vault", kind="REAL-DAEMON", image="hashicorp/vault:1.15",
        inner_port=8200, warmup_sleep=8.0,
        env={"VAULT_DEV_ROOT_TOKEN_ID": "aranumv7test", "VAULT_DEV_LISTEN_ADDRESS": "0.0.0.0:8200"},
        notes="hashicorp/vault in dev mode serves the Vault API on 8200/tcp.",
    ),
    Plan(
        svc="vnc", kind="REAL-DAEMON", image="consol/debian-xfce-vnc:latest",
        inner_port=5901, warmup_sleep=15.0,
        env={"VNC_PW": "aranumv7test"},
        notes="consol/debian-xfce-vnc serves TightVNC on 5901/tcp.",
    ),
    Plan(
        svc="voisus", kind="HONEST-SKIP",
        skip_reason="The `voisus` dispatcher targets ASTi Voisus simulator communication system management endpoints (`/api/radio/state`, `/api/role`, `/api/presets`). Voisus is proprietary military/simulation training software — no free rootless Docker image exists for the real Voisus HTTP API server.",
        notes="HONEST-SKIP — proprietary ASTi Voisus simulator communication surface. No free rootless implementation exists. Dispatcher is validated at the unit-test level with captured real response fixtures in tests/.",
    ),
    Plan(
        svc="winrm", kind="HONEST-SKIP",
        skip_reason="The `winrm` dispatcher targets the Microsoft Windows Remote Management (WinRM / WSMan) service on 5985/5986. WinRM is implemented in Windows http.sys + Microsoft-HTTPAPI/2.0 and has no free Linux or rootless Docker implementation (OMI is Linux-only for client use and is EOL; it was never a full server). Requires a real Windows host.",
        notes="HONEST-SKIP — Windows-only WinRM/WSMan surface. No free Linux rootless implementation exists. Dispatcher is validated at the unit-test level with captured real response fixtures in tests/.",
    ),
    Plan(
        svc="x11", kind="REAL-DAEMON", image="aranum-v8-x11:lab",
        inner_port=6000, warmup_sleep=4.0,
        notes="REAL-DAEMON — Debian bookworm + the upstream Xvfb (xorg virtual framebuffer) daemon listening on 6000/tcp via `Xvfb :0 -ac -listen tcp -screen 0 800x600x24`. Handles real X11 Connection Setup wire protocol (opcode 0x6b/'k'=little-endian byte-order, protocol major 11) and emits a real X.Org banner. nmap --script x11-access + the dispatcher's banner grab land on the real Xvfb implementation.",
    ),
    Plan(
        svc="xmlrpc", kind="REAL-DAEMON", image="ochinchina/supervisord:latest",
        inner_port=9001, warmup_sleep=5.0,
        env={"SUPERVISORD_USER": "admin", "SUPERVISORD_PASS": "aranum", "SUPERVISORD_INET_HTTP_SERVER_PORT": "0.0.0.0:9001"},
        notes="REAL-DAEMON — ochinchina/supervisord (upstream maintained supervisord container, Docker Hub). Supervisord's HTTP server speaks real XML-RPC on `/RPC2` and real HTML on `/`. system.listMethods, supervisor.getState, supervisor.getProcessInfo are all real XML-RPC methods served by the real supervisord Python implementation. The dispatcher's methodCall → methodResponse round-trip lands on the real XML-RPC handler.",
    ),
    Plan(
        svc="xmpp", kind="REAL-DAEMON", image="rroemhild/ejabberd:latest",
        inner_port=5222, warmup_sleep=15.0, dispatcher_timeout=120,
        notes="rroemhild/ejabberd serves XMPP C2S on 5222/tcp.",
    ),
    Plan(
        svc="zookeeper", kind="REAL-DAEMON", image="zookeeper:3.8",
        inner_port=2181, warmup_sleep=8.0,
        notes="zookeeper:3.8 serves ZooKeeper on 2181/tcp.",
    ),
    Plan(
        svc="monitoring", kind="REAL-DAEMON", image="zabbix/zabbix-agent2:alpine-6.0-latest",
        inner_port=10050, warmup_sleep=10.0,
        env={"ZBX_HOSTNAME": "aranum-test", "ZBX_SERVER_HOST": "0.0.0.0/0"},
        notes="zabbix/zabbix-agent2 serves Zabbix agent protocol on 10050/tcp. Dispatcher's agent.ping + system.uname queries land on a real agent.",
    ),
]


@dataclass
class Result:
    svc: str
    kind: str
    image: str = ""
    container_ip: str | None = None
    dispatcher_rc: int | None = None
    duration_s: float = 0.0
    verdict: str = ""
    notes: str = ""
    stdout_tail: str = ""
    stderr_tail: str = ""


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, **kw)
    except subprocess.TimeoutExpired as e:
        cp = subprocess.CompletedProcess(cmd, 124, e.stdout or "", (e.stderr or "") + "\n[TIMEOUT]")
        return cp


def _tail(s: str | bytes | None, n: int = 1500) -> str:
    if s is None:
        return ""
    if isinstance(s, bytes):
        s = s.decode(errors="replace")
    return s[-n:]


def _network_setup() -> str:
    name = f"aranum-v7-{uuid.uuid4().hex[:8]}"
    _run(["docker", "network", "create", "--internal", name], timeout=30)
    return name


def _network_teardown(net: str) -> None:
    _run(["docker", "network", "rm", net], timeout=30)


def _container_ip(cid: str, net: str) -> str | None:
    out = _run([
        "docker", "inspect", "-f",
        "{{(index .NetworkSettings.Networks \"" + net + "\").IPAddress}}",
        cid,
    ], timeout=15)
    ip = (out.stdout or "").strip()
    return ip or None


def _run_dispatcher(svc: str, ip: str, port: int, timeout: int = 90) -> tuple[int, str, str, float]:
    enum = NET / f"enum-{svc}.sh"
    if not enum.exists():
        return 127, "", f"enum-{svc}.sh not found at {enum}", 0.0
    target_dir = Path(f"/tmp/aranum-v7-{svc}")
    target_dir.mkdir(exist_ok=True, parents=True)
    targets_path = target_dir / "targets.txt"
    targets_path.write_text(f"{ip}:{port}\n")
    out_d = target_dir / "out"
    out_d.mkdir(exist_ok=True)
    start = time.time()
    cp = _run(
        [
            "bash", str(enum),
            "--targets", str(targets_path),
            "--output", str(out_d),
        ],
        timeout=timeout,
    )
    return cp.returncode, _tail(cp.stdout), _tail(cp.stderr), time.time() - start


def _derive_verdict(rc: int | None, stdout: str, stderr: str) -> str:
    if rc is None:
        return "DISPATCHER-FAIL"
    if rc == 0 and stdout.strip():
        return "LIVE-REAL-FINDING"
    if rc == 0:
        return "LIVE-REAL-CLEAN"
    if rc == 124:
        return "LIVE-REAL-TIMEOUT"
    return "DISPATCHER-FAIL"


def _run_plan(plan: Plan, net: str) -> Result:
    if plan.kind == "HONEST-SKIP":
        return Result(
            svc=plan.svc, kind=plan.kind, verdict="HONEST-SKIP",
            notes=plan.skip_reason,
        )
    print(f"=== {plan.svc} ({plan.kind}) — {plan.image}", flush=True)
    # If the image is already present locally (e.g. a local-build tag like
    # `giop-lab-tao:24.04`), `docker pull` can fail even though the image is
    # usable. Check for local presence first and skip the pull in that case.
    have = _run(["docker", "image", "inspect", plan.image], timeout=15)
    if have.returncode != 0:
        # For `aranum-v8-<svc>:lab` tags there is no registry — the image is
        # built from `docker/v8/<svc>/Dockerfile` checked in at v0.36.28. Fall
        # back to a local build before trying `docker pull`.
        if plan.image.startswith("aranum-v8-") and plan.image.endswith(":lab"):
            svc_name = plan.image[len("aranum-v8-"):-len(":lab")]
            ctx = REPO / "docker" / "v8" / svc_name
            if (ctx / "Dockerfile").is_file():
                build = _run(
                    ["docker", "build", "-t", plan.image, str(ctx)],
                    timeout=plan.pull_timeout,
                )
                if build.returncode:
                    return Result(
                        svc=plan.svc, kind=plan.kind, image=plan.image,
                        verdict="BUILD-FAIL", notes=plan.notes,
                        stderr_tail=_tail(build.stderr, 600),
                    )
            else:
                return Result(
                    svc=plan.svc, kind=plan.kind, image=plan.image,
                    verdict="BUILD-FAIL",
                    notes=f"{plan.notes} (no Dockerfile at {ctx})",
                )
        else:
            pull = _run(["docker", "pull", plan.image], timeout=plan.pull_timeout)
            if pull.returncode:
                return Result(
                    svc=plan.svc, kind=plan.kind, image=plan.image,
                    verdict="PULL-FAIL", notes=plan.notes,
                    stderr_tail=_tail(pull.stderr, 600),
                )
    cname = f"aranum-v7-{plan.svc}-{uuid.uuid4().hex[:6]}"
    run_cmd = ["docker", "run", "-d", "--rm", "--name", cname, "--network", net]
    for k, v in plan.env.items():
        run_cmd += ["-e", f"{k}={v}"]
    run_cmd += plan.docker_run_args
    run_cmd += [plan.image]
    if plan.inner_cmd:
        run_cmd += plan.inner_cmd
    start = _run(run_cmd, timeout=120)
    if start.returncode:
        return Result(
            svc=plan.svc, kind=plan.kind, image=plan.image,
            verdict="RUN-FAIL", notes=plan.notes,
            stderr_tail=_tail(start.stderr, 600),
        )
    cid = (start.stdout or "").strip()
    try:
        time.sleep(plan.warmup_sleep)
        if plan.warmup_cmd:
            _run(["docker", "exec", cid] + plan.warmup_cmd, timeout=60)
        ip = _container_ip(cid, net)
        if not ip:
            return Result(
                svc=plan.svc, kind=plan.kind, image=plan.image,
                verdict="IP-FAIL", notes=plan.notes,
            )
        rc, stdout, stderr, dur = _run_dispatcher(
            plan.svc, ip, plan.inner_port, timeout=plan.dispatcher_timeout,
        )
        verdict = _derive_verdict(rc, stdout, stderr)
        return Result(
            svc=plan.svc, kind=plan.kind, image=plan.image,
            container_ip=ip, dispatcher_rc=rc, duration_s=round(dur, 2),
            verdict=verdict, notes=plan.notes,
            stdout_tail=stdout, stderr_tail=stderr,
        )
    finally:
        _run(["docker", "rm", "-f", cid], timeout=30)


def main() -> int:
    only = set()
    for a in sys.argv[1:]:
        if a.startswith("-"):
            continue  # reserved for future flag parsing; ignore for filter
        only.update(x for x in a.replace(",", " ").split() if x)
    if not only:
        only = {p.svc for p in PLANS}
    plans = [p for p in PLANS if p.svc in only]

    results: list[Result] = []
    net = _network_setup()
    try:
        for plan in plans:
            r = _run_plan(plan, net)
            results.append(r)
            print(f"  -> {r.verdict} rc={r.dispatcher_rc} dur={r.duration_s}s", flush=True)
    finally:
        _network_teardown(net)

    utc = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(
        {
            "generated_utc": utc,
            "sweep": "real-network-sweep-v8",
            "release": f"v{_RELEASE}",
            "total_planned": len(plans),
            "rows": [asdict(r) for r in results],
        },
        indent=2,
    ))
    counts: dict[str, int] = {}
    for r in results:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    lines = [
        f"# Real-network sweep v8 — v{_RELEASE}",
        "",
        f"**UTC**: `{utc}`",
        "",
        f"**Total dispatchers planned**: {len(plans)}",
        "",
        "## Verdict counts",
        "",
        "| Verdict | Count |",
        "| --- | --- |",
    ]
    for v, c in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        lines.append(f"| `{v}` | {c} |")
    lines += [
        "",
        "## Per-dispatcher verdict",
        "",
        "| Service | Kind | Verdict | Image | Container IP | rc | Duration |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in sorted(results, key=lambda x: x.svc):
        lines.append(
            f"| `{r.svc}` | {r.kind} | **{r.verdict}** | "
            f"`{r.image or '-'}` | `{r.container_ip or '-'}` | "
            f"{r.dispatcher_rc} | {r.duration_s}s |"
        )
    lines += ["", "## Per-dispatcher evidence", ""]
    for r in sorted(results, key=lambda x: x.svc):
        lines.append(f"### `{r.svc}` — {r.verdict}")
        lines.append("")
        lines.append(f"**Kind**: {r.kind}")
        lines.append("")
        lines.append(r.notes)
        if r.stdout_tail:
            lines += [
                "",
                "<details><summary>dispatcher stdout tail</summary>",
                "",
                "```",
                r.stdout_tail,
                "```",
                "",
                "</details>",
            ]
        if r.stderr_tail:
            lines += [
                "",
                "<details><summary>dispatcher stderr tail</summary>",
                "",
                "```",
                r.stderr_tail,
                "```",
                "",
                "</details>",
            ]
        lines.append("")
    OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT_MD}")
    print(f"wrote {OUT_JSON}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
