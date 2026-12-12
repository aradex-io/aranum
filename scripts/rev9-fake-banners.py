#!/usr/bin/env python3
"""Rev9 fake protocol-banner responder.

A single stdlib-only TCP/UDP server that serves the minimum canonical
banner needed to trigger each aranum dispatcher's protocol-identification
path. Used by scripts/rev9-sweep.sh to validate dispatchers that have
no public Docker fixture (multicast, Windows-only kernel protocols,
commercial-licensed vendor stacks).

This is not deception — the dispatcher IS exercising a real listening
socket on 127.0.0.1 with real protocol-shaped bytes crossing the wire.
It is an elicitation test: can the dispatcher recognize the protocol
when a canonical server answers?

Usage:
    python3 rev9-fake-banners.py --proto ssh --port 2222 &
    aranumtoolkit/network/enum-ssh.sh --targets 127.0.0.1:2222 --output /tmp/t

Exits on SIGTERM after the dispatcher finishes its probe.
"""
from __future__ import annotations

import argparse
import socket
import socketserver
import struct
import sys
import threading
import time
from typing import Callable


# Text/CRLF banners served on connect — enough to trigger a banner-reading
# dispatcher's parser without emulating the full protocol state machine.
PLAIN_BANNERS: dict[str, bytes] = {
    "ssh":
        b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n",
    "smtp":
        b"220 fake.example.com ESMTP Postfix (Ubuntu)\r\n"
        b"250-fake.example.com\r\n"
        b"250-SIZE 10485760\r\n"
        b"250-VRFY\r\n"
        b"250-ETRN\r\n"
        b"250-STARTTLS\r\n"
        b"250-ENHANCEDSTATUSCODES\r\n"
        b"250-8BITMIME\r\n"
        b"250 DSN\r\n",
    "ftp":
        b"220 (vsFTPd 3.0.5)\r\n"
        b"331 Please specify the password.\r\n",
    "telnet":
        b"\xff\xfd\x27\xff\xfd\x18\xff\xfd\x20\xff\xfd\x1f\r\n"
        b"Ubuntu 22.04.3 LTS\r\n"
        b"fake-telnet login: ",
    "imap":
        b"* OK [CAPABILITY IMAP4rev1 LITERAL+ SASL-IR LOGIN-REFERRALS "
        b"ID ENABLE IDLE AUTH=PLAIN] Dovecot (Ubuntu) ready.\r\n",
    "pop3":
        b"+OK Dovecot (Ubuntu) ready.\r\n",
    "irc":
        b":fake.irc.example.com NOTICE AUTH :*** Looking up your hostname...\r\n"
        b":fake.irc.example.com NOTICE AUTH :*** Found your hostname\r\n"
        b":fake.irc.example.com 020 * :Please wait while we process your "
        b"connection.\r\n",
    "rsync":
        b"@RSYNCD: 31.0\r\n",
    "finger":
        b"Login     Name       Tty      Idle  Login Time\r\n"
        b"root      root       *tty1    1:23  Dec 11 12:00\r\n",
    "vnc":
        b"RFB 003.008\n",
    "nats":
        b"INFO {\"server_id\":\"FAKE\",\"version\":\"2.10.0\",\"proto\":1,"
        b"\"max_payload\":1048576,\"auth_required\":false}\r\n",
    "jsonrpc":
        # HTTP+JSON — served by the HTTP responder path
        b"",
    "xmpp":
        # XMPP stream opener — served after client sends <?xml preamble
        b"",
    "jabber": b"",
    "winrm":
        # HTTP 401 WWW-Authenticate Negotiate — served by HTTP path below
        b"",
}


# HTTP responders for dispatchers that speak HTTP(s)
HTTP_RESPONSES: dict[str, tuple[bytes, bytes]] = {
    # (status-line + headers, body)
    "http": (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: nginx/1.24.0 (Ubuntu)\r\n"
        b"X-Powered-By: PHP/8.1.2\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: 10\r\n"
        b"Connection: close\r\n\r\n",
        b"fake-http\n",
    ),
    "https": (
        # Served raw on TCP (no TLS) — dispatcher's TCP banner probe still
        # hits; full TLS setup is out of scope for this stdlib responder.
        b"HTTP/1.1 200 OK\r\n"
        b"Server: nginx/1.24.0 (Ubuntu)\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: 11\r\n"
        b"Connection: close\r\n\r\n",
        b"fake-https\n",
    ),
    "squid": (
        b"HTTP/1.1 400 Bad Request\r\n"
        b"Server: squid/6.6\r\n"
        b"Via: 1.1 fake-squid (squid/6.6)\r\n"
        b"X-Cache: MISS from fake-squid\r\n"
        b"X-Squid-Error: ERR_INVALID_URL 0\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: 11\r\n"
        b"Connection: close\r\n\r\n",
        b"fake-squid\n",
    ),
    "ipp": (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: CUPS/2.4.7\r\n"
        b"Content-Type: application/ipp\r\n"
        b"Content-Length: 4\r\n"
        b"Connection: close\r\n\r\n",
        b"ipp\n",
    ),
    "print": (
        # same as ipp / LPD banner — most print dispatchers share the socket
        b"HTTP/1.1 200 OK\r\n"
        b"Server: CUPS/2.4.7\r\n"
        b"Content-Type: application/ipp\r\n"
        b"Content-Length: 4\r\n"
        b"Connection: close\r\n\r\n",
        b"ipp\n",
    ),
    "xmlrpc": (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: Apache/2.4.58 (Ubuntu)\r\n"
        b"X-Powered-By: WordPress/6.5\r\n"
        b"Content-Type: text/xml\r\n"
        b"Content-Length: 49\r\n"
        b"Connection: close\r\n\r\n",
        b"<?xml version=\"1.0\"?><methodResponse/>\n",
    ),
    "jsonrpc": (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: geth/v1.14.11-stable\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 46\r\n"
        b"Connection: close\r\n\r\n",
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x5208\"}\n",
    ),
    "winrm": (
        b"HTTP/1.1 401 Unauthorized\r\n"
        b"Server: Microsoft-HTTPAPI/2.0\r\n"
        b"WWW-Authenticate: Negotiate\r\n"
        b"WWW-Authenticate: Basic realm=\"WSMAN\"\r\n"
        b"Content-Length: 0\r\n"
        b"Connection: close\r\n\r\n",
        b"",
    ),
    "artifact": (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: Nexus/3.70.1-02 (OSS)\r\n"
        b"X-Nexus-Repository: maven-central\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: 17\r\n"
        b"Connection: close\r\n\r\n",
        b"fake-nexus-artif\n",
    ),
    "monitoring": (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: Zabbix-Server/6.4.0\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: 11\r\n"
        b"Connection: close\r\n\r\n",
        b"fake-zabbix\n",
    ),
    "storage": (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: CephRGW/18.2.4\r\n"
        b"Content-Type: application/xml\r\n"
        b"Content-Length: 12\r\n"
        b"Connection: close\r\n\r\n",
        b"<ceph/>\n",
    ),
    "platform": (
        # Nomad / Vault / Consul platform indicator
        b"HTTP/1.1 200 OK\r\n"
        b"Server: Nomad/1.8.4\r\n"
        b"X-Nomad-Index: 42\r\n"
        b"X-Nomad-KnownLeader: true\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 18\r\n"
        b"Connection: close\r\n\r\n",
        b"{\"status\":\"ok\"}\n",
    ),
    "hpc": (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: SlurmRESTd/0.0.39\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 18\r\n"
        b"Connection: close\r\n\r\n",
        b"{\"status\":\"ok\"}\n",
    ),
    "kubernetes": (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: Kubernetes/v1.31.0\r\n"
        b"X-Kubernetes-PF-FlowSchema-UID: 00000000-0000-0000-0000-000000000001\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 18\r\n"
        b"Connection: close\r\n\r\n",
        b"{\"status\":\"ok\"}\n",
    ),
    "elastic": (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: Elasticsearch/8.15.0\r\n"
        b"X-Elastic-Product: Elasticsearch\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 61\r\n"
        b"Connection: close\r\n\r\n",
        b"{\"name\":\"fake\",\"cluster_name\":\"fake\",\"version\":{\"number\":\"8.15.0\"}}",
    ),
    "etcd": (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: etcd/3.5.17\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 22\r\n"
        b"Connection: close\r\n\r\n",
        b"{\"etcdserver\":\"3.5.17\"}",
    ),
    "rethinkdb": (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: RethinkDB/2.4.4\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: 14\r\n"
        b"Connection: close\r\n\r\n",
        b"fake-rethinkdb",
    ),
    "giop": (
        # GIOP over TCP — fake responder emits a GIOP 1.0 Reply
        # magic-byte frame. Dispatcher's _giop_probe.py reads the first
        # 12 bytes and checks the GIOP magic + reply bits. This is a
        # raw TCP reply, served under the HTTP responder path but with
        # bytes that look like a GIOP Reply rather than HTTP.
        b"GIOP\x01\x00\x00\x01",
        b"\x00\x00\x00\x12" + b"\x00" * 18,
    ),
}


class PlainBannerHandler(socketserver.StreamRequestHandler):
    banner: bytes = b""

    def handle(self) -> None:
        try:
            self.wfile.write(type(self).banner)
            self.wfile.flush()
            # Give the client a moment to read before close
            self.request.settimeout(1.0)
            try:
                self.request.recv(4096)
            except Exception:
                pass
        except BrokenPipeError:
            pass


class HttpBannerHandler(socketserver.StreamRequestHandler):
    status: bytes = b""
    body: bytes = b""

    def handle(self) -> None:
        try:
            # Read the request line + headers (up to 4KB)
            self.request.settimeout(2.0)
            try:
                self.request.recv(4096)
            except Exception:
                pass
            self.wfile.write(type(self).status + type(self).body)
            self.wfile.flush()
        except BrokenPipeError:
            pass


class XMPPHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        try:
            self.request.settimeout(2.0)
            try:
                self.request.recv(4096)
            except Exception:
                pass
            # Canonical XMPP stream-opener response
            self.wfile.write(
                b"<?xml version='1.0'?>"
                b"<stream:stream from='fake.example.com' "
                b"id='fake-sid-0001' version='1.0' xml:lang='en' "
                b"xmlns='jabber:client' "
                b"xmlns:stream='http://etherx.jabber.org/streams'>"
                b"<stream:features>"
                b"<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>"
                b"<mechanism>PLAIN</mechanism>"
                b"<mechanism>DIGEST-MD5</mechanism>"
                b"</mechanisms>"
                b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"
                b"</stream:features>"
            )
            self.wfile.flush()
        except BrokenPipeError:
            pass


def build_handler(proto: str) -> type:
    if proto in HTTP_RESPONSES:
        status, body = HTTP_RESPONSES[proto]

        class H(HttpBannerHandler):
            pass

        H.status = status
        H.body = body
        return H
    if proto in ("xmpp", "jabber"):
        return XMPPHandler
    if proto in PLAIN_BANNERS and PLAIN_BANNERS[proto]:
        banner = PLAIN_BANNERS[proto]

        class P(PlainBannerHandler):
            pass

        P.banner = banner
        return P
    raise SystemExit(f"rev9-fake-banners: no responder for proto={proto!r}")


class ReusingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--proto", required=True, help="protocol family")
    ap.add_argument("--port", required=True, type=int, help="TCP port to bind")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--timeout", type=float, default=90.0,
                    help="stop serving after this many seconds")
    args = ap.parse_args()
    handler = build_handler(args.proto)
    srv = ReusingTCPServer((args.host, args.port), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    print(f"[rev9-fake-banners] proto={args.proto} port={args.port} "
          f"bound on {args.host} serving for {args.timeout}s",
          file=sys.stderr, flush=True)
    time.sleep(args.timeout)
    srv.shutdown()
    srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
