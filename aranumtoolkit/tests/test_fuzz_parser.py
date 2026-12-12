#!/usr/bin/env python3
"""Regression tests for aranumtoolkit/fuzz/parser.py.

PLAN-006 Feature C step 1: raw HTTP request parser with FUZZ marker.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest


REPO = Path(__file__).resolve().parents[2]
MOD_PATH = REPO / "aranumtoolkit" / "fuzz" / "parser.py"


def _load():
    name = "aranum_fuzz_parser"
    spec = importlib.util.spec_from_file_location(name, MOD_PATH)
    assert spec is not None and spec.loader is not None
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


P = _load()


REQ_BODY_ONE = (
    "POST /api/login HTTP/1.1\r\n"
    "Host: target.lab\r\n"
    "Content-Type: application/json\r\n"
    "\r\n"
    '{"user":"admin","host":"FUZZ"}'
)

REQ_PATH_ONE = (
    "GET /search?q=FUZZ HTTP/1.1\r\n"
    "Host: target.lab:8443\r\n"
    "\r\n"
)

REQ_HEADER_ONE = (
    "GET / HTTP/1.1\r\n"
    "Host: target.lab\r\n"
    "X-Forwarded-For: FUZZ\r\n"
    "\r\n"
)

REQ_NONE = (
    "GET / HTTP/1.1\r\n"
    "Host: target.lab\r\n"
    "\r\n"
)

REQ_TWO = (
    "POST /api HTTP/1.1\r\n"
    "Host: target.lab\r\n"
    "\r\n"
    '{"a":"FUZZ","b":"FUZZ"}'
)


class TestParse:
    def test_body_marker(self):
        r = P.parse(REQ_BODY_ONE)
        assert r.method == "POST"
        assert r.raw_target == "/api/login"
        assert r.http_version == "HTTP/1.1"
        assert r.marker_position == "body"
        assert r.header("Content-Type") == "application/json"
        assert r.header("content-type") == "application/json"   # case-insensitive
        assert r.target_host() == "target.lab"
        assert r.target_port() == 80

    def test_request_line_marker_with_port(self):
        r = P.parse(REQ_PATH_ONE)
        assert r.marker_position == "request-line"
        assert r.target_host() == "target.lab"
        assert r.target_port() == 8443
        assert r.target_url("https") == "https://target.lab:8443/search?q=FUZZ"

    def test_header_marker(self):
        r = P.parse(REQ_HEADER_ONE)
        assert r.marker_position == "header-value:X-Forwarded-For"

    def test_no_marker(self):
        r = P.parse(REQ_NONE)
        assert r.marker_position == "none"

    def test_two_markers_rejected(self):
        with pytest.raises(P.ParseError):
            P.parse(REQ_TWO)

    def test_missing_host_rejected(self):
        with pytest.raises(P.ParseError):
            P.parse("GET / HTTP/1.1\r\n\r\n")

    def test_empty_rejected(self):
        with pytest.raises(P.ParseError):
            P.parse("")

    def test_lf_only_accepted(self):
        r = P.parse("GET /x?q=FUZZ HTTP/1.1\nHost: t.lab\n\n")
        assert r.marker_position == "request-line"

    def test_malformed_requestline(self):
        with pytest.raises(P.ParseError):
            P.parse("NOT A REQUEST LINE\r\nHost: t.lab\r\n\r\n")

    def test_malformed_header(self):
        with pytest.raises(P.ParseError):
            P.parse("GET / HTTP/1.1\r\nHost: t.lab\r\nbogus-line\r\n\r\n")


class TestRender:
    def test_body(self):
        r = P.parse(REQ_BODY_ONE).render("`id`")
        assert '"host":"`id`"' in r.body
        assert "FUZZ" not in r.body

    def test_request_line(self):
        r = P.parse(REQ_PATH_ONE).render("' OR 1=1--")
        assert r.raw_target == "/search?q=' OR 1=1--"
        assert "FUZZ" not in r.raw_target

    def test_header(self):
        r = P.parse(REQ_HEADER_ONE).render("127.0.0.1")
        assert r.header("X-Forwarded-For") == "127.0.0.1"
        assert all("FUZZ" not in h.value for h in r.headers)

    def test_render_no_marker_is_noop(self):
        r = P.parse(REQ_NONE)
        assert r.render("anything").raw_target == r.raw_target


class TestWireSerialize:
    def test_as_wire_bytes_crlf(self):
        r = P.parse(REQ_BODY_ONE)
        wire = r.as_wire_bytes()
        assert wire.startswith(b"POST /api/login HTTP/1.1\r\n")
        assert b"\r\n\r\n" in wire
        assert wire.endswith(b'{"user":"admin","host":"FUZZ"}')


class TestTargetHelpers:
    def test_url_default_scheme_http(self):
        r = P.parse(REQ_BODY_ONE)
        assert r.target_url() == "http://target.lab/api/login"

    def test_url_https(self):
        r = P.parse(REQ_BODY_ONE)
        assert r.target_url("https") == "https://target.lab/api/login"

    def test_port_default_443_for_https(self):
        r = P.parse(REQ_BODY_ONE)
        assert r.target_port("https") == 443


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
