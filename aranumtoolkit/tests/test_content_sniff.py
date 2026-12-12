#!/usr/bin/env python3
"""Regression tests for aranumtoolkit/network/_content_sniff.py.

PLAN-006 Feature A: content-sniff detection catalogue. Every row
here pins one signature to its expected (kind, confidence) outcome
so a careless regex edit fails loudly.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest


REPO = Path(__file__).resolve().parents[2]
SNIFF_PATH = REPO / "aranumtoolkit" / "network" / "_content_sniff.py"


def _load():
    name = "aranum_content_sniff"
    spec = importlib.util.spec_from_file_location(name, SNIFF_PATH)
    assert spec is not None and spec.loader is not None
    m = importlib.util.module_from_spec(spec)
    # dataclass(frozen=True) consults sys.modules[cls.__module__] during
    # construction; register the module *before* exec so the lookup finds it.
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


MOD = _load()
sniff = MOD.sniff


def _kinds(hits):
    return [(h.kind, h.confidence) for h in hits]


class TestJsonRpcBody:
    def test_jsonrpc_20_result(self):
        body = '{"jsonrpc":"2.0","method":"foo","result":42,"id":1}'
        assert ("jsonrpc-2.0", "HIGH") in _kinds(sniff(body=body))

    def test_jsonrpc_10_result(self):
        body = '{"jsonrpc":"1.0","method":"bar","id":1}'
        assert ("jsonrpc-1.0", "HIGH") in _kinds(sniff(body=body))

    def test_jsonrpc_shape_without_version(self):
        body = '{"method":"foo","params":[],"id":1,"result":null,"error":null}'
        kinds = _kinds(sniff(body=body))
        assert ("jsonrpc-2.0", "MEDIUM") in kinds
        assert ("jsonrpc-2.0", "HIGH") not in kinds

    def test_negative_plain_html(self):
        assert sniff(body="<html><body>hello</body></html>") == []


class TestXmlRpcBody:
    def test_method_call_tag(self):
        body = '<?xml version="1.0"?><methodCall><methodName>x</methodName></methodCall>'
        assert ("xmlrpc", "HIGH") in _kinds(sniff(body=body))

    def test_fault_response(self):
        body = '<methodResponse><fault><value><struct/></value></fault></methodResponse>'
        kinds = _kinds(sniff(body=body))
        # Both the tag match AND the fault match fire. Both HIGH; dedupe keys differ.
        assert kinds.count(("xmlrpc", "HIGH")) >= 1


class TestContentTypeHeaders:
    def test_xmlrpc_content_type(self):
        hits = sniff(body="", headers={"Content-Type": "application/xml-rpc; charset=utf-8"})
        assert ("xmlrpc", "HIGH") in _kinds(hits)

    def test_jsonrpc_content_type(self):
        hits = sniff(body="", headers={"Content-Type": "application/json-rpc"})
        assert ("jsonrpc-2.0", "HIGH") in _kinds(hits)


class TestFrameworkBanners:
    def test_werkzeug_plus_rpc_body(self):
        # Werkzeug alone should NOT emit rpc-framework;
        # Werkzeug + method body shape should.
        body = '{"method":"foo","params":[],"id":1}'
        hits = sniff(body=body, headers={"Server": "Werkzeug/2.3.0 Python/3.11"})
        assert ("rpc-framework", "HIGH") in _kinds(hits)

    def test_werkzeug_without_rpc_body_is_silent(self):
        hits = sniff(body="<h1>hello</h1>",
                     headers={"Server": "Werkzeug/2.3.0 Python/3.11"})
        assert ("rpc-framework", "HIGH") not in _kinds(hits)

    def test_jsonrpcserver_banner(self):
        hits = sniff(body="", headers={"Server": "jsonrpcserver/4.1.3"})
        assert ("rpc-framework", "HIGH") in _kinds(hits)

    def test_flask_jsonrpc_in_xpowered(self):
        hits = sniff(body="", headers={"X-Powered-By": "Flask-JSONRPC"})
        assert ("rpc-framework", "HIGH") in _kinds(hits)

    def test_aiohttp_jrpc_marker(self):
        hits = sniff(body="aiohttp-json-rpc session active")
        assert ("rpc-framework", "HIGH") in _kinds(hits)

    def test_asti_voisus_detected(self):
        hits = sniff(body="<title>ASTi Voisus Simulation Server</title>")
        assert ("rpc-framework", "HIGH") in _kinds(hits)


class TestHtmlReferences:
    def test_form_action_rpc_path(self):
        body = '<form action="/api/jsonrpc" method="post">'
        kinds = _kinds(sniff(body=body))
        # Either rpc-reference MEDIUM (form action regex) or HIGH (form enctype).
        assert any(k == "rpc-reference" for k, _ in kinds)

    def test_body_mentions_rpc_discover(self):
        hits = sniff(body='call /jsonrpc then rpc.discover for the full list')
        assert ("rpc-reference", "HIGH") in _kinds(hits)

    def test_form_enctype_xml_rpc(self):
        body = '<form enctype="application/xml-rpc">'
        assert ("rpc-reference", "HIGH") in _kinds(sniff(body=body))


class TestAdjacentSurfaces:
    def test_graphql_schema_marker(self):
        hits = sniff(body='{"__schema":{"queryType":{"name":"Query"}}}')
        assert ("graphql", "HIGH") in _kinds(hits)

    def test_swagger_v3(self):
        hits = sniff(body='openapi: "3.0.0"')
        assert ("swagger", "HIGH") in _kinds(hits)

    def test_prometheus_metrics(self):
        body = "# HELP http_requests_total Total\n# TYPE http_requests_total counter\n"
        hits = sniff(body=body)
        assert ("api-surface", "HIGH") in _kinds(hits)

    def test_admin_title(self):
        body = '<html><head><title>FooBar Admin Dashboard</title></head></html>'
        hits = sniff(body=body)
        assert ("admin-surface", "MEDIUM") in _kinds(hits)


class TestOrdering:
    def test_high_before_medium(self):
        body = (
            '{"jsonrpc":"2.0","method":"x"}'              # HIGH
            '<form action="/api/jsonrpc" method="post">'  # MEDIUM
        )
        hits = sniff(body=body)
        confs = [h.confidence for h in hits]
        # HIGH groups first.
        assert confs[0] == "HIGH"

    def test_dedup(self):
        # Same XML-RPC body shouldn't emit the identical (kind, hint) twice.
        body = '<methodCall><methodName>x</methodName></methodCall>' * 5
        hits = sniff(body=body)
        pairs = [(h.kind, h.hint) for h in hits]
        assert len(pairs) == len(set(pairs))


class TestEmpty:
    def test_empty_body_empty_headers(self):
        assert sniff(body="") == []

    def test_only_server_header_no_rpc(self):
        hits = sniff(body="", headers={"Server": "nginx/1.25"})
        assert hits == []


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
