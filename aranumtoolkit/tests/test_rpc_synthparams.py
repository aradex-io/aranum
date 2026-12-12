#!/usr/bin/env python3
"""Regression tests for aranumtoolkit/network/_rpc_synthparams.py.

PLAN-006 Feature A step 2: safe-literal RPC parameter synthesizer.
Every row pins one input shape to its expected literal output.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest


REPO = Path(__file__).resolve().parents[2]
MOD_PATH = REPO / "aranumtoolkit" / "network" / "_rpc_synthparams.py"


def _load():
    name = "aranum_rpc_synthparams"
    spec = importlib.util.spec_from_file_location(name, MOD_PATH)
    assert spec is not None and spec.loader is not None
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


MOD = _load()


class TestXmlRpcSynth:
    def test_zero_arg_return_only(self):
        assert MOD.synth_xmlrpc_params("int") == "<params></params>"

    def test_empty(self):
        assert MOD.synth_xmlrpc_params("") == "<params></params>"

    def test_single_string_arg(self):
        out = MOD.synth_xmlrpc_params("int;string")
        assert "<string>aranum-probe</string>" in out
        assert out.count("<param>") == 1

    def test_int_and_string(self):
        out = MOD.synth_xmlrpc_params("string;int;string")
        assert "<int>1</int>" in out
        assert "<string>aranum-probe</string>" in out
        assert out.count("<param>") == 2

    def test_boolean_false(self):
        out = MOD.synth_xmlrpc_params("int;boolean")
        # Safe default: never affirm; never say yes. False only.
        assert "<boolean>0</boolean>" in out

    def test_double(self):
        out = MOD.synth_xmlrpc_params("int;double")
        assert "<double>1.0</double>" in out

    def test_i4_i8_aliases(self):
        out = MOD.synth_xmlrpc_params("int;i4;i8")
        assert "<i4>1</i4>" in out
        assert "<i8>1</i8>" in out

    def test_base64_empty(self):
        out = MOD.synth_xmlrpc_params("int;base64")
        assert "<base64></base64>" in out

    def test_datetime(self):
        out = MOD.synth_xmlrpc_params("int;dateTime.iso8601")
        assert "<dateTime.iso8601>20260101T00:00:00</dateTime.iso8601>" in out

    def test_array(self):
        out = MOD.synth_xmlrpc_params("int;array")
        assert "<array><data></data></array>" in out

    def test_struct(self):
        out = MOD.synth_xmlrpc_params("int;struct")
        assert "<struct></struct>" in out

    def test_alternates_uses_first(self):
        # Two signatures joined with |; synth uses the first.
        out = MOD.synth_xmlrpc_params("int;string|int;int;int")
        assert "<string>aranum-probe</string>" in out
        assert "<int>1</int>" not in out

    def test_unknown_type_raises(self):
        with pytest.raises(ValueError):
            MOD.synth_xmlrpc_params("int;TotallyFakeCustomType")


class TestJsonRpcSynth:
    def test_empty_list(self):
        assert MOD.synth_json_params([]) == []

    def test_single_int(self):
        out = MOD.synth_json_params([{"name": "id", "schema": {"type": "integer"}}])
        assert out == [1]

    def test_string_and_int(self):
        out = MOD.synth_json_params([
            {"name": "name", "schema": {"type": "string"}},
            {"name": "id",   "schema": {"type": "integer"}},
        ])
        assert out == ["aranum-probe", 1]

    def test_boolean_false(self):
        out = MOD.synth_json_params([{"name": "active",
                                      "schema": {"type": "boolean"}}])
        assert out == [False]

    def test_number(self):
        out = MOD.synth_json_params([{"name": "ratio",
                                      "schema": {"type": "number"}}])
        assert out == [1.0]

    def test_array_default_empty(self):
        out = MOD.synth_json_params([{"name": "ids",
                                      "schema": {"type": "array"}}])
        assert out == [[]]

    def test_object_default_empty(self):
        out = MOD.synth_json_params([{"name": "meta",
                                      "schema": {"type": "object"}}])
        assert out == [{}]

    def test_null_type(self):
        out = MOD.synth_json_params([{"name": "x",
                                      "schema": {"type": "null"}}])
        assert out == [None]

    def test_missing_schema_type_raises(self):
        with pytest.raises(ValueError):
            MOD.synth_json_params([{"name": "x", "schema": {}}])

    def test_opaque_type_raises(self):
        with pytest.raises(ValueError):
            MOD.synth_json_params([{"name": "x",
                                    "schema": {"type": "CustomRef"}}])


class TestSafetyInvariants:
    def test_string_default_is_probe_token_not_admin_not_path(self):
        out = MOD.synth_xmlrpc_params("int;string")
        bad_substrs = ["admin", "root", "/", "\\", "../", "localhost",
                       "127.0.0.1", "'", '"', ";", "|", "&&", "$"]
        for bad in bad_substrs:
            if bad == '"':
                # "aranum-probe" literal has no " — the surrounding
                # XML carries them. Grep after the tag content.
                inner = out.split("<string>")[1].split("</string>")[0]
                assert bad not in inner, f"string default contains {bad!r}"
            else:
                inner = out.split("<string>")[1].split("</string>")[0]
                assert bad not in inner, f"string default contains {bad!r}"

    def test_string_default_literally_aranum_probe(self):
        # Pin the exact value so a well-meaning edit does not lose the
        # probe prefix that lets a target operator see it in logs.
        out = MOD.synth_xmlrpc_params("int;string")
        inner = out.split("<string>")[1].split("</string>")[0]
        assert inner == "aranum-probe"

    def test_boolean_default_is_false_only(self):
        out1 = MOD.synth_xmlrpc_params("int;boolean")
        out2 = MOD.synth_json_params([{"name": "b", "schema": {"type": "boolean"}}])
        assert "<boolean>0</boolean>" in out1 and "<boolean>1</boolean>" not in out1
        assert out2 == [False]


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
