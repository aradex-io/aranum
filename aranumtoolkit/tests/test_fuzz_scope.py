#!/usr/bin/env python3
"""Regression tests for aranumtoolkit/fuzz/scope.py.

PLAN-006 Feature C step 3: scope-gate OPSEC §9 invariant #1 enforcer.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest


REPO = Path(__file__).resolve().parents[2]
MOD_PATH = REPO / "aranumtoolkit" / "fuzz" / "scope.py"


def _load():
    name = "aranum_fuzz_scope"
    spec = importlib.util.spec_from_file_location(name, MOD_PATH)
    assert spec is not None and spec.loader is not None
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


S = _load()


class TestLoad:
    def test_file_missing(self, tmp_path):
        with pytest.raises(S.ScopeError) as ei:
            S.load_scope(tmp_path / "nope.json")
        assert "scope file not found" in str(ei.value)

    def test_not_json(self, tmp_path):
        p = tmp_path / "s.json"
        p.write_text("{not json")
        with pytest.raises(S.ScopeError) as ei:
            S.load_scope(p)
        assert "not valid JSON" in str(ei.value)

    def test_not_object(self, tmp_path):
        p = tmp_path / "s.json"
        p.write_text("[1,2,3]")
        with pytest.raises(S.ScopeError) as ei:
            S.load_scope(p)
        assert "JSON object" in str(ei.value)

    def test_bad_hosts_type(self, tmp_path):
        p = tmp_path / "s.json"
        p.write_text(json.dumps({"hosts": "not-a-list"}))
        with pytest.raises(S.ScopeError):
            S.load_scope(p)

    def test_bad_domain_element(self, tmp_path):
        p = tmp_path / "s.json"
        p.write_text(json.dumps({"domains": ["x.lab", 42]}))
        with pytest.raises(S.ScopeError):
            S.load_scope(p)


class TestAllows:
    def _scope(self, tmp_path, data):
        p = tmp_path / "scope.json"
        p.write_text(json.dumps(data))
        return S.load_scope(p)

    def test_exact_host(self, tmp_path):
        sc = self._scope(tmp_path, {"hosts": ["target.lab"]})
        assert sc.allows("target.lab")
        assert not sc.allows("other.lab")

    def test_case_insensitive(self, tmp_path):
        sc = self._scope(tmp_path, {"hosts": ["Target.LAB"]})
        assert sc.allows("target.lab")
        assert sc.allows("TARGET.LAB")

    def test_domain_suffix(self, tmp_path):
        sc = self._scope(tmp_path, {"domains": ["example.lab"]})
        assert sc.allows("example.lab")
        assert sc.allows("api.example.lab")
        assert sc.allows("deep.api.example.lab")
        assert not sc.allows("notexample.lab")
        assert not sc.allows("example.lab.evil.com")

    def test_empty_both_denies_all(self, tmp_path):
        sc = self._scope(tmp_path, {})
        assert not sc.allows("any.host")
        assert not sc.allows("")

    def test_empty_host_string_denied(self, tmp_path):
        sc = self._scope(tmp_path, {"hosts": ["x"]})
        assert not sc.allows("")


class TestRequire:
    def test_allows(self, tmp_path):
        p = tmp_path / "scope.json"
        p.write_text(json.dumps({"hosts": ["target.lab"]}))
        sc = S.require("target.lab", scope_file=p)
        assert "target.lab" in sc.hosts

    def test_denies_with_actionable_message(self, tmp_path):
        p = tmp_path / "scope.json"
        p.write_text(json.dumps({"hosts": ["target.lab"]}))
        with pytest.raises(S.ScopeError) as ei:
            S.require("other.lab", scope_file=p)
        msg = str(ei.value)
        assert "not in the scope map" in msg
        assert "other.lab" in msg
        assert "§9" in msg


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
