#!/usr/bin/env python3
"""test_all81_classifier.py — pin the integrity of the all-81 verdict.

Stop-hook #7 (2026-12-11, v0.36.10) called out that the `netbios-ns`
promotion was resolved by amending the matrix via `LIVE_CROSSCHECK_HITS`
and changing the classifier, not by re-validating.  The `GATED-REFUSAL`
branch in `scripts/all81-live-run.py::_classify` is now load-bearing:
it has to come BEFORE the generic `[+]/[!]` finding scan, otherwise a
dispatcher that correctly refuses an opt-in gate (`ENUM_RUN_IKE=1`)
reads as a `LIVE-CONTAINER` finding.

This test imports the classifier directly and pins:

  * `[!] enum-*.sh refuses to run ...` → `GATED-REFUSAL`
    (NOT `LIVE-CONTAINER`, even though the line starts with `[!]`)
  * `[+] ...` → `LIVE-CONTAINER`
  * `[i] ...` → `LIVE-NETWORK-INFO`
  * non-empty log + reachable socket → `LIVE-NETWORK`
  * non-empty log + no socket → `CLEAN-NOOP`
  * empty log → `SILENT`

A future refactor cannot regress the precedence without turning this
test red.
"""
from __future__ import annotations

import importlib.util
import socket
import sys
from pathlib import Path
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "all81-live-run.py"


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "_all81_live_run_mod", SCRIPT,
    )
    assert spec is not None and spec.loader is not None, SCRIPT
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _load_module()


class TestGatedRefusalTakesPrecedence:
    def test_bang_refuses_to_run_is_gated_refusal_not_finding(self, mod):
        """`[!] enum-ike.sh refuses to run without ENUM_RUN_IKE=1`
        starts with `[!]` BUT names a gated refusal — must grade as
        GATED-REFUSAL, not LIVE-CONTAINER."""
        log = (
            "[!] enum-ike.sh refuses to run without ENUM_RUN_IKE=1\n"
        )
        assert mod._classify(log, port=500) == "GATED-REFUSAL"

    def test_refuses_to_run_wins_even_mixed_with_finding_prefix(self, mod):
        """If both a gated-refusal line AND a `[+]` finding appear,
        the gated-refusal line still carries — the dispatcher refused,
        so any `[+]` is residual from a prior pass, not a finding."""
        log = (
            "[+] residual leftover line\n"
            "[!] enum-mqtt.sh refuses to run without ENUM_RUN_MQTT=1\n"
        )
        assert mod._classify(log, port=1883) == "GATED-REFUSAL"

    def test_plain_bang_without_refuses_to_run_is_a_finding(self, mod):
        """A `[!] ...` line that is NOT the refusal sentinel is still a
        normal container finding."""
        log = "[!] rsync module `pub` exposes an anonymous listing\n"
        assert mod._classify(log, port=873) == "LIVE-CONTAINER"


class TestFindingGrades:
    def test_plus_is_live_container(self, mod):
        log = "[+] NetBIOS name table exposed: 127.0.0.1 — name=foo\n"
        assert mod._classify(log, port=137) == "LIVE-CONTAINER"

    def test_info_is_live_network_info(self, mod):
        log = "[i] port 8009/tcp confirmed open — AJP13\n"
        assert mod._classify(log, port=8009) == "LIVE-NETWORK-INFO"


class TestFallbackGrades:
    def test_nonempty_log_with_reachable_socket_is_live_network(self, mod):
        """Dispatcher printed something, port is reachable, no finding
        line emitted — that's a clean live-network probe."""
        log = "scanning 127.0.0.1:22 ...\ndone.\n"
        with mock.patch.object(socket, "create_connection",
                               return_value=mock.MagicMock()):
            assert mod._classify(log, port=22) == "LIVE-NETWORK"

    def test_nonempty_log_with_unreachable_socket_is_clean_noop(self, mod):
        """Dispatcher printed something, port NOT reachable — the
        STRUCTURAL case when no fixture is up."""
        log = "scanning 127.0.0.1:65535 ...\nno response.\n"
        with mock.patch.object(socket, "create_connection",
                               side_effect=OSError("connection refused")):
            assert mod._classify(log, port=65535) == "CLEAN-NOOP"

    def test_empty_log_is_silent(self, mod):
        """No output at all — the audit's hard failure."""
        assert mod._classify("", port=None) == "SILENT"

    def test_whitespace_only_log_is_silent(self, mod):
        """Pure whitespace counts as no content."""
        assert mod._classify("   \n\t\n", port=None) == "SILENT"
