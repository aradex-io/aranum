#!/usr/bin/env python3
"""Hermetic regression tests for the unified CLI help surface."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest


REPO = Path(__file__).resolve().parents[2]
ARANUM_PATH = REPO / "aranum.py"


def _load_aranum():
    spec = importlib.util.spec_from_file_location("aranum_cli_help_tests", ARANUM_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ARANUM = _load_aranum()


@pytest.mark.parametrize("subcommand", sorted(ARANUM._COMMANDS))
def test_subcommand_help_uses_wrapper_prog_without_absolute_paths(
    subcommand, tmp_path, monkeypatch, capfd
):
    monkeypatch.setattr(ARANUM, "OUTPUTS_DIR", tmp_path / "outputs")
    monkeypatch.delenv("ARANUM_PROG", raising=False)

    assert ARANUM.main([subcommand, "--help"]) == 0
    captured = capfd.readouterr()
    output = captured.out + captured.err

    assert f"usage: aranum {subcommand}" in output.lower()
    assert str(REPO) not in output
    assert "/srv/" not in output


def test_top_level_help_showcases_recommended_sweep_path(capfd):
    assert ARANUM.main(["--help"]) == 0
    output = capfd.readouterr().out

    assert "aranum sweep 10.0.0.0/24 --creds creds.txt -o out" in output
    assert "recommended one-command path" in output.lower()
