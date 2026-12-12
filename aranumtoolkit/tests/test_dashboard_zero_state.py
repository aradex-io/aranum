#!/usr/bin/env python3
"""test_dashboard_zero_state.py — UX-26 (v0.36.12 stop-hook #8).

Pre-UX-26 the index always rendered `<section class="tiles">` — on a
run with zero findings every tile was suppressed (L-21) but the
wrapper remained, producing a visible gap below the hero.  UX-26
suppresses the wrapper and surfaces a context-aware zero-state card:

  * "No run data captured" when there are no hosts, no events and no
    ports (e.g. auto-enum.sh failed before writing per-host dirs).
  * "Clean run — no findings" when hosts were scanned but produced no
    scoring hits (inventory + timeline still populated).

This test runs the dashboard generator subprocess against two fixture
scan dirs and asserts each produces the correct zero-state card and
that the empty `<section class="tiles">` wrapper no longer appears.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
NET = REPO / "aranumtoolkit" / "network"
PY = sys.executable


def _render(scan_dir: Path) -> str:
    """Render dashboard into tmpdir and return index.html body."""
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "dash"
        r = subprocess.run(
            [PY, str(NET / "report-dashboard.py"),
             str(scan_dir), "--output", str(out)],
            capture_output=True, text=True, timeout=120, check=False,
        )
        assert r.returncode == 0, f"render failed: {r.stderr}"
        return (out / "index.html").read_text(encoding="utf-8")


class TestZeroStateBareRun(unittest.TestCase):
    """Scan dir with NO host subdirs at all — the 'bare' case."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.scan = Path(self._tmp.name) / "scan"
        self.scan.mkdir(parents=True)
        self.html = _render(self.scan)

    def tearDown(self):
        self._tmp.cleanup()

    def test_empty_tiles_wrapper_is_gone(self):
        """The old empty `<section class="tiles">\\n\\n</section>`
        block must not appear."""
        self.assertNotIn('<section class="tiles">\n\n</section>', self.html)

    def test_zero_state_card_is_present(self):
        self.assertIn('class="card zero-state"', self.html)

    def test_bare_copy_names_the_failure_mode(self):
        self.assertIn("No run data captured", self.html)
        self.assertIn("auto-enum.sh", self.html)

    def test_aria_live_is_polite(self):
        self.assertIn('aria-live="polite"', self.html)


class TestZeroStateCleanRun(unittest.TestCase):
    """Scan dir has one host but no findings — the 'clean' case."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.scan = Path(self._tmp.name) / "scan"
        hostdir = self.scan / "10.0.0.21"
        hostdir.mkdir(parents=True)
        (hostdir / "_meta.json").write_text(json.dumps(
            {"host": "10.0.0.21", "port": 22, "status": "OK"}
        ))
        (hostdir / "linenum.txt").write_text("# no POSTURE lines")
        self.html = _render(self.scan)

    def tearDown(self):
        self._tmp.cleanup()

    def test_clean_copy_names_the_clean_outcome(self):
        self.assertIn("Clean run — no findings", self.html)
        self.assertIn("inventory", self.html)
        self.assertIn("timeline", self.html)

    def test_bare_copy_is_not_used_when_a_host_is_present(self):
        self.assertNotIn("No run data captured", self.html)


if __name__ == "__main__":
    unittest.main()
