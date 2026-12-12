#!/usr/bin/env python3
"""test_dashboard_contamination.py — v0.36.21 P0 regression gate.

walk_findings() must never ingest a regenerated dashboard's own HTML/CSS/JS
as service evidence. The symptom was 8 CRITICAL pseudo-findings per dashboard
build (sev-critical, SEVERITY_RANK, cov-critical) carrying host="dashboard"
and service="reports", surfaced when callers passed the campaign root
(goad/) rather than goad/raw/ to report-dashboard.py.

This test wires up that exact layout and asserts walk_findings yields
zero findings attributed to the dashboard tree.
"""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
REPORT_PATH = REPO / "aranumtoolkit" / "network" / "report.py"


def _load_report():
    spec = importlib.util.spec_from_file_location("report_mod_contam", REPORT_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["report_mod_contam"] = mod
    spec.loader.exec_module(mod)
    return mod


class DashboardContaminationTest(unittest.TestCase):
    def test_regenerated_dashboard_is_not_walked(self):
        report = _load_report()
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            # One real service dir so the walker has something to iterate.
            svc = out / "http" / "10.0.0.1"
            svc.mkdir(parents=True)
            (svc / "banner.txt").write_text(
                "HTTP/1.1 200 OK\nServer: Apache/2.4.29\n", encoding="utf-8"
            )
            # A regenerated-dashboard tree at reports/dashboard/ — the layout
            # report-dashboard.py writes beside a campaign's raw/ dir.
            dash = out / "reports" / "dashboard"
            (dash / "assets").mkdir(parents=True)
            (dash / "index.html").write_text(
                "<html><body>sev-critical sev-high</body></html>", encoding="utf-8"
            )
            (dash / "assets" / "dashboard.css").write_text(
                ".sev-critical { color: #f04747; } .cov-critical {}", encoding="utf-8"
            )
            (dash / "assets" / "dashboard.js").write_text(
                "const SEVERITY_RANK = { critical: 4 };", encoding="utf-8"
            )
            (dash / "attack.html").write_text(
                ".chip-critical { background: #f04747; }", encoding="utf-8"
            )

            rules = report._load_rules(None)
            findings = list(report.walk_findings(out, rules))

            contaminated = [
                f for f in findings
                if (f.get("host") or "").lower() == "dashboard"
                or (f.get("service") or "").lower() == "reports"
            ]
            self.assertEqual(
                contaminated, [],
                f"walk_findings ingested regenerated-dashboard files as findings: "
                f"{contaminated!r}"
            )

    def test_is_generated_dashboard_dir_detects_tree(self):
        report = _load_report()
        with tempfile.TemporaryDirectory() as td:
            dash = Path(td) / "dashboard"
            (dash / "assets").mkdir(parents=True)
            (dash / "index.html").write_text("<html/>", encoding="utf-8")
            (dash / "assets" / "dashboard.css").write_text("", encoding="utf-8")
            (dash / "assets" / "dashboard.js").write_text("", encoding="utf-8")
            self.assertTrue(report._is_generated_dashboard_dir(dash))

            plain = Path(td) / "plain_service"
            plain.mkdir()
            (plain / "index.html").write_text("<html/>", encoding="utf-8")
            self.assertFalse(report._is_generated_dashboard_dir(plain))


if __name__ == "__main__":
    unittest.main()
