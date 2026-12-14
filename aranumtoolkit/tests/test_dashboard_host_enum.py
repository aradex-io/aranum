#!/usr/bin/env python3
"""test_dashboard_host_enum.py - report-dashboard.py projects summary.host_enum_results into data.json (ADR-008, C12).

ADDENDUM-01 s3.6: the dashboard copies the wrapper results report.py reads into the `summary` object of
data.json, only when there are any, at the two edit sites in report-dashboard.py (the model dict in
build_index() and the payload in export_data_json()). The dashboard model gains a `host_enum_results` field.
No new top-level data.json key appears: the golden key set below is the one the payload had before.

Run with: python3 -m pytest aranumtoolkit/tests/test_dashboard_host_enum.py
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
NET = REPO / "aranumtoolkit" / "network"

INV_A = "11111111-1111-4111-8111-111111111111"
INV_B = "22222222-2222-4222-8222-222222222222"
HOST = "10.0.0.21"
SUID = "-rwsr-xr-x 1 root root 1234 Jun 01 2024 /usr/bin/perl"

# data.json before ADR-008: every top-level key, and the keys of its `summary`
GOLDEN_TOP_KEYS = ["findings", "generated_at", "guidance", "hosts", "inbox", "inventory", "out_dir",
                   "services", "summary"]
GOLDEN_SUMMARY_KEYS = ["counts", "n_hosts", "n_ports", "n_services"]

# what the two segments below must come out as
GOLDEN_RESULTS = [
    {"host": HOST, "collector": "posture", "invocation_id": INV_A, "status": "completed", "rc": 0,
     "dur_ms": 5, "bytes_out": 7, "bytes_err": 0, "watchdog_fired": False, "oom_suspected": False,
     "started_at": "2026-12-14T10:00:00Z", "evidence_path": "lin1/linenum.txt"},
    {"host": HOST, "collector": "privesc", "invocation_id": INV_B, "status": "timeout", "rc": "-",
     "dur_ms": 5, "bytes_out": 7, "bytes_err": 0, "watchdog_fired": True, "oom_suspected": False,
     "started_at": "2026-12-14T10:00:00Z", "evidence_path": "lin1/linenum.txt"},
]


def _load_dashboard():
    spec = importlib.util.spec_from_file_location("report_dashboard_host_enum", NET / "report-dashboard.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["report_dashboard_host_enum"] = mod
    spec.loader.exec_module(mod)
    return mod


def _begin(slug: str, inv: str) -> str:
    return f"[COLLECTOR-BEGIN] collector={slug} inv={inv} host={HOST} ts=2026-12-14T10:00:00Z"


def _boundary(slug: str, inv: str) -> str:
    return f"--- collector={slug} inv={inv} ---"


def _result(slug: str, inv: str, status: str = "completed", rc: str = "0", extra: str = "") -> str:
    return (f"[RESULT] collector={slug} status={status} rc={rc} dur_ms=5 bytes_out=7 bytes_err=0 "
            f"inv={inv} record_version=1{extra}")


def _manifest() -> list:
    return [{"host": HOST, "collector": slug, "invocation_id": inv, "started_at": "2026-12-14T10:00:00+00:00",
             "status": "pending", "watchdog_fired": False} for slug, inv in (("posture", INV_A), ("privesc", INV_B))]


WRAPPED = [_begin("posture", INV_A), _boundary("posture", INV_A), SUID, _result("posture", INV_A),
           _begin("privesc", INV_B), _boundary("privesc", INV_B),
           _result("privesc", INV_B, "timeout", "-", " watchdog_fired=true")]


class TestDashboardHostEnum(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.scan = self.root / "scan"

    def scan_host(self, lines: list, invocations: "list | None") -> Path:
        d = self.scan / "lin1"
        d.mkdir(parents=True)
        meta = {"host": HOST, "port": 22, "status": "OK"}
        if invocations is not None:
            meta["invocations"] = invocations
        (d / "_meta.json").write_text(json.dumps(meta), encoding="utf-8")
        (d / "linenum.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return self.scan

    def data_json(self) -> dict:
        out = self.root / "dash"
        p = subprocess.run([sys.executable, "-B", str(NET / "report-dashboard.py"), str(self.scan),
                            "--output", str(out)], capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads((out / "data.json").read_text(encoding="utf-8"))

    def test_the_results_are_copied_into_the_summary_of_data_json(self):
        self.scan_host(WRAPPED, _manifest())
        doc = self.data_json()
        self.assertEqual(doc["summary"]["host_enum_results"], GOLDEN_RESULTS)
        self.assertEqual(sorted(doc["summary"]), sorted(GOLDEN_SUMMARY_KEYS + ["host_enum_results"]))

    def test_data_json_gains_no_top_level_key(self):
        self.scan_host(WRAPPED, _manifest())
        self.assertEqual(sorted(self.data_json()), GOLDEN_TOP_KEYS)

    def test_a_scan_without_a_manifest_is_unchanged(self):
        self.scan_host([SUID], None)
        doc = self.data_json()
        self.assertEqual(sorted(doc), GOLDEN_TOP_KEYS)
        self.assertEqual(sorted(doc["summary"]), GOLDEN_SUMMARY_KEYS)

    def test_the_key_is_absent_when_no_record_was_accepted(self):
        # records, but the manifest holds none of them: every one is rejected, so there is nothing to project
        self.scan_host(WRAPPED, [])
        doc = self.data_json()
        self.assertEqual(sorted(doc["summary"]), GOLDEN_SUMMARY_KEYS)

    def test_warnings_are_not_part_of_the_projection(self):
        self.scan_host(WRAPPED[:3], _manifest())            # the first collector never wrote its RESULT
        text = json.dumps(self.data_json())
        self.assertNotIn("host_enum_warnings", text)
        self.assertNotIn("missing_result", text)

    def test_the_model_carries_the_field_and_the_findings_still_load(self):
        dash = _load_dashboard()
        self.scan_host(WRAPPED, _manifest())
        model = dash.build_index(self.scan, False, None)
        self.assertEqual(model["host_enum_results"], GOLDEN_RESULTS)
        self.assertTrue(any("/usr/bin/perl" in f["line"] for f in model["findings"]))
        shutil.rmtree(self.scan)
        self.scan_host([SUID], None)
        self.assertEqual(dash.build_index(self.scan, False, None)["host_enum_results"], [])

    def test_a_model_built_without_the_field_still_exports(self):
        # other callers hand export_data_json() a model built elsewhere
        dash = _load_dashboard()
        self.scan_host([SUID], None)
        model = dash.build_index(self.scan, False, None)
        del model["host_enum_results"]
        self.assertNotIn("host_enum_results", json.loads(dash.export_data_json(model))["summary"])


if __name__ == "__main__":
    unittest.main()
