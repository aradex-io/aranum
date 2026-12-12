#!/usr/bin/env python3
"""test_report_dashboard.py — the dashboard generator (report-dashboard.py) is the
largest module and had no unit test; it already regressed once (build_index dropping
AD-depth CRITICALs vs findings.json). These assert CRITICAL-parity with report.py,
the data.json search payload, and per-service wiki deep-links from a fixture.
"""
from __future__ import annotations

import inspect
import json
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
NET = REPO / "aranumtoolkit" / "network"
PY = sys.executable
REPORT_DASH_SRC = (NET / "report-dashboard.py").read_text(encoding="utf-8")


def _load_dashboard():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "report_dashboard_test", NET / "report-dashboard.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["report_dashboard_test"] = mod
    spec.loader.exec_module(mod)
    return mod


def _assert_wellformed(testcase: unittest.TestCase, out: Path) -> None:
    """Every generated *.html must parse without the stdlib HTMLParser raising,
    and data.json must be valid JSON. Guards against template holes / malformed
    markup / broken search payloads on adversarial engagement data."""
    pages = list(out.glob("*.html"))
    testcase.assertTrue(pages, f"no HTML pages generated in {out}")
    for p in pages:
        try:
            HTMLParser().feed(p.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:  # noqa: BLE001 — any parse failure is a bug
            testcase.fail(f"malformed HTML in {p.name}: {exc}")
    dj = out / "data.json"
    if dj.exists():
        json.loads(dj.read_text(encoding="utf-8"))  # raises -> test failure


def _fixture(root: Path) -> Path:
    """A scan tree with one CRITICAL (redis unauth) + one MEDIUM (http CORS)."""
    scan = root / "scan"
    (scan / "redis" / "10.0.0.1_6379").mkdir(parents=True)
    (scan / "redis" / "10.0.0.1_6379" / "info.txt").write_text(
        "[!!] UNAUTH Redis 10.0.0.1:6379 — redis_version:7.0.15 role:master\n")
    (scan / "http" / "10.0.0.2_80").mkdir(parents=True)
    (scan / "http" / "10.0.0.2_80" / "probe.txt").write_text("CORS reflect origin echoed\n")
    return scan


class TestReportDashboard(unittest.TestCase):
    def _run(self, args, **kw):
        r = subprocess.run(args, capture_output=True, text=True, timeout=90, **kw)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def test_dashboard_critical_parity_and_datajson(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            scan = _fixture(root)
            # 1) report.py to establish the CRITICAL truth set
            self._run([PY, str(NET / "report.py"), str(scan), "--findings-only"])
            findings = json.loads((scan / "findings.json").read_text())["findings"]
            crit_hosts = {f["host"] for f in findings if f["severity"] == "critical"}
            self.assertIn("10.0.0.1", crit_hosts, "redis unauth should be CRITICAL")

            # 2) dashboard from the same tree
            out = root / "dash"
            self._run([PY, str(NET / "report-dashboard.py"), str(scan), "--output", str(out)])

            # data.json search payload exists + has the expected shape
            dj = out / "data.json"
            self.assertTrue(dj.exists(), "dashboard must emit data.json")
            payload = json.loads(dj.read_text())
            self.assertTrue(isinstance(payload, (dict, list)), "data.json is JSON")

            # 3) CRITICAL parity: the redis CRITICAL must not be dropped by the
            # dashboard's index (the exact class of regression that shipped before).
            blob = " ".join(p.read_text(errors="replace") for p in out.glob("*.html"))
            self.assertIn("10.0.0.1", blob)
            self.assertRegex(blob.lower(), r"critical")

            # 4) per-service page deep-links to the quick-win wiki page
            svc = out / "service_redis.html"
            self.assertTrue(svc.exists())
            self.assertIn('href="wiki_redis.html"', svc.read_text())

    def test_service_only_in_services_per_host_gets_detail_page(self):
        dash = _load_dashboard()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            scan = root / "scan"
            scan.mkdir()
            model = dash.build_index(scan, False, None)
            model["services_per_host"] = {"10.0.0.8": ["winrm"]}

            self.assertEqual(model["findings"], [])
            self.assertNotIn("winrm", model["hosts_per_service"])
            self.assertFalse((scan / "winrm").exists())

            out = root / "dash"
            argv = ["report-dashboard.py", str(scan), "--output", str(out)]
            with mock.patch.object(dash, "build_index", return_value=model), \
                    mock.patch.object(sys, "argv", argv):
                self.assertEqual(dash.main(), 0)

            host_page = (out / "host_10.0.0.8.html").read_text()
            self.assertIn('href="service_winrm.html"', host_page)
            service_page = out / "service_winrm.html"
            self.assertTrue(service_page.is_file())
            self.assertIn("no findings emitted for this service", service_page.read_text())
            self.assertIn(
                '<tr><td>Services exercised</td><td class="num">1</td></tr>',
                (out / "index.html").read_text(),
            )

    def test_inventory_only_service_gets_detail_page_no_404(self):
        # V-FINDING-5 (live case): kerberos/rdp/winrm/mssql appeared as open-port
        # INVENTORY records only — no findings, no evidence dir, not in
        # services_per_host/hosts_per_service — yet host/inventory/hosts pages link
        # service_<svc>.html for them. The page-write loop must union inventory
        # services so those links resolve instead of 404ing.
        dash = _load_dashboard()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            scan = root / "scan"
            scan.mkdir()
            model = dash.build_index(scan, False, None)
            # An open-port service known ONLY through the inventory.
            model["inventory"] = [{
                "host": "10.0.0.9", "port": 88, "service": "kerberos",
                "n_findings": 0, "max_severity": "info", "findings": [],
                "evidence_files": [], "evidence_previews": [], "state": "probed",
            }]
            model["inventory_by_host"] = {"10.0.0.9": model["inventory"]}
            self.assertEqual(model["by_service"], {})
            self.assertNotIn("kerberos", model["hosts_per_service"])

            out = root / "dash"
            argv = ["report-dashboard.py", str(scan), "--output", str(out)]
            with mock.patch.object(dash, "build_index", return_value=model), \
                    mock.patch.object(sys, "argv", argv):
                self.assertEqual(dash.main(), 0)

            # The link exists somewhere AND its target page is generated (no 404).
            self.assertTrue((out / "service_kerberos.html").is_file(),
                            "inventory-only service must get a detail page")
            # No dangling service_<svc>.html link anywhere in the dashboard.
            import re as _re
            linked = set()
            for html in out.glob("*.html"):
                linked |= set(_re.findall(r'service_([a-z0-9_]+)\.html', html.read_text()))
            missing = [s for s in linked if not (out / f"service_{s}.html").is_file()]
            self.assertEqual(missing, [], f"dangling service links (404): {missing}")


class TestReportRobustness(unittest.TestCase):
    """Adversarial / malformed engagement data must never crash the generators
    (report.py + report-dashboard.py). Each case degrades to rc=0 with a clean,
    well-formed dashboard. Locks in the offline battle-test hardening."""

    def _report(self, scan: Path, *extra) -> subprocess.CompletedProcess:
        return subprocess.run(
            [PY, str(NET / "report.py"), str(scan), *extra],
            capture_output=True, text=True, timeout=90)

    def _dashboard(self, scan: Path, out: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [PY, str(NET / "report-dashboard.py"), str(scan), "--output", str(out)],
            capture_output=True, text=True, timeout=90)

    def _both_ok(self, scan: Path, out: Path):
        r = self._report(scan, "--findings-only")
        self.assertEqual(r.returncode, 0, f"report.py crashed: {r.stderr}")
        self.assertNotIn("Traceback", r.stderr)
        d = self._dashboard(scan, out)
        self.assertEqual(d.returncode, 0, f"dashboard crashed: {d.stderr}")
        self.assertNotIn("Traceback", d.stderr)
        _assert_wellformed(self, out)

    def test_empty_tree(self):
        with tempfile.TemporaryDirectory() as td:
            scan = Path(td) / "scan"; scan.mkdir()
            self._both_ok(scan, Path(td) / "out")

    def test_service_dir_with_zero_findings(self):
        with tempfile.TemporaryDirectory() as td:
            scan = Path(td) / "scan"
            (scan / "http" / "10.0.0.1").mkdir(parents=True)
            (scan / "http" / "10.0.0.1" / "out.txt").write_text("nothing here\n")
            self._both_ok(scan, Path(td) / "out")

    def test_non_utf8_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            scan = Path(td) / "scan"
            hd = scan / "http" / "10.0.0.2"; hd.mkdir(parents=True)
            (hd / "e.txt").write_bytes(
                b"UNAUTH \xff\xfe\x00 CRITICAL: UNAUTH NATS \x80\x81 anonymous\n")
            self._both_ok(scan, Path(td) / "out")

    def test_huge_line(self):
        with tempfile.TemporaryDirectory() as td:
            scan = Path(td) / "scan"
            hd = scan / "http" / "10.0.0.3"; hd.mkdir(parents=True)
            (hd / "big.txt").write_text("CRITICAL " + "A" * 500000 + "\n")
            self._both_ok(scan, Path(td) / "out")

    def test_malformed_service_metadata(self):
        with tempfile.TemporaryDirectory() as td:
            scan = Path(td) / "scan"
            hd = scan / "redis" / "10.0.0.4"; hd.mkdir(parents=True)
            (hd / "f.txt").write_text("[!!] UNAUTH Redis\n")
            (scan / "service-metadata.json").write_text("{ not valid json ]]")
            self._both_ok(scan, Path(td) / "out")

    def test_html_injection_is_escaped(self):
        with tempfile.TemporaryDirectory() as td:
            scan = Path(td) / "scan"
            hd = scan / "http" / "10.0.0.5"; hd.mkdir(parents=True)
            (hd / "f.txt").write_text(
                'CRITICAL: UNAUTH <script>alert(1)</script> '
                '</td><td>x & "q" <b>b</b>\n')
            out = Path(td) / "out"
            self._both_ok(scan, out)
            for p in out.glob("*.html"):
                self.assertNotIn("<script>alert(1)</script>", p.read_text(),
                                 f"unescaped injection leaked into {p.name}")

    def test_adversarial_names_do_not_escape_output(self):
        """Odd service/host directory names must not make the dashboard write a
        page outside --output (safe_name neutralises path separators)."""
        with tempfile.TemporaryDirectory() as td:
            scan = Path(td) / "scan"
            (scan / "smb" / "...--evil").mkdir(parents=True)
            (scan / "smb" / "...--evil" / "f.txt").write_text("CRITICAL: UNAUTH x\n")
            (scan / "we ird svc" / "a..b..c").mkdir(parents=True)
            (scan / "we ird svc" / "a..b..c" / "f.txt").write_text("UNAUTH y\n")
            out = Path(td) / "out"
            self._both_ok(scan, out)
            for p in out.rglob("*"):
                self.assertTrue(
                    out.resolve() in p.resolve().parents or p.resolve() == out.resolve(),
                    f"generated file escaped output dir: {p}")

    def test_redact_removes_every_ip(self):
        with tempfile.TemporaryDirectory() as td:
            scan = Path(td) / "scan"
            hd = scan / "http" / "10.0.0.6_8080"; hd.mkdir(parents=True)
            (hd / "f.txt").write_text(
                "CRITICAL: UNAUTH at 10.0.0.6 and 172.16.31.9 http://10.0.0.6:8080/x\n")
            r = self._report(scan, "--redact", "--findings-only")
            self.assertEqual(r.returncode, 0, r.stderr)
            import re
            blob = (scan / "findings.json").read_text()
            leaked = re.findall(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])", blob)
            self.assertEqual(leaked, [], f"raw IPs survived --redact: {leaked}")

    def test_symlink_evidence_is_not_followed_out_of_tree(self):
        """OPSEC §9 containment: a symlink whose target is outside the scan tree
        must never be read into findings."""
        with tempfile.TemporaryDirectory() as td:
            scan = Path(td) / "scan"
            hd = scan / "http" / "10.0.0.7"; hd.mkdir(parents=True)
            secret = Path(td) / "secret.txt"
            secret.write_text("CRITICAL: UNAUTH totally-a-finding\n")
            try:
                (hd / "leak.txt").symlink_to(secret)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unsupported on this platform")
            r = self._report(scan, "--findings-only")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads((scan / "findings.json").read_text())["findings"]
            self.assertEqual(findings, [],
                             "symlink target outside the scan tree was ingested")


class TestDashboardValidationFixes(unittest.TestCase):
    """Regression guards for the headless-browser dashboard validation findings:
    DEFECT 1 (sortable column-index misalignment) and DEFECT 2 (phantom empty-host
    "unknown" host from run-scope findings). See docs/review/."""

    def test_target_page_run_scope_points_at_severity_not_host_unknown(self):
        dash = _load_dashboard()
        self.assertEqual(dash.target_page({"host": "", "severity": "high"}),
                         "severity_high.html")
        self.assertEqual(dash.target_page({"host": "", "severity": None}),
                         "severity_info.html")
        self.assertTrue(dash.target_page({"host": "corp.local", "scope": "domain"})
                        .startswith("ad.html#domain-"))
        self.assertEqual(dash.target_page({"host": "10.0.0.1"}), "host_10.0.0.1.html")

    def test_target_link_run_scope_is_labelled_chip_not_blank_anchor(self):
        dash = _load_dashboard()
        link = dash.target_link({"host": "", "severity": "info"})
        self.assertIn("run-scope", link)
        self.assertNotIn("host_unknown.html", link)
        self.assertNotIn('"></a>', link)  # never a blank-text anchor (href then immediate close)
        normal = dash.target_link({"host": "10.0.0.1", "severity": "high"})
        self.assertIn('href="host_10.0.0.1.html"', normal)

    def test_target_routes_non_string_host_through_run_scope_not_host_page(self):
        # DEFECT 2 — raw-value boundary. `_real_host` is called on the raw host
        # (not str(host)), because `str(None)/str(0)/str(False)` → "None"/"0"/
        # "False" are TRUTHY filename strings that safe_name would accept — but
        # the raw-value gated structures (by_host, services_per_host, inventory,
        # posture) all reject them, so the host_None.html / host_0.html page
        # would never be generated. target_page and target_link must agree.
        dash = _load_dashboard()
        for junk in (None, 0, False):
            tp = dash.target_page({"host": junk, "severity": "high", "service": "http"})
            self.assertTrue(tp.startswith("severity_"),
                            f"target_page({junk!r}) should link to severity, got {tp!r}")
            self.assertNotIn("host_", tp.split(".")[0],
                             f"target_page({junk!r}) must not produce a host_* page")
            tl = dash.target_link({"host": junk, "severity": "high"})
            self.assertIn("run-scope", tl,
                          f"target_link({junk!r}) must render as run-scope chip")
            self.assertNotIn(f"host_{junk}.html", tl,
                             f"target_link({junk!r}) must not link to host_{junk}.html")

    def test_is_run_scope_treats_empty_host_as_unattributed(self):
        dash = _load_dashboard()
        self.assertTrue(dash._is_run_scope({"host": ""}))
        self.assertTrue(dash._is_run_scope({"host": None}))
        self.assertTrue(dash._is_run_scope({"scope": "run", "host": "x"}))
        self.assertTrue(dash._is_run_scope({"host": "(dispatcher)"}))
        self.assertFalse(dash._is_run_scope({"host": "10.0.0.1"}))
        # a domain-scope finding is NOT run-scope even with no host key.
        self.assertFalse(dash._is_run_scope({"host": "", "scope": "domain"}))

    def test_sort_handler_indexes_body_cells_by_dom_column(self):
        # DEFECT 1 guard: the click handler must read body cells by the header's
        # REAL DOM position, not its index among data-sort headers (which silently
        # reordered a DIFFERENT column than the header's label whenever a
        # non-sortable <th> preceded a sortable one). The behavioural proof is the
        # headless-browser per-column sort check recorded in docs/review.
        self.assertIn("indexOf.call(th.parentNode.children, th)", REPORT_DASH_SRC)
        self.assertNotIn("ths.forEach((th, colIdx)", REPORT_DASH_SRC)

    def test_sort_handler_uses_direct_child_rows_not_descendants(self):
        # DEFECT 3 guard: sort units must be the tbody's DIRECT child rows, never
        # `tbody.querySelectorAll("tr")` — which also descends into each host's
        # nested port table and reparents those nested rows as stray top-level host
        # rows, corrupting the table. The behavioural proof is the headless DOM-
        # integrity check (direct-row count unchanged after sort) in docs/review.
        self.assertIn("Array.from(tbody.children)", REPORT_DASH_SRC)
        # the exact old sort-unit form (descendant select wrapped for sorting) is gone
        self.assertNotIn('Array.from(tbody.querySelectorAll("tr"))', REPORT_DASH_SRC)

    def test_real_host_rejects_names_that_sanitise_to_unknown(self):
        # DEFECT 2 core: the single predicate behind every host guard. It must
        # reject exactly the inputs safe_name() collapses to its "unknown"
        # fallback — "", whitespace, and punctuation-only names like "[]"/"[ ]"
        # that are non-blank strings yet sanitise to empty — while accepting every
        # real IPv4/IPv6/hostname.
        dash = _load_dashboard()
        for bad in ("", " ", "   ", "[]", "[ ]", "()", "---", ":", "::", None):
            self.assertFalse(dash._real_host(bad), f"{bad!r} should be rejected")
            self.assertEqual(dash.safe_name(str(bad or "")), "unknown",
                             f"sanity: safe_name({bad!r}) is the unknown fallback")
        for good in ("10.0.0.1", "fe80::1", "corp.local", "host_1", "2001:db8::2"):
            self.assertTrue(dash._real_host(good), f"{good!r} should be accepted")
            self.assertNotEqual(dash.safe_name(good), "unknown")

    def test_normalize_posture_drops_blank_host_key(self):
        # DEFECT 2 — posture is a separate host population. A blank/whitespace host
        # key must be dropped at the model boundary so posture.html can't link a
        # non-existent host_unknown.html.
        dash = _load_dashboard()
        nh, nd = dash._normalize_posture(
            {"": {"checks": {}}, "  ": {"checks": {}}, "10.0.0.5": {"checks": {}}}, {})
        self.assertEqual(set(nh), {"10.0.0.5"})

    def test_no_phantom_host_unknown_page_or_link(self):
        # DEFECT 2 end-to-end: run-scope findings (host == "") must not create a
        # host_unknown.html page, a blank-labelled host row/anchor, or a dangling
        # link anywhere — while still surfacing as a "run-scope" target.
        import re as _re
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            scan = root / "scan"
            # a normal attributed CRITICAL ...
            (scan / "redis" / "10.0.0.1_6379").mkdir(parents=True)
            (scan / "redis" / "10.0.0.1_6379" / "info.txt").write_text(
                "[!!] UNAUTH Redis 10.0.0.1:6379 — redis_version:7.0.15\n")
            # ... plus run-scope promoters that report.py cannot attribute to a
            # host (coerce-denied + shadow-creds viability -> unattributed INFO).
            (scan / "smb").mkdir(parents=True)
            (scan / "smb" / "_petitpotam_signal.txt").write_text(
                "NT_STATUS_ACCESS_DENIED (lsarpc anonymous)\n")
            (scan / "smb" / "_shadow_creds_hint.txt").write_text(
                "# shadow-credentials viability hint collected\n")
            # DEFECT 2 — empty/blank host from EVERY inventory source must not seed
            # a ("", svc) row linking to host_unknown.html. The valid lines still
            # produce their rows.
            #  Source 1 — _targets_<svc>.txt, globbed at the SCAN ROOT (not under a
            #  service dir): host-less ":80", bracketed-blank "[ ]:443"/"[]:443",
            #  plus a valid "10.0.0.2:80".
            (scan / "_targets_http.txt").write_text(
                ":80\n[]:443\n[ ]:443\n10.0.0.2:80\n")
            #  Source 2 — service-dir children whose names normalise to a host
            #  that sanitises to safe_name()=="unknown": "_80" -> "", and the
            #  bracketed "[]_80"/"[ ]_80" -> "[]"/"[ ]" (non-blank strings that
            #  still collapse to "unknown").
            for bad in ("_80", "[]_80", "[ ]_80"):
                (scan / "http" / bad).mkdir(parents=True)
                (scan / "http" / bad / "probe.txt").write_text("probed\n")
            out = root / "dash"
            r = subprocess.run([PY, str(NET / "report-dashboard.py"), str(scan),
                                "--output", str(out)],
                               capture_output=True, text=True, timeout=90)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse((out / "host_unknown.html").exists(),
                             "run-scope finding must not generate host_unknown.html")
            blob = ""
            for p in out.glob("*.html"):
                txt = p.read_text(encoding="utf-8", errors="replace")
                blob += txt
                self.assertNotIn("host_unknown.html", txt,
                                 f"dangling host_unknown.html link in {p.name}")
                self.assertIsNone(
                    _re.search(r'<a href="host_[^"]*\.html"></a>', txt),
                    f"blank-labelled host anchor in {p.name}")
            # DEFECT 4: EVERY host_<x>.html link across the whole dashboard must
            # resolve to a generated page — including a host known only from a
            # _targets_* line (10.0.0.2 here: no finding, no service dir).
            linked_host_pages = set(_re.findall(r'href="(host_[^"#]+\.html)', blob))
            missing = sorted(p for p in linked_host_pages if not (out / p).is_file())
            self.assertEqual(missing, [], f"dangling host page link(s): {missing}")
            self.assertTrue((out / "host_10.0.0.2.html").is_file(),
                            "a _targets-only host must still get a generated detail page")
            data = json.loads((out / "data.json").read_text(encoding="utf-8"))
            self.assertNotIn("host_unknown.html", json.dumps(data),
                             "host_unknown.html leaked into the data.json search payload")
            # no inventory/host record carries a blank host from any source ...
            self.assertEqual([r for r in data.get("inventory", []) if not str(r["host"]).strip()], [],
                             "a blank-host inventory record survived")
            self.assertEqual([h for h in data.get("hosts", []) if not str(h["ip"]).strip()], [],
                             "a blank-host record survived in data.json hosts")
            # ... but the VALID target still produced its inventory row (no over-reject).
            self.assertTrue(any(r["host"] == "10.0.0.2" and r["port"] == 80
                                for r in data.get("inventory", [])),
                            "the valid 10.0.0.2:80 target must still produce an inventory row")
            # the unattributed finding is not dropped — it renders as run-scope.
            self.assertIn("run-scope", blob,
                          "run-scope finding must still surface (as a run-scope target)")

    def test_severity_page_splits_attributed_vs_unattributed(self):
        """A dispatcher-authored run-scope finding does not clutter the main
        severity table. The earlier page mixed every finding into one table
        and a /24 sweep buried the real per-host hits under dispatcher echoes.
        The fix: attributed rows in the main table, unattributed rows in a
        collapsed <details> section below."""
        dash = _load_dashboard()

        def _f(host, line, scope, service="http"):
            return {"host": host, "port": "", "service": service,
                    "severity": "high", "line": line,
                    "evidence_path": "e", "scope": scope}

        model = {
            "by_severity": {"high": [
                _f("10.0.0.1", "attributed-A", "endpoint"),
                _f("10.0.0.2", "attributed-B", "host"),
                _f("(dispatcher)", "run-scope-echo", "run"),
                _f("", "empty-host-run-scope", "run"),
            ]},
            "title": "t", "label": "t", "generated_at": "", "out_dir_pretty": "",
            "inbox": [], "kb_counts": {}, "sources": [], "pages": [],
            "sections": [], "report_kind": "t", "label_prefix": "",
            "render_banner": "",
        }
        html = dash.render_severity_detail(model, "high")
        self.assertIn("<details>", html,
                      "unattributed section must be a collapsible <details>")
        main_table = html.split("<details>")[0]
        self.assertIn("attributed-A", main_table)
        self.assertIn("attributed-B", main_table)
        self.assertNotIn("run-scope-echo", main_table,
                         "run-scope finding leaked into attributed table")
        self.assertNotIn("empty-host-run-scope", main_table,
                         "empty-host run-scope finding leaked into attributed table")
        self.assertIn("run-scope-echo", html,
                      "run-scope finding must still render inside <details>")
        self.assertIn("empty-host-run-scope", html,
                      "empty-host run-scope finding must still render inside <details>")
        import re as _re
        m = _re.search(r"(\d+) attributed finding", html)
        self.assertEqual(int(m.group(1)), 2, "hero attributed count")
        m = _re.search(r"(\d+) unattributed", html)
        self.assertEqual(int(m.group(1)), 2, "hero unattributed count")


class TestParentDashboardH1(unittest.TestCase):
    """H-1 (DASHBOARD-UX-AUDIT-11DEC2026): the parent/campaign index must share
    chrome with the child dashboards (same CSS/topnav/data-theme) and children
    must carry a `← campaign index` back-link when generated with --parent."""

    @staticmethod
    def _make_child(parent: Path, name: str, counts: dict, n_hosts: int = 1,
                    n_services: int = 1) -> Path:
        """Fake a generated child dashboard: index.html + data.json in the
        shape produced by the real generator. Enough for the parent to pick it
        up via discover_parent_sources()."""
        child = parent / name
        child.mkdir(parents=True)
        (child / "index.html").write_text("<!doctype html><html></html>")
        (child / "data.json").write_text(json.dumps({
            "summary": {"counts": counts, "n_hosts": n_hosts, "n_services": n_services},
            "generated_at": "2026-12-11T00:00:00Z",
        }))
        return child

    def test_parent_mode_emits_index_with_shared_topnav_css(self):
        """Parent index must use the shared chrome: topnav class, data-theme
        attr, link to assets/dashboard.css, and the same generator meta tag the
        children carry. H-1 acceptance criterion (a)."""
        dash = _load_dashboard()
        with tempfile.TemporaryDirectory() as d:
            parent = Path(d) / "dashboards"
            parent.mkdir()
            self._make_child(parent, "src-a",
                             {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 0})
            self._make_child(parent, "src-b",
                             {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 5})

            argv = ["report-dashboard.py", "--parent-of", str(parent)]
            with mock.patch.object(sys, "argv", argv):
                self.assertEqual(dash.main(), 0)

            html = (parent / "index.html").read_text(encoding="utf-8")
            # Shared chrome.
            self.assertIn('class="topnav"', html,
                          "parent must use the shared .topnav chrome, not hand-rolled CSS")
            self.assertIn('data-theme="dark"', html,
                          "parent must set data-theme so the theme toggle works")
            self.assertIn('href="assets/dashboard.css"', html,
                          "parent must link the shared stylesheet")
            self.assertIn('<meta name="generator" content="aranum report-dashboard', html,
                          "parent must carry the same generator meta the children do")
            # Shared assets are written under the parent dir so the CSS link resolves.
            self.assertTrue((parent / "assets" / "dashboard.css").is_file(),
                            "parent-mode must write assets/dashboard.css next to index.html")
            # Reuses the same version footer as children (vX.Y.Z[+sha]).
            self.assertRegex(html, r"aranum <code>v[^<]+</code>")
            # Must parse as HTML.
            _assert_wellformed(self, parent)

    def test_parent_mode_aggregates_finding_totals(self):
        """Parent must sum per-severity counts across every child and surface
        the grand total in the title and the totals strip. H-1 acceptance (b)."""
        dash = _load_dashboard()
        with tempfile.TemporaryDirectory() as d:
            parent = Path(d) / "dashboards"
            parent.mkdir()
            self._make_child(parent, "alpha",
                             {"critical": 2, "high": 10, "medium": 5, "low": 1, "info": 0},
                             n_hosts=3, n_services=4)
            self._make_child(parent, "bravo",
                             {"critical": 1, "high": 0, "medium": 7, "low": 2, "info": 3},
                             n_hosts=1, n_services=2)
            # A sibling dir that is NOT a dashboard (no index.html) must be ignored.
            (parent / "notes").mkdir()
            (parent / "notes" / "scratch.txt").write_text("not a dashboard")

            argv = ["report-dashboard.py", "--parent-of", str(parent)]
            with mock.patch.object(sys, "argv", argv):
                self.assertEqual(dash.main(), 0)

            html = (parent / "index.html").read_text(encoding="utf-8")
            # Grand total = 2+10+5+1+0 + 1+0+7+2+3 = 31
            self.assertIn("31 total findings", html)
            self.assertIn("31 findings", html)  # also in the <title>
            # Per-severity aggregates.
            self.assertIn("3 critical", html)   # 2 + 1
            self.assertIn("10 high", html)      # 10 + 0
            self.assertIn("12 medium", html)    # 5 + 7
            self.assertIn("3 low", html)        # 1 + 2
            self.assertIn("3 info", html)       # 0 + 3
            # Per-source links and host/service totals.
            self.assertIn('href="alpha/index.html"', html)
            self.assertIn('href="bravo/index.html"', html)
            self.assertIn('href="alpha/severity_critical.html"', html,
                          "parent rows must deep-link each child's severity pages")
            # The non-dashboard sibling is excluded.
            self.assertNotIn("notes/index.html", html)
            # discover_parent_sources returns descriptors in total-desc order.
            srcs = dash.discover_parent_sources(parent)
            self.assertEqual([s["name"] for s in srcs], ["alpha", "bravo"])
            self.assertEqual(srcs[0]["total"], 18)
            self.assertEqual(srcs[0]["counts"]["critical"], 2)
            self.assertEqual(srcs[1]["total"], 13)

    def test_child_mode_with_parent_flag_adds_backlink(self):
        """When a child dashboard is generated with --parent <path>, every
        generated page must prepend a `← campaign index` link pointing at that
        path. H-1 acceptance (c)."""
        dash = _load_dashboard()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            scan = root / "scan"
            (scan / "redis" / "10.0.0.1_6379").mkdir(parents=True)
            (scan / "redis" / "10.0.0.1_6379" / "info.txt").write_text(
                "[!!] UNAUTH Redis 10.0.0.1:6379 — redis_version:7.0.15 role:master\n")
            out = root / "dash"
            r = subprocess.run(
                [PY, str(NET / "report-dashboard.py"), str(scan),
                 "--output", str(out),
                 "--parent", "../index.html"],
                capture_output=True, text=True, timeout=90)
            self.assertEqual(r.returncode, 0, r.stderr)
            # Every HTML page must carry the back-link.
            pages = list(out.glob("*.html"))
            self.assertTrue(pages)
            missing = []
            for p in pages:
                text = p.read_text(encoding="utf-8")
                if "campaign index" not in text or 'href="../index.html"' not in text:
                    missing.append(p.name)
            self.assertEqual(missing, [],
                             f"pages missing the H-1 back-link: {missing}")
            # The default (no --parent) must NOT inject a back-link. Isolate the
            # module-level state to prove default behaviour is unchanged.
            out2 = root / "dash2"
            r2 = subprocess.run(
                [PY, str(NET / "report-dashboard.py"), str(scan),
                 "--output", str(out2)],
                capture_output=True, text=True, timeout=90)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            idx = (out2 / "index.html").read_text()
            self.assertNotIn("campaign index", idx,
                             "default child mode must not inject a back-link")


class TestSeverityPageKBRollup(unittest.TestCase):
    """H-6 (DASHBOARD-UX-AUDIT-11DEC2026): severity-detail pages must group
    findings by KB class / normalized-line, show one row per class with a
    host list, and keep an expand control for per-host rows."""

    def _run_dashboard(self, scan: Path, out: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [PY, str(NET / "report-dashboard.py"), str(scan), "--output", str(out)],
            capture_output=True, text=True, timeout=90)

    def test_severity_page_groups_identical_findings_across_hosts(self):
        """Three hosts each emit a HIGH finding on the same line; the severity
        page must render ONE class row (not three per-host rows), with all
        three hosts listed."""
        with tempfile.TemporaryDirectory() as d:
            scan = Path(d) / "scan"
            for ip in ("10.0.0.10", "10.0.0.11", "10.0.0.22"):
                svc = scan / "redis" / f"{ip}_6379"
                svc.mkdir(parents=True)
                (svc / "info.txt").write_text(
                    f"[!!] UNAUTH Redis {ip}:6379 — redis_version:7.0.15 role:master\n")
            out = Path(d) / "dash"
            r = self._run_dashboard(scan, out)
            self.assertEqual(r.returncode, 0, r.stderr)
            html = (out / "severity_critical.html").read_text()
            # Main attributed table has ONE group row; expanding reveals three
            # per-host rows.
            n_group_details = html.count('details class="sev-group"')
            self.assertEqual(n_group_details, 1,
                             f"expected 1 grouped class row, got {n_group_details}")
            # Each of the 3 hosts appears as a link in the Hosts column.
            for ip in ("10.0.0.10", "10.0.0.11", "10.0.0.22"):
                self.assertIn(f"host_{ip}.html", html,
                              f"host {ip} missing from the rollup row")
            # Header ordering: "Finding class", "Hosts", "Services", "#", "Details"
            self.assertIn("Finding class", html)
            self.assertIn(">Hosts<", html)

    def test_severity_page_counts_classes_in_hero(self):
        """Hero line of the severity page states both findings count AND
        class count (groups), so operators see triage shape at a glance."""
        with tempfile.TemporaryDirectory() as d:
            scan = Path(d) / "scan"
            for ip in ("10.0.0.1", "10.0.0.2"):
                svc = scan / "redis" / f"{ip}_6379"
                svc.mkdir(parents=True)
                (svc / "info.txt").write_text(
                    f"[!!] UNAUTH Redis {ip}:6379 — redis_version:7.0.15\n")
            out = Path(d) / "dash"
            r = self._run_dashboard(scan, out)
            self.assertEqual(r.returncode, 0, r.stderr)
            html = (out / "severity_critical.html").read_text()
            # Must mention "2 attributed findings" AND "1 class"
            self.assertIn("2 attributed findings", html)
            self.assertIn("across 1 class", html)

    def test_severity_page_search_match_counter_in_navtools(self):
        """M-10: topnav must carry the #searchmatches span fed by applyFilter."""
        with tempfile.TemporaryDirectory() as d:
            scan = Path(d) / "scan"
            (scan / "redis" / "10.0.0.1_6379").mkdir(parents=True)
            (scan / "redis" / "10.0.0.1_6379" / "info.txt").write_text(
                "[!!] UNAUTH Redis 10.0.0.1:6379\n")
            out = Path(d) / "dash"
            r = self._run_dashboard(scan, out)
            self.assertEqual(r.returncode, 0, r.stderr)
            html = (out / "index.html").read_text()
            self.assertIn('id="searchmatches"', html)
            # Placeholder must document the >host / >svc quick-jump syntax.
            self.assertIn("&gt;host", html)
            self.assertIn("&gt;svc", html)


class TestAuthInventorySynth(unittest.TestCase):
    """H-5 (DASHBOARD-UX-AUDIT-11DEC2026): host-detail page for a credentialed
    enum (findings exist but ports_per_host_svc is empty) must synthesize
    inventory rows from DEFAULT_PORTS and tag them with an AUTH chip, instead
    of claiming the host was never probed."""

    def _run_dashboard(self, scan: Path, out: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [PY, str(NET / "report-dashboard.py"), str(scan), "--output", str(out)],
            capture_output=True, text=True, timeout=90)

    def test_credentialed_host_renders_auth_chip_and_default_ports(self):
        """An auto-enum layout for `winrm` with no `_port` suffix and no
        `_targets_winrm.txt` has zero ports in the inventory. Findings still
        attribute. The host page must render AUTH-tagged DEFAULT_PORTS rows
        and the empty-state + hero copy must switch to the credentialed
        phrasing."""
        with tempfile.TemporaryDirectory() as d:
            scan = Path(d) / "scan"
            # No _targets_*.txt file and no `_port` suffix on the host dir
            # means port-discovery finds nothing. The evidence_path will
            # carry the service name "winrm", which triggers the H-5
            # credentialed-enum heuristic.
            host_dir = scan / "winrm" / "192.168.56.12"
            host_dir.mkdir(parents=True)
            # Severity-graded finding WITHOUT any port reference, so the
            # port-discovery pipeline sees no ports from the finding-text path
            # and must fall back to DEFAULT_PORTS — exactly the shape that
            # H-5 upgrades to AUTH.
            (host_dir / "findings.txt").write_text(
                "CRITICAL: SeBackupPrivilege ENABLED grants raw-FS read\n")
            out = Path(d) / "dash"
            r = self._run_dashboard(scan, out)
            self.assertEqual(r.returncode, 0, r.stderr)
            host_page = (out / "host_192.168.56.12.html").read_text()

            # Hero switches to the credentialed phrasing — NOT "0 ports".
            self.assertIn("credentialed enum", host_page)
            self.assertNotIn("0 ports across 1 service", host_page)

            # Inventory table must carry the AUTH chip, not the empty-state
            # "was this host actually probed?" copy.
            self.assertIn("chip-auth", host_page)
            self.assertIn(">AUTH<", host_page)
            self.assertNotIn("was this host actually probed?", host_page)

            # Default winrm ports (5985, 5986) are present — one row per
            # port (these are visible in the table rows, not just inline).
            self.assertIn('data-port="5985"', host_page)
            self.assertIn('data-port="5986"', host_page)

            # CSS defines the chip-auth style so the class is not unstyled.
            css = (out / "assets" / "dashboard.css").read_text()
            self.assertIn(".chip-auth", css)


class TestCrossPageSearchH2(unittest.TestCase):
    """H-2 (DASHBOARD-UX-AUDIT-11DEC2026): data.json must carry a `findings[]`
    array with sev/host/svc/title/line/page for every finding, and dashboard.js
    must own a cross-page dropdown that reads it."""

    def _run_dashboard(self, scan: Path, out: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [PY, str(NET / "report-dashboard.py"), str(scan), "--output", str(out)],
            capture_output=True, text=True, timeout=90)

    def test_data_json_includes_findings_and_js_wires_dropdown(self):
        with tempfile.TemporaryDirectory() as d:
            scan = Path(d) / "scan"
            host_dir = scan / "smb" / "10.0.0.5_port445"
            host_dir.mkdir(parents=True)
            (host_dir / "findings.txt").write_text(
                "HIGH: SMBv1 ENABLED on 10.0.0.5:445\n"
                "CRITICAL: anonymous pipe listing on 10.0.0.5\n")
            out = Path(d) / "dash"
            r = self._run_dashboard(scan, out)
            self.assertEqual(r.returncode, 0, r.stderr)

            # data.json carries findings[] with the expected row shape.
            import json
            data = json.loads((out / "data.json").read_text())
            self.assertIn("findings", data)
            self.assertIsInstance(data["findings"], list)
            self.assertGreaterEqual(len(data["findings"]), 1)
            row = data["findings"][0]
            # Row shape — audit requires sev / host / svc / title / line / page.
            for k in ("sev", "host", "svc", "title", "line", "page"):
                self.assertIn(k, row, f"finding row missing key: {k}")

            # dashboard.js carries the cross-page dropdown handler.
            dash_js = (out / "assets" / "dashboard.js").read_text()
            self.assertIn("search-dropdown", dash_js)
            self.assertIn("MAX_RESULTS", dash_js)
            self.assertIn("renderDropdown", dash_js)
            # The dropdown renders from data.findings — the search is now
            # cross-page, not just per-page row-hide.
            self.assertIn("d.findings", dash_js)

            # Dropdown CSS styles ship with the dashboard.
            css = (out / "assets" / "dashboard.css").read_text()
            self.assertIn(".search-dropdown", css)
            self.assertIn(".sr-row", css)


class TestAuditQuickwinsL20L22(unittest.TestCase):
    """L-20 (DASHBOARD-UX-AUDIT-11DEC2026): suppress the single-service
    "Quick service jump" card on host-detail pages when the host has 0 or 1
    services routed to it — a one-chip jump card is pure visual noise.

    L-22 (same): posture-host table carries `class="filterable"` and the
    search filter is aware of posture-group header rows (hides a group
    when every data row under it is hidden; otherwise keeps it visible
    so matched rows don't orphan from their group label).
    """

    def _run_dashboard(self, scan: Path, out: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [PY, str(NET / "report-dashboard.py"), str(scan), "--output", str(out)],
            capture_output=True, text=True, timeout=90)

    def _render_host(self, svcs: list[str], inventory: list[dict] | None = None) -> str:
        """Run the host-detail renderer against a minimal model with the
        given services routed to host 10.0.0.5, so we can assert on the
        card presence for a 1-service vs multi-service host."""
        dash = _load_dashboard()
        inv = inventory or []
        model = {
            "by_host": {"10.0.0.5": []},
            "by_service": {},
            "hosts_per_service": {s: {"10.0.0.5"} for s in svcs},
            "services_per_host": {"10.0.0.5": set(svcs)},
            "inventory": inv,
            "inventory_by_host": {"10.0.0.5": inv} if inv else {},
            "findings": [],
            "posture": {},
            "ports_per_host_svc": {},
            "domain_membership": {},
            "scope": {},
        }
        return dash.render_host_detail(model, "10.0.0.5")

    def test_jump_hidden_when_single_svc_already_linked_via_inventory(self):
        # The inventory row already carries service_smb.html — the
        # jump card is pure duplication.
        inv = [{"host": "10.0.0.5", "port": 445, "service": "smb",
                "n_findings": 0, "max_severity": "info", "findings": [],
                "evidence_files": [], "evidence_previews": [], "state": "probed"}]
        html = self._render_host(["smb"], inventory=inv)
        self.assertNotIn("Quick service jump", html)

    def test_jump_rendered_when_single_svc_has_no_inventory_row(self):
        # No inventory row → the jump card is the only link to the service.
        # Must still render.
        html = self._render_host(["winrm"])
        self.assertIn("Quick service jump", html)
        self.assertIn('href="service_winrm.html"', html)

    def test_quick_service_jump_hidden_on_zero_service_host(self):
        html = self._render_host([])
        self.assertNotIn("Quick service jump", html)

    def test_quick_service_jump_rendered_when_two_services(self):
        html = self._render_host(["smb", "http"])
        self.assertIn("Quick service jump", html)

    def test_posture_host_table_filterable_and_group_aware_filter(self):
        # The JS filter logic must carry a posture-group carve-out so group
        # header rows don't orphan their data rows on filter.
        dash_js = REPORT_DASH_SRC
        # posture-host table carries filterable
        self.assertIn('class="data filterable posture-host"', dash_js)
        # Filter JS knows about posture-group
        self.assertIn('tr.posture-group', dash_js)
        self.assertIn('classList.contains("posture-group")', dash_js)


class TestExportMenuH3(unittest.TestCase):
    """H-3 (DASHBOARD-UX-AUDIT-11DEC2026): the navbar must own an Export
    dropdown offering sibling-file downloads (JSON / SARIF / posture) plus
    client-side CSV emitters (all findings + inbox = crit + high)."""

    def _run_dashboard(self, scan: Path, out: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [PY, str(NET / "report-dashboard.py"), str(scan), "--output", str(out)],
            capture_output=True, text=True, timeout=90)

    def test_export_button_and_dropdown_wiring(self):
        with tempfile.TemporaryDirectory() as d:
            scan = Path(d) / "scan"
            host_dir = scan / "smb" / "10.0.0.5_port445"
            host_dir.mkdir(parents=True)
            (host_dir / "findings.txt").write_text(
                "HIGH: SMBv1 ENABLED on 10.0.0.5:445\n"
                "CRITICAL: anonymous pipe listing on 10.0.0.5\n")
            out = Path(d) / "dash"
            r = self._run_dashboard(scan, out)
            self.assertEqual(r.returncode, 0, r.stderr)

            # Every page carries the Export button in .navtools.
            index_html = (out / "index.html").read_text()
            self.assertIn('id="exportbtn"', index_html)
            self.assertIn('aria-label="Export findings"', index_html)
            self.assertIn('aria-haspopup="menu"', index_html)

            # dashboard.js owns the dropdown handler + CSV emitters.
            dash_js = (out / "assets" / "dashboard.js").read_text()
            self.assertIn("exportbtn", dash_js)
            self.assertIn("export-dropdown", dash_js)
            self.assertIn("buildCsvAllFindings", dash_js)
            self.assertIn("buildCsvInbox", dash_js)
            # Static action-row shape: five file links (findings.json,
            # findings.sarif, posture.json, data.json) + two CSV buttons.
            self.assertIn('data-href="findings.json"', dash_js)
            self.assertIn('data-href="findings.sarif"', dash_js)
            self.assertIn('data-href="posture.json"', dash_js)
            self.assertIn('data-href="data.json"', dash_js)
            self.assertIn('data-export="csv-all"', dash_js)
            self.assertIn('data-export="csv-inbox"', dash_js)
            # HEAD probe so broken sibling-file rows hide themselves.
            self.assertIn("probeSiblings", dash_js)
            self.assertIn('method: "HEAD"', dash_js)
            # Client-side download blob flow — no server round-trip.
            self.assertIn("URL.createObjectURL", dash_js)
            # Inbox filter must stay restricted to critical + high.
            self.assertIn('f.sev === "critical" || f.sev === "high"', dash_js)

            # CSS for the dropdown ships.
            css = (out / "assets" / "dashboard.css").read_text()
            self.assertIn(".export-dropdown", css)
            self.assertIn(".exp-row", css)


class TestKbCatalogLazyLoad(unittest.TestCase):
    """M-13 (DASHBOARD-UX-AUDIT-11DEC2026): per-row KB guidance panels are
    emitted as `<details data-kb-id="X">` stubs — bodies live in a single
    `assets/kb.js` catalog and are lazy-loaded on first expand. Verifies the
    catalog ships, the stubs reference it, and a page that contains a KB-id
    finding does NOT inline the full body in the HTML."""

    def _run_dashboard(self, scan: Path, out: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [PY, str(NET / "report-dashboard.py"), str(scan), "--output", str(out)],
            capture_output=True, text=True, timeout=90)

    def test_kb_catalog_shipped_as_separate_asset(self):
        """assets/kb.js is emitted alongside dashboard.js, carries the
        window.ARANUM_KB assignment, is non-empty, loads BEFORE dashboard.js
        in every page template, and the lazy-expand handler is wired up."""
        with tempfile.TemporaryDirectory() as d:
            scan = Path(d) / "scan"
            # Minimal tree — the catalog ships regardless of findings, since
            # it's derived from finding-kb.json, not from the scan.
            (scan / "smb" / "10.0.0.5_port445").mkdir(parents=True)
            (scan / "smb" / "10.0.0.5_port445" / "findings.txt").write_text(
                "HIGH: SMBv1 ENABLED on 10.0.0.5:445\n")
            out = Path(d) / "dash"
            r = self._run_dashboard(scan, out)
            self.assertEqual(r.returncode, 0, r.stderr)

            # kb.js is emitted and carries the catalog assignment.
            kb_js_path = out / "assets" / "kb.js"
            self.assertTrue(kb_js_path.is_file(), "assets/kb.js was not written")
            kb_js = kb_js_path.read_text()
            self.assertIn("window.ARANUM_KB", kb_js)
            # Catalog is non-empty (finding-kb.json has dozens of classes).
            self.assertRegex(kb_js, r'"[A-Z][A-Z0-9_-]+":\s*\{"title"')
            # Catalog payload must have some bodies with KB-formatting classes.
            self.assertIn('kb-block', kb_js)

            # The page template loads kb.js BEFORE dashboard.js so the handler
            # can look up catalog entries on first toggle.
            index = (out / "index.html").read_text()
            kb_pos = index.find('src="assets/kb.js"')
            dash_pos = index.find('src="assets/dashboard.js"')
            self.assertGreaterEqual(kb_pos, 0, "kb.js script tag missing from index")
            self.assertGreaterEqual(dash_pos, 0, "dashboard.js script tag missing from index")
            self.assertLess(kb_pos, dash_pos, "kb.js must load before dashboard.js")

            # The lazy-expand handler is in dashboard.js.
            dash_js = (out / "assets" / "dashboard.js").read_text()
            self.assertIn("details.kb-guide[data-kb-id]", dash_js)
            self.assertIn("window.ARANUM_KB", dash_js)

    def test_kb_guidance_html_emits_stub_when_kb_id_present(self):
        """kb_guidance_html(f) must emit a <details data-kb-id="…"> placeholder
        (not the inline body) when the finding carries a known kb_id."""
        # Import the generator module directly so we can unit-test the
        # rendering function without a full scan tree.
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "report_dashboard_mod", NET / "report-dashboard.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # Pick any kb_id from the loaded KB. finding-kb.json always ships one.
        kb_ids = list((mod._FINDING_KB.get("classes") or {}).keys())
        self.assertTrue(kb_ids, "no KB classes loaded — finding-kb.json empty?")
        kb_id = kb_ids[0]

        finding = {
            "kb_id": kb_id,
            "kb_match": "rule",
            "severity": "high",
            "title": "test finding",
            "text": "test",
        }
        html = mod.kb_guidance_html(finding)
        self.assertIn('class="kb-guide"', html)
        self.assertIn(f'data-kb-id="{kb_id}"', html)
        # Stub body has NO inline `.kb-why` / `.kb-block` content — those live
        # in kb.js and are injected on expand.
        self.assertNotIn('class="kb-why"', html)
        self.assertNotIn('class="kb-block"', html)
        self.assertIn('Loading', html)


class TestPrintStylesheetM18(unittest.TestCase):
    """DASHBOARD-UX-AUDIT-11DEC2026 M-18: a print stylesheet so chips
    stay readable on paper and interactive chrome is hidden."""

    def test_css_has_print_media_block(self):
        mod = _load_dashboard()
        css = mod.CSS_TEMPLATE
        self.assertIn("@media print", css)

    def test_print_hides_interactive_chrome(self):
        mod = _load_dashboard()
        css = mod.CSS_TEMPLATE
        # Everything that is clickable in the browser goes away on paper
        for selector in (".topnav", ".navtools", ".expand-btn",
                         ".copybtn", "#exportbtn",
                         ".search-dropdown", ".export-dropdown"):
            self.assertIn(selector, css)
        self.assertIn("display: none !important", css)

    def test_print_overrides_dark_theme_bg(self):
        mod = _load_dashboard()
        css = mod.CSS_TEMPLATE
        # Dark-theme CSS variables must flip to a white page on print
        self.assertIn("--bg: #ffffff", css)
        self.assertIn("background: #ffffff", css)
        self.assertIn("color: #000000", css)

    def test_print_severity_chips_have_solid_fills(self):
        import re
        mod = _load_dashboard()
        css = mod.CSS_TEMPLATE
        # Each severity chip gets a solid fill so it's visible on paper
        for selector, fill in (
            (".chip-critical", "#ffb3b3"),
            (".chip-high", "#ffd39a"),
            (".chip-medium", "#fff3b0"),
            (".chip-low", "#cce5ff"),
        ):
            # Tolerate any whitespace between the selector and the `{`.
            pattern = re.escape(selector) + r"\s*\{ background: " + re.escape(fill) + r" !important"
            self.assertRegex(css, pattern)

    def test_print_expands_details_blocks(self):
        mod = _load_dashboard()
        css = mod.CSS_TEMPLATE
        # Collapsed KB guidance + evidence previews should expand on paper
        self.assertIn("details > * { display: block !important", css)


class TestInboxLimitM15(unittest.TestCase):
    """DASHBOARD-UX-AUDIT-11DEC2026 M-15: --inbox-limit N caps the inbox
    rendered rows at N and names the omitted count in a banner. Default 2000
    keeps the page snappy at any inbox size; browser render is linear and
    well-behaved up to ~5MB HTML (empirical floor)."""

    def _inbox(self, n):
        return [{
            "severity": "info",
            "host": f"h{i}",
            "service": "svc",
            "title": f"t{i}",
            "line": "l",
            "priority": i,
            "triage_status": "new",
            "confidence": "low",
            "next_action": "r",
            "evidence_path": "",
            "port": 0,
        } for i in range(n)]

    def tearDown(self):
        mod = _load_dashboard()
        mod.set_inbox_limit(2000)

    def test_default_limit_renders_all_below_threshold(self):
        mod = _load_dashboard()
        mod.set_inbox_limit(2000)
        html = mod.render_inbox({"inbox": self._inbox(50)})
        self.assertNotIn("Inbox capped", html)

    def test_limit_caps_and_names_omitted_count(self):
        mod = _load_dashboard()
        mod.set_inbox_limit(2)
        html = mod.render_inbox({"inbox": self._inbox(5)})
        self.assertIn("Inbox capped", html)
        self.assertIn("top 2 of 5", html)
        self.assertIn("3 omitted", html)

    def test_zero_disables_cap(self):
        mod = _load_dashboard()
        mod.set_inbox_limit(0)
        html = mod.render_inbox({"inbox": self._inbox(100)})
        self.assertNotIn("Inbox capped", html)

    def test_warn_banner_css_present(self):
        mod = _load_dashboard()
        self.assertIn(".warn-banner {", mod.CSS_TEMPLATE)
        self.assertIn("rgba(226, 176, 0", mod.CSS_TEMPLATE)


class TestAttackRollupM16(unittest.TestCase):
    """DASHBOARD-UX-AUDIT-11DEC2026 M-16: findings grouped by MITRE ATT&CK
    technique id (attack_ids from report.py), with a rollup + per-technique
    detail pages and a nav link."""

    def _mkmodel(self, findings):
        return {
            "findings": findings,
            "summary": {"counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}},
            "by_host": {},
            "services_per_host": {},
            "hosts_per_service": {},
            "posture": {},
            "inventory": [],
        }

    def test_rollup_groups_by_attack_id(self):
        mod = _load_dashboard()
        findings = [
            {"severity": "high", "host": "a", "svc": "ssh", "line": "l1", "attack_ids": ["T1210"]},
            {"severity": "critical", "host": "b", "svc": "rpc", "line": "l2", "attack_ids": ["T1210.001"]},
            {"severity": "high", "host": "c", "svc": "ssh", "line": "l3", "attack_ids": ["T1210"]},
        ]
        rows = mod._attack_rollup(self._mkmodel(findings))
        ids = [r["id"] for r in rows]
        self.assertIn("T1210", ids)
        self.assertIn("T1210.001", ids)
        t1210 = next(r for r in rows if r["id"] == "T1210")
        self.assertEqual(t1210["count"], 2)
        self.assertEqual(t1210["max_severity"], "high")
        t1210sub = next(r for r in rows if r["id"] == "T1210.001")
        self.assertEqual(t1210sub["base_id"], "T1210")
        self.assertEqual(t1210sub["max_severity"], "critical")

    def test_rollup_includes_unmapped_bucket(self):
        mod = _load_dashboard()
        findings = [{"severity": "medium", "host": "a", "svc": "ssh", "line": "l", "attack_ids": []}]
        rows = mod._attack_rollup(self._mkmodel(findings))
        self.assertTrue(any(r["id"] == "UNMAPPED" for r in rows))

    def test_rollup_sorts_by_worst_severity_first(self):
        mod = _load_dashboard()
        findings = [
            {"severity": "info", "host": "a", "svc": "x", "line": "l", "attack_ids": ["T1000"]},
            {"severity": "critical", "host": "b", "svc": "y", "line": "l", "attack_ids": ["T2000"]},
            {"severity": "medium", "host": "c", "svc": "z", "line": "l", "attack_ids": ["T3000"]},
        ]
        rows = mod._attack_rollup(self._mkmodel(findings))
        # Critical should come before medium should come before info
        mapped_ids = [r["id"] for r in rows if r["id"] != "UNMAPPED"]
        self.assertEqual(mapped_ids[0], "T2000")
        self.assertEqual(mapped_ids[1], "T3000")
        self.assertEqual(mapped_ids[2], "T1000")

    def test_render_attack_page_has_table_and_mitre_link(self):
        mod = _load_dashboard()
        findings = [{"severity": "high", "host": "a", "svc": "ssh", "line": "l",
                     "attack_ids": ["T1021.004"]}]
        html = mod.render_attack(self._mkmodel(findings))
        self.assertIn("T1021.004", html)
        # Sub-technique URL carries the sub id after the base
        self.assertIn("attack.mitre.org/techniques/T1021/004/", html)
        self.assertIn("ATT&amp;CK rollup", html)

    def test_render_attack_detail_links_back_and_renders_rows(self):
        mod = _load_dashboard()
        findings = [{"severity": "high", "host": "10.0.0.1", "svc": "ssh",
                     "line": "very long line that should get truncated",
                     "title": "SSH weak auth", "attack_ids": ["T1110"]}]
        html = mod.render_attack_detail(self._mkmodel(findings), "T1110")
        self.assertIn("ATT&amp;CK rollup", html)  # back-link
        self.assertIn("attack.mitre.org/techniques/T1110/", html)
        self.assertIn("SSH weak auth", html)
        self.assertIn("10.0.0.1", html)

    def test_nav_item_registered(self):
        mod = _load_dashboard()
        labels = [item[0] for item in mod.NAV_ITEMS]
        self.assertIn("ATT&CK", labels)
        hrefs = dict(mod.NAV_ITEMS)
        self.assertEqual(hrefs["ATT&CK"], "attack.html")


class TestPathTooltipH8Full(unittest.TestCase):
    """DASHBOARD-UX-AUDIT-11DEC2026 H-8 (full): every truncated path /
    line cell carries a title=... tooltip with the full value."""

    def test_evidence_cell_carries_title_without_base(self):
        mod = _load_dashboard()
        mod.set_evidence_base(None)
        full = "/srv/share/dev/vulnerability_research/vuln-research/very/long/path/to/evidence/output.txt"
        html = mod.render_evidence_cell(full)
        self.assertIn(f'title="{full}"', html)
        self.assertIn("<code", html)

    def test_evidence_cell_carries_title_with_base(self):
        mod = _load_dashboard()
        mod.set_evidence_base("https://artifacts.example.com/store")
        full = "run42/evidence/host-1/detail.txt"
        html = mod.render_evidence_cell(full)
        self.assertIn(f'title="{full}"', html)
        self.assertIn("<a href=", html)
        self.assertIn("evidence-link", html)
        mod.set_evidence_base(None)

    def test_evidence_cell_title_escapes_quotes(self):
        mod = _load_dashboard()
        mod.set_evidence_base(None)
        # Evidence paths can contain characters that need HTML-attr escaping
        tricky = 'has"quote<script>.txt'
        html = mod.render_evidence_cell(tricky)
        # Full value must be in the title but HTML-escaped so the attribute
        # cannot be closed early (no raw unescaped quote in output).
        self.assertIn("&quot;", html)
        self.assertNotIn('title="has"quote', html)

    def test_source_cell_carries_title(self):
        # The "Source: <code ...>" cell in the parent index was already a
        # tooltip pattern; verify the generator still produces it.
        src = inspect.getsource(_load_dashboard())
        self.assertIn(
            'Source: <code class="mono" title="{e(model[\'out_dir\'])}">',
            src,
        )

    def test_truncated_line_cells_carry_title(self):
        # The four truncated-line cells (recent-findings at 120,
        # severity-split at 320, host-detail at 280, service-severity
        # at 180) should all expose their full f['line'] via title=.
        # v0.36.18 introduced clean_finding_text(): the DISPLAY uses
        # the cleaned line, the TOOLTIP uses the raw line — so the
        # H-8 contract (full raw line on title=) still holds.
        src = inspect.getsource(_load_dashboard())
        # Recent findings (parent index) — raw on tooltip, cleaned on display
        self.assertIn('<code class="mono" title="{e(_raw)}">{e(truncate(_display, 120))}', src)
        # Severity-split cell
        self.assertIn('<code class="mono" title="{e(_raw)}">{e(truncate(_display, 320))}', src)
        # Host-detail cell
        self.assertIn('<code class="mono" title="{e(_raw)}">{e(truncate(_display, 280))}', src)
        # Service-severity cell (title still carries the raw f['line'])
        self.assertIn(
            '<code class="mono small" title="{e(f.get(\'line\', \'\'))}">'
            '{e(truncate(f.get(\'line\', \'\'), 180))}',
            src,
        )

    def test_output_dir_cell_carries_title(self):
        src = inspect.getsource(_load_dashboard())
        self.assertIn(
            '<code class="mono" title="{e(model[\'out_dir\'])}">{e(model[\'out_dir\'])}</code>',
            src,
        )


class TestEvidenceBaseM14(unittest.TestCase):
    """DASHBOARD-UX-AUDIT-11DEC2026 M-14: --evidence-base makes evidence
    paths clickable without changing default plain-text behaviour."""

    def tearDown(self):
        # Reset module-level evidence base between tests so one case does
        # not bleed into the next.
        mod = _load_dashboard()
        mod.set_evidence_base(None)

    def test_default_is_plain_code(self):
        # H-8 full (v0.36.6): every truncated path cell carries a title
        # tooltip even without an evidence base. The anchor is still
        # withheld without the base — that was and remains the M-14
        # invariant.
        mod = _load_dashboard()
        html = mod.render_evidence_cell("artifacts/http/80/banner.txt")
        self.assertEqual(
            html,
            '<code class="mono small" title="artifacts/http/80/banner.txt">'
            "artifacts/http/80/banner.txt</code>",
        )
        self.assertNotIn("<a ", html)

    def test_base_set_wraps_in_anchor(self):
        mod = _load_dashboard()
        mod.set_evidence_base("../artifacts")
        html = mod.render_evidence_cell("http/80/banner.txt")
        self.assertIn('<a href="../artifacts/http/80/banner.txt"', html)
        self.assertIn('class="mono small evidence-link"', html)
        self.assertIn('rel="noopener"', html)
        # The inner <code> is still present for operator copy-paste
        self.assertIn('<code class="mono small">http/80/banner.txt</code>', html)

    def test_empty_evidence_path_returns_empty_string(self):
        mod = _load_dashboard()
        mod.set_evidence_base("../artifacts")
        self.assertEqual(mod.render_evidence_cell(""), "")
        mod.set_evidence_base(None)
        self.assertEqual(mod.render_evidence_cell(""), "")

    def test_base_rstrips_trailing_slash(self):
        mod = _load_dashboard()
        mod.set_evidence_base("https://artifacts.example.com/run42/")
        html = mod.render_evidence_cell("http/80/banner.txt")
        # Exactly one slash between base and path, not two
        self.assertIn(
            '<a href="https://artifacts.example.com/run42/http/80/banner.txt"',
            html,
        )

    def test_absolute_evidence_path_still_joins_cleanly(self):
        mod = _load_dashboard()
        mod.set_evidence_base("https://artifacts.example.com/run42")
        html = mod.render_evidence_cell("/http/80/banner.txt")
        # Leading slash on the path is stripped before join
        self.assertIn(
            '<a href="https://artifacts.example.com/run42/http/80/banner.txt"',
            html,
        )

    def test_renders_escape_xss_in_path_and_href(self):
        mod = _load_dashboard()
        mod.set_evidence_base("../artifacts")
        html = mod.render_evidence_cell("<script>alert(1)</script>")
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>", html)


if __name__ == "__main__":
    unittest.main()
