#!/usr/bin/env python3
"""test_findings_fidelity.py — S1/D1.1 gate: the marker-aware classifier guard.

Proves the dispatcher-marker guard (`report._classify_line`) drives miss/log
false positives to zero while preserving the true positives that are
legitimately emitted through Miss()/Log() (the `miss_ok` rules).

Gates here:
  * the emission corpus is real (>= 500 rows, Tomcat sample present) so a
    broken extractor cannot pass vacuously;
  * every known miss/log false positive the RAW classifier would surface is
    suppressed by the guard (goes RED if the guard is removed/broken);
  * the disabled-privilege true positive, emitted on a `[-]` marker with either
    a hyphen or an em-dash, is preserved (goes RED if its rule loses miss_ok).

Run: python3 -m unittest tests.test_findings_fidelity
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import jsonschema

REPO = Path(__file__).resolve().parents[2]
REPORT_PATH = REPO / "aranumtoolkit" / "network" / "report.py"
sys.path.insert(0, str(REPO / "aranumtoolkit" / "tests"))
from _emission_corpus import extract_emissions  # noqa: E402


def _load_report():
    spec = importlib.util.spec_from_file_location("report_mod_fidelity", REPORT_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


R = _load_report()
# The composed rule order the default (auto-enum) walker uses — including the
# generic fallbacks the walker appends LAST (REVIEW #1).
_RULES = list(R._DEFAULT_RULES) + list(R._AD_DEPTH_RULES) + list(R._GENERIC_FALLBACK_RULES)
_CORPUS = extract_emissions(REPO)
_MISSLOG = [r for r in _CORPUS if r["kind"] in ("miss", "log")]
INTEROP = REPO / "aranumtoolkit" / "tests" / "fixtures" / "interop"
RAW_KB_PATH = REPO / "aranumtoolkit" / "network" / "finding-kb.json"
KB_SUBSET_SCHEMA = REPO / "aranumtoolkit" / "schemas" / "kb-subset-1.schema.json"


class TestCorpusIsReal(unittest.TestCase):
    """Anti-vacuous guards: a regressed extractor must not let the sweep pass."""

    def test_corpus_is_large(self):
        self.assertGreaterEqual(len(_CORPUS), 500,
            f"emission corpus collapsed to {len(_CORPUS)} rows — extractor regressed")

    def test_corpus_has_tomcat_and_misslog(self):
        self.assertTrue(any("Tomcat Manager" in r["text"] for r in _CORPUS),
            "Tomcat Manager sample missing — extractor or dispatcher regressed")
        self.assertGreaterEqual(len(_MISSLOG), 100,
            "too few miss/log lines — extractor regressed")


class TestGuardSuppressesMissLogFalsePositives(unittest.TestCase):
    """D1.1 gate (G01/G02). The RAW classifier surfaces N miss/log lines through
    non-miss_ok rules; those are dispatcher negatives/progress, i.e. false
    positives. The guard must suppress every one of them. RED if the guard is
    removed (then guarded == raw and the suppressed list is non-empty)."""

    def test_raw_corpus_actually_contains_false_positives(self):
        raw_fp = [r for r in _MISSLOG
                  if (m := R._classify(r["text"], _RULES)) is not None and not m.miss_ok]
        # If this ever drops to ~0 the gate has nothing to prove — fail loud so
        # the gate is never silently vacuous (baseline neg_graded == 18).
        self.assertGreaterEqual(len(raw_fp), 15,
            f"expected the known miss/log false positives in the corpus, found {len(raw_fp)}")

    def test_guard_drives_misslog_false_positives_to_zero(self):
        raw_fp = [r for r in _MISSLOG
                  if (m := R._classify(r["text"], _RULES)) is not None and not m.miss_ok]
        still_surfacing = [(r["file"], r["line"], r["text"])
                           for r in raw_fp
                           if R._classify_line(r["text"], _RULES) is not None]
        self.assertEqual(still_surfacing, [],
            "guard failed to suppress miss/log false positives:\n" +
            "\n".join(f"  {f}:{n} {t[:80]}" for f, n, t in still_surfacing))

    def test_no_misslog_line_surfaces_through_a_non_missok_rule(self):
        # The invariant the guard enforces, stated directly: after the guard,
        # a surviving miss/log finding can only come from a miss_ok rule.
        offenders = []
        for r in _MISSLOG:
            g = R._classify_line(r["text"], _RULES)
            if g is not None and not g.miss_ok:
                offenders.append((r["file"], r["line"], r["text"]))
        self.assertEqual(offenders, [], f"non-miss_ok survivors: {offenders}")

    def test_v3_command_journal_excluded_from_walk(self):
        # V-FINDING-3: the dispatch runner writes each command to _nmap_commands.log
        # with a full ISO-8601 timestamp prefix. That echoed command text matched a
        # generic severity rule and surfaced as false HIGH findings (3 FPs live vs
        # GOAD). The journal is runner provenance, not finding text, so the walker
        # must not scan it at all (file-scoped exclusion — never a line-shape rule
        # that could also swallow a genuine finding).
        self.assertIn("_nmap_commands.log", R._SKIP_SCAN_NAMES)
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            svc = out / "unknown"
            (svc / "10.0.0.1_80").mkdir(parents=True)
            # a real finding under a host dir ...
            (svc / "10.0.0.1_80" / "nse.txt").write_text(
                "UNAUTH Redis on 10.0.0.1\n")
            # ... and the command journal directly under the service dir.
            (svc / "_nmap_commands.log").write_text(
                "[2026-12-10T01:04:44-05:00] baseline: timeout 420s nmap "
                "--unprivileged -sT -Pn -sV 10.0.0.1\n")
            findings = list(R.walk_findings(out, _RULES))
            self.assertTrue(any("UNAUTH Redis" in f["line"] for f in findings),
                            "real finding under host dir must survive")
            self.assertFalse(any("baseline:" in f["line"] for f in findings),
                             "command-journal echo must never become a finding")

    def test_hints_file_guidance_excluded_from_walk(self):
        # REVIEW-020 follow-up (docker dispatcher validation): ~66 dispatchers
        # append operator follow-up GUIDANCE to a top-level _hints.txt via heredoc
        # ("CORS reflection — see cors_*.txt; ACAC=true … critical", "JWTs found …
        # alg=none", "CVE-2022-0543 … unauth RCE"). On a benign/default service
        # these describe what to CHECK, not what was FOUND, yet the walker graded
        # them CRITICAL/HIGH (a false CRITICAL CORS on a default nginx; 17/21
        # findings in the docker sweep). Real detections carry a target endpoint
        # and come from _dispatcher.log/_findings.txt, never _hints.txt.
        self.assertIn("_hints.txt", R._SKIP_SCAN_NAMES)
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            svc = out / "http"
            (svc / "10.0.0.1_80").mkdir(parents=True)
            # a real detection (dispatcher log) ...
            (svc / "_dispatcher.log").write_text(
                "[+] UNAUTH: 10.0.0.1:80 server banner leaks version\n")
            # ... and the operator follow-up guidance block.
            (svc / "_hints.txt").write_text(
                "iteration-C HTTP follow-ups:\n"
                "  * CORS reflection — see cors_*.txt; ACAC=true + reflected Origin is critical.\n"
                "  * JWTs found — see _jwts.txt. alg=none = forge any token; HS* = brute-secret.\n")
            findings = list(R.walk_findings(out, _RULES))
            self.assertTrue(any("UNAUTH" in f["line"] for f in findings),
                            "a real _dispatcher.log detection must survive")
            self.assertFalse(
                any("CORS reflection" in f["line"] or "JWTs found" in f["line"]
                    for f in findings),
                "operator follow-up guidance must never become a finding")

    def test_json_evidence_body_content_is_not_graded(self):
        # REVIEW-020 follow-up: dispatcher response BODIES are operator-controlled
        # data (e.g. an Elasticsearch _cat/indices row for an index literally named
        # "critical-logs"/"unauth-events"). They are saved with machine-readable
        # suffixes (.json) so the walker never line-scans their CONTENT — else the
        # index NAME would match the generic CRITICAL/UNAUTH rules and surface a
        # false finding. The real detection is a marker in _dispatcher.log.
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            svc = out / "elastic"
            (svc / "http_10.0.0.1_9200").mkdir(parents=True)
            (svc / "http_10.0.0.1_9200" / "_cat_indices_format_json.json").write_text(
                '[{"health":"green","status":"open","index":"critical-logs"},'
                '{"status":"open","index":"unauth-events"}]\n')
            (svc / "_dispatcher.log").write_text(
                "[+] UNAUTH http://10.0.0.1:9200 -> _cluster/state\n")
            findings = list(R.walk_findings(out, _RULES))
            self.assertTrue(any("UNAUTH" in f["line"] for f in findings),
                            "the real _dispatcher.log UNAUTH detection must survive")
            self.assertFalse(
                any(f["severity"] == "critical" for f in findings),
                "an operator-controlled index name must not grade as a finding")

    def test_raw_http_response_artifacts_are_not_graded(self):
        # re-review bzazbvkqd F1: raw HTTP response artifacts are target-controlled
        # bytes dumped ONLY as in-script corroboration for a grep (the finding is
        # re-emitted as a dispatcher marker). Line-scanning them let a target body
        # surface severity keywords as findings — e.g. a genuine iDRAC page whose
        # text says "CRITICAL", written to source_*.html (enum-http §7a), or a
        # response-header/body dump (.headers/.body) across enum-{http,https,storage,
        # platform,artifact,backup}. They carry the raw-HTTP suffixes now in
        # _SKIP_SCAN_SUFFIXES so the walker never reads their content.
        for suffix in (".html", ".headers", ".body"):
            self.assertIn(suffix, R._SKIP_SCAN_SUFFIXES)
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            svc = out / "http"
            host = svc / "10.0.0.1_80"
            host.mkdir(parents=True)
            # raw root HTML body (iDRAC page whose own text contains "CRITICAL") ...
            (host / "source_http_10.0.0.1_80.html").write_text(
                "<title>iDRAC</title> Integrated Dell Remote Access Controller "
                "<span>CRITICAL system alarms present</span>\n")
            # ... a raw header dump that happens to echo a severity keyword ...
            (host / "source_http_10.0.0.1_80.headers").write_text(
                "HTTP/1.1 200 OK\nX-Note: unauth access to critical console\n")
            # ... a raw response-body dump ...
            (host / "registry_10.0.0.1_80.body").write_text(
                '{"repositories":["critical-prod-secrets"]}\n')
            # ... and the real detection, a dispatcher marker.
            (svc / "_dispatcher.log").write_text(
                "[+] UNAUTH http://10.0.0.1:80 -> BMC Dell iDRAC detected\n")
            findings = list(R.walk_findings(out, _RULES))
            self.assertTrue(any("iDRAC detected" in f["line"] for f in findings),
                            "the real _dispatcher.log detection must survive")
            self.assertFalse(
                any(f["severity"] == "critical" for f in findings),
                "a target-controlled HTTP body/header must not grade as a finding")
            self.assertFalse(
                any("system alarms" in f["line"] or "critical console" in f["line"]
                    or "critical-prod-secrets" in f["line"] for f in findings),
                "raw HTTP response artifact content must never become a finding")

    def test_v3_real_finding_with_iso_timestamp_is_not_suppressed(self):
        # The ISO-8601 marker was dropped in favour of the file exclusion, so a
        # genuine finding carrying an ISO timestamp is classified normally — whether
        # it leads with a [!]/[+] marker OR an unmarked severity word (the
        # adversarial case a line-shape label regex would have over-suppressed).
        for line in ("[!] CRITICAL: UNAUTH Docker API on 10.0.0.5",
                     "UNAUTH Redis on 10.0.0.9", "admin:admin WORKS",
                     "[2026-12-10T01:04:44Z] [!] CRITICAL: UNAUTH Docker API",
                     "[2026-12-10T01:04:44Z] CRITICAL: UNAUTH Docker API",
                     "[2026-12-10T01:04:44-05:00] [+] admin:admin WORKS"):
            g = R._classify_line(line, _RULES)
            self.assertIsNotNone(g, f"real finding suppressed: {line!r}")
            self.assertEqual(g.severity, "critical")


class TestMissOkPreservesTruePositives(unittest.TestCase):
    """The miss_ok override keeps a true positive emitted on a `[-]` marker,
    dash-agnostic. RED if the disabled-privilege rule loses its miss_ok flag."""

    WIN_RULES = None

    def setUp(self):
        self.WIN_RULES = list(R._BULK_RULES_WIN) + list(R._AD_DEPTH_RULES)

    def test_disabled_privilege_miss_line_preserved_emdash(self):
        line = "[-] SeImpersonatePrivilege (disabled — can still be enabled)"
        g = R._classify_line(line, self.WIN_RULES)
        self.assertIsNotNone(g, "em-dash disabled-privilege TP was suppressed")
        self.assertTrue(g.miss_ok, "disabled-privilege rule must be miss_ok")
        self.assertEqual(g.severity, "medium")

    def test_disabled_privilege_miss_line_preserved_hyphen_ntadjust(self):
        # Exactly the Test-CoercedAuth.ps1 Miss() emission.
        line = "[-] SeImpersonatePrivilege (disabled - can still be enabled via NtAdjustToken)"
        g = R._classify_line(line, self.WIN_RULES)
        self.assertIsNotNone(g, "hyphen/NtAdjustToken disabled-privilege TP was suppressed")
        self.assertTrue(g.miss_ok)

    def test_exactly_one_rule_is_missok(self):
        # The sweep sized the override set to a single rule; pin it so a stray
        # miss_ok flag added later is noticed.
        missok = [r for name in ("_DEFAULT_RULES", "_BULK_RULES", "_BULK_RULES_WIN", "_AD_DEPTH_RULES")
                  for r in getattr(R, name) if r.miss_ok]
        self.assertEqual(len(missok), 1,
            f"expected exactly one built-in miss_ok rule, found {len(missok)}: "
            f"{[r.pattern.pattern for r in missok]}")
        self.assertIn("disabled", missok[0].pattern.pattern)


class TestOperatorCustomRulesNeverSuppressed(unittest.TestCase):
    """Override 1: an operator --severity-rules match is never suppressed even
    on a miss/log marker (custom rules are always miss_ok)."""

    def test_custom_rule_on_miss_marker_is_kept(self):
        import tempfile, json as _json
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            tf.write(_json.dumps({"pattern": r"ACME-CUSTOM-SIGNAL", "severity": "high"}) + "\n")
            path = Path(tf.name)
        try:
            rules = R._load_rules(path)
            line = "[-] ACME-CUSTOM-SIGNAL present on host"
            g = R._classify_line(line, rules)
            self.assertIsNotNone(g, "operator custom rule was suppressed on a miss marker")
            self.assertTrue(g.miss_ok)
            self.assertEqual(g.severity, "high")
        finally:
            path.unlink()

    def test_custom_rule_cannot_downgrade_a_marked_critical(self):
        # ROUND2 #9: custom rules are all miss_ok, but miss_ok bypasses only
        # marker SUPPRESSION — a dispatcher [!!]/CRITICAL mark still floors the
        # severity to critical, so an operator low/medium custom rule can never
        # downgrade a dispatcher-marked critical in findings.json.
        import tempfile, json as _json
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            tf.write(_json.dumps({"pattern": r"ACME-WIDGET", "severity": "low"}) + "\n")
            path = Path(tf.name)
        try:
            rules = R._load_rules(path)
            g = R._classify_line("[!!] ACME-WIDGET total compromise", rules)
            self.assertIsNotNone(g)
            self.assertEqual(g.severity, "critical",
                             "the [!!] critical floor must override a custom low rule")
            self.assertTrue(g.miss_ok)
            self.assertTrue(g.rule_id.startswith("custom-"), "operator rule keeps its own id")
            # a NON-critical-marked custom match keeps the operator-chosen severity.
            g2 = R._classify_line("[-] ACME-WIDGET present", rules)
            self.assertEqual(g2.severity, "low")
        finally:
            path.unlink()

    def test_custom_rule_id_is_stable_across_line_moves(self):
        # ROUND2 #6 (regression): the custom rule id derives from pattern+flags,
        # not the file line number, so inserting a comment above a rule does not
        # churn its KB key.
        import tempfile, json as _json

        def _cid(text):
            with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
                tf.write(text)
                p = Path(tf.name)
            try:
                return next(r.rule_id for r in R._load_rules(p)
                            if r.rule_id.startswith("custom-"))
            finally:
                p.unlink()

        rule = _json.dumps({"pattern": r"ACME-SIGNAL", "severity": "high"}) + "\n"
        self.assertEqual(_cid(rule), _cid("# leading comment\n\n" + rule),
                         "custom rule id must not depend on the file line number")


class TestInlineKbSubset(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.payload = json.loads((INTEROP / "FX-2-v2" / "findings.json").read_text())
        cls.subset = cls.payload["kb"]
        cls.raw = json.loads(RAW_KB_PATH.read_text())

    def test_subset_schema_and_reference_closure(self):
        schema = json.loads(KB_SUBSET_SCHEMA.read_text())
        jsonschema.Draft202012Validator(schema).validate(self.subset)
        categories = self.subset["categories"]
        for section in ("classes", "checks"):
            for entry_id, entry in self.subset[section].items():
                self.assertIn(entry["category"], categories,
                              f"{section}.{entry_id} category missing from closure")
        referenced = set(self.subset["classes"]) | set(self.subset["checks"])
        for finding in self.payload["findings"]:
            if finding.get("kb_id"):
                self.assertIn(finding["kb_id"], referenced)

    def test_subset_reloads_through_aranum_normalizer(self):
        temp_kb = {
            "schema": self.subset["schema"],
            "categories": self.subset["categories"],
            "service_categories": {},
            "classes": self.subset["classes"],
            "checks": self.subset["checks"],
        }
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "finding-kb.json"
            path.write_text(json.dumps(temp_kb), encoding="utf-8")
            with mock.patch.dict(os.environ, {"ARANUM_FINDING_KB": str(path)}):
                loaded = R._load_finding_kb()
        self.assertEqual(set(loaded["checks"]), set(self.subset["checks"]))
        self.assertTrue(set(self.subset["classes"]).issubset(loaded["classes"]))
        for section in ("classes", "checks"):
            for entry_id, entry in self.subset[section].items():
                normalized = loaded[section][entry_id]
                for field in ("title", "why", "test", "fix", "refs"):
                    self.assertEqual(normalized[field], entry[field],
                                     f"normalizer changed {section}.{entry_id}.{field}")

    def test_subset_entries_preserve_raw_kb_authored_fields(self):
        self.assertEqual(
            self.subset["digest"], hashlib.sha256(RAW_KB_PATH.read_bytes()).hexdigest())
        for name, entry in self.subset["categories"].items():
            self.assertEqual(entry, self.raw["categories"][name])
        authored = ("category", "title", "why", "test", "fix", "refs")
        for section in ("classes", "checks"):
            for entry_id, entry in self.subset[section].items():
                raw_entry = self.raw[section][entry_id]
                self.assertEqual(set(entry) - set(raw_entry), {"attack_ids"})
                self.assertEqual(set(raw_entry) - set(entry), set())
                for field in authored:
                    self.assertEqual(entry[field], raw_entry[field],
                                     f"subset changed {section}.{entry_id}.{field}")


if __name__ == "__main__":
    unittest.main()
