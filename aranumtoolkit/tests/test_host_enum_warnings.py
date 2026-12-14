#!/usr/bin/env python3
"""test_host_enum_warnings.py - report.py publishes summary.host_enum_warnings[] (ADR-008, C11).

The parser (C10) rejects any record that does not match the host's `invocations[]` manifest. This change
makes the rejections, and the manifest entries that left no record, visible to the operator:

  * ADDENDUM-01 s3.3: every manifest entry with no BEGIN is `missing_begin`, every one with no RESULT is
    `missing_result`; a rejected record is `unknown_invocation`, `forged_result`, `duplicate_begin` or
    `orphan_result`;
  * ADDENDUM-02 s3.7: the driver's `host_slug_invalid` entries (a host that got no directory, so no manifest)
    are read from OUT/host-enum-warnings.json;
  * ADDENDUM-01 s3.6: the list lives in `summary` (the findings-2 envelope is closed), only when non-empty;
  * a warning never makes the report partial (rc stays 0, no `partial` / `errors`);
  * --redact covers host, evidence_path and reason in both the results and the warnings.

Run with: python3 -m pytest aranumtoolkit/tests/test_host_enum_warnings.py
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
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
REPORT = REPO / "aranumtoolkit" / "network" / "report.py"
LE = REPO / "aranumtoolkit" / "network" / "local-enum.py"
SCHEMA = REPO / "aranumtoolkit" / "schemas" / "findings-2.schema.json"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


R = _load("report_mod_host_enum_warnings", REPORT)
le = _load("le_mod_host_enum_warnings", LE)

INV_A = "11111111-1111-4111-8111-111111111111"
INV_B = "22222222-2222-4222-8222-222222222222"
INV_C = "33333333-3333-4333-8333-333333333333"
FAKE = "99999999-9999-4999-8999-999999999999"
SUID = "-rwsr-xr-x 1 root root 1234 Jun 01 2024 /usr/bin/perl"
QUIET = "nothing to see here"
WARNING_KEYS = {"host", "kind", "warning", "reason", "collector", "invocation_id", "evidence_path"}


def begin(slug: str, inv: str, host: str = "localhost") -> str:
    return f"[COLLECTOR-BEGIN] collector={slug} inv={inv} host={host} ts=2026-12-14T10:00:00Z"


def boundary(slug: str, inv: str) -> str:
    return f"--- collector={slug} inv={inv} ---"


def result(slug: str, inv: str) -> str:
    return (f"[RESULT] collector={slug} status=completed rc=0 dur_ms=5 bytes_out=7 bytes_err=0 "
            f"inv={inv} record_version=1")


def entry(slug: str, inv: str, host: str = "localhost", **extra) -> dict:
    return {"host": host, "collector": slug, "invocation_id": inv,
            "started_at": "2026-12-14T10:00:00+00:00", "status": "pending", "watchdog_fired": False, **extra}


def segment(slug: str, inv: str, *body: str, host: str = "localhost") -> list:
    return [begin(slug, inv, host), boundary(slug, inv), *body, result(slug, inv)]


def write_host(root: Path, files: dict, invocations: "list | None", name: str = "localhost") -> Path:
    hdir = root / name
    hdir.mkdir(parents=True, exist_ok=True)
    meta = {"host": name, "status": "OK"}
    if invocations is not None:
        meta["invocations"] = invocations
    (hdir / "_meta.json").write_text(json.dumps(meta), encoding="utf-8")
    for fname, lines in files.items():
        (hdir / fname).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return hdir


def collect(root: Path):
    rules = R._compose_rules(R._load_rules(None), R._AD_DEPTH_RULES)
    return R.collect(Path(root), rules, R._load_service_metadata(Path(root)))


def warnings(c) -> list:
    return list((c.host_enum or {}).get("warnings", []))


def kinds(c) -> list:
    return sorted(w["kind"] for w in warnings(c))


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)

    def report(self, *flags: str) -> "tuple[int, dict]":
        p = subprocess.run([sys.executable, "-B", str(REPORT), str(self.root), "--no-html", "--findings-only",
                            *flags], capture_output=True, text=True, timeout=120)
        return p.returncode, json.loads((self.root / "findings.json").read_text(encoding="utf-8"))


# ------------------------------------------------------------------------ what the manifest promised
class TestCompleteness(_Tmp):
    def host(self, lines: list, invocations: list, fname: str = "linenum.txt"):
        write_host(self.root, {fname: lines}, invocations)
        return collect(self.root)

    def test_a_complete_run_has_no_warnings(self):
        c = self.host(segment("posture", INV_A, QUIET) + segment("privesc", INV_B, QUIET),
                      [entry("posture", INV_A), entry("privesc", INV_B)])
        self.assertEqual(warnings(c), [])

    def test_a_killed_wrapper_leaves_one_missing_result_for_its_invocation(self):
        c = self.host([begin("posture", INV_A), boundary("posture", INV_A), SUID],
                      [entry("posture", INV_A)])
        (w,) = warnings(c)
        self.assertEqual((w["kind"], w["collector"], w["invocation_id"], w["host"]),
                         ("missing_result", "posture", INV_A, "localhost"))
        self.assertEqual(w["evidence_path"], "localhost/linenum.txt")

    def test_a_collector_that_bypassed_the_wrapper_is_one_missing_result(self):
        # three registered, two ran through the wrapper: the third has no BEGIN and no RESULT
        c = self.host(segment("posture", INV_A, QUIET) + segment("privesc", INV_B, QUIET),
                      [entry("posture", INV_A), entry("privesc", INV_B), entry("creds", INV_C)])
        self.assertEqual(kinds(c), ["missing_begin", "missing_result"])
        self.assertEqual({(w["collector"], w["invocation_id"]) for w in warnings(c)}, {("creds", INV_C)})

    def test_an_entry_the_driver_never_started_gets_a_distinct_warning(self):
        # S1-R Codex: ADDENDUM-01 requires every manifest invocation be visibly accounted for.
        # A not_run entry (host budget clamped the launch) was previously silently exempt, which
        # Codex ruled was a silent contract divergence. It now surfaces as a distinct
        # `not_run_without_records` warning instead of the ambiguous `missing_begin`/`missing_result`
        # pair, so the auditor can tell the two conditions apart without us hiding the second one.
        c = self.host(segment("posture", INV_A, QUIET),
                      [entry("posture", INV_A), entry("privesc", INV_B, status="error", not_run=True)])
        ws = warnings(c)
        self.assertEqual(kinds(c), ["not_run_without_records"])
        self.assertEqual(ws[0]["invocation_id"], INV_B)
        self.assertEqual(ws[0]["collector"], "privesc")

    def test_a_rejected_result_leaves_its_invocation_missing_both_records(self):
        c = self.host([result("posture", INV_A)], [entry("posture", INV_A)])
        self.assertEqual(kinds(c), ["missing_begin", "missing_result", "orphan_result"])

    def test_on_windows_the_expected_records_are_in_the_sidecar(self):
        write_host(self.root, {"wrapper-results.log": [begin("privesc", INV_A), result("privesc", INV_A)],
                               "winenum.txt": [boundary("privesc", INV_A), QUIET]},
                   [entry("privesc", INV_A), entry("posture", INV_B)])
        (w1, w2) = sorted(warnings(collect(self.root)), key=lambda w: w["kind"])
        self.assertEqual((w1["kind"], w2["kind"], w1["invocation_id"]), ("missing_begin", "missing_result", INV_B))
        self.assertEqual(w1["evidence_path"], "localhost/wrapper-results.log")

    def test_a_host_directory_with_a_manifest_and_no_evidence_is_still_checked(self):
        # the wrapper never wrote anything; the bulk root marker still makes the tree a bulk tree
        os_root = self.root / "linux"
        write_host(os_root, {}, [entry("posture", INV_A)])
        (os_root / R.BULK_ROOT_MARKER).write_text("", encoding="utf-8")
        c = collect(self.root)
        self.assertEqual(kinds(c), ["missing_begin", "missing_result"])
        self.assertEqual({w["evidence_path"] for w in warnings(c)}, {"linux/localhost"})

    def test_a_host_without_a_manifest_gets_no_warning(self):
        write_host(self.root, {"linenum.txt": [SUID]}, None)
        self.assertIsNone(collect(self.root).host_enum)


# ------------------------------------------------------------------------ the published list
class TestPublished(_Tmp):
    def test_every_warning_kind_is_published_with_the_same_shape(self):
        write_host(self.root, {"linenum.txt": [
            begin("posture", INV_A), boundary("posture", INV_A), SUID,
            begin("posture", INV_A),                                     # duplicate_begin
            begin("evil", FAKE),                                         # unknown_invocation
            result("posture", FAKE),                                     # forged_result
            result("privesc", INV_B),                                    # orphan_result
        ]}, [entry("posture", INV_A), entry("privesc", INV_B)])
        rc, doc = self.report()
        self.assertEqual(rc, 0)
        ws = doc["summary"]["host_enum_warnings"]
        self.assertEqual(sorted(w["kind"] for w in ws),
                         ["duplicate_begin", "forged_result", "missing_begin", "missing_result",
                          "missing_result", "orphan_result", "unknown_invocation"])
        for w in ws:
            self.assertEqual(set(w), WARNING_KEYS)
            self.assertEqual(w["warning"], w["kind"])       # ADDENDUM-01 names it `kind`, ADDENDUM-02 `warning`
            self.assertEqual(w["host"], "localhost")
            self.assertTrue(w["reason"])
        self.assertNotIn("host_enum_warnings", doc)           # never a top-level key

    def test_a_warning_does_not_make_the_report_partial(self):
        write_host(self.root, {"linenum.txt": [begin("posture", INV_A), boundary("posture", INV_A), SUID]},
                   [entry("posture", INV_A)])
        rc, doc = self.report()
        self.assertEqual(rc, 0)
        self.assertEqual(len(doc["summary"]["host_enum_warnings"]), 1)
        self.assertNotIn("partial", doc)
        self.assertNotIn("errors", doc)
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        self.assertLessEqual(set(doc), set(schema["properties"]))

    def test_warnings_are_published_even_when_no_record_was_accepted(self):
        write_host(self.root, {"linenum.txt": [begin("posture", FAKE)]}, [entry("posture", INV_A)])
        _rc, doc = self.report()
        self.assertNotIn("host_enum_results", doc["summary"])
        self.assertEqual(len(doc["summary"]["host_enum_warnings"]), 3)

    def test_the_key_is_absent_when_there_is_nothing_to_warn_about(self):
        write_host(self.root, {"linenum.txt": segment("posture", INV_A, SUID)}, [entry("posture", INV_A)])
        _rc, doc = self.report()
        self.assertIn("host_enum_results", doc["summary"])
        self.assertNotIn("host_enum_warnings", doc["summary"])

    def test_the_results_and_the_warnings_are_independent_lists(self):
        write_host(self.root, {"linenum.txt": segment("posture", INV_A, SUID)},
                   [entry("posture", INV_A), entry("privesc", INV_B)])
        _rc, doc = self.report()
        self.assertEqual([r["invocation_id"] for r in doc["summary"]["host_enum_results"]], [INV_A])
        self.assertEqual({w["invocation_id"] for w in doc["summary"]["host_enum_warnings"]}, {INV_B})


# ------------------------------------------------------------------------ what the driver recorded
def driver_file(root: Path, items, schema: str = "aranum-host-enum-warnings/1") -> None:
    (root / "host-enum-warnings.json").write_text(json.dumps({"schema": schema, "warnings": items}),
                                                  encoding="utf-8")


def slug_warning(host: str = "CON.txt", reason: str = "reserved Windows device basename: con") -> dict:
    return {"host": host, "kind": "host_slug_invalid", "reason": reason, "ts": "2026-12-14T10:00:00Z"}


class TestDriverWarnings(_Tmp):
    def test_a_host_slug_invalid_entry_is_published(self):
        write_host(self.root, {"linenum.txt": segment("posture", INV_A, QUIET)}, [entry("posture", INV_A)])
        driver_file(self.root, [slug_warning()])
        rc, doc = self.report()
        self.assertEqual(rc, 0)
        (w,) = doc["summary"]["host_enum_warnings"]
        self.assertEqual(w, {"host": "CON.txt", "kind": "host_slug_invalid", "warning": "host_slug_invalid",
                             "reason": "reserved Windows device basename: con", "collector": "",
                             "invocation_id": "", "evidence_path": "host-enum-warnings.json"})
        self.assertEqual([r["invocation_id"] for r in doc["summary"]["host_enum_results"]], [INV_A])

    def test_the_drivers_warnings_follow_the_hosts_own(self):
        write_host(self.root, {"linenum.txt": [begin("posture", INV_A), boundary("posture", INV_A)]},
                   [entry("posture", INV_A)])
        driver_file(self.root, [slug_warning()])
        self.assertEqual([w["kind"] for w in warnings(collect(self.root))],
                         ["missing_result", "host_slug_invalid"])

    def test_a_run_where_no_host_got_a_directory_still_publishes_them(self):
        driver_file(self.root, [slug_warning(), slug_warning("a b", "invalid filesystem char in slug: a%20b")])
        rc, doc = self.report()
        self.assertEqual(rc, 0)
        self.assertEqual([w["host"] for w in doc["summary"]["host_enum_warnings"]], ["CON.txt", "a b"])

    def test_only_a_well_formed_host_slug_invalid_entry_is_taken(self):
        junk = [slug_warning(),
                dict(slug_warning("x"), kind="missing_result"),        # the file may only carry this kind
                dict(slug_warning("y"), kind=3), dict(slug_warning("z"), host=7),
                dict(slug_warning("w"), reason=None), "junk", 5]
        driver_file(self.root, junk)
        self.assertEqual([w["host"] for w in warnings(collect(self.root))], ["CON.txt"])

    def test_a_file_that_is_not_ours_is_ignored(self):
        driver_file(self.root, [slug_warning()], schema="something-else/1")
        self.assertIsNone(collect(self.root).host_enum)
        (self.root / "host-enum-warnings.json").write_text("{not json", encoding="utf-8")
        self.assertIsNone(collect(self.root).host_enum)
        (self.root / "host-enum-warnings.json").write_text(json.dumps({"schema": "aranum-host-enum-warnings/1",
                                                                       "warnings": "nope"}), encoding="utf-8")
        self.assertIsNone(collect(self.root).host_enum)

    def test_the_drivers_own_file_round_trips_through_the_reporter(self):
        out = self.root
        (out / "linux").mkdir()
        job = le.WrapJob("posture", Path("/x/c.sh"), "c")
        reg = mock.Mock(timeout_for=lambda slug, override: 5)
        with mock.patch.object(le, "run_bounded", return_value=(0, "", "", False)):
            self.assertIsNone(le.run_wrapped_host(out, out / "linux", "linux", "..", [job], registry=reg))
        (w,) = collect(out).host_enum["warnings"]
        self.assertEqual((w["host"], w["kind"], w["warning"]), ("..", "host_slug_invalid", "host_slug_invalid"))
        self.assertTrue(w["reason"])


# ------------------------------------------------------------------------ --redact
class TestRedact(_Tmp):
    HOST = "srv-alpha.corp.example"
    IP = "10.9.8.7"

    def doc(self) -> "tuple[dict, str]":
        _rc, doc = self.report("--redact")
        return doc, (self.root / "findings.json").read_text(encoding="utf-8")

    def test_hosts_and_paths_in_results_and_warnings_are_redacted(self):
        # the host has no finding at all: only the wrapper records name it
        write_host(self.root, {"linenum.txt": segment("posture", INV_A, QUIET, host=self.HOST)
                               + [begin("privesc", INV_B, self.HOST), boundary("privesc", INV_B)]},
                   [entry("posture", INV_A, self.HOST), entry("privesc", INV_B, self.HOST)], name=self.HOST)
        write_host(self.root, {"linenum.txt": [begin("posture", INV_C, self.IP)]},
                   [entry("posture", INV_C, self.IP)], name=self.IP)
        doc, text = self.doc()
        self.assertNotIn(self.HOST, text)
        self.assertNotIn(self.IP, text)
        summary = doc["summary"]
        self.assertTrue(summary["host_enum_results"] and summary["host_enum_warnings"])
        for rec in summary["host_enum_results"] + summary["host_enum_warnings"]:
            self.assertRegex(rec["host"], r"^<TARGET-\d+>$")
            self.assertNotIn(self.HOST, rec["evidence_path"])
        self.assertEqual(len({r["host"] for r in summary["host_enum_results"]}), 1)     # a stable token per host

    def test_a_host_slug_invalid_reason_does_not_carry_the_host_derived_slug(self):
        driver_file(self.root, [slug_warning("secret-host.", "degenerate slug: secret-host.")])
        doc, text = self.doc()
        self.assertNotIn("secret-host", text)
        (w,) = doc["summary"]["host_enum_warnings"]
        self.assertTrue(w["reason"].startswith("degenerate slug"))

    def test_a_reason_that_names_a_host_is_redacted(self):
        driver_file(self.root, [slug_warning("x.", "refused for 10.9.8.7")])
        doc, text = self.doc()
        self.assertNotIn("10.9.8.7", text)
        self.assertRegex(doc["summary"]["host_enum_warnings"][0]["reason"], r"^refused for <TARGET-\d+>$")

    def test_a_reason_naming_the_host_gets_the_hosts_own_token(self):
        driver_file(self.root, [slug_warning("weird.example", "refused for weird.example")])
        doc, text = self.doc()
        self.assertNotIn("weird.example", text)
        (w,) = doc["summary"]["host_enum_warnings"]
        self.assertEqual(w["reason"], f"refused for {w['host']}")

    def test_the_exact_match_token_is_stable_and_case_blind(self):
        rd = R.Redactor(True)
        self.assertEqual(rd.token("Weird-Host."), rd.token("weird-host."))
        self.assertRegex(rd.token("Weird-Host."), r"^<TARGET-\d+>$")
        self.assertNotEqual(rd.token("other."), rd.token("weird-host."))
        self.assertEqual(R.Redactor(False).token("Weird-Host."), "Weird-Host.")

    def test_without_redact_the_names_are_kept(self):
        write_host(self.root, {"linenum.txt": segment("posture", INV_A, QUIET, host=self.HOST)},
                   [entry("posture", INV_A, self.HOST)], name=self.HOST)
        _rc, doc = self.report()
        self.assertEqual(doc["summary"]["host_enum_results"][0]["host"], self.HOST)


if __name__ == "__main__":
    unittest.main()
