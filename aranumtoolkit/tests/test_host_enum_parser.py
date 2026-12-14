#!/usr/bin/env python3
"""test_host_enum_parser.py - report.py reads the collector wrapper's BEGIN / RESULT records (ADR-008, C10).

A host whose _meta.json carries an `invocations[]` manifest was run through the wrapper. report.py then:

  * accepts a record only when it matches that manifest (ADDENDUM-01 s3.3, ADDENDUM-02 s3.6): the inv= must be
    in the manifest, a BEGIN must be new and carry the manifest's collector and host, a RESULT must belong to
    the segment that is open and carry that segment's collector;
  * never treats a record, accepted or not, as a finding line, and tags every finding with the `collector` and
    `invocation_id` whose output it came from;
  * on Linux reads one stream (linenum.txt); on Windows joins wrapper-results.log (control records only) with
    winenum.txt (collector output cut at the wrapper's boundary lines) (ADDENDUM-02 s3.2);
  * uses the LAST RESULT of a segment, as the driver does, so a look-alike the collector printed earlier
    cannot stand in for the wrapper's record;
  * publishes the accepted records as summary.host_enum_results (never a top-level key) and leaves a host
    with no manifest exactly as it was.

The end-to-end cases run the REAL wrappers (bash; pwsh when present) through local-enum.py's --self path.

Run with: python3 -m pytest aranumtoolkit/tests/test_host_enum_parser.py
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


R = _load("report_mod_host_enum", REPORT)
le = _load("le_mod_host_enum_parser", LE)

NEEDS_WRAPPER = unittest.skipUnless(shutil.which("bash") and shutil.which("setsid"),
                                    "needs-tool bash+setsid (the Linux wrapper)")
NEEDS_PWSH = unittest.skipUnless(shutil.which("pwsh"), "needs-tool pwsh")

INV_A = "11111111-1111-4111-8111-111111111111"
INV_B = "22222222-2222-4222-8222-222222222222"
INV_C = "33333333-3333-4333-8333-333333333333"
FAKE = "99999999-9999-4999-8999-999999999999"        # well-formed, in no manifest
SUID = "-rwsr-xr-x 1 root root 1234 Jun 01 2024 /usr/bin/perl"
NOPASSWD = "    (ALL) NOPASSWD: /usr/bin/find"
WIN_PRIV = "[+] SeBackupPrivilege (ENABLED)"
POSTURE_FAIL = "POSTURE|LIN-CTR-DOCKERSOCK|FAIL|/var/run/docker.sock writable by uid 1001 (root-equivalent)"


def begin(slug: str, inv: str, host: str = "localhost", ts: str = "2026-12-14T10:00:00Z") -> str:
    return f"[COLLECTOR-BEGIN] collector={slug} inv={inv} host={host} ts={ts}"


def boundary(slug: str, inv: str) -> str:
    return f"--- collector={slug} inv={inv} ---"


def result(slug: str, inv: str, status: str = "completed", rc: str = "0", extra: str = "",
           dur_ms: int = 5) -> str:
    return (f"[RESULT] collector={slug} status={status} rc={rc} dur_ms={dur_ms} bytes_out=7 bytes_err=0 "
            f"inv={inv} record_version=1{extra}")


def entry(slug: str, inv: str, host: str = "localhost") -> dict:
    return {"host": host, "collector": slug, "invocation_id": inv,
            "started_at": "2026-12-14T10:00:00+00:00", "status": "pending", "watchdog_fired": False}


def segment(slug: str, inv: str, *body: str, status: str = "completed") -> list:
    """What the Linux wrapper leaves for one collector."""
    return [begin(slug, inv), boundary(slug, inv), *body, result(slug, inv, status)]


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


def found(c, needle: str) -> list:
    return [f for f in c.findings if needle in f["line"]]


def rejections(c) -> list:
    """The warnings about a record that was rejected. missing_begin / missing_result come from the manifest
    completeness check, which test_host_enum_warnings.py covers."""
    return [w for w in (c.host_enum or {}).get("warnings", [])
            if w["kind"] not in ("missing_begin", "missing_result")]


def kinds(c) -> list:
    return sorted(w["kind"] for w in rejections(c))


def results(c) -> list:
    return (c.host_enum or {}).get("results", [])


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)


# ------------------------------------------------------------------------ Linux: one stream
class TestLinuxStream(_Tmp):
    def host(self, lines: list, invocations: "list | None" = None):
        if invocations is None:
            invocations = [entry("posture", INV_A), entry("privesc", INV_B)]
        write_host(self.root, {"linenum.txt": lines}, invocations)
        return collect(self.root)

    def test_accepted_records_become_results_in_manifest_order(self):
        c = self.host(segment("posture", INV_A, "all quiet") + segment("privesc", INV_B, "quiet too"))
        self.assertEqual([(r["collector"], r["invocation_id"], r["status"]) for r in results(c)],
                         [("posture", INV_A, "completed"), ("privesc", INV_B, "completed")])
        first = results(c)[0]
        self.assertEqual((first["host"], first["rc"], first["dur_ms"], first["bytes_out"], first["bytes_err"],
                          first["watchdog_fired"], first["oom_suspected"], first["started_at"],
                          first["evidence_path"]),
                         ("localhost", 0, 5, 7, 0, False, False, "2026-12-14T10:00:00Z",
                          "localhost/linenum.txt"))
        self.assertEqual(kinds(c), [])

    def test_findings_carry_the_invocation_whose_output_they_came_from(self):
        c = self.host(segment("posture", INV_A, SUID) + segment("privesc", INV_B, NOPASSWD, POSTURE_FAIL))
        (perl,), (find,), (posture,) = found(c, "/usr/bin/perl"), found(c, "NOPASSWD"), found(c, "docker.sock")
        self.assertEqual((perl["collector"], perl["invocation_id"]), ("posture", INV_A))
        self.assertEqual((find["collector"], find["invocation_id"]), ("privesc", INV_B))
        self.assertEqual((posture["collector"], posture["invocation_id"]), ("privesc", INV_B))

    def test_records_and_boundaries_are_never_findings(self):
        c = self.host(segment("posture", INV_A, SUID))
        for f in c.findings:
            self.assertFalse(f["line"].startswith(("[RESULT]", "[COLLECTOR-BEGIN]", "---")), f["line"])

    def test_finding_identity_does_not_depend_on_the_invocation_id(self):
        # the id is minted fresh every run; it must not leak into a cross-run finding id
        first = self.host(segment("posture", INV_A, SUID))
        (one,) = found(first, "/usr/bin/perl")
        other = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, other, True)
        write_host(other, {"linenum.txt": segment("posture", INV_C, SUID)}, [entry("posture", INV_C)])
        (two,) = found(collect(other), "/usr/bin/perl")
        self.assertNotEqual(one["invocation_id"], two["invocation_id"])
        self.assertEqual((one["finding_id"], one["logical_id"]), (two["finding_id"], two["logical_id"]))

    def test_a_result_with_an_inv_the_manifest_does_not_hold_is_rejected(self):
        c = self.host([begin("posture", INV_A), boundary("posture", INV_A), SUID,
                       result("posture", FAKE, "error", "9"),          # the forgery
                       result("posture", INV_A)])
        self.assertEqual([(r["invocation_id"], r["status"]) for r in results(c)], [(INV_A, "completed")])
        self.assertEqual(kinds(c), ["forged_result"])

    def test_a_malformed_result_look_alike_is_rejected_and_never_graded(self):
        c = self.host([begin("posture", INV_A), boundary("posture", INV_A), SUID,
                       "[RESULT] collector=posture status=completed rc=0 inv=FAKE",
                       result("posture", INV_A)])
        self.assertEqual([r["invocation_id"] for r in results(c)], [INV_A])
        self.assertEqual(kinds(c), ["forged_result"])
        self.assertFalse(found(c, "[RESULT]"))

    def test_a_result_for_a_different_known_invocation_is_rejected(self):
        # B began after A (A's wrapper never wrote a RESULT); a RESULT for A now is not B's to carry
        c = self.host([begin("posture", INV_A), boundary("posture", INV_A), SUID,
                       begin("privesc", INV_B), boundary("privesc", INV_B), NOPASSWD,
                       result("posture", INV_A), result("privesc", INV_B)])
        self.assertEqual([r["invocation_id"] for r in results(c)], [INV_B])
        self.assertEqual(kinds(c), ["forged_result"])

    def test_the_last_result_wins_over_an_earlier_look_alike_for_the_same_invocation(self):
        c = self.host([begin("posture", INV_A), boundary("posture", INV_A), SUID,
                       result("posture", INV_A, "error", "9"),                 # printed by the collector
                       result("posture", INV_A, "completed", "0")])            # written by the wrapper
        (r,) = results(c)
        self.assertEqual((r["status"], r["rc"]), ("completed", 0))
        self.assertEqual(kinds(c), ["forged_result"])

    def test_a_begin_the_manifest_does_not_hold_does_not_open_a_segment(self):
        c = self.host([begin("posture", INV_A), boundary("posture", INV_A),
                       begin("evil", FAKE), SUID, result("posture", INV_A)])
        self.assertEqual(kinds(c), ["unknown_invocation"])
        (perl,) = found(c, "/usr/bin/perl")
        self.assertEqual(perl["invocation_id"], INV_A)

    def test_a_second_begin_for_the_same_invocation_is_rejected(self):
        c = self.host([begin("posture", INV_A), boundary("posture", INV_A), SUID,
                       begin("posture", INV_A), NOPASSWD, result("posture", INV_A)])
        self.assertEqual(kinds(c), ["duplicate_begin"])
        self.assertEqual([r["invocation_id"] for r in results(c)], [INV_A])
        self.assertEqual({f["invocation_id"] for f in c.findings}, {INV_A})

    def test_a_result_before_its_begin_is_orphaned(self):
        c = self.host([result("privesc", INV_B), *segment("posture", INV_A, SUID)])
        self.assertEqual(kinds(c), ["orphan_result"])
        self.assertEqual([r["invocation_id"] for r in results(c)], [INV_A])

    def test_a_result_carrying_another_collectors_name_is_rejected(self):
        # the inv is the open one, but the RESULT claims to be a different collector
        c = self.host([begin("posture", INV_A), boundary("posture", INV_A), SUID,
                       result("privesc", INV_A)])
        self.assertEqual((results(c), kinds(c)), ([], ["forged_result"]))

    def test_a_begin_with_the_wrong_collector_or_host_is_rejected(self):
        c = self.host([begin("privesc", INV_A), boundary("privesc", INV_A), SUID, result("privesc", INV_A),
                       begin("privesc", INV_B, host="elsewhere"), NOPASSWD, result("privesc", INV_B)])
        self.assertEqual(kinds(c), ["orphan_result", "orphan_result", "unknown_invocation", "unknown_invocation"])
        self.assertEqual(results(c), [])

    def test_a_killed_wrapper_does_not_hide_the_next_collector(self):
        # A has a BEGIN and no RESULT; B's own BEGIN follows and must still open a segment
        c = self.host([begin("posture", INV_A), boundary("posture", INV_A), SUID,
                       *segment("privesc", INV_B, NOPASSWD)])
        self.assertEqual([r["invocation_id"] for r in results(c)], [INV_B])
        self.assertEqual(kinds(c), [])
        (find,) = found(c, "NOPASSWD")
        self.assertEqual(find["invocation_id"], INV_B)

    def test_a_boundary_look_alike_does_not_move_the_attribution(self):
        c = self.host([begin("posture", INV_A), boundary("posture", INV_A),
                       boundary("privesc", INV_B), SUID, result("posture", INV_A)])
        (perl,) = found(c, "/usr/bin/perl")
        self.assertEqual(perl["invocation_id"], INV_A)

    def test_timeout_needs_rc_dash_and_watchdog_fired(self):
        good = self.host(segment("posture", INV_A, SUID))
        self.assertEqual(kinds(good), [])
        for bad in (result("posture", INV_A, "timeout", "-"),                       # no watchdog_fired
                    result("posture", INV_A, "timeout", "3", " watchdog_fired=true"),   # rc is a number
                    result("posture", INV_A, "completed", "0", " watchdog_fired=true")):  # not a timeout
            shutil.rmtree(self.root / "localhost")
            c = self.host([begin("posture", INV_A), boundary("posture", INV_A), bad])
            self.assertEqual((results(c), kinds(c)), ([], ["forged_result"]), bad)

    def test_a_timeout_record_round_trips(self):
        c = self.host([begin("posture", INV_A), boundary("posture", INV_A), SUID,
                       result("posture", INV_A, "timeout", "-", " watchdog_fired=true oom_suspected=true")])
        (r,) = results(c)
        self.assertEqual((r["status"], r["rc"], r["watchdog_fired"], r["oom_suspected"]),
                         ("timeout", "-", True, True))

    def test_a_rejected_record_is_not_graded_as_a_finding_line(self):
        # malformed, so it is rejected; the text after the tag would match a rule if it were graded
        c = self.host([begin("posture", INV_A), boundary("posture", INV_A),
                       f"[RESULT] collector=posture status=completed {SUID}",
                       f"[COLLECTOR-BEGIN] collector=posture {NOPASSWD}",
                       result("posture", INV_A)])
        self.assertEqual(kinds(c), ["forged_result", "unknown_invocation"])
        self.assertEqual([f for f in c.findings if "[RESULT]" in f["line"] or "[COLLECTOR-BEGIN]" in f["line"]],
                         [])
        self.assertEqual([f for f in c.findings if "perl" in f["line"] or "NOPASSWD" in f["line"]], [])

    def test_the_linux_stream_yields_only_collector_output(self):
        records = R._HostEnumRecords("localhost", {INV_A: entry("posture", INV_A)}, [INV_A])
        lines = [begin("posture", INV_A), boundary("posture", INV_A), SUID, "[RESULT] junk", NOPASSWD,
                 result("posture", INV_A)]
        self.assertEqual(list(records.inline(lines, "p")), [(SUID, INV_A), (NOPASSWD, INV_A)])

    def test_a_record_name_inside_a_line_does_not_make_it_a_record(self):
        # only a line that STARTS with the tag is a record; evidence text may mention one
        c = self.host([begin("posture", INV_A), boundary("posture", INV_A),
                       f"{SUID} saw [RESULT] and [COLLECTOR-BEGIN] in the log", result("posture", INV_A)])
        self.assertEqual(kinds(c), [])
        self.assertEqual(len(found(c, "/usr/bin/perl")), 1)

    def test_a_manifest_that_names_an_invocation_twice_counts_it_once(self):
        c = self.host(segment("posture", INV_A, SUID),
                      [entry("posture", INV_A), entry("elsewhere", INV_A, host="other")])
        self.assertEqual([r["collector"] for r in results(c)], ["posture"])

    def test_without_a_manifest_the_host_is_left_alone(self):
        write_host(self.root, {"linenum.txt": segment("posture", INV_A, SUID)}, None)
        c = collect(self.root)
        self.assertIsNone(c.host_enum)
        (perl,) = found(c, "/usr/bin/perl")
        self.assertNotIn("invocation_id", perl)
        self.assertNotIn("collector", perl)

    def test_an_empty_manifest_rejects_every_record(self):
        write_host(self.root, {"linenum.txt": segment("posture", INV_A, SUID)}, [])
        c = collect(self.root)
        self.assertEqual((results(c), kinds(c)), ([], ["forged_result", "unknown_invocation"]))
        (perl,) = found(c, "/usr/bin/perl")
        self.assertNotIn("invocation_id", perl)

    def test_the_manifest_loader_keeps_only_well_formed_entries(self):
        good, other = entry("posture", INV_A), entry("privesc", INV_B)
        bad = [dict(good, invocation_id="not-a-uuid"), dict(good, invocation_id=None),
               dict(good, collector=3), dict(good, host=None), "junk", {"host": 3}]
        manifest, order = R._host_enum_manifest({"invocations": [bad[0], good, bad[1], other, *bad[2:]]})
        self.assertEqual((order, sorted(manifest)), ([INV_A, INV_B], [INV_A, INV_B]))
        self.assertIsNone(R._host_enum_manifest({"invocations": "nope"}))
        self.assertIsNone(R._host_enum_manifest({}))

    def test_a_manifest_entry_without_a_valid_uuid_is_ignored(self):
        bad = dict(entry("posture", INV_A), invocation_id="not-a-uuid")
        write_host(self.root, {"linenum.txt": segment("posture", INV_A, SUID)}, [bad, "junk", {"host": 3}])
        c = collect(self.root)
        self.assertEqual((results(c), kinds(c)), ([], ["forged_result", "unknown_invocation"]))


# ------------------------------------------------------------------------ Windows: sidecar + findings stream
class TestWindowsJoin(_Tmp):
    def host(self, sidecar: "list | None", winenum: "list | None", invocations: "list | None" = None):
        if invocations is None:
            invocations = [entry("privesc", INV_A), entry("posture", INV_B)]
        files = {}
        if sidecar is not None:
            files["wrapper-results.log"] = sidecar
        if winenum is not None:
            files["winenum.txt"] = winenum
        write_host(self.root, files, invocations)
        return collect(self.root)

    SIDECAR = [begin("privesc", INV_A), f"child-suspended inv={INV_A}", result("privesc", INV_A),
               begin("posture", INV_B), result("posture", INV_B, "skipped_not_applicable", "77")]

    def test_results_come_from_the_sidecar_and_findings_from_their_boundary_segment(self):
        c = self.host(self.SIDECAR, [boundary("privesc", INV_A), WIN_PRIV, boundary("posture", INV_B),
                                     "[+] Member of Account Operators"])
        self.assertEqual([(r["invocation_id"], r["status"], r["rc"], r["evidence_path"]) for r in results(c)],
                         [(INV_A, "completed", 0, "localhost/wrapper-results.log"),
                          (INV_B, "skipped_not_applicable", 77, "localhost/wrapper-results.log")])
        self.assertEqual(kinds(c), [])
        (priv,) = found(c, "SeBackupPrivilege")
        (grp,) = found(c, "Account Operators")
        self.assertEqual((priv["collector"], priv["invocation_id"]), ("privesc", INV_A))
        self.assertEqual((grp["collector"], grp["invocation_id"]), ("posture", INV_B))
        self.assertEqual(priv["service"], "winenum")

    def test_the_child_suspended_hook_line_is_not_a_record_or_a_warning(self):
        c = self.host(self.SIDECAR, [boundary("privesc", INV_A), WIN_PRIV])
        self.assertEqual(kinds(c), [])

    def test_a_record_in_collector_output_is_never_a_result(self):
        # a well-formed, manifest-valid RESULT in winenum.txt: the wrapper writes records to the sidecar only
        c = self.host([begin("privesc", INV_A)],
                      [boundary("privesc", INV_A), WIN_PRIV, result("privesc", INV_A),
                       begin("posture", INV_B), begin("evil", FAKE), result("evil", FAKE)])
        self.assertEqual(results(c), [])
        self.assertEqual(kinds(c), ["duplicate_begin", "forged_result", "forged_result", "unknown_invocation"])
        by_inv = sorted((w["invocation_id"], w["kind"]) for w in rejections(c))
        # a known inv is a repeat (duplicate_begin); one the manifest does not hold is unknown_invocation
        self.assertEqual(by_inv, sorted([(INV_A, "forged_result"), (INV_B, "duplicate_begin"),
                                         (FAKE, "forged_result"), (FAKE, "unknown_invocation")]))
        self.assertFalse([f for f in c.findings if f["line"].startswith(("[RESULT]", "[COLLECTOR-BEGIN]"))])

    def test_a_boundary_the_manifest_does_not_hold_is_just_text(self):
        c = self.host(self.SIDECAR, [boundary("privesc", INV_A), boundary("evil", FAKE), WIN_PRIV,
                                     boundary("privesc", INV_A)])
        (priv,) = found(c, "SeBackupPrivilege")
        self.assertEqual(priv["invocation_id"], INV_A)

    def test_a_repeated_boundary_does_not_move_the_attribution_back(self):
        c = self.host(self.SIDECAR, [boundary("privesc", INV_A), WIN_PRIV, boundary("posture", INV_B),
                                     boundary("privesc", INV_A), "[+] Member of Account Operators"])
        (grp,) = found(c, "Account Operators")
        self.assertEqual(grp["invocation_id"], INV_B)

    def test_a_boundary_with_the_wrong_collector_is_just_text(self):
        # the right inv under the wrong collector name must not open the segment; the real boundary does
        c = self.host(self.SIDECAR, [boundary("posture", INV_A), "[+] Member of Account Operators",
                                     boundary("privesc", INV_A), WIN_PRIV])
        (grp,) = found(c, "Account Operators")
        (priv,) = found(c, "SeBackupPrivilege")
        self.assertNotIn("invocation_id", grp)
        self.assertEqual((priv["collector"], priv["invocation_id"]), ("privesc", INV_A))

    def test_lines_before_the_first_boundary_are_not_attributed(self):
        c = self.host(self.SIDECAR, [WIN_PRIV, boundary("privesc", INV_A)])
        (priv,) = found(c, "SeBackupPrivilege")
        self.assertNotIn("invocation_id", priv)

    def test_a_sidecar_result_without_its_begin_is_orphaned(self):
        c = self.host([result("privesc", INV_A)], [boundary("privesc", INV_A), WIN_PRIV])
        self.assertEqual((results(c), kinds(c)), ([], ["orphan_result"]))

    def test_a_sidecar_alone_is_a_bulk_enum_dir(self):
        write_host(self.root, {"wrapper-results.log": self.SIDECAR}, [entry("privesc", INV_A)])
        self.assertTrue(R._is_bulk_enum_dir(self.root))
        self.assertEqual([r["invocation_id"] for r in results(collect(self.root))], [INV_A])

    def test_a_directory_with_neither_evidence_file_is_not_a_bulk_enum_dir(self):
        write_host(self.root, {}, [entry("privesc", INV_A)])
        self.assertFalse(R._is_bulk_enum_dir(self.root))


# ------------------------------------------------------------------------ findings.json
class TestFindingsJson(_Tmp):
    def run_report(self) -> "tuple[int, dict]":
        p = subprocess.run([sys.executable, "-B", str(REPORT), str(self.root), "--no-html", "--findings-only"],
                           capture_output=True, text=True, timeout=120)
        return p.returncode, json.loads((self.root / "findings.json").read_text(encoding="utf-8"))

    def test_results_land_under_summary_never_at_the_top_level(self):
        write_host(self.root, {"linenum.txt": segment("posture", INV_A, SUID)}, [entry("posture", INV_A)])
        rc, doc = self.run_report()
        self.assertEqual(rc, 0)
        self.assertEqual([r["invocation_id"] for r in doc["summary"]["host_enum_results"]], [INV_A])
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        self.assertLessEqual(set(doc), set(schema["properties"]))      # the envelope is additionalProperties:false
        self.assertNotIn("host_enum_results", doc)

    def test_the_key_is_absent_when_there_is_nothing_to_report(self):
        write_host(self.root, {"linenum.txt": [SUID]}, None)
        _rc, doc = self.run_report()
        self.assertNotIn("host_enum_results", doc["summary"])
        write_host(self.root, {"linenum.txt": [begin("posture", FAKE)]}, [])        # records, all rejected
        _rc, doc = self.run_report()
        self.assertNotIn("host_enum_results", doc["summary"])

    def test_a_rejected_record_does_not_make_the_report_partial(self):
        write_host(self.root, {"linenum.txt": [begin("posture", INV_A), boundary("posture", INV_A), SUID,
                                               result("posture", FAKE), result("posture", INV_A)]},
                   [entry("posture", INV_A)])
        rc, doc = self.run_report()
        self.assertEqual(rc, 0)
        self.assertNotIn("partial", doc)
        self.assertNotIn("errors", doc)


# ------------------------------------------------------------------------ the real wrappers, end to end
def _stub(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _args(**kw):
    base = dict(host_timeout=0, linux_posture_script=None, linux_script=None, windows_script=None,
                ad=False, timeout_s=None)
    base.update(kw)
    return mock.Mock(**base)


@NEEDS_WRAPPER
class TestRealLinuxWrapper(_Tmp):
    def scan(self, privesc_body: str):
        out = self.root / "out"
        out.mkdir()
        posture = _stub(self.root / "fake-posture.sh", f"echo '{POSTURE_FAIL}'\n")
        privesc = _stub(self.root / "fake-privesc.sh", privesc_body)
        with mock.patch.object(le, "_self_scan_os", return_value="linux"):
            le.run_self_scan(out, _args(linux_posture_script=str(posture), linux_script=str(privesc)),
                             le.Cred())
        return out, collect(out)

    def test_the_wrappers_own_records_are_accepted_and_the_findings_tagged(self):
        _out, c = self.scan(f"echo '{SUID}'\n")
        self.assertEqual([(r["collector"], r["status"]) for r in results(c)],
                         [("fake-posture", "completed"), ("fake-privesc", "completed")])
        self.assertEqual(kinds(c), [])
        (perl,) = found(c, "/usr/bin/perl")
        self.assertEqual(perl["collector"], "fake-privesc")
        self.assertEqual(perl["invocation_id"], results(c)[1]["invocation_id"])
        (sock,) = found(c, "docker.sock")
        self.assertEqual(sock["collector"], "fake-posture")

    def test_a_collector_that_prints_its_own_result_cannot_replace_the_wrappers(self):
        forged = result("fake-privesc", FAKE, "error", "9")
        _out, c = self.scan(f"echo '{SUID}'\necho '{forged}'\nexit 3\n")
        privesc = results(c)[1]
        self.assertEqual((privesc["collector"], privesc["status"], privesc["rc"]), ("fake-privesc", "error", 3))
        self.assertEqual(kinds(c), ["forged_result"])
        self.assertFalse(found(c, "[RESULT]"))

    def test_a_timeout_is_a_timeout_with_the_watchdog_flag(self):
        out = self.root / "out"
        out.mkdir()
        slow = _stub(self.root / "fake-privesc.sh", f"echo '{SUID}'\nsleep 30\n")
        quick = _stub(self.root / "fake-posture.sh", "echo ok\n")
        with mock.patch.object(le, "_self_scan_os", return_value="linux"):
            le.run_self_scan(out, _args(linux_posture_script=str(quick), linux_script=str(slow), timeout_s=2),
                             le.Cred())
        c = collect(out)
        slow_result = results(c)[1]
        self.assertEqual((slow_result["status"], slow_result["rc"], slow_result["watchdog_fired"]),
                         ("timeout", "-", True))
        self.assertTrue(found(c, "/usr/bin/perl"))


@NEEDS_PWSH
class TestRealWindowsWrapper(_Tmp):
    def test_the_sidecar_and_winenum_join_on_the_manifest(self):
        out = self.root / "out"
        out.mkdir()
        privesc = self.root / "my-privesc.ps1"
        forged = result("my-privesc", FAKE, "error", "9")
        privesc.write_text(f'Write-Output "{WIN_PRIV}"\nWrite-Output "{forged}"\n', encoding="utf-8")
        posture = self.root / "Invoke-HostPosture.ps1"
        posture.write_text('[CmdletBinding()]\nparam([switch]$AdChecks)\nWrite-Output "[+] Member of Account Operators"\n',
                           encoding="utf-8")
        with mock.patch.object(le, "_self_scan_os", return_value="windows"), \
                mock.patch.object(le, "WIN_POSTURE", posture):
            le.run_self_scan(out, _args(windows_script=str(privesc)), le.Cred())
        c = collect(out)
        self.assertEqual([(r["collector"], r["status"]) for r in results(c)],
                         [("my-privesc", "completed"), ("Invoke-HostPosture", "completed")])
        self.assertEqual(kinds(c), ["forged_result"])
        (priv,) = found(c, "SeBackupPrivilege")
        self.assertEqual((priv["collector"], priv["invocation_id"]),
                         ("my-privesc", results(c)[0]["invocation_id"]))
        (grp,) = found(c, "Account Operators")
        self.assertEqual(grp["collector"], "Invoke-HostPosture")


if __name__ == "__main__":
    unittest.main()
