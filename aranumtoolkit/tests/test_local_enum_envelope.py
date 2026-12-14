#!/usr/bin/env python3
"""test_local_enum_envelope.py - the driver half of the host-enum execution envelope (ADR-008, C9).

local-enum.py runs the `--self` collectors through the wrapper (standalones/wrap-collector.sh on Linux,
standalones/Invoke-WrappedCollector.ps1 on Windows). The driver's obligations, all pinned here:

  * host slug v2 (ADDENDUM-03 s3.3) and the host grammar the wrapper accepts (s3.5); a host with no usable slug
    spawns no wrapper, records a host_slug_invalid warning and the sweep goes on;
  * every invocation is minted (uuid4, status pending) into _meta.json["invocations"] BEFORE the first wrapper
    starts (ADDENDUM-01 s3.3);
  * each collector's status comes from its own RESULT record, never from the wrapper's exit code; a missing
    record is error + wrapper_crashed (wrapper rc != 0) or error + missing_result (wrapper rc == 0);
    watchdog_fired comes only from the record (ADDENDUM-03 s3.6);
  * one wrapper per host slug at a time, different slugs in parallel (ADDENDUM-03 s3.1);
  * `.wrap-*` scratch is swept at run start and run end;
  * the per-collector deadline is the registry value, `--timeout-s` wins, `--host-timeout` caps;
  * the wrapper's environment never carries an ambient control-plane id or feature gate.

The Linux cases run the REAL wrapper against small stub collectors. The Windows cases run the real
Invoke-WrappedCollector.ps1 under pwsh (Portable launch backend) and skip, with a reason, when pwsh is absent.

Run with: python3 -m pytest aranumtoolkit/tests/test_local_enum_envelope.py
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
LE = REPO / "aranumtoolkit" / "network" / "local-enum.py"
ARANUM = REPO / "aranum.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


le = _load("le_mod_envelope", LE)
aranum = _load("aranum_mod_envelope", ARANUM)

NEEDS_WRAPPER = unittest.skipUnless(shutil.which("bash") and shutil.which("setsid"),
                                    "needs-tool bash+setsid (the Linux wrapper)")
NEEDS_PWSH = unittest.skipUnless(shutil.which("pwsh"), "needs-tool pwsh")
UUID4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def _result(inv: str, status: str = "completed", rc: str = "0", extra: str = "") -> str:
    return (f"[RESULT] collector=c status={status} rc={rc} dur_ms=1 bytes_out=0 bytes_err=0 "
            f"inv={inv} record_version=1{extra}\n")


def _script(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _args(**kw):
    base = dict(host_timeout=0, linux_posture_script=None, linux_script=None, windows_script=None,
                ad=False, timeout_s=None)
    base.update(kw)
    return mock.Mock(**base)


def _registry():
    return le.TIMEOUTS.load_registry()


# ------------------------------------------------------------------------ host slug v2 + grammar
class TestHostSlugV2(unittest.TestCase):
    def test_slugs_are_percent_encoded_and_casefolded(self):
        for host, want in (("localhost", "localhost"), ("192.0.2.5", "192.0.2.5"),
                           ("Web01.Corp.Example", "web01.corp.example"), ("a b", "a%20b"),
                           ("É", "%c3%89"), ("é", "%c3%a9"), ("a/b", "a%2fb"), ("a\\b", "a%5cb"),
                           ("a:b", "a%3ab"), ("a\x00b", "a%00b"),
                           ("[fe80:0:0:0:0:0:0:1]", "%5bfe80%3a0%3a0%3a0%3a0%3a0%3a0%3a1%5d")):
            self.assertEqual(le.make_host_slug(host), want, host)

    def test_non_ascii_case_variants_get_distinct_slugs_but_still_compare_equal(self):
        # ADDENDUM-03 s3.3 folds AFTER percent-encoding, so only the hex digits and ASCII letters fold;
        # the wrapper's own slug (ASCII hosts, percent-escapes decoded then re-encoded) agrees with this.
        # The directory-to-meta check is where the Unicode-aware fold happens.
        self.assertNotEqual(le.make_host_slug("É"), le.make_host_slug("é"))
        self.assertTrue(le.slug_matches_meta_host(le.make_host_slug("É"), "é"))

    def test_windows_device_names_are_refused_with_or_without_an_extension(self):
        for host in ("con", "CON", "con.txt", "CON.txt", "Com1", "com9.anything", "lpt1.x.y", "NUL",
                     "aux", "PRN", "lpt9"):
            with self.assertRaises(le.HostSlugInvalid, msg=host):
                le.make_host_slug(host)

    def test_names_that_merely_resemble_a_device_are_accepted(self):
        for host in ("console", "com10", "com0", "lpt0", "aux1", "xcon", "con-1", "a.con"):
            self.assertEqual(le.make_host_slug(host), host)

    def test_degenerate_slugs_are_refused(self):
        for host in ("", ".", "..", ".hidden", "trailing."):
            with self.assertRaises(le.HostSlugInvalid, msg=repr(host)):
                le.make_host_slug(host)

    def test_a_filesystem_hostile_byte_in_the_slug_is_refused(self):
        # quote() already encodes these; the guard is defence in depth against a changed encoder
        for bad in ("a/b", "a\\b", "a:b", "a\x00b"):
            with mock.patch.object(le.urllib.parse, "quote", return_value=bad):
                with self.assertRaises(le.HostSlugInvalid, msg=repr(bad)):
                    le.make_host_slug("x")

    def test_directory_to_meta_comparison_is_casefolded_and_decoded(self):
        self.assertTrue(le.slug_matches_meta_host("%c3%a9", "É"))
        self.assertTrue(le.slug_matches_meta_host("%C3%A9", "é"))
        self.assertTrue(le.slug_matches_meta_host("web01", "WEB01"))
        self.assertFalse(le.slug_matches_meta_host("web01", "web02"))


class TestHostGrammar(unittest.TestCase):
    def test_the_four_productions_are_accepted(self):
        for host in ("localhost", "192.0.2.5", "[fe80:0:0:0:0:0:0:1]", "[fe80:0:0:0:0:0:0:1%eth0]",
                     "a%20b", "host_name-1.example"):
            self.assertEqual(le.validate_wrapper_host(host), le.make_host_slug(host), host)

    def test_anything_else_is_refused(self):
        for host in ("", "a b", "[::1]", "a/b", "host:22", "ho$t", "a%2", "web01\n", "café"):
            with self.assertRaises(le.HostSlugInvalid, msg=repr(host)):
                le.validate_wrapper_host(host)

    def test_a_reserved_name_that_matches_the_grammar_is_still_refused(self):
        with self.assertRaises(le.HostSlugInvalid):
            le.validate_wrapper_host("CON.txt")


# ------------------------------------------------------------------------ RESULT recovery
class TestResultRecovery(unittest.TestCase):
    def _file(self, text: str) -> Path:
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = Path(d) / "s.txt"
        p.write_text(text, encoding="utf-8")
        return p

    def test_the_record_for_the_invocation_is_found(self):
        inv = str(uuid.uuid4())
        got = le.find_result(self._file("noise\n" + _result(str(uuid.uuid4()), "error", "9") +
                                        _result(inv, "skipped_not_applicable", "77")), inv)
        self.assertEqual((got["status"], got["rc"]), ("skipped_not_applicable", "77"))

    def test_no_record_for_the_invocation_is_none(self):
        self.assertIsNone(le.find_result(self._file(_result(str(uuid.uuid4()))), str(uuid.uuid4())))
        self.assertIsNone(le.find_result(Path("/nonexistent/stream.txt"), str(uuid.uuid4())))

    def test_the_last_record_wins_over_a_look_alike_the_collector_printed_earlier(self):
        inv = str(uuid.uuid4())
        text = _result(inv, "completed", "0") + "collector output\n" + _result(inv, "error", "3")
        self.assertEqual(le.find_result(self._file(text), inv)["status"], "error")

    def test_a_record_with_an_unknown_status_is_not_a_record(self):
        inv = str(uuid.uuid4())
        self.assertIsNone(le.find_result(self._file(_result(inv, "weird")), inv))
        self.assertIsNone(le.find_result(self._file(_result(inv, "")), inv))

    def test_only_a_line_that_starts_with_the_tag_is_a_record(self):
        inv = str(uuid.uuid4())
        self.assertIsNone(le.find_result(self._file(" " + _result(inv) + "x" + _result(inv)), inv))

    def test_a_found_record_sets_status_rc_and_watchdog_from_itself(self):
        inv = str(uuid.uuid4())
        entry = le.mint_invocation("localhost", "c")
        le.apply_result(entry, le.find_result(self._file(_result(inv, "timeout", "-", " watchdog_fired=true")), inv), 0)
        self.assertEqual((entry["status"], entry["rc"], entry["watchdog_fired"]), ("timeout", "-", True))
        entry = le.mint_invocation("localhost", "c")
        le.apply_result(entry, le.find_result(self._file(_result(inv, "completed", "0")), inv), 0)
        self.assertEqual((entry["status"], entry["rc"], entry["watchdog_fired"]), ("completed", 0, False))

    def test_the_wrapper_exit_code_never_overrides_a_record(self):
        inv = str(uuid.uuid4())
        entry = le.mint_invocation("localhost", "c")
        le.apply_result(entry, le.find_result(self._file(_result(inv, "completed", "0")), inv), 70)
        self.assertEqual(entry["status"], "completed")
        self.assertEqual(entry["wrapper_rc"], 70)
        self.assertNotIn("wrapper_crashed", entry)

    def test_a_record_without_the_watchdog_field_stays_false_whatever_the_wrapper_exit(self):
        inv = str(uuid.uuid4())
        for wrapper_rc in (0, 70, 124, 143):
            entry = le.mint_invocation("localhost", "c")
            le.apply_result(entry, le.find_result(self._file(_result(inv, "error", "3")), inv), wrapper_rc)
            self.assertFalse(entry["watchdog_fired"], wrapper_rc)

    def test_no_record_and_a_failing_wrapper_is_error_wrapper_crashed(self):
        entry = le.mint_invocation("localhost", "c")
        le.apply_result(entry, None, 70)
        self.assertEqual(entry["status"], "error")
        self.assertTrue(entry["wrapper_crashed"])
        self.assertNotIn("missing_result", entry)

    def test_no_record_and_a_clean_wrapper_is_error_missing_result(self):
        entry = le.mint_invocation("localhost", "c")
        le.apply_result(entry, None, 0)
        self.assertEqual(entry["status"], "error")
        self.assertTrue(entry["missing_result"])
        self.assertNotIn("wrapper_crashed", entry)

    def test_watchdog_fired_is_never_inferred_from_the_wrapper_exit(self):
        entry = le.mint_invocation("localhost", "c")
        le.apply_result(entry, None, 124)       # the driver's own outer kill
        self.assertFalse(entry["watchdog_fired"])

    def test_a_minted_entry_is_pending_with_a_fresh_uuid4(self):
        a, b = le.mint_invocation("h", "c"), le.mint_invocation("h", "c")
        for e in (a, b):
            self.assertRegex(e["invocation_id"], UUID4)
            self.assertEqual((e["status"], e["watchdog_fired"], e["host"], e["collector"]),
                             ("pending", False, "h", "c"))
        self.assertNotEqual(a["invocation_id"], b["invocation_id"])


# ------------------------------------------------------------------------ serialization + slug warning
class TestPerHostSerialization(unittest.TestCase):
    def _sweep(self, hosts, same_out: bool = False) -> dict:
        state = {"now": 0, "max": 0, "per": {}}
        guard = threading.Lock()
        barrier = threading.Barrier(len(hosts), timeout=3)
        parallel_ok = []

        def fake_run(argv, **kw):
            host = argv[argv.index("--host") + 1]
            with guard:
                state["now"] += 1
                state["max"] = max(state["max"], state["now"])
                state["per"][host] = state["per"].get(host, 0) + 1
            try:
                if len(set(hosts)) == len(hosts):
                    barrier.wait()              # distinct slugs must be in flight together
                    parallel_ok.append(True)
                else:
                    time.sleep(0.2)
            except threading.BrokenBarrierError:
                pass
            with guard:
                state["now"] -= 1
            return (0, "", "", False)

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        job = le.WrapJob("posture", Path("/x/c.sh"), "c")

        def one(host, i):
            out = Path(tmp) / f"o{0 if same_out else i}"
            (out / "linux").mkdir(parents=True, exist_ok=True)
            le.run_wrapped_host(out, out / "linux", "linux", host, [job], registry=_registry())

        with mock.patch.object(le, "run_bounded", side_effect=fake_run):
            threads = [threading.Thread(target=one, args=(h, i)) for i, h in enumerate(hosts)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
        state["parallel_ok"] = len(parallel_ok)
        return state

    def test_two_wrappers_for_one_slug_never_overlap(self):
        state = self._sweep(["samehost", "SameHost"])       # both fold to one slug
        self.assertEqual(state["max"], 1)
        self.assertEqual(sum(state["per"].values()), 2)

    def test_wrappers_for_different_slugs_run_in_parallel(self):
        state = self._sweep(["alpha", "beta"])
        self.assertEqual(state["max"], 2)
        self.assertEqual(state["parallel_ok"], 2)


class TestHostSlugInvalidSweep(unittest.TestCase):
    def test_a_bad_host_warns_spawns_nothing_and_the_sweep_continues(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            root = out / "linux"
            root.mkdir()
            calls = []
            job = le.WrapJob("posture", Path("/x/c.sh"), "c")
            with mock.patch.object(le, "run_bounded", side_effect=lambda argv, **kw:
                                   calls.append(argv) or (0, "", "", False)):
                results = [le.run_wrapped_host(out, root, "linux", h, [job], registry=_registry())
                           for h in ("CON.txt", "a b", "..", "localhost")]
            self.assertEqual(results[:3], [None, None, None])
            self.assertIsNotNone(results[3])
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][calls[0].index("--host") + 1], "localhost")
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["localhost"])
            doc = json.loads((out / le.WARNINGS_FILE).read_text())
            self.assertEqual(doc["schema"], le.WARNINGS_SCHEMA)
            self.assertEqual([w["host"] for w in doc["warnings"]], ["CON.txt", "a b", ".."])
            for w in doc["warnings"]:
                self.assertEqual(w["kind"], "host_slug_invalid")
                self.assertTrue(w["reason"])
                self.assertTrue(w["ts"])


# ------------------------------------------------------------------------ Linux, real wrapper
@NEEDS_WRAPPER
class TestSelfScanLinuxEnvelope(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.out = self.tmp / "out"
        self.hdir = self.out / "linux" / "localhost"

    def scan(self, posture: str = "echo posture-ok\n", privesc: str = "echo privesc-ok\n", **kw):
        p = _script(self.tmp / "fake-posture.sh", posture)
        q = _script(self.tmp / "fake-privesc.sh", privesc)
        args = _args(linux_posture_script=str(p), linux_script=str(q), **kw)
        self.out.mkdir(parents=True, exist_ok=True)
        with mock.patch.object(le, "_self_scan_os", return_value="linux"):
            le.run_self_scan(self.out, args, le.Cred())
        meta = json.loads((self.hdir / "_meta.json").read_text())
        stream = self.hdir / "linenum.txt"
        return meta, (stream.read_text(errors="replace") if stream.exists() else "")

    def test_every_collector_leaves_one_begin_and_one_result_for_its_minted_id(self):
        meta, text = self.scan()
        self.assertEqual(meta["status"], "OK")
        self.assertEqual([e["collector"] for e in meta["invocations"]], ["fake-posture", "fake-privesc"])
        for e in meta["invocations"]:
            self.assertRegex(e["invocation_id"], UUID4)
            self.assertEqual((e["host"], e["status"], e["watchdog_fired"], e["rc"]),
                             ("localhost", "completed", False, 0))
            self.assertEqual(len(re.findall(rf"^\[COLLECTOR-BEGIN\] .* inv={e['invocation_id']} ", text, re.M)), 1)
            self.assertEqual(len(re.findall(rf"^\[RESULT\] .* inv={e['invocation_id']} ", text, re.M)), 1)
        self.assertLess(text.index("posture-ok"), text.index("privesc-ok"))

    def test_the_invocations_are_in_meta_before_the_first_wrapper_runs(self):
        cap1, cap2 = self.tmp / "cap1.json", self.tmp / "cap2.json"
        meta_path = self.hdir / "_meta.json"
        self.scan(posture=f'cp "{meta_path}" "{cap1}"\n', privesc=f'cp "{meta_path}" "{cap2}"\n')
        first, second = json.loads(cap1.read_text()), json.loads(cap2.read_text())
        self.assertEqual([e["status"] for e in first["invocations"]], ["pending", "pending"])
        self.assertEqual([e["status"] for e in second["invocations"]], ["completed", "pending"])
        # a driver that dies here leaves a failure on disk, never OK with pending entries
        self.assertEqual(first["status"], "COLLECTOR_ERR")
        self.assertEqual(first["rc"], 1)

    def test_rc77_is_skipped_not_applicable_and_the_host_stays_ok(self):
        meta, _ = self.scan(privesc="echo not here\nexit 77\n")
        self.assertEqual([e["status"] for e in meta["invocations"]], ["completed", "skipped_not_applicable"])
        self.assertEqual(meta["status"], "OK")
        self.assertEqual(meta["rc"], 0)

    def test_a_failing_collector_is_error_and_the_host_is_collector_err(self):
        meta, _ = self.scan(privesc="exit 3\n")
        bad = meta["invocations"][1]
        self.assertEqual((bad["status"], bad["rc"]), ("error", 3))
        self.assertEqual((meta["status"], meta["rc"]), ("COLLECTOR_ERR", 3))
        self.assertIn("fake-privesc", meta["fail_reason"])

    def test_the_deadline_is_a_timeout_with_the_watchdog_flag_from_the_record(self):
        t0 = time.time()
        meta, text = self.scan(privesc="echo before\nsleep 30\n", timeout_s=1)
        self.assertLess(time.time() - t0, 25)
        bad = meta["invocations"][1]
        self.assertEqual((bad["status"], bad["rc"], bad["watchdog_fired"]), ("timeout", "-", True))
        self.assertEqual(meta["invocations"][0]["status"], "completed")
        self.assertEqual(meta["status"], "HOST_TIMEOUT")
        self.assertIn("1 s deadline", meta["fail_reason"])
        self.assertIn("before", text)                       # partial output is kept

    def test_the_host_budget_caps_the_deadline_and_the_rest_is_not_run(self):
        meta, text = self.scan(posture="sleep 30\n", host_timeout=2)
        first, second = meta["invocations"]
        self.assertEqual((first["status"], first["watchdog_fired"], first["timeout_s"]), ("timeout", True, 2))
        self.assertTrue(second["not_run"])
        self.assertEqual((second["status"], second["watchdog_fired"]), ("error", False))
        self.assertNotIn(second["invocation_id"], text)     # no wrapper was started for it
        self.assertEqual(meta["status"], "HOST_TIMEOUT")
        self.assertIn("--host-timeout", meta["fail_reason"])

    def _stub_wrapper(self, body: str):
        stub = _script(self.tmp / "stub-wrapper.sh", body)
        return mock.patch.object(le, "WRAP_LINUX", stub)

    def test_a_wrapper_that_dies_without_a_record_is_wrapper_crashed(self):
        with self._stub_wrapper("exit 70\n"):
            meta, _ = self.scan()
        for e in meta["invocations"]:
            self.assertEqual((e["status"], e["wrapper_rc"], e["wrapper_crashed"], e["watchdog_fired"]),
                             ("error", 70, True, False))
            self.assertNotIn("missing_result", e)
        self.assertEqual(meta["status"], "COLLECTOR_ERR")
        self.assertIn("no RESULT", meta["fail_reason"])

    def test_a_clean_wrapper_without_a_record_is_missing_result(self):
        with self._stub_wrapper("exit 0\n"):
            meta, _ = self.scan()
        for e in meta["invocations"]:
            self.assertEqual((e["status"], e["missing_result"], e["watchdog_fired"]), ("error", True, False))
            self.assertNotIn("wrapper_crashed", e)

    def test_status_comes_from_the_record_not_the_wrapper_exit_code(self):
        body = ('mkdir -p "$ARANUM_RUN_DIR/localhost"\n'
                'printf \'[RESULT] collector=x status=skipped_not_applicable rc=77 dur_ms=1 bytes_out=0 '
                'bytes_err=0 inv=%s record_version=1\\n\' "$ARANUM_INVOCATION_ID" '
                '>> "$ARANUM_RUN_DIR/localhost/linenum.txt"\nexit 70\n')
        with self._stub_wrapper(body):
            meta, _ = self.scan()
        for e in meta["invocations"]:
            self.assertEqual((e["status"], e["wrapper_rc"]), ("skipped_not_applicable", 70))
            self.assertNotIn("wrapper_crashed", e)
        self.assertEqual(meta["status"], "OK")

    def test_watchdog_fired_is_set_only_by_a_record_that_says_so(self):
        body = ('mkdir -p "$ARANUM_RUN_DIR/localhost"\n'
                'printf \'[RESULT] collector=x status=timeout rc=- dur_ms=1 bytes_out=0 bytes_err=0 '
                'inv=%s record_version=1 watchdog_fired=true\\n\' "$ARANUM_INVOCATION_ID" '
                '>> "$ARANUM_RUN_DIR/localhost/linenum.txt"\nexit 0\n')
        with self._stub_wrapper(body):
            meta, _ = self.scan()
        self.assertTrue(all(e["watchdog_fired"] for e in meta["invocations"]))
        self.assertEqual(meta["status"], "HOST_TIMEOUT")

    def test_a_rerun_into_the_same_output_does_not_inherit_the_old_records(self):
        first, _ = self.scan()
        old = {e["invocation_id"] for e in first["invocations"]}
        second, text = self.scan()
        self.assertFalse(old & {e["invocation_id"] for e in second["invocations"]})
        self.assertFalse(any(i in text for i in old))
        self.assertEqual(len(re.findall(r"^\[COLLECTOR-BEGIN\]", text, re.M)), 2)

    def test_an_ambient_gate_or_control_variable_never_reaches_the_wrapper_or_collector(self):
        ambient = {"ARANUM_IMDS_PROBE": "1", "ARANUM_ALLOW_DOMAIN_READS": "1", "ARANUM_WRITE_ENABLED": "1",
                   "ARANUM_INVOCATION_ID": "not-a-uuid", "ARANUM_WRAPPER_HOST": "evil",
                   "ARANUM_RUN_DIR": "/nonexistent", "ARANUM_DIAG_FD": "99", "ARANUM_RESULT_FD": "98"}
        probe = ('echo "imds=${ARANUM_IMDS_PROBE-unset} domain=${ARANUM_ALLOW_DOMAIN_READS-unset} '
                 'write=${ARANUM_WRITE_ENABLED-unset}"\n')
        with mock.patch.dict(os.environ, ambient):
            meta, text = self.scan(posture=probe)
        self.assertIn("imds=unset domain=unset write=unset", text)
        self.assertEqual(meta["status"], "OK")              # the driver's own id and run dir were used
        self.assertEqual(meta["invocations"][0]["host"], "localhost")

    def test_the_err_file_records_each_wrapper_run(self):
        self.scan()
        err = (self.hdir / "linenum.err").read_text()
        self.assertIn("== posture rc=0 ==", err)
        self.assertIn("== privesc rc=0 ==", err)


# ------------------------------------------------------------------------ deadlines + argv (no process)
class TestWrapperArgvAndDeadlines(unittest.TestCase):
    def _capture(self, osn: str, **kw):
        calls = []

        def fake_run(argv, **kwargs):
            calls.append((list(argv), kwargs))
            return (0, "", "", False)

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(le, "_self_scan_os", return_value=osn), \
                mock.patch.object(le, "_which_powershell", return_value="pwsh"), \
                mock.patch.object(le, "run_bounded", side_effect=fake_run):
            le.run_self_scan(Path(d), _args(**kw), le.Cred())
        return calls

    def test_linux_argv_carries_host_slug_deadline_and_the_collector(self):
        (posture, _), (privesc, _) = self._capture("linux")
        for argv, script, slug, secs in ((posture, le.LIN_POSTURE, "host-posture", "60"),
                                         (privesc, le.LIN_PRIVESC, "linenum-fast", "1800")):
            i = argv.index("--host")
            self.assertEqual(argv[:2], ["bash", str(le.WRAP_LINUX)])
            self.assertEqual(argv[i + 1:i + 4], ["localhost", slug, secs])
            self.assertEqual(argv[argv.index("--") + 1:], ["bash", str(script)])

    def test_timeout_s_wins_over_the_registry(self):
        for argv, _ in self._capture("linux", timeout_s=7):
            self.assertEqual(argv[argv.index("--host") + 3], "7")

    def test_host_timeout_caps_the_registry_deadline(self):
        (posture, _), (privesc, _) = self._capture("linux", host_timeout=100)
        self.assertEqual(posture[posture.index("--host") + 3], "60")
        self.assertEqual(privesc[privesc.index("--host") + 3], "100")

    def test_the_wrapper_env_has_the_minted_id_and_run_dir_and_none_of_the_gates(self):
        with mock.patch.dict(os.environ, {"ARANUM_IMDS_PROBE": "1", "KEEP_ME": "yes"}):
            calls = self._capture("linux")
        for argv, kw in calls:
            env = kw["env"]
            self.assertRegex(env["ARANUM_INVOCATION_ID"], UUID4)
            self.assertTrue(env["ARANUM_RUN_DIR"].endswith(os.sep + "linux"))
            self.assertNotIn("ARANUM_IMDS_PROBE", env)
            self.assertEqual(env["KEEP_ME"], "yes")
        self.assertNotEqual(calls[0][1]["env"]["ARANUM_INVOCATION_ID"],
                            calls[1][1]["env"]["ARANUM_INVOCATION_ID"])

    def test_windows_argv_bypasses_the_execution_policy_only_on_a_real_windows_host(self):
        # The wrapper is a .ps1 file; a default (Restricted) policy would refuse it. bulk-enum-windows.py and
        # the wrapper's own child launch pass the same per-process switch.
        with mock.patch.object(le, "_is_windows_host", return_value=True):
            argv = self._capture("windows")[0][0]
        self.assertEqual(argv[argv.index("-ExecutionPolicy") + 1], "Bypass")
        self.assertLess(argv.index("-ExecutionPolicy"), argv.index("-File"))
        with mock.patch.object(le, "_is_windows_host", return_value=False):
            self.assertNotIn("-ExecutionPolicy", self._capture("windows")[0][0])

    def test_windows_argv_runs_the_wrapper_and_passes_ad_checks_only_to_posture(self):
        privesc, posture = [c[0] for c in self._capture("windows", ad=True)]
        self.assertEqual(privesc[:5], ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(le.WRAP_WINDOWS)])
        self.assertEqual(privesc[privesc.index("-CollectorPath") + 1], str(le.WIN_PRIVESC))
        self.assertEqual(privesc[privesc.index("-TargetHost") + 1], "localhost")
        self.assertEqual(privesc[privesc.index("-TimeoutSecs") + 1], "600")
        self.assertNotIn("-LaunchMode", privesc)
        self.assertEqual(posture[posture.index("-CollectorPath") + 1], str(le.WIN_POSTURE))
        self.assertEqual(posture[posture.index("-LaunchMode") + 1], "Direct")
        self.assertIn("-CollectorArguments:-AdChecks", posture)

    def test_windows_posture_has_no_ad_checks_by_default(self):
        _, posture = [c[0] for c in self._capture("windows")]
        self.assertNotIn("-CollectorArguments:-AdChecks", posture)
        self.assertNotIn("-LaunchMode", posture)

    def test_collector_slug_falls_back_to_the_role_slug_for_an_illegal_name(self):
        self.assertEqual(le.collector_slug(Path("/x/host-posture.sh"), "d"), "host-posture")
        self.assertEqual(le.collector_slug(Path("/x/99-x.sh"), "d"), "d")
        self.assertEqual(le.collector_slug(Path("/x/My Script.sh"), "d"), "d")


# ------------------------------------------------------------------------ Windows, real wrapper under pwsh
@NEEDS_PWSH
class TestSelfScanWindowsEnvelope(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.out = self.tmp / "out"
        self.out.mkdir()
        self.hdir = self.out / "windows" / "localhost"

    def scan(self, ad: bool = False, privesc_body: str = 'Write-Output "privesc-ran"\n'):
        privesc = self.tmp / "my-privesc.ps1"
        privesc.write_text(privesc_body, encoding="utf-8")
        posture = self.tmp / "Invoke-HostPosture.ps1"
        posture.write_text('[CmdletBinding()]\nparam([switch]$AdChecks)\nWrite-Output "adchecks=$AdChecks"\n',
                           encoding="utf-8")
        args = _args(windows_script=str(privesc), ad=ad)
        with mock.patch.object(le, "_self_scan_os", return_value="windows"), \
                mock.patch.object(le, "WIN_POSTURE", posture):
            le.run_self_scan(self.out, args, le.Cred())
        return json.loads((self.hdir / "_meta.json").read_text())

    def test_control_records_land_in_the_sidecar_and_findings_in_winenum(self):
        meta = self.scan(privesc_body='Write-Output "privesc-ran"\nexit 77\n')
        self.assertEqual([e["collector"] for e in meta["invocations"]], ["my-privesc", "Invoke-HostPosture"])
        self.assertEqual([e["status"] for e in meta["invocations"]], ["skipped_not_applicable", "completed"])
        self.assertEqual(meta["status"], "OK")
        sidecar = (self.hdir / "wrapper-results.log").read_text()
        winenum = (self.hdir / "winenum.txt").read_text()
        for e in meta["invocations"]:
            self.assertEqual(len(re.findall(rf"^\[COLLECTOR-BEGIN\] .*inv={e['invocation_id']}", sidecar, re.M)), 1)
            self.assertEqual(len(re.findall(rf"^\[RESULT\] .*inv={e['invocation_id']}", sidecar, re.M)), 1)
            self.assertIn(f"--- collector={e['collector']} inv={e['invocation_id']} ---", winenum)
        self.assertIn("privesc-ran", winenum)
        self.assertNotIn("[RESULT]", winenum)

    def test_ad_flag_reaches_the_posture_collector_as_ad_checks(self):
        self.scan(ad=False)
        self.assertIn("adchecks=False", (self.hdir / "winenum.txt").read_text())
        self.scan(ad=True)
        self.assertIn("adchecks=True", (self.hdir / "winenum.txt").read_text())

    def test_a_failing_collector_is_error_and_collector_err(self):
        meta = self.scan(privesc_body="exit 5\n")
        self.assertEqual((meta["invocations"][0]["status"], meta["invocations"][0]["rc"]), ("error", 5))
        self.assertEqual((meta["status"], meta["rc"]), ("COLLECTOR_ERR", 5))

    def test_without_powershell_the_record_is_dep_missing_with_no_invocations(self):
        with mock.patch.object(le, "_self_scan_os", return_value="windows"), \
                mock.patch.object(le, "_which_powershell", return_value=None):
            le.run_self_scan(self.out, _args(), le.Cred())
        meta = json.loads((self.hdir / "_meta.json").read_text())
        self.assertEqual((meta["status"], meta["invocations"]), ("DEP_MISSING", []))


# ------------------------------------------------------------------------ sweeps + CLI
class TestWrapDirSweep(unittest.TestCase):
    def test_only_wrap_scratch_directories_are_removed(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out / "linux" / ".wrap-a.1").mkdir(parents=True)
            (out / "linux" / ".wrap-a.1" / "out.fifo").write_text("x")
            (out / "windows" / ".wrap-Get-X.2").mkdir(parents=True)
            (out / "linux" / "localhost").mkdir()
            (out / "linux" / ".wrap-file").write_text("a file, not scratch")
            elsewhere = out / "elsewhere"
            elsewhere.mkdir()
            (out / "linux" / ".wrap-link").symlink_to(elsewhere, target_is_directory=True)
            (out / "other").mkdir()
            (out / "other" / ".wrap-x.3").mkdir()
            self.assertEqual(le.sweep_wrap_dirs(out), 2)
            self.assertEqual(sorted(p.name for p in (out / "linux").iterdir()),
                             [".wrap-file", ".wrap-link", "localhost"])
            self.assertEqual(list((out / "windows").iterdir()), [])
            self.assertTrue(elsewhere.is_dir())
            self.assertTrue((out / "other" / ".wrap-x.3").is_dir())

    def test_a_missing_output_is_not_an_error(self):
        self.assertEqual(le.sweep_wrap_dirs(Path("/nonexistent/aranum-out")), 0)

    def test_scratch_with_live_watchdog_but_dead_wrapper_is_not_swept(self):
        # S1-R round-2 B2 fix: a SIGKILL to the wrapper leaves the watchdog subshell alive. If the
        # sweep reads only wrapper.pid, the orphan watchdog can signal a recycled col_pgid before
        # it fires. _wrapper_pid_alive must return True while EITHER pidfile is live.
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            scratch = out / "linux" / ".wrap-a.1"
            scratch.mkdir(parents=True)
            # wrapper gone (unreachable pid), watchdog still this test process → alive
            (scratch / "wrapper.pid").write_text("2147483647\n")  # max int32, won't exist
            (scratch / "watchdog.pid").write_text(f"{os.getpid()}\n")
            self.assertEqual(le.sweep_wrap_dirs(out), 0)
            self.assertTrue(scratch.is_dir())

    def test_scratch_with_both_pidfiles_dead_is_swept(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            scratch = out / "linux" / ".wrap-a.1"
            scratch.mkdir(parents=True)
            (scratch / "wrapper.pid").write_text("2147483647\n")
            (scratch / "watchdog.pid").write_text("2147483646\n")
            self.assertEqual(le.sweep_wrap_dirs(out), 1)
            self.assertFalse(scratch.exists())

    def test_scratch_with_no_pidfile_is_swept_as_prior_run_orphan(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            scratch = out / "linux" / ".wrap-a.1"
            scratch.mkdir(parents=True)
            self.assertEqual(le.sweep_wrap_dirs(out), 1)


class TestRunSweepsAndFlags(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.out = self.tmp / "out"

    def run_main(self, *argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = le.main(list(argv) + ["-o", str(self.out)])
        return rc, err.getvalue()

    def test_scratch_from_an_earlier_run_is_swept_before_the_scan(self):
        (self.out / "linux" / ".wrap-stale.1").mkdir(parents=True)
        seen = {}

        def fake_scan(out, args, default, registry=None):
            seen["stale_present"] = (out / "linux" / ".wrap-stale.1").exists()
            return 0

        with mock.patch.object(le, "run_self_scan", side_effect=fake_scan):
            rc, _ = self.run_main("--self")
        self.assertEqual(rc, 0)
        self.assertFalse(seen["stale_present"])

    def test_scratch_left_by_this_run_is_swept_at_the_end(self):
        def fake_scan(out, args, default, registry=None):
            (out / "linux" / ".wrap-late.2").mkdir(parents=True)
            return 0

        with mock.patch.object(le, "run_self_scan", side_effect=fake_scan):
            rc, _ = self.run_main("--self")
        self.assertEqual(rc, 0)
        self.assertFalse((self.out / "linux" / ".wrap-late.2").exists())

    def test_the_end_sweep_also_runs_when_the_run_raises(self):
        def fake_scan(out, args, default, registry=None):
            (out / "linux" / ".wrap-late.3").mkdir(parents=True)
            raise RuntimeError("boom")

        with mock.patch.object(le, "run_self_scan", side_effect=fake_scan):
            with self.assertRaises(RuntimeError):
                self.run_main("--self")
        self.assertFalse((self.out / "linux" / ".wrap-late.3").exists())

    def test_a_dry_run_sweeps_nothing(self):
        (self.out / "linux" / ".wrap-keep.1").mkdir(parents=True)
        rc, _ = self.run_main("--self", "--dry-run")
        self.assertEqual(rc, 0)
        self.assertTrue((self.out / "linux" / ".wrap-keep.1").exists())

    def test_timeout_s_outside_1_to_86400_is_a_usage_error(self):
        for bad in ("0", "-5", "86401"):
            rc, err = self.run_main("--self", "--timeout-s", bad)
            self.assertEqual(rc, 2, bad)
            self.assertIn("--timeout-s", err)
        rc, _ = self.run_main("--self", "--dry-run", "--timeout-s", "86400")
        self.assertEqual(rc, 0)

    def test_an_unusable_registry_is_a_usage_error_but_not_for_a_dry_run(self):
        bad = le.TIMEOUTS.TimeoutRegistryError("broken")
        with mock.patch.object(le.TIMEOUTS, "load_registry", side_effect=bad):
            rc, err = self.run_main("--self")
            self.assertEqual(rc, 2)
            self.assertIn("broken", err)
            rc, _ = self.run_main("--self", "--dry-run")
            self.assertEqual(rc, 0)

    def test_timeout_s_reaches_the_self_scan_and_is_routed_to_local_enum_by_aranum(self):
        seen = {}

        def fake_scan(out, args, default, registry=None):
            seen["timeout_s"] = args.timeout_s
            seen["registry"] = registry
            return 0

        with mock.patch.object(le, "run_self_scan", side_effect=fake_scan):
            self.run_main("--self", "--timeout-s", "42")
        self.assertEqual(seen["timeout_s"], 42)
        self.assertIsNotNone(seen["registry"])
        auto, local = aranum._partition_local(["scan.gnmap", "--local", "--self", "--timeout-s", "42"])
        self.assertEqual(local[local.index("--timeout-s"):local.index("--timeout-s") + 2], ["--timeout-s", "42"])
        self.assertNotIn("--timeout-s", auto)
        auto, local = aranum._partition_local(["scan.gnmap", "--local", "--timeout-s=42"])
        self.assertIn("--timeout-s=42", local)
        self.assertNotIn("--timeout-s=42", auto)


if __name__ == "__main__":
    unittest.main()
