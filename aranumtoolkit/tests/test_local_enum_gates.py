#!/usr/bin/env python3
"""test_local_enum_gates.py - local-enum.py opens the wrapper's three feature gates only from its own flags (ADR-008, C13).

ADDENDUM-02 s3.3: the wrapper never inherits ARANUM_IMDS_PROBE, ARANUM_ALLOW_DOMAIN_READS or ARANUM_WRITE_ENABLED
from the operator's shell (C9 scrubs them). The only way to open one is the command line:

    --write                 -> ARANUM_WRITE_ENABLED=1
    --imds-probe            -> ARANUM_IMDS_PROBE=1
    --allow-domain-reads    -> ARANUM_ALLOW_DOMAIN_READS=1

and each of the three needs the master gate `--unsafe`. Without it the run is refused at parse time (exit 2,
usage text, nothing created). A flag only ever sets its own variable, the shell never sets one, and the gates
reach the collector the wrapper runs. Targets reached over ssh or winrm are not wrapped yet, so a gate on a
run with no --self is called out on stderr.

Run with: python3 -m pytest aranumtoolkit/tests/test_local_enum_gates.py
"""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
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


le = _load("le_mod_gates", LE)
aranum = _load("aranum_mod_gates", ARANUM)

NEEDS_WRAPPER = unittest.skipUnless(shutil.which("bash") and shutil.which("setsid"),
                                    "needs-tool bash+setsid (the Linux wrapper)")

# flag, argparse dest, environment variable: the contract, written out independently of GATE_FLAGS
GATES = (("--write", "write", "ARANUM_WRITE_ENABLED"),
         ("--imds-probe", "imds_probe", "ARANUM_IMDS_PROBE"),
         ("--allow-domain-reads", "allow_domain_reads", "ARANUM_ALLOW_DOMAIN_READS"))
GATE_VARS = tuple(v for _f, _a, v in GATES)


def _ns(**kw) -> argparse.Namespace:
    base = dict(unsafe=False, write=False, imds_probe=False, allow_domain_reads=False)
    base.update(kw)
    return argparse.Namespace(**base)


def _script(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


class TestGateEnv(unittest.TestCase):
    """_gate_env(): which variables the command line opened."""

    def test_no_flag_opens_nothing(self):
        self.assertEqual(le._gate_env(_ns()), {})
        self.assertEqual(le._gate_env(_ns(unsafe=True)), {})

    def test_each_flag_opens_only_its_own_variable(self):
        for flag, attr, var in GATES:
            with self.subTest(flag=flag):
                self.assertEqual(le._gate_env(_ns(unsafe=True, **{attr: True})), {var: "1"})

    def test_all_three_open_all_three(self):
        got = le._gate_env(_ns(unsafe=True, write=True, imds_probe=True, allow_domain_reads=True))
        self.assertEqual(got, {var: "1" for var in GATE_VARS})

    def test_a_gate_without_unsafe_opens_nothing_even_if_it_got_this_far(self):
        # main() refuses this combination at parse time; the helper does not trust that
        for _flag, attr, _var in GATES:
            self.assertEqual(le._gate_env(_ns(**{attr: True})), {}, attr)

    def test_only_a_real_true_counts(self):
        # the other tests in this suite hand run_self_scan a Mock for args: every attribute of a Mock is truthy
        self.assertEqual(le._gate_env(mock.Mock()), {})
        self.assertEqual(le._gate_env(_ns(unsafe="yes", write=True)), {})
        self.assertEqual(le._gate_env(_ns(unsafe=True, write=1, imds_probe="yes")), {})

    def test_the_table_is_the_contract(self):
        self.assertEqual(tuple(le.GATE_FLAGS), GATES)
        self.assertEqual(set(GATE_VARS), set(le.WRAPPER_ENV_SCRUB) & set(GATE_VARS))   # every gate is also scrubbed


class TestWrapperEnv(unittest.TestCase):
    def test_gates_are_added_after_the_scrub(self):
        with mock.patch.dict(os.environ, {v: "ambient" for v in GATE_VARS}):
            env = le._wrapper_env(Path("/run"), "inv-1", {"ARANUM_WRITE_ENABLED": "1"})
        self.assertEqual(env["ARANUM_WRITE_ENABLED"], "1")                  # the flag wins over the shell value
        self.assertNotIn("ARANUM_IMDS_PROBE", env)
        self.assertNotIn("ARANUM_ALLOW_DOMAIN_READS", env)

    def test_no_gates_given_means_none_inherited(self):
        with mock.patch.dict(os.environ, {v: "1" for v in GATE_VARS}):
            for gates in (None, {}):
                env = le._wrapper_env(Path("/run"), "inv-1", gates)
                self.assertFalse(set(GATE_VARS) & set(env), gates)

    def test_nothing_in_the_gate_dict_can_overwrite_the_driver_ids(self):
        env = le._wrapper_env(Path("/run"), "inv-1", {"ARANUM_WRITE_ENABLED": "1", "ARANUM_RUN_DIR": "/evil",
                                                      "ARANUM_INVOCATION_ID": "evil"})
        self.assertEqual((env["ARANUM_RUN_DIR"], env["ARANUM_INVOCATION_ID"]), ("/run", "inv-1"))
        self.assertEqual(env["ARANUM_WRITE_ENABLED"], "1")


class TestGateFlagsAtTheCommandLine(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.out = self.tmp / "out"

    def run_main(self, *argv):
        err, out = io.StringIO(), io.StringIO()
        code = 0
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            try:
                code = le.main(list(argv) + ["-o", str(self.out)])
            except SystemExit as e:
                code = e.code
        return code, err.getvalue(), out.getvalue()

    def test_each_gate_flag_without_unsafe_is_refused_with_usage_and_exit_2(self):
        for flag, _attr, _var in GATES:
            with self.subTest(flag=flag), mock.patch.object(le, "run_self_scan") as scan:
                code, err, _ = self.run_main("--self", flag)
                self.assertEqual(code, 2)
                self.assertIn("usage:", err)
                self.assertIn(f"{flag} requires --unsafe", err)
                scan.assert_not_called()
                self.assertFalse(self.out.exists(), "a refused run must not create the output directory")

    def test_the_refusal_names_every_gate_that_was_given(self):
        code, err, _ = self.run_main("--self", "--write", "--allow-domain-reads")
        self.assertEqual(code, 2)
        self.assertIn("error: --write, --allow-domain-reads requires --unsafe", err)

    def test_the_refusal_comes_even_with_a_dry_run(self):
        code, err, _ = self.run_main("--self", "--dry-run", "--imds-probe")
        self.assertEqual(code, 2)
        self.assertIn("requires --unsafe", err)

    def test_unsafe_alone_is_accepted_and_opens_nothing(self):
        seen = {}

        def fake_scan(out, args, default, registry=None):
            seen["gates"] = le._gate_env(args)
            return 0

        with mock.patch.object(le, "run_self_scan", side_effect=fake_scan):
            code, err, _ = self.run_main("--self", "--unsafe")
        self.assertEqual(code, 0, err)
        self.assertEqual(seen["gates"], {})
        self.assertNotIn("reach only the --self collectors", err)

    def test_each_gate_flag_with_unsafe_is_accepted(self):
        for flag, attr, var in GATES:
            seen = {}

            def fake_scan(out, args, default, registry=None):
                seen["gates"] = le._gate_env(args)
                return 0

            with self.subTest(flag=flag), mock.patch.object(le, "run_self_scan", side_effect=fake_scan):
                code, err, _ = self.run_main("--self", "--unsafe", flag)
                self.assertEqual(code, 0, err)
                self.assertEqual(seen["gates"], {var: "1"})

    def test_a_dry_run_with_unsafe_and_a_gate_plans_and_runs_nothing(self):
        with mock.patch.object(le, "run_self_scan") as scan:
            code, err, out = self.run_main("--self", "--dry-run", "--unsafe", "--write")
        self.assertEqual(code, 0, err)
        scan.assert_not_called()
        self.assertIn("self-scan", out)

    def test_a_gate_on_a_run_without_self_is_called_out(self):
        targets = self.tmp / "targets.txt"
        targets.write_text("10.0.0.5 os=linux\n", encoding="utf-8")
        code, err, _ = self.run_main("--targets", str(targets), "--dry-run", "--unsafe", "--imds-probe")
        self.assertEqual(code, 0, err)
        self.assertIn("--imds-probe reach only the --self collectors", err)

    def test_a_gate_on_a_self_run_is_not_called_out(self):
        code, err, _ = self.run_main("--self", "--dry-run", "--unsafe", "--imds-probe")
        self.assertEqual(code, 0, err)
        self.assertNotIn("reach only the --self collectors", err)

    def test_the_real_process_exits_2_with_usage_for_a_gate_without_unsafe(self):
        for flag, _attr, _var in GATES:
            with self.subTest(flag=flag):
                p = subprocess.run([sys.executable, "-B", str(LE), "--self", flag, "-o", str(self.out)],
                                   capture_output=True, text=True, timeout=60)
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertIn("usage:", p.stderr)
                self.assertIn("requires --unsafe", p.stderr)
                self.assertFalse(self.out.exists())

    def test_the_help_lists_the_four_flags_and_what_each_sets(self):
        text = le.build_parser().format_help()
        for flag in ("--unsafe", "--write", "--imds-probe", "--allow-domain-reads"):
            self.assertIn(flag, text)
        for var in GATE_VARS:
            self.assertIn(var, text)
        self.assertIn("needs --unsafe", text.replace("\n", " ").replace("  ", " "))


class TestGatesReachTheWrapperEnvironment(unittest.TestCase):
    """The env of the wrapper process, captured with run_bounded patched (no process)."""

    def capture(self, osn: str, *argv):
        calls = []

        def fake_run(a, **kw):
            calls.append((list(a), kw))
            return (0, "", "", False)

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(le, "_self_scan_os", return_value=osn), \
                mock.patch.object(le, "_which_powershell", return_value="pwsh"), \
                mock.patch.object(le, "run_bounded", side_effect=fake_run), \
                contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            rc = le.main(["--self", *argv, "-o", str(Path(d) / "out")])
        self.assertEqual(rc, 0)
        self.assertTrue(calls, "no wrapper was started")
        return [kw["env"] for _a, kw in calls]

    def gates_in(self, env: dict) -> dict:
        return {k: env[k] for k in GATE_VARS if k in env}

    def test_no_flag_means_no_gate_in_any_wrapper_env(self):
        for osn in ("linux", "windows"):
            for env in self.capture(osn):
                self.assertEqual(self.gates_in(env), {}, osn)

    def test_each_flag_sets_exactly_its_own_variable_to_1_for_every_collector(self):
        for osn in ("linux", "windows"):
            for flag, _attr, var in GATES:
                with self.subTest(osn=osn, flag=flag):
                    envs = self.capture(osn, "--unsafe", flag)
                    self.assertGreaterEqual(len(envs), 2)
                    for env in envs:
                        self.assertEqual(self.gates_in(env), {var: "1"})

    def test_two_flags_set_two_variables_and_not_the_third(self):
        for env in self.capture("linux", "--unsafe", "--write", "--allow-domain-reads"):
            self.assertEqual(self.gates_in(env), {"ARANUM_WRITE_ENABLED": "1", "ARANUM_ALLOW_DOMAIN_READS": "1"})

    def test_all_three_flags_set_all_three_variables(self):
        for env in self.capture("linux", "--unsafe", "--write", "--imds-probe", "--allow-domain-reads"):
            self.assertEqual(self.gates_in(env), {v: "1" for v in GATE_VARS})

    def test_unsafe_alone_sets_no_variable(self):
        for env in self.capture("linux", "--unsafe"):
            self.assertEqual(self.gates_in(env), {})

    def test_the_shell_never_opens_a_gate_with_or_without_unsafe(self):
        with mock.patch.dict(os.environ, {v: "1" for v in GATE_VARS}):
            for argv in ((), ("--unsafe",)):
                for env in self.capture("linux", *argv):
                    self.assertEqual(self.gates_in(env), {}, argv)

    def test_a_flag_opens_only_what_it_names_whatever_the_shell_holds(self):
        with mock.patch.dict(os.environ, {v: "1" for v in GATE_VARS}):
            for env in self.capture("linux", "--unsafe", "--imds-probe"):
                self.assertEqual(self.gates_in(env), {"ARANUM_IMDS_PROBE": "1"})

    def test_the_driver_ids_survive_next_to_the_gates(self):
        envs = self.capture("linux", "--unsafe", "--write")
        self.assertEqual(len({e["ARANUM_INVOCATION_ID"] for e in envs}), len(envs))
        for env in envs:
            self.assertTrue(env["ARANUM_RUN_DIR"].endswith(os.sep + "linux"))


@NEEDS_WRAPPER
class TestGatesReachTheCollector(unittest.TestCase):
    """With the REAL wrapper: the collector itself sees the variable the flag opened and nothing else."""

    PROBE = ('echo "imds=${ARANUM_IMDS_PROBE-unset} domain=${ARANUM_ALLOW_DOMAIN_READS-unset} '
             'write=${ARANUM_WRITE_ENABLED-unset}"\n')

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.out = self.tmp / "out"
        self.hdir = self.out / "linux" / "localhost"

    def collector_view(self, *argv) -> str:
        posture = _script(self.tmp / "fake-posture.sh", self.PROBE)
        privesc = _script(self.tmp / "fake-privesc.sh", "echo privesc-ok\n")
        args = le.build_parser().parse_args(
            ["--self", *argv, "--linux-posture-script", str(posture), "--linux-script", str(privesc),
             "-o", str(self.out)])
        self.out.mkdir(parents=True, exist_ok=True)
        with mock.patch.object(le, "_self_scan_os", return_value="linux"):
            le.run_self_scan(self.out, args, le.Cred())
        meta = json.loads((self.hdir / "_meta.json").read_text())
        self.assertEqual([e["status"] for e in meta["invocations"]], ["completed", "completed"])
        return (self.hdir / "linenum.txt").read_text(errors="replace")

    def test_no_flag_the_collector_sees_every_gate_closed(self):
        self.assertIn("imds=unset domain=unset write=unset", self.collector_view())

    def test_the_named_gate_is_open_and_the_others_stay_closed(self):
        self.assertIn("imds=1 domain=unset write=unset", self.collector_view("--unsafe", "--imds-probe"))

    def test_two_gates_open(self):
        self.assertIn("imds=unset domain=1 write=1",
                      self.collector_view("--unsafe", "--write", "--allow-domain-reads"))

    def test_an_ambient_gate_stays_closed_to_the_collector(self):
        with mock.patch.dict(os.environ, {v: "1" for v in GATE_VARS}):
            self.assertIn("imds=unset domain=unset write=unset", self.collector_view("--unsafe"))


class TestAranumRoutesTheGateFlagsToLocalEnum(unittest.TestCase):
    def test_every_gate_flag_goes_to_local_enum_and_never_to_auto_enum(self):
        for flag in ("--unsafe", "--write", "--imds-probe", "--allow-domain-reads"):
            with self.subTest(flag=flag):
                auto, local = aranum._partition_local(["scan.gnmap", "--local", "--self", flag])
                self.assertIn(flag, local)
                self.assertNotIn(flag, auto)

    def test_a_full_command_line_splits_cleanly(self):
        auto, local = aranum._partition_local(
            ["scan.gnmap", "--local", "--self", "--unsafe", "--imds-probe", "--timeout-s", "30"])
        self.assertEqual(local, ["--self", "--unsafe", "--imds-probe", "--timeout-s", "30"])
        self.assertEqual(auto, ["scan.gnmap"])


if __name__ == "__main__":
    unittest.main()
