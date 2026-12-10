#!/usr/bin/env python3
"""test_bulk_enum_windows.py — K.3 unit tests for bulk-enum-windows.py.

Per ADR-003 'WHAT THIS ADR DOES NOT VALIDATE': this codebase ships with no
real Windows host for CI. These tests therefore mock pywinrm at the
`Session.protocol` boundary and validate gated temp-file staging plus everything
the orchestrator does outside the live WinRM transport (target parsing, IPv6
bracketing, output layout, dry-run, --throttle precedence, arg-validation
refusals, per-host file writes).

Run with: python3 -m unittest tests.test_bulk_enum_windows
"""
from __future__ import annotations

import base64
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "aranumtoolkit" / "network" / "bulk-enum-windows.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("bew_mod", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    # @dataclass introspection looks up its decorated class via sys.modules;
    # importlib's spec_from_file_location doesn't auto-register, so we do it
    # here before exec_module runs the class body.
    sys.modules["bew_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


W = _load_module()

# pywinrm (the `winrm` module) is an OPTIONAL runtime dependency. The tests
# below that exercise the WinRM transport use `mock.patch("winrm.Session", ...)`,
# which forces an import of `winrm` to resolve the patch target — so on an
# offline / stdlib-only box they must SKIP, not ERROR. The parse/layout/gate
# tests need no transport and always run.
try:
    import winrm  # noqa: F401  (presence probe only)
    HAS_WINRM = True
except ImportError:
    HAS_WINRM = False


# --------------------------------------------------------------------- parse_spec
class TestParseSpec(unittest.TestCase):
    def test_bare_hostname_uses_default_user(self):
        t = W.parse_spec("host.example", "alice", 5985)
        self.assertEqual((t.user, t.host, t.port), ("alice", "host.example", 5985))

    def test_user_at_host(self):
        t = W.parse_spec("bob@host.example", "alice", 5985)
        self.assertEqual((t.user, t.host, t.port), ("bob", "host.example", 5985))

    def test_user_at_host_port(self):
        t = W.parse_spec("svc@srv1:5986", "alice", 5985)
        self.assertEqual((t.user, t.host, t.port), ("svc", "srv1", 5986))

    def test_upn_user_does_not_change_target_host(self):
        t = W.parse_spec("administrator@essos.local@192.0.2.23", "alice", 5985)
        self.assertEqual((t.user, t.host, t.port),
                         ("administrator@essos.local", "192.0.2.23", 5985))

    def test_ipv6_bracketed_no_port(self):
        t = W.parse_spec("[2001:db8::1]", "alice", 5985)
        self.assertEqual((t.user, t.host, t.port), ("alice", "2001:db8::1", 5985))

    def test_ipv6_bracketed_with_port(self):
        t = W.parse_spec("bob@[2001:db8::1]:5986", "alice", 5985)
        self.assertEqual((t.user, t.host, t.port), ("bob", "2001:db8::1", 5986))

    def test_comment_returns_none(self):
        self.assertIsNone(W.parse_spec("# this is a comment", "alice", 5985))

    def test_blank_returns_none(self):
        self.assertIsNone(W.parse_spec("   ", "alice", 5985))

    def test_trailing_comment_stripped(self):
        t = W.parse_spec("host.example  # production DC", "alice", 5985)
        self.assertEqual(t.host, "host.example")


# --------------------------------------------------------------------- WinRM endpoint URL
@unittest.skipUnless(HAS_WINRM, "pywinrm not installed — WinRM transport tests skipped")
class TestWinRMEndpoint(unittest.TestCase):
    """The endpoint URL must bracket IPv6 hosts — urllib's parser otherwise
    treats the trailing :N of the address as a port number."""

    def _capture_endpoint(self, target: W.Target, *, tls: bool):
        """Patch winrm.Session at the module level and inspect the endpoint
        the orchestrator constructs."""
        captured = {}
        class FakeSession:
            def __init__(self, endpoint, **kwargs):
                captured["endpoint"] = endpoint
                captured["kwargs"] = kwargs
                self.protocol = _StubProtocol(stdout=b"PROBE_OK")
        with mock.patch.object(W, "HAS_PYWINRM", True), \
             mock.patch("winrm.Session", FakeSession):
            W._winrm_run(target, "probe", password="pw", auth="ntlm",
                         tls=tls, timeout=10)
        return captured["endpoint"]

    def test_ipv4_endpoint(self):
        t = W.Target("u", "10.0.0.5", 5985, "u@10.0.0.5")
        self.assertEqual(self._capture_endpoint(t, tls=False),
                         "http://10.0.0.5:5985/wsman")

    def test_ipv6_endpoint_bracketed(self):
        t = W.Target("u", "2001:db8::5", 5985, "u@[2001:db8::5]")
        self.assertEqual(self._capture_endpoint(t, tls=False),
                         "http://[2001:db8::5]:5985/wsman")

    def test_tls_endpoint(self):
        t = W.Target("u", "win1.corp", 5986, "u@win1.corp:5986")
        self.assertEqual(self._capture_endpoint(t, tls=True),
                         "https://win1.corp:5986/wsman")


class _StubProtocol:
    """Minimal pywinrm Protocol double used by the hermetic transport tests."""

    def __init__(self, *, stdout=b"", stderr=b"", rc=0):
        self.stdout = stdout
        self.stderr = stderr
        self.rc = rc
        self.calls = []

    def open_shell(self, **kwargs):
        self.calls.append(("open_shell", kwargs))
        return "shell-1"

    def run_command(self, shell_id, command, arguments=(), **kwargs):
        self.calls.append(("run_command", shell_id, command, tuple(arguments), kwargs))
        return "command-1"

    def get_command_output(self, shell_id, command_id):
        self.calls.append(("output", shell_id, command_id))
        return self.stdout, self.stderr, self.rc

    def cleanup_command(self, shell_id, command_id):
        self.calls.append(("cleanup", shell_id, command_id))

    def close_shell(self, shell_id):
        self.calls.append(("close", shell_id))


class TestWinRMTransport(unittest.TestCase):
    def test_ntlm_bare_user_is_qualified_by_explicit_domain(self):
        captured = {}

        class FakeSession:
            def __init__(self, endpoint, **kwargs):
                captured["endpoint"] = endpoint
                captured["auth"] = kwargs["auth"]
                self.protocol = _StubProtocol(stdout=b"ok")

        target = W.Target("administrator", "192.0.2.23", 5985,
                          "administrator@192.0.2.23")
        args = mock.Mock(password="pw", auth="ntlm", tls=False, connect_timeout=10,
                         domain="essos.local", auth_scope="domain", local_auth=False)
        with mock.patch.object(W, "HAS_PYWINRM", True), \
             mock.patch.object(W, "winrm", mock.Mock(Session=FakeSession), create=True):
            result = W.WinRMTransport().run(target, "Write-Output ok", args)

        self.assertEqual(result.rc, 0)
        self.assertEqual(captured["auth"], ("administrator@essos.local", "pw"))

    def test_ntlm_preserves_explicit_qualified_principals(self):
        self.assertEqual(
            W._winrm_principal("administrator", domain="essos.local"),
            "administrator@essos.local",
        )
        self.assertEqual(
            W._winrm_principal("administrator@essos.local", domain="other.local",
                               auth_scope="domain"),
            "administrator@essos.local",
        )
        self.assertEqual(
            W._winrm_principal(r"ESSOS\administrator", domain="other.local",
                               auth_scope="domain"),
            r"ESSOS\administrator",
        )

    def test_ntlm_explicit_local_scope_keeps_bare_user(self):
        self.assertEqual(
            W._winrm_principal("administrator", domain="essos.local",
                               auth_scope="local"),
            "administrator",
        )

    def test_full_posture_requires_staging(self):
        payload = W.build_posture_payload(
            W.DEFAULT_SCRIPT.read_text(encoding="utf-8"),
            W.POSTURE_SCRIPT.read_text(encoding="utf-8"),
            ad=True,
        )
        session = mock.Mock(side_effect=AssertionError("fail-closed path opened a session"))
        target = W.Target("u", "10.0.0.5", 5985, "u@10.0.0.5")
        with mock.patch.object(W, "HAS_PYWINRM", True), \
             mock.patch.object(W, "winrm", mock.Mock(Session=session), create=True):
            rc, stdout, stderr = W._winrm_run(
                target, payload, password="pw", auth="ntlm", tls=False,
                timeout=10, stage=False)

        self.assertEqual(rc, 126)
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, W.WINRM_STAGE_REQUIRED_MESSAGE)
        session.assert_not_called()

    def test_staged_payload_uses_bounded_base64_appends_and_file(self):
        payload = ("Write-Output 'payload'\n" * 6000) + "Write-Output 'π'\n"
        self.assertTrue(W._winrm_requires_stage(payload))
        protocol = _StubProtocol(stdout=b"batch-1\nbatch-2\n", stderr=b"warning\n")

        class FakeSession:
            def __init__(self, endpoint, **kwargs):
                self.protocol = protocol

            def run_ps(self, _script):
                raise AssertionError("large payload must not use Session.run_ps")

        target = W.Target("u", "10.0.0.5", 5985, "u@10.0.0.5")
        with mock.patch.object(W, "HAS_PYWINRM", True), \
             mock.patch.object(W, "winrm", mock.Mock(Session=FakeSession), create=True):
            rc, stdout, stderr = W._winrm_run(
                target, payload, password="pw", auth="ntlm", tls=False,
                timeout=10, stage=True)

        self.assertEqual((rc, stdout, stderr),
                         (0, "batch-1\nbatch-2\n", "warning\n"))
        self.assertEqual(protocol.calls[0], ("open_shell", {"codepage": 65001}))
        runs = [call for call in protocol.calls if call[0] == "run_command"]
        self.assertTrue(runs)
        self.assertTrue(all(
            W._winrm_command_chars(run[2], run[3]) <= W.WINRM_COMMAND_BUDGET
            for run in runs
        ))
        create = next(run for run in runs if "CreateNew" in " ".join(run[3]))
        self.assertIn("Join-Path $env:TEMP", " ".join(create[3]))
        appends = [run for run in runs if "FromBase64String" in " ".join(run[3])]
        self.assertGreater(len(appends), 1)
        pieces = []
        for run in appends:
            match = re.search(r"FromBase64String\('([^']+)'\)", " ".join(run[3]))
            self.assertIsNotNone(match)
            pieces.append(match.group(1))
        self.assertTrue(all(len(piece) <= W.WINRM_STAGE_B64_SLICE_CHARS
                            for piece in pieces))
        self.assertEqual(b"".join(base64.b64decode(piece) for piece in pieces),
                         payload.encode("utf-8"))
        execute = next(run for run in runs if "-File" in run[3])
        file_arg = execute[3][execute[3].index("-File") + 1]
        self.assertRegex(file_arg,
                         r'^"%TEMP%\\aranum-[0-9a-f]{16}\.ps1"$')
        filename = file_arg.removeprefix('"%TEMP%\\').removesuffix('"')
        self.assertIn(filename, " ".join(create[3]))
        self.assertTrue(all(filename in " ".join(run[3]) for run in appends))
        delete = next(run for run in runs if "Remove-Item" in " ".join(run[3]))
        self.assertIn(filename, " ".join(delete[3]))
        self.assertIn("Test-Path", " ".join(delete[3]))
        self.assertLess(runs.index(execute), runs.index(delete))
        self.assertLess(protocol.calls.index(("cleanup", "shell-1", "command-1")),
                        protocol.calls.index(("close", "shell-1")))

    def test_temp_name_is_randomized(self):
        names = {W._winrm_temp_filename() for _ in range(8)}
        self.assertEqual(len(names), 8)
        for name in names:
            self.assertRegex(name, r"^aranum-[0-9a-f]{16}\.ps1$")

    def test_delete_is_issued_when_execution_output_raises(self):
        payload = "Write-Output 'large'\n" * 1000

        class FailingExecutionProtocol(_StubProtocol):
            def __init__(self):
                super().__init__()
                self.commands = {}

            def run_command(self, shell_id, command, arguments=(), **kwargs):
                command_id = f"command-{len(self.commands) + 1}"
                self.commands[command_id] = (command, tuple(arguments))
                self.calls.append(("run_command", shell_id, command,
                                   tuple(arguments), kwargs))
                return command_id

            def get_command_output(self, shell_id, command_id):
                self.calls.append(("output", shell_id, command_id))
                _command, arguments = self.commands[command_id]
                if "-File" in arguments:
                    raise RuntimeError("synthetic output failure")
                return b"", b"", 0

        protocol = FailingExecutionProtocol()

        class FakeSession:
            def __init__(self, endpoint, **kwargs):
                self.protocol = protocol

        target = W.Target("u", "10.0.0.5", 5985, "u@10.0.0.5")
        with mock.patch.object(W, "HAS_PYWINRM", True), \
             mock.patch.object(W, "winrm", mock.Mock(Session=FakeSession), create=True):
            rc, _stdout, stderr = W._winrm_run(
                target, payload, password="pw", auth="ntlm", tls=False,
                timeout=10, stage=True)

        self.assertEqual(rc, 255)
        self.assertIn("synthetic output failure", stderr)
        runs = [call for call in protocol.calls if call[0] == "run_command"]
        self.assertTrue(any("Remove-Item" in " ".join(run[3]) for run in runs))

    @unittest.skipUnless(HAS_WINRM, "pywinrm not installed — timeout retry test skipped")
    def test_operation_timeouts_repoll_until_command_output_completes(self):
        timeout_count = 3
        protocol = _StubProtocol(stdout=b"first\nsecond\n", stderr=b"warning\n", rc=0)
        captured = {}

        def timeout_then_output(shell_id, command_id):
            protocol.calls.append(("output", shell_id, command_id))
            output_calls = sum(call[0] == "output" for call in protocol.calls)
            if output_calls <= timeout_count:
                raise winrm.exceptions.WinRMOperationTimeoutError("keepalive")
            return protocol.stdout, protocol.stderr, protocol.rc

        protocol.get_command_output = timeout_then_output

        class FakeSession:
            def __init__(self, endpoint, **kwargs):
                captured.update(kwargs)
                self.protocol = protocol

        target = W.Target("u", "10.0.0.5", 5985, "u@10.0.0.5")
        with mock.patch.object(W, "HAS_PYWINRM", True), \
             mock.patch.object(W.winrm, "Session", FakeSession):
            rc, stdout, stderr = W._winrm_run(
                target, "Write-Output ok", password="pw", auth="ntlm",
                tls=False, timeout=10)

        self.assertEqual((rc, stdout, stderr),
                         (0, "first\nsecond\n", "warning\n"))
        self.assertEqual(sum(call[0] == "output" for call in protocol.calls),
                         timeout_count + 1)
        self.assertEqual(captured["operation_timeout_sec"],
                         W.WINRM_OPERATION_TIMEOUT_SEC)
        self.assertGreater(captured["read_timeout_sec"],
                           captured["operation_timeout_sec"])

    def test_connect_error_remains_unreachable(self):
        class FakeSession:
            def __init__(self, endpoint, **kwargs):
                raise ConnectionError("Connection refused")

        target = W.Target("u", "10.0.0.5", 5985, "u@10.0.0.5")
        args = mock.Mock(password="pw", auth="ntlm", tls=False, connect_timeout=10,
                         domain="", auth_scope=None, local_auth=False)
        with mock.patch.object(W, "HAS_PYWINRM", True), \
             mock.patch.object(W, "winrm", mock.Mock(Session=FakeSession), create=True):
            result = W.WinRMTransport().run(target, "Write-Output ok", args)

        self.assertEqual(result.status, "UNREACHABLE")

    def test_auth_error_remains_auth_fail(self):
        class InvalidCredentialsError(Exception):
            pass

        class FakeSession:
            def __init__(self, endpoint, **kwargs):
                raise InvalidCredentialsError("credentials rejected")

        target = W.Target("u", "10.0.0.5", 5985, "u@10.0.0.5")
        args = mock.Mock(password="bad", auth="ntlm", tls=False, connect_timeout=10,
                         domain="", auth_scope=None, local_auth=False)
        with mock.patch.object(W, "HAS_PYWINRM", True), \
             mock.patch.object(W, "winrm", mock.Mock(Session=FakeSession), create=True):
            result = W.WinRMTransport().run(target, "Write-Output ok", args)

        self.assertEqual(result.status, "AUTH_FAIL")


# --------------------------------------------------------------------- end-to-end via mocked pywinrm
class TestEndToEndMocked(unittest.TestCase):
    """Drive the script via subprocess but patch pywinrm's Session
    upstream via a sitecustomize-equivalent monkeypatch isn't easy
    across subprocess boundaries. Instead we drive the in-process
    main() with sys.argv munging and a mock.patch on winrm.Session."""

    def test_dry_run_produces_per_host_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            tgts = Path(td) / "targets.txt"
            tgts.write_text("host-1.example\nbob@host-2.example:5986\n[2001:db8::1]\n")
            out  = Path(td) / "out"
            with mock.patch.object(sys, "argv",
                ["bulk-enum-windows.py", "--targets", str(tgts),
                 "-u", "alice", "-o", str(out), "--dry-run"]):
                rc = W.main()
            self.assertEqual(rc, 0)
            for host in ("host-1.example", "host-2.example", "2001:db8::1"):
                self.assertTrue((out / host).is_dir(), f"missing {host}")
            self.assertTrue((out / "run.log").is_file())
            self.assertTrue((out / "hosts.txt").is_file())

    def test_throttle_default_parallel_1(self):
        with tempfile.TemporaryDirectory() as td:
            tgts = Path(td) / "t.txt"
            tgts.write_text("a.example\nb.example\n")
            out  = Path(td) / "out"
            with mock.patch.object(sys, "argv",
                ["bulk-enum-windows.py", "--targets", str(tgts), "-u", "x",
                 "-o", str(out), "--dry-run", "--throttle"]):
                rc = W.main()
            self.assertEqual(rc, 0)

    def test_basic_over_http_refused(self):
        with tempfile.TemporaryDirectory() as td:
            tgts = Path(td) / "t.txt"; tgts.write_text("a.example\n")
            out  = Path(td) / "out"
            with mock.patch.object(sys, "argv",
                ["bulk-enum-windows.py", "--targets", str(tgts), "-u", "x",
                 "--auth", "basic", "-o", str(out), "--dry-run"]):
                rc = W.main()
            self.assertEqual(rc, 2, "basic over HTTP must be refused")

    def test_use_smb_admin_without_pass_refused(self):
        with tempfile.TemporaryDirectory() as td:
            tgts = Path(td) / "t.txt"; tgts.write_text("a.example\n")
            out  = Path(td) / "out"
            with mock.patch.object(sys, "argv",
                ["bulk-enum-windows.py", "--targets", str(tgts), "-u", "x",
                 "--use-smb-admin", "-o", str(out), "--dry-run"]):
                rc = W.main()
            self.assertEqual(rc, 2)

    def test_smb_admin_no_impacket_returns_127(self):
        tgt = W.Target(user="jay", host="1.2.3.4", port=5985, raw_spec="jay@1.2.3.4")
        with mock.patch.object(W.shutil, "which", return_value=None):
            rc, _out, err = W._smb_admin_run(tgt, "small", password="p", timeout=10)
        self.assertEqual(rc, 127)
        self.assertIn("impacket-wmiexec", err)

    def test_smb_admin_oversized_script_refused_126(self):
        # With impacket present, an oversized script hits the WMI cmdline-size guard.
        tgt = W.Target(user="CORP\\jay", host="1.2.3.4", port=5985, raw_spec="raw")
        with mock.patch.object(W.shutil, "which", return_value="/usr/bin/impacket-wmiexec"):
            rc, _out, err = W._smb_admin_run(tgt, "X" * 20000, password="p", timeout=10)
        self.assertEqual(rc, 126)
        self.assertIn("too large", err)

    def test_smb_admin_small_script_invokes_wmiexec(self):
        # A small script fits inline; verify wmiexec is invoked with a powershell
        # -EncodedCommand and the DOMAIN/user:pass@host principal (no live host).
        tgt = W.Target(user="CORP\\jay", host="1.2.3.4", port=5985, raw_spec="raw")
        fake = mock.Mock(returncode=0, stdout="OK", stderr="")
        with mock.patch.object(W.shutil, "which", return_value="/usr/bin/impacket-wmiexec"), \
             mock.patch.object(W.subprocess, "run", return_value=fake) as run:
            rc, out, _err = W._smb_admin_run(tgt, "Write-Output hi", password="pw", timeout=10)
        self.assertEqual(rc, 0)
        self.assertEqual(out, "OK")
        argv = run.call_args.args[0]
        self.assertEqual(argv[1], "CORP/jay:pw@1.2.3.4")
        self.assertIn("-EncodedCommand", argv[2])

    def test_parallel_cap_refused(self):
        with tempfile.TemporaryDirectory() as td:
            tgts = Path(td) / "t.txt"; tgts.write_text("a.example\n")
            out  = Path(td) / "out"
            with mock.patch.object(sys, "argv",
                ["bulk-enum-windows.py", "--targets", str(tgts), "-u", "x",
                 "-P", "32", "-o", str(out), "--dry-run"]):
                rc = W.main()
            self.assertEqual(rc, 2)

    @unittest.skipUnless(HAS_WINRM, "pywinrm not installed — WinRM transport test skipped")
    def test_mocked_winrm_writes_per_host_output(self):
        """Patch winrm.Session to return canned stdout per host, drive
        the orchestrator non-dry-run, and verify winenum.txt + _meta.json
        get the expected contents."""
        canned_stdout = "FAKE_INVOKE_PRIVESC_OUTPUT\n[+] AlwaysInstallElevated ENABLED\n"
        class FakeSession:
            def __init__(self, endpoint, **kwargs):
                self.protocol = _StubProtocol(stdout=canned_stdout.encode())
        with tempfile.TemporaryDirectory() as td:
            tgts = Path(td) / "t.txt"
            tgts.write_text("a.example\n")
            out  = Path(td) / "out"
            with mock.patch.object(W, "HAS_PYWINRM", True), \
                 mock.patch("winrm.Session", FakeSession), \
                 mock.patch.object(sys, "argv",
                    ["bulk-enum-windows.py", "--targets", str(tgts),
                     "-u", "alice", "-p", "pw", "--winrm-stage",
                     "-o", str(out)]):
                rc = W.main()
            self.assertEqual(rc, 0)
            self.assertEqual((out / "a.example" / "winenum.txt").read_text(), canned_stdout)
            meta = json.loads((out / "a.example" / "_meta.json").read_text())
            self.assertEqual(meta["rc"], 0)
            self.assertEqual(meta["transport"], "winrm")
            self.assertTrue(meta["transient_target_file_used"])
            self.assertIn("transient target temp file", meta["transport_note"])
            self.assertTrue((out / "a.example" / ".done").is_file())


if __name__ == "__main__":
    unittest.main()
