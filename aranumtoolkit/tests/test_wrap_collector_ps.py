#!/usr/bin/env python3
"""test_wrap_collector_ps.py - pytest / unittest entry point for standalones/Invoke-WrappedCollector.ps1.

The behavioural suite is the PowerShell TAP harness `test_invoke_wrapped_collector.ps1` (48 cases). This
module runs it once under pwsh, parses the TAP stream and exposes one unittest test per case id so a failure
names the case and the harness's stderr detail.

Skips are always explicit and carry a reason:
  * no PowerShell host on PATH  -> every case is skipped with reason `pwsh-missing` (never a silent pass)
  * a case the harness itself reports `# SKIP <reason>` (the five Windows-only Win32 launch cases off
    Windows) is skipped here with that reason

Contract under test: ADR-008 ADDENDUM-02 s3.1/s3.2/s3.3/s3.9 and ADDENDUM-03 s3.1/s3.3/s3.5.

Run with: python3 -m pytest aranumtoolkit/tests/test_wrap_collector_ps.py
     or:  python3 -m unittest aranumtoolkit.tests.test_wrap_collector_ps
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
HARNESS = HERE / "test_invoke_wrapped_collector.ps1"
WRAPPER = REPO / "standalones" / "Invoke-WrappedCollector.ps1"

CASE_IDS: List[str] = [
    # pure logic and static source guards
    "p_slug_table_matches_windows_scripts",
    "p_slug_canonical_and_override",
    "p_slug_refuses_bad_charset",
    "p_host_kind_productions",
    "p_host_slug_table",
    "p_host_slug_python_parity",
    "p_winarg_roundtrip",
    "p_status_classification",
    "p_begin_result_grammar",
    "p_env_scrub_pure",
    "p_env_block_layout",
    "p_win32_struct_and_api",
    "p_static_launch_order_and_flags",
    "p_static_no_temp_no_addtype",
    "p_static_opsec_guards",
    "p_test_collectors_parse",
    # end to end through the wrapper
    "t_begin_record",
    "t_status_completed_rc0",
    "t_status_skipped_77",
    "t_status_error_rc",
    "t_throw_is_rc1",
    "t_exit_124_is_error_not_timeout",
    "t_rc_dash_on_timeout",
    "t_rc_dash_on_launch_failure",
    "t_byte_counts_exact",
    "t_utf8_no_bom",
    "t_params_shim_spaced_path",
    "t_sidecar_control_records_only",
    "t_sidecar_lf_no_bom",
    "t_boundary_line_before_child",
    "t_boundary_after_partial_line",
    "t_two_runs_one_sidecar",
    "t_single_filestream_sidecar",
    "t_env_scrub_removes_control_plane",
    "t_env_scrub_preserves_gate_vars",
    "t_host_env_fallback_and_param_wins",
    "t_host_slug_directory",
    "t_timeout_kills_tree",
    "t_scratch_confined_and_cleaned",
    "t_script_exit_codes",
    "t_script_exit_5_record_failed",
    "t_script_exit_4_forward_failed",
    "t_win32_backend_refused_off_windows",
    # Windows-only (CreateProcessW / Job Object path)
    "t_child_suspended_before_resume",
    "t_create_breakaway_from_job",
    "t_exit_code_unsigned",
    "t_job_orphan_reaped_on_normal_exit",
    "t_job_disabled_falls_back_to_tree_kill",
]

_TAP_RE = re.compile(r"^(not ok|ok) (\d+) - (\S+)(?: # SKIP (.*))?$")

# id -> (ok, skip_reason); filled once by setUpModule.
_RESULTS: Dict[str, Tuple[bool, Optional[str]]] = {}
_STDERR: str = ""
_RC: int = -1
_NO_HOST: Optional[str] = None  # set to a reason when no PowerShell host exists


def _find_host() -> Optional[str]:
    """pwsh (PowerShell 7+) preferred; on Windows fall back to Windows PowerShell 5.1."""
    return shutil.which("pwsh") or (shutil.which("powershell") if os.name == "nt" else None)


def _case_detail(case_id: str) -> str:
    """The harness stderr section for one case (its `=== case <id>:` block)."""
    marker = "=== case %s:" % case_id
    start = _STDERR.find(marker)
    if start < 0:
        return "(no stderr section for %s)" % case_id
    nxt = _STDERR.find("\n=== case ", start + 1)
    return _STDERR[start: nxt if nxt > 0 else len(_STDERR)]


def setUpModule() -> None:  # noqa: N802 (unittest hook name)
    global _STDERR, _RC, _NO_HOST
    host = _find_host()
    if host is None:
        _NO_HOST = "pwsh-missing"
        return
    if not WRAPPER.is_file():
        raise AssertionError("wrapper missing: %s" % WRAPPER)
    cmd = [host, "-NoProfile", "-NonInteractive"]
    if os.name == "nt":
        cmd += ["-ExecutionPolicy", "Bypass"]
    with tempfile.TemporaryDirectory(prefix="aranum-wrapps-") as work:
        cmd += ["-File", str(HARNESS), "-Wrapper", str(WRAPPER), "-Work", work]
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            timeout=1500,
            check=False,
        )
    _RC = proc.returncode
    _STDERR = proc.stderr.decode("utf-8", "replace")
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        m = _TAP_RE.match(line.rstrip("\r"))
        if m:
            status, _num, cid, skip = m.groups()
            _RESULTS[cid] = (status == "ok", skip)


class WrapCollectorPsHarness(unittest.TestCase):
    """One generated test per harness case id."""

    def test_harness_ran_every_case(self) -> None:
        if _NO_HOST:
            self.skipTest(_NO_HOST)
        missing = [c for c in CASE_IDS if c not in _RESULTS]
        self.assertEqual(missing, [], "cases absent from the TAP stream: %s\n%s" % (missing, _STDERR[-2000:]))
        unexpected = sorted(set(_RESULTS) - set(CASE_IDS))
        self.assertEqual(unexpected, [], "TAP cases not declared in CASE_IDS: %s" % unexpected)

    def test_case_count_is_48(self) -> None:
        self.assertEqual(len(CASE_IDS), 48)
        self.assertEqual(len(set(CASE_IDS)), 48)

    def test_only_platform_cases_skip_on_this_host(self) -> None:
        """A skip is legitimate only for the other platform's cases (or a missing python for the parity case)."""
        if _NO_HOST:
            self.skipTest(_NO_HOST)
        allowed = ("needs-posix", "python-missing") if os.name == "nt" else ("needs-windows", "python-missing")
        unexpected = sorted(c for c, (_ok, skip) in _RESULTS.items()
                            if skip is not None and not skip.startswith(allowed))
        self.assertEqual(unexpected, [], "cases skipped without a platform reason: %s" % unexpected)


def _make_case(case_id: str):
    def test(self: unittest.TestCase) -> None:
        if _NO_HOST:
            self.skipTest(_NO_HOST)
        self.assertIn(case_id, _RESULTS, "harness produced no TAP line for %s" % case_id)
        ok, skip = _RESULTS[case_id]
        if skip is not None:
            self.skipTest(skip)
        self.assertTrue(ok, "harness case failed:\n%s" % _case_detail(case_id))

    test.__name__ = "test_%s" % case_id
    test.__doc__ = "Invoke-WrappedCollector.ps1 harness case %s" % case_id
    return test


for _cid in CASE_IDS:
    setattr(WrapCollectorPsHarness, "test_%s" % _cid, _make_case(_cid))


if __name__ == "__main__":
    sys.exit(unittest.main())
