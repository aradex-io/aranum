#!/usr/bin/env python3
"""test_wrap_collector.py - pytest / unittest entry point for standalones/wrap-collector.sh.

The behavioural suite is the bash harness `test_wrap_collector.sh` (34 cases, TAP). This module runs it
once, parses the TAP stream, and exposes one unittest test per case id so a failure names the case and
the harness's stderr detail. A case the harness reports `# SKIP <reason>` is skipped here with that
reason (for example no systemd --user scope for the cgroup-OOM case).

Contract under test: ADR-008 ADDENDUM-02 s3.1/s3.3 and ADDENDUM-03 s3.1/s3.3/s3.5.

Run with: python3 -m pytest aranumtoolkit/tests/test_wrap_collector.py
     or:  python3 -m unittest aranumtoolkit.tests.test_wrap_collector
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
HARNESS = HERE / "test_wrap_collector.sh"
WRAPPER = REPO / "standalones" / "wrap-collector.sh"

# The 34 case ids (t21 is withdrawn: ARANUM_RESULT_FD no longer exists, ADDENDUM-03 s3.1).
CASE_IDS: List[str] = [
    "t01_completed_rc0",
    "t02_error_rc1",
    "t03_skipped_rc77",
    "t04_error_rc124_own_choice",
    "t05_error_external_sigkill",
    "t06_error_external_sigsegv",
    "t07_timeout_watchdog",
    "t08_process_tree_killed",
    "t09_binary_nul_exact_bytes",
    "t10_stream_enospc_midrun",
    "t11_inode_exhaustion_every_point",
    "t12_stream_unwritable_collector_not_run",
    "t13_oom_cgroup_suspected",
    "t14_sigkill_escalation_ignoring_tree",
    "t15_collector_missing_error_rc_dash",
    "t16_run_dir_unset_exit2",
    "t17_wrapper_sigterm_cleans_up",
    "t18_no_trailing_newline_bol_fix",
    "t19_straggler_killed_no_hang",
    "t20_escapee_pipe_holder_swept",
    "t22_deadline_authoritative_late_exit",
    "t23_no_setsid_fallback",
    "t24_nul_last_byte_bol_fix",
    "t25_volume_exact_counts",
    "t26_race_deadline_sweep",
    "t27_slow_sink_backpressure",
    "t28_wrapper_sigkill_orphan_watchdog",
    "t29_begin_record_emitted",
    "t30_rc_dash_on_timeout",
    "t31_rc_dash_on_exec_failure",
    "t32_env_scrub_preserves_gate_vars",
    "t33_env_scrub_removes_control_plane_vars",
    "t34_host_arg_binds_begin_record",
    "t35_home_validation_fallback",
]

_TAP_RE = re.compile(r"^(not ok|ok) (\d+) - (\S+)(?: # SKIP (.*))?$")

# id -> (ok, skip_reason); filled once by setUpModule.
_RESULTS: Dict[str, Tuple[bool, Optional[str]]] = {}
_STDERR: str = ""
_RC: int = -1


def _case_detail(case_id: str) -> str:
    """The harness stderr section for one case (its `=== case <id>` block)."""
    marker = "=== case %s:" % case_id
    start = _STDERR.find(marker)
    if start < 0:
        return "(no stderr section for %s)" % case_id
    nxt = _STDERR.find("\n=== case ", start + 1)
    return _STDERR[start: nxt if nxt > 0 else len(_STDERR)]


def setUpModule() -> None:  # noqa: N802 (unittest hook name)
    global _STDERR, _RC
    if shutil.which("bash") is None:
        raise unittest.SkipTest("bash not available")
    if not WRAPPER.is_file():
        raise AssertionError("wrapper missing: %s" % WRAPPER)
    env = dict(os.environ)
    env["WRAP"] = str(WRAPPER)
    env.pop("ROOT", None)  # let the harness mint (and clean up) its own scratch root
    proc = subprocess.run(
        ["bash", str(HARNESS)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        env=env,
        timeout=900,
        check=False,
    )
    _RC = proc.returncode
    _STDERR = proc.stderr.decode("utf-8", "replace")
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        m = _TAP_RE.match(line)
        if m:
            status, _num, cid, skip = m.groups()
            _RESULTS[cid] = (status == "ok", skip)


class WrapCollectorHarness(unittest.TestCase):
    """One generated test per harness case id."""

    def test_harness_ran_every_case(self) -> None:
        missing = [c for c in CASE_IDS if c not in _RESULTS]
        self.assertEqual(missing, [], "cases absent from the TAP stream: %s" % missing)
        unexpected = sorted(set(_RESULTS) - set(CASE_IDS))
        self.assertEqual(unexpected, [], "TAP cases not declared in CASE_IDS: %s" % unexpected)

    def test_case_count_is_34(self) -> None:
        self.assertEqual(len(CASE_IDS), 34)
        self.assertEqual(len(set(CASE_IDS)), 34)


def _make_case(case_id: str):
    def test(self: unittest.TestCase) -> None:
        self.assertIn(case_id, _RESULTS, "harness produced no TAP line for %s" % case_id)
        ok, skip = _RESULTS[case_id]
        if skip is not None:
            self.skipTest(skip)
        self.assertTrue(ok, "harness case failed:\n%s" % _case_detail(case_id))

    test.__name__ = "test_%s" % case_id
    test.__doc__ = "wrap-collector.sh harness case %s" % case_id
    return test


for _cid in CASE_IDS:
    setattr(WrapCollectorHarness, "test_%s" % _cid, _make_case(_cid))


if __name__ == "__main__":
    sys.exit(unittest.main())
