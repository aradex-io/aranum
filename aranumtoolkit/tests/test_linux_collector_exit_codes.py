#!/usr/bin/env python3
"""test_linux_collector_exit_codes.py - the exit code each Linux collector reports (ADR-008 section 2.5).

The wrapper turns a collector's exit code into the RESULT status: 0 -> completed, 77 -> skipped_not_applicable,
anything else -> error. A collector that exits 0 on a path where it collected nothing, or non-zero on a clean
run, therefore lies in the evidence stream. These tests drive each collector down the path in question and pin
the code it exits with, and for every N/A path also pin the neighbouring path that must stay a real result.

C6a (ADDENDUM-02 section 3.9-5): eight collectors exit 77 when the check does not apply to the host.

Hermetic by construction: each run gets a private PATH made of symlinks to the few real tools the script needs
plus stubs (a `uname` that names a kernel, a `pkexec` that is or is not setuid), so "tool missing" is real and
the result does not depend on what this machine happens to have installed. Collectors that probe fixed
absolute paths are run from a copy with those literals redirected into a fixture directory; the redirected
literals are asserted to exist so a script edit cannot silently turn a test vacuous.

Run with: python3 -m pytest aranumtoolkit/tests/test_linux_collector_exit_codes.py
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
LINUX = REPO / "standalones" / "linux"
BASH = shutil.which("bash")

NA = 77

SKIP_REASON = "needs-posix bash" if (os.name != "posix" or not BASH) else ""


class Box:
    """A scratch directory with a private PATH directory (`bin`) and a fixture root (`fix`)."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aranum-exitcodes-")
        self.root = Path(self._tmp.name)
        self.bin = self.root / "bin"
        self.fix = self.root / "fix"
        self.bin.mkdir()
        self.fix.mkdir()
        (self.root / "home").mkdir()

    def close(self) -> None:
        self._tmp.cleanup()

    def tools(self, names: Iterable[str]) -> None:
        """Expose real tools on the private PATH; a tool the host lacks skips the test with the reason."""
        for name in names:
            src = shutil.which(name)
            if src is None:
                raise unittest.SkipTest("needs-tool %s" % name)
            if not (self.bin / name).exists():
                os.symlink(src, self.bin / name)

    def stub(self, name: str, body: str, mode: int = 0o755) -> Path:
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
        path.chmod(mode)
        return path

    def run(self, script: str, *, rewrites: Sequence[Tuple[str, str]] = (), env: Optional[Mapping[str, str]] = None,
            path: Optional[str] = None, args: Sequence[str] = ()) -> subprocess.CompletedProcess:
        src = LINUX / script
        target = src
        if rewrites:
            text = src.read_text(encoding="utf-8")
            for old, new in rewrites:
                if old not in text:
                    raise AssertionError("%s no longer contains %r; the redirect would be vacuous" % (script, old))
                text = text.replace(old, new)
            target = self.root / "collector.sh"
            target.write_text(text, encoding="utf-8")
        child_env: Dict[str, str] = {
            "PATH": path if path is not None else str(self.bin),
            "HOME": str(self.root / "home"),
            "LC_ALL": "C",
        }
        child_env.update(env or {})
        assert BASH is not None
        return subprocess.run([BASH, str(target), *args], env=child_env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)


def out(cp: subprocess.CompletedProcess) -> str:
    return cp.stdout.decode("utf-8", "replace")


@unittest.skipIf(bool(SKIP_REASON), SKIP_REASON or "needs-posix bash")
class BoxCase(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box()
        self.addCleanup(self.box.close)

    def assertRc(self, cp: subprocess.CompletedProcess, rc: int, note: str = "") -> None:
        self.assertEqual(cp.returncode, rc, "%s\nstdout:\n%s\nstderr:\n%s" % (note, out(cp), cp.stderr.decode("utf-8", "replace")))

    def assertNotNA(self, cp: subprocess.CompletedProcess, note: str = "") -> None:
        self.assertNotEqual(cp.returncode, NA, "%s must not be N/A\nstdout:\n%s" % (note, out(cp)))


# --------------------------------------------------------------------------------------------------------------
# C6a: Linux N/A paths -> exit 77
# --------------------------------------------------------------------------------------------------------------
class AptSourceCheck(BoxCase):
    SCRIPT = "apt-source-check.sh"

    def test_not_debian_family_is_na(self) -> None:
        self.box.tools(["find", "grep", "head"])  # everything but apt-get
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, NA, "no apt-get and no ARANUM_APT_ROOT")
        self.assertIn("not a Debian/Ubuntu-family system", out(cp))

    def test_apt_get_present_is_not_na(self) -> None:
        self.box.tools(["find", "grep", "head"])
        self.box.stub("apt-get", "exit 0")
        cp = self.box.run(self.SCRIPT, env={"ARANUM_APT_ROOT": str(self.box.fix)})
        self.assertRc(cp, 0, "apt-get present")
        self.assertIn("No writable apt config", out(cp))

    def test_apt_root_override_without_apt_get_is_not_na(self) -> None:
        # ARANUM_APT_ROOT scans a mounted/imaged tree, so a missing apt-get there is not "not Debian".
        self.box.tools(["find", "grep", "head"])
        cp = self.box.run(self.SCRIPT, env={"ARANUM_APT_ROOT": str(self.box.fix)})
        self.assertRc(cp, 0, "ARANUM_APT_ROOT set")


class ContainerDetect(BoxCase):
    SCRIPT = "container-detect.sh"

    def _rewrites(self) -> List[Tuple[str, str]]:
        f = str(self.box.fix)
        return [("/.dockerenv", f + "/.dockerenv"),
                ("/run/.containerenv", f + "/run/.containerenv"),
                ("/proc/1/cgroup", f + "/proc/1/cgroup")]

    def test_not_in_a_container_is_na(self) -> None:
        cg = self.box.fix / "proc" / "1"
        cg.mkdir(parents=True)
        (cg / "cgroup").write_text("0::/init.scope\n", encoding="utf-8")
        cp = self.box.run(self.SCRIPT, rewrites=self._rewrites(), path=os.environ.get("PATH", ""))
        self.assertRc(cp, NA, "no marker files, plain cgroup")
        self.assertIn("Not in a container", out(cp))

    def test_dockerenv_marker_is_a_real_result(self) -> None:
        (self.box.fix / ".dockerenv").write_text("", encoding="utf-8")
        cp = self.box.run(self.SCRIPT, rewrites=self._rewrites(), path=os.environ.get("PATH", ""))
        self.assertNotNA(cp, "/.dockerenv present")
        self.assertIn("Inside container, runtime: docker", out(cp))

    def test_containerenv_marker_is_a_real_result(self) -> None:
        (self.box.fix / "run").mkdir()
        (self.box.fix / "run" / ".containerenv").write_text("", encoding="utf-8")
        cp = self.box.run(self.SCRIPT, rewrites=self._rewrites(), path=os.environ.get("PATH", ""))
        self.assertNotNA(cp, "/run/.containerenv present")
        self.assertIn("runtime: podman", out(cp))

    def test_cgroup_signature_is_a_real_result(self) -> None:
        cg = self.box.fix / "proc" / "1"
        cg.mkdir(parents=True)
        (cg / "cgroup").write_text("12:cpu:/kubepods/burstable/pod1\n", encoding="utf-8")
        cp = self.box.run(self.SCRIPT, rewrites=self._rewrites(), path=os.environ.get("PATH", ""))
        self.assertNotNA(cp, "kubepods cgroup")
        self.assertIn("Inside container, runtime: kubepods", out(cp))


class IoUringCheck(BoxCase):
    SCRIPT = "io-uring-check.sh"

    def _run(self, kernel: str) -> subprocess.CompletedProcess:
        self.box.tools(["cat", "grep", "tr"])
        self.box.stub("uname", "echo %s" % kernel)
        return self.box.run(self.SCRIPT)

    def test_kernel_before_5_1_is_na(self) -> None:
        for kernel in ("4.19.0-generic", "5.0.21", "3.10.0-1160.el7.x86_64"):
            with self.subTest(kernel=kernel):
                cp = self._run(kernel)
                self.assertRc(cp, NA, kernel)
                self.assertIn("not present on this kernel", out(cp))

    def test_kernel_5_1_and_later_is_a_real_result(self) -> None:
        for kernel in ("5.1.0", "5.15.0-91-generic", "6.8.0-149-generic"):
            with self.subTest(kernel=kernel):
                cp = self._run(kernel)
                self.assertRc(cp, 0, kernel)
                self.assertIn("io_uring compiled/available (by kernel version): yes", out(cp))


    def test_sysctl_gate_values_are_measured_results_not_na(self) -> None:
        # On a kernel that has io_uring, every value of the 6.6 gate sysctl is an answer about reachability
        # (open / CAP_SYS_ADMIN only / disabled). None of them is "this check does not apply".
        self.box.tools(["cat", "grep", "tr"])
        self.box.stub("uname", "echo 6.8.0")
        knob = self.box.fix / "io_uring_disabled"
        for value, needle in (("0", "HIGH: io_uring reachable"), ("1", "CAP_SYS_ADMIN"), ("2", "Disabled system-wide")):
            with self.subTest(io_uring_disabled=value):
                knob.write_text(value + "\n", encoding="utf-8")
                cp = self.box.run(self.SCRIPT, rewrites=[("/proc/sys/kernel/io_uring_disabled", str(knob))])
                self.assertRc(cp, 0, "io_uring_disabled=%s" % value)
                self.assertIn(needle, out(cp))


class NamespacesCheck(BoxCase):
    SCRIPT = "namespaces-check.sh"

    def test_missing_unshare_is_na(self) -> None:
        self.box.tools(["cat"])
        self.box.stub("uname", "echo 6.8.0")
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, NA, "no unshare")
        self.assertIn("'unshare' missing", out(cp))

    def test_userns_creation_works_is_a_real_result(self) -> None:
        self.box.tools(["cat"])
        self.box.stub("uname", "echo 6.8.0")
        self.box.stub("unshare", "exit 0")
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, 0, "unshare -rU succeeds")
        self.assertIn("unprivileged userns creation works", out(cp))

    def test_userns_creation_blocked_is_a_real_result_not_na(self) -> None:
        # A measured negative ("blocked for the current user") is the answer, not an inapplicable check.
        self.box.tools(["cat"])
        self.box.stub("uname", "echo 6.8.0")
        self.box.stub("unshare", "exit 1")
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, 0, "unshare -rU fails")
        self.assertIn("userns creation is blocked", out(cp))


class OverlayfsCheck(BoxCase):
    SCRIPT = "overlayfs-check.sh"

    def _run(self, kernel: str) -> subprocess.CompletedProcess:
        self.box.tools(["cat", "grep", "head", "awk"])
        self.box.stub("uname", "echo %s" % kernel)
        return self.box.run(self.SCRIPT)

    def test_kernel_outside_the_ubuntu_hwe_table_has_no_verdict_and_is_na(self) -> None:
        for kernel in ("6.8.0-149-generic", "6.1.0-18-amd64", "5.14.0-362.el9.x86_64", "5.15.0-91-lowlatency"):
            with self.subTest(kernel=kernel):
                cp = self._run(kernel)
                self.assertRc(cp, NA, kernel)
                self.assertIn("not in the well-documented Ubuntu HWE vulnerable ranges", out(cp))

    def test_vulnerable_ubuntu_hwe_kernel_is_a_real_finding(self) -> None:
        for kernel in ("5.15.0-60-generic", "5.15.0-86-generic", "6.2.0-20-generic", "6.2.0-32-generic"):
            with self.subTest(kernel=kernel):
                cp = self._run(kernel)
                self.assertRc(cp, 0, kernel)
                self.assertIn("CRITICAL", out(cp))

    def test_patched_ubuntu_hwe_kernel_is_a_real_clean_result_not_na(self) -> None:
        # In the table, just outside the vulnerable range: a verdict (not vulnerable), so completed.
        for kernel in ("5.15.0-59-generic", "5.15.0-91-generic", "6.2.0-19-generic", "6.2.0-39-generic"):
            with self.subTest(kernel=kernel):
                cp = self._run(kernel)
                self.assertRc(cp, 0, kernel)
                self.assertNotIn("CRITICAL", out(cp))


class ProcHardeningCheck(BoxCase):
    SCRIPT = "proc-hardening-check.sh"

    def _run(self) -> subprocess.CompletedProcess:
        self.box.tools(["cat", "grep", "tr", "head"])
        return self.box.run(self.SCRIPT, rewrites=[("/proc/sys/", str(self.box.fix) + "/proc/sys/")])

    def _knob(self, rel: str, value: str) -> None:
        path = self.box.fix / "proc" / "sys" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value + "\n", encoding="utf-8")

    def test_no_readable_sysctl_is_na(self) -> None:
        cp = self._run()
        self.assertRc(cp, NA, "no /proc/sys at all")
        text = out(cp)
        self.assertIn("hardening audit not applicable", text)
        self.assertEqual(text.count("unreadable"), 12)
        # it stops before the sections that would report on a /proc that is not there
        self.assertNotIn("LSM / MAC posture", text)
        self.assertNotIn("hidepid", text)

    def test_one_readable_sysctl_is_a_real_result(self) -> None:
        self._knob("kernel/yama/ptrace_scope", "0")
        cp = self._run()
        self.assertRc(cp, 0, "one knob readable")
        text = out(cp)
        self.assertIn("HARDENING: ptrace_scope=0", text)
        self.assertEqual(text.count("unreadable"), 11)
        self.assertIn("LSM / MAC posture", text)

    def test_a_hardened_sysctl_is_a_real_clean_result_not_na(self) -> None:
        self._knob("kernel/yama/ptrace_scope", "1")
        cp = self._run()
        self.assertRc(cp, 0, "hardened value")
        self.assertIn("[ok]", out(cp))
        self.assertNotIn("HARDENING: ptrace_scope", out(cp))


class LooneyCheck(BoxCase):
    SCRIPT = "looney-check.sh"

    def test_glibc_version_not_detectable_is_na(self) -> None:
        self.box.tools(["head", "grep", "sort", "cat"])  # no ldd, dpkg-query or rpm
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, NA, "no ldd / dpkg-query / rpm")
        self.assertIn("glibc version not detectable", out(cp))

    def test_detected_version_is_a_real_result(self) -> None:
        self.box.tools(["head", "grep", "sort", "cat"])
        for version, needle in (("2.35", "HIGH"), ("2.39", "outside vulnerable window"), ("2.31", "outside vulnerable window")):
            with self.subTest(version=version):
                self.box.stub("ldd", "echo 'ldd (GNU libc) %s'" % version)
                cp = self.box.run(self.SCRIPT)
                self.assertRc(cp, 0, version)
                self.assertIn(needle, out(cp))

    def test_version_recovered_from_the_package_manager_is_not_na(self) -> None:
        self.box.tools(["head", "grep", "sort", "cat"])
        self.box.stub("dpkg-query", "printf '2.35-0ubuntu3.4'")
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, 0, "version from dpkg-query only")
        self.assertIn("glibc version: 2.35", out(cp))


class PwnkitCheck(BoxCase):
    SCRIPT = "pwnkit-check.sh"

    def test_pkexec_absent_is_na(self) -> None:
        self.box.tools(["ls", "grep", "head", "sort"])
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, NA, "no pkexec")
        self.assertIn("pkexec not on PATH", out(cp))

    def test_pkexec_not_setuid_is_na(self) -> None:
        self.box.tools(["ls", "grep", "head", "sort"])
        self.box.stub("pkexec", "exit 0", mode=0o755)
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, NA, "pkexec without the setuid bit")
        self.assertIn("NOT setuid", out(cp))

    def test_setuid_pkexec_is_a_real_result(self) -> None:
        self.box.tools(["ls", "grep", "head", "sort"])
        stub = self.box.stub("pkexec", "exit 0", mode=0o755)
        try:
            stub.chmod(0o4755)
        except OSError as exc:
            self.skipTest("needs-setuid-chmod %s" % exc)
        if not stub.stat().st_mode & stat.S_ISUID:
            self.skipTest("needs-setuid-chmod filesystem dropped the bit")
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, 0, "setuid pkexec, no package manager")
        self.assertIn("pkexec is setuid", out(cp))
        self.assertIn("polkit version not parseable", out(cp))

    def test_setuid_pkexec_with_a_version_is_a_real_result(self) -> None:
        self.box.tools(["ls", "grep", "head", "sort"])
        stub = self.box.stub("pkexec", "exit 0", mode=0o755)
        try:
            stub.chmod(0o4755)
        except OSError as exc:
            self.skipTest("needs-setuid-chmod %s" % exc)
        if not stub.stat().st_mode & stat.S_ISUID:
            self.skipTest("needs-setuid-chmod filesystem dropped the bit")
        self.box.stub("dpkg-query", "printf '0.105-33'")
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, 0, "setuid pkexec, polkit 0.105")
        self.assertIn("PwnKit candidate", out(cp))


# --------------------------------------------------------------------------------------------------------------
# Static pins
# --------------------------------------------------------------------------------------------------------------
class StaticExitCodes(unittest.TestCase):
    # script -> number of `exit 77` statements (one per N/A path). A new or lost one must be a deliberate change.
    C6A_77_COUNT = {
        "apt-source-check.sh": 1, "container-detect.sh": 1, "io-uring-check.sh": 1, "namespaces-check.sh": 1,
        "overlayfs-check.sh": 1, "proc-hardening-check.sh": 1, "looney-check.sh": 1, "pwnkit-check.sh": 2,
    }

    def test_c6a_scripts_parse(self) -> None:
        if not BASH:
            self.skipTest("needs-posix bash")
        for name in self.C6A_77_COUNT:
            with self.subTest(script=name):
                cp = subprocess.run([BASH, "-n", str(LINUX / name)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
                self.assertEqual(cp.returncode, 0, cp.stderr.decode("utf-8", "replace"))

    def test_c6a_exit_77_statement_counts(self) -> None:
        for name, want in self.C6A_77_COUNT.items():
            with self.subTest(script=name):
                lines = (LINUX / name).read_text(encoding="utf-8").splitlines()
                got = sum(1 for ln in lines if ln.lstrip().startswith("#") is False and "exit 77" in ln.split("#", 1)[0])
                self.assertEqual(got, want)


if __name__ == "__main__":
    sys.exit(unittest.main())
