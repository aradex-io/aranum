#!/usr/bin/env python3
"""test_linux_collector_exit_codes.py - the exit code each Linux collector reports (ADR-008 section 2.5).

The wrapper turns a collector's exit code into the RESULT status: 0 -> completed, 77 -> skipped_not_applicable,
anything else -> error. A collector that exits 0 on a path where it collected nothing, or non-zero on a clean
run, therefore lies in the evidence stream. These tests drive each collector down the path in question and pin
the code it exits with, and for every N/A path also pin the neighbouring path that must stay a real result.

C6a (ADDENDUM-02 section 3.9-5): eight collectors exit 77 when the check does not apply to the host.
C6b (ADDENDUM-02 section 3.9-5): four collectors that ended on an incidental `[ test ] && ...` / `grep` / `exit $?`
and so reported rc 1 on a clean run now end with an explicit `exit 0`.
C6c (ADDENDUM-02 section 3.9-5): capabilities-enum exits 77, not 1, when `getcap` is missing.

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
# C6b: accidental non-zero on a clean run -> explicit exit 0
# --------------------------------------------------------------------------------------------------------------
class CredsHuntBare(BoxCase):
    """Bare creds-hunt ended with `exit $?`, i.e. the status of the last `[ -r file ] && ...` in the Kubernetes loop."""

    SCRIPT = "creds-hunt.sh"

    def _run(self) -> subprocess.CompletedProcess:
        self.box.tools(["head"])
        self.box.stub("find", "exit 0")
        self.box.stub("grep", "exit 1")  # nothing matches anywhere
        none = str(self.box.fix / "no-such-kubeconfig")
        # The loop's last candidate is the only one a host could make readable; point it at a path that is not there
        # so the last test is deterministically false, which is exactly what leaked rc 1.
        return self.box.run(self.SCRIPT, rewrites=[("/var/lib/kubelet/kubeconfig", none)])

    def test_clean_bare_run_exits_0(self) -> None:
        cp = self._run()
        self.assertRc(cp, 0, "bare creds-hunt, nothing readable")
        self.assertIn("=== Kubernetes contexts ===", out(cp))

    def test_bare_run_with_a_readable_last_candidate_also_exits_0(self) -> None:
        self.box.tools(["head"])
        self.box.stub("find", "exit 0")
        self.box.stub("grep", "exit 1")
        last = self.box.fix / "kubeconfig"
        last.write_text("apiVersion: v1\n", encoding="utf-8")
        cp = self.box.run(self.SCRIPT, rewrites=[("/var/lib/kubelet/kubeconfig", str(last))])
        self.assertRc(cp, 0, "bare creds-hunt, last candidate readable")
        self.assertIn("[+] %s" % last, out(cp))


class JuicyFilesHunt(BoxCase):
    """The last statement was the cloud/kubernetes presence loop, so a clean run exited with its last `[ -r ]` test."""

    SCRIPT = "juicy-files-hunt.sh"

    def _fixture(self) -> Path:
        data = self.box.fix / "data"
        data.mkdir()
        (data / "app.env").write_text("password=hunter2\n", encoding="utf-8")
        return data

    def _run(self, *paths: str) -> subprocess.CompletedProcess:
        self.box.tools(["find", "grep", "head"])
        none = str(self.box.fix / "no-such-kube-config")
        return self.box.run(self.SCRIPT, args=["--paths", " ".join(paths)],
                            rewrites=[("/home/*/.kube/config", none)])

    def test_clean_run_exits_0_and_reports(self) -> None:
        data = self._fixture()
        cp = self._run(str(data))
        self.assertRc(cp, 0, "run over a fixture tree")
        text = out(cp)
        self.assertIn("app.env", text)  # it did collect; a finding is not a failure
        self.assertIn("=== Cloud / Kubernetes Config Presence ===", text)

    def test_run_where_nothing_is_found_still_exits_0(self) -> None:
        empty = self.box.fix / "empty"
        empty.mkdir()
        self.assertRc(self._run(str(empty)), 0, "empty tree")


class SudoEnum(BoxCase):
    """The last statement was a grep for wildcards/scripts in the sudo rules; no match meant exit 1."""

    SCRIPT = "sudo-enum.sh"

    def _run(self, sudo_l: str) -> subprocess.CompletedProcess:
        self.box.tools(["head", "grep", "sort", "basename", "cat"])
        self.box.stub("sudo", 'case "$1" in\n  -V) echo "Sudo version 1.9.16p2" ;;\n  -n) cat <<\'EOF\'\n%s\nEOF\n  ;;\nesac' % sudo_l)
        return self.box.run(self.SCRIPT)

    def test_rules_without_a_wildcard_or_script_exit_0(self) -> None:
        cp = self._run("User tester may run the following commands:\n    (root) NOPASSWD: /usr/bin/vim")
        self.assertRc(cp, 0, "no wildcard in the rule list")
        self.assertIn("NOPASSWD found", out(cp))

    def test_rules_with_a_wildcard_exit_0(self) -> None:
        cp = self._run("User tester may run the following commands:\n    (root) NOPASSWD: /usr/bin/tar *")
        self.assertRc(cp, 0, "wildcard in the rule list")
        self.assertIn("/usr/bin/tar *", out(cp))

    def test_no_passwordless_rules_still_exit_0(self) -> None:
        cp = self._run("")
        self.assertRc(cp, 0, "sudo -n -l prints nothing")
        self.assertIn("requires password", out(cp))


class ImdsCheck(BoxCase):
    """The last statement was `[ "$a" = "200" ] && printf`, so a reachable non-Azure endpoint exited 1.

    curl is a stub that answers from a table, so these runs never leave the machine."""

    SCRIPT = "imds-check.sh"

    def _run(self, answers: Mapping[str, str]) -> subprocess.CompletedProcess:
        table = "\n".join("  *%s) echo %s ;;" % (frag, code) for frag, code in answers.items())
        self.box.stub("curl", 'for last; do :; done\ncase "$last" in\n%s\n  *) echo 000 ;;\nesac' % table)
        return self.box.run(self.SCRIPT)

    def test_reachable_non_azure_endpoint_exits_0(self) -> None:
        cp = self._run({"/metadata/instance?api-version=2021-02-01": "404", "/latest/meta-data/": "404",
                        "/latest/api/token": "404", "http://169.254.169.254/": "200"})
        self.assertRc(cp, 0, "169.254.169.254 answers, Azure does not")
        self.assertIn("169.254.169.254 reachable", out(cp))
        self.assertNotIn("Azure IMDS reachable", out(cp))

    def test_azure_endpoint_exits_0(self) -> None:
        cp = self._run({"/metadata/instance?api-version=2021-02-01": "200", "http://169.254.169.254/": "200"})
        self.assertRc(cp, 0, "Azure answers")
        self.assertIn("Azure IMDS reachable", out(cp))

    def test_unreachable_endpoint_exits_0(self) -> None:
        cp = self._run({})
        self.assertRc(cp, 0, "nothing answers")
        self.assertIn("not reachable", out(cp))


# --------------------------------------------------------------------------------------------------------------
# C6c: a missing tool is "this check cannot run here", not a failure
# --------------------------------------------------------------------------------------------------------------
class CapabilitiesEnum(BoxCase):
    SCRIPT = "capabilities-enum.sh"
    TOOLS = ["sort", "grep", "awk", "basename", "cat"]

    def test_missing_getcap_is_na(self) -> None:
        self.box.tools(self.TOOLS)
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, NA, "no getcap on PATH")
        self.assertIn("getcap not installed", out(cp))
        self.assertNotIn("File capabilities", out(cp))

    def test_getcap_present_with_nothing_to_report_is_a_real_result(self) -> None:
        self.box.tools(self.TOOLS)
        self.box.stub("getcap", "exit 0")
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, 0, "getcap finds no file capabilities")
        self.assertIn("=== File capabilities (filesystem-wide) ===", out(cp))
        self.assertNotIn("[+]", out(cp))

    def test_getcap_failing_is_still_a_real_result(self) -> None:
        # getcap -r / is run as an unprivileged user and its stderr is discarded; a non-zero getcap
        # (unreadable directories) is a measured result, not a reason to report error or N/A.
        self.box.tools(self.TOOLS)
        self.box.stub("getcap", "exit 1")
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, 0, "getcap exits non-zero")

    def test_exploitable_capability_is_reported(self) -> None:
        self.box.tools(self.TOOLS)
        self.box.stub("getcap", "echo '/usr/bin/python3.10 cap_setuid=ep'\necho '/usr/bin/ping cap_net_raw=ep'\n"
                                "echo '/usr/bin/mtr-packet cap_dummy=ep'")
        cp = self.box.run(self.SCRIPT)
        self.assertRc(cp, 0, "getcap lists capabilities")
        text = out(cp)
        self.assertIn("/usr/bin/python3.10 cap_setuid=ep", text)
        self.assertIn("gtfobins.github.io/gtfobins/python3.10/#capabilities", text)
        self.assertIn("gtfobins.github.io/gtfobins/ping/#capabilities", text)
        self.assertNotIn("gtfobins/mtr-packet/", text)


# --------------------------------------------------------------------------------------------------------------
# Static pins
# --------------------------------------------------------------------------------------------------------------
class StaticExitCodes(unittest.TestCase):
    # script -> number of `exit 77` statements (one per N/A path). A new or lost one must be a deliberate change.
    C6A_77_COUNT = {
        "apt-source-check.sh": 1, "container-detect.sh": 1, "io-uring-check.sh": 1, "namespaces-check.sh": 1,
        "overlayfs-check.sh": 1, "proc-hardening-check.sh": 1, "looney-check.sh": 1, "pwnkit-check.sh": 2,
    }
    # C6c: a missing getcap is one more N/A path (it used to be `exit 1`).
    C6C_77_COUNT = {"capabilities-enum.sh": 1}
    ALL_77_COUNT = {**C6A_77_COUNT, **C6C_77_COUNT}

    def test_c6a_scripts_parse(self) -> None:
        if not BASH:
            self.skipTest("needs-posix bash")
        for name in self.ALL_77_COUNT:
            with self.subTest(script=name):
                cp = subprocess.run([BASH, "-n", str(LINUX / name)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
                self.assertEqual(cp.returncode, 0, cp.stderr.decode("utf-8", "replace"))

    def test_capabilities_enum_has_no_exit_1(self) -> None:
        lines = (LINUX / "capabilities-enum.sh").read_text(encoding="utf-8").splitlines()
        code = [ln.split("#", 1)[0] for ln in lines]
        self.assertFalse([ln for ln in code if "exit 1" in ln], "the missing-getcap path must not exit 1 any more")

    def test_c6a_exit_77_statement_counts(self) -> None:
        for name, want in self.ALL_77_COUNT.items():
            with self.subTest(script=name):
                lines = (LINUX / name).read_text(encoding="utf-8").splitlines()
                got = sum(1 for ln in lines if ln.lstrip().startswith("#") is False and "exit 77" in ln.split("#", 1)[0])
                self.assertEqual(got, want)


if __name__ == "__main__":
    sys.exit(unittest.main())
