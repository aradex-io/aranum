#!/usr/bin/env python3
"""test_dispatcher_scan_fixes.py — unit coverage for the three dispatcher
scan-time defects fixed in this branch:

  1. split_ipport returned "<ip> <ip>" for a bare IP (no :port), making
     every dispatcher that passed that port on to a tool (e.g. rsync
     --port=<IP>) fail on wide-open services.

  2. enum-rsync.sh parsed the @RSYNCD: greeting as a module and reported
     a bogus UNAUTH hit even when the daemon exposed nothing; it also
     threw away genuine hits on daemons whose protocol-mismatched rc
     was non-zero.

  3. enum-dns.sh ran every dig with dig's default retry (5s × 3 tries)
     per DEAD IP, pinning a /24 sweep at 15s · 254 = ~1h. Fixed by
     +time=2 +retry=1 on every dig invocation.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
NET = REPO / "aranumtoolkit" / "network"
LIB = NET / "_lib.sh"


def _bash_eval(snippet: str) -> str:
    """Run `snippet` under bash after sourcing _lib.sh; return stdout.strip()."""
    script = f'. {LIB} 2>/dev/null; {snippet}'
    r = subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, timeout=10,
    )
    return r.stdout.strip()


class TestSplitIpPortFix(unittest.TestCase):
    def test_bare_ip_emits_empty_port(self):
        """A target with no :port must NOT echo the IP as the port."""
        out = _bash_eval('read -r ip port <<< "$(split_ipport "10.0.0.1")"; '
                         'echo "ip=[$ip] port=[$port]"')
        self.assertEqual(out, "ip=[10.0.0.1] port=[]",
                         "split_ipport must not double-emit IP when no port is present")

    def test_ip_port_split(self):
        out = _bash_eval('read -r ip port <<< "$(split_ipport "10.0.0.1:873")"; '
                         'echo "ip=[$ip] port=[$port]"')
        self.assertEqual(out, "ip=[10.0.0.1] port=[873]")

    def test_bracketed_ipv6(self):
        out = _bash_eval('read -r ip port <<< "$(split_ipport "[2001:db8::1]:22")"; '
                         'echo "ip=[$ip] port=[$port]"')
        self.assertEqual(out, "ip=[2001:db8::1] port=[22]")

    def test_rejects_non_numeric_suffix(self):
        """A target like "host.example.com:dict" (non-numeric port) must
        route to the bare-IP branch, not wedge via a port=dict value that
        would then be refused by rsync --port=dict."""
        out = _bash_eval('read -r ip port <<< "$(split_ipport "host:dict")"; '
                         'echo "ip=[$ip] port=[$port]"')
        self.assertEqual(out, "ip=[host:dict] port=[]")

    def test_bracketed_ipv6_rejects_non_numeric_port(self):
        """[::1]:dict must emit empty port (consistent with the bare-IP
        branch), not port=dict which would wedge rsync --port=dict."""
        out = _bash_eval('read -r ip port <<< "$(split_ipport "[::1]:dict")"; '
                         'echo "ip=[$ip] port=[$port]"')
        self.assertEqual(out, "ip=[::1] port=[]")


class TestRsyncParserFix(unittest.TestCase):
    """The rsync module parser must skip the @RSYNCD: greeting and any
    non-module (non-TAB) line, accept valid module names (rsync bans
    only `/` and `]`), reject MOTD text, and default the probe port
    to 873 when the inventory did not supply one."""

    def _run_dispatcher(self, targets_lines, stub_stdout, stub_stderr="",
                        stub_rc=0):
        """Run the real enum-rsync.sh with a stub `rsync` that emits
        `stub_stdout`/`stub_stderr` instead of connecting to a daemon.
        Returns (returncode, stdout, module-list file contents)."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            targets = td / "t.txt"
            targets.write_text("\n".join(targets_lines) + "\n")
            fake_rsync = td / "rsync"
            # Write the canned output based on URL.
            # (Invocation 1 is "list modules" with URL ending in /;
            # per-module listings get rc=0 with any text.)
            fake_rsync.write_text("#!/bin/bash\n"
                                  f"echo \"$@\" >> {td}/argv.log\n"
                                  'last="${!#}"\n'
                                  "case \"$last\" in\n"
                                  "  */) \n"
                                  f"    cat <<'OUT'\n{stub_stdout}\nOUT\n"
                                  f"    cat <<'ERR' 1>&2\n{stub_stderr}\nERR\n"
                                  f"    exit {stub_rc}\n"
                                  "    ;;\n"
                                  "  *) echo per-module-listing-stub; exit 0 ;;\n"
                                  "esac\n")
            fake_rsync.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = f"{td}:{env.get('PATH','')}"
            out_dir = td / "out"
            r = subprocess.run(
                ["bash", str(NET / "enum-rsync.sh"),
                 "--targets", str(targets), "--output", str(out_dir)],
                capture_output=True, text=True, timeout=30, env=env,
            )
            return r.returncode, r.stdout + r.stderr

    def test_accepts_dot_prefix_module_name(self):
        """`.backup` is a legal rsync module name — rsync forbids only
        `/` and `]` in the name itself.  The earlier regex (requiring
        [A-Za-z0-9] as first char) dropped it silently."""
        rc, stdout = self._run_dispatcher(
            ["192.0.2.1:18730"],
            "@RSYNCD: 31.0\n.backup       \tDot-prefix backup",
        )
        self.assertEqual(rc, 0)
        self.assertIn("UNAUTH: rsync unauthenticated modules", stdout)
        self.assertIn(".backup", stdout)

    def test_accepts_plus_prefix_module_name(self):
        """`+prod` is also legal."""
        rc, stdout = self._run_dispatcher(
            ["192.0.2.1:18730"],
            "@RSYNCD: 31.0\n+prod         \tPlus-prefix",
        )
        self.assertEqual(rc, 0)
        self.assertIn("+prod", stdout)

    def test_rejects_motd_line_as_module(self):
        """A MOTD line like `Authorized users only` has NO tab — it is
        not a module.  The earlier whitespace-split would have promoted
        `Authorized` to a fake module."""
        rc, stdout = self._run_dispatcher(
            ["192.0.2.1:18730"],
            "@RSYNCD: 31.0\nAuthorized users only — contact admin",
        )
        self.assertEqual(rc, 0)
        self.assertNotIn("UNAUTH: rsync", stdout,
            "MOTD line with no tab must not grade as a module list")
        self.assertNotIn("Authorized", stdout)

    def test_skips_greeting_and_error_lines(self):
        """Simulate rsync's own output: greeting + modules + exit line."""
        rc, stdout = self._run_dispatcher(
            ["192.0.2.1:18730"],
            "@RSYNCD: 31.0\npub          \tPublic files\n"
            "etc          \tSystem etc\nbackup       \tBackups\n"
            "@RSYNCD: EXIT",
        )
        self.assertEqual(rc, 0)
        self.assertIn("UNAUTH: rsync unauthenticated modules", stdout)
        # All three modules in CSV, in order
        self.assertRegex(stdout, r"pub,etc,backup")

    def test_ipv6_is_rebracketed_in_rsync_url(self):
        """[::1]:873 must become `rsync://[::1]/`, not `rsync://::1/`
        (which rsync parses as `host=` + remote-shell path).  Test by
        checking argv captured by the stub."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            targets = td / "t.txt"
            targets.write_text("[::1]:18730\n")
            fake_rsync = td / "rsync"
            fake_rsync.write_text("#!/bin/bash\n"
                                  f'echo "$@" >> {td}/argv.log\n'
                                  'exit 0\n')
            fake_rsync.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = f"{td}:{env.get('PATH','')}"
            r = subprocess.run(
                ["bash", str(NET / "enum-rsync.sh"),
                 "--targets", str(targets),
                 "--output", str(td / "out")],
                capture_output=True, text=True, timeout=30, env=env,
            )
            argv = (td / "argv.log").read_text()
            self.assertIn("rsync://[::1]/", argv,
                "IPv6 host must be re-bracketed in the rsync URL")

    def test_dispatcher_defaults_port_873(self):
        """Running enum-rsync.sh against a bare IP (no :port) must send
        --port=873 to rsync, NOT --port=<IP> (the old form)."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            targets = td / "t.txt"
            # A bare IP in the targets file simulates the sweep hand-off
            targets.write_text("192.0.2.1\n")
            # Fake "rsync" that records its arguments and exits
            fake_rsync = td / "rsync"
            fake_rsync.write_text("#!/bin/bash\n"
                                  f'echo "$@" >> {td}/rsync-args.log\n'
                                  'exit 10\n')
            fake_rsync.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = f"{td}:{env.get('PATH','')}"
            env.pop("ENUM_PROXY", None)
            out_dir = td / "out"
            r = subprocess.run(
                ["bash", str(NET / "enum-rsync.sh"),
                 "--targets", str(targets), "--output", str(out_dir)],
                capture_output=True, text=True, timeout=30, env=env,
            )
            self.assertEqual(r.returncode, 0,
                             f"rsync dispatcher failed: {r.stderr}")
            args_log = (td / "rsync-args.log").read_text()
            # At least one invocation must have --port=873 (the default)
            self.assertIn("--port=873", args_log,
                          "dispatcher did not default to port 873 for a bare IP")


class TestDnsTimeoutFix(unittest.TestCase):
    """enum-dns.sh must pass +time=/+retry= to every dig invocation."""

    def test_all_dig_calls_have_timeout_flags(self):
        src = (NET / "enum-dns.sh").read_text()
        # Every `dig` line should include a +time/+retry OR the DIG_ARGS array
        dig_lines = [ln for ln in src.splitlines()
                     if re.search(r'\bdig\b', ln) and not ln.lstrip().startswith("#")]
        self.assertGreater(len(dig_lines), 0, "no dig lines found in enum-dns.sh")
        # Accept either the shared array expansion or the per-worker
        # lowercase one — both carry the +time/+retry pair.
        offenders = [ln for ln in dig_lines
                     if '_args[@]' not in ln.lower()
                     and '+time' not in ln]
        self.assertEqual(offenders, [],
                         "dig lines without timeout flags (will hang on dead IPs):\n"
                         + "\n".join(offenders))

    def test_dnsrecon_wall_clock_bound(self):
        """The dnsrecon brute-force path must be wrapped in `timeout` so a
        slow resolver + a 110k-entry wordlist can't pin the dispatcher
        for hours."""
        src = (NET / "enum-dns.sh").read_text()
        # Collapse bash line continuations so the regex can see through
        # them: `timeout … \<newline>dnsrecon …`.
        flat = re.sub(r"\\\s*\n\s*", " ", src)
        self.assertIn("timeout", flat)
        m = re.search(r"timeout\s+(?:--kill-after=\S+\s+)?\S+\s+dnsrecon\b", flat)
        self.assertIsNotNone(m,
            "dnsrecon invocation is missing the timeout wall-clock wrapper")


if __name__ == "__main__":
    unittest.main()
