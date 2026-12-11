#!/usr/bin/env python3
"""test_nmap_target_file.py — regression for the `/dev/fd/N` leak in nmap
artifact headers.

Dispatchers used to invoke `nmap -iL <(echo "$IPS")`, which bash converted
to `-iL /dev/fd/63`. nmap then baked that FD path into every `.nmap` /
`.gnmap` header (`# Nmap ... as: nmap ... -iL /dev/fd/63 -oA ...`),
which told the operator nothing about which hosts the dispatcher had
actually scanned.

The fix in `_lib.sh::nmap_target_file` writes the IP list to a real file
under `$OUT` and returns its path, so every `.nmap`/`.gnmap` header now
shows the on-disk target list.

This test exercises the helper directly and is also a reminder for any
future dispatcher author: do not re-introduce `-iL <(echo ...)`.
"""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
LIB = REPO / "aranumtoolkit" / "network" / "_lib.sh"


class TestNmapTargetFile(unittest.TestCase):
    def test_returns_real_path_under_out(self):
        with tempfile.TemporaryDirectory(prefix="aratool-nmap-tgt-") as tmp:
            out = Path(tmp) / "out"
            script = (
                f'set -uo pipefail\n'
                f'. "{LIB}"\n'
                f'p=$(nmap_target_file "{out}" "10.0.0.1"$\'\\n\''
                f'"10.0.0.2")\n'
                f'printf "%s" "$p"\n'
            )
            r = subprocess.run(
                ["bash", "-c", script],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            path = r.stdout.strip()
            # Must be a real on-disk path, not a process-substitution FD.
            self.assertFalse(
                path.startswith("/dev/fd/"),
                f"nmap_target_file returned FD path {path!r}",
            )
            self.assertTrue(
                Path(path).exists(),
                f"nmap_target_file path {path!r} does not exist on disk",
            )
            # And the file must contain the IPs we fed it.
            body = Path(path).read_text()
            self.assertIn("10.0.0.1", body)
            self.assertIn("10.0.0.2", body)
            # Path must live under $OUT so the operator can locate it.
            self.assertTrue(str(path).startswith(str(out)))

    def test_no_dispatcher_uses_process_substitution_for_iL(self):
        """Grep the whole dispatcher fleet for the regressed idiom."""
        net = REPO / "aranumtoolkit" / "network"
        offenders = []
        for f in sorted(net.glob("enum-*.sh")):
            txt = f.read_text()
            if "-iL <(echo" in txt or "-iL <( echo" in txt:
                offenders.append(f.name)
        self.assertFalse(
            offenders,
            f"dispatchers still use -iL <(echo ...) (leaks /dev/fd into "
            f"nmap artifact headers): {offenders}",
        )


if __name__ == "__main__":
    unittest.main()
