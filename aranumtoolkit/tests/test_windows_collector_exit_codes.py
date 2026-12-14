#!/usr/bin/env python3
"""test_windows_collector_exit_codes.py - the exit code the three Windows N/A collectors report (ADR-008 section 2.5).

C7 (ADDENDUM-02 section 3.9-5): three collectors exit 77 when the check does not apply to the host.

    Get-LAPSPassword.ps1    :47  the current domain context cannot be resolved (not domain-joined)
    Get-ADCSMisconfig.ps1   :77  RootDSE / configurationNamingContext cannot be read
                            :88  the Certificate Templates container cannot be read
    Get-PrintNightmare.ps1  :38  the Spooler service is not present

The wrapper turns the exit code into the RESULT status: 0 -> completed, 77 -> skipped_not_applicable, anything
else -> error. Before C7 the first two collectors reported `error` on a workstation that simply is not in a
domain, and Get-PrintNightmare reported `completed` although it had measured nothing.

Each N/A path is driven for real and the neighbouring path that must stay a real result is pinned next to it.
Everything here runs under `pwsh` on any host: the AD / service / registry calls that do not exist off Windows
are replaced by a copy of the script with the literal call swapped for a stub (the swapped literal is asserted
to exist, so a script edit cannot silently turn a test vacuous), or by a function the script resolves first.
A PowerShell AST pin then asserts the exact set of `exit` statements in each script, so a new exit path or a
lost one is a deliberate change.

Skips are explicit and carry a reason (`needs-tool pwsh`).

Run with: python3 -m pytest aranumtoolkit/tests/test_windows_collector_exit_codes.py
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
WIN = REPO / "standalones" / "windows"
PWSH = shutil.which("pwsh")

NA = 77

LAPS = "Get-LAPSPassword.ps1"
ADCS = "Get-ADCSMisconfig.ps1"
PRINT = "Get-PrintNightmare.ps1"

# The literals the tests swap out. Each is asserted to be present in the script, exactly once.
LAPS_DOMAIN = "$domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()"
LAPS_ROOT = "$root = [ADSI]$SearchBase"
LAPS_SEARCHER = "$searcher = New-Object System.DirectoryServices.DirectorySearcher($root)"
ADCS_ROOT = '$root = [ADSI]"LDAP://RootDSE"'
ADCS_TEMPLATES = "$templates = [ADSI]$templatesPath"

# A directory-services stand-in for "the domain resolved and the search found no computer objects".
FAKE_DOMAIN = ("$domain = [pscustomobject]@{ PdcRoleOwner = [pscustomobject]@{ Name = 'dc1.lab.test' } }; "
               "$domain | Add-Member -MemberType ScriptMethod -Name GetDirectoryEntry "
               "-Value { [pscustomobject]@{ distinguishedName = 'DC=lab,DC=test' } }")
FAKE_SEARCHER = ("$searcher = [pscustomobject]@{ Filter = ''; PageSize = 0; "
                 "PropertiesToLoad = [System.Collections.ArrayList]::new() }; "
                 "$searcher | Add-Member -MemberType ScriptMethod -Name FindAll -Value { @() }")

AST_PROBE = r"""
param([string]$Path)
$errs = $null; $tok = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tok, [ref]$errs)
$exits = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExitStatementAst] }, $true)
$rows = foreach ($e in $exits) {
    $p = $e.Parent; $inCatch = $false; $cond = $null
    while ($p) {
        if ($p -is [System.Management.Automation.Language.CatchClauseAst]) { $inCatch = $true }
        if (($p -is [System.Management.Automation.Language.IfStatementAst]) -and -not $cond) {
            $cond = $p.Clauses[0].Item1.Extent.Text
        }
        $p = $p.Parent
    }
    $code = ''
    if ($e.Pipeline) { $code = $e.Pipeline.Extent.Text }
    [pscustomobject]@{ line = $e.Extent.StartLineNumber; code = $code; in_catch = $inCatch; if_condition = $cond }
}
[pscustomobject]@{ parse_errors = @($errs).Count; exits = @($rows) } | ConvertTo-Json -Depth 4 -Compress
"""

SKIP_REASON = "" if PWSH else "needs-tool pwsh"


def _q(path: Path) -> str:
    """A PowerShell single-quoted literal."""
    return "'" + str(path).replace("'", "''") + "'"


class PsBox:
    """A scratch directory holding a (possibly rewritten) copy of one collector and a driver that runs it."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aranum-winexit-")
        self.root = Path(self._tmp.name)
        (self.root / "home").mkdir()

    def close(self) -> None:
        self._tmp.cleanup()

    def _env(self) -> Dict[str, str]:
        env = dict(os.environ)
        env.update({"POWERSHELL_TELEMETRY_OPTOUT": "1", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1",
                    "POWERSHELL_UPDATECHECK": "Off"})
        if os.name == "posix":
            env["HOME"] = str(self.root / "home")
        return env

    def run(self, script: str, *, rewrites: Sequence[Tuple[str, str]] = (), prelude: str = "") -> subprocess.CompletedProcess:
        text = (WIN / script).read_text(encoding="utf-8")
        for old, new in rewrites:
            if text.count(old) != 1:
                raise AssertionError("%s must contain %r exactly once (found %d); the swap would be vacuous"
                                     % (script, old, text.count(old)))
            text = text.replace(old, new)
        target = self.root / "collector.ps1"
        target.write_text(text, encoding="utf-8")
        driver = self.root / "driver.ps1"
        # `&` (not dot-sourcing) so the collector's `exit N` becomes $LASTEXITCODE here instead of ending the host.
        driver.write_text("$global:LASTEXITCODE = 0\n%s\n& %s\nexit $LASTEXITCODE\n" % (prelude, _q(target)),
                          encoding="utf-8")
        assert PWSH is not None
        return subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", str(driver)], env=self._env(),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=90, check=False)

    def exit_statements(self, script: str) -> Dict[str, Any]:
        probe = self.root / "probe.ps1"
        probe.write_text(AST_PROBE, encoding="utf-8")
        assert PWSH is not None
        cp = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", str(probe), "-Path", str(WIN / script)],
                            env=self._env(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=90, check=False)
        if cp.returncode != 0:
            raise AssertionError("AST probe failed rc=%d: %s" % (cp.returncode, cp.stderr.decode("utf-8", "replace")))
        data = json.loads(cp.stdout.decode("utf-8"))
        exits = data["exits"]
        data["exits"] = [exits] if isinstance(exits, dict) else list(exits or [])
        return data


def out(cp: subprocess.CompletedProcess) -> str:
    return cp.stdout.decode("utf-8", "replace")


@unittest.skipIf(bool(SKIP_REASON), SKIP_REASON or "needs-tool pwsh")
class PsCase(unittest.TestCase):
    def setUp(self) -> None:
        self.box = PsBox()
        self.addCleanup(self.box.close)

    def assertRc(self, cp: subprocess.CompletedProcess, rc: int, note: str = "") -> None:
        self.assertEqual(cp.returncode, rc, "%s\nstdout:\n%s\nstderr:\n%s" % (note, out(cp), cp.stderr.decode("utf-8", "replace")))


# --------------------------------------------------------------------------------------------------------------
class GetPrintNightmare(PsCase):
    """Spooler absent = N/A (the check cannot be made). Spooler present = a real verdict, whatever it is."""

    @staticmethod
    def _prelude(service: Optional[str], restrict: Optional[int] = None, no_warn: Optional[int] = None) -> str:
        if service is None:
            svc = "function Get-Service { [CmdletBinding()] param([string]$Name) $null }"
        else:
            svc = ("function Get-Service { [CmdletBinding()] param([string]$Name) "
                   "[pscustomobject]@{ Status = '%s'; StartType = 'Automatic' } }" % service)
        if restrict is None and no_warn is None:
            reg = "function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position=0)][string]$Path) $null }"
        else:
            reg = ("function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position=0)][string]$Path) "
                   "if ($Path -like '*PointAndPrint') { [pscustomobject]@{ "
                   "RestrictDriverInstallationToAdministrators = %s; NoWarningNoElevationOnInstall = %s } } "
                   "else { [pscustomobject]@{ DisableWebPnPDownload = 1 } } }"
                   % ("$null" if restrict is None else restrict, "$null" if no_warn is None else no_warn))
        return svc + "\n" + reg

    def test_spooler_absent_is_na(self) -> None:
        cp = self.box.run(PRINT, prelude=self._prelude(None))
        self.assertRc(cp, NA, "no Spooler service")
        self.assertIn("Spooler service not present", out(cp))
        self.assertNotIn("Spooler service:", out(cp))

    def test_spooler_running_unmitigated_is_a_real_result(self) -> None:
        cp = self.box.run(PRINT, prelude=self._prelude("Running"))
        self.assertRc(cp, 0, "Spooler running, no policy")
        self.assertIn("PrintNightmare configuration is exploitable", out(cp))

    def test_spooler_running_mitigated_is_a_real_result(self) -> None:
        cp = self.box.run(PRINT, prelude=self._prelude("Running", restrict=1, no_warn=0))
        self.assertRc(cp, 0, "Spooler running, RestrictDriverInstallationToAdministrators=1")
        self.assertIn("patched-by-policy", out(cp))

    def test_spooler_stopped_is_a_real_result(self) -> None:
        cp = self.box.run(PRINT, prelude=self._prelude("Stopped"))
        self.assertRc(cp, 0, "Spooler present but stopped")
        self.assertIn("MITIGATED: Spooler not running", out(cp))


# --------------------------------------------------------------------------------------------------------------
class GetLapsPassword(PsCase):
    def test_no_domain_context_is_na(self) -> None:
        cp = self.box.run(LAPS, rewrites=[(LAPS_DOMAIN, "throw 'The current security context is not associated "
                                                         "with an Active Directory domain or forest.'")])
        self.assertRc(cp, NA, "GetCurrentDomain() throws")
        self.assertIn("Cannot resolve current domain context", out(cp))
        self.assertNotIn("Domain controller:", out(cp))

    def test_unmodified_script_on_a_host_without_a_domain_is_na(self) -> None:
        cp = self.box.run(LAPS)
        if "Cannot resolve current domain context" not in out(cp):
            self.skipTest("needs-no-domain-context this host resolved an AD domain, so the real N/A path is not reachable")
        self.assertRc(cp, NA, "no AD domain on this host")

    def test_domain_resolved_and_nothing_readable_is_a_real_result(self) -> None:
        cp = self.box.run(LAPS, rewrites=[(LAPS_DOMAIN, FAKE_DOMAIN), (LAPS_ROOT, "$root = $null"),
                                          (LAPS_SEARCHER, FAKE_SEARCHER)])
        self.assertRc(cp, 0, "domain resolved, no computer object readable")
        self.assertIn("Domain controller: dc1.lab.test", out(cp))
        self.assertIn("Computers enumerated: 0", out(cp))
        self.assertIn("No LAPS-readable computer accounts", out(cp))


# --------------------------------------------------------------------------------------------------------------
class GetAdcsMisconfig(PsCase):
    ROOT_OK = (ADCS_ROOT, "$root = [pscustomobject]@{ configurationNamingContext = 'CN=Configuration,DC=lab,DC=test' }")

    def test_rootdse_unreadable_is_na(self) -> None:
        cp = self.box.run(ADCS, rewrites=[(ADCS_ROOT, "throw 'The specified domain either does not exist or "
                                                       "could not be contacted.'")])
        self.assertRc(cp, NA, "RootDSE cannot be read")
        self.assertIn("Cannot read configurationNamingContext", out(cp))
        self.assertNotIn("Search:", out(cp))

    def test_unmodified_script_on_a_host_without_a_domain_is_na(self) -> None:
        cp = self.box.run(ADCS)
        if "Cannot read configurationNamingContext" not in out(cp):
            self.skipTest("needs-no-domain-context this host reached an LDAP RootDSE, so the real N/A path is not reachable")
        self.assertRc(cp, NA, "no RootDSE on this host")

    def test_template_container_unreadable_is_na(self) -> None:
        cp = self.box.run(ADCS, rewrites=[self.ROOT_OK, (ADCS_TEMPLATES, "throw 'Access is denied.'")])
        self.assertRc(cp, NA, "Certificate Templates container cannot be read")
        self.assertIn("Cannot read Certificate Templates container: Access is denied.", out(cp))
        self.assertIn("Search: LDAP://CN=Certificate Templates", out(cp))
        self.assertNotIn("ESC1 vulnerable:", out(cp))

    def test_container_readable_with_no_templates_is_a_real_result(self) -> None:
        cp = self.box.run(ADCS, rewrites=[self.ROOT_OK, (ADCS_TEMPLATES, "$templates = [pscustomobject]@{ Children = @() }")])
        self.assertRc(cp, 0, "container readable, no templates")
        for line in ("ESC1 vulnerable: 0", "ESC2 vulnerable: 0", "ESC4 vulnerable: 0"):
            self.assertIn(line, out(cp))


# --------------------------------------------------------------------------------------------------------------
# Static pins: the exact set of exit statements in each script, read from the PowerShell AST
# --------------------------------------------------------------------------------------------------------------
class StaticExitStatements(PsCase):
    def _exits(self, script: str) -> List[Dict[str, Any]]:
        data = self.box.exit_statements(script)
        self.assertEqual(data["parse_errors"], 0, "%s must parse cleanly" % script)
        return data["exits"]

    def test_lapspassword_has_one_exit_and_it_is_77_in_the_domain_catch(self) -> None:
        exits = self._exits(LAPS)
        self.assertEqual([(e["code"], e["in_catch"]) for e in exits], [("77", True)])

    def test_adcsmisconfig_has_two_exits_both_77_in_catch_blocks(self) -> None:
        exits = self._exits(ADCS)
        self.assertEqual([(e["code"], e["in_catch"]) for e in exits], [("77", True), ("77", True)])

    def test_printnightmare_has_one_exit_and_it_is_77_when_the_spooler_is_absent(self) -> None:
        exits = self._exits(PRINT)
        self.assertEqual(len(exits), 1)
        self.assertEqual(exits[0]["code"], "77")
        self.assertFalse(exits[0]["in_catch"])
        self.assertEqual(exits[0]["if_condition"], "-not $spooler")

    def test_no_exit_1_is_left_in_the_three_scripts(self) -> None:
        for script in (LAPS, ADCS, PRINT):
            with self.subTest(script=script):
                self.assertNotIn("1", [e["code"] for e in self._exits(script)])


if __name__ == "__main__":
    sys.exit(unittest.main())
