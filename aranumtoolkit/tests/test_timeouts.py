#!/usr/bin/env python3
"""test_timeouts.py - standalones/timeouts.json and its loader (ADR-008 section 2.5.1).

What is pinned:
  * the registry holds exactly the 39 collectors that exist (21 Linux + 18 Windows), no more, no fewer, with the
    slugs the two wrappers will actually be called with;
  * one test per collector for its value. EXPECTED below is written out from ADR-008 section 2.5.1 and is NOT
    read from the JSON, so editing a number in the JSON alone fails exactly one test;
  * the loader's resolution order (override, table, default) and its refusal of anything malformed, including
    the cases that would otherwise change a deadline silently (duplicate key, `true`, 0, a float, a string).

Run with: python3 -m pytest aranumtoolkit/tests/test_timeouts.py
     or:  python3 -m unittest aranumtoolkit.tests.test_timeouts
"""
from __future__ import annotations

import importlib.util
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, Set

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
REGISTRY = REPO / "standalones" / "timeouts.json"
LOADER = REPO / "aranumtoolkit" / "network" / "collector_timeouts.py"
WRAPPER_PS1 = REPO / "standalones" / "Invoke-WrappedCollector.ps1"


def _load_module():
    spec = importlib.util.spec_from_file_location("aranum_collector_timeouts_tests", LOADER)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


CT = _load_module()

# ADR-008 section 2.5.1, one literal per collector. 1800 = policy ceiling (ADDENDUM-01 section 3.15).
EXPECTED: Dict[str, int] = {
    # Linux, small (60 s; imds-check is 15 s: a few 2 s curl probes)
    "apt-source-check": 60, "container-detect": 60, "host-posture": 60, "imds-check": 15,
    "io-uring-check": 60, "looney-check": 60, "namespaces-check": 60, "overlayfs-check": 60,
    "proc-hardening-check": 60, "pwnkit-check": 60,
    # Linux, medium (300 s). thickclient-hunt is not named by the ADR; R4 measured it at 84 s.
    "cron-enum": 300, "group-enum": 300, "sudo-enum": 300, "thickclient-hunt": 300,
    # Linux, walkers (600 s)
    "suid-gtfobins": 600, "writable-files": 600,
    # Linux, deep walkers (1800 s policy ceiling)
    "capabilities-enum": 1800, "creds-hunt": 1800, "juicy-files-hunt": 1800, "key-harvest": 1800,
    "linenum-fast": 1800,
    # Windows, large (600 s)
    "Get-GPPCPassword": 600, "Invoke-HostPosture": 600, "Invoke-PrivEscEnum": 600, "Get-ThickClientEnum": 600,
    # Windows, the other 14 (60 s)
    "Get-ADCSMisconfig": 60, "Get-AlwaysInstallElevated": 60, "Get-DPAPIBlobs": 60, "Get-LAPSPassword": 60,
    "Get-NamedPipes": 60, "Get-PetitPotamSignals": 60, "Get-PrintNightmare": 60, "Get-ScheduledTasks": 60,
    "Get-ServiceMisconfig": 60, "Get-StoredCreds": 60, "Get-TokenPrivileges": 60, "Get-UnquotedServices": 60,
    "Get-WritablePathDirs": 60, "Test-CoercedAuth": 60,
}


def _raw() -> dict:
    return json.loads(REGISTRY.read_text(encoding="utf-8"))


def _linux_slugs() -> Set[str]:
    return {p.stem for p in (REPO / "standalones" / "linux").glob("*.sh")}


def _windows_slugs() -> Set[str]:
    return {p.stem for p in (REPO / "standalones" / "windows").glob("*.ps1")}


def _wrapper_slug_table() -> Set[str]:
    """Slugs in the Windows wrapper's $script:ArSlugTable (the names it will emit in BEGIN/RESULT)."""
    text = WRAPPER_PS1.read_text(encoding="utf-8")
    body = re.search(r"\$script:ArSlugTable\s*=\s*@\{(.*?)\n\}", text, re.S)
    assert body is not None, "ArSlugTable not found in %s" % WRAPPER_PS1
    return set(re.findall(r"=\s*'([^']+)'", body.group(1)))


class RegistryContents(unittest.TestCase):
    def test_expected_table_has_39_entries(self) -> None:
        self.assertEqual(len(EXPECTED), 39)

    def test_registry_has_exactly_39_entries(self) -> None:
        self.assertEqual(len(_raw()["timeout_s_by_slug"]), 39)

    def test_slugs_are_the_collectors_that_exist(self) -> None:
        slugs = set(_raw()["timeout_s_by_slug"])
        self.assertEqual(len(_linux_slugs()), 21)
        self.assertEqual(len(_windows_slugs() - {"enum"}), 18)
        self.assertEqual(slugs, _linux_slugs() | (_windows_slugs() - {"enum"}))

    def test_slugs_match_expected_table(self) -> None:
        self.assertEqual(set(_raw()["timeout_s_by_slug"]), set(EXPECTED))

    def test_windows_slugs_match_the_wrapper_slug_table(self) -> None:
        win = {s for s in _raw()["timeout_s_by_slug"] if s not in _linux_slugs()}
        self.assertEqual(win, _wrapper_slug_table())

    def test_every_slug_is_a_valid_wrapper_slug(self) -> None:
        for slug in _raw()["timeout_s_by_slug"]:
            self.assertRegex(slug, r"^[A-Za-z][A-Za-z0-9_-]*\Z", slug)

    def test_every_value_is_a_whole_second_count_the_wrappers_accept(self) -> None:
        for slug, secs in _raw()["timeout_s_by_slug"].items():
            self.assertIs(type(secs), int, slug)
            self.assertTrue(1 <= secs <= 86400, "%s=%r" % (slug, secs))

    def test_default_is_60(self) -> None:
        self.assertEqual(_raw()["default_timeout_s"], 60)

    def test_tier_populations(self) -> None:
        by_val: Dict[int, int] = {}
        for secs in _raw()["timeout_s_by_slug"].values():
            by_val[secs] = by_val.get(secs, 0) + 1
        # 15: imds-check | 60: 9 Linux + 14 Windows | 300: 4 | 600: 2 Linux + 4 Windows | 1800: 5
        self.assertEqual(by_val, {15: 1, 60: 23, 300: 4, 600: 6, 1800: 5})

    def test_the_seven_r4_timeout_risk_collectors_are_not_left_at_60(self) -> None:
        # ADR-008 section 2.5: these exceeded 240 s on a large host, so the 60 s default would always time out.
        tbl = _raw()["timeout_s_by_slug"]
        for slug in ("capabilities-enum", "creds-hunt", "juicy-files-hunt", "key-harvest", "linenum-fast",
                     "suid-gtfobins", "writable-files"):
            self.assertGreaterEqual(tbl[slug], 600, slug)

    def test_policy_ceiling_wording_is_recorded_in_the_file(self) -> None:
        text = _raw()["policy"]["deep_walker_ceiling"]
        for needle in ("policy ceiling", "not a measurement", "watchdog_fired=true", "status=timeout"):
            self.assertIn(needle, text)

    def test_registry_file_is_ascii_lf_with_trailing_newline(self) -> None:
        data = REGISTRY.read_bytes()
        data.decode("ascii")
        self.assertNotIn(b"\r", data)
        self.assertTrue(data.endswith(b"\n"))


def _make_value_test(slug: str, secs: int):
    def test(self: unittest.TestCase) -> None:
        self.assertEqual(_raw()["timeout_s_by_slug"].get(slug), secs, "registry entry for %s" % slug)
        self.assertEqual(CT.resolve_timeout(slug, registry=CT.load_registry()), secs)

    test.__name__ = "test_value_%s" % re.sub(r"[^A-Za-z0-9_]", "_", slug)
    test.__doc__ = "%s -> %d s" % (slug, secs)
    return test


class PerCollectorValue(unittest.TestCase):
    """One generated test per collector, so a wrong number names the collector."""


for _slug, _secs in sorted(EXPECTED.items()):
    _t = _make_value_test(_slug, _secs)
    setattr(PerCollectorValue, _t.__name__, _t)


def _write(tmp: Path, doc: object, name: str = "timeouts.json") -> Path:
    path = tmp / name
    path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
    return path


def _doc(**over: object) -> dict:
    base: dict = {"schema": CT.SCHEMA, "default_timeout_s": 60, "timeout_s_by_slug": {"creds-hunt": 1800}}
    base.update(over)
    return base


class Loader(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aranum-timeouts-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_default_path_is_the_shipped_registry(self) -> None:
        self.assertEqual(CT.REGISTRY_PATH.resolve(), REGISTRY.resolve())
        reg = CT.load_registry()
        self.assertEqual(len(reg), 39)
        self.assertEqual(reg.default_timeout_s, 60)
        self.assertEqual(dict(reg.by_slug), EXPECTED)

    def test_table_value_is_used_without_override(self) -> None:
        reg = CT.load_registry(_write(self.tmp, _doc()))
        self.assertEqual(CT.resolve_timeout("creds-hunt", registry=reg), 1800)

    def test_unlisted_slug_gets_the_default(self) -> None:
        reg = CT.load_registry(_write(self.tmp, _doc(default_timeout_s=45)))
        self.assertEqual(CT.resolve_timeout("not-a-collector", registry=reg), 45)
        self.assertNotIn("not-a-collector", reg)

    def test_override_wins_over_a_larger_table_value(self) -> None:
        reg = CT.load_registry()
        self.assertEqual(CT.resolve_timeout("creds-hunt", override=5, registry=reg), 5)

    def test_override_wins_over_a_smaller_table_value(self) -> None:
        reg = CT.load_registry()
        self.assertEqual(CT.resolve_timeout("imds-check", override=900, registry=reg), 900)

    def test_override_applies_to_an_unlisted_slug(self) -> None:
        reg = CT.load_registry()
        self.assertEqual(CT.resolve_timeout("not-a-collector", override=7, registry=reg), 7)

    def test_override_none_means_no_override(self) -> None:
        reg = CT.load_registry()
        self.assertEqual(CT.resolve_timeout("sudo-enum", override=None, registry=reg), 300)

    def test_override_bounds(self) -> None:
        reg = CT.load_registry()
        self.assertEqual(reg.timeout_for("sudo-enum", 1), 1)
        self.assertEqual(reg.timeout_for("sudo-enum", 86400), 86400)

    def test_bad_overrides_are_refused(self) -> None:
        reg = CT.load_registry()
        for bad in (0, -1, 86401, True, False, 1.5, "30", [30]):
            with self.assertRaises(CT.TimeoutRegistryError, msg=repr(bad)):
                reg.timeout_for("sudo-enum", bad)  # type: ignore[arg-type]

    def test_missing_file_is_an_error_not_a_default(self) -> None:
        with self.assertRaises(CT.TimeoutRegistryError):
            CT.load_registry(self.tmp / "absent.json")

    def test_invalid_json_is_refused(self) -> None:
        with self.assertRaises(CT.TimeoutRegistryError):
            CT.load_registry(_write(self.tmp, "{not json"))

    def test_top_level_must_be_an_object(self) -> None:
        with self.assertRaises(CT.TimeoutRegistryError):
            CT.load_registry(_write(self.tmp, "[1, 2]"))

    def test_wrong_or_missing_schema_is_refused(self) -> None:
        for schema in ("aranum-collector-timeouts/2", None):
            doc = _doc()
            if schema is None:
                del doc["schema"]
            else:
                doc["schema"] = schema
            with self.assertRaises(CT.TimeoutRegistryError, msg=repr(schema)):
                CT.load_registry(_write(self.tmp, doc))

    def test_duplicate_slug_is_refused(self) -> None:
        text = ('{"schema": "%s", "default_timeout_s": 60, '
                '"timeout_s_by_slug": {"creds-hunt": 1800, "creds-hunt": 5}}' % CT.SCHEMA)
        with self.assertRaises(CT.TimeoutRegistryError):
            CT.load_registry(_write(self.tmp, text))

    def test_bad_values_are_refused(self) -> None:
        for bad in (True, 0, -5, 1.5, "60", None, 86401, [60]):
            with self.assertRaises(CT.TimeoutRegistryError, msg=repr(bad)):
                CT.load_registry(_write(self.tmp, _doc(timeout_s_by_slug={"creds-hunt": bad})))

    def test_bad_default_is_refused(self) -> None:
        for bad in (True, 0, -1, 1.5, "60", None, 86401):
            with self.assertRaises(CT.TimeoutRegistryError, msg=repr(bad)):
                CT.load_registry(_write(self.tmp, _doc(default_timeout_s=bad)))

    def test_bad_slug_is_refused(self) -> None:
        for bad in ("", "9lives", "has space", "a/b", "bad\n", "-lead", "dot.ted"):
            with self.assertRaises(CT.TimeoutRegistryError, msg=repr(bad)):
                CT.load_registry(_write(self.tmp, _doc(timeout_s_by_slug={bad: 60})))

    def test_empty_or_missing_table_is_refused(self) -> None:
        for table in ({}, [], None, "x"):
            with self.assertRaises(CT.TimeoutRegistryError, msg=repr(table)):
                CT.load_registry(_write(self.tmp, _doc(timeout_s_by_slug=table)))
        doc = _doc()
        del doc["timeout_s_by_slug"]
        with self.assertRaises(CT.TimeoutRegistryError):
            CT.load_registry(_write(self.tmp, doc))

    def test_parse_registry_accepts_text(self) -> None:
        reg = CT.parse_registry(json.dumps(_doc()))
        self.assertEqual(reg.timeout_for("creds-hunt"), 1800)


if __name__ == "__main__":
    sys.exit(unittest.main())
