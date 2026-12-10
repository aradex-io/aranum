#!/usr/bin/env python3
"""Hermetic tests for the ``aranum sweep`` single-pass front door."""

from __future__ import annotations

import importlib.util
import json
import stat
from pathlib import Path

import pytest


REPO = Path(__file__).resolve().parents[2]
ARANUM_PATH = REPO / "aranum.py"
DISCOVER_PATH = REPO / "aranumtoolkit" / "network" / "sweep_discover.py"
NMAP_FIXTURE = REPO / "aranumtoolkit" / "network" / "test.gnmap"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ARANUM = _load(ARANUM_PATH, "aranum_sweep_tests")
SWEEP_PATH = REPO / "aranumtoolkit" / "network" / "sweep.py"


def _load_engine(path: Path, name: str):
    """Load the sweep engine with sys.modules registration.

    ``sweep.py`` defines frozen dataclasses whose resolution requires the module
    to be registered in ``sys.modules`` before ``exec_module`` runs; otherwise
    ``dataclasses`` raises ``AttributeError`` on ``cls.__module__``.
    """
    import sys as _sys
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    _sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SWEEP = _load_engine(SWEEP_PATH, "aranum_sweep_engine_tests")


def _discover_module():
    return _load(DISCOVER_PATH, "sweep_discover_tests")


def _write_fake_nmap(bin_dir: Path, xml: str | None, *, exit_code: int = 0) -> Path:
    """Write an nmap stub that records a structurally valid XML scan at -oX."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / "nmap"
    script.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        "out=\n"
        "while [ \"$#\" -gt 0 ]; do\n"
        "  if [ \"$1\" = \"-oX\" ]; then\n"
        "    out=$2\n"
        "    shift 2\n"
        "  else\n"
        "    shift\n"
        "  fi\n"
        "done\n"
        "[ -n \"$out\" ]\n"
        + (f"printf '%b\\n' {xml!r} > \"$out\"\n" if xml is not None else "")
        + f"exit {exit_code}\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


OPEN_SSH_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="22"><state state="open"/>
      <service name="ssh" product="OpenSSH"/>
    </port></ports>
  </host>
  <runstats><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>"""


EMPTY_XML = """<?xml version="1.0"?>
<nmaprun><runstats><hosts up="0" down="1" total="1"/></runstats></nmaprun>"""


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("192.0.2.0/28", "cidr"),
        ("192.0.2.10-20", "cidr"),
        (str(NMAP_FIXTURE), "nmap"),
        ("host-a.example,host-b.example", "list"),
    ],
)
def test_input_classifier(target, expected):
    discover = _discover_module()
    assert discover.classify_input(target) == expected


def test_input_classifier_override_wins():
    discover = _discover_module()
    assert discover.classify_input(str(NMAP_FIXTURE), "list") == "list"
    assert discover.classify_input("host.example", "cidr") == "cidr"


def test_input_classifier_plain_host_file_is_list(tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("host-a.example\nhost-b.example\n", encoding="utf-8")
    discover = _discover_module()
    assert discover.classify_input(str(hosts)) == "list"


def test_nmap_file_dry_run_skips_discovery_and_prints_local_plan(
    tmp_path, monkeypatch, capfd
):
    monkeypatch.setattr(ARANUM, "OUTPUTS_DIR", tmp_path / "outputs")
    monkeypatch.setattr(ARANUM, "_run_report_chain", lambda *args, **kwargs: 0)
    monkeypatch.setenv("PATH", str(tmp_path / "empty-path"))

    rc = ARANUM.main([
        "sweep", str(NMAP_FIXTURE), "--input-kind", "nmap",
        "--dry-run", "-u", "operator", "--session-name", "file-dry",
    ])

    captured = capfd.readouterr()
    assert rc == 0
    assert "discovery: using nmap file" in captured.err
    assert "PLAN|" in captured.out
    assert "nmap not found" not in captured.err


def test_nmap_argv_is_built_but_not_run_under_dry_run(
    tmp_path, monkeypatch, capfd
):
    monkeypatch.setattr(ARANUM, "OUTPUTS_DIR", tmp_path / "outputs")
    monkeypatch.setenv("PATH", str(tmp_path / "empty-path"))

    rc = ARANUM.main([
        "sweep", "192.0.2.0/30", "--dry-run", "--session-name", "cidr-dry",
    ])

    captured = capfd.readouterr()
    assert rc == 0
    assert "DISCOVERY PLAN|" in captured.out
    assert "-sV" in captured.out
    assert "-oX" in captured.out
    assert "192.0.2.0/30" in captured.out
    assert "nmap not found" not in captured.err
    assert not (tmp_path / "outputs" / "cidr-dry" / "raw" / "discovery" / "scan.xml").exists()


def test_read_only_nmap_args_allowlist_is_accepted(tmp_path, monkeypatch, capfd):
    monkeypatch.setattr(ARANUM, "OUTPUTS_DIR", tmp_path / "outputs")
    monkeypatch.setenv("PATH", str(tmp_path / "empty-path"))

    rc = ARANUM.main([
        "sweep", "192.0.2.0/30", "--nmap-args",
        "-sS -sV --min-rate 500 -p 22,445", "--dry-run",
        "--session-name", "custom-nmap-dry",
    ])

    captured = capfd.readouterr()
    assert rc == 0
    assert "-sS" in captured.out
    assert "-sV" in captured.out
    assert "--min-rate 500" in captured.out
    assert "-p 22,445" in captured.out
    assert "--top-ports" not in captured.out


@pytest.mark.parametrize(
    ("nmap_args", "rejected"),
    [
        ("--script http-put", "--script"),
        ("-D 1.2.3.4", "-D"),
        ("-iR 10", "-iR"),
        ("-iL other.txt", "-iL"),
        ("--resume x", "--resume"),
        ("10.0.0.0/8", "10.0.0.0/8"),
        ("-oN foo", "-oN"),
    ],
)
def test_unsafe_nmap_args_are_rejected_with_exit_2(
    nmap_args, rejected, tmp_path, monkeypatch, capfd
):
    monkeypatch.setattr(ARANUM, "OUTPUTS_DIR", tmp_path / "outputs")

    rc = ARANUM.main([
        "sweep", "192.0.2.0/30", "--nmap-args", nmap_args, "--dry-run",
        "--session-name", "rejected-nmap-args",
    ])

    captured = capfd.readouterr()
    assert rc == 2
    assert rejected in captured.err


def test_ports_and_top_ports_override_default(tmp_path):
    discover = _discover_module()
    xml = tmp_path / "scan.xml"
    ports_argv = discover.build_nmap_command(
        "192.0.2.0/30", xml, "cidr", None, "22,445", None
    )
    top_argv = discover.build_nmap_command(
        "192.0.2.0/30", xml, "cidr", None, None, 25
    )
    assert ports_argv[ports_argv.index("-p") + 1] == "22,445"
    assert "--top-ports" not in ports_argv
    assert top_argv[top_argv.index("--top-ports") + 1] == "25"


def test_stubbed_nmap_produces_inventory_and_hands_it_to_local(
    tmp_path, monkeypatch
):
    fake_bin = tmp_path / "bin"
    _write_fake_nmap(fake_bin, OPEN_SSH_XML)
    monkeypatch.setenv("PATH", str(fake_bin))
    monkeypatch.setattr(ARANUM, "OUTPUTS_DIR", tmp_path / "outputs")
    monkeypatch.setattr(ARANUM, "_run_report_chain", lambda *args, **kwargs: 0)

    local_argv = []
    real_build_command = ARANUM.build_command

    def recording_build_command(command, args):
        argv = real_build_command(command, args)
        if command == "local":
            local_argv.append(argv)
        return argv

    monkeypatch.setattr(ARANUM, "build_command", recording_build_command)

    rc = ARANUM.main([
        "sweep", "192.0.2.0/30", "--session-name", "stubbed-nmap",
    ])

    inventory = (
        tmp_path / "outputs" / "stubbed-nmap" / "raw"
        / "discovery" / "inventory.json"
    )
    assert rc == 0
    assert inventory.is_file()
    data = json.loads(inventory.read_text(encoding="utf-8"))
    assert data["summary"]["hosts_with_open_ports"] == 1
    assert len(local_argv) == 1
    from_inventory = local_argv[0].index("--from-inventory")
    assert local_argv[0][from_inventory + 1] == str(inventory)


def test_nonzero_nmap_keeps_partial_inventory(tmp_path, monkeypatch, capfd):
    fake_bin = tmp_path / "bin"
    _write_fake_nmap(fake_bin, OPEN_SSH_XML, exit_code=7)
    monkeypatch.setenv("PATH", str(fake_bin))

    discover = _discover_module()
    inventory = discover.discover(
        "192.0.2.0/30", tmp_path / "out", "cidr", None, None, 1000
    )

    assert inventory.is_file()
    assert json.loads(inventory.read_text(encoding="utf-8"))["summary"]["hosts"] == 1
    assert "exit 7" in capfd.readouterr().err


def test_failing_scan_does_not_reuse_stale_scan_xml(tmp_path, monkeypatch, capfd):
    fake_bin = tmp_path / "bin"
    _write_fake_nmap(fake_bin, None, exit_code=7)
    monkeypatch.setenv("PATH", str(fake_bin))
    monkeypatch.setattr(ARANUM, "OUTPUTS_DIR", tmp_path / "outputs")
    stale = (
        tmp_path / "outputs" / "stale-scan" / "raw" / "discovery" / "scan.xml"
    )
    stale.parent.mkdir(parents=True)
    stale.write_text(OPEN_SSH_XML, encoding="utf-8")

    rc = ARANUM.main([
        "sweep", "192.0.2.0/30", "--session-name", "stale-scan",
    ])

    captured = capfd.readouterr()
    assert rc == 2
    assert "scan.xml.tmp" in captured.err
    assert not stale.with_name("scan.xml.tmp").exists()
    assert not stale.with_name("inventory.json").exists()


def test_nonzero_nmap_with_zero_hosts_exits_2(tmp_path, monkeypatch, capfd):
    fake_bin = tmp_path / "bin"
    _write_fake_nmap(fake_bin, EMPTY_XML, exit_code=7)
    monkeypatch.setenv("PATH", str(fake_bin))
    monkeypatch.setattr(ARANUM, "OUTPUTS_DIR", tmp_path / "outputs")

    rc = ARANUM.main([
        "sweep", "192.0.2.0/30", "--session-name", "empty-partial",
    ])

    captured = capfd.readouterr()
    assert rc == 2
    assert "exit 7" in captured.err
    assert "no parsed hosts" in captured.err


def test_empty_discovery_is_clear_and_successful(tmp_path, monkeypatch, capfd):
    fake_bin = tmp_path / "bin"
    _write_fake_nmap(fake_bin, EMPTY_XML)
    monkeypatch.setenv("PATH", str(fake_bin))
    monkeypatch.setattr(ARANUM, "OUTPUTS_DIR", tmp_path / "outputs")
    monkeypatch.setattr(ARANUM, "_run_report_chain", lambda *args, **kwargs: 0)

    rc = ARANUM.main([
        "sweep", "192.0.2.0/30", "--session-name", "empty-discovery",
    ])
    inventory = (
        tmp_path / "outputs" / "empty-discovery" / "raw"
        / "discovery" / "inventory.json"
    )

    assert rc == 0
    assert inventory.is_file()
    assert json.loads(inventory.read_text(encoding="utf-8"))["summary"]["hosts"] == 0
    assert "no reachable services" in capfd.readouterr().err


def test_missing_nmap_exits_2_with_loud_message(tmp_path, monkeypatch, capfd):
    empty_path = tmp_path / "empty-path"
    empty_path.mkdir()
    monkeypatch.setenv("PATH", str(empty_path))
    monkeypatch.setattr(ARANUM, "OUTPUTS_DIR", tmp_path / "outputs")

    rc = ARANUM.main([
        "sweep", "192.0.2.0/30", "--session-name", "missing-nmap",
    ])

    captured = capfd.readouterr()
    assert rc == 2
    assert "nmap" in captured.err.lower()
    assert "not found" in captured.err.lower()


def test_odd_nmap_input_exits_2_with_reason(tmp_path, monkeypatch, capfd):
    odd = tmp_path / "odd.xml"
    odd.write_text("this is not nmap output\n", encoding="utf-8")
    monkeypatch.setattr(ARANUM, "OUTPUTS_DIR", tmp_path / "outputs")

    rc = ARANUM.main([
        "sweep", str(odd), "--input-kind", "nmap", "--dry-run",
        "--session-name", "odd-input",
    ])

    captured = capfd.readouterr()
    assert rc == 2
    assert "rejected" in captured.err.lower()
    assert str(odd) in captured.err


def test_sweep_forwards_access_flags_and_reuses_report_chain(
    tmp_path, monkeypatch, capfd
):
    inventory = tmp_path / "inventory.json"

    class FakeDiscovery:
        class DiscoveryError(RuntimeError):
            pass

        @staticmethod
        def classify_input(_target, kind):
            return kind or "nmap"

        @staticmethod
        def discover(*_args):
            return inventory

    calls = []
    report_calls = []

    class Result:
        returncode = 0

    monkeypatch.setattr(ARANUM, "_load_sweep_discover", lambda: FakeDiscovery)
    monkeypatch.setattr(ARANUM, "OUTPUTS_DIR", tmp_path / "outputs")
    monkeypatch.setattr(ARANUM.subprocess, "run", lambda argv, **_kwargs: calls.append(argv) or Result())
    monkeypatch.setattr(
        ARANUM,
        "_run_report_chain",
        lambda *args: report_calls.append(args) or 0,
    )

    secret = "test-only-secret"
    rc = ARANUM.main([
        "sweep", str(NMAP_FIXTURE), "-u", "operator", "-p", secret,
        "--key", str(tmp_path / "id_test"), "-H", "a" * 32,
        "-d", "LAB", "--creds", str(tmp_path / "creds.txt"),
        "--auth-scope", "local", "--local-auth", "--transport", "exec",
        "--win-exec", "wmiexec", "--use-smb-admin", "--winrm-stage", "--ad", "-P", "2",
        "--connect-timeout", "3", "--host-timeout", "4",
        "--session-name", "forwarding",
    ])

    assert rc == 0
    assert len(calls) == 1
    argv = calls[0]
    assert argv[1].endswith("local-enum.py")
    assert argv[argv.index("--from-inventory") + 1] == str(inventory)
    for token in (
        "operator", secret, str(tmp_path / "id_test"), "a" * 32, "LAB",
        str(tmp_path / "creds.txt"), "local", "exec", "wmiexec", "2", "3", "4",
        "--local-auth", "--use-smb-admin", "--winrm-stage", "--ad",
    ):
        assert token in argv
    assert len(report_calls) == 1
    assert report_calls[0][-1] == (("sweep", 0),)
    captured = capfd.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err


def test_nmap_file_dry_run_with_serve_forces_non_serving_report_chain(
    tmp_path, monkeypatch
):
    report_calls = []

    def record_report_chain(*args):
        report_calls.append(args)
        return 0

    monkeypatch.setattr(ARANUM, "OUTPUTS_DIR", tmp_path / "outputs")
    monkeypatch.setattr(ARANUM, "_run_report_chain", record_report_chain)
    monkeypatch.setattr(
        ARANUM,
        "_serve_dashboard",
        lambda *_args, **_kwargs: pytest.fail("dry-run reached dashboard server"),
    )

    rc = ARANUM.main([
        "sweep", str(NMAP_FIXTURE), "--input-kind", "nmap", "--dry-run",
        "--serve", "--session-name", "dry-run-serve",
    ])

    assert rc == 0
    assert len(report_calls) == 1
    assert report_calls[0][3] is False


def test_sweep_help_and_command_table(capfd):
    assert "sweep" in ARANUM._COMMANDS
    rc = ARANUM.main(["sweep", "--help"])
    captured = capfd.readouterr()
    assert rc == 0
    assert "usage: aranum sweep" in captured.out.lower()
    assert "--input-kind" in captured.out


def test_windows_host_seeds_winrm_when_discovery_omits_it():
    """A Windows host identified only by SMB/RDP/LDAP banners (all inside nmap's
    top-1000) must still carry a candidate WinRM endpoint, because the default
    discovery scan omits 5985/5986. Without this seed the propagation wave finds
    no actionable WinRM transport and owns nothing on WinRM-only Windows hosts.
    """
    inventory = {"entries": [
        {"ip": "10.0.0.5", "port": 445, "state": "open", "proto": "tcp",
         "service": "microsoft-ds", "product": "Windows Server 2019"},
        {"ip": "10.0.0.5", "port": 3389, "state": "open", "proto": "tcp",
         "service": "ms-wbt-server", "product": "Microsoft Terminal Services"},
    ]}
    host = SWEEP._host_records(inventory)["10.0.0.5"]
    assert host.os_name == "windows"
    assert host.ports.get("winrm") == 5985


def test_linux_host_is_not_given_a_winrm_candidate():
    """The WinRM seed must be scoped to Windows hosts: a Linux/SSH host must not
    acquire a bogus WinRM transport (which would waste a wave attempt)."""
    inventory = {"entries": [
        {"ip": "10.0.0.9", "port": 22, "state": "open", "proto": "tcp",
         "service": "ssh", "product": "OpenSSH 9.2"},
    ]}
    host = SWEEP._host_records(inventory)["10.0.0.9"]
    assert host.os_name == "linux"
    assert "winrm" not in host.ports


def test_samba_linux_host_is_not_classified_windows_or_seeded():
    """REVIEW-020: a Samba host (445/exec, non-Windows product, no SSH) must be
    classified linux, not Windows — so it never receives the synthetic WinRM 5985
    candidate. The SMB/445 port signal must not override a non-Windows banner."""
    # Use service "microsoft-ds" (nmap's SMB service name on Samba hosts too): its
    # "microsoft" substring must NOT win over the Samba product banner.
    inventory = {"entries": [
        {"ip": "10.0.0.7", "port": 445, "state": "open", "proto": "tcp",
         "service": "microsoft-ds", "product": "Samba smbd 4.6.2"},
    ]}
    host = SWEEP._host_records(inventory)["10.0.0.7"]
    assert host.os_name == "linux"
    assert "winrm" not in host.ports


def _legacy_credential():
    return SWEEP._make_credential(
        user="administrator", auth_scope="domain", kind="password",
        secret="Operator-Secret!", domain="essos.local")


def _reseal_legacy(value):
    """Re-seal a hand-built legacy journal's append-only chain in place."""
    J = SWEEP.SweepJournal
    prev = J.CHAIN_ROOT
    for e in value["attempts"]:
        e["prev"] = prev
        e.pop("self", None)
        e["self"] = J._entry_hash(e)
        prev = e["self"]
    value["chain_count"] = len(value["attempts"])
    value["last_hash"] = prev


def _legacy_journal_value(cred=None, specs=None, owned=None):
    """A structurally valid pre-REVIEW-020 sweep-state-1 journal from a list of
    (host, outcome, owned_wave) specs (defaults to one OK + one legacy-owned
    REMOTE_ERR), with a correctly sealed append-only chain and real credential
    identity. `owned` overrides the recorded (legacy) owned set."""
    import hashlib as _hl
    cred = cred or _legacy_credential()
    specs = specs or [("10.0.0.1", "OK", 1), ("10.0.0.2", "REMOTE_ERR", 1)]
    runid = "a" * 32

    def attempt(host, outcome, owned_wave):
        digest = _hl.sha256(json.dumps(
            [cred.cred_id, host, "winrm"], separators=(",", ":")).encode()).hexdigest()[:24]
        return {
            "cred_id": cred.cred_id, "auth_scope": cred.auth_scope,
            "account": cred.account, "host": host,
            "transport": "winrm", "reserved": True, "outcome": outcome,
            "failure_count": 0, "owned_wave": owned_wave, "wave": 1,
            "artifact_dir": f"propagation/{runid}/wave-01/cell-{digest}",
        }

    attempts = [attempt(*s) for s in specs]
    legacy_owned = owned if owned is not None else [
        h for (h, o, _w) in specs if o in {"OK", "REMOTE_ERR"}]
    value = {
        "schema": "sweep-state-1", "run_id": runid,
        "owned": legacy_owned,
        "discovered": sorted({s[0] for s in specs}),
        "known_cred_ids": [], "propagated_cred_ids": [],
        "attempts": attempts, "chain_count": len(attempts), "last_hash": None,
        "active_wave": None, "completed_waves": 1, "fixed_point": True,
        "lockout_halted": [], "reservations_charged": len(attempts),
    }
    _reseal_legacy(value)
    return value


def test_legacy_journal_loads_and_migrates_through_strict_validation(tmp_path):
    # End-to-end: a v0.35.0 journal on disk loads via SweepJournal (migration +
    # full strict validation), resumes, and reports only the OK host as owned.
    cred = _legacy_credential()
    path = tmp_path / "sweep-state.json"
    path.write_text(json.dumps(_legacy_journal_value(cred)), encoding="utf-8")
    journal = SWEEP.SweepJournal(
        path, discovered=["10.0.0.1", "10.0.0.2"], credentials={cred.cred_id: cred})
    assert journal.resumed is True
    assert journal.data["schema"] == "sweep-state-2"
    assert journal.data["owned"] == ["10.0.0.1"]
    assert len(journal.data["attempts"]) == 2          # history preserved
    assert journal.data["reservations_charged"] == 2


def test_legacy_sweep_state_1_ownership_is_migrated_not_rejected():
    # REVIEW-020 resume regression: a v0.35.0 journal that owned a host via
    # REMOTE_ERR must migrate (not be rejected), preserving attempts/reservations.
    J = SWEEP.SweepJournal
    value = _legacy_journal_value()
    J._migrate_legacy_ownership(value)
    assert value["schema"] == "sweep-state-2"
    assert value["owned"] == ["10.0.0.1"]              # REMOTE_ERR host no longer owned
    assert value["attempts"][1]["owned_wave"] is None  # stale ownership marker cleared
    assert len(value["attempts"]) == 2                 # attempts preserved
    assert value["reservations_charged"] == 2          # reservation history preserved
    # the chain is correctly re-sealed over the migrated entries
    prev = J.CHAIN_ROOT
    for e in value["attempts"]:
        assert e["prev"] == prev
        assert e["self"] == J._entry_hash(e)
        prev = e["self"]
    assert value["last_hash"] == prev


def test_legacy_journal_tamper_is_rejected_before_migration():
    # Integrity is preserved across the migration: a tampered legacy chain is
    # still rejected rather than silently re-sealed.
    J = SWEEP.SweepJournal
    value = _legacy_journal_value()
    value["attempts"][0]["outcome"] = "AUTH_FAIL"  # mutate a hashed field, leave self
    with pytest.raises(ValueError):
        J._migrate_legacy_ownership(value)


def test_windows_host_running_a_redhat_app_is_not_demoted_or_unseeded():
    # REVIEW-020 r4: a Windows host (explicit "windows" banner) running Red Hat
    # JBoss must stay Windows and keep its WinRM seed, not be demoted to linux by
    # the "red hat" token in a non-Windows application banner.
    inventory = {"entries": [
        {"ip": "10.0.0.9", "port": 445, "state": "open", "proto": "tcp",
         "service": "microsoft-ds", "product": "Microsoft Windows Server 2022"},
        {"ip": "10.0.0.9", "port": 8080, "state": "open", "proto": "tcp",
         "service": "http", "product": "Red Hat JBoss EAP 7.4"},
    ]}
    host = SWEEP._host_records(inventory)["10.0.0.9"]
    assert host.os_name == "windows"
    assert host.ports.get("winrm") == 5985


def test_linux_host_running_microsoft_sql_is_not_promoted_or_seeded():
    # REVIEW-020 r5: a Linux host (explicit "Ubuntu Linux" banner + SSH) running
    # Microsoft SQL Server must stay linux and must NOT be WinRM-seeded, not be
    # promoted to windows because the bare "microsoft" app token is present.
    inventory = {"entries": [
        {"ip": "10.0.0.8", "port": 22, "state": "open", "proto": "tcp",
         "service": "ssh", "product": "OpenSSH 9.2 Ubuntu Linux"},
        {"ip": "10.0.0.8", "port": 1433, "state": "open", "proto": "tcp",
         "service": "ms-sql-s", "product": "Microsoft SQL Server 2022"},
    ]}
    host = SWEEP._host_records(inventory)["10.0.0.8"]
    assert host.os_name == "linux"
    assert "winrm" not in host.ports


def test_legacy_migration_sorts_the_owned_set():
    # REVIEW-020 r4/r5: owned is rebuilt from attempts but the validator requires
    # canonical (sorted) order. Own hosts in a genuinely non-lexical order
    # (10.0.0.2 first, then 10.0.0.1) and confirm migration sorts the result.
    J = SWEEP.SweepJournal
    value = _legacy_journal_value(
        specs=[("10.0.0.2", "OK", 1), ("10.0.0.1", "OK", 1)],
        owned=["10.0.0.2", "10.0.0.1"])
    J._migrate_legacy_ownership(value)
    assert value["owned"] == ["10.0.0.1", "10.0.0.2"]   # sorted, not attempt order


def test_legacy_migration_rejects_malformed_owned_wave_type():
    # REVIEW-020 r4: a non-int owned_wave is rejected, not laundered.
    J = SWEEP.SweepJournal
    value = _legacy_journal_value()
    value["attempts"][1]["owned_wave"] = {"bad": True}
    _reseal_legacy(value)
    with pytest.raises(ValueError):
        J._migrate_legacy_ownership(value)


def test_legacy_migration_rejects_owned_wave_not_equal_to_wave():
    # REVIEW-020 r5: the legacy marker had to be a positive int EQUAL to the wave.
    # A REMOTE_ERR carrying owned_wave=9 (or 0) is malformed and must be rejected,
    # not silently cleared and laundered past strict validation.
    J = SWEEP.SweepJournal
    for bad in (9, 0):
        value = _legacy_journal_value(
            specs=[("10.0.0.1", "REMOTE_ERR", bad)], owned=["10.0.0.1"])
        with pytest.raises(ValueError):
            J._migrate_legacy_ownership(value)


def test_legacy_migration_rejects_malformed_owned_field():
    # REVIEW-020 r5: the original top-level owned field must be validated (a list of
    # strings) before being replaced, not laundered.
    J = SWEEP.SweepJournal
    value = _legacy_journal_value(owned=[])
    value["owned"] = {"bad": True}
    with pytest.raises(ValueError):
        J._migrate_legacy_ownership(value)


def test_ownership_requires_a_clean_ok_outcome():
    """REVIEW-020: ownership must require a positively-established OK. REMOTE_ERR
    (which any unclassified transport error / pre-connection refuse collapses to)
    must NOT confer ownership, or a non-authenticated host is falsely owned."""
    assert SWEEP.OWNED_OUTCOMES == {"OK"}
    assert "REMOTE_ERR" not in SWEEP.OWNED_OUTCOMES


def test_discovered_winrm_port_is_preserved_over_the_seed():
    """When discovery actually observes WinRM (e.g. 5986/WSMan over HTTPS), that
    real port must win over the 5985 candidate default (setdefault semantics)."""
    inventory = {"entries": [
        {"ip": "10.0.0.5", "port": 5986, "state": "open", "proto": "tcp",
         "service": "wsman", "product": "Microsoft HTTPAPI httpd"},
    ]}
    host = SWEEP._host_records(inventory)["10.0.0.5"]
    assert host.os_name == "windows"
    assert host.ports.get("winrm") == 5986

