#!/usr/bin/env python3
"""Hermetic wave-engine tests; no network transport is opened."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import types
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]
SWEEP_PATH = REPO / "aranumtoolkit" / "network" / "sweep.py"
ARANUM_PATH = REPO / "aranum.py"
REPORT_PATH = REPO / "aranumtoolkit" / "network" / "report.py"
BASE_SHA = "c124e5e2539f15c65809d677112b6a9ed924e11f"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SWEEP = _load(SWEEP_PATH, "aranum_sweep_recursion_tests")


def _inventory(path: Path, hosts: list[tuple[str, int, str]]) -> Path:
    doc = {
        "schema_version": "1",
        "hosts": [{"ip": host, "state": "up"} for host, _port, _service in hosts],
        "entries": [{
            "ip": host, "port": port, "proto": "tcp", "state": "open",
            "service": service, "product": "OpenSSH" if "ssh" in service else "",
            "categories": ["ssh"] if "ssh" in service else [],
        } for host, port, service in hosts],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _credential(user: str, secret: str):
    creds = SWEEP.operator_credentials(
        user=user, password=secret, domain="CORP", auth_scope="domain"
    )
    assert len(creds) == 1
    return creds[0]


def _write_meta(cell, status: str) -> None:
    cell.artifact_dir.mkdir(parents=True, exist_ok=False)
    (cell.artifact_dir / "linenum.txt").write_text(
        f"cell {cell.credential.cred_id} {cell.host.name}\n", encoding="utf-8"
    )
    (cell.artifact_dir / "_meta.json").write_text(json.dumps({
        "host": cell.host.name,
        "user": cell.credential.user,
        "port": cell.host.ports[cell.transport],
        "transport": cell.transport,
        "status": status,
        "fail_reason": "remote collector failed" if status == "REMOTE_ERR" else "",
        "artifact_id": "stub",
        "invocation": {"auth_scope_declared": cell.credential.auth_scope},
    }), encoding="utf-8")


def _harvest_record(source_host: str = "192.0.2.10") -> dict:
    return {
        "kind": "password", "account": "CORP\\pivot", "user": "pivot",
        "principal": "CORP\\pivot", "auth_scope": "domain",
        "secret": "Pivot-Secret!", "secret_ref": "base64:UGl2b3QtU2VjcmV0IQ==",
        "domain": "CORP", "authority": "CORP", "source_host": source_host,
        "source_path": "/etc/authorized-fixture", "confidence": "high",
        "bound": False, "evidence_only": True, "usable": False,
        "discovered_wave": 0,
    }


def test_wave_retries_harvested_cred_but_remote_err_does_not_own(tmp_path):
    # REVIEW-020: ownership requires a clean OK. A host that only ever returns
    # REMOTE_ERR (an ambiguous error that does not establish authenticated
    # control) must NOT be owned, even though the wave still retries it with a
    # harvested credential. Only the cleanly-OK host is owned.
    out = tmp_path / "out"
    inventory = _inventory(out / "discovery" / "inventory.json", [
        ("192.0.2.10", 22, "ssh"), ("192.0.2.11", 22, "ssh"),
    ])
    calls = []

    def executor(cell):
        calls.append(cell)
        if cell.credential.source == "operator":
            status = "OK" if cell.host.name == "192.0.2.10" else "AUTH_FAIL"
        else:
            # The harvested cred reaches .11 but its enum only ever errors.
            status = "REMOTE_ERR" if cell.host.name == "192.0.2.11" else "AUTH_FAIL"
        _write_meta(cell, status)

    def harvester(_root):
        return [_harvest_record()] if calls else []

    engine = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory,
        credentials=[_credential("operator", "Operator-Secret!")], threshold=10,
        max_waves=6, propagate_harvested=True, executor=executor,
        harvester=harvester,
    )
    summary = engine.run()

    # Only the cleanly-OK host is owned; REMOTE_ERR on .11 never confers ownership.
    assert summary["owned"] == ["192.0.2.10"]
    assert summary["waves"] < 6  # still reaches a fixed point
    # The wave did retry .11 with both the operator and a harvested credential.
    assert any(
        cell.host.name == "192.0.2.11" and cell.credential.source == "operator"
        for cell in calls
    )
    assert any(
        cell.host.name == "192.0.2.11" and cell.credential.source == "harvested"
        for cell in calls
    )
    assert len({cell.artifact_dir for cell in calls}) == len(calls)
    assert all(path.is_dir() for path in {cell.artifact_dir for cell in calls})
    assert list((out / "linux").glob("owned-*"))


def test_plain_propagate_never_tries_harvested_credentials(tmp_path):
    out = tmp_path / "out"
    inventory = _inventory(out / "discovery" / "inventory.json", [
        ("192.0.2.10", 22, "ssh"), ("192.0.2.11", 22, "ssh"),
    ])
    calls = []

    def executor(cell):
        calls.append(cell)
        _write_meta(cell, "OK" if cell.host.name.endswith("10") else "AUTH_FAIL")

    engine = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory,
        credentials=[_credential("operator", "Operator-Secret!")], threshold=10,
        max_waves=5, propagate_harvested=False, executor=executor,
        harvester=lambda _root: [_harvest_record()],
    )
    summary = engine.run()

    assert all(cell.credential.source == "operator" for cell in calls)
    assert summary["owned"] == ["192.0.2.10"]
    assert summary["waves"] == 2


def test_two_secrets_for_one_user_are_two_isolated_cells(tmp_path):
    creds_file = tmp_path / "creds.txt"
    creds_file.write_text(
        "* alice Secret-One!\n* alice Secret-Two!\n", encoding="utf-8"
    )
    credentials = SWEEP.operator_credentials(
        auth_scope="domain", domain="CORP", creds_path=str(creds_file)
    )
    assert len(credentials) == 2
    out = tmp_path / "out"
    inventory = _inventory(
        out / "discovery" / "inventory.json", [("192.0.2.20", 22, "ssh")]
    )
    calls = []

    def executor(cell):
        calls.append(cell)
        _write_meta(cell, "AUTH_FAIL")

    summary = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=credentials,
        threshold=5, max_waves=4, executor=executor,
    ).run()

    assert len(calls) == 2
    assert len({cell.credential.cred_id for cell in calls}) == 2
    assert len({cell.artifact_dir for cell in calls}) == 2
    assert summary["waves"] == 1


def test_rediscover_unions_only_in_scope_host_for_later_wave(tmp_path):
    out = tmp_path / "out"
    inventory = _inventory(
        out / "discovery" / "inventory.json", [("192.0.2.1", 22, "ssh")]
    )
    calls = []

    def executor(cell):
        calls.append(cell)
        _write_meta(cell, "OK")

    def rediscoverer(wave):
        assert wave >= 1
        return {
            "hosts": [{"ip": "192.0.2.2"}, {"ip": "198.51.100.9"}],
            "entries": [
                {"ip": "192.0.2.2", "port": 22, "proto": "tcp", "state": "open",
                 "service": "ssh", "categories": ["ssh"]},
                {"ip": "198.51.100.9", "port": 22, "proto": "tcp", "state": "open",
                 "service": "ssh", "categories": ["ssh"]},
            ],
        }

    summary = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory,
        credentials=[_credential("operator", "Operator-Secret!")], threshold=10,
        max_waves=5, executor=executor, rediscoverer=rediscoverer,
        authorized_scope=SWEEP.AuthorizedScope.from_target(
            "192.0.2.0/30", "cidr", {"192.0.2.1"}
        ),
    ).run()

    assert [cell.host.name for cell in calls] == ["192.0.2.1", "192.0.2.2"]
    assert "192.0.2.2" in summary["discovered"]
    assert "198.51.100.9" not in summary["discovered"]
    assert summary["rediscovery_rejected"] == ["198.51.100.9"]


def test_sweep_summary_is_rendered_in_existing_report(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "sweep-summary.json").write_text(json.dumps({
        "schema": "sweep-summary-1", "waves": 3,
        "owned_per_wave": [
            {"wave": 1, "hosts": ["192.0.2.10"]},
            {"wave": 2, "hosts": ["192.0.2.11"]},
            {"wave": 3, "hosts": []},
        ],
        "propagated_cred_count": 2,
        "lockout_halted_accounts": [
            {"auth_scope": "domain", "account": "corp\\halted"}
        ],
        "owned": ["192.0.2.10", "192.0.2.11"],
        "discovered": ["192.0.2.10", "192.0.2.11"],
        "rediscovery_rejected": [],
    }), encoding="utf-8")
    report = _load(REPORT_PATH, "aranum_report_sweep_summary_tests")

    summary = report._summary([], out)
    markdown = report.render_markdown(
        [], summary, "fixture", report.Redactor(False), None
    )

    assert "## Sweep recursion" in markdown
    assert "**Waves completed**: 3" in markdown
    assert "wave 3: none" in markdown


def _tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        digest.update(str(path.relative_to(root)).encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _exercise_single_pass(module, root: Path):
    module.OUTPUTS_DIR = root / "outputs"

    class DiscoveryError(RuntimeError):
        pass

    class Discover:
        @staticmethod
        def classify_input(_target, _kind):
            return "nmap"

        @staticmethod
        def discover(_target, outdir, _kind, _nmap_args, _ports, _top_ports):
            return _inventory(
                Path(outdir) / "discovery" / "inventory.json",
                [("192.0.2.40", 22, "ssh")],
            )

    Discover.DiscoveryError = DiscoveryError

    commands = []

    def run(command, **_kwargs):
        commands.append([str(item) for item in command])
        output = Path(command[command.index("-o") + 1])
        output.mkdir(parents=True, exist_ok=True)
        (output / "single-pass.bin").write_bytes(b"S2-single-pass\x00fixture\n")
        return types.SimpleNamespace(returncode=0)

    def report(outdir, _session, _dirs, _serve, _prior):
        (Path(outdir) / "report.md").write_bytes(b"# deterministic report\n")
        return 0

    module._load_sweep_discover = lambda: Discover
    module.build_command = lambda command, args: [command, *map(str, args)]
    module.subprocess = types.SimpleNamespace(run=run)
    module._run_report_chain = report
    rc = module._run_sweep([
        "fixture.nmap", "--input-kind", "nmap", "-u", "operator",
        "-p", "Operator-Secret!", "--auth-scope", "domain", "-d", "CORP",
    ], "byte-identical")
    assert rc == 0
    return _tree_digest(root), commands


def test_propagate_off_is_byte_identical_to_s2_tip(tmp_path):
    baseline_source = subprocess.check_output(
        ["git", "show", f"{BASE_SHA}:aranum.py"], cwd=REPO, text=True
    )
    baseline_path = tmp_path / "baseline" / "aranum.py"
    baseline_path.parent.mkdir()
    baseline_path.write_text(baseline_source, encoding="utf-8")
    baseline = _load(baseline_path, "aranum_s2_tip_for_byte_identity")
    current = _load(ARANUM_PATH, "aranum_s3_for_byte_identity")

    baseline_digest, baseline_commands = _exercise_single_pass(
        baseline, tmp_path / "base-run"
    )
    current_digest, current_commands = _exercise_single_pass(
        current, tmp_path / "current-run"
    )

    def normalized(commands, root):
        return [[arg.replace(str(root), "<ROOT>") for arg in command]
                for command in commands]

    assert baseline_digest == current_digest
    assert normalized(baseline_commands, tmp_path / "base-run") == normalized(
        current_commands, tmp_path / "current-run"
    )
    assert not (tmp_path / "current-run" / "outputs" / "byte-identical"
                / "raw" / "sweep-state.json").exists()

