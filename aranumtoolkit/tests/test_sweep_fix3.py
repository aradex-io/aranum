#!/usr/bin/env python3
"""Round-3 regressions for REVIEW-019.

The adapter tests execute local-enum.py and its real bulk/exec routing.  Fake
transport executables are placed on PATH so no network connection is opened.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import sys
import types
from pathlib import Path

import pytest


REPO = Path(__file__).resolve().parents[2]
SWEEP_PATH = REPO / "aranumtoolkit" / "network" / "sweep.py"
ARANUM_PATH = REPO / "aranum.py"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SWEEP = _load(SWEEP_PATH, "aranum_sweep_fix3_tests")


def _inventory(path: Path, entries: list[dict]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    hosts = sorted({str(entry["ip"]) for entry in entries})
    path.write_text(json.dumps({
        "hosts": [{"ip": host, "state": "up"} for host in hosts],
        "entries": entries,
    }), encoding="utf-8")
    return path


def _ssh_inventory(path: Path, host: str = "192.0.2.50") -> Path:
    return _inventory(path, [{
        "ip": host, "port": 22, "proto": "tcp", "state": "open",
        "service": "ssh", "product": "OpenSSH", "categories": ["ssh"],
    }])


def _smb_inventory(path: Path, host: str = "192.0.2.60") -> Path:
    return _inventory(path, [{
        "ip": host, "port": 445, "proto": "tcp", "state": "open",
        "service": "microsoft-ds", "product": "Microsoft Windows",
        "categories": ["smb"],
    }])


def _password_credential(user: str = "operator"):
    return SWEEP.operator_credentials(
        user=user, password="Operator-Secret!", domain="CORP",
        auth_scope="domain",
    )[0]


def _nthash_credential():
    return SWEEP.operator_credentials(
        user="hash-user", nthash="0123456789abcdef0123456789abcdef",
        domain="CORP", auth_scope="domain",
    )[0]


def _write_meta(cell, status: str) -> None:
    cell.artifact_dir.mkdir(parents=True, exist_ok=False)
    (cell.artifact_dir / "linenum.txt").write_text("fixture\n", encoding="utf-8")
    (cell.artifact_dir / "_meta.json").write_text(json.dumps({
        "host": cell.host.name,
        "user": cell.credential.user,
        "port": cell.host.ports.get(cell.transport, 22),
        "transport": cell.transport,
        "status": status,
        "fail_reason": "",
        "artifact_id": "fixture",
    }), encoding="utf-8")


def _make_executable(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/usr/bin/env bash\nset -u\n" + body, encoding="utf-8")
    path.chmod(0o700)
    return path


def test_known_outcome_journal_edit_is_refused(tmp_path):
    out = tmp_path / "out"
    inventory = _ssh_inventory(out / "discovery" / "inventory.json")
    credential = _password_credential()
    SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[credential],
        threshold=3, max_waves=1,
        executor=lambda cell: _write_meta(cell, "AUTH_FAIL"),
    ).run()

    state_path = out / "sweep-state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    assert state["attempts"][0]["outcome"] == "AUTH_FAIL"
    state["attempts"][0]["outcome"] = "UNREACHABLE"
    state_path.write_text(json.dumps(state), encoding="utf-8")

    with pytest.raises(SWEEP.CorruptStateError, match="--reset"):
        SWEEP.SweepEngine(
            out_dir=out, inventory_path=inventory, credentials=[credential],
            threshold=3, max_waves=1,
        )


def test_journal_account_must_match_credential_identity(tmp_path):
    out = tmp_path / "out"
    inventory = _ssh_inventory(out / "discovery" / "inventory.json")
    credential = _password_credential()
    SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[credential],
        threshold=3, max_waves=1,
        executor=lambda cell: _write_meta(cell, "AUTH_FAIL"),
    ).run()

    state_path = out / "sweep-state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    state["attempts"][0]["account"] = "CORP\\tampered"
    state_path.write_text(json.dumps(state), encoding="utf-8")

    with pytest.raises(SWEEP.CorruptStateError, match="--reset"):
        SWEEP.SweepEngine(
            out_dir=out, inventory_path=inventory, credentials=[credential],
            threshold=3, max_waves=1,
        )


def test_real_linux_propagation_adapter_authenticates_once_and_stamps_transport(
        tmp_path, monkeypatch):
    fake_bin = tmp_path / "bin"
    auth_log = tmp_path / "ssh-auth.log"
    _make_executable(fake_bin / "ssh", """
printf 'ssh-auth\\n' >> "$ARANUM_AUTH_LOG"
cat >/dev/null
exit 0
""")
    monkeypatch.setenv("ARANUM_AUTH_LOG", str(auth_log))
    monkeypatch.setenv("PATH", str(fake_bin) + os.pathsep + os.environ["PATH"])

    key = tmp_path / "id_ed25519"
    key.write_text("fake-private-key\n", encoding="utf-8")
    credential = SWEEP.operator_credentials(
        user="operator", key=str(key), domain="CORP", auth_scope="domain",
    )[0]
    cell = SWEEP.Cell(
        wave=1,
        credential=credential,
        host=SWEEP.Host("192.0.2.70", "linux", {"ssh": 22}),
        transport="ssh",
        artifact_dir=tmp_path / "cell",
    )

    SWEEP.LocalEnumCellExecutor(connect_timeout=1, host_timeout=10)(cell)

    assert auth_log.read_text(encoding="utf-8").splitlines() == ["ssh-auth"]
    meta, _artifact = SWEEP._ingest_meta(cell)
    assert meta["transport"] == "ssh"
    assert SWEEP._outcome(meta, "ssh") == "OK"
    without_transport = dict(meta)
    without_transport.pop("transport")
    with pytest.raises(SWEEP.SweepError, match="transport"):
        SWEEP._outcome(without_transport, "ssh")


def test_nthash_without_exec_gate_warns_per_credential(tmp_path, capsys):
    out = tmp_path / "out"
    inventory = _smb_inventory(out / "discovery" / "inventory.json")
    credential = _nthash_credential()

    SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[credential],
        threshold=3, max_waves=1,
        executor=lambda _cell: pytest.fail("NT hash must not route without exec consent"),
    ).run()

    warning = capsys.readouterr().err
    assert credential.cred_id in warning
    assert "NT-hash" in warning
    assert "--win-exec" in warning
    assert "--use-smb-admin" in warning


def test_nthash_routes_through_real_exec_adapter_when_gated(tmp_path, monkeypatch):
    fake_bin = tmp_path / "bin"
    auth_log = tmp_path / "exec-auth.log"
    _make_executable(fake_bin / "impacket-wmiexec", """
printf 'exec-auth\\n' >> "$ARANUM_AUTH_LOG"
printf '%s\\n' '== aranum compact probe (windows) =='
printf '%s\\n' '== aranum compact probe end =='
exit 0
""")
    monkeypatch.setenv("ARANUM_AUTH_LOG", str(auth_log))
    monkeypatch.setenv("PATH", str(fake_bin) + os.pathsep + os.environ["PATH"])

    out = tmp_path / "out"
    inventory = _smb_inventory(out / "discovery" / "inventory.json")
    credential = _nthash_credential()
    summary = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[credential],
        threshold=3, max_waves=1,
        transports=SWEEP.parse_transports(
            "auto", win_exec="wmiexec", use_smb_admin=True,
        ),
        executor=SWEEP.LocalEnumCellExecutor(connect_timeout=1, host_timeout=10),
    ).run()

    assert auth_log.read_text(encoding="utf-8").splitlines() == ["exec-auth"]
    assert summary["owned"] == ["192.0.2.60"]
    state = json.loads((out / "sweep-state.json").read_text(encoding="utf-8"))
    assert state["attempts"][0]["transport"] == "wmiexec"
    meta_files = list((out / "propagation").rglob("_meta.json"))
    assert len(meta_files) == 1
    assert json.loads(meta_files[0].read_text(encoding="utf-8"))["transport"] == "wmiexec"


def test_cli_run_lock_remains_held_during_report_chain(tmp_path, monkeypatch):
    aranum = _load(ARANUM_PATH, "aranum_fix3_lock_tests")
    out = tmp_path / "out"

    class DiscoveryError(RuntimeError):
        pass

    class Discover:
        @staticmethod
        def classify_input(_target, _kind):
            return "nmap"

        @staticmethod
        def discover(_target, outdir, _kind, _nmap_args, _ports, _top_ports):
            return _inventory(Path(outdir) / "discovery" / "inventory.json", [])

    Discover.DiscoveryError = DiscoveryError
    monkeypatch.setattr(aranum, "_load_sweep_engine", lambda: SWEEP)
    monkeypatch.setattr(
        aranum, "_load_sweep_harvest",
        lambda: types.SimpleNamespace(harvest_tree=lambda _root: []),
    )
    observed = {}

    def report(_outdir, _session, _dirs, _serve, _prior):
        try:
            with SWEEP.SweepRunLock(out / "sweep.lock"):
                observed["held"] = False
        except SWEEP.SweepError:
            observed["held"] = True
        return 0

    monkeypatch.setattr(aranum, "_run_report_chain", report)
    options = types.SimpleNamespace(
        target="fixture.nmap", input_kind="nmap", nmap_args=None, ports=None,
        reset=False, user="operator", password="Operator-Secret!", key=None,
        nthash=None, domain="CORP", auth_scope="domain", local_auth=False,
        creds=None, rediscover=False, with_battery=False, ad=False,
        connect_timeout=1, host_timeout=10, lockout_threshold=3,
        max_waves=1, propagate_harvested=False, transport="ssh",
        win_exec=None, use_smb_admin=False, serve=False,
    )

    rc = aranum._run_propagating_sweep(
        options, "fixture", {"reports": tmp_path / "reports"}, out, None, Discover,
    )

    assert rc == 0
    assert observed == {"held": True}


def test_resume_repairs_finalized_owned_state_missing_materialization(tmp_path):
    out = tmp_path / "out"
    inventory = _ssh_inventory(
        out / "discovery" / "inventory.json", host="192.0.2.80"
    )
    credential = _password_credential()
    SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[credential],
        threshold=3, max_waves=1,
        executor=lambda cell: _write_meta(cell, "OK"),
    ).run()

    materialized = list((out / "linux").glob("owned-*"))
    assert len(materialized) == 1
    shutil.rmtree(materialized[0])
    assert list((out / "linux").glob("owned-*")) == []

    summary = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[credential],
        threshold=3, max_waves=1,
        executor=lambda _cell: pytest.fail("finalized reservation must not resend"),
    ).run()

    repaired = list((out / "linux").glob("owned-*"))
    assert summary["owned"] == ["192.0.2.80"]
    assert len(repaired) == 1
    assert (repaired[0] / "_meta.json").is_file()
