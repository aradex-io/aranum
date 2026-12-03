#!/usr/bin/env python3
"""Hermetic crash/resume tests for the S3 attempt journal."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest


REPO = Path(__file__).resolve().parents[2]
SWEEP_PATH = REPO / "aranumtoolkit" / "network" / "sweep.py"


def _load():
    spec = importlib.util.spec_from_file_location("aranum_sweep_resume_tests", SWEEP_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


SWEEP = _load()


def _inventory(path: Path, hosts=("192.0.2.50", "192.0.2.51")) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "hosts": [{"ip": host} for host in hosts],
        "entries": [{
            "ip": host, "port": 22, "proto": "tcp", "state": "open",
            "service": "ssh", "categories": ["ssh"],
        } for host in hosts],
    }), encoding="utf-8")
    return path


def _credential(user="operator", secret="Operator-Secret!"):
    return SWEEP.operator_credentials(
        user=user, password=secret, domain="CORP",
        auth_scope="domain",
    )[0]


def _meta(cell, status):
    cell.artifact_dir.mkdir(parents=True, exist_ok=False)
    (cell.artifact_dir / "linenum.txt").write_text("fixture\n", encoding="utf-8")
    (cell.artifact_dir / "_meta.json").write_text(json.dumps({
        "host": cell.host.name, "user": cell.credential.user,
        "port": 22, "transport": cell.transport, "status": status,
        "fail_reason": "", "artifact_id": "fixture",
    }), encoding="utf-8")


class SimulatedCrash(RuntimeError):
    pass


def _completed_auth_fail_journal(tmp_path, hosts=("192.0.2.50",)):
    out = tmp_path / "out"
    inventory = _inventory(out / "discovery" / "inventory.json", hosts=hosts)
    credential = _credential()
    SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[credential],
        threshold=20, max_waves=1,
        executor=lambda cell: _meta(cell, "AUTH_FAIL"),
    ).run()
    return out, inventory, credential, out / "sweep-state.json"


def test_structural_journal_deleted_reservation_fails_closed(tmp_path):
    out, inventory, credential, state_path = _completed_auth_fail_journal(tmp_path)
    state = json.loads(state_path.read_text(encoding="utf-8"))
    del state["attempts"][0]
    state_path.write_text(json.dumps(state), encoding="utf-8")

    with pytest.raises(SWEEP.CorruptStateError, match="--reset"):
        SWEEP.SweepEngine(
            out_dir=out, inventory_path=inventory, credentials=[credential],
            threshold=20, max_waves=1,
        )


def test_structural_journal_rekeyed_reservation_fails_closed(tmp_path):
    out = tmp_path / "out"
    hosts = ("192.0.2.50", "192.0.2.51")
    inventory = _inventory(out / "discovery" / "inventory.json", hosts=hosts)
    credential = _credential()
    with pytest.raises(SimulatedCrash):
        SWEEP.SweepEngine(
            out_dir=out, inventory_path=inventory, credentials=[credential],
            threshold=20, max_waves=1,
            executor=lambda _cell: (_ for _ in ()).throw(
                SimulatedCrash("crash after reservation")
            ),
        ).run()

    state_path = out / "sweep-state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    entry = state["attempts"][0]
    entry["host"] = hosts[1]
    digest = hashlib.sha256(json.dumps([
        entry["cred_id"], entry["host"], entry["transport"],
    ], separators=(",", ":")).encode()).hexdigest()[:24]
    entry["artifact_dir"] = (
        Path("propagation") / state["run_id"]
        / f"wave-{entry['wave']:02d}" / f"cell-{digest}"
    ).as_posix()
    state_path.write_text(json.dumps(state), encoding="utf-8")

    with pytest.raises(SWEEP.CorruptStateError, match="--reset"):
        SWEEP.SweepEngine(
            out_dir=out, inventory_path=inventory, credentials=[credential],
            threshold=20, max_waves=1,
        )


def test_structural_journal_duplicate_reservation_fails_closed(tmp_path):
    out, inventory, credential, state_path = _completed_auth_fail_journal(tmp_path)
    state = json.loads(state_path.read_text(encoding="utf-8"))
    duplicate = dict(state["attempts"][0])
    duplicate["prev"] = state["attempts"][0]["self"]
    duplicate["self"] = SWEEP.SweepJournal._entry_hash(duplicate)
    state["attempts"].append(duplicate)
    state["reservations_charged"] += 1
    state["chain_count"] += 1
    state["last_hash"] = duplicate["self"]
    state_path.write_text(json.dumps(state), encoding="utf-8")

    with pytest.raises(SWEEP.CorruptStateError, match="--reset"):
        SWEEP.SweepEngine(
            out_dir=out, inventory_path=inventory, credentials=[credential],
            threshold=20, max_waves=1,
        )


def test_structural_journal_untampered_resume_is_valid(tmp_path):
    out, inventory, credential, state_path = _completed_auth_fail_journal(tmp_path)
    state = json.loads(state_path.read_text(encoding="utf-8"))

    assert state["reservations_charged"] == len(state["attempts"]) == 1
    assert state["chain_count"] == len(state["attempts"])
    assert state["last_hash"] == state["attempts"][-1]["self"]
    assert {"prev", "self"} <= state["attempts"][0].keys()

    calls = []
    summary = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[credential],
        threshold=20, max_waves=1,
        executor=lambda cell: calls.append(cell),
    ).run()

    assert calls == []
    assert summary["owned"] == []


def test_pre_dispatch_journal_resume_does_not_resend_completed_or_reserved_cell(tmp_path):
    out = tmp_path / "out"
    inventory = _inventory(out / "discovery" / "inventory.json")
    first_calls = []

    def crashing(cell):
        first_calls.append(cell.host.name)
        if cell.host.name.endswith("50"):
            _meta(cell, "OK")
            return
        raise SimulatedCrash("power loss after reservation")

    with pytest.raises(SimulatedCrash):
        SWEEP.SweepEngine(
            out_dir=out, inventory_path=inventory, credentials=[_credential()],
            threshold=3, max_waves=4, executor=crashing,
        ).run()
    state = json.loads((out / "sweep-state.json").read_text(encoding="utf-8"))
    assert state["attempts"][0]["outcome"] == "OK"
    assert state["attempts"][1]["outcome"] is None

    resumed_calls = []

    def resumed_executor(cell):
        resumed_calls.append(cell.host.name)
        _meta(cell, "AUTH_FAIL")

    resumed = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory,
        credentials=[_credential(), _credential("pivot", "Pivot-Secret!")],
        threshold=3, max_waves=4,
        executor=resumed_executor,
    )
    summary = resumed.run()

    assert first_calls == ["192.0.2.50", "192.0.2.51"]
    assert resumed_calls == ["192.0.2.51"]
    assert summary["owned"] == ["192.0.2.50"]


def test_failure_counter_and_unresolved_reservation_restore_pessimistically(tmp_path):
    out = tmp_path / "out"
    inventory = _inventory(out / "discovery" / "inventory.json")

    def crashing(cell):
        if cell.host.name.endswith("50"):
            _meta(cell, "AUTH_FAIL")
            return
        raise SimulatedCrash("crash after second reservation")

    with pytest.raises(SimulatedCrash):
        SWEEP.SweepEngine(
            out_dir=out, inventory_path=inventory, credentials=[_credential()],
            threshold=3, executor=crashing,
        ).run()

    resumed = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[_credential()],
        threshold=3, executor=lambda _cell: pytest.fail("budget must be exhausted"),
    )
    assert resumed.accountant.failure_count(_credential().account_key) == 2
    assert resumed.accountant.reserve(_credential().account_key) is False
    resumed.run()


def test_corrupt_journal_refuses_until_explicit_reset(tmp_path):
    out = tmp_path / "out"
    inventory = _inventory(out / "discovery" / "inventory.json", hosts=())
    out.mkdir(parents=True, exist_ok=True)
    (out / "sweep-state.json").write_text("{ definitely-not-json", encoding="utf-8")

    with pytest.raises(SWEEP.CorruptStateError, match="pass --reset"):
        SWEEP.SweepEngine(
            out_dir=out, inventory_path=inventory, credentials=[_credential()],
            threshold=3,
        )

    engine = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[_credential()],
        threshold=3, reset=True,
    )
    summary = engine.run()
    assert summary["waves"] == 1


def test_finished_resume_skips_owned_host_without_extra_wave(tmp_path):
    out = tmp_path / "out"
    inventory = _inventory(
        out / "discovery" / "inventory.json", hosts=("192.0.2.60",)
    )
    calls = []

    def executor(cell):
        calls.append(cell.host.name)
        _meta(cell, "OK")

    first = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[_credential()],
        threshold=3, max_waves=5, executor=executor,
    ).run()
    assert first["waves"] == 2

    second_calls = []
    second = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[_credential()],
        threshold=3, max_waves=5,
        executor=lambda cell: second_calls.append(cell.host.name),
    ).run()

    assert calls == ["192.0.2.60"]
    assert second_calls == []
    assert second["waves"] == first["waves"]


@pytest.mark.parametrize("corruption", [
    "auth_scope", "transport", "outcome", "reserved", "owned", "discovered",
])
def test_semantically_corrupt_journal_refuses_until_reset(tmp_path, corruption):
    out = tmp_path / corruption
    inventory = _inventory(
        out / "discovery" / "inventory.json", hosts=("192.0.2.70",)
    )

    with pytest.raises(SimulatedCrash):
        SWEEP.SweepEngine(
            out_dir=out, inventory_path=inventory, credentials=[_credential()],
            threshold=3, executor=lambda _cell: (_ for _ in ()).throw(
                SimulatedCrash("crash after reservation")
            ),
        ).run()

    state_path = out / "sweep-state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    if corruption == "auth_scope":
        state["attempts"][0]["auth_scope"] = "planetary"
    elif corruption == "transport":
        state["attempts"][0]["transport"] = "telnet"
    elif corruption == "outcome":
        state["attempts"][0]["outcome"] = "SOME_NEW_SUCCESS"
    elif corruption == "reserved":
        state["attempts"][0]["reserved"] = "true"
    elif corruption == "owned":
        state["owned"] = ["192.0.2.70"]
    else:
        state["discovered"] = []
    state_path.write_text(json.dumps(state), encoding="utf-8")

    with pytest.raises(SWEEP.CorruptStateError, match="pass --reset"):
        SWEEP.SweepEngine(
            out_dir=out, inventory_path=inventory, credentials=[_credential()],
            threshold=3,
        )

    reset = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[_credential()],
        threshold=3, reset=True,
        executor=lambda cell: _meta(cell, "AUTH_FAIL"),
    )
    assert reset.run()["owned"] == []


def test_resume_reconciles_crash_after_ok_metadata_before_dispatch(tmp_path):
    out = tmp_path / "out"
    inventory = _inventory(
        out / "discovery" / "inventory.json", hosts=("192.0.2.80",)
    )

    def crash_after_meta(cell):
        _meta(cell, "OK")
        raise SimulatedCrash("power loss after metadata")

    with pytest.raises(SimulatedCrash):
        SWEEP.SweepEngine(
            out_dir=out, inventory_path=inventory, credentials=[_credential()],
            threshold=3, executor=crash_after_meta,
        ).run()

    calls = []
    resumed = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[_credential()],
        threshold=3, executor=lambda cell: calls.append(cell),
    )
    summary = resumed.run()

    assert calls == []
    assert summary["owned"] == ["192.0.2.80"]
    state = json.loads((out / "sweep-state.json").read_text(encoding="utf-8"))
    assert state["attempts"][0]["outcome"] == "OK"


def test_resume_reconciles_crash_after_lockout_metadata_before_dispatch(tmp_path):
    out = tmp_path / "out"
    inventory = _inventory(
        out / "discovery" / "inventory.json", hosts=("192.0.2.81",)
    )

    def crash_after_meta(cell):
        _meta(cell, "AUTH_LOCKOUT")
        raise SimulatedCrash("power loss after metadata")

    with pytest.raises(SimulatedCrash):
        SWEEP.SweepEngine(
            out_dir=out, inventory_path=inventory, credentials=[_credential()],
            threshold=10, executor=crash_after_meta,
        ).run()

    resumed = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[_credential()],
        threshold=10,
        executor=lambda _cell: pytest.fail("halted account must not be dispatched"),
    )
    summary = resumed.run()

    assert resumed.accountant.is_halted(_credential().account_key)
    assert summary["lockout_halted_accounts"] == [{
        "auth_scope": "domain", "account": "corp\\operator",
    }]


def test_second_run_on_same_output_tree_is_refused(tmp_path):
    out = tmp_path / "out"
    inventory = _inventory(
        out / "discovery" / "inventory.json", hosts=("192.0.2.82",)
    )
    entered = threading.Event()
    release = threading.Event()

    def blocking_executor(cell):
        entered.set()
        assert release.wait(timeout=5)
        _meta(cell, "AUTH_FAIL")

    first = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[_credential()],
        threshold=3, executor=blocking_executor,
    )
    with ThreadPoolExecutor(max_workers=1) as pool:
        running = pool.submit(first.run)
        assert entered.wait(timeout=5)
        try:
            with pytest.raises(SWEEP.SweepError, match="already active"):
                SWEEP.SweepEngine(
                    out_dir=out, inventory_path=inventory,
                    credentials=[_credential()], threshold=3,
                )
        finally:
            release.set()
        running.result(timeout=5)


def test_resume_does_not_expand_inventory_without_rediscover(tmp_path):
    out = tmp_path / "out"
    inventory = _inventory(
        out / "discovery" / "inventory.json", hosts=("192.0.2.90",)
    )
    SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[_credential()],
        threshold=20, executor=lambda cell: _meta(cell, "AUTH_FAIL"),
    ).run()

    _inventory(inventory, hosts=("192.0.2.90", "192.0.2.91"))
    calls = []

    def resumed_executor(cell):
        calls.append(cell.host.name)
        _meta(cell, "AUTH_FAIL")

    pivot = _credential("pivot", "Pivot-Secret!")
    summary = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory,
        credentials=[_credential(), pivot], threshold=20,
        executor=resumed_executor,
    ).run()

    assert "192.0.2.91" not in calls
    assert "192.0.2.91" not in summary["discovered"]

    rediscovered_calls = []

    def rediscovered_executor(cell):
        rediscovered_calls.append(cell.host.name)
        _meta(cell, "AUTH_FAIL")

    candidate = json.loads(inventory.read_text(encoding="utf-8"))
    summary = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory,
        credentials=[_credential(), pivot, _credential("next", "Next-Secret!")],
        threshold=20, executor=rediscovered_executor,
        rediscoverer=lambda _wave: candidate,
        authorized_scope=SWEEP.AuthorizedScope.from_target(
            "192.0.2.88/29", "cidr", {"192.0.2.90"}
        ),
    ).run()

    assert "192.0.2.91" in rediscovered_calls
    assert "192.0.2.91" in summary["discovered"]


def test_malformed_meta_stays_unresolved_and_never_marks_owned(tmp_path):
    out = tmp_path / "out"
    inventory = _inventory(
        out / "discovery" / "inventory.json", hosts=("192.0.2.92",)
    )

    def malformed(cell):
        cell.artifact_dir.mkdir(parents=True, exist_ok=False)
        (cell.artifact_dir / "_meta.json").write_text(json.dumps({
            "host": cell.host.name,
            "transport": cell.transport,
            "fail_reason": "status was lost",
        }), encoding="utf-8")

    engine = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[_credential()],
        threshold=3, executor=malformed,
    )
    with pytest.raises(SWEEP.SweepError, match="metadata"):
        engine.run()

    state = json.loads((out / "sweep-state.json").read_text(encoding="utf-8"))
    assert state["owned"] == []
    assert state["attempts"][0]["outcome"] is None


def test_dual_transport_cell_takes_two_reservations(tmp_path):
    out = tmp_path / "out"
    inventory = out / "discovery" / "inventory.json"
    inventory.parent.mkdir(parents=True)
    inventory.write_text(json.dumps({
        "hosts": [{"ip": "192.0.2.93"}],
        "entries": [
            {"ip": "192.0.2.93", "port": 5985, "proto": "tcp",
             "state": "open", "service": "winrm"},
            {"ip": "192.0.2.93", "port": 22, "proto": "tcp",
             "state": "open", "service": "ssh", "categories": ["ssh"]},
        ],
    }), encoding="utf-8")
    calls = []

    def executor(cell):
        calls.append(cell.transport)
        _meta(cell, "AUTH_FAIL")

    engine = SWEEP.SweepEngine(
        out_dir=out, inventory_path=inventory, credentials=[_credential()],
        threshold=3, executor=executor,
    )
    engine.run()

    assert calls == ["winrm", "ssh"]
    assert engine.accountant.failure_count(_credential().account_key) == 2
    state = json.loads((out / "sweep-state.json").read_text(encoding="utf-8"))
    assert [attempt["transport"] for attempt in state["attempts"]] == [
        "winrm", "ssh",
    ]
