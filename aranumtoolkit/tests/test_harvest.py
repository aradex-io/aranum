#!/usr/bin/env python3
"""Adversarial producer-to-consumer tests for PLAN-003 S2 harvesting."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import re
import shlex
import stat
import subprocess
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]
HARVEST_PATH = REPO / "aranumtoolkit" / "network" / "harvest.py"
BULK = REPO / "aranumtoolkit" / "network" / "bulk-enum-linux.sh"
KEY_COLLECTOR = REPO / "standalones" / "linux" / "key-harvest.sh"
CREDS_COLLECTOR = REPO / "standalones" / "linux" / "creds-hunt.sh"
PASSWORD_COLLECTOR = REPO / "standalones" / "passwords" / "password-scrape.sh"


def _load_harvester():
    spec = importlib.util.spec_from_file_location("aranum_harvest_tests", HARVEST_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _record(secret: str | bytes, **updates) -> dict:
    secret_bytes = secret.encode() if isinstance(secret, str) else secret
    record = {
        "schema": "harvest-1", "kind": "password",
        "user": "alice", "principal": "alice", "auth_scope": "local",
        "domain": "", "authority": "fixture-host",
        "credential_type": "os-auth", "os_auth_proof": "ssh-command",
        "secret_b64": base64.b64encode(secret_bytes).decode("ascii"),
        "source_host": "fixture-host", "source_path": "/home/alice/.bash_history",
        "confidence": "high", "bound": True,
    }
    record.update(updates)
    return record


def _run_collector(script: Path, args: list[str], stream: Path,
                   env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    stream.parent.mkdir(parents=True, exist_ok=True)
    with stream.open("ab", buffering=0) as harvest_out:
        collector_env = {
            **os.environ, **env,
            "ARANUM_HARVEST_FD": str(harvest_out.fileno()),
            "ARANUM_HARVEST_PREFIX": "",
            "ARANUM_SOURCE_HOST": "fixture-host",
        }
        return subprocess.run(
            ["bash", str(script), *args], text=True, capture_output=True,
            timeout=30, env=collector_env, pass_fds=(harvest_out.fileno(),),
        )


def _decode_ref(record: dict, root: Path) -> bytes:
    ref = record["secret_ref"]
    if ref.startswith("base64:"):
        return base64.b64decode(ref.removeprefix("base64:"), validate=True)
    return (root / "harvested" / ref).read_bytes()


def _payload(tmp_path: Path) -> str:
    targets = tmp_path / "targets.txt"
    targets.write_text("operator@192.0.2.10\n", encoding="utf-8")
    out = tmp_path / "payload-out"
    proc = subprocess.run(
        ["bash", str(BULK), "--targets", str(targets), "-o", str(out),
         "--dry-run", "--no-preflight", "--with-battery"],
        text=True, capture_output=True, timeout=30,
        env={**os.environ, "NO_COLOR": "1"},
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return (out / "_payload.sh").read_text(encoding="utf-8")


def test_real_collectors_store_untrusted_shapes_and_contain_every_secret(tmp_path):
    fixture = tmp_path / "fixture-root"
    key_path = fixture / "home" / "alice" / ".ssh" / "id_ed25519"
    log_path = fixture / "var" / "log" / "auth.log"
    config_path = fixture / "etc" / "sample-app.conf"
    key_path.parent.mkdir(parents=True)
    log_path.parent.mkdir(parents=True)
    config_path.parent.mkdir(parents=True)

    key = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAA\n"
        "multiline-fixture-body\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
    )
    log_password = "Log|Pass!"
    orphan = "Orphan|Token!"
    service_password = "Config|Pass"
    nthash = "0123456789abcdef0123456789ABCDEF"
    key_path.write_text(key, encoding="utf-8")
    log_path.write_text(
        f"sshpass -p {log_password} ssh alice@fixture-host\n"
        f"PASSWORD={orphan}\n",
        encoding="utf-8",
    )
    config_path.write_text(
        f"database_url=postgresql://svc:{service_password}@localhost/app\n"
        f"auth_scope=domain principal=CORP\\hashsvc nthash={nthash}\n",
        encoding="utf-8",
    )

    out = tmp_path / "sweep"
    host = out / "linux" / "fixture-host"
    stream = host / "_harvest.jsonl"
    collector_env = {"ARANUM_FS_ROOT": str(fixture)}

    key_run = _run_collector(KEY_COLLECTOR, ["--root", str(fixture)], stream, collector_env)
    assert key_run.returncode == 0, key_run.stdout + key_run.stderr
    password_run = _run_collector(
        PASSWORD_COLLECTOR,
        ["--battery-safe", "--secrets-only", "--context", "--no-summary", str(log_path)],
        stream, collector_env,
    )
    assert password_run.returncode == 1, password_run.stdout + password_run.stderr
    creds_run = _run_collector(
        CREDS_COLLECTOR,
        ["--battery-safe", "--paths", str(fixture / "etc")],
        stream, collector_env,
    )
    assert creds_run.returncode == 0, creds_run.stdout + creds_run.stderr
    creds_repeat = _run_collector(
        CREDS_COLLECTOR,
        ["--battery-safe", "--paths", str(fixture / "etc")],
        stream, collector_env,
    )
    assert creds_repeat.returncode == 0, creds_repeat.stdout + creds_repeat.stderr

    # Battery-safe ordinary output is provenance-only.
    for secret in (log_password, orphan, service_password, nthash):
        assert secret not in password_run.stdout + creds_run.stdout

    linenum = host / "linenum.txt"
    linenum.write_text(
        key_run.stdout + password_run.stdout + creds_run.stdout + key
        + log_password + "\n" + orphan + "\n" + service_password + "\n" + nthash + "\n",
        encoding="utf-8",
    )

    harvest = _load_harvester()
    records = harvest.harvest_tree(out)
    exact = {
        (r["kind"], r["account"], r["principal"], r["auth_scope"],
         r["domain"], r["authority"], r["secret"])
        for r in records
    }
    assert exact == {
        ("key", "alice", "alice", "local", "", "fixture-host", key),
        ("password", "alice", "alice", "unknown", "", "", log_password),
        ("password", "", "", "unknown", "", "", orphan),
        ("password", "svc", "svc", "unknown", "", "", service_password),
        ("nthash", "hashsvc", "CORP\\hashsvc", "domain", "CORP", "CORP", nthash),
    }
    assert all(r["usable"] is False and r["bound"] is False
               and r["evidence_only"] is True for r in records)

    store = out / "harvested" / "creds.jsonl"
    evidence_path = out / "harvested" / "evidence.jsonl"
    stored = [json.loads(line) for line in store.read_text().splitlines()]
    evidence = [json.loads(line) for line in evidence_path.read_text().splitlines()]
    assert len(stored) == 2
    assert len(evidence) == 3
    assert any(r["account"] == "svc" and not r["authority"]
               and _decode_ref(r, out) == service_password.encode() for r in evidence)
    assert any(_decode_ref(r, out) == orphan.encode() for r in evidence)
    assert all(r["evidence_only"] is True and r["usable"] is False
               and r["bound"] is False for r in [*stored, *evidence])
    assert next(r for r in stored if r["auth_scope"] == "domain")["domain"] == "CORP"
    assert all("credential_type" not in r and "os_auth_proof" not in r
               for r in [*stored, *evidence])

    assert stat.S_IMODE(out.stat().st_mode) == 0o700
    assert stat.S_IMODE(store.stat().st_mode) == 0o600
    key_files = list((out / "harvested" / "keys").iterdir())
    assert len(key_files) == 1
    assert stat.S_IMODE(key_files[0].stat().st_mode) == 0o600

    ordinary = linenum.read_bytes() + stream.read_bytes()
    for secret in (key.encode(), log_password.encode(), orphan.encode(),
                   service_password.encode(), nthash.encode()):
        assert secret not in ordinary
        assert base64.b64encode(secret) not in ordinary
    assert b"harvest-1-redacted" in stream.read_bytes()

    records_again = harvest.harvest_tree(out)
    assert {(r["kind"], r["principal"], r["secret"]) for r in records_again} == {
        (r["kind"], r["principal"], r["secret"]) for r in records
    }


def test_service_credential_claiming_bound_is_forced_to_evidence(tmp_path):
    out = tmp_path / "service"
    stream = out / "host" / "_harvest.jsonl"
    stream.parent.mkdir(parents=True)
    service = _record(
        "DbPass!", user="svc", principal="svc", auth_scope="local",
        authority="fixture-host", credential_type="service",
        os_auth_proof="explicit-os-map", source_path="/etc/app.conf", bound=True,
    )
    stream.write_text(json.dumps(service) + "\n", encoding="utf-8")
    harvest = _load_harvester()
    records = harvest.harvest_tree(out)
    assert len(records) == 1
    assert records[0]["usable"] is False
    assert records[0]["account"] == "svc"
    assert records[0]["authority"] == ""
    evidence = [json.loads(line) for line in
                (out / "harvested" / "evidence.jsonl").read_text().splitlines()]
    assert len(evidence) == 1
    assert evidence[0]["bound"] is False
    assert evidence[0]["auth_scope"] == "unknown"
    assert evidence[0]["usable"] is False
    assert "credential_type" not in evidence[0]


def test_bad_rows_are_isolated_valid_row_is_evidence_and_redaction_runs(tmp_path):
    out = tmp_path / "isolation"
    stream = out / "host" / "_harvest.jsonl"
    stream.parent.mkdir(parents=True)
    bad_rows = [
        _record("wrong-type", kind=[]),
        _record("blank-host", source_host=" \t"),
        _record("unicode-control", source_path="/tmp/ali\u202ece"),
        _record("bad-base64", secret_b64="not+base64!"),
        _record("surrogate", kind="\ud800"),
    ]
    valid = _record("Valid|Pass!")
    stream.write_text("".join(json.dumps(row) + "\n" for row in [*bad_rows, valid]),
                      encoding="utf-8")
    ordinary = out / "host" / "linenum.txt"
    ordinary.write_text("Valid|Pass!\n", encoding="utf-8")

    harvest = _load_harvester()
    records = harvest.harvest_tree(out)
    assert [r["secret"] for r in records] == ["Valid|Pass!"]
    assert records[0]["usable"] is False
    assert "Valid|Pass!" not in ordinary.read_text()
    assert b"harvest-1-redacted" in stream.read_bytes()


def test_link_safe_key_store_temp_and_hardlinked_artifact(tmp_path, monkeypatch):
    out = tmp_path / "links"
    stream = out / "host" / "_harvest.jsonl"
    harvested = out / "harvested"
    keys = harvested / "keys"
    stream.parent.mkdir(parents=True)
    keys.mkdir(parents=True)
    key = (
        b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
        b"b3BlbnNzaC1rZXktdjEAAAAA\n"
        b"link-fixture-body\n"
        b"-----END OPENSSH PRIVATE KEY-----\n"
    )
    record = _record(
        key, kind="key", os_auth_proof="ssh-private-key-path",
        source_path="/home/alice/.ssh/id_ed25519",
    )
    stream.write_text(json.dumps(record) + "\n", encoding="utf-8")

    key_victim = tmp_path / "key-victim"
    key_victim.write_bytes(b"DO-NOT-TOUCH-KEY")
    digest = hashlib.sha256(key).hexdigest()
    (keys / digest).symlink_to(key_victim)

    store_victim = tmp_path / "store-victim"
    store_victim.write_bytes(b"DO-NOT-TOUCH-STORE")
    (harvested / "creds.jsonl").symlink_to(store_victim)

    temp_victim = tmp_path / "temp-victim"
    temp_victim.write_bytes(b"DO-NOT-TOUCH-TEMP")
    predictable = harvested / f".creds.jsonl.{os.getpid()}.0.{'00' * 16}.tmp"
    predictable.symlink_to(temp_victim)

    outside = tmp_path / "outside-hardlink"
    outside.write_bytes(b"prefix Link|Pass! suffix")
    ordinary = out / "host" / "linenum.txt"
    os.link(outside, ordinary)
    with stream.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(_record("Link|Pass!")) + "\n")

    harvest = _load_harvester()
    # Force the writer to select the attacker's pre-planted name first. O_EXCL
    # must reject it and retry without following or replacing the symlink.
    monkeypatch.setattr(harvest.os, "urandom", lambda size: b"\x00" * size)
    records = harvest.harvest_tree(out)
    assert {r["secret"] for r in records} == {
        key.decode(), "Link|Pass!",
    }
    assert all(r["usable"] is False for r in records)
    assert key_victim.read_bytes() == b"DO-NOT-TOUCH-KEY"
    assert store_victim.read_bytes() == b"DO-NOT-TOUCH-STORE"
    assert temp_victim.read_bytes() == b"DO-NOT-TOUCH-TEMP"
    assert predictable.is_symlink()
    assert not (keys / digest).is_symlink()
    assert (keys / digest).read_bytes() == key
    assert outside.read_bytes() == b"prefix Link|Pass! suffix"
    assert ordinary.stat().st_ino != outside.stat().st_ino
    assert b"Link|Pass!" not in ordinary.read_bytes()
    assert stat.S_IMODE(ordinary.stat().st_mode) == 0o600


def test_real_payload_splitter_chain_keeps_tagged_forgery_unusable(tmp_path):
    payload = _payload(tmp_path)
    match = re.search(
        r"^# >>> aranum battery segment: key-harvest\n(.*?)"
        r"^# <<< aranum battery segment: key-harvest$",
        payload, re.MULTILINE | re.DOTALL,
    )
    assert match is not None
    segment = match.group(1)
    tag_match = re.search(r'export ARANUM_HARVEST_PREFIX="([^"]+)"', segment)
    assert tag_match is not None
    tag = tag_match.group(1)

    fixture = tmp_path / "payload-fixture"
    key_path = fixture / "home" / "alice" / ".ssh" / "id_ed25519"
    key_path.parent.mkdir(parents=True)
    key = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAA\n"
        "payload-chain-body\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
    )
    key_path.write_text(key, encoding="utf-8")

    forged = _record(
        "Injected|Pass!", user="mallory", principal="CORP\\mallory",
        auth_scope="domain", domain="CORP", authority="CORP",
        credential_type="os-auth", os_auth_proof="explicit-os-map", bound=True,
    )
    untagged = _record("Stdout|Pass!", user="stdout", principal="CORP\\stdout")
    script = (
        f"printf '%s\\n' {shlex.quote(json.dumps(untagged))}\n"
        f"printf '%s\\n' {shlex.quote(tag + json.dumps(forged))} >&2\n"
        f"{segment}"
    )
    run = subprocess.run(
        ["bash", "-c", script], text=True, capture_output=True, timeout=30,
        env={**os.environ, "ARANUM_FS_ROOT": str(fixture),
             "ARANUM_SOURCE_HOST": "target-controlled-name"},
    )
    assert run.returncode == 0, run.stdout + run.stderr
    assert "Stdout|Pass!" not in run.stdout  # it is base64 in the forged JSON
    assert json.dumps(untagged) in run.stdout
    assert tag in run.stderr

    out = tmp_path / "payload-chain"
    host = out / "host"
    host.mkdir(parents=True)
    stdout_path = host / "linenum.txt"
    stderr_path = host / "linenum.err"
    stream = host / "_harvest.jsonl"
    stdout_path.write_text(run.stdout, encoding="utf-8")
    stderr_path.write_text(run.stderr, encoding="utf-8")

    harvest = _load_harvester()
    assert harvest.split_harvest_stream(
        stderr_path, stream, tag=tag, source_host="192.0.2.10"
    ) == 2
    split_records = [json.loads(line) for line in stream.read_text().splitlines()]
    assert all("credential_type" not in r and "os_auth_proof" not in r
               and "bound" not in r for r in split_records)
    records = harvest.harvest_tree(out)
    assert {(r["account"], r["source_host"], r["authority"]) for r in records} == {
        ("alice", "192.0.2.10", "192.0.2.10"),
        ("mallory", "192.0.2.10", "CORP"),
    }
    assert all(r["usable"] is False and r["bound"] is False for r in records)
    assert not any(r["account"] == "stdout" for r in records)
    assert json.dumps(untagged) in stdout_path.read_text()
    assert base64.b64encode(b"Injected|Pass!") not in stderr_path.read_bytes()
    assert base64.b64encode(b"Injected|Pass!") not in stream.read_bytes()


def test_splitter_discards_malformed_surrogate_and_odd_filename_records(tmp_path):
    harvest = _load_harvester()
    tag = "ARANUM-HARVEST-fixture:"
    source = tmp_path / "linenum.err"
    destination = tmp_path / "_harvest.jsonl"
    malformed_secret = base64.b64encode(b"Malformed|Pass!")
    odd_name_secret = base64.b64encode(b"OddName|Pass!")
    control_name_secret = base64.b64encode(b"ControlName|Pass!")
    surrogate = _record("Surrogate|Pass!", kind="\ud800")
    control_name = _record("ControlName|Pass!", source_path="/tmp/bad\u0001name")
    valid = _record("Valid|Pass!", principal="CORP\\alice")
    source.write_bytes(
        b"ssh warning retained\n"
        + tag.encode() + b'{"schema":"harvest-1","secret_b64":"'
        + malformed_secret + b'"\n'
        + tag.encode() + b'{"schema":"harvest-1","kind":"password",'
        + b'"source_path":"/tmp/\xff","secret_b64":"'
        + odd_name_secret + b'"}\n'
        + tag.encode() + json.dumps(control_name).encode() + b"\n"
        + tag.encode() + json.dumps(surrogate).encode() + b"\n"
        + tag.encode() + json.dumps(valid).encode() + b"\n"
    )

    assert harvest.split_harvest_stream(
        source, destination, tag=tag, source_host="192.0.2.10"
    ) == 1
    assert source.read_bytes() == b"ssh warning retained\n"
    split = destination.read_bytes()
    assert malformed_secret not in split
    assert odd_name_secret not in split
    assert control_name_secret not in split
    assert base64.b64encode(b"Surrogate|Pass!") not in split

    records = harvest.harvest_tree(tmp_path)
    assert len(records) == 1
    assert records[0]["secret"] == "Valid|Pass!"
    assert records[0]["usable"] is False


def test_base_collector_to_current_consumer_red_then_current_producer_green(tmp_path):
    base = subprocess.run(
        ["git", "show", "ec333ab:standalones/passwords/password-scrape.sh"],
        cwd=REPO, text=True, capture_output=True, check=True,
    ).stdout
    base_script = tmp_path / "password-scrape-base.sh"
    base_script.write_text(base, encoding="utf-8")
    base_script.chmod(0o700)
    history = tmp_path / "history"
    secret = "Mutation|Pass!"
    history.write_text(f"sshpass -p {secret} ssh alice@fixture-host\n", encoding="utf-8")

    base_run = subprocess.run(
        ["bash", str(base_script), "--secrets-only", "--context", "--no-summary",
         str(history)], text=True, capture_output=True, timeout=30,
    )
    assert base_run.returncode == 1
    assert secret in base_run.stdout

    harvest = _load_harvester()
    red_root = tmp_path / "red"
    red_stream = red_root / "host" / "_harvest.jsonl"
    red_stream.parent.mkdir(parents=True)
    red_stream.write_text(base_run.stdout, encoding="utf-8")
    red = harvest.harvest_tree(red_root)
    assert red == []

    green_root = tmp_path / "green"
    green_stream = green_root / "host" / "_harvest.jsonl"
    green_run = _run_collector(
        PASSWORD_COLLECTOR,
        ["--battery-safe", "--secrets-only", "--context", "--no-summary", str(history)],
        green_stream, {},
    )
    assert green_run.returncode == 1
    green = harvest.harvest_tree(green_root)
    assert [r["secret"] for r in green] == [secret]
    assert green[0]["usable"] is False
    print(
        "mutation falsifier: "
        f"RED base records={len(red)}; GREEN current evidence={len(green)} usable=0"
    )


def test_sweep_exposes_separate_harvested_propagation_gate():
    spec = importlib.util.spec_from_file_location("aranum_sweep_gate_tests", REPO / "aranum.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    options = module._sweep_parser().parse_args([
        "authorized-targets.txt", "--propagate-harvested",
    ])
    assert options.propagate_harvested is True


def test_malformed_tree_is_forgiving_and_yields_no_usable_creds(tmp_path):
    out = tmp_path / "bad-tree"
    stream = out / "host" / "_harvest.jsonl"
    stream.parent.mkdir(parents=True)
    stream.write_bytes(b"\xff\xfe\n{}\nnot-json\n")
    harvest = _load_harvester()
    assert harvest.harvest_tree(out) == []
    assert (out / "harvested" / "creds.jsonl").read_text() == ""
