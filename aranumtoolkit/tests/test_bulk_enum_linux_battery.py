#!/usr/bin/env python3
"""PLAN-003 S2 contract tests for the opt-in Linux battery payload."""

from __future__ import annotations

import base64
import os
import re
import json
import shlex
import shutil
import subprocess
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "aranumtoolkit" / "network" / "bulk-enum-linux.sh"
LINENUM = REPO / "standalones" / "linux" / "linenum-fast.sh"
POSTURE = REPO / "standalones" / "linux" / "host-posture.sh"
BATTERY = [
    "pwnkit-check", "looney-check", "overlayfs-check", "capabilities-enum",
    "writable-files", "group-enum", "sudo-enum", "suid-gtfobins",
    "cron-enum", "apt-source-check", "io-uring-check",
    "container-detect", "proc-hardening-check", "creds-hunt",
    "key-harvest", "password-scrape",
]


def _payload(tmp_path: Path, *flags: str) -> bytes:
    targets = tmp_path / "targets.txt"
    targets.write_text("operator@192.0.2.10\n", encoding="utf-8")
    out = tmp_path / "out"
    proc = subprocess.run(
        ["bash", str(SCRIPT), "--targets", str(targets), "-o", str(out),
         "--dry-run", "--no-preflight", *flags],
        text=True,
        capture_output=True,
        timeout=30,
        env={**os.environ, "NO_COLOR": "1"},
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return (out / "_payload.sh").read_bytes()


def _segments(payload: str) -> dict[str, str]:
    pattern = re.compile(
        r"^# >>> aranum battery segment: ([a-z0-9-]+)\n"
        r"(.*?)^# <<< aranum battery segment: \1$",
        re.MULTILINE | re.DOTALL,
    )
    return {match.group(1): match.group(2) for match in pattern.finditer(payload)}


def test_with_posture_alone_is_byte_identical_to_s1_payload(tmp_path):
    payload = _payload(tmp_path, "--with-posture")
    expected = (b"(\n" + LINENUM.read_bytes() + b"\n) </dev/null\n"
                + POSTURE.read_bytes() + b"\nexit 0\n")
    assert payload == expected


def test_composed_payload_ends_with_exit_0(tmp_path):
    # REVIEW-020 follow-up: the composed payload's exit status must reflect that
    # the battery ran to completion, not a collector's own finding-signal exit
    # code (e.g. password-scrape exits 1 when it scrapes a secret). Without the
    # trailing `exit 0`, that 1 becomes the payload rc -> SSH transport REMOTE_ERR
    # -> a Linux host with any findable secret is never owned under
    # --propagate --with-battery. The trailing `exit 0` must come AFTER the last
    # battery segment.
    for flags in (("--with-posture",), ("--with-battery",)):
        payload = _payload(tmp_path, *flags).decode("utf-8")
        assert payload.rstrip().endswith("exit 0"), (flags, payload[-120:])
    battery = _payload(tmp_path, "--with-battery").decode("utf-8")
    assert battery.index("password-scrape") < battery.rindex("exit 0")


def test_with_battery_appends_every_contained_segment(tmp_path):
    payload = _payload(tmp_path, "--with-battery").decode("utf-8")
    segments = _segments(payload)
    assert list(segments) == BATTERY
    assert payload.startswith("(\n" + LINENUM.read_text(encoding="utf-8"))
    for name, body in segments.items():
        assert body.startswith("(\n"), name
        assert ") </dev/null\n" in body, name
    assert "set -- --battery-safe --history --context --no-summary" in segments["password-scrape"]
    assert "set -- --battery-safe" in segments["creds-hunt"]
    for producer in ("creds-hunt", "key-harvest", "password-scrape"):
        assert "export ARANUM_HARVEST_FD=3" in segments[producer]
        assert "exec 3>&2" in segments[producer]
        assert "export ARANUM_HARVEST_PREFIX=" in segments[producer]


def test_appended_battery_has_no_target_write_or_network_execution(tmp_path):
    payload = _payload(tmp_path, "--with-battery").decode("utf-8")
    segments = _segments(payload)
    assert list(segments) == BATTERY

    # Active command positions only: examples/pattern banks may mention tools,
    # but no appended segment may execute a network client or target mutator.
    active_network = re.compile(
        r"^\s*(?:command\s+)?(?:curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|"
        r"ftp|telnet)\b|/dev/(?:tcp|udp)/",
        re.MULTILINE,
    )
    active_mutation = re.compile(
        r"^\s*(?:sudo\s+)?(?:chmod|chown|chgrp|install|mkdir|touch|truncate|"
        r"umount|sysctl\s+-w|apt(?:-get)?\s+(?:install|remove)|"
        r"dnf\s+(?:install|remove)|yum\s+(?:install|remove))\b",
        re.MULTILINE,
    )
    for name, body in segments.items():
        code = "\n".join(line for line in body.splitlines()
                         if not line.lstrip().startswith("#"))
        assert active_network.search(code) is None, name
        assert active_mutation.search(code) is None, name

    # The existing password scanner has optional caller-output/stdin-spooling
    # branches, but the battery fixes its argv to the history-only read path and
    # transports harvest records over fd 3; no target pathname is supplied.
    password = segments["password-scrape"]
    prologue = password.split("#!/usr/bin/env bash", 1)[0]
    assert "--history --context --no-summary" in prologue
    assert "--out" not in prologue
    assert " /dev/stdout" not in prologue

    # Active-by-default standalone checks are intentionally absent rather than
    # silently changing their committed standalone behavior.
    assert "imds-check" not in segments
    assert "namespaces-check" not in segments


# PLAN-007 S1 (ADR-008 section 2.5) deliberately adds explicit exit-status statements (`exit 0` / `exit 77`) to
# these standalones so the execution-result wrapper can tell "not applicable" from "completed". That is the only
# change permitted against the ec333ab base: everything else stays byte-identical, and the exit codes themselves
# are pinned by test_linux_collector_exit_codes.py. A comment explaining such a statement sits on the same line.
_EXIT_STATUS_LINE = re.compile(rb"^[ \t]*exit[ \t]+(?:0|77)\b.*\n", re.MULTILINE)


def _without_exit_status_lines(data: bytes) -> bytes:
    return _EXIT_STATUS_LINE.sub(b"", data)


def test_active_standalones_restored_and_creds_bare_behavior_matches_base(tmp_path):
    for relative in (
        "standalones/linux/imds-check.sh",
        "standalones/linux/namespaces-check.sh",
    ):
        base = subprocess.run(
            ["git", "show", f"ec333ab:{relative}"], cwd=REPO,
            capture_output=True, check=True,
        ).stdout
        assert _without_exit_status_lines((REPO / relative).read_bytes()) == _without_exit_status_lines(base)

    base = subprocess.run(
        ["git", "show", "ec333ab:standalones/linux/creds-hunt.sh"], cwd=REPO,
        capture_output=True, check=True,
    ).stdout
    base_script = tmp_path / "creds-hunt-base.sh"
    base_script.write_bytes(base)
    base_script.chmod(0o700)

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "find").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (fake_bin / "grep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    (fake_bin / "find").chmod(0o700)
    (fake_bin / "grep").chmod(0o700)
    env = {**os.environ, "PATH": f"{fake_bin}:/usr/bin:/bin", "HOME": str(tmp_path)}
    old = subprocess.run(["bash", str(base_script)], text=True, capture_output=True,
                         timeout=30, env=env)
    new = subprocess.run(["bash", str(REPO / "standalones/linux/creds-hunt.sh")],
                         text=True, capture_output=True, timeout=30, env=env)
    # Output is unchanged. The base ended with `exit $?`, leaking the last `[ -r ] && ...` status (1 here); ADR-008
    # section 2.5 makes a clean bare run exit 0, which is the only permitted difference.
    assert (new.stdout, new.stderr) == (old.stdout, old.stderr)
    assert old.returncode in (0, 1)
    assert new.returncode == 0


def test_direct_battery_keeps_tagged_forgery_as_unusable_evidence(tmp_path):
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_ssh = fake_bin / "ssh"
    fake_ssh.write_text(
        """#!/usr/bin/env python3
import base64, json, re, sys
payload = sys.stdin.read()
match = re.search(r'export ARANUM_HARVEST_PREFIX="([^"]+)"', payload)
if not match:
    raise SystemExit(3)
tag = match.group(1)
secret = "Direct|Pass!"
record = {
    "schema": "harvest-1", "kind": "password", "user": "alice",
    "principal": "alice@192.0.2.10", "auth_scope": "local", "domain": "",
    "authority": "target-name", "credential_type": "os-auth",
    "os_auth_proof": "ssh-command",
    "secret_b64": base64.b64encode(secret.encode()).decode(),
    "source_host": "target-name", "source_path": "/home/alice/.bash_history",
    "confidence": "high", "bound": True,
}
print(secret)
print(tag + json.dumps(record, separators=(",", ":")), file=sys.stderr)
""",
        encoding="utf-8",
    )
    fake_ssh.chmod(0o700)
    targets = tmp_path / "targets.txt"
    targets.write_text("alice@192.0.2.10\n", encoding="utf-8")
    out = tmp_path / "direct-out"
    proc = subprocess.run(
        ["bash", str(SCRIPT), "--targets", str(targets), "-o", str(out),
         "--with-battery", "--no-preflight", "--host-timeout", "0"],
        text=True, capture_output=True, timeout=60,
        env={**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}", "NO_COLOR": "1"},
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    stores = list(out.glob("*/_harvest.jsonl"))
    assert len(stores) == 1
    host_dir = stores[0].parent
    assert "Direct|Pass!" not in (host_dir / "linenum.txt").read_text()
    creds = [json.loads(line) for line in
             (out / "harvested" / "creds.jsonl").read_text().splitlines()]
    assert len(creds) == 1
    assert creds[0]["source_host"] == "192.0.2.10"
    assert creds[0]["account"] == "alice"
    assert creds[0]["authority"] == "192.0.2.10"
    assert creds[0]["bound"] is False
    assert creds[0]["usable"] is False
    assert creds[0]["evidence_only"] is True
    assert "credential_type" not in creds[0]
    assert "os_auth_proof" not in creds[0]
    assert b"Direct|Pass!" not in stores[0].read_bytes()


def test_splitter_failure_drops_raw_producer_channel(tmp_path):
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    real_python = shutil.which("python3")
    assert real_python is not None
    (fake_bin / "python3").write_text(
        "#!/bin/sh\n"
        "case \"$1:$2\" in\n"
        "  *harvest.py:split) exit 97 ;;\n"
        "esac\n"
        f"exec {shlex.quote(real_python)} \"$@\"\n",
        encoding="utf-8",
    )
    (fake_bin / "python3").chmod(0o700)
    fake_ssh = fake_bin / "ssh"
    fake_ssh.write_text(
        """#!/usr/bin/env python3
import base64, json, re, sys
payload = sys.stdin.read()
tag = re.search(r'export ARANUM_HARVEST_PREFIX="([^"]+)"', payload).group(1)
record = {
    "schema": "harvest-1", "kind": "password", "user": "mallory",
    "principal": "CORP\\\\mallory", "auth_scope": "domain", "domain": "CORP",
    "authority": "CORP", "credential_type": "os-auth",
    "os_auth_proof": "explicit-os-map",
    "secret_b64": base64.b64encode(b"Drop|Pass!").decode(),
    "source_host": "target", "source_path": "/tmp/hostile", "confidence": "high",
    "bound": True,
}
print(tag + json.dumps(record, separators=(",", ":")), file=sys.stderr)
""",
        encoding="utf-8",
    )
    fake_ssh.chmod(0o700)
    targets = tmp_path / "targets.txt"
    targets.write_text("alice@192.0.2.10\n", encoding="utf-8")
    out = tmp_path / "split-failure"
    proc = subprocess.run(
        ["bash", str(SCRIPT), "--targets", str(targets), "-o", str(out),
         "--with-battery", "--no-preflight", "--host-timeout", "0"],
        text=True, capture_output=True, timeout=60,
        env={**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}", "NO_COLOR": "1"},
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "harvest-drop: extraction failed" in (out / "run.log").read_text()
    err_files = list(out.glob("*/linenum.err"))
    assert err_files == []
    assert not list(out.glob("*/_harvest.jsonl"))
    encoded = base64.b64encode(b"Drop|Pass!")
    assert all(encoded not in path.read_bytes() for path in out.rglob("*") if path.is_file())
