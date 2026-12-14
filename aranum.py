#!/usr/bin/env python3
"""aranum.py — unified network wrapper CLI.

This module is a thin dispatcher. Scanner/report generation still lives in the
existing scripts; aranum.py only normalizes common operator shortcuts and then
forwards to those scripts via subprocess.

Subcommands:
  plan        -> aranumtoolkit/network/plan.py
  run         -> aranumtoolkit/network/auto-enum.sh
  report      -> aranumtoolkit/network/report.py
  dashboard   -> aranumtoolkit/network/report-dashboard.py
  merge       -> aranumtoolkit/network/merge-results.py
  iter        -> aranumtoolkit/network/iterative-enum.sh
  bulk-linux  -> aranumtoolkit/network/bulk-enum-linux.sh
  bulk-windows-> aranumtoolkit/network/bulk-enum-windows.py
  ssh-triage  -> aranumtoolkit/network/ssh-triage.sh
  ssh-key-triage -> aranumtoolkit/network/ssh-key-triage.py
  sweep       -> discovery + local access + shared report chain
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import Optional, Sequence

PROJECT_ROOT = Path(__file__).resolve().parent
SCRIPT_DIR = PROJECT_ROOT / "aranumtoolkit" / "network"
INTEROP_DIR = PROJECT_ROOT / "aranumtoolkit" / "interop"
OUTPUTS_DIR = PROJECT_ROOT / "outputs"
_SESSION_VALUE_FLAGS = {"--session", "--session-name"}


def _script_path(name: str) -> Path:
    return SCRIPT_DIR / name


_COMMANDS = {
    # command: (runner, script)
    "plan": ("python", _script_path("plan.py")),
    "run": ("bash", _script_path("auto-enum.sh")),
    "report": ("python", _script_path("report.py")),
    "dashboard": ("python", _script_path("report-dashboard.py")),
    "merge": ("python", _script_path("merge-results.py")),
    "iter": ("bash", _script_path("iterative-enum.sh")),
    "bulk-linux": ("bash", _script_path("bulk-enum-linux.sh")),
    "bulk-windows": ("python", _script_path("bulk-enum-windows.py")),
    "ssh-triage": ("bash", _script_path("ssh-triage.sh")),
    "ssh-key-triage": ("python", _script_path("ssh-key-triage.py")),
    "local": ("python", _script_path("local-enum.py")),
    # Orchestrated here so sweep can reuse the shared report chain.
    "sweep": ("handler", None),
    "export-recce": ("python", INTEROP_DIR / "aranum_to_recce.py"),
    "fuzz": ("python", _script_path("fuzz-cli.py")),
}
_LOCAL_COMMANDS = {"queue", "version", "selftest", "deps-check"}
_RUN_REPORT_FLAGS = {"-report", "--report"}
_RUN_DASHBOARD_FLAGS = {"-dashboard", "--dashboard"}
_RUN_SERVE_FLAGS = {"-serve", "--serve"}
_NMAP_SUFFIXES = (".xml", ".gnmap", ".nmap")
_DEFAULT_DASHBOARD_BIND = "127.0.0.1"
_DEFAULT_DASHBOARD_PORT = 8765
_AUTO_ENUM_VALUE_FLAGS = {
    "-i", "--input",
    "-o", "--output",
    "-u", "--user",
    "-p", "--password",
    "-H", "--hash",
    "-d", "--domain",
    "--auth-scope",
    "--dc-ip",
    "-P", "--parallel",
    "--service-parallel",
    "--only",
    "--exclude",
    "--proxy",
    "--profile",
    "--phase",
    "--queue",
    "--skip-low-priority",
}

# `aranum run <scan> --local ...` partitions argv: these local-only flags (and
# the bool flags below) go ONLY to local-enum.py; the shared flags go to both;
# everything else goes to auto-enum. Keeps auto-enum from ever seeing a flag it
# rejects (S4/ADR-007 D6).
_LOCAL_ENUM_VALUE_FLAGS = {
    "--targets", "--from-inventory", "--creds", "--key", "--transport",
    "--win-exec", "--host-timeout", "--connect-timeout", "--timeout-s",
    "--linux-script", "--linux-posture-script", "--windows-script",
}
_LOCAL_ENUM_BOOL_FLAGS = {
    "--local", "--self", "--use-smb-admin", "--winrm-stage", "--ad", "--desktop-ok",
    "--vnc-automate", "--tls", "--with-battery",
    "--unsafe", "--write", "--imds-probe", "--allow-domain-reads",
}
# Passed to BOTH auto-enum and local-enum when `run --local` is used.
_LOCAL_SHARED_VALUE_FLAGS = {"-u", "--user", "-p", "--password", "--pass",
                             "-H", "--hash", "-d", "--domain", "--auth-scope",
                             "-P", "--parallel"}
_LOCAL_SHARED_BOOL_FLAGS = {"--dry-run", "--local-auth"}


def _build_help() -> str:
    cmds = ", ".join(sorted(set(_COMMANDS) | _LOCAL_COMMANDS))
    return (
        "Usage: aranum <subcommand> [args...]\n"
        "\n"
        "Examples:\n"
        "  aranum sweep 10.0.0.0/24 --creds creds.txt -o out   # discover -> enumerate -> report\n"
        "  sweep is the recommended one-command path.\n"
        "  aranum run scan01 -report --session-name acme   # generates artifacts, non-blocking\n"
        "  aranum run scan01 -serve  --session-name acme   # also serves the dashboard (blocks)\n"
        "  aranum iter --session-name acme\n"
        "  aranum dashboard               # newest outputs/<session>/raw + reports/dashboard\n"
        "\n"
        "Output layout:\n"
        "  outputs/<session>/raw      raw scanner/dispatcher output\n"
        "  outputs/<session>/inputs   derived inputs: hosts, users, scope, loot\n"
        "  outputs/<session>/reports  report.md/html/json and dashboard files\n"
        "\n"
        "Subcommands:\n"
        f"  {cmds}\n"
    )


def _to_runner(runner: str) -> list[str]:
    return [str(sys.executable)] if runner == "python" else ["bash"]


def build_command(command: str, args: Sequence[str]) -> list[str]:
    if command not in _COMMANDS:
        raise ValueError(f"unknown subcommand: {command}")

    runner, script = _COMMANDS[command]
    if runner == "handler" or script is None:
        raise ValueError(f"subcommand is handled internally: {command}")
    if not script.exists():
        raise FileNotFoundError(f"script not found: {script}")

    return _to_runner(runner) + [str(script)] + list(args)


def _subcommand_env(command: str) -> dict[str, str]:
    env = os.environ.copy()
    env["ARANUM_PROG"] = f"aranum {command}"
    return env


def _session_default() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def _strip_session_args(args: Sequence[str]) -> tuple[list[str], str, bool]:
    out: list[str] = []
    session = ""
    explicit = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in _SESSION_VALUE_FLAGS:
            if i + 1 >= len(args):
                raise ValueError(f"{arg} requires a value")
            session = args[i + 1]
            explicit = True
            i += 2
        elif arg.startswith("--session-name=") or arg.startswith("--session="):
            session = arg.split("=", 1)[1]
            explicit = True
            i += 1
        else:
            out.append(arg)
            i += 1
    return out, session or _session_default(), explicit


def _is_safe_session(session: str) -> bool:
    """A session name must be a single, simple path component — no separators,
    no traversal, no leading dot — so it can never escape OUTPUTS_DIR."""
    return (
        bool(session)
        and session not in (".", "..")
        and not session.startswith(".")
        and not any(c in session for c in "/\\")
        and all(c.isalnum() or c in "._-" for c in session)
    )


def _session_dirs(session: str) -> dict[str, Path]:
    if not _is_safe_session(session):
        print(f"[!] invalid session name: {session!r} "
              "(use letters, digits, '.', '_', '-'; no '/' or '..')",
              file=sys.stderr)
        sys.exit(2)
    base = OUTPUTS_DIR / session
    dirs = {
        "base": base,
        "raw": base / "raw",
        "inputs": base / "inputs",
        "reports": base / "reports",
    }
    for path in dirs.values():
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.chmod(0o700)
    return dirs


def _add_default_output(args: Sequence[str], output: Path) -> list[str]:
    args = list(args)
    if _has_option(args, {"-o", "--output"}):
        return args
    return args + ["-o", str(output)]


def _copy_report_artifacts(raw: Path, reports: Path) -> None:
    # posture.json carries the structured host-posture result (D1.6); copy it
    # alongside the findings/report artifacts when a collector produced one so
    # it survives to the reports dir. Absent on a pure service scan — skipped.
    for name in ("findings.json", "report.md", "report.html", "posture.json"):
        src = raw / name
        if src.is_file():
            shutil.copy2(src, reports / name)


def _copy_input_artifact(scan: str | None, inputs: Path) -> None:
    if not scan:
        return
    src = Path(scan)
    if src.is_file():
        shutil.copy2(src, inputs / src.name)


def _queue_help() -> str:
    return (
        "Usage: aranum queue <outdir> [--list] [--status STATUS]\n"
        "\n"
        "Reads <outdir>/queue.jsonl and prints a compact operator queue view.\n"
    )


def _queue(args: Sequence[str]) -> int:
    args = list(args)
    if not args or args[0] in {"-h", "--help"}:
        print(_queue_help().rstrip())
        return 0
    outdir = Path(args.pop(0))
    status = None
    list_only = False
    i = 0
    while i < len(args):
        if args[i] == "--list":
            list_only = True
            i += 1
        elif args[i] == "--status" and i + 1 < len(args):
            status = args[i + 1]
            i += 2
        else:
            print(f"[!] unknown queue arg: {args[i]}", file=sys.stderr)
            print(_queue_help().rstrip(), file=sys.stderr)
            return 2
    queue = outdir / "queue.jsonl"
    if not queue.is_file():
        print(f"[!] queue.jsonl missing: {queue}", file=sys.stderr)
        return 2
    # Overlay live execution state written by auto-enum.sh --queue (append-only,
    # last-write-wins) so `queue --status done` reflects actual runs, not just the
    # planner's initial "pending".
    state_overlay: dict[str, str] = {}
    state_file = outdir / "queue.state.jsonl"
    if state_file.is_file():
        for sline in state_file.read_text(encoding="utf-8").splitlines():
            sline = sline.strip()
            if not sline:
                continue
            try:
                srec = json.loads(sline)
            except json.JSONDecodeError:
                continue
            tid = srec.get("task_id")
            if tid is not None and srec.get("status"):
                state_overlay[str(tid)] = srec["status"]
    count = 0
    with queue.open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                print("[!] skipping malformed queue.jsonl line", file=sys.stderr)
                continue
            # Apply the live-state overlay to this item's status.
            tid = item.get("task_id")
            if tid is not None and str(tid) in state_overlay:
                item["status"] = state_overlay[str(tid)]
            if status and item.get("status") != status:
                continue
            count += 1
            target = item.get("target_label")
            if not target and isinstance(item.get("target"), dict):
                t = item["target"]
                ip = str(t.get("ip", ""))
                host = f"[{ip}]" if ":" in ip else ip
                target = f"{host}:{t.get('port', '')}"
            print(
                f"{item.get('priority', 0):>3} "
                f"{item.get('status', 'pending'):<10} "
                f"{item.get('phase', ''):<4} "
                f"{item.get('service', ''):<16} "
                f"{target or ''} "
                f"{item.get('task_id', '')}"
            )
    if not list_only:
        print(f"queue items: {count}", file=sys.stderr)
    return 0


def _dashboard_help() -> str:
    return (
        "Usage: aranum dashboard [outdir] [-o DIR] [--bulk] [--rules FILE]\n"
        "                         [--bind ADDR] [--port N] [--open] [--no-serve]\n"
        "\n"
        "Generates the report-dashboard.py static HTML dashboard and starts a local report server.\n"
        "If outdir is omitted, aranum uses the newest scan-looking directory in cwd.\n"
        "Default dashboard output is a sibling directory: <outdir>-dashboard.\n"
        "Default server bind is 127.0.0.1 with the first free port at or above 8765.\n"
    )


def _is_generated_dashboard_dir(path: Path) -> bool:
    return (
        path.is_dir()
        and (path / "index.html").is_file()
        and (path / "assets" / "dashboard.css").is_file()
        and (path / "assets" / "dashboard.js").is_file()
    )


def _looks_like_scan_outdir(path: Path) -> bool:
    if not path.is_dir() or _is_generated_dashboard_dir(path):
        return False
    sentinel_names = {
        "inventory.json",
        "services.txt",
        "run.log",
        "queue.jsonl",
        "guidance.json",
        "findings.json",
        "report.md",
        "report.html",
    }
    if any((path / name).exists() for name in sentinel_names):
        return True
    try:
        for child in path.iterdir():
            if not child.is_dir() or _is_generated_dashboard_dir(child):
                continue
            if (child / "_dispatcher.log").is_file() or (child / "_meta.json").is_file():
                return True
            try:
                if any(grand.is_dir() for grand in child.iterdir()):
                    return True
            except OSError:
                continue
    except OSError:
        return False
    return False


def _candidate_mtime(path: Path) -> float:
    mtimes = [path.stat().st_mtime]
    for name in ("run.log", "inventory.json", "findings.json", "report.html"):
        fp = path / name
        if fp.exists():
            mtimes.append(fp.stat().st_mtime)
    return max(mtimes)


def _find_latest_outdir() -> Path | None:
    roots = [Path.cwd()]
    if SCRIPT_DIR != roots[0]:
        roots.append(SCRIPT_DIR)

    candidates: list[Path] = []
    if OUTPUTS_DIR.is_dir():
        for session in OUTPUTS_DIR.iterdir():
            raw = session / "raw"
            if _looks_like_scan_outdir(raw):
                candidates.append(raw)
    for root in roots:
        if _looks_like_scan_outdir(root):
            candidates.append(root)
        try:
            for child in root.iterdir():
                if _looks_like_scan_outdir(child):
                    candidates.append(child)
        except OSError:
            continue

    if not candidates:
        return None
    return max(candidates, key=_candidate_mtime)


def _default_dashboard_output(outdir: Path) -> Path:
    outdir = outdir.resolve()
    if outdir.name == "raw" and outdir.parent.parent == OUTPUTS_DIR.resolve():
        return outdir.parent / "reports" / "dashboard"
    return outdir.parent / f"{outdir.name}-dashboard"


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _port_is_free(bind: str, port: int) -> bool:
    try:
        with socket.create_server((bind, port), reuse_port=False):
            return True
    except OSError:
        return False


def _first_free_port(bind: str, start: int) -> int:
    for port in range(start, 65536):
        if _port_is_free(bind, port):
            return port
    raise RuntimeError(f"no free TCP port found on {bind} at or above {start}")


def _serve_dashboard(output: Path, bind: str, port: int, open_after: bool) -> int:
    url = f"http://{bind}:{port}/"
    print(f"[*] report server: {url}", file=sys.stderr)
    print("[*] press Ctrl-C to stop", file=sys.stderr)
    if open_after:
        webbrowser.open(url)
    return subprocess.run(
        [str(sys.executable), "-m", "http.server", str(port), "--bind", bind],
        cwd=str(output),
    ).returncode


def _run_dashboard(args: Sequence[str], session: str | None = None) -> int:
    args = list(args)
    if args and args[0] in {"-h", "--help", "help"}:
        print(_dashboard_help().rstrip())
        return 0

    outdir: Path | None = None
    output: Path | None = None
    rules: Path | None = None
    bulk = False
    open_after = False
    serve = True
    bind = _DEFAULT_DASHBOARD_BIND
    port: int | None = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in {"-o", "--output"}:
            if i + 1 >= len(args):
                print(f"[!] {arg} requires a directory", file=sys.stderr)
                return 2
            output = Path(args[i + 1])
            i += 2
        elif arg.startswith("--output="):
            output = Path(arg.split("=", 1)[1])
            i += 1
        elif arg == "--rules":
            if i + 1 >= len(args):
                print("[!] --rules requires a file", file=sys.stderr)
                return 2
            rules = Path(args[i + 1])
            i += 2
        elif arg.startswith("--rules="):
            rules = Path(arg.split("=", 1)[1])
            i += 1
        elif arg == "--bulk":
            bulk = True
            i += 1
        elif arg == "--bind":
            if i + 1 >= len(args):
                print("[!] --bind requires an address", file=sys.stderr)
                return 2
            bind = args[i + 1]
            i += 2
        elif arg.startswith("--bind="):
            bind = arg.split("=", 1)[1]
            i += 1
        elif arg == "--port":
            if i + 1 >= len(args):
                print("[!] --port requires a port", file=sys.stderr)
                return 2
            try:
                port = int(args[i + 1])
            except ValueError:
                print(f"[!] invalid --port: {args[i + 1]}", file=sys.stderr)
                return 2
            i += 2
        elif arg.startswith("--port="):
            try:
                port = int(arg.split("=", 1)[1])
            except ValueError:
                print(f"[!] invalid --port: {arg.split('=', 1)[1]}", file=sys.stderr)
                return 2
            i += 1
        elif arg == "--open":
            open_after = True
            i += 1
        elif arg == "--no-serve":
            serve = False
            i += 1
        elif arg.startswith("-"):
            print(f"[!] unknown dashboard arg: {arg}", file=sys.stderr)
            print(_dashboard_help().rstrip(), file=sys.stderr)
            return 2
        elif outdir is None:
            outdir = Path(arg)
            i += 1
        else:
            print(f"[!] unexpected dashboard arg: {arg}", file=sys.stderr)
            print(_dashboard_help().rstrip(), file=sys.stderr)
            return 2

    if outdir is None and session is not None:
        candidate = OUTPUTS_DIR / session / "raw"
        if candidate.is_dir():
            outdir = candidate
        else:
            print(f"[!] session raw output not found: {candidate}", file=sys.stderr)
            return 2

    if outdir is None:
        outdir = _find_latest_outdir()
        if outdir is None:
            print("[!] no scan output directory found; pass one explicitly", file=sys.stderr)
            print(_dashboard_help().rstrip(), file=sys.stderr)
            return 2
        print(f"[*] dashboard: using latest output directory: {outdir}", file=sys.stderr)

    if not outdir.is_dir():
        print(f"[!] dashboard outdir not found: {outdir}", file=sys.stderr)
        return 2
    if _is_generated_dashboard_dir(outdir):
        print(
            f"[!] {outdir} looks like generated dashboard output; "
            "pass the scan output directory instead",
            file=sys.stderr,
        )
        return 2

    output = output or _default_dashboard_output(outdir)
    if _is_relative_to(output, outdir):
        print(
            "[!] warning: dashboard output is inside the scan output tree; "
            "future reports may re-ingest generated HTML",
            file=sys.stderr,
        )

    cmd = build_command("dashboard", [str(outdir), "--output", str(output)])
    if bulk:
        cmd.append("--bulk")
    if rules is not None:
        cmd += ["--rules", str(rules)]

    rc = subprocess.run(cmd, env=_subcommand_env("dashboard")).returncode
    if rc != 0 or not serve:
        if rc == 0 and open_after:
            webbrowser.open((output / "index.html").resolve().as_uri())
        return rc

    if port is None:
        try:
            port = _first_free_port(bind, _DEFAULT_DASHBOARD_PORT)
        except RuntimeError as e:
            print(f"[!] {e}", file=sys.stderr)
            return 2
    elif not 1 <= port <= 65535:
        print(f"[!] invalid --port: {port}", file=sys.stderr)
        return 2
    return _serve_dashboard(output, bind, port, open_after)


def _extract_option(args: Sequence[str], names: set[str]) -> str | None:
    i = 0
    while i < len(args):
        arg = args[i]
        for name in names:
            if arg.startswith(f"{name}="):
                return arg.split("=", 1)[1]
        if arg in names and i + 1 < len(args):
            return args[i + 1]
        if arg in _AUTO_ENUM_VALUE_FLAGS:
            i += 2
        else:
            i += 1
    return None


def _has_option(args: Sequence[str], names: set[str]) -> bool:
    return _extract_option(args, names) is not None


def _validate_auth_scope(args: Sequence[str]) -> str | None:
    """Validate shared auth scope before dispatching either implementation."""
    scope = _extract_option(args, {"--auth-scope"})
    if scope is not None and scope not in {"local", "domain", "machine"}:
        return f"--auth-scope: invalid choice: {scope!r} (choose from local, domain, machine)"
    domain = _extract_option(args, {"-d", "--domain"}) or ""
    if scope in {"domain", "machine"} and not domain:
        return f"--auth-scope {scope} requires a non-empty -d/--domain"
    return None


def _resolve_scan_token(token: str) -> Path:
    p = Path(token)
    if p.is_file():
        return p
    if p.suffix in _NMAP_SUFFIXES:
        return p
    for suffix in _NMAP_SUFFIXES:
        candidate = Path(f"{token}{suffix}")
        if candidate.is_file():
            return candidate
    return p


def _first_bare_arg(args: Sequence[str]) -> tuple[int, str] | None:
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in _AUTO_ENUM_VALUE_FLAGS:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        return i, arg
    return None


def _prepare_run_args(args: Sequence[str]) -> tuple[list[str], bool, bool]:
    run_args: list[str] = []
    generate_report = False
    serve_dashboard = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in _RUN_REPORT_FLAGS:
            generate_report = True
            i += 1
        elif arg in _RUN_DASHBOARD_FLAGS:
            generate_report = True
            i += 1
        elif arg in _RUN_SERVE_FLAGS:
            # Opt-in: chain report + dashboard AND start the blocking report server.
            generate_report = True
            serve_dashboard = True
            i += 1
        else:
            run_args.append(arg)
            i += 1

    if not _has_option(run_args, {"-i", "--input"}):
        bare = _first_bare_arg(run_args)
        if bare is not None:
            idx, token = bare
            resolved = _resolve_scan_token(token)
            del run_args[idx]
            run_args = ["-i", str(resolved)] + run_args

    return run_args, generate_report, serve_dashboard


def _chain_exit_code(outdir: Path, stage_rcs: Sequence[tuple[str, int]]) -> int:
    """Apply PLAN-002's manifest-fold exit precedence to a chained run."""
    status = "unknown"
    try:
        manifest = json.loads((outdir / "bundle-manifest.json").read_text(encoding="utf-8"))
        status = str(manifest.get("status", "unknown"))
    except (OSError, ValueError, TypeError):
        pass

    if status in {"interrupted", "failed", "unknown"}:
        return next((rc for _stage, rc in stage_rcs if rc != 0), 1)
    for stage, rc in stage_rcs:
        if rc not in {0, 4} and not (stage == "report" and rc == 1):
            return rc
    if status in {"partial", "stale"}:
        return 4
    return 0


def _run_report_chain(outdir: Path, session: str, dirs: dict, serve_dashboard: bool,
                      prior_stage_rcs: Sequence[tuple[str, int]] = ()) -> int:
    """report.py over `outdir`, copy the artifacts, then build (or serve) the
    dashboard. Shared by `aranum run … -report` and `aranum local … -report`
    so the auto-enum and access-layer paths produce the identical report chain
    (and, for `run --local`, one chain over the mixed tree)."""
    report_cmd = build_command("report", [str(outdir), "--label", session])
    report_rc = subprocess.run(report_cmd, env=_subcommand_env("report")).returncode
    stage_rcs = [*prior_stage_rcs, ("report", report_rc)]
    if report_rc not in {0, 1}:
        return _chain_exit_code(outdir, stage_rcs)
    _copy_report_artifacts(outdir, dirs["reports"])
    # Generate-only by default so `aranum run … -report` stays non-interactive
    # (a scheduled/CI wrapper must not block on http.server). Opt into the blocking
    # report server with `-serve`/`--serve`.
    dash_dir = dirs["reports"] / "dashboard"
    dash_args = [str(outdir), "--output", str(dash_dir)]
    if not serve_dashboard:
        dash_args.append("--no-serve")
    dashboard_rc = _run_dashboard(dash_args)
    if not serve_dashboard:
        index = dash_dir / "index.html"
        print(f"[*] dashboard generated: file://{index}", file=sys.stderr)
    return _chain_exit_code(outdir, [*stage_rcs, ("dashboard", dashboard_rc)])


def _partition_local(args: Sequence[str]) -> tuple[list[str], list[str]]:
    """Split `run --local` argv into (auto_enum_args, local_enum_args). Local-only
    flags go only to local-enum; shared creds/-P/--dry-run go to both; `--local`
    itself is consumed; everything else is an auto-enum arg."""
    auto: list[str] = []
    local: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("--") and "=" in arg:
            # `--opt=value` form: route by the option name, keep the token whole.
            name = arg.split("=", 1)[0]
            if name in _LOCAL_ENUM_VALUE_FLAGS or name in _LOCAL_ENUM_BOOL_FLAGS:
                local.append(arg)
            elif name in _LOCAL_SHARED_VALUE_FLAGS or name in _LOCAL_SHARED_BOOL_FLAGS:
                auto.append(arg)
                local.append(arg)
            elif name != "--local":
                auto.append(arg)
            i += 1
            continue
        if arg == "--local":
            i += 1
        elif arg in _LOCAL_ENUM_VALUE_FLAGS:
            local += [arg, args[i + 1]] if i + 1 < len(args) else [arg]
            i += 2
        elif arg in _LOCAL_ENUM_BOOL_FLAGS:
            local.append(arg)
            i += 1
        elif arg in _LOCAL_SHARED_VALUE_FLAGS:
            val = args[i + 1] if i + 1 < len(args) else ""
            auto += [arg, val]
            local += [arg, val]
            i += 2
        elif arg in _LOCAL_SHARED_BOOL_FLAGS:
            auto.append(arg)
            local.append(arg)
            i += 1
        else:
            auto.append(arg)
            i += 1
    return auto, local


def _run_auto_enum(args: Sequence[str], session: str) -> int:
    if "--local" in args:
        return _run_auto_enum_local(args, session)
    dirs = _session_dirs(session)
    run_args, generate_report, serve_dashboard = _prepare_run_args(args)
    run_args = _add_default_output(run_args, dirs["raw"])
    _copy_input_artifact(_extract_option(run_args, {"-i", "--input"}), dirs["inputs"])
    rc = subprocess.run(
        build_command("run", run_args), env=_subcommand_env("run")
    ).returncode
    if rc not in {0, 4} or not generate_report:
        return rc

    outdir = Path(_extract_option(run_args, {"-o", "--output"}) or dirs["raw"])
    return _run_report_chain(outdir, session, dirs, serve_dashboard, (("run", rc),))


def _run_auto_enum_local(args: Sequence[str], session: str) -> int:
    """`aranum run <scan> --local [args]`: auto-enum first, then the local
    access layer over the same raw tree (seeded by inventory.json), then one
    report chain over the resulting mixed tree (ADR-007 D6)."""
    dirs = _session_dirs(session)
    auto_args, local_args = _partition_local(args)
    run_args, generate_report, serve_dashboard = _prepare_run_args(auto_args)
    run_args = _add_default_output(run_args, dirs["raw"])
    _copy_input_artifact(_extract_option(run_args, {"-i", "--input"}), dirs["inputs"])
    rc = subprocess.run(
        build_command("run", run_args), env=_subcommand_env("run")
    ).returncode
    if rc not in {0, 4}:
        return rc
    run_rc = rc
    raw = Path(_extract_option(run_args, {"-o", "--output"}) or dirs["raw"])

    local_args = list(local_args) + ["-o", str(raw)]
    inv = raw / "inventory.json"
    if inv.is_file() and not _has_option(local_args, {"--from-inventory"}) \
            and not _has_option(local_args, {"--targets"}):
        local_args += ["--from-inventory", str(inv)]
    rc = subprocess.run(
        build_command("local", local_args), env=_subcommand_env("local")
    ).returncode
    if rc != 0:
        return _chain_exit_code(raw, (("run", run_rc), ("local", rc)))
    if not generate_report:
        return _chain_exit_code(raw, (("run", run_rc), ("local", rc)))
    return _run_report_chain(raw, session, dirs, serve_dashboard,
                             (("run", run_rc), ("local", rc)))


def _run_local(args: Sequence[str], session: str) -> int:
    """`aranum local [args] [-report|-serve]`: the access layer standalone,
    defaulting output into the session raw tree and chaining the report."""
    dirs = _session_dirs(session)
    local_args: list[str] = []
    generate_report = False
    serve_dashboard = False
    for arg in args:
        if arg in _RUN_REPORT_FLAGS or arg in _RUN_DASHBOARD_FLAGS:
            generate_report = True
        elif arg in _RUN_SERVE_FLAGS:
            generate_report = True
            serve_dashboard = True
        else:
            local_args.append(arg)
    local_args = _add_default_output(local_args, dirs["raw"])
    rc = subprocess.run(
        build_command("local", local_args), env=_subcommand_env("local")
    ).returncode
    if rc != 0 or not generate_report:
        return rc
    outdir = Path(_extract_option(local_args, {"-o", "--output"}) or dirs["raw"])
    return _run_report_chain(outdir, session, dirs, serve_dashboard, (("local", rc),))


def _sweep_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aranum sweep",
        description=(
            "Discover a CIDR/host list (or parse existing nmap output), run the "
            "existing credentialed local-enum access layer, and build one report."
        ),
        epilog="Authorized, explicitly scoped enumeration only.",
    )
    parser.add_argument("target", help="CIDR, nmap .xml/.gnmap/.nmap file, or host list")
    parser.add_argument("--input-kind", choices=("cidr", "nmap", "list"),
                        help="override automatic input classification")
    parser.add_argument("--nmap-args",
                        help="replace default -Pn -sV scan arguments (shell-style string)")
    port_group = parser.add_mutually_exclusive_group()
    port_group.add_argument("--ports", help="nmap -p expression")
    port_group.add_argument("--top-ports", type=int,
                            help="nmap top-port count (default: 1000)")

    credentials = parser.add_argument_group("credentials (operator-supplied only)")
    credentials.add_argument("-u", "--user")
    credentials.add_argument("-p", "--password", "--pass", dest="password")
    credentials.add_argument("--key")
    credentials.add_argument("-H", "--hash", dest="nthash")
    credentials.add_argument("-d", "--domain")
    credentials.add_argument("--creds")
    credentials.add_argument("--auth-scope", choices=("local", "domain", "machine"))
    credentials.add_argument("--local-auth", action="store_true")

    access = parser.add_argument_group("existing local-enum access controls")
    access.add_argument("--transport")
    access.add_argument("--win-exec", choices=("wmiexec", "smbexec", "psexec"))
    access.add_argument("--use-smb-admin", action="store_true")
    access.add_argument(
        "--winrm-stage", action="store_true",
        help=("allow over-budget WinRM payloads to use a random transient target "
              "temp script, removed and deletion-checked in finally"),
    )
    access.add_argument("--ad", action="store_true")
    access.add_argument("--with-battery", action="store_true",
                        help="run the read-only Linux battery and store untrusted harvest evidence")
    access.add_argument(
        "--propagate-harvested", action="store_true",
        help=("allow the recursion engine to try provenance-unverified harvested "
              "credentials (separate from --propagate for operator-supplied creds)"),
    )
    access.add_argument("-P", "--parallel", type=int)
    access.add_argument("--connect-timeout", type=int)
    access.add_argument("--host-timeout", type=int)
    access.add_argument("--dry-run", action="store_true",
                        help="print discovery/local plans and open no network connection")

    recursion = parser.add_argument_group("gated recursion (off by default)")
    recursion.add_argument(
        "--propagate", action="store_true",
        help="enable lockout-aware credential propagation waves",
    )
    recursion.add_argument(
        "--max-waves", type=int, default=4,
        help="hard recursion cap (default: 4; fixed-point detection normally stops earlier)",
    )
    recursion.add_argument(
        "--lockout-threshold", type=int, metavar="K",
        help="operator-known lockout policy; allows at most K-1 failed auths/account",
    )
    recursion.add_argument(
        "--rediscover", action="store_true",
        help="rescan only the original declared scope between propagation waves",
    )
    recursion.add_argument(
        "--reset", action="store_true",
        help="discard the prior propagation journal and start a fresh recursion run",
    )

    parser.add_argument("-o", "--output", help="results tree (default: session raw directory)")
    parser.add_argument("-serve", "--serve", action="store_true",
                        help="serve the generated dashboard after the report chain")
    return parser


def _load_sweep_discover():
    """Load the sibling helper by path (works under Python isolated mode)."""
    path = _script_path("sweep_discover.py")
    spec = importlib.util.spec_from_file_location("aranum_sweep_discover", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load sweep discovery helper: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_sweep_engine():
    """Load the gated recursion engine only when ``--propagate`` is active."""
    path = _script_path("sweep.py")
    spec = importlib.util.spec_from_file_location("aranum_sweep_engine", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load sweep recursion engine: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["aranum_sweep_engine"] = module
    spec.loader.exec_module(module)
    return module


def _load_sweep_harvest():
    """Load the S2 harvester by path for the recursion engine."""
    path = _script_path("harvest.py")
    spec = importlib.util.spec_from_file_location("aranum_sweep_harvest", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load sweep harvester: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _parse_sweep_options(parser: argparse.ArgumentParser, args: Sequence[str]):
    """Let the documented ``--nmap-args "-sS ..."`` form reach argparse.

    Argparse otherwise mistakes a quoted value beginning with ``-`` for a new
    option. Folding only non-sweep option tokens into ``--nmap-args=<value>``
    preserves its normal missing-value errors for actual sweep flags.
    """
    argv = list(args)
    try:
        index = argv.index("--nmap-args")
    except ValueError:
        return parser.parse_args(argv)
    if index + 1 < len(argv) and argv[index + 1] not in parser._option_string_actions:
        argv[index:index + 2] = [f"--nmap-args={argv[index + 1]}"]
    return parser.parse_args(argv)


def _run_propagating_sweep(options, session: str, dirs: dict, outdir: Path,
                           top_ports: Optional[int], sweep_discover) -> int:
    """Run gated recursion under one lock, reusing inventory on resume."""
    try:
        sweep_engine = _load_sweep_engine()
        harvest = _load_sweep_harvest()
    except (OSError, RuntimeError) as exc:
        print(f"[!] sweep recursion: {exc}", file=sys.stderr)
        return 2

    try:
        with sweep_engine.SweepRunLock(outdir / "sweep.lock") as run_lock:
            kind = sweep_discover.classify_input(options.target, options.input_kind)
            state_path = outdir / "sweep-state.json"
            persisted_inventory = outdir / "discovery" / "inventory.json"
            if state_path.exists() and not options.reset:
                # Resume never refreshes discovery implicitly.  The engine's
                # explicit rediscoverer performs a scoped merge before dispatch.
                inventory = persisted_inventory
            else:
                inventory = sweep_discover.discover(
                    options.target,
                    outdir,
                    kind,
                    options.nmap_args,
                    options.ports,
                    top_ports,
                )

            operator_creds = sweep_engine.operator_credentials(
                user=options.user or "",
                password=options.password,
                key=options.key,
                nthash=options.nthash,
                domain=options.domain or "",
                auth_scope=options.auth_scope,
                local_auth=options.local_auth,
                creds_path=options.creds,
            )
            initial_inventory = sweep_engine.load_inventory(Path(inventory))
            initial_hosts = {
                str(entry.get("ip", ""))
                for entry in initial_inventory.get("entries", [])
                if isinstance(entry, dict) and entry.get("ip")
            }
            authorized_scope = sweep_engine.AuthorizedScope.from_target(
                options.target, kind, initial_hosts
            )

            rediscoverer = None
            if options.rediscover:
                def rediscoverer(wave: int) -> dict:
                    rediscovery_root = outdir / "rediscovery" / f"wave-{wave:02d}"
                    rediscovered = sweep_discover.discover(
                        options.target,
                        rediscovery_root,
                        kind,
                        options.nmap_args,
                        options.ports,
                        top_ports,
                    )
                    return sweep_engine.load_inventory(Path(rediscovered))

            executor = sweep_engine.LocalEnumCellExecutor(
                with_battery=options.with_battery,
                ad=options.ad,
                winrm_stage=getattr(options, "winrm_stage", False),
                connect_timeout=options.connect_timeout,
                host_timeout=options.host_timeout,
            )
            engine = sweep_engine.SweepEngine(
                out_dir=outdir,
                inventory_path=Path(inventory),
                credentials=operator_creds,
                threshold=options.lockout_threshold,
                max_waves=options.max_waves,
                propagate_harvested=options.propagate_harvested,
                reset=options.reset,
                transports=sweep_engine.parse_transports(
                    options.transport,
                    win_exec=options.win_exec,
                    use_smb_admin=options.use_smb_admin,
                ),
                executor=executor,
                harvester=lambda root: harvest.harvest_tree(root),
                rediscoverer=rediscoverer,
                authorized_scope=authorized_scope,
                run_lock=run_lock,
            )
            engine.run()
            # Reporting consumes and mutates the same output tree.  Keep the
            # exclusive run lock until the complete report/dashboard chain (or
            # serving session) exits.
            return _run_report_chain(
                outdir, session, dirs, options.serve,
                (("sweep", 0),),
            )
    except sweep_discover.DiscoveryError as exc:
        print(f"[!] sweep discovery: {exc}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"[!] sweep recursion: {exc}", file=sys.stderr)
        return 2


def _run_sweep(args: Sequence[str], session: str) -> int:
    """Single pass by default; explicitly gated recursion when requested."""
    parser = _sweep_parser()
    try:
        options = _parse_sweep_options(parser, args)
    except SystemExit as exc:
        return int(exc.code or 0)

    if not options.propagate and (
            options.propagate_harvested or options.rediscover or options.reset):
        print(
            "[!] --propagate-harvested, --rediscover, and --reset require --propagate",
            file=sys.stderr,
        )
        return 2
    if options.propagate and options.dry_run:
        print("[!] --propagate cannot be combined with --dry-run", file=sys.stderr)
        return 2
    if options.max_waves < 1:
        print("[!] --max-waves must be at least 1", file=sys.stderr)
        return 2
    if options.lockout_threshold is not None and options.lockout_threshold < 1:
        print("[!] --lockout-threshold must be at least 1", file=sys.stderr)
        return 2

    # Load only for this handler so all other aranum commands remain a thin,
    # dependency-free dispatcher.
    try:
        sweep_discover = _load_sweep_discover()
    except (OSError, RuntimeError) as exc:
        print(f"[!] sweep discovery: {exc}", file=sys.stderr)
        return 2

    dirs = _session_dirs(session)
    outdir = Path(options.output).resolve() if options.output else dirs["raw"]
    outdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    outdir.chmod(0o700)
    top_ports = options.top_ports
    if options.ports is None and top_ports is None and options.nmap_args is None:
        top_ports = 1000
    if options.propagate:
        return _run_propagating_sweep(
            options, session, dirs, outdir, top_ports, sweep_discover
        )
    try:
        kind = sweep_discover.classify_input(options.target, options.input_kind)
        if options.dry_run and kind != "nmap":
            xml_path = outdir / "discovery" / "scan.xml"
            command = sweep_discover.build_nmap_command(
                options.target,
                xml_path,
                kind,
                options.nmap_args,
                options.ports,
                top_ports,
            )
            print(f"DISCOVERY PLAN|{shlex.join(command)}")
            return 0
        inventory = sweep_discover.discover(
            options.target,
            outdir,
            kind,
            options.nmap_args,
            options.ports,
            top_ports,
        )
    except sweep_discover.DiscoveryError as exc:
        print(f"[!] sweep discovery: {exc}", file=sys.stderr)
        return 2

    local_args = ["--from-inventory", str(inventory)]
    value_flags = (
        ("-u", options.user),
        ("-p", options.password),
        ("--key", options.key),
        ("-H", options.nthash),
        ("-d", options.domain),
        ("--creds", options.creds),
        ("--auth-scope", options.auth_scope),
        ("--transport", options.transport),
        ("--win-exec", options.win_exec),
        ("-P", options.parallel),
        ("--connect-timeout", options.connect_timeout),
        ("--host-timeout", options.host_timeout),
    )
    for flag, value in value_flags:
        if value is not None:
            local_args += [flag, str(value)]
    for enabled, flag in (
        (options.local_auth, "--local-auth"),
        (options.use_smb_admin, "--use-smb-admin"),
        (options.winrm_stage, "--winrm-stage"),
        (options.ad, "--ad"),
        (options.with_battery, "--with-battery"),
        (options.dry_run, "--dry-run"),
    ):
        if enabled:
            local_args.append(flag)
    local_args += ["-o", str(outdir)]

    rc = subprocess.run(
        build_command("local", local_args), env=_subcommand_env("local")
    ).returncode
    if rc != 0:
        return _chain_exit_code(outdir, (("sweep", rc),))
    return _run_report_chain(
        outdir, session, dirs, options.serve and not options.dry_run,
        (("sweep", rc),),
    )


def _run_iterative(args: Sequence[str], session: str) -> int:
    dirs = _session_dirs(session)
    iter_args = _add_default_output(args, dirs["inputs"])
    if not _has_option(iter_args, {"--enum-output"}) and (dirs["raw"] / "inventory.json").is_file():
        iter_args += ["--enum-output", str(dirs["raw"])]
    return subprocess.run(
        build_command("iter", iter_args), env=_subcommand_env("iter")
    ).returncode


def _run_bulk(command: str, args: Sequence[str], session: str) -> int:
    dirs = _session_dirs(session)
    default = dirs["raw"] / command
    bulk_args = _add_default_output(args, default)
    return subprocess.run(
        build_command(command, bulk_args), env=_subcommand_env(command)
    ).returncode


def _read_version() -> str:
    """Canonical version: the VERSION file, else the CHANGELOG top released block."""
    vf = PROJECT_ROOT / "VERSION"
    if vf.is_file():
        base = vf.read_text().strip()
        if base:
            return base
    ch = PROJECT_ROOT / "CHANGELOG.md"
    if ch.is_file():
        for line in ch.read_text().splitlines():
            s = line.strip()
            if s.startswith("## [v"):
                # "## [v0.32.0] — 2026-06-07" -> "0.32.0"
                return s[len("## [v"):].split("]", 1)[0]
    return "unknown"


def _version_string() -> str:
    v = _read_version()
    try:
        out = subprocess.run(
            ["git", "-C", str(PROJECT_ROOT), "describe", "--tags", "--always", "--dirty"],
            capture_output=True, text=True,
        )
        desc = out.stdout.strip() if out.returncode == 0 else ""
    except OSError:
        desc = ""
    return f"aranum {v} ({desc})" if desc else f"aranum {v}"


def _cmd_version(_args: Sequence[str]) -> int:
    print(_version_string())
    return 0


def _cmd_selftest(args: Sequence[str]) -> int:
    smoke = PROJECT_ROOT / "aranumtoolkit" / "tests" / "smoke.sh"
    if not smoke.is_file():
        print(f"[!] selftest script not found: {smoke}", file=sys.stderr)
        return 2
    return subprocess.run(["bash", str(smoke), *args]).returncode


def _cmd_deps_check(args: Sequence[str]) -> int:
    dc = PROJECT_ROOT / "deps-check.sh"
    if not dc.is_file():
        print(f"[!] deps-check.sh not found: {dc}", file=sys.stderr)
        return 2
    return subprocess.run(["bash", str(dc), *args]).returncode


def run(command: str, args: Sequence[str], session: str, session_explicit: bool = False) -> int:
    if command == "queue":
        return _queue(args)
    if command == "version":
        return _cmd_version(args)
    if command == "selftest":
        return _cmd_selftest(args)
    if command == "deps-check":
        return _cmd_deps_check(args)
    if command == "run":
        return _run_auto_enum(args, session)
    if command == "local":
        return _run_local(args, session)
    if command == "sweep":
        return _run_sweep(args, session)
    if command == "iter":
        return _run_iterative(args, session)
    if command in {"bulk-linux", "bulk-windows"}:
        return _run_bulk(command, args, session)
    if command == "dashboard":
        return _run_dashboard(args, session if session_explicit else None)
    # plan/report/merge don't use the session output layout — surface an explicitly
    # passed --session rather than silently swallowing it (it was stripped upstream).
    if session_explicit and command in {"plan", "report", "merge"}:
        print(f"[!] --session/--session-name is ignored by '{command}' "
              f"(it has no session output layout — pass -o/--output instead)", file=sys.stderr)
    try:
        cmd = build_command(command, args)
    except (FileNotFoundError, ValueError) as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2

    return subprocess.run(cmd, env=_subcommand_env(command)).returncode


def print_help() -> None:
    print(_build_help().rstrip())
    _local_desc = {
        "queue": "built-in queue viewer",
        "version": "print the aranum version (also: aranum --version)",
        "selftest": "run the smoke.sh self-test suite",
        "deps-check": "run deps-check.sh — verify enumeration tooling",
    }
    for c in sorted(set(_COMMANDS) | _LOCAL_COMMANDS):
        if c in _LOCAL_COMMANDS:
            print(f"  - {c}: {_local_desc.get(c, 'built-in')}")
        elif c == "dashboard":
            print("  - dashboard: wrapper for report-dashboard.py with safe defaults")
        elif c == "run":
            print("  - run: bash auto-enum.sh; -report chains report + dashboard (non-blocking), -serve also serves it")
        elif c == "sweep":
            print("  - sweep: CIDR/nmap/list discovery -> local access -> one report chain")
        else:
            runner, script = _COMMANDS[c]
            print(f"  - {c}: {runner} {script.name}")


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in {"-h", "--help", "help"}:
        print_help()
        return 0
    if args[0] in {"-V", "--version"}:
        print(_version_string())
        return 0

    cmd = args[0]
    if cmd not in _COMMANDS and cmd not in _LOCAL_COMMANDS:
        print(f"[!] unknown command: {cmd}", file=sys.stderr)
        print_help()
        return 2

    try:
        cmd_args, session, session_explicit = _strip_session_args(args[1:])
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    if cmd in {"run", "local", "sweep"}:
        auth_error = _validate_auth_scope(cmd_args)
        if auth_error:
            print(f"[!] {auth_error}", file=sys.stderr)
            return 2
    return run(cmd, cmd_args, session, session_explicit)


if __name__ == "__main__":
    sys.exit(main())
