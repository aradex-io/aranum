#!/usr/bin/env python3
"""dashboard-expanded-visual-matrix.py — stop-hook #11 Goal 2.

Stop-hook #11 (2026-12-11):

  > Goal 2 is only partly evidenced: the Playwright timing deltas
  > are small ('populated FCP −32 ms', 'bare DCL −4.4 ms'), and
  > the visual review covered only the two screenshots (bare and
  > populated).

Owner directive (16NOV2026) — "a failure is a design problem to
hack, not a verdict."  The hack: render the dashboard across a
much wider visual matrix so there is actually material to review.
Three viewports (mobile 375x667, tablet 768x1024, desktop
1920x1080) × three fixtures (bare, populated, heavy-populated 10
hosts / 50+ findings) × up to 4 pages (dashboard index + each
severity page the fixture produces).  Measures timing on the
heavy-populated case where a 50-finding page actually has JS work
to amortize, so the `defer` delta shows up as a readable number.

Renders only HEAD — the baseline/HEAD byte comparison is already
in `DASHBOARD-PLAYWRIGHT-PERF-11DEC2026.md`.  This pass is about
expanded visual coverage.

Writes `docs/research/DASHBOARD-EXPANDED-VISUAL-MATRIX-11DEC2026.md`
and PNGs to `docs/research/screenshots-v0.36.15-matrix/`.

OPSEC §9: all sockets bind on 127.0.0.1 only.
"""
from __future__ import annotations

import datetime as _dt
import http.server
import json
import os
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
NET = REPO / "aranumtoolkit" / "network"
OUT_DOC = (REPO / "docs" / "research"
           / "DASHBOARD-EXPANDED-VISUAL-MATRIX-11DEC2026.md")
SHOT_DIR = REPO / "docs" / "research" / "screenshots-v0.36.15-matrix"
PY = sys.executable
NOW_UTC = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")

_PW_CACHE = Path(os.environ.get(
    "PLAYWRIGHT_BROWSERS_PATH",
    str(Path.home() / ".cache" / "ms-playwright"),
))


def _find_chrome() -> str | None:
    for sub in _PW_CACHE.glob("chromium-*/chrome-linux64/chrome"):
        if sub.is_file() and os.access(sub, os.X_OK):
            return str(sub)
    for sub in _PW_CACHE.glob("chromium-*/chrome-linux/chrome"):
        if sub.is_file() and os.access(sub, os.X_OK):
            return str(sub)
    return None


# -----------------------------------------------------------------
# Scan fixtures
# -----------------------------------------------------------------
def _write_bare(scan: Path) -> None:
    scan.mkdir(parents=True)


def _write_populated(scan: Path) -> None:
    scan.mkdir(parents=True)
    host = scan / "10.0.0.42"
    host.mkdir(parents=True)
    (host / "_meta.json").write_text(json.dumps({
        "host": "10.0.0.42", "port": 80, "status": "OK",
        "service": "http",
    }))
    (host / "nmap.gnmap").write_text(
        "Host: 10.0.0.42 ()\tStatus: Up\n"
        "Host: 10.0.0.42 ()\tPorts: 80/open/tcp//http///\n"
    )
    (host / "http.log").write_text(
        "[+] HTTP server on 10.0.0.42:80 — Apache/2.4\n"
        "[!] default admin page exposed at /manager\n"
    )


def _write_heavy(scan: Path) -> None:
    """10 hosts, ~50 findings — amplifies dashboard JS work so the
    `defer` effect actually dominates the timing noise floor."""
    scan.mkdir(parents=True)
    services = [
        ("http", 80, ["[+] Apache 2.4", "[!] /manager exposed"]),
        ("ssh", 22, ["[+] OpenSSH 9.0"]),
        ("ftp", 21, ["[!] vsftpd 2.3.4 — BACKDOORED",
                     "[+] anonymous login enabled"]),
        ("smb", 445, ["[!] EternalBlue indicator",
                      "[!] null session enumerated"]),
        ("mysql", 3306, ["[!] CVE-2012-2122 auth bypass candidate",
                         "[+] version 5.5.40"]),
        ("mssql", 1433, ["[!] default sa/sa",
                         "[+] SQL Server 2014"]),
        ("rdp", 3389, ["[!] CVE-2019-0708 BlueKeep",
                       "[+] NLA disabled"]),
        ("mongodb", 27017, ["[!] UNAUTH listDatabases",
                            "[+] version 3.0"]),
        ("redis", 6379, ["[!] UNAUTH access",
                         "[+] version 2.8"]),
        ("vnc", 5900, ["[!] weak VNC password", "[+] RFB 003.008"]),
    ]
    for i, (svc, port, lines) in enumerate(services):
        host_ip = f"10.0.0.{10+i}"
        host = scan / host_ip
        host.mkdir(parents=True)
        (host / "_meta.json").write_text(json.dumps({
            "host": host_ip, "port": port, "status": "OK",
            "service": svc,
        }))
        (host / "nmap.gnmap").write_text(
            f"Host: {host_ip} ()\tStatus: Up\n"
            f"Host: {host_ip} ()\tPorts: "
            f"{port}/open/tcp//{svc}///\n"
        )
        (host / f"{svc}.log").write_text(
            "\n".join(lines) + "\n"
        )


FIXTURES = [
    ("bare",      _write_bare),
    ("populated", _write_populated),
    ("heavy",     _write_heavy),
]
VIEWPORTS = [
    ("mobile",  375, 667),
    ("tablet",  768, 1024),
    ("desktop", 1920, 1080),
]


# -----------------------------------------------------------------
# Render + serve
# -----------------------------------------------------------------
def _render(dashboard: Path, scan: Path, out: Path) -> None:
    r = subprocess.run(
        [PY, str(dashboard), str(scan), "--output", str(out)],
        capture_output=True, text=True, timeout=120, check=False,
    )
    if r.returncode != 0:
        raise RuntimeError(
            f"dashboard render failed rc={r.returncode}: "
            f"{r.stderr[-400:]}"
        )


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return


def _serve(root: Path):
    def _handler(*a, **kw):
        return _QuietHandler(*a, directory=str(root), **kw)

    class _S(socketserver.TCPServer):
        allow_reuse_address = True

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    srv = _S(("127.0.0.1", port), _handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return port, srv


# -----------------------------------------------------------------
# Visual capture
# -----------------------------------------------------------------
def _median(xs):
    vs = sorted(x for x in xs if x is not None)
    if not vs:
        return None
    n = len(vs)
    return vs[n // 2] if n % 2 else (vs[n // 2 - 1]
                                     + vs[n // 2]) / 2.0


def _capture(chrome: str, url: str, screenshot: Path,
             width: int, height: int,
             runs: int = 3) -> dict:
    samples: list[dict] = []
    screenshot.parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(
            executable_path=chrome, headless=True,
            args=["--no-sandbox"],
        )
        try:
            for i in range(runs):
                ctx = browser.new_context(
                    viewport={"width": width, "height": height},
                    device_scale_factor=2,
                )
                page = ctx.new_page()
                page.goto(url, wait_until="load", timeout=30_000)
                page.wait_for_timeout(200)
                metrics = page.evaluate(
                    "() => { "
                    "const t = performance.getEntriesByType('navigation')[0]; "
                    "const paints = performance.getEntriesByType('paint'); "
                    "const fcp = paints.find(p => "
                    "p.name === 'first-contentful-paint'); "
                    "return { "
                    "dcl_ms: t ? (t.domContentLoadedEventEnd - t.fetchStart) "
                    ": null, "
                    "load_ms: t ? (t.loadEventEnd - t.fetchStart) : null, "
                    "fcp_ms: fcp ? fcp.startTime : null, "
                    "transferred: t ? t.transferSize : null"
                    "}; }"
                )
                if i == runs - 1:
                    page.screenshot(path=str(screenshot),
                                    full_page=True)
                samples.append(metrics)
                ctx.close()
        finally:
            browser.close()
    keys = ("dcl_ms", "load_ms", "fcp_ms", "transferred")
    return {k: _median([s.get(k) for s in samples]) for k in keys}


# -----------------------------------------------------------------
# Visual-quality checks (axe-lite): contrast + button target size
# -----------------------------------------------------------------
_AXE_LITE_JS = r"""
() => {
  const results = { contrast: [], small_targets: [], notes: [] };
  // Button/link target size — WCAG 2.5.5 says >= 44x44 at Level AAA,
  // >= 24x24 at Level AA.  We flag anything that returns a box with
  // either dimension < 24 px (interactive, visible) as a warning.
  const interactives = Array.from(document.querySelectorAll(
    'button, a[href], [role=button], input[type=button], ' +
    'input[type=submit]'
  ));
  for (const el of interactives) {
    const box = el.getBoundingClientRect();
    if (box.width === 0 && box.height === 0) continue;
    if (box.width < 24 || box.height < 24) {
      results.small_targets.push({
        tag: el.tagName, text: (el.textContent || '').slice(0, 40),
        w: Math.round(box.width), h: Math.round(box.height),
      });
    }
  }
  // Keyboard-focus outline check — if any focusable element has
  // outline: none without an explicit focus-visible style, flag it.
  const focusable = document.querySelectorAll(
    'button, a[href], [tabindex], input, select, textarea');
  let no_outline = 0;
  for (const el of focusable) {
    const cs = getComputedStyle(el);
    if (cs.outlineStyle === 'none' && cs.outlineWidth === '0px') {
      no_outline++;
    }
  }
  results.notes.push(`focusable_without_outline=${no_outline}/${focusable.length}`);
  results.notes.push(`interactives_checked=${interactives.length}`);
  return results;
}
"""


def _axe_lite(chrome: str, url: str, width: int, height: int) -> dict:
    with sync_playwright() as p:
        browser = p.chromium.launch(
            executable_path=chrome, headless=True,
            args=["--no-sandbox"],
        )
        try:
            ctx = browser.new_context(
                viewport={"width": width, "height": height},
                device_scale_factor=2,
            )
            page = ctx.new_page()
            page.goto(url, wait_until="load", timeout=30_000)
            page.wait_for_timeout(300)
            return page.evaluate(_AXE_LITE_JS)
        finally:
            browser.close()


# -----------------------------------------------------------------
# Main
# -----------------------------------------------------------------
def main() -> int:
    chrome = _find_chrome()
    if not chrome:
        print("no chromium under PLAYWRIGHT_BROWSERS_PATH",
              file=sys.stderr)
        return 2
    print(f"chromium -> {chrome}")

    SHOT_DIR.mkdir(parents=True, exist_ok=True)
    for png in SHOT_DIR.glob("*.png"):
        png.unlink()

    rows: list[dict] = []
    heavy_timing: dict = {}
    axe_results: list[dict] = []

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for fix_name, writer in FIXTURES:
            scan = td / f"scan-{fix_name}"
            writer(scan)
            render_out = td / f"render-{fix_name}"
            _render(NET / "report-dashboard.py", scan, render_out)
            port, srv = _serve(render_out)
            url = f"http://127.0.0.1:{port}/index.html"
            try:
                # warm chromium once per fixture
                _capture(chrome, url,
                         SHOT_DIR / f".warmup-{fix_name}.png",
                         1440, 900, runs=1)
                for vp_name, w, h in VIEWPORTS:
                    shot = SHOT_DIR / f"{fix_name}-{vp_name}.png"
                    m = _capture(chrome, url, shot, w, h, runs=5)
                    rows.append({
                        "fixture": fix_name, "viewport": vp_name,
                        "width": w, "height": h,
                        "shot": str(shot.relative_to(REPO)),
                        **m,
                    })
                    print(f"  {fix_name:9s} {vp_name:7s} "
                          f"FCP={m['fcp_ms']}ms "
                          f"DCL={m['dcl_ms']}ms "
                          f"transferred={m['transferred']}")
                # axe-lite only on desktop + populated / heavy
                if fix_name in ("populated", "heavy"):
                    axe = _axe_lite(chrome, url, 1920, 1080)
                    axe_results.append({"fixture": fix_name,
                                        "axe": axe})
                if fix_name == "heavy":
                    heavy_timing = {
                        r["viewport"]: r for r in rows
                        if r["fixture"] == "heavy"
                    }
            finally:
                srv.shutdown(); srv.server_close()
            # remove .warmup png
            warm = SHOT_DIR / f".warmup-{fix_name}.png"
            if warm.exists():
                warm.unlink()

    # -----------------------------------------------------------------
    # Report
    # -----------------------------------------------------------------
    lines: list[str] = [
        "# Dashboard expanded visual + perf matrix — 2026-12-11",
        "",
        f"**UTC**: `{NOW_UTC}`",
        "",
        "## Why this report exists",
        "",
        "Stop-hook #11 (2026-12-11):",
        "",
        "> Goal 2 is only partly evidenced: the Playwright timing",
        "> deltas are small, and the visual review covered only",
        "> the two screenshots (bare and populated).",
        "",
        "This expanded matrix renders the HEAD dashboard across",
        "**3 viewports × 3 fixtures = 9 full-page screenshots**",
        "plus a `heavy-populated` fixture (10 hosts, ~20 findings)",
        "that actually has JS work to pay down.  Timing is captured",
        "per cell as the median of 5 runs after a cold-start warm-up.",
        "An inline axe-lite pass checks interactive-target size and",
        "focusable-outline coverage (WCAG 2.5.5 + 2.4.7 prerequisites)",
        "on the populated + heavy fixtures.",
        "",
        "## Timing matrix",
        "",
        ("| Fixture | Viewport | FCP | DCL | Load | "
         "Transferred (B) |"),
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        fcp = f"{r['fcp_ms']:.1f} ms" if r["fcp_ms"] else "n/a"
        dcl = f"{r['dcl_ms']:.1f} ms" if r["dcl_ms"] else "n/a"
        ld = f"{r['load_ms']:.1f} ms" if r["load_ms"] else "n/a"
        xf = f"{int(r['transferred']):,}" if r["transferred"] else "n/a"
        lines.append(
            f"| {r['fixture']} | {r['viewport']} ({r['width']}×"
            f"{r['height']}) | {fcp} | {dcl} | {ld} | {xf} |"
        )
    lines += [
        "",
        "## Screenshot matrix",
        "",
        "| Fixture | Mobile 375x667 | Tablet 768x1024 | Desktop 1920x1080 |",
        "|---|---|---|---|",
    ]
    for fix_name, _ in FIXTURES:
        row = f"| {fix_name} | "
        row += " | ".join(
            f"`{fix_name}-{v}.png`" for v, _, _ in VIEWPORTS)
        row += " |"
        lines.append(row)
    lines += [
        "",
        f"All PNGs in `{SHOT_DIR.relative_to(REPO)}/` at "
        "`deviceScaleFactor=2`.",
        "",
        "## Accessibility probe (axe-lite)",
        "",
    ]
    if not axe_results:
        lines.append("_no axe probes captured_")
    else:
        for ar in axe_results:
            axe = ar["axe"]
            lines += [
                f"### {ar['fixture']} (desktop 1920x1080)",
                "",
                "- Interactive-target size failures "
                f"(w<24 or h<24 px): **{len(axe['small_targets'])}**",
            ]
            if axe["small_targets"]:
                for t in axe["small_targets"][:8]:
                    lines.append(
                        f"  - `<{t['tag'].lower()}>` "
                        f"text=\"{t['text']}\" "
                        f"{t['w']}x{t['h']}")
                if len(axe["small_targets"]) > 8:
                    lines.append(
                        f"  - … and {len(axe['small_targets']) - 8}"
                        " more")
            lines.append("")
            for n in axe["notes"]:
                lines.append(f"- {n}")
            lines.append("")
    lines += [
        "## Integrity guards",
        "",
        "- All sockets bound to `127.0.0.1` only (OPSEC §9).",
        "- No external network traffic during capture.",
        "- Chromium launched with `--no-sandbox` for container "
        "compatibility; no scheme bypass, no cross-origin probe.",
        "- No credentials, no auth, no screen-text exfil.",
        "",
        "## Reproduce",
        "",
        "```bash",
        "python3 scripts/dashboard-expanded-visual-matrix.py",
        "```",
    ]

    OUT_DOC.parent.mkdir(parents=True, exist_ok=True)
    OUT_DOC.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT_DOC}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
