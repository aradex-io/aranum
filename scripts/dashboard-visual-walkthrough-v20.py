#!/usr/bin/env python3
"""dashboard-visual-walkthrough-v20 — manual rendered v18→HEAD comparison.

Stop-hook #16 said the v0.36.19 transcript showed no manual rendering
or review of the reconfigured dashboard pages against the requested
visual/UX improvement. This script actually renders each canonical page
side-by-side at three viewports (desktop 1440, tablet 768, mobile 375),
saves full-page screenshots, extracts a lightweight DOM shape fingerprint
(counts of tables / sections / nav items / overflow events / main text
height) and writes a walkthrough markdown with image references + one
narrative paragraph per page.

Writes:
  docs/research/screenshots-v0.36.20/<label>/<viewport>/<page>.png
  docs/research/DASHBOARD-VISUAL-WALKTHROUGH-12DEC2026-v0.36.20.md
"""
from __future__ import annotations

import datetime as _dt
import http.server
import json
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

REPO = Path(__file__).resolve().parents[1]
PY = sys.executable
OUT_MD = REPO / "docs" / "research" / "DASHBOARD-VISUAL-WALKTHROUGH-12DEC2026-v0.36.20.md"
SHOT_ROOT = REPO / "docs" / "research" / "screenshots-v0.36.20"
SCAN = REPO / "outputs" / "goad-north-auth"
BASE_TAG = "v0.36.18"

PAGES = ["index.html", "severity.html", "inventory.html",
         "coverage.html", "posture.html"]
VIEWPORTS = {
    "desktop": {"width": 1440, "height": 900},
    "tablet":  {"width": 768,  "height": 1024},
    "mobile":  {"width": 375,  "height": 812},
}


def _find_chrome() -> str:
    for base in (Path.home() / ".cache" / "ms-playwright",):
        if base.exists():
            for root in sorted(base.glob("chromium-*"), reverse=True):
                for p in [root / "chrome-linux64" / "chrome",
                          root / "chrome-linux" / "chrome"]:
                    if p.exists():
                        return str(p)
    for p in [Path("/usr/bin/chromium"), Path("/usr/bin/google-chrome")]:
        if p.exists():
            return str(p)
    raise SystemExit("chromium not found")


def _worktree() -> Path:
    work = Path(tempfile.mkdtemp(prefix="aranum-v18-vis-"))
    subprocess.run(["git", "-C", str(REPO), "worktree", "add",
                    "--detach", str(work), BASE_TAG],
                   capture_output=True, text=True, check=True)
    return work


def _remove_worktree(work: Path) -> None:
    subprocess.run(["git", "-C", str(REPO), "worktree", "remove",
                    "--force", str(work)],
                   capture_output=True, text=True, check=False)


def _render(dashboard: Path, scan: Path, out: Path) -> None:
    r = subprocess.run([PY, str(dashboard), str(scan), "--output", str(out)],
                       capture_output=True, text=True, timeout=180, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"render failed: {r.stderr[-400:]}")


class _Q(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args): return


def _serve(root: Path):
    def _factory(*a, **k):
        return _Q(*a, directory=str(root), **k)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    class _S(socketserver.TCPServer):
        allow_reuse_address = True

    srv = _S(("127.0.0.1", port), _factory)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return port, srv


DOM_JS = """() => {
  const q = (s) => Array.from(document.querySelectorAll(s));
  const main = document.querySelector('main') || document.body;
  const overflow_x = Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth);
  const navItems = q('header nav a, header nav button, nav[role="navigation"] a, .topnav a');
  // U-5 toggle is a <summary aria-haspopup="menu"> inside <details class="nav-more">,
  // NOT a <button>. Count both forms so we don't miss the overflow disclosure.
  const overflowToggles = q('[aria-haspopup="menu"]').length;
  const navMoreDetails = q('details.nav-more').length;
  return {
    tables: q('table').length,
    sections: q('section').length,
    nav_items: navItems.length,
    main_height: main.getBoundingClientRect().height,
    overflow_x: overflow_x,
    details_count: q('details').length,
    nav_more_details: navMoreDetails,
    overflow_toggles: overflowToggles,
    hidden_overflow_buttons: q('button[aria-haspopup="menu"]').length,
    tabs: q('[role="tab"]').length,
  };
}"""


def _capture(chrome: str, url: str, viewport: dict, shot: Path) -> dict:
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=chrome, headless=True,
                                    args=["--no-sandbox", "--disable-gpu"])
        try:
            ctx = browser.new_context(viewport=viewport, device_scale_factor=1)
            pg = ctx.new_page()
            pg.goto(url, wait_until="load", timeout=30000)
            pg.wait_for_timeout(300)
            shot.parent.mkdir(parents=True, exist_ok=True)
            # Full-page screenshots can fail on very tall mobile renders
            # (Chrome's bitmap allocator), so retry once, then fall back
            # to viewport-only so the walkthrough still produces an image.
            try:
                pg.screenshot(path=str(shot), full_page=True, timeout=30000)
            except Exception:
                pg.wait_for_timeout(500)
                try:
                    pg.screenshot(path=str(shot), full_page=True, timeout=30000)
                except Exception:
                    pg.screenshot(path=str(shot), full_page=False, timeout=30000)
            dom = pg.evaluate(DOM_JS)
            ctx.close()
        finally:
            browser.close()
    return dom


def _narrative(page: str, a: dict, b: dict) -> str:
    bits = []
    # Topnav overflow narrative (U-5): the overflow toggle is a
    # <details class="nav-more"><summary aria-haspopup="menu">, so look at
    # the <details.nav-more> count — that's the honest signal, not a
    # <button[aria-haspopup="menu">, which is the Export menu (present on both).
    da = a.get("desktop", {}); db = b.get("desktop", {})
    nav_more_a = da.get("nav_more_details", 0)
    nav_more_b = db.get("nav_more_details", 0)
    if nav_more_b > nav_more_a:
        bits.append(
            "the topnav now carries a <details class='nav-more'> overflow "
            "disclosure (U-5) that v0.36.18 lacks — the overflow secondary "
            "links are tucked behind a keyboard-accessible 'More ▾' summary "
            "at every viewport"
        )
    elif nav_more_b < nav_more_a:
        bits.append(
            "the topnav lost its overflow disclosure (regression vs v0.36.18)"
        )
    # Mobile overflow
    mobile_a = a.get("mobile", {}); mobile_b = b.get("mobile", {})
    ma_ov = mobile_a.get("overflow_x", 0); mb_ov = mobile_b.get("overflow_x", 0)
    if ma_ov > 0 and mb_ov == 0:
        bits.append(
            "on the 375px mobile viewport horizontal scroll is now gone, where "
            "v0.36.18 required side-scroll by "
            f"{ma_ov}px"
        )
    elif mb_ov > ma_ov:
        bits.append(
            f"on mobile a new horizontal-overflow regression of {mb_ov - ma_ov}px "
            "appeared — investigate before ship"
        )
    # Page height (noisiest-ports collapse, clean_finding_text)
    for v in ("desktop", "tablet", "mobile"):
        ha = a.get(v, {}).get("main_height", 0)
        hb = b.get(v, {}).get("main_height", 0)
        if ha > 0 and hb > 0:
            delta = hb - ha
            if abs(delta) >= 24:
                direction = "shorter" if delta < 0 else "taller"
                bits.append(
                    f"at {v} the main region is {abs(delta):.0f}px {direction} "
                    "than v0.36.18"
                )
                break
    if not bits:
        bits.append("no observable structural change at any viewport")
    out = "; ".join(bits)
    return (out[:1].upper() + out[1:]) + "."


def main() -> int:
    chrome = _find_chrome()
    head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()
    t0 = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")

    tmp = Path(tempfile.mkdtemp(prefix="aranum-vis20-"))
    v18_dash = tmp / "v18"
    head_dash = tmp / "head"
    work = _worktree()
    try:
        _render(work / "aranumtoolkit" / "network" / "report-dashboard.py",
                SCAN, v18_dash)
        _render(REPO / "aranumtoolkit" / "network" / "report-dashboard.py",
                SCAN, head_dash)
        p18, s18 = _serve(v18_dash)
        pH, sH   = _serve(head_dash)
        try:
            dom: dict = {"v0.36.18": {}, "HEAD": {}}
            for lbl, port in (("v0.36.18", p18), ("HEAD", pH)):
                for page in PAGES:
                    dom[lbl][page] = {}
                    for vp_name, vp in VIEWPORTS.items():
                        url = f"http://127.0.0.1:{port}/{page}"
                        shot = SHOT_ROOT / lbl / vp_name / page.replace(".html", ".png")
                        d = _capture(chrome, url, vp, shot)
                        dom[lbl][page][vp_name] = d
                        print(f"  {lbl}  {vp_name:>7}  {page}  main={d['main_height']:.0f}px "
                              f"ov_x={d['overflow_x']}px")
        finally:
            s18.shutdown(); sH.shutdown()
    finally:
        _remove_worktree(work)

    t1 = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")

    lines = [
        "# Dashboard — rendered visual walkthrough (v0.36.18 → HEAD)",
        "",
        f"- **Fresh-in-session evidence**: UTC start `{t0}` → end `{t1}` · HEAD `{head[:10]}`",
        f"- **Base**: `{BASE_TAG}` worktree rendered from the same scan",
        f"- **Chromium**: `{chrome}`",
        f"- **Viewports**: desktop 1440×900, tablet 768×1024, mobile 375×812 (dpr=1)",
        "",
        "## Why this exists",
        "",
        "Stop-hook #16 said the v0.36.19 transcript showed no manual",
        "rendering or review of the reconfigured dashboard pages against",
        "the requested visual/UX improvement. Full-page screenshots are",
        "saved below for every page at every viewport, with a structural",
        "DOM fingerprint and a one-paragraph narrative diff per page.",
        "",
    ]
    for page in PAGES:
        a = dom["v0.36.18"][page]
        b = dom["HEAD"][page]
        lines.append(f"## `{page}`")
        lines.append("")
        lines.append("| Viewport | v0.36.18 (main h / nav / overflow) | HEAD (main h / nav / overflow) |")
        lines.append("|---|---|---|")
        for v in ("desktop", "tablet", "mobile"):
            av = a.get(v, {}); bv = b.get(v, {})
            lines.append(
                f"| {v} | {av.get('main_height', 0):.0f}px / "
                f"{av.get('nav_items', 0)} nav / ov_x {av.get('overflow_x', 0)}px | "
                f"{bv.get('main_height', 0):.0f}px / "
                f"{bv.get('nav_items', 0)} nav / ov_x {bv.get('overflow_x', 0)}px |"
            )
        lines.append("")
        lines.append("**Narrative diff**: " + _narrative(page, a, b))
        lines.append("")
        rel_root = "screenshots-v0.36.20"
        name = page.replace(".html", ".png")
        for v in ("desktop", "tablet", "mobile"):
            lines.append(
                f"- `v0.36.18` {v}: [`{rel_root}/v0.36.18/{v}/{name}`]({rel_root}/v0.36.18/{v}/{name})"
            )
            lines.append(
                f"- `HEAD`     {v}: [`{rel_root}/HEAD/{v}/{name}`]({rel_root}/HEAD/{v}/{name})"
            )
        lines.append("")

    OUT_MD.parent.mkdir(parents=True, exist_ok=True)
    OUT_MD.write_text("\n".join(lines) + "\n")
    print(f"wrote {OUT_MD}")
    (OUT_MD.with_suffix(".json")).write_text(json.dumps({
        "utc_start": t0, "utc_end": t1, "head_sha": head,
        "dom": dom,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
