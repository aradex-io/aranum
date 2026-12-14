#!/usr/bin/env python3
"""report-dashboard.py — multi-page HTML dashboard for aranum runs.

Reads the $OUTDIR produced by `auto-enum.sh` (or a bulk-enum tree from
`bulk-enum-linux.sh`/`bulk-enum-windows.py`) and emits a static HTML site
that operators can open in any browser. No server, no CDN, no build step.

Pages:
    index.html              dashboard overview (severity tiles, top hosts/svcs)
    hosts.html              all hosts table (sortable + searchable)
    host_<safe-ip>.html     per-host findings + service inventory
    services.html           all services table
    service_<svc>.html      per-service findings + host list
    severity.html           severity landing
    severity_<sev>.html     filtered findings (critical/high/medium/low/info)
    timeline.html           chronological from run.log
    coverage.html           dispatch matrix
    data.json               client-side search payload
    assets/dashboard.css    styles
    assets/dashboard.js     filter/sort/search/theme-toggle

Stdlib only. Uses `report.py`'s `walk_findings` + severity rules as the data
layer — no duplication of classification logic.

Usage:
    python3 aranumtoolkit/network/report-dashboard.py --output dashboard/ <OUTDIR>
    python3 aranumtoolkit/network/report-dashboard.py --output dashboard/ --bulk <BULK-OUTDIR>
"""
from __future__ import annotations
import argparse
import html as _html
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path


def _dashboard_version() -> str:
    """Return `v<X.Y.Z>[+<sha>]` for the footer. Reads VERSION at the
    repo root; appends the short git SHA when available. Safe in any
    checkout: an empty VERSION file yields `unknown`, a missing git
    binary just drops the SHA. Never raises."""
    version = "unknown"
    try:
        # aranumtoolkit/network/report-dashboard.py → repo root is parents[2]
        repo_root = Path(__file__).resolve().parents[2]
        vfile = repo_root / "VERSION"
        if vfile.is_file():
            version = vfile.read_text().strip() or "unknown"
    except Exception:
        pass
    sha = ""
    try:
        r = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=2,
        )
        if r.returncode == 0:
            sha = r.stdout.strip()
    except Exception:
        pass
    return f"v{version}" + (f"+{sha}" if sha else "")


def _generated_at() -> str:
    """UTC timestamp for the footer / meta."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- v0.36.24 G2 efficiency wins (W-2 / W-3) -----------------------------
# Lean minifiers run at dashboard-write time only. Both preserve semantics:
# _minify_css strips /* ... */ comments and collapses structural whitespace;
# _minify_js strips line-start `//` comments and runs of blank lines and
# never touches string literals or `/* ... */` JS comments (JSON-safe).
_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_WS_AROUND_SYM_RE = re.compile(r"\s*([{};:,>+~])\s*")
_CSS_WS_RUN_RE = re.compile(r"\s+")


def _minify_css(src: str) -> str:
    """Byte-shrink dashboard CSS: drop comments + collapse structural WS.

    Semantics preserved — strips `/* ... */` blocks, collapses runs of
    whitespace to a single space, trims whitespace around CSS
    structural tokens (`{`, `}`, `:`, `;`, `,`, combinators). Does not
    touch values (so `url(...)` with spaces stays intact).
    """
    out = _CSS_COMMENT_RE.sub("", src)
    out = _CSS_WS_RUN_RE.sub(" ", out)
    out = _CSS_WS_AROUND_SYM_RE.sub(r"\1", out)
    return out.strip()


def _minify_js(src: str) -> str:
    """Byte-shrink dashboard JS by dropping line-start `//` comments and
    runs of blank lines.

    Conservative — never touches string literals (because it only drops
    whole lines whose first non-space char is `//`) and never touches
    `/* ... */` block comments (which may carry licence text the browser
    otherwise never sees). ASI-safe because entire-line removal only.
    """
    lines = []
    prev_blank = False
    for line in src.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("//"):
            continue
        is_blank = not stripped
        if is_blank and prev_blank:
            continue
        prev_blank = is_blank
        lines.append(line)
    return "\n".join(lines)
# --- end v0.36.24 G2 wins ------------------------------------------------

# Reuse report.py — single source of truth for severity rules + walkers.
_THIS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_THIS_DIR))
import report as rpt  # noqa: E402
import wiki  # noqa: E402

# Quick-win wiki pages, loaded once: {service_key: page}. alias→key lookup lets a
# finding's service (incl. metadata aliases) resolve to its page.
_WIKI_PAGES = wiki.load_pages()
_WIKI_ALIAS = wiki.alias_map(_WIKI_PAGES)


def _load_dispatcher_validation() -> dict | None:
    """Return the dispatcher validation snapshot, or None if the file is
    absent / malformed.  Rendered as the coverage-strip on the index hero
    so the operator can see fleet-coverage at a glance (v0.36.16 G2)."""
    p = _THIS_DIR / "dispatcher_validation.json"
    try:
        with p.open("r", encoding="utf-8") as fh:
            d = json.load(fh)
        c = d.get("counts") or {}
        d.setdefault("total_dispatchers",
                     sum(int(v) for v in c.values()) if c else 0)
        return d
    except (OSError, ValueError):
        return None


_DISPATCHER_VALIDATION = _load_dispatcher_validation()


def _wiki_key_for(service: str) -> str | None:
    """Return the wiki page key for a finding/service, or None if no page exists."""
    return _WIKI_ALIAS.get((service or "").strip().lower())

# --------------------------------------------------------------- constants
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}

#   Primary links (always visible, left side of nav):
#   Dashboard · Inbox · Hosts · Services · Severity · Inventory
#   Secondary links (folded into a "More ▾" overflow menu below ~960px, and
#   still rendered inline above that width): Guidance · Active Directory ·
#   Posture · Categories · ATT&CK · Timeline · Coverage · Wiki
# U-5 (DASHBOARD-UX-AUDIT-12DEC2026): the nav grew to 13 links + 4 tool
# buttons + brand + search; on narrow viewports it wrapped to two lines and
# pushed the navtools row below. The split keeps the 6 most-used links
# always visible and buries the rest under a disclosure menu.
NAV_ITEMS_PRIMARY = [
    ("Dashboard", "index.html"),
    ("Inbox",     "inbox.html"),
    ("Hosts",     "hosts.html"),
    ("Services",  "services.html"),
    ("Severity",  "severity.html"),
    ("Inventory", "inventory.html"),
]
NAV_ITEMS_OVERFLOW = [
    ("Guidance",  "guidance.html"),
    ("Active Directory", "ad.html"),
    ("Posture",   "posture.html"),
    ("Categories", "categories.html"),
    ("ATT&CK",    "attack.html"),
    ("Timeline",  "timeline.html"),
    ("Coverage",  "coverage.html"),
    ("Wiki",      "wiki.html"),
]
NAV_ITEMS = NAV_ITEMS_PRIMARY + NAV_ITEMS_OVERFLOW

# Set by main() when `--parent <path>` is passed on a child generation, so a
# `← campaign index` link is prepended to the topnav on EVERY generated page.
# None (default) = standalone dashboard, no back-link. See H-1 (audit
# DASHBOARD-UX-AUDIT-11DEC2026.md): parent dashboard must be reachable from
# every child page.
_PARENT_INDEX_HREF: str | None = None
# F14 (stop-hook #18): engagement source identifier carried in the page
# chrome so every page (not just the Dashboard index) tells the operator
# which run they are inside. Set from the model's out_dir basename at
# build time via set_engagement_name().
_ENGAGEMENT_NAME: str | None = None


def set_engagement_name(name: str | None) -> None:
    global _ENGAGEMENT_NAME
    _ENGAGEMENT_NAME = (name.strip() or None) if isinstance(name, str) else None

# Default ports for services where the dispatcher doesn't encode the port in
# its filenames AND the finding text doesn't always carry a port. Best-effort —
# operators interpret missing port as "default for that service".
DEFAULT_PORTS: dict[str, list[int]] = {
    "smb":         [445, 139],
    "ldap":        [389, 636],
    "kerberos":    [88],
    "winrm":       [5985, 5986],
    "rdp":         [3389],
    "ssh":         [22],
    "ftp":         [21],
    "snmp":        [161],
    "nfs":         [2049],
    "dns":         [53],
    "mssql":       [1433],
    "mysql":       [3306],
    "postgres":    [5432],
    "mongo":       [27017],
    "redis":       [6379],
    "vnc":         [5900],
    "rabbitmq":    [15672, 5672],
    "memcached":   [11211],
    "couchdb":     [5984],
    "etcd":        [2379, 2380],
    "docker":      [2375, 2376],
    "kubernetes":  [6443, 8080, 10250],
    "ipmi":        [623],
    "elastic":     [9200, 5601],
    "jmx":         [1099, 9999],
    "ajp":         [8009],
    "oracle":      [1521],
    "pop3":        [110, 995],
    "imap":        [143, 993],
    "telnet":      [23],
    "rsync":       [873],
    "mqtt":        [1883, 8883],
    "sip":         [5060],
    "ipp":         [631],
    "zookeeper":   [2181],
    "cassandra":   [9042],
    "kafka":       [9092],
    "neo4j":       [7474, 7687],
    "influxdb":    [8086],
    "solr":        [8983],
    "consul":      [8500],
    "vault":       [8200],
    "msrpc":       [135],
    "netbios-ns":  [137],
    "ike":         [500],
    "slp":         [427],
    "radius":      [1812, 1813],
    "print":       [9100, 515],
    "flexnet":     [27000],
    "hpc":         [6817, 9618, 8088],
    "monitoring":  [10050, 5666, 8089],
    "backup":      [9392, 1556],
    "jabber":      [5222, 5269],
    "http":        [80, 443, 8080, 8443],
}


# H-5 — credentialed-enum evidence tokens. A finding whose evidence_path
# carries one of these came from a credentialed collector (no network port
# scan), so inventory rows seeded from DEFAULT_PORTS for that host render as
# AUTH instead of claiming they were probed.
_AUTH_EVIDENCE_HINTS = ("winrm", "ssh-key", "ssh_key", "winenum", "linenum")


# M-14 — evidence-base plumbing. The CLI `--evidence-base URL` wraps every
# rendered evidence_path in a clickable <a href="<base>/<path>">; default is
# None, which leaves the plain-text behaviour unchanged. The setter is a
# module-level hook so no API signature needs to change for the render sites.
_EVIDENCE_BASE: str | None = None


def set_evidence_base(base: str | None) -> None:
    """Set the dashboard-wide evidence-path hyperlink base (M-14).

    Called once by `main()` from the `--evidence-base` CLI arg. `None` keeps
    the pre-v0.36.4 behaviour (plain `<code>` rendering).
    """
    global _EVIDENCE_BASE
    _EVIDENCE_BASE = base.rstrip("/") if base else None


# M-15 — DASHBOARD-UX-AUDIT-11DEC2026. Cap the inbox at a configurable row
# count. Measured render floor:
#   n=100   13 ms  / 100 KB
#   n=500   28 ms  / 491 KB
#   n=1000  53 ms  / 980 KB
#   n=2000  92 ms  / 1.97 MB   <-- default cap, browser is still snappy
#   n=5000 241 ms  / 4.93 MB   <-- HTML >5MB; browser filter/sort noticeably lags
#   n=10000 429 ms / 9.87 MB   <-- degraded UX
# Rather than ship a full virtualized DOM for a floor that 99% of campaigns
# never hit, the cap keeps the page snappy at any scale and names the omitted
# rows so the operator knows to drop to the full data.json / inbox CSV export.
_INBOX_LIMIT: int = 2000

def set_inbox_limit(limit: int | None) -> None:
    global _INBOX_LIMIT
    _INBOX_LIMIT = int(limit) if limit is not None else 2000


def render_evidence_cell(evidence_path: str) -> str:
    """Render an evidence_path for a dashboard cell (M-14).

    With no `--evidence-base` set (default), returns the pre-v0.36.4
    `<code class="mono small">…</code>` markup. With a base configured,
    wraps the code in an `<a href="<base>/<path>">` so operators can
    one-click the raw artifact. Empty paths return an empty string
    (not a dangling link). Escapes both the path and the href.
    """
    if not evidence_path:
        return ""
    import html as _html
    safe_path = _html.escape(evidence_path)
    # H-8 full: every rendered evidence_path cell carries a title tooltip
    # with the full path, so narrow columns don't hide the last segments.
    title_attr = _html.escape(evidence_path, quote=True)
    if _EVIDENCE_BASE is None:
        return f'<code class="mono small" title="{title_attr}">{safe_path}</code>'
    # Strip any leading slash so the base is consistently joined
    # whether the path is absolute or relative to an artifacts root.
    rel = evidence_path.lstrip("/")
    href = _html.escape(f"{_EVIDENCE_BASE}/{rel}")
    return (
        f'<a href="{href}" class="mono small evidence-link" '
        f'title="{title_attr}" rel="noopener">'
        f'<code class="mono small">{safe_path}</code></a>'
    )


def _is_credentialed_host(fs: list[dict]) -> bool:
    """Return True when at least one finding on this host came from a
    credentialed enum (evidence_path carries winrm/ssh-key/winenum/linenum).

    Used by H-5 to decide whether to render inventory rows as AUTH rather
    than PROBED when the port column was synthesized from DEFAULT_PORTS.
    """
    for f in fs:
        ep = (f.get("evidence_path") or "").lower()
        if any(h in ep for h in _AUTH_EVIDENCE_HINTS):
            return True
    return False

# Regex for finding ports inside artifact filenames like:
#   seal_https_8200.txt     → 8200
#   jetdirect_9100_banner.bin → 9100
#   yarn_8088_info.json     → 8088
_PORT_IN_FILENAME = re.compile(r"_(\d{2,5})(?:_|\.)")

# Regex for finding ports inside arbitrary finding text:
#   - "http://10.0.0.5:8090/something"
#   - "https://[::1]:8200"
#   - "Vault reachable (https): 10.0.0.50:8200 — ..."
#   - bare "10.0.0.5:445"
_PORT_IN_TEXT = re.compile(
    r"(?:"
    r"://(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+):(\d{1,5})"  # url://host:port
    r"|"
    r"(?<![0-9])(?:\d{1,3}\.){3}\d{1,3}:(\d{1,5})\b"      # ipv4:port
    r")"
)
# Regex for extracting an IPv4 from arbitrary text (re-attribution of
# `(dispatcher)`-bucketed findings to real hosts).
_IPV4_IN_TEXT = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}\d{1,3})(?![0-9.])")
_ANSI_RE = re.compile(r"(?:\x1b)?\[[0-9;]*m")
_EVIDENCE_PREVIEW_LIMIT = 2400
_EVIDENCE_PREVIEW_MAX_FILE = 512 * 1024
_EVIDENCE_PREVIEW_SUFFIXES = {
    ".txt", ".log", ".json", ".xml", ".html", ".htm", ".csv", ".yaml", ".yml",
    ".conf", ".config", ".ini", ".env", ".md",
}

# Scheme → default port mapping. Used when a finding line carries a URL
# without an explicit port (e.g., `https://10.0.0.30/` → port 443).
_SCHEME_DEFAULTS: list[tuple[str, int]] = [
    ("https://",  443),
    ("http://",   80),
    ("ssh://",    22),
    ("ftp://",    21),
    ("rsync://",  873),
    ("ldap://",   389),
    ("ldaps://",  636),
]


def find_best_port(line: str, candidate_ports: set[int]) -> int | None:
    """Resolve a finding line to the most likely port among candidates.

    Resolution order:
      1. Explicit ports in line text (regex match).
      2. Scheme default from URL prefix (e.g., https:// → 443).
      3. Single candidate (no ambiguity).
      4. None → attribute to all candidates (caller's choice).
    """
    explicit: set[int] = set()
    for m in _PORT_IN_TEXT.finditer(line):
        p = int(m.group(1) or m.group(2) or 0)
        if 1 <= p <= 65535 and p in candidate_ports:
            explicit.add(p)
    if explicit:
        return min(explicit)
    line_l = line.lower()
    for sch, dport in _SCHEME_DEFAULTS:
        if sch in line_l and dport in candidate_ports:
            return dport
    if len(candidate_ports) == 1:
        return next(iter(candidate_ports))
    return None

# --------------------------------------------------------------- helpers
def e(s) -> str:
    """HTML-escape, accepting any type."""
    return _html.escape(str(s) if s is not None else "", quote=True)


def clean_line(s: str) -> str:
    return _ANSI_RE.sub("", str(s) if s is not None else "")


def safe_name(s: str) -> str:
    """Map an arbitrary string (IP, hostname, service name) to a filesystem-safe
    filename component. Replaces `:`, `/`, `\\`, spaces, brackets."""
    return re.sub(r"[^A-Za-z0-9._-]+", "-", str(s)).strip("-") or "unknown"


def _real_host(host) -> bool:
    """True iff `host` is a usable endpoint key — i.e. it survives safe_name()'s
    sanitiser as a non-empty filename component rather than collapsing to the
    "unknown" fallback. This is the SINGLE predicate behind every host-keyed
    guard: it rejects "", whitespace, AND punctuation-only names like "[]" /
    "[ ]" / "()" that are non-blank as strings yet map to safe_name()=="unknown"
    and would otherwise manufacture a host_unknown.html link with no matching
    page. Mirrors safe_name's sanitiser so the two cannot drift. (dashboard
    DEFECT 2.)"""
    return bool(re.sub(r"[^A-Za-z0-9._-]+", "-", str(host or "")).strip("-"))


def target_page(f: dict) -> str:
    """The page a finding's target links to. A domain-scope (AD posture) finding
    is keyed by a domain, not a host, and links to that domain's posture section
    on the AD page. A run-scope / unattributed finding (no usable host) has no
    host page — it links to its severity page (always generated, and where it is
    listed) instead of a non-existent host_unknown.html. (dashboard DEFECT 2.)

    The `_real_host` check runs on the RAW value from `f.get("host")`, not on
    `str(...)` of it, so non-string junk like `None` / `0` / `False` (which
    `str()` turns into truthy filenames `"None"` / `"0"` / `"False"`) is routed
    to the severity-page chip — matching the raw-value gating that `by_host`,
    the services/hosts maps, inventory and posture normalisation apply."""
    raw = f.get("host", "")
    if f.get("scope") == "domain":
        return f"ad.html#domain-{safe_name(str(raw))}"
    if not _real_host(raw):
        return f"severity_{safe_name(f.get('severity') or 'info')}.html"
    return f"host_{safe_name(str(raw))}.html"


def target_link(f: dict, mono: bool = False) -> str:
    """Scope-aware target cell: host link, a domain link + a "domain" label, or —
    for a run-scope / unattributed finding (no usable host) — a labelled
    "run-scope" chip linking to its severity page (never a blank anchor to
    host_unknown.html). Mirrors `target_page`'s raw-value gating so `None` / `0`
    / `False` host values cannot slip past as `"None"` / `"0"` / `"False"`.
    (dashboard DEFECT 2.)"""
    raw = f.get("host", "")
    if f.get("scope") != "domain" and not _real_host(raw):
        return (f'<a href="{e(target_page(f))}">'
                f'<span class="chip chip-scope">run-scope</span></a>')
    host = str(raw)
    text = f'<code class="mono">{e(host)}</code>' if mono else e(host)
    link = f'<a href="{e(target_page(f))}">{text}</a>'
    if f.get("scope") == "domain":
        link += ' <span class="chip chip-scope">domain</span>'
    return link


def fmt_time(ts: str | None) -> str:
    if not ts:
        return ""
    return e(ts)


def severity_chip(sev: str) -> str:
    if not sev or sev == "none":
        return '<span class="muted">—</span>'
    return (
        f'<span class="chip chip-{e(sev)}" '
        f'data-severity="{e(sev)}">{e(sev.upper())}</span>'
    )


def truncate(s: str, n: int = 240) -> str:
    s = s.strip()
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


_FINDING_PREFIX_RE = re.compile(
    r"^\s*(?:\[(?:\+|!|!!|i)\]|[-*=]+|===\s*)\s*"
)
_FINDING_SUFFIX_RE = re.compile(r"\s*=+\s*$")
_FINDING_SEV_RE = re.compile(
    r"^\s*(?:CRITICAL|HIGH|MEDIUM|LOW|INFO)\s*[:\-]\s*",
    re.IGNORECASE,
)


def clean_finding_text(s: str) -> str:
    """Strip the noisy emit-decoration prefixes/suffixes (`[!]`, `===`,
    leading `*`, repeated `CRITICAL:`) from a dispatcher emit line
    before it is rendered in a table column.  The full original line
    is preserved on the `title=` tooltip by the caller, so no
    information is lost — this only improves scan-ability of the
    recent-findings column and the host/service cards."""
    if not s:
        return s
    # Prefix strip up to two rounds: `[!] CRITICAL: ...` → `CRITICAL: ...`
    # → `...`
    out = s
    for _ in range(2):
        out = _FINDING_PREFIX_RE.sub("", out)
        out = _FINDING_SEV_RE.sub("", out)
    out = _FINDING_SUFFIX_RE.sub("", out)
    out = out.strip()
    return out or s.strip()


def evidence_preview(out_dir: Path, rel_path: str) -> str:
    """Return a small text preview for dashboard disclosure panes."""
    try:
        fp = (out_dir / rel_path).resolve()
        root = out_dir.resolve()
        if root not in fp.parents and fp != root:
            return ""
        if not fp.is_file() or fp.stat().st_size > _EVIDENCE_PREVIEW_MAX_FILE:
            return ""
        if fp.suffix.lower() not in _EVIDENCE_PREVIEW_SUFFIXES and not fp.name.startswith(("exposed_", "prod_", "headers_", "cors_")):
            return ""
        raw = fp.read_bytes()[:_EVIDENCE_PREVIEW_LIMIT]
        if b"\x00" in raw:
            return ""
        text = raw.decode("utf-8", errors="replace")
        text = clean_line(text).strip()
        if fp.stat().st_size > len(raw):
            text += "\n... truncated ..."
        return text
    except Exception:
        return ""


def max_severity(findings: list[dict]) -> str:
    """Return the highest-severity string in a finding list, or 'none' if empty.
    The sentinel 'none' is rendered as a muted em-dash by severity_chip()."""
    if not findings:
        return "none"
    return min((f["severity"] for f in findings), key=lambda s: SEVERITY_RANK.get(s, 99))


def finding_priority(f: dict) -> int:
    """Return operator priority for a finding, deriving a stable fallback for
    legacy report.py findings that predate structured priority fields."""
    if isinstance(f.get("priority"), int):
        return f["priority"]
    if isinstance(f.get("priority"), str):
        pri = f["priority"].upper().strip()
        if pri in {"P0", "P1", "P2", "P3"}:
            return {"P0": 950, "P1": 800, "P2": 600, "P3": 350}[pri]
        if pri.isdigit():
            return int(pri)
    sev_base = {"critical": 900, "high": 750, "medium": 550, "low": 300, "info": 100}
    service_bonus = {
        "smb": 60, "ldap": 60, "kerberos": 60, "winrm": 50, "mssql": 45,
        "docker": 80, "kubernetes": 80, "etcd": 80, "vault": 70,
        "backup": 70, "ipmi": 60, "http": 20, "https": 20,
    }
    return min(999, sev_base.get(f.get("severity", "info"), 100) + service_bonus.get(f.get("service", ""), 0))


def finding_title(f: dict) -> str:
    if f.get("title"):
        return str(f["title"])
    line = clean_line(str(f.get("line", ""))).strip()
    return truncate(line, 110) or "Finding"


def finding_confidence(f: dict) -> str:
    return str(f.get("confidence") or "medium")


def finding_status(f: dict) -> str:
    return str(f.get("triage_status") or "new")


def finding_next_action(f: dict) -> str:
    actions = f.get("next_actions")
    if isinstance(actions, list) and actions:
        return str(actions[0])
    return "Review evidence and validate impact"


def build_inbox(findings: list[dict]) -> list[dict]:
    rank = {"new": 0, "needs-validation": 1, "accepted": 2, "suppressed": 3}
    confidence_rank = {"high": 0, "medium": 1, "low": 2}
    rows = []
    for f in findings:
        row = dict(f)
        row["priority"] = finding_priority(f)
        row["title"] = finding_title(f)
        row["confidence"] = finding_confidence(f)
        row["triage_status"] = finding_status(f)
        row["next_action"] = finding_next_action(f)
        rows.append(row)
    rows.sort(key=lambda r: (
        rank.get(r["triage_status"], 9),
        -int(r["priority"]),
        SEVERITY_RANK.get(r.get("severity", "info"), 99),
        confidence_rank.get(r["confidence"], 9),
        r.get("host", ""),
        r.get("service", ""),
    ))
    return rows


# --------------------------------------------------------------- run-log scrape
_RUNLOG_LINE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\s+(?P<msg>.*)$")


def read_run_log(out_dir: Path) -> list[dict]:
    """Parse `run.log` lines into ordered events. Lines without timestamps are
    folded into the previous event."""
    rl = out_dir / "run.log"
    if not rl.is_file():
        return []
    events: list[dict] = []
    last: dict | None = None
    for line in rl.read_text(errors="replace").splitlines():
        m = _RUNLOG_LINE.match(line)
        if m:
            last = {"ts": m.group("ts"), "msg": m.group("msg")}
            events.append(last)
        elif last is not None:
            last["msg"] += " " + line.strip()
    return events


def read_guidance(out_dir: Path) -> list[dict]:
    """Load optional planner guidance. The planner writes guidance.json at the
    auto-enum output root; dashboards generated from older runs simply get an
    empty guidance page."""
    gp = out_dir / "guidance.json"
    if not gp.is_file():
        return []
    try:
        obj = json.loads(gp.read_text(errors="replace"))
    except Exception:
        return [{
            "id": "guidance:parse-error",
            "priority": 0,
            "type": "dashboard-warning",
            "title": "guidance.json could not be parsed",
            "reason": f"Invalid JSON in {gp.name}",
            "recommended_next": "Regenerate the planner guidance",
            "evidence": [str(gp)],
        }]
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        for key in ("guidance", "items", "recommendations"):
            if isinstance(obj.get(key), list):
                return obj[key]
    return []


# ----------------------------------------------------------- run health (G10)
_RUN_HEALTH_RE = re.compile(r"^\s*\[!\]\s*(?P<msg>.+?)\s*$")
_RUN_HEALTH_REASONS = (
    ("timeout", re.compile(r"\b(time ?d? ?out|timeout|deadline exceeded)\b", re.I)),
    ("missing-tool", re.compile(r"\b(not installed|not found|missing|no such file|command not found|unavailable)\b", re.I)),
    ("refused", re.compile(r"\b(refused|unreachable|reset|no route|connection closed|denied)\b", re.I)),
    ("error", re.compile(r"\b(error|failed|exception|traceback|crash)\b", re.I)),
)


def _run_health_reason(msg: str) -> str:
    for name, rx in _RUN_HEALTH_REASONS:
        if rx.search(msg):
            return name
    return "other"


def build_run_health(out_dir: Path, rules) -> list[dict]:
    """G10 — operational gaps: `[!]` warning lines in any `_dispatcher.log`
    that NO severity rule grades (tool missing, refused, timed out, errored).
    Grouped by service (the dispatcher-log's parent dir) and reason, with a
    count and one sample line. These are coverage gaps, not findings."""
    agg: "dict[tuple[str, str], dict]" = {}
    for log in sorted(out_dir.rglob("_dispatcher.log")):
        if rpt._is_generated_dashboard_dir(log.parent):
            continue
        service = log.parent.name if log.parent != out_dir else "(run)"
        try:
            text = log.read_text(errors="replace")
        except Exception:
            continue
        for raw in text.splitlines():
            m = _RUN_HEALTH_RE.match(raw)
            if not m:
                continue
            msg = m.group("msg")
            # Skip anything a severity rule actually grades — that is a finding,
            # not a coverage gap.
            if rpt._classify_line(raw, rules) is not None:
                continue
            reason = _run_health_reason(msg)
            key = (service, reason)
            slot = agg.setdefault(key, {"service": service, "reason": reason,
                                        "count": 0, "sample": msg})
            slot["count"] += 1
    order = {"timeout": 0, "missing-tool": 1, "refused": 2, "error": 3, "other": 4}
    return sorted(agg.values(), key=lambda s: (s["service"], order.get(s["reason"], 9)))


def _dc_hosts(inventory: list[dict]) -> list[str]:
    """Domain controllers: hosts exposing Kerberos (88) plus LDAP (389) or SMB
    (445) — the inventory signature of a DC."""
    ports: "dict[str, set[int]]" = defaultdict(set)
    for r in inventory:
        host = r.get("host")
        if not host:
            continue
        try:
            pnum = int(r.get("port"))  # inventory ports may be int or numeric str
        except (TypeError, ValueError):
            continue
        ports[str(host)].add(pnum)
    dcs = [h for h, ps in ports.items() if 88 in ps and (389 in ps or 445 in ps)]
    return sorted(dcs)


# --------------------------------------------------------------- aggregation
def _is_run_scope(f: dict) -> bool:
    """A finding the collector could not attribute to a known endpoint. Prefer
    the additive `scope` field (D1.3); fall back to the legacy `(dispatcher)`
    host sentinel for a findings.json written before scope existed. A finding
    with NO host at all is likewise unattributed — it must not seed a `("", svc)`
    inventory row that then links to a non-existent host_unknown.html.
    (dashboard DEFECT 2.)"""
    scope = f.get("scope")
    if scope == "domain":
        return False
    if scope == "run":
        return True
    if not _real_host(f.get("host")):
        return True
    return f.get("host") == "(dispatcher)"


def build_index(out_dir: Path, bulk: bool, rules_path: Path | None) -> dict:
    """Produce the in-memory model that every renderer reads from.

    Collection is delegated to `report.collect()` (D1.6): the dashboard no
    longer detects bulk layout or walks findings itself, so its data can never
    diverge from findings.json. Layout is now auto-detected inside collect()
    and is authoritative — the `bulk` parameter (the CLI `--bulk` flag) is
    overwritten by the detected mode. This fixes the old path, which walked a
    bulk tree as auto-enum whenever `--bulk` was omitted; the flag survives
    only as an advisory no-op. Endpoint attribution (dispatcher -> host:port)
    already happened inside collect(), so the old known-hosts re-attribution
    pass is gone."""
    # Mirror report.py:main — the AD-depth rules (Kerberoast/AS-REP, ESC1,
    # cpassword, LAPS-readable, PwnKit, writable-pipe) are CRITICAL findings.
    rules = rpt._compose_rules(rpt._load_rules(rules_path), rpt._AD_DEPTH_RULES)
    diagnostics: "list[dict]" = []
    collection = rpt.collect(out_dir, rules, diagnostics=diagnostics)
    findings = collection.findings
    bulk = collection.mode == "bulk-enum"

    # S4/D5 marked tree (local-enum.py): bulk hosts live one level down under
    # `_aranum_bulk_root` dirs and are keyed by their canonical _meta.json host,
    # not the opaque endpoint-key dir name. `marked` covers both the mixed tree
    # and a --self-only ("bulk-enum") marked tree; `legacy_bulk` is the old
    # flat bulk tree with no markers, whose behavior is unchanged.
    roots = rpt._bulk_roots(out_dir)
    marked = bool(roots)
    root_names = {r.name for r in roots}
    legacy_bulk = bulk and not marked
    bulk_host_index: dict[str, Path] = {}
    if marked:
        for root in roots:
            for host_dir in sorted(p for p in root.iterdir() if p.is_dir() and not p.is_symlink()):
                mp = host_dir / "_meta.json"
                if not mp.is_file():
                    continue
                try:
                    host = str(json.loads(mp.read_text(errors="replace")).get("host") or host_dir.name)
                except Exception:
                    host = host_dir.name
                bulk_host_index.setdefault(host, host_dir)

    summary = rpt._summary(findings, out_dir)

    # Group findings by host + service for cheap lookup
    by_host: dict[str, list[dict]] = defaultdict(list)
    by_service: dict[str, list[dict]] = defaultdict(list)
    by_severity: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        # A domain-scope (AD posture) finding is keyed by domain, not a host, so
        # it must not create a host row or a host page. A run-scope / unattributed
        # finding carries no host (host == "") — it likewise must not create a
        # blank-labelled host row, an empty anchor, or a malformed
        # host_unknown.html page. Both still count in the service / severity /
        # inbox / categories views built below. (dashboard DEFECT 2.)
        if f.get("scope") != "domain" and _real_host(f.get("host")):
            by_host[f["host"]].append(f)
        by_service[f["service"]].append(f)
        by_severity[f["severity"]].append(f)

    # Service inventory per host — every dir under $OUT/<svc>/<ip>/ that exists
    services_per_host: dict[str, set[str]] = defaultdict(set)
    hosts_per_service: dict[str, set[str]] = defaultdict(set)
    if not legacy_bulk:
        # auto-enum / mixed service dirs ($OUT/<svc>/<ip>/); skip marked roots.
        for svc_dir in sorted(
            p for p in out_dir.iterdir()
            if p.is_dir() and not rpt._is_generated_dashboard_dir(p)
            and p.name not in root_names
        ):
            for host_dir in sorted(p for p in svc_dir.iterdir() if p.is_dir()):
                name = host_dir.name
                ip = name.rsplit("_", 1)[0] if "_" in name and name.rsplit("_", 1)[-1].isdigit() else name
                services_per_host[ip].add(svc_dir.name)
                hosts_per_service[svc_dir.name].add(ip)
    if legacy_bulk:
        # Legacy flat bulk tree: every top-level dir is a host (keyed by dir name).
        for host_dir in sorted(
            p for p in out_dir.iterdir() if p.is_dir() and not p.is_symlink()
        ):
            for fname, svc in (("linenum.txt", "linenum"), ("winenum.txt", "winenum")):
                if (host_dir / fname).is_file():
                    services_per_host[host_dir.name].add(svc)
                    hosts_per_service[svc].add(host_dir.name)
    if marked:
        # Marked bulk hosts, keyed by canonical _meta.json host.
        for host, host_dir in bulk_host_index.items():
            for fname, svc in (("linenum.txt", "linenum"), ("winenum.txt", "winenum")):
                if (host_dir / fname).is_file():
                    services_per_host[host].add(svc)
                    hosts_per_service[svc].add(host)

    # CENTRAL GUARD: drop any blank/whitespace host key from the host-keyed
    # structures (a service-dir name like "_80" normalises to ""). A blank host
    # here would seed the all-hosts union that generates host pages and the hosts
    # table, producing a host_unknown.html page + a blank-labelled row. Mirrors
    # the inventory choke point, so no populate site can reintroduce it. (DEFECT 2.)
    services_per_host = defaultdict(
        set, {h: svcs for h, svcs in services_per_host.items() if _real_host(h)})
    hosts_per_service = defaultdict(
        set, {svc: {h for h in hosts if _real_host(h)} for svc, hosts in hosts_per_service.items()})

    events = read_run_log(out_dir)
    per_host_verdicts = collection.per_host or {}
    posture_hosts, domains = _normalize_posture(
        (collection.posture or {}).get("hosts") if isinstance(collection.posture, dict) else {},
        collection.domains)

    # ----- port discovery (three sources, unioned) -----
    # Map (host, service) -> set[int] of ports observed.
    ports_per_host_svc: dict[tuple[str, str], set[int]] = defaultdict(set)

    if not bulk:
        # Source 1 — authoritative: $OUTDIR/_targets_<svc>.txt lines are
        # exactly what auto-enum dispatched.
        for tf in out_dir.glob("_targets_*.txt"):
            svc = tf.name[len("_targets_"): -len(".txt")]
            try:
                for line in tf.read_text(errors="replace").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if ":" not in line:
                        continue
                    if line.startswith("["):
                        # [v6]:port
                        ip, _, port = line.rpartition("]:")
                        ip = ip.lstrip("[")
                    else:
                        ip, _, port = line.rpartition(":")
                    # Reject a target line with no host or an out-of-range port
                    # (e.g. a bare ":80"): an empty host would seed a ("", svc)
                    # inventory row that links to a non-existent host_unknown.html
                    # while no host page is generated. (dashboard DEFECT 2 —
                    # _targets_* inventory path.)
                    if ip and port.isdigit() and 1 <= int(port) <= 65535:
                        ports_per_host_svc[(ip, svc)].add(int(port))
            except Exception:
                pass

        # Source 2 — filenames under $OUTDIR/<svc>/<ip>/*.
        for svc_dir in out_dir.iterdir():
            if (
                not svc_dir.is_dir()
                or svc_dir.name.startswith("_")
                or svc_dir.name in root_names
                or rpt._is_generated_dashboard_dir(svc_dir)
            ):
                continue
            for host_dir in svc_dir.iterdir():
                if not host_dir.is_dir():
                    continue
                ip = host_dir.name.rsplit("_", 1)[0] if "_" in host_dir.name and host_dir.name.rsplit("_", 1)[-1].isdigit() else host_dir.name
                # If the dir name already encodes <ip>_<port>, capture it
                if "_" in host_dir.name and host_dir.name.rsplit("_", 1)[-1].isdigit():
                    ports_per_host_svc[(ip, svc_dir.name)].add(int(host_dir.name.rsplit("_", 1)[-1]))
                for fp in host_dir.rglob("*"):
                    if not fp.is_file():
                        continue
                    for m in _PORT_IN_FILENAME.finditer(fp.name):
                        p = int(m.group(1))
                        if 1 <= p <= 65535:
                            ports_per_host_svc[(ip, svc_dir.name)].add(p)

    # Source 3 — finding-line text.
    for f in findings:
        for m in _PORT_IN_TEXT.finditer(f["line"]):
            p = int(m.group(1) or m.group(2) or 0)
            if 1 <= p <= 65535 and not _is_run_scope(f):
                ports_per_host_svc[(f["host"], f["service"])].add(p)

    # Last-resort defaults: if a (host, service) ended up with no port at
    # all but we know it was probed (has artifacts or findings), inject the
    # service's default port(s) so the inventory row isn't blank.
    # Track which pairs got seeded from DEFAULT_PORTS so render_host_detail
    # can tag them AUTH (H-5) instead of claiming they were probed when the
    # evidence is credentialed.
    seeded_from_defaults: set[tuple[str, str]] = set()
    seen_pairs = set()
    for h in services_per_host:
        for s in services_per_host[h]:
            seen_pairs.add((h, s))
    for f in findings:
        if not _is_run_scope(f):
            seen_pairs.add((f["host"], f["service"]))
    for (h, s) in seen_pairs:
        if not ports_per_host_svc.get((h, s)):
            for p in DEFAULT_PORTS.get(s, []):
                ports_per_host_svc[(h, s)].add(p)
            if DEFAULT_PORTS.get(s):
                seeded_from_defaults.add((h, s))

    # ----- inventory records (host, port, service) flat list -----
    # Each record bundles findings, evidence files, and severity rollup.
    inventory: list[dict] = []
    for (host, svc), ports in ports_per_host_svc.items():
        # SINGLE CHOKE POINT: a blank/whitespace/empty host is not a real endpoint.
        # Skip it rather than emit a ("", svc) inventory row that links to a
        # non-existent host_unknown.html. This catches EVERY port source at once —
        # target files (":80"), a service-dir name like "_80" (-> host ""), a
        # bracketed blank "[ ]:443" (-> host " "), finding text, and default-port
        # seeding — so no per-source guard can be forgotten. (dashboard DEFECT 2.)
        if not _real_host(host):
            continue
        host_svc_findings = [f for f in by_host.get(host, []) if f["service"] == svc]
        evidence_files: list[str] = []
        svc_dir = out_dir / svc
        svc_dir_present = svc_dir.is_dir() and (
            (svc_dir / host).is_dir() or any(
                c.is_dir() and c.name.startswith(f"{host}_")
                and c.name.rsplit("_", 1)[-1].isdigit()
                for c in svc_dir.iterdir()
            )
        )
        if marked and host in bulk_host_index and not svc_dir_present:
            # Marked bulk host with no genuine service dir for this service: its
            # evidence is the files under its endpoint dir. When a real service
            # dir DOES exist (a mixed-tree host that was also auto-enum'd for
            # this service), fall through so the service card resolves its own
            # files instead of being overridden by the bulk-posture files.
            evidence_files = sorted(
                str(fp.relative_to(out_dir))
                for fp in bulk_host_index[host].rglob("*")
                if fp.is_file() and fp.name != rpt.BULK_ROOT_MARKER
            )
        elif not legacy_bulk:
            evidence_roots: list[Path] = []
            exact_host_dir = svc_dir / host
            if exact_host_dir.is_dir():
                evidence_roots.append(exact_host_dir)
            if svc_dir.is_dir():
                for child in svc_dir.iterdir():
                    if child.is_dir() and child.name.startswith(f"{host}_") and child.name.rsplit("_", 1)[-1].isdigit():
                        evidence_roots.append(child)
            evidence_files = sorted(
                {
                    str(fp.relative_to(out_dir))
                    for root in evidence_roots
                    for fp in root.rglob("*")
                    if fp.is_file()
                }
            )
        evidence_previews = [
            {"path": rel, "preview": preview}
            for rel in evidence_files
            if (preview := evidence_preview(out_dir, rel))
        ][:20]
        # Pre-assign each finding to its best port (explicit > scheme > single
        # candidate). Findings that can't be pinned to a single port are
        # attributed to ALL candidate ports — better to over-report than to
        # drop visibility.
        findings_per_port: dict[int, list[dict]] = defaultdict(list)
        for f in host_svc_findings:
            best = find_best_port(f["line"], ports)
            if best is not None:
                findings_per_port[best].append(f)
            else:
                for p in ports:
                    findings_per_port[p].append(f)
        from_defaults = (host, svc) in seeded_from_defaults
        host_is_credentialed = from_defaults and _is_credentialed_host(host_svc_findings)
        for port in sorted(ports):
            row_findings = findings_per_port.get(port, [])
            if row_findings:
                state = "findings"
            elif host_is_credentialed:
                # Port only exists because DEFAULT_PORTS seeded it on a host
                # whose evidence came from a credentialed collector — surface
                # that provenance rather than claim the port was probed (H-5).
                state = "auth"
            elif from_defaults:
                state = "probed"
            else:
                state = "probed"
            inventory.append({
                "host": host,
                "port": port,
                "service": svc,
                "n_findings": len(row_findings),
                "max_severity": max_severity(row_findings),
                "findings": row_findings,
                "evidence_files": evidence_files,
                "evidence_previews": evidence_previews,
                "state": state,
                "source": "defaults" if from_defaults else "scan",
                "credentialed": host_is_credentialed,
            })

    # Sort inventory: host, then port number
    def _ip_key(ip: str):
        try:
            return tuple(int(x) for x in ip.split("."))
        except Exception:
            return (999, 999, 999, 999, ip)
    inventory.sort(key=lambda r: (_ip_key(r["host"]), r["port"], r["service"]))

    # Build a per-host inventory index for fast per-host page rendering
    inventory_by_host: dict[str, list[dict]] = defaultdict(list)
    for row in inventory:
        inventory_by_host[row["host"]].append(row)

    return {
        "out_dir": str(out_dir),
        "bulk": bulk,
        "mode": collection.mode,
        "findings": findings,
        "summary": summary,
        "by_host": dict(by_host),
        "by_service": dict(by_service),
        "by_severity": dict(by_severity),
        "services_per_host": {h: sorted(v) for h, v in services_per_host.items()},
        "hosts_per_service": {s: sorted(v) for s, v in hosts_per_service.items()},
        "events": events,
        "per_host_verdicts": per_host_verdicts,
        "inventory": inventory,
        "inventory_by_host": dict(inventory_by_host),
        "inbox": build_inbox(findings),
        "guidance": read_guidance(out_dir),
        "run_health": build_run_health(out_dir, rules) + _posture_quarantine_health(diagnostics),
        "dc_hosts": _dc_hosts(inventory),
        "posture": posture_hosts,
        "domains": domains,
        "domain_membership": _domain_membership(posture_hosts, domains),
        # ADR-008: the collector wrapper's accepted RESULT records, as report.py read them (empty for a host
        # that was not run through the wrapper). Only data.json carries them for now.
        "host_enum_results": [dict(r) for r in (collection.host_enum or {}).get("results", [])],
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


# --------------------------------------------------------------- page chrome
def render_navbar(active: str, parent_href: str | None = None) -> str:
    # H-1: when generated with `--parent <path>` (or by `render_parent_index`
    # on the parent itself) a `← campaign index` back-link is prepended to the
    # navlinks so every child page carries a visible link back to the parent.
    # Precedence: explicit arg > module-level _PARENT_INDEX_HREF > none.
    href = parent_href if parent_href is not None else _PARENT_INDEX_HREF
    primary_items = []
    overflow_items = []
    if href:
        primary_items.append(
            f'<a class="nav-link nav-parent" href="{e(href)}">&larr; campaign index</a>'
        )
    for label, href_ in NAV_ITEMS_PRIMARY:
        cls = "nav-link active" if label.lower() == active.lower() else "nav-link"
        primary_items.append(f'<a class="{cls}" href="{href_}">{e(label)}</a>')
    overflow_has_active = False
    for label, href_ in NAV_ITEMS_OVERFLOW:
        is_active = label.lower() == active.lower()
        overflow_has_active = overflow_has_active or is_active
        cls = "nav-link active" if is_active else "nav-link"
        overflow_items.append(
            f'<a class="{cls}" href="{href_}">{e(label)}</a>'
        )
    # v0.36.21 (stop-hook #17): compress the U-5 markup. Keep the <details>
    # disclosure semantics but drop the ARIA attributes <details> already
    # provides natively (role=menu / role=menuitem / aria-haspopup /
    # aria-expanded), shorten the overflow-specific classes (.nav-more →
    # .nm, .nav-more-toggle → .nmt, .nav-more-panel → .nmp), and switch
    # the panel from <div role="menu"> to a proper <nav aria-label="More">
    # landmark. Saves ~194 B/page vs v0.36.20 without regressing the
    # keyboard/screen-reader story — <details>/<summary> is already an
    # announced disclosure widget in NVDA, JAWS, VoiceOver, and Orca.
    more_cls = "nm" + (" nma" if overflow_has_active else "")
    overflow_html = (
        f'<details class="{more_cls}">'
        f'<summary class="nav-link nmt">More ▾</summary>'
        f'<nav class="nmp" aria-label="More">{"".join(overflow_items)}</nav>'
        f'</details>'
    )
    return f"""
<a href="#maincontent" class="skiplink">Skip to main content</a>
<header class="topnav">
  <div class="brand">
    <span class="brand-mark">▣</span>
    <span class="brand-text">aranum</span>
    <span class="brand-sub">engagement dashboard</span>
  </div>
  <nav class="navlinks" aria-label="Primary">{''.join(primary_items)}{overflow_html}</nav>
  <div class="navtools">
    <input class="search" id="globalsearch"
           placeholder="search · &gt;host &lt;ip&gt; · &gt;svc &lt;name&gt;"
           aria-label="Search findings, hosts, and services"
           type="search" />
    <span class="search-matches muted" id="searchmatches" aria-live="polite"></span>
    <button class="iconbtn" id="exportbtn" aria-label="Export findings" aria-haspopup="menu" aria-expanded="false">⬇ Export</button>
    <button class="iconbtn" id="themetoggle" aria-label="Toggle light/dark theme" title="Toggle theme (t)">◐</button>
    <button class="iconbtn" id="helpbtn" aria-label="Keyboard shortcuts" aria-haspopup="dialog" title="Keyboard shortcuts (?)">?</button>
  </div>
</header>"""


def render_page(title: str, body: str, active: str, breadcrumbs: list[tuple[str, str]] | None = None) -> str:
    crumb_html = ""
    if breadcrumbs:
        parts = []
        for label, href in breadcrumbs:
            if href:
                parts.append(f'<a href="{href}">{e(label)}</a>')
            else:
                parts.append(f'<span>{e(label)}</span>')
        crumb_html = f'<div class="breadcrumbs">{" / ".join(parts)}</div>'
    eng_chip = ""
    if _ENGAGEMENT_NAME:
        eng_chip = (
            f'<div class="engline"><span class="engchip" title="Engagement source — the campaign output directory this dashboard was generated from">'
            f'engagement: <code class="mono">{e(_ENGAGEMENT_NAME)}</code></span></div>'
        )
    return f"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="generator" content="aranum report-dashboard {_dashboard_version()}" />
<meta name="exported-at" content="{_generated_at()}" />
<title>{e(title)} — aranum</title>
<link rel="stylesheet" href="assets/dashboard.css" />
<link rel="preload" href="assets/kb.js" as="script" />
<link rel="preload" href="assets/dashboard.js" as="script" />
</head>
<body>
{render_navbar(active)}
<main class="container" id="maincontent" tabindex="-1">
{crumb_html}
<h1 class="pagetitle">{e(title)}</h1>
{eng_chip}
{body}
</main>
<footer class="footer">
  <span>aranum <code>{_dashboard_version()}</code> · report-dashboard · <details class="genmeta"><summary class="muted">generator diagnostics</summary>generated <code>{_generated_at()}</code> · <span id="perfbadge" class="muted" title="Page render time">loading…</span></details></span>
  <span class="footer-legend muted">81-dispatcher catalogue · multi-source validation (live socket, gated refusal, pytest coverage, fixture coverage, SERVICE_MAP route) · semantic capability check — see <code>docs/research/</code>.</span>
</footer>
<dialog id="helpdlg" class="helpdlg" aria-label="Keyboard shortcuts">
  <div class="helpdlg-inner">
    <div class="helpdlg-head">
      <h2 class="helpdlg-title">Keyboard shortcuts</h2>
      <button class="iconbtn" id="helpclose" aria-label="Close">✕</button>
    </div>
    <div class="helpdlg-grid">
      <div class="helpdlg-sec">
        <div class="helpdlg-sec-h">Navigate</div>
        <dl>
          <dt><kbd>g</kbd> <kbd>i</kbd></dt><dd>Inbox</dd>
          <dt><kbd>g</kbd> <kbd>h</kbd></dt><dd>Hosts</dd>
          <dt><kbd>g</kbd> <kbd>s</kbd></dt><dd>Services</dd>
          <dt><kbd>g</kbd> <kbd>v</kbd></dt><dd>Severity</dd>
          <dt><kbd>g</kbd> <kbd>k</kbd></dt><dd>Wiki</dd>
          <dt><kbd>g</kbd> <kbd>d</kbd></dt><dd>Dashboard (index)</dd>
        </dl>
      </div>
      <div class="helpdlg-sec">
        <div class="helpdlg-sec-h">Search</div>
        <dl>
          <dt><kbd>/</kbd></dt><dd>Focus search</dd>
          <dt><kbd>Esc</kbd></dt><dd>Clear + unfocus</dd>
          <dt><kbd>&gt;host</kbd> &lt;ip&gt;</dt><dd>Jump to host page</dd>
          <dt><kbd>&gt;svc</kbd> &lt;name&gt;</dt><dd>Jump to service page</dd>
        </dl>
      </div>
      <div class="helpdlg-sec">
        <div class="helpdlg-sec-h">View</div>
        <dl>
          <dt><kbd>t</kbd></dt><dd>Toggle light/dark theme</dd>
          <dt><kbd>e</kbd></dt><dd>Open export menu</dd>
          <dt><kbd>?</kbd></dt><dd>Show this help</dd>
          <dt><kbd>Esc</kbd></dt><dd>Close any dialog / dropdown</dd>
        </dl>
      </div>
    </div>
    <p class="helpdlg-foot muted">Added in aranum v0.36.8 — stop-hook #5 Goal 2 UX reconfiguration.</p>
  </div>
</dialog>
<script src="assets/kb.js" defer></script>
<script src="assets/dashboard.js" defer></script>
</body>
</html>
"""


def render_page_subdir(title: str, body: str, active: str, breadcrumbs=None) -> str:
    """Same as render_page but for pages one directory deep (assets path
    needs `../assets/…`). Currently unused — all pages live at the root —
    but kept for future expansion."""
    html_str = render_page(title, body, active, breadcrumbs)
    return html_str.replace('href="assets/', 'href="../assets/').replace('src="assets/', 'src="../assets/').replace('href="index.html"', 'href="../index.html"').replace('href="hosts.html"', 'href="../hosts.html"').replace('href="services.html"', 'href="../services.html"').replace('href="severity.html"', 'href="../severity.html"').replace('href="timeline.html"', 'href="../timeline.html"').replace('href="coverage.html"', 'href="../coverage.html"')


# --------------------------------------------------------------- index page
def render_index(model: dict) -> str:
    summary = model["summary"]
    counts = summary["counts"]
    findings = model["findings"]
    by_host = model["by_host"]
    by_service = model["by_service"]
    services_per_host = model["services_per_host"]

    # F5/F-04 (stop-hook #18): render ALL five severity tiles on the index
    # landing, muting the zero-count ones. Operators previously could not
    # tell "no HIGH findings in this run" from "the HIGH tile failed to
    # render" because the scoreboard silently dropped zero buckets. Muted
    # zero tiles keep the five-slot layout stable across pages (matches
    # the Severity landing).
    tiles = []
    for sev in SEVERITY_ORDER:
        n = counts.get(sev, 0)
        zero_cls = " tile-zero" if n == 0 else ""
        tiles.append(f"""
        <a class="tile tile-{e(sev)}{zero_cls}" href="severity_{e(sev)}.html">
          <div class="tile-count">{n}</div>
          <div class="tile-label">{e(sev.upper())}</div>
        </a>""")

    # Top hosts — by max severity rank, then count
    host_rows = []
    hosts_sorted = sorted(
        by_host.items(),
        key=lambda kv: (SEVERITY_RANK.get(max_severity(kv[1]), 99), -len(kv[1])),
    )
    for host, fs in hosts_sorted[:10]:
        ms = max_severity(fs)
        n = len(fs)
        svcs = ", ".join(services_per_host.get(host, [])[:6])
        if len(services_per_host.get(host, [])) > 6:
            svcs += f', <span class="muted">+{len(services_per_host[host]) - 6}</span>'
        host_rows.append(f"""
        <tr>
          <td><a href="host_{e(safe_name(host))}.html">{e(host)}</a></td>
          <td>{severity_chip(ms)}</td>
          <td class="num">{n}</td>
          <td>{svcs or '<span class="muted">—</span>'}</td>
        </tr>""")

    # Top services — by finding count
    svc_rows = []
    services_sorted = sorted(by_service.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    for svc, fs in services_sorted[:10]:
        ms = max_severity(fs)
        n = len(fs)
        hosts_count = len(model["hosts_per_service"].get(svc, []))
        svc_rows.append(f"""
        <tr>
          <td><a href="service_{e(safe_name(svc))}.html">{e(svc)}</a></td>
          <td>{severity_chip(ms)}</td>
          <td class="num">{n}</td>
          <td class="num">{hosts_count}</td>
        </tr>""")

    # Recent findings (last 8).  Render a cleaned-emit summary in the
    # column (strip `[!]`, leading `===`, redundant `CRITICAL:` prefix
    # already encoded in the chip) and keep the raw line on the tooltip.
    recent_rows = []
    for f in findings[-8:][::-1]:
        _raw = f['line']
        _display = clean_finding_text(_raw) or _raw
        recent_rows.append(f"""
        <tr>
          <td>{severity_chip(f['severity'])}</td>
          <td><code class="mono" title="{e(_raw)}">{e(truncate(_display, 120))}</code></td>
          <td>{target_link(f)}</td>
          <td>{e(f['service'])}</td>
        </tr>""")

    # Hosts count for the hero = total hosts touched (any service dir) so the
    # number matches the hosts.html row count, not just hosts with findings.
    n_hosts_with_findings = len(summary['hosts'])
    n_hosts_total = len(set(list(model["by_host"].keys()) + list(model["services_per_host"].keys())))
    n_services = len(set(model["by_service"].keys())
                     | set(model["hosts_per_service"].keys())
                     | {svc for svcs in model["services_per_host"].values() for svc in svcs}
                     | {r["service"] for r in model["inventory"] if r.get("service")})
    n_findings = len(findings)
    n_events = len(model['events'])
    n_ports = len(model["inventory"])
    n_ports_with_findings = sum(1 for r in model["inventory"] if r["state"] == "findings")

    # Noisiest ports widget — top N (host, service) groups by finding count.
    # U-6 (DASHBOARD-UX-AUDIT-12DEC2026): on a small run the widget used to
    # show one row per (host, port, service) tuple, which filled every row
    # with the same host when that host exposed one service on several
    # ports (e.g. LDAP on 389, 636, 3268, 3269 — four rows, same finding
    # count, same linked page). Collapse rows that share (host, service,
    # severity, finding-count) into one and list the ports inline.
    _collapsed: dict[tuple, dict] = {}
    for r in model["inventory"]:
        if r["n_findings"] == 0:
            continue
        key = (r["host"], r["service"], r["max_severity"], r["n_findings"])
        slot = _collapsed.get(key)
        if slot is None:
            _collapsed[key] = {"host": r["host"], "service": r["service"],
                               "max_severity": r["max_severity"],
                               "n_findings": r["n_findings"],
                               "ports": [r["port"]]}
        else:
            slot["ports"].append(r["port"])
    _collapsed_rows = sorted(_collapsed.values(),
                             key=lambda s: (-s["n_findings"], s["host"], s["service"]))[:8]
    noisy_rows = []
    for s in _collapsed_rows:
        ports_sorted = sorted({p for p in s["ports"]})
        # R-7 (v0.36.25 G2 round-4): the collapsed-row cell used to render
        # "<N> ports" the moment a (host, service, sev, count) group spanned
        # more than one port — forcing a hover to see which ports they were.
        # Inline up to 3 ports (matches the common LDAP 389/636 or SMB
        # 139/445 pattern) and only fall back to "<N> ports" above that.
        if len(ports_sorted) == 1:
            port_cell = f'<span class="num">{ports_sorted[0]}</span>'
        elif len(ports_sorted) <= 3:
            port_cell = (
                '<span class="num">'
                + ", ".join(str(p) for p in ports_sorted)
                + '</span>'
            )
        else:
            port_cell = (
                f'<span class="num" '
                f'title="{e(", ".join(str(p) for p in ports_sorted))}">'
                f'{len(ports_sorted)} ports</span>'
            )
        noisy_rows.append(f"""
        <tr>
          <td><a href="host_{e(safe_name(s['host']))}.html">{e(s['host'])}</a></td>
          <td class="num">{port_cell}</td>
          <td><a href="service_{e(safe_name(s['service']))}.html">{e(s['service'])}</a></td>
          <td>{severity_chip(s['max_severity'])}</td>
          <td class="num">{s['n_findings']}</td>
        </tr>""")
    # F-08 (stop-hook #18): the "Top (host, service) groups ..." explainer
    # is a two-line paragraph. When the table holds fewer than 4 rows, the
    # explainer outweighs the data it introduces. Swap in a compact row-
    # count caption below the threshold and keep the full card off the
    # page entirely on zero.
    if noisy_rows:
        if len(noisy_rows) >= 4:
            _noisy_sub = (
                '<p class="card-sub">Top (host, service) groups by finding count — '
                'ports with the same host·service·severity·count collapse into one row. '
                '<a href="inventory.html">→ full inventory</a>.</p>'
            )
        else:
            _rc = len(noisy_rows)
            _noisy_sub = (
                f'<p class="card-sub muted">({_rc} row{"s" if _rc != 1 else ""} shown — '
                '<a href="inventory.html">full inventory</a>)</p>'
            )
        noisy_card_html = (
            '<div class="card">'
            '<h2 class="card-title">Noisiest ports</h2>'
            f'{_noisy_sub}'
            '<table class="data">'
            '<thead><tr><th>Host</th><th class="num">Port(s)</th><th>Service</th>'
            '<th>Max sev</th><th class="num">Findings</th></tr></thead>'
            f'<tbody>{"".join(noisy_rows)}</tbody>'
            '</table></div>'
        )
    else:
        noisy_card_html = ""

    # Credentialed runs (winrm/ssh-key) populate no port inventory — the
    # "0 ports probed" chip reads as a scan failure to the operator. Detect
    # the pattern and swap in a neutral message.
    _credentialed_run = (n_findings > 0 and n_ports == 0)
    if _credentialed_run:
        _ports_phrase = "no network port scan for this run (credentialed enum)"
    else:
        _ports_phrase = (
            f"<strong>{n_ports}</strong> port{'s' if n_ports != 1 else ''} probed "
            f"({n_ports_with_findings} with findings)"
        )
    _hosts_with_phrase = (
        f" ({n_hosts_with_findings} with findings)"
        if n_hosts_with_findings < n_hosts_total else ""
    )
    # UX-26 (v0.36.12 stop-hook #8): when no severity tile has a count
    # the `<section class="tiles">` wrapper used to render empty — a
    # visible gap on the landing page.  Suppress the wrapper and, on a
    # truly zero-findings run, surface a context-aware zero-state card
    # so the operator knows whether the run was clean or bare.
    # F5/F-04 follow-up: `tiles` now always contains five entries (muted
    # zeros included). On a bare / clean run (n_findings == 0) the zero-
    # state card is more useful than a row of five zero-count tiles, so
    # fall through to the zero-state path in that case.
    if tiles and n_findings > 0:
        tiles_html = (
            f'<section class="tiles">\n{"".join(tiles)}\n</section>'
        )
    elif n_findings == 0:
        # Distinguish bare run (no data captured) from clean scan.
        has_run_data = (n_hosts_total > 0 or n_events > 0 or n_ports > 0)
        if has_run_data:
            zero_title = "Clean run — no findings"
            zero_body = (
                f"Scanned {n_hosts_total} host"
                f"{'s' if n_hosts_total != 1 else ''}, "
                f"{n_ports} port{'s' if n_ports != 1 else ''}, "
                f"{n_events} event{'s' if n_events != 1 else ''}. "
                "No scoring hits.  Inventory and timeline are still "
                "populated."
            )
            zero_cta = (
                '<a href="inventory.html">inventory</a> · '
                '<a href="timeline.html">timeline</a> · '
                '<a href="coverage.html">coverage</a>'
            )
        else:
            zero_title = "No run data captured"
            zero_body = (
                "This scan directory contains no hosts, no probe "
                "events, and no findings.  Did `auto-enum.sh` fail "
                "before writing per-host dirs, or is the output "
                "directory wrong?"
            )
            zero_cta = (
                '<a href="coverage.html">coverage</a> · '
                '<a href="inventory.html">inventory</a>'
            )
        tiles_html = (
            '<section class="card zero-state" aria-live="polite">\n'
            f'  <h2 class="card-title">{e(zero_title)}</h2>\n'
            f'  <p class="card-sub">{zero_body}</p>\n'
            f'  <p class="card-foot">{zero_cta}</p>\n'
            '</section>'
        )
    else:
        # Findings exist but every severity bucket is somehow empty —
        # unreachable in practice.  Keep silent to avoid a confusing
        # "zero" banner on a non-zero run.
        tiles_html = ""

    # Coverage strip — fleet-level dispatcher validation state surfaced
    # on the hero so operators see how much of the 81-dispatcher fleet
    # is live-grounded for this release line.  G2 substantive change
    # introduced in v0.36.16.
    _cov = _DISPATCHER_VALIDATION
    if _cov and _cov.get("counts"):
        _cc = _cov["counts"]
        _total = _cov.get("total_dispatchers", 0) or sum(
            int(v) for v in _cc.values())
        # Schema-v3 (v0.36.18) adds the mock-listener buckets as live
        # evidence surfaces. The _live total is "any dispatcher we have
        # live-socket evidence for" — the strongest-to-weakest stack is
        # LIVE-FINDING / LIVE-INFO (emit) → REAL-DAEMON-CLEAN (real
        # daemon, no emit) → MOCK-REACHED-CLEAN (mock listener hit,
        # no emit) → MOCK-RAN-NO-CONNECT (end-to-end ran, hardcoded
        # nmap port) → MOCK-TOOL-MISSING (dep-check short-circuit) →
        # MOCK-GATE-REFUSED (ENUM_RUN_* refusal).
        _mock_reached = int(_cc.get("mock_reached_clean", 0))
        _mock_run = int(_cc.get("mock_ran_no_connect", 0))
        _mock_tool = int(_cc.get("mock_tool_missing", 0))
        _mock_gate = int(_cc.get("mock_gate_refused", 0))
        _mock_total = _mock_reached + _mock_run + _mock_tool + _mock_gate
        _live = (int(_cc.get("live_finding", 0))
                 + int(_cc.get("live_info", 0))
                 + int(_cc.get("real_daemon_clean", 0))
                 + _mock_total)
        _real = int(_cc.get("real_daemon_clean", 0))
        _blocked = int(_cc.get("live_reached_client_blocked", 0))
        _unr = int(_cc.get("unreachable_documented", 0))
        _pct = int(round(100.0 * _live / _total)) if _total else 0
        _real_chip = (
            '  <span class="cov-chip cov-chip--ok" '
            'title="Dispatcher ran against a real service daemon (Docker) '
            'on 127.0.0.1 and chose not to emit — strongest form of '
            'clean validation.">'
            f'    <strong>{_real}</strong> real-daemon · clean'
            '  </span>'
        ) if _real else ""
        _mock_chip = (
            '  <span class="cov-chip cov-chip--ok" '
            'title="Dispatcher ran end-to-end against a plain TCP/UDP '
            'mock listener on 127.0.0.1 — strictly weaker than real-'
            'daemon, strictly stronger than unreachable. v0.36.18 '
            'added this evidence layer.">'
            f'    <strong>{_mock_total}</strong> mock-listener · validated'
            '  </span>'
        ) if _mock_total else ""
        _blocked_chip = (
            '  <span class="cov-chip cov-chip--warn">'
            f'    <strong>{_blocked}</strong> reached · client-blocked'
            '  </span>'
        ) if _blocked else ""
        _unr_chip = (
            '  <span class="cov-chip cov-chip--muted">'
            f'    <strong>{_unr}</strong> unreachable · documented'
            '  </span>'
        ) if _unr else ""
        coverage_strip_html = (
            '<aside class="cov-strip" aria-label="Dispatcher coverage">'
            '  <span class="cov-chip cov-chip--ok">'
            f'    <strong>{_live}</strong>/{_total} live-validated'
            f'    <span class="cov-pct">· {_pct}%</span>'
            '  </span>'
            f'{_real_chip}'
            f'{_mock_chip}'
            f'{_blocked_chip}'
            f'{_unr_chip}'
            '  <span class="cov-release">'
            f'    cumulative at <strong>{e(_cov.get("cumulative_release", ""))}</strong>'
            f'    · snapshot {e(_cov.get("snapshot_date", ""))}'
            '  </span>'
            '</aside>'
        )
    else:
        coverage_strip_html = ""

    body = f"""
<section class="hero">
  <p class="hero-sub">
    <strong>{n_findings}</strong> finding{'s' if n_findings != 1 else ''} ·
    <strong>{n_hosts_total}</strong> host{'s' if n_hosts_total != 1 else ''}{_hosts_with_phrase} ·
    {_ports_phrase} ·
    <strong>{n_services}</strong> service{'s' if n_services != 1 else ''}.
    Source: <code class="mono" title="{e(model['out_dir'])}">{e(Path(model['out_dir']).name or model['out_dir'])}</code>.
    Generated {e(model['generated_at'])}.
  </p>
  {coverage_strip_html}
  {'<p class="hero-cta"><a href="inventory.html">→ open the inventory (master port table)</a></p>' if not _credentialed_run else ''}
</section>

{tiles_html}

<section class="grid2">
  <div class="card">
    <h2 class="card-title">Top hosts</h2>
    <p class="card-sub">By max severity, then finding count.</p>
    <table class="data">
      <thead><tr><th>Host</th><th>Max sev</th><th class="num">Findings</th><th>Services</th></tr></thead>
      <tbody>{''.join(host_rows) if host_rows else '<tr><td colspan="4" class="muted">no hosts with findings</td></tr>'}</tbody>
    </table>
    <p class="card-foot"><a href="hosts.html">→ all hosts</a></p>
  </div>

  <div class="card">
    <h2 class="card-title">Top services</h2>
    <p class="card-sub">By finding count.</p>
    <table class="data">
      <thead><tr><th>Service</th><th>Max sev</th><th class="num">Findings</th><th class="num">Hosts</th></tr></thead>
      <tbody>{''.join(svc_rows) if svc_rows else '<tr><td colspan="4" class="muted">no services</td></tr>'}</tbody>
    </table>
    <p class="card-foot"><a href="services.html">→ all services</a></p>
  </div>
</section>

<section class="grid2">
  {noisy_card_html}

  <div class="card">
    <h2 class="card-title">Recent findings</h2>
    <p class="card-sub">Most-recent {min(8, len(findings))} of {len(findings)}. <a href="severity.html">→ browse by severity</a></p>
    <table class="data">
      <thead><tr><th>Severity</th><th>Finding</th><th>Host</th><th>Service</th></tr></thead>
      <tbody>{''.join(recent_rows) if recent_rows else '<tr><td colspan="4" class="muted">no findings</td></tr>'}</tbody>
    </table>
  </div>
</section>

<section class="card">
  <h2 class="card-title">Run summary</h2>
  <table class="data data-kv">
    <tbody>
      <tr><td>Output directory</td><td><code class="mono" title="{e(model['out_dir'])}">{e(model['out_dir'])}</code></td></tr>
      <tr><td>Hosts probed</td><td class="num">{n_hosts_total}</td></tr>
      <tr><td>Hosts with findings</td><td class="num">{n_hosts_with_findings}</td></tr>
      <tr><td>Open ports indexed</td><td class="num">{n_ports}</td></tr>
      <tr><td>Ports with findings</td><td class="num">{n_ports_with_findings}</td></tr>
      <tr><td>Services exercised</td><td class="num">{n_services}</td></tr>
      <tr><td>Findings emitted</td><td class="num">{n_findings}</td></tr>
      <tr><td>Run-log events</td><td class="num">{n_events}</td></tr>
      <tr><td>Mode</td><td>{model['mode']}</td></tr>
      <tr><td>Generated</td><td>{e(model['generated_at'])}</td></tr>
    </tbody>
  </table>
</section>
"""
    body += render_run_health_panel(model)
    return render_page("Dashboard", body, "Dashboard")


# --------------------------------------------------------------- hosts list
def render_hosts(model: dict) -> str:
    rows = []
    by_host = model["by_host"]
    services_per_host = model["services_per_host"]
    all_hosts = sorted(set(list(by_host.keys()) + list(services_per_host.keys())))
    for host in all_hosts:
        fs = by_host.get(host, [])
        ms = max_severity(fs)
        sev_counts = Counter(f["severity"] for f in fs)
        sev_chips = " ".join(
            f'<span class="chip chip-{e(s)} chip-mini">{n}</span>'
            for s in SEVERITY_ORDER if (n := sev_counts.get(s, 0))
        )
        svcs = services_per_host.get(host, [])
        host_key = safe_name(host)
        n_ports = len(model["inventory_by_host"].get(host, []))
        # Summary row (always visible) + inline detail row (hidden by default;
        # toggled per-row by the chevron OR globally by the toolbar buttons).
        rows.append(f"""
        <tr class="hostrow" data-host="{e(host)}" data-severity="{e(ms)}" data-findings="{len(fs)}" data-detail-id="d-{e(host_key)}">
          <td>
            <button class="expand-btn" type="button" data-toggle="d-{e(host_key)}" aria-label="Toggle detail">▸</button>
            <a href="host_{e(host_key)}.html">{e(host)}</a>
          </td>
          <td>{severity_chip(ms)}</td>
          <td class="num">{len(fs)}</td>
          <td class="num">{n_ports}</td>
          <td>{sev_chips or '<span class="muted">—</span>'}</td>
          <td>{e(', '.join(svcs)) or '<span class="muted">—</span>'}</td>
        </tr>
        <tr class="hostdetail" id="d-{e(host_key)}" hidden>
          <td colspan="6">
            <div class="hostdetail-pane">
              <div class="hostdetail-head">
                <strong>{e(host)}</strong>
                <span class="muted">· {n_ports} port{'s' if n_ports != 1 else ''} · {len(fs)} finding{'s' if len(fs) != 1 else ''}</span>
                <a class="hostdetail-link" href="host_{e(host_key)}.html">open full page →</a>
              </div>
              <table class="data data-inner">
                <thead><tr>
                  <th class="num">Port</th>
                  <th>Service</th>
                  <th>State</th>
                  <th class="num">Findings</th>
                  <th>Detail</th>
                </tr></thead>
                <tbody>{_render_host_port_rows(model, host, details_open=True) or '<tr><td colspan="5" class="muted">no port data</td></tr>'}</tbody>
              </table>
            </div>
          </td>
        </tr>""")
    body = f"""
<div class="card">
  <div class="toolbar">
    <div class="toolbar-info">{len(all_hosts)} host{'s' if len(all_hosts) != 1 else ''} discovered. Click a column header to sort, ▸ on any row to expand inline, or use the toolbar to expand them all.</div>
    <div class="toolbar-actions">
      <button class="btn" type="button" id="expand-all-hosts">Expand all</button>
      <button class="btn" type="button" id="collapse-all-hosts">Collapse all</button>
    </div>
  </div>
  <table class="data sortable filterable hosts-with-detail" id="hosts-table">
    <thead><tr>
      <th data-sort="text">Host</th>
      <th data-sort="severity">Max sev</th>
      <th class="num" data-sort="num">Findings</th>
      <th class="num" data-sort="num">Ports</th>
      <th>Severity breakdown</th>
      <th data-sort="text">Services</th>
    </tr></thead>
    <tbody>{''.join(rows) if rows else '<tr><td colspan="6" class="muted">no hosts</td></tr>'}</tbody>
  </table>
</div>
"""
    return render_page("Hosts", body, "Hosts")


# --------------------------------------------------------------- per-host
def _render_host_port_rows(model: dict, host: str, details_open: bool = True) -> str:
    """Return the `<tr>` blocks for a host's port × service table.

    Shared between the per-host detail page and the hosts-page inline-expand
    view. `details_open=True` expands the findings panel inside each row by
    default; the evidence-files sublist always stays collapsed (less noise).

    Rows whose ``state`` is ``"auth"`` render an AUTH chip — those are
    inventory rows whose port came from DEFAULT_PORTS on a credentialed host
    (H-5), where no real port scan happened.
    """
    inv_rows = model["inventory_by_host"].get(host, [])
    out: list[str] = []
    open_attr = " open" if details_open else ""
    for r in inv_rows:
        sev = r["max_severity"]
        auth_chip = (
            ' <span class="chip chip-auth" title="credentialed enum — no network port scan">AUTH</span>'
            if r.get("credentialed") else ""
        )
        if r["state"] == "findings":
            state_chip = severity_chip(sev) + auth_chip
        elif r["state"] == "auth":
            state_chip = (
                '<span class="chip chip-auth" title="credentialed enum — no network port scan">AUTH</span>'
            )
        else:
            state_chip = '<span class="chip chip-info">PROBED</span>'
        # Findings panel
        if r["findings"]:
            inner = []
            for f in r["findings"]:
                guide = kb_guidance_html(f)
                _raw = clean_line(f['line'])
                _display = clean_finding_text(_raw) or _raw
                inner.append(f"""
                <tr>
                  <td>{severity_chip(f['severity'])}</td>
                  <td><code class="mono" title="{e(_raw)}">{e(truncate(_display, 320))}</code>{guide}</td>
                  <td>{render_evidence_cell(f['evidence_path'])}</td>
                </tr>""")
            finding_rows_html = f"""
            <table class="data data-inner">
              <thead><tr><th>Sev</th><th>Finding</th><th>Evidence</th></tr></thead>
              <tbody>{''.join(inner)}</tbody>
            </table>
            """
        else:
            finding_rows_html = '<p class="muted">No severity-tagged findings. Dispatcher artifacts (if any) listed below.</p>'
        # Evidence file list (filtered to this service's tree)
        ev_files = [
            ef for ef in r["evidence_files"]
            if f"/{r['service']}/" in ("/" + ef.replace("\\", "/")) or ef.startswith(f"{r['service']}/")
        ]
        ev_html = ""
        if ev_files:
            previews = {
                p["path"]: p["preview"]
                for p in r.get("evidence_previews", [])
                if p["path"] in ev_files
            }
            items_parts = []
            for ef in ev_files[:50]:
                preview = previews.get(ef, "")
                if preview:
                    items_parts.append(
                        f'<li><details class="evidence-preview"><summary><code class="mono small">{e(ef)}</code></summary>'
                        f'<pre>{e(preview)}</pre></details></li>'
                    )
                else:
                    items_parts.append(f'<li><code class="mono small">{e(ef)}</code></li>')
            items = "".join(items_parts)
            extra = f'<li class="muted">+{len(ev_files) - 50} more not shown</li>' if len(ev_files) > 50 else ''
            ev_html = f'<details class="evidence-list"><summary>Evidence files ({len(ev_files)})</summary><ul>{items}{extra}</ul></details>'

        summary_label = (
            f"{r['n_findings']} finding{'s' if r['n_findings'] != 1 else ''}"
            if r['n_findings'] else "artifacts only"
        )
        port_cell = f'{r["port"]}' if r["port"] else '<span class="muted" title="no default port">—</span>'
        out.append(f"""
        <tr data-port="{r['port']}" data-service="{e(r['service'])}" data-severity="{e(sev)}">
          <td class="num">{port_cell}</td>
          <td><a href="service_{e(safe_name(r['service']))}.html">{e(r['service'])}</a></td>
          <td>{state_chip}</td>
          <td class="num">{r['n_findings']}</td>
          <td>
            <details{open_attr}>
              <summary>{summary_label}</summary>
              <div class="expand-pane">
                {finding_rows_html}
                {ev_html}
              </div>
            </details>
          </td>
        </tr>""")
    return "".join(out)


def _render_quick_service_jump(svcs, svc_chips: str, inv_rows: list) -> str:
    """L-20 (DASHBOARD-UX-AUDIT-11DEC2026): the single-chip "Quick service
    jump" card is visual noise when a host has 0–1 services *and* the
    Port × Service inventory already links every one of those services —
    in that case the port rows already carry `service_<svc>.html`
    anchors and the jump card just repeats them. Suppress in that case
    only; keep the card for multi-service hosts and for the degenerate
    inventory-empty case where the jump card is the only service link."""
    if not svcs:
        return ""  # no services → nothing to jump to
    inv_services = {r.get("service") for r in (inv_rows or [])}
    only_svc = next(iter(svcs))
    if len(svcs) <= 1 and only_svc in inv_services:
        return ""
    return f"""<section class="card">
  <h2 class="card-title">Quick service jump</h2>
  <p>{svc_chips}</p>
</section>"""


def render_host_detail(model: dict, host: str) -> str:
    fs = model["by_host"].get(host, [])
    svcs = model["services_per_host"].get(host, [])
    ms = max_severity(fs)
    sev_counts = Counter(f["severity"] for f in fs)
    inv_rows = model["inventory_by_host"].get(host, [])
    # H-5: credentialed enum = every inventory row carries the credentialed
    # marker (DEFAULT_PORTS-seeded on a host whose evidence came from a
    # credentialed collector — no real network port scan).
    credentialed = bool(inv_rows) and all(r.get("credentialed") for r in inv_rows)

    # Port × Service table — findings open by default per operator feedback.
    port_rows = _render_host_port_rows(model, host, details_open=True)

    svc_chips = " ".join(
        f'<a class="chip chip-svc" href="service_{e(safe_name(s))}.html">{e(s)}</a>'
        for s in svcs
    )
    sev_summary = " ".join(
        f'<span class="chip chip-{e(s)}">{e(s.upper())}: {n}</span>'
        for s in SEVERITY_ORDER if (n := sev_counts.get(s, 0))
    )

    hero_port_phrase = (
        f'credentialed enum — no network port scan · {len(svcs)} service{"s" if len(svcs) != 1 else ""}'
        if credentialed else
        f'{len(inv_rows)} port{"s" if len(inv_rows) != 1 else ""} across {len(svcs)} service{"s" if len(svcs) != 1 else ""}'
    )
    inventory_sub = (
        'Credentialed-enum rows synthesized from <code class="mono small">DEFAULT_PORTS</code> — no network port scan was performed. Each row links to its service page; rows carry an AUTH chip.'
        if credentialed else
        'Every probed port on this host. Click a row to expand inline — no extra page load. Sortable by port or finding count.'
    )
    empty_cell = (
        '<tr><td colspan="5" class="muted">credentialed enum — no network port scan for this host</td></tr>'
        if credentialed else
        '<tr><td colspan="5" class="muted">no port data — was this host actually probed?</td></tr>'
    )
    body = f"""
<section class="hero">
  <p class="hero-sub">
    Highest severity: {severity_chip(ms)}
    · {len(fs)} finding{'s' if len(fs) != 1 else ''}
    · {hero_port_phrase}.
  </p>
  <p>{sev_summary or '<span class="muted">no findings emitted on this host</span>'}</p>
</section>

<section class="card">
  <h2 class="card-title">Port × Service inventory</h2>
  <p class="card-sub">{inventory_sub}</p>
  <table class="data sortable filterable" id="host-ports-table">
    <thead><tr>
      <th class="num" data-sort="num">Port</th>
      <th data-sort="text">Service</th>
      <th data-sort="severity">State</th>
      <th class="num" data-sort="num">Findings</th>
      <th>Detail</th>
    </tr></thead>
    <tbody>{port_rows if port_rows else empty_cell}</tbody>
  </table>
</section>

{render_host_posture_card(model, host)}
{_render_quick_service_jump(svcs, svc_chips, inv_rows)}
"""
    return render_page(
        f"Host · {host}",
        body,
        "Hosts",
        breadcrumbs=[("Hosts", "hosts.html"), (host, "")],
    )


# --------------------------------------------------------------- services list
def render_services(model: dict) -> str:
    rows = []
    by_service = model["by_service"]
    hosts_per_service = model["hosts_per_service"]
    all_services = sorted(set(list(by_service.keys()) + list(hosts_per_service.keys())))
    for svc in all_services:
        fs = by_service.get(svc, [])
        ms = max_severity(fs)
        hosts = hosts_per_service.get(svc, [])
        sev_counts = Counter(f["severity"] for f in fs)
        sev_chips = " ".join(
            f'<span class="chip chip-{e(s)} chip-mini">{n}</span>'
            for s in SEVERITY_ORDER if (n := sev_counts.get(s, 0))
        )
        rows.append(f"""
        <tr data-service="{e(svc)}" data-severity="{e(ms)}" data-findings="{len(fs)}">
          <td><a href="service_{e(safe_name(svc))}.html">{e(svc)}</a></td>
          <td>{severity_chip(ms)}</td>
          <td class="num">{len(fs)}</td>
          <td class="num">{len(hosts)}</td>
          <td>{sev_chips or '<span class="muted">—</span>'}</td>
        </tr>""")
    body = f"""
<div class="card">
  <p class="card-sub">{len(all_services)} service{'s' if len(all_services) != 1 else ''} exercised. Click a column header to sort. Use the global search to filter.</p>
  <table class="data sortable filterable" id="services-table">
    <thead><tr>
      <th data-sort="text">Service</th>
      <th data-sort="severity">Max sev</th>
      <th class="num" data-sort="num">Findings</th>
      <th class="num" data-sort="num">Hosts</th>
      <th>Severity breakdown</th>
    </tr></thead>
    <tbody>{''.join(rows) if rows else '<tr><td colspan="5" class="muted">no services</td></tr>'}</tbody>
  </table>
</div>
"""
    return render_page("Services", body, "Services")


# --------------------------------------------------------------- per-service
def render_service_detail(model: dict, svc: str) -> str:
    fs = model["by_service"].get(svc, [])
    hosts = model["hosts_per_service"].get(svc, [])
    ms = max_severity(fs)
    sev_counts = Counter(f["severity"] for f in fs)

    finding_rows = []
    for f in fs:
        _raw = f['line']
        _display = clean_finding_text(_raw) or _raw
        finding_rows.append(f"""
        <tr data-severity="{e(f['severity'])}" data-host="{e(f['host'])}">
          <td>{severity_chip(f['severity'])}</td>
          <td><code class="mono" title="{e(_raw)}">{e(truncate(_display, 280))}</code></td>
          <td>{target_link(f)}</td>
          <td>{render_evidence_cell(f['evidence_path'])}</td>
        </tr>""")

    host_chips = " ".join(
        f'<a class="chip chip-host" href="host_{e(safe_name(h))}.html">{e(h)}</a>'
        for h in hosts
    )

    sev_summary = " ".join(
        f'<span class="chip chip-{e(s)}">{e(s.upper())}: {n}</span>'
        for s in SEVERITY_ORDER if (n := sev_counts.get(s, 0))
    )

    wk = _wiki_key_for(svc)
    wiki_cta = (
        f'<p><a class="wiki-cta" href="{e(wiki.page_filename(wk))}">'
        f'📖 {e(_WIKI_PAGES[wk]["title"])} — quick wins &amp; commands →</a></p>'
        if wk else ""
    )

    body = f"""
<section class="hero">
  <p class="hero-sub">
    Highest severity: {severity_chip(ms)}
    · {len(fs)} finding{'s' if len(fs) != 1 else ''}
    · {len(hosts)} host{'s' if len(hosts) != 1 else ''} exercised.
  </p>
  <p>{sev_summary or '<span class="muted">no findings emitted for this service</span>'}</p>
  {wiki_cta}
</section>

<section class="card">
  <h2 class="card-title">Hosts with this service</h2>
  <p>{host_chips or '<span class="muted">no hosts routed to this service</span>'}</p>
</section>

<section class="card">
  <h2 class="card-title">All findings</h2>
  <table class="data sortable filterable">
    <thead><tr>
      <th data-sort="severity">Sev</th>
      <th>Finding</th>
      <th data-sort="text">Host</th>
      <th>Evidence</th>
    </tr></thead>
    <tbody>{''.join(finding_rows) if finding_rows else '<tr><td colspan="4" class="muted">no findings</td></tr>'}</tbody>
  </table>
</section>
"""
    return render_page(
        f"Service · {svc}",
        body,
        "Services",
        breadcrumbs=[("Services", "services.html"), (svc, "")],
    )


# --------------------------------------------------------------- consistent severity pill row
def _severity_pill_row(counts) -> str:
    """F13 (stop-hook #18): the severity-pill row as a single component.

    Renders all five SEVERITY_ORDER buckets every time, in the same order,
    with zero counts shown in a muted pill style. Used on Inventory and
    any other findings-bearing page so the operator sees a consistent
    5-slot scoreboard instead of a different partial row per page.

    `counts` may be a Counter or dict keyed on severity name.
    """
    parts = []
    for s in SEVERITY_ORDER:
        n = int(counts.get(s, 0) or 0)
        cls = f"chip chip-{e(s)}" + (" chip-zero" if n == 0 else "")
        parts.append(f'<span class="{cls}">{e(s.upper())}: {n}</span>')
    return '<span class="sev-pill-row">' + " ".join(parts) + '</span>'


# --------------------------------------------------------------- inventory (master port table)
def _inventory_row(r: dict) -> str:
    """Render a single inventory row — shared between the findings table and
    the probed-only disclosure. F8/F-05 (stop-hook #18)."""
    if r["findings"]:
        preview = f'<code class="mono small">{e(truncate(clean_line(r["findings"][0]["line"]), 120))}</code>'
    else:
        preview = '<span class="muted">probe artifacts only</span>'
    if r["state"] == "findings":
        chip_label = r["max_severity"].upper() if r["max_severity"] != "none" else "PROBED"
        state_chip = f'<span class="chip chip-{e(r["max_severity"])}">{e(chip_label)}</span>'
    else:
        state_chip = '<span class="chip chip-info">PROBED</span>'
    return f"""
        <tr data-host="{e(r['host'])}" data-port="{r['port']}" data-service="{e(r['service'])}" data-severity="{e(r['max_severity'])}" data-findings="{r['n_findings']}">
          <td><a href="host_{e(safe_name(r['host']))}.html">{e(r['host'])}</a></td>
          <td class="num">{r['port']}</td>
          <td><a href="service_{e(safe_name(r['service']))}.html">{e(r['service'])}</a></td>
          <td>{state_chip}</td>
          <td class="num">{r['n_findings']}</td>
          <td>{preview}</td>
        </tr>"""


def render_inventory(model: dict) -> str:
    inv = model["inventory"]
    # F8/F-05 (stop-hook #18): split inventory rows into finding-bearing
    # and probe-only. The probe-only tail routinely dominates the page
    # (e.g. 25 of 28 rows on a goad smb run) and buries the row that
    # matters. Render findings rows in the primary table and move the
    # probe-only tail into a `<details>` disclosure so the operator sees
    # the signal first and has to opt in to the noise.
    findings_rows_data = [r for r in inv if r["state"] == "findings"]
    probed_rows_data   = [r for r in inv if r["state"] != "findings"]
    rows_findings = "".join(_inventory_row(r) for r in findings_rows_data)
    rows_probed   = "".join(_inventory_row(r) for r in probed_rows_data)

    # F13 (stop-hook #18): consistent severity-pill row — all 5 pills,
    # zero counts rendered in the muted style, same order on every page.
    sev_counts: Counter = Counter(r["max_severity"] for r in inv if r["state"] == "findings")
    sev_pill_row = _severity_pill_row(sev_counts)

    probed_only = len(probed_rows_data)
    with_findings = len(findings_rows_data)
    probed_disclosure = ""
    if probed_rows_data:
        probed_disclosure = f"""
<details class="probed-roll">
  <summary><span class="chip chip-info">PROBED</span> <strong>{probed_only}</strong> probed-only port{'s' if probed_only != 1 else ''} — expand to inspect</summary>
  <table class="data sortable filterable" id="inventory-probed-table">
    <thead><tr>
      <th data-sort="text">Host</th>
      <th class="num" data-sort="num">Port</th>
      <th data-sort="text">Service</th>
      <th data-sort="severity">State</th>
      <th class="num" data-sort="num">Findings</th>
      <th>Top finding</th>
    </tr></thead>
    <tbody>{rows_probed}</tbody>
  </table>
</details>"""

    body = f"""
<section class="hero">
  <p class="hero-sub">
    <strong>{len(inv)}</strong> open port{'s' if len(inv) != 1 else ''} across
    <strong>{len({r['host'] for r in inv})}</strong> host{'s' if len({r['host'] for r in inv}) != 1 else ''}.
    {with_findings} with findings · {probed_only} probed only.
  </p>
  <p>{sev_pill_row}</p>
</section>

<div class="card">
  <p class="card-sub">
    Sortable columns · search filters port, IP, service name · probe-only
    rows are in the disclosure below.
  </p>
  <table class="data sortable filterable" id="inventory-table">
    <thead><tr>
      <th data-sort="text">Host</th>
      <th class="num" data-sort="num">Port</th>
      <th data-sort="text">Service</th>
      <th data-sort="severity">State</th>
      <th class="num" data-sort="num">Findings</th>
      <th>Top finding</th>
    </tr></thead>
    <tbody>{rows_findings or '<tr><td colspan="6" class="muted">no finding-bearing ports yet — open the probed-only disclosure below to inspect the sweep surface</td></tr>'}</tbody>
  </table>
  {probed_disclosure}
</div>
"""
    return render_page("Inventory", body, "Inventory")


# --------------------------------------------------------------- inbox + guidance
def render_inbox(model: dict) -> str:
    inbox_all = model.get("inbox", [])
    # M-15: cap the rendered rows at _INBOX_LIMIT (default 2000).
    # Rows are already sorted by priority upstream (report.py / inbox build),
    # so taking the head keeps the highest-priority items visible.
    total = len(inbox_all)
    if _INBOX_LIMIT and total > _INBOX_LIMIT:
        inbox = inbox_all[:_INBOX_LIMIT]
        omitted = total - _INBOX_LIMIT
    else:
        inbox = inbox_all
        omitted = 0
    rows = []
    for f in inbox:
        host = f.get("host", "")
        svc = f.get("service", "")
        rows.append(f"""
        <tr data-host="{e(host)}" data-service="{e(svc)}" data-status="{e(f.get('triage_status', 'new'))}">
          <td><span class="status status-{e(f.get('triage_status', 'new'))}">{e(f.get('triage_status', 'new'))}</span></td>
          <td class="num priority">{e(f.get('priority', 0))}</td>
          <td>{severity_chip(f.get('severity', 'info'))}</td>
          <td>{e(f.get('confidence', 'medium'))}</td>
          <td>{target_link(f)}</td>
          <td class="num">{e(f.get('port', '') or '')}</td>
          <td><a href="service_{e(safe_name(svc))}.html">{e(svc)}</a></td>
          <td><strong>{e(f.get('title', 'Finding'))}</strong><br><code class="mono small" title="{e(f.get('line', ''))}">{e(truncate(f.get('line', ''), 180))}</code></td>
          <td>{e(f.get('next_action', 'Review evidence and validate impact'))}</td>
          <td>{render_evidence_cell(f.get('evidence_path', ''))}</td>
        </tr>""")
    cap_banner = ""
    if omitted:
        cap_banner = (
            f'<section class="card warn-banner"><p><strong>Inbox capped:</strong> '
            f'showing the top {_INBOX_LIMIT:,} of {total:,} findings by priority '
            f'({omitted:,} omitted). The full set ships in <code class="mono">data.json</code> '
            f'and in the Export menu&rsquo;s <em>Inbox CSV</em> download. Pass '
            f'<code class="mono">--inbox-limit 0</code> to the generator to render every row '
            f'(browser filter/sort will lag above ~5 MB HTML).</p></section>'
        )
    body = f"""
<section class="hero">
  <p class="hero-sub">
    Operator inbox sorted by triage status, priority, severity, confidence, then target.
    Priority is supplied by structured findings when present and derived from severity/service otherwise.
  </p>
</section>
{cap_banner}
<section class="card">
  <table class="data sortable filterable" id="inbox-table">
    <thead><tr>
      <th data-sort="text">Status</th>
      <th class="num" data-sort="num">Priority</th>
      <th data-sort="severity">Severity</th>
      <th data-sort="text">Confidence</th>
      <th data-sort="text">Host</th>
      <th class="num" data-sort="num">Port</th>
      <th data-sort="text">Service</th>
      <th>Finding</th>
      <th>Next action</th>
      <th>Evidence</th>
    </tr></thead>
    <tbody>{''.join(rows) if rows else '<tr><td colspan="10" class="muted">no findings in inbox</td></tr>'}</tbody>
  </table>
</section>
"""
    return render_page("Inbox", body, "Inbox")


def render_guidance(model: dict) -> str:
    guidance = sorted(model.get("guidance", []), key=lambda g: -int(g.get("priority", 0) or 0))
    rows = []
    for g in guidance:
        evidence = g.get("evidence", [])
        if isinstance(evidence, list):
            evidence_txt = ", ".join(str(x) for x in evidence[:4])
            if len(evidence) > 4:
                evidence_txt += f", +{len(evidence) - 4} more"
        else:
            evidence_txt = str(evidence)
        rows.append(f"""
        <tr>
          <td class="num priority">{e(g.get('priority', 0))}</td>
          <td>{e(g.get('type', 'guidance'))}</td>
          <td><strong>{e(g.get('title', 'Guidance'))}</strong><br><span class="muted">{e(g.get('reason', ''))}</span></td>
          <td>{e(g.get('recommended_next', 'Review planner output'))}</td>
          <td><code class="mono small">{e(evidence_txt)}</code></td>
        </tr>""")
    body = f"""
<section class="hero">
  <p class="hero-sub">
    Planner guidance highlights coverage gaps, gated surfaces, skipped high-value work, and follow-up opportunities.
  </p>
</section>

<section class="card">
  <table class="data sortable filterable" id="guidance-table">
    <thead><tr>
      <th class="num" data-sort="num">Priority</th>
      <th data-sort="text">Type</th>
      <th>Recommendation</th>
      <th>Next step</th>
      <th>Evidence</th>
    </tr></thead>
    <tbody>{''.join(rows) if rows else '<tr><td colspan="5" class="muted">no guidance.json present for this run</td></tr>'}</tbody>
  </table>
</section>
"""
    return render_page("Guidance", body, "Guidance")


# --------------------------------------------------------------- severity landing + per-severity
def render_severity_landing(model: dict) -> str:
    cards = []
    counts = model["summary"]["counts"]
    for sev in SEVERITY_ORDER:
        n = counts.get(sev, 0)
        cards.append(f"""
        <a class="bigtile bigtile-{e(sev)}" href="severity_{e(sev)}.html">
          <div class="bigtile-count">{n}</div>
          <div class="bigtile-label">{e(sev.upper())}</div>
          <div class="bigtile-sub">view all {e(sev)} findings</div>
        </a>""")
    body = f"""
<p class="card-sub">Browse findings filtered by severity. Severity is assigned by <code class="mono">aranumtoolkit/network/report.py</code>'s rule set; per-finding rules can be overridden with <code class="mono">--rules</code> when invoking the generator.</p>
<section class="bigtiles">
{''.join(cards)}
</section>
"""
    return render_page("Severity", body, "Severity")


def _severity_group_key(f: dict) -> tuple:
    """Group key for severity-page roll-up (H-6).

    Prefer KB rule id + the KB class title when the finding was graded by a
    rule with its own KB class — that collapses "SeBackupPrivilege (ENABLED)"
    across 20 hosts into one row. Fall back to a normalized-line hash for
    custom rules and raw scanner echoes so the page still groups nameless
    duplicates (same line, different host) without inventing a title.
    """
    cls = _kb_class(f)
    if cls and f.get("kb_id"):
        return ("kb", str(f["kb_id"]))
    # Normalized-line fallback: strip host IPs and long numeric tails so
    # ``192.168.56.10 — Admin$`` and ``192.168.56.22 — Admin$`` collapse.
    line = str(f.get("line", "")).strip().lower()
    line = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<ip>", line)
    line = re.sub(r"\b\d{3,}\b", "<n>", line)
    line = re.sub(r"\s+", " ", line)
    return ("line", line[:200])


def _host_sort_key(host: str) -> tuple:
    """Natural-ish sort: IPv4 by octets, otherwise alpha."""
    m = re.match(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$", host)
    if m:
        return (0, tuple(int(x) for x in m.groups()))
    return (1, host.lower())


def _render_host_list(members: "list[dict]", max_shown: int = 4) -> str:
    """Scope-aware host list for a severity roll-up row.

    Routes each unique host through `target_page` so domain-scope findings
    land on the AD page (not a non-existent host_<domain>.html) and run-scope
    members render as a "run-scope" chip linking to the severity page. One
    representative-finding per unique host is kept so the chip/link survives
    into the grouped view.
    """
    reps: "dict[str, dict]" = {}
    for m in members:
        h = m.get("host", "")
        key = (m.get("scope") or "", str(h))
        if key in reps:
            continue
        reps[key] = m
    if not reps:
        return '<span class="muted">—</span>'
    # Sort: real hosts by IPv4 octets, then domain-scope, then run-scope last.
    def _order(item):
        _, rep = item
        scope = rep.get("scope") or ""
        host = str(rep.get("host") or "")
        if scope == "domain":
            return (2, host.lower())
        if not _real_host(host):
            return (3, host.lower())
        return (0,) + _host_sort_key(host)
    ordered = [v for _, v in sorted(reps.items(), key=_order)]
    def _one(rep: dict) -> str:
        page = target_page(rep)
        if rep.get("scope") == "domain":
            host = str(rep.get("host") or "")
            return (f'<a href="{e(page)}" class="mono small">{e(host)}</a>'
                    f' <span class="chip chip-scope">domain</span>')
        if not _real_host(rep.get("host")):
            return f'<a href="{e(page)}"><span class="chip chip-scope">run-scope</span></a>'
        host = str(rep["host"])
        return f'<a href="{e(page)}" class="mono small">{e(host)}</a>'
    if len(ordered) <= max_shown:
        return ", ".join(_one(r) for r in ordered)
    head = ", ".join(_one(r) for r in ordered[:max_shown])
    return f'{head} <span class="muted">(+{len(ordered) - max_shown})</span>'


def _render_service_list(services: list) -> str:
    uniq = sorted(set(services))
    if not uniq:
        return '<span class="muted">—</span>'
    if len(uniq) == 1:
        s = uniq[0]
        return f'<a href="service_{e(safe_name(s))}.html">{e(s)}</a>'
    head = ", ".join(
        f'<a href="service_{e(safe_name(s))}.html">{e(s)}</a>' for s in uniq[:3]
    )
    if len(uniq) <= 3:
        return head
    return f'{head} <span class="muted">(+{len(uniq) - 3})</span>'


def render_severity_detail(model: dict, sev: str) -> str:
    fs = model["by_severity"].get(sev, [])
    # Split attributed vs run-scope/unattributed. The earlier page mixed
    # both into one table, which made severity pages for a /24 network
    # unreadable: dispatcher-authored run-scope diagnostics ("nuclei
    # skipped — no alive hosts", unattributed scanner echoes) outnumbered
    # the real per-host findings and the operator had to scroll past
    # them to reach the signal. Now they're a collapsed-by-default
    # sub-section below the attributed table.
    attributed = [f for f in fs if not _is_run_scope(f)]
    unattributed = [f for f in fs if _is_run_scope(f)]

    # H-6 roll-up: group attributed findings by KB class (fallback:
    # normalized-line hash). Each row shows one finding class with the
    # affected hosts; expand to see per-host members.
    groups: "dict[tuple, list]" = defaultdict(list)
    for f in attributed:
        groups[_severity_group_key(f)].append(f)

    def _group_title(key: tuple, members: list) -> tuple:
        """(title_html, raw_line_html_or_empty)"""
        if key[0] == "kb":
            # Use the KB class title + chip with the kb id
            cls = _FINDING_KB.get("classes", {}).get(key[1]) or {}
            title = str(cls.get("title") or key[1])
            kb_chip = (
                f'<span class="chip chip-info" title="KB class">'
                f'{e(key[1])}</span>'
            )
            raw = e(truncate(members[0].get("line", ""), 200))
            raw_html = f'<div class="mono small muted">{raw}</div>' if raw else ""
            return (f'<strong>{e(title)}</strong> {kb_chip}', raw_html)
        # fallback: no KB class, use the (truncated) line as title
        rep = truncate(members[0].get("line", ""), 220)
        return (f'<code class="mono">{e(rep)}</code>', "")

    def _detail_row(f: dict) -> str:
        _raw = f['line']
        _display = clean_finding_text(_raw) or _raw
        return f"""
        <tr data-host="{e(f['host'])}" data-service="{e(f['service'])}">
          <td class="mono small" title="{e(_raw)}">{e(truncate(_display, 360))}</td>
          <td>{target_link(f)}</td>
          <td><a href="service_{e(safe_name(f['service']))}.html">{e(f['service'])}</a></td>
          <td>{render_evidence_cell(f['evidence_path'])}</td>
        </tr>"""

    # Sort groups: largest first, then by title
    sorted_groups = sorted(
        groups.items(),
        key=lambda kv: (-len(kv[1]), _group_title(kv[0], kv[1])[0].lower()),
    )

    group_rows: list = []
    for key, members in sorted_groups:
        title_html, raw_html = _group_title(key, members)
        hosts = [m.get("host", "") for m in members if m.get("host")]
        svcs = [m.get("service", "") for m in members if m.get("service")]
        host_list = _render_host_list(members)
        svc_list = _render_service_list(svcs)
        n_hosts = len({(m.get("scope") or "", str(m.get("host") or ""))
                       for m in members
                       if m.get("host") or m.get("scope")})
        n_findings = len(members)
        occurs = (
            f'{n_findings} findings on {n_hosts} hosts'
            if n_findings != n_hosts
            else f'{n_hosts} host{"s" if n_hosts != 1 else ""}'
        )
        detail_tbody = "".join(_detail_row(m) for m in members)
        group_rows.append(f"""
        <tr data-host="{e(' '.join(sorted(set(hosts))))}"
            data-service="{e(' '.join(sorted(set(svcs))))}">
          <td>
            {title_html}
            {raw_html}
          </td>
          <td>{host_list}</td>
          <td>{svc_list}</td>
          <td class="num">{n_findings}</td>
          <td>
            <details class="sev-group">
              <summary class="muted">expand · {occurs}</summary>
              <table class="data data-inner" style="margin-top:8px">
                <thead><tr>
                  <th>Line</th><th>Host</th><th>Service</th><th>Evidence</th>
                </tr></thead>
                <tbody>{detail_tbody}</tbody>
              </table>
            </details>
          </td>
        </tr>""")

    unatt_rows = "".join(_detail_row(f) for f in unattributed)

    unattributed_block = ""
    if unattributed:
        unattributed_block = f"""
<section class="card">
  <details>
    <summary><strong>Unattributed · {len(unattributed)} run-scope finding{'s' if len(unattributed) != 1 else ''}</strong>
      <span class="muted"> &mdash; dispatcher diagnostics / echoes with no host attribution; expand to review</span>
    </summary>
    <table class="data sortable filterable" style="margin-top:12px">
      <thead><tr>
        <th>Finding</th>
        <th data-sort="text">Host</th>
        <th data-sort="text">Service</th>
        <th>Evidence</th>
      </tr></thead>
      <tbody>{unatt_rows}</tbody>
    </table>
  </details>
</section>
"""

    n_groups = len(groups)

    # R5-3 (DASHBOARD-UX-AUDIT-13DEC2026 round-5): on a severity-detail
    # page, the only way to pivot to another severity was clicking
    # "Severity" in the top nav, landing on severity.html, then clicking
    # the next tile. Render a compact per-severity jump-bar inline on
    # the page that mirrors the five-tile layout from the Index, so
    # operators can move between severities in a single click. Each
    # chip carries the count from `model["counts"]`, and the active
    # severity is marked `sev-current` and un-linked.
    _counts = model.get("summary", {}).get("counts", {}) or {}
    nav_chips: list = []
    for _s in SEVERITY_ORDER:
        _n = _counts.get(_s, 0)
        _active = _s == sev
        _cls = "sev-jump-chip" + (" sev-jump-current" if _active else "")
        if _active:
            nav_chips.append(
                f'<span class="{_cls}" aria-current="page">'
                f'{severity_chip(_s)} <span class="sev-jump-n">{_n}</span>'
                f'</span>'
            )
        else:
            nav_chips.append(
                f'<a class="{_cls}" href="severity_{e(_s)}.html">'
                f'{severity_chip(_s)} <span class="sev-jump-n">{_n}</span>'
                f'</a>'
            )
    sev_jumpbar = f'<nav class="sev-jumpbar" aria-label="Jump between severities">{" ".join(nav_chips)}</nav>'

    body = f"""
<section class="hero">
  <p class="hero-sub">{severity_chip(sev)} · {len(attributed)} attributed finding{'s' if len(attributed) != 1 else ''} across {n_groups} class{'es' if n_groups != 1 else ''}{f' · {len(unattributed)} unattributed' if unattributed else ''}</p>
  {sev_jumpbar}
</section>

<section class="card">
  <table class="data sortable filterable">
    <thead><tr>
      <th>Finding class</th>
      <th data-sort="text">Hosts</th>
      <th data-sort="text">Services</th>
      <th data-sort="number">#</th>
      <th>Details</th>
    </tr></thead>
    <tbody>{''.join(group_rows) if group_rows else '<tr><td colspan="5" class="muted">no attributed findings at this severity</td></tr>'}</tbody>
  </table>
</section>
{unattributed_block}
"""
    return render_page(
        f"Severity · {sev.upper()}",
        body,
        "Severity",
        breadcrumbs=[("Severity", "severity.html"), (sev.upper(), "")],
    )


# --------------------------------------------------------------- timeline
def render_timeline(model: dict) -> str:
    events = model["events"]
    rows = []
    for ev in events:
        msg = ev["msg"]
        # Highlight dispatch lines
        cls = ""
        if "dispatch-begin" in msg:
            cls = "evt-begin"
        elif "dispatch-end" in msg:
            cls = "evt-end"
        elif "ot-untouched" in msg or "WARNING" in msg.upper():
            cls = "evt-warn"
        rows.append(f"""
        <tr class="{cls}">
          <td class="mono small">{e(ev['ts'])}</td>
          <td><code class="mono" title="{e(msg)}">{e(truncate(msg, 240))}</code></td>
        </tr>""")
    body = f"""
<section class="hero">
  <p class="hero-sub">{len(events)} event{'s' if len(events) != 1 else ''} from <code class="mono">run.log</code>.</p>
</section>

<section class="card">
  <table class="data filterable">
    <thead><tr><th>Time</th><th>Event</th></tr></thead>
    <tbody>{''.join(rows) if rows else '<tr><td colspan="2" class="muted">no run.log found in OUTDIR</td></tr>'}</tbody>
  </table>
</section>
"""
    return render_page("Timeline", body, "Timeline")


# --------------------------------------------------------------- ATT&CK rollup
# M-16 — DASHBOARD-UX-AUDIT-11DEC2026. Findings carry attack_ids populated by
# report.py from attack.mitre.org/techniques/T#### KB references. Group them.
def _attack_rollup(model: dict) -> list[dict]:
    """Collapse model['findings'] into one row per ATT&CK technique id.

    Each row carries: id (T####, or T####.### sub-technique), base_id
    (T####), count, max_severity, findings[] (ref list). Sub-techniques
    are grouped under their parent id so the rollup reads as a two-level
    tree (T1210 → T1210.001). Findings with NO attack_ids fall into a
    synthetic 'UNMAPPED' bucket so the page is lossless.
    """
    by_id: dict[str, dict] = {}
    for f in model.get("findings", []):
        aids = f.get("attack_ids") or []
        if not aids:
            aids = ["UNMAPPED"]
        for aid in aids:
            row = by_id.setdefault(aid, {
                "id": aid,
                "base_id": aid.split(".", 1)[0] if "." in aid else aid,
                "count": 0,
                "max_severity": "info",
                "findings": [],
            })
            row["count"] += 1
            if SEVERITY_RANK.get(f["severity"], 99) < SEVERITY_RANK.get(row["max_severity"], 99):
                row["max_severity"] = f["severity"]
            row["findings"].append(f)
    # Sort: base_id groups by worst severity then by count desc; within a
    # base_id, parent (no dot) first then sub-techniques alphabetically.
    rows = list(by_id.values())
    rows.sort(key=lambda r: (
        SEVERITY_RANK.get(r["max_severity"], 99),
        -r["count"],
        r["base_id"],
        "" if "." not in r["id"] else r["id"],
    ))
    return rows


def render_attack(model: dict) -> str:
    """M-16 ATT&CK rollup page — groups model['findings'] by attack_ids.

    Rows link to attack.mitre.org for the technique and to the first finding
    on its severity page so an operator can jump from technique to evidence.
    """
    rows = _attack_rollup(model)
    mapped = sum(1 for r in rows if r["id"] != "UNMAPPED")
    unmapped_row = next((r for r in rows if r["id"] == "UNMAPPED"), None)
    unmapped_count = unmapped_row["count"] if unmapped_row else 0
    tbody_parts: list[str] = []
    for r in rows:
        if r["id"] == "UNMAPPED":
            continue
        sample = r["findings"][0]
        host = sample.get("host", "")
        svc = sample.get("svc", "") or sample.get("service", "")
        href = f"attack_{safe_name(r['id'])}.html"
        mitre_url = f"https://attack.mitre.org/techniques/{r['base_id']}/"
        if "." in r["id"]:
            sub = r["id"].split(".", 1)[1]
            mitre_url = f"https://attack.mitre.org/techniques/{r['base_id']}/{sub}/"
        tbody_parts.append(f"""
        <tr data-severity="{e(r['max_severity'])}" data-technique="{e(r['id'])}">
          <td>{severity_chip(r['max_severity'])}</td>
          <td><a class="mono" href="{e(href)}">{e(r['id'])}</a></td>
          <td class="num">{r['count']}</td>
          <td><code class="mono small" title="{e(host)}">{e(host)}</code> · <code class="mono small" title="{e(svc)}">{e(svc)}</code></td>
          <td><a href="{e(mitre_url)}" rel="noopener" class="mono small">attack.mitre.org ↗</a></td>
        </tr>""")
    unmapped_block = ""
    if unmapped_count:
        unmapped_block = f"""
<section class="card" id="attack-unmapped">
  <h3 class="card-title">Findings without an ATT&amp;CK mapping</h3>
  <p class="card-sub">{unmapped_count} finding{'s' if unmapped_count != 1 else ''} did not carry an attack.mitre.org reference in their KB entry. These are included in the detail pages but are not grouped under a technique id.</p>
</section>"""
    mapped_findings = sum(r['count'] for r in rows if r['id'] != 'UNMAPPED')
    _unmapped_zero_cls = " tile-zero" if unmapped_count == 0 else ""
    body = f"""
<p class="card-sub">MITRE ATT&amp;CK rollup — findings grouped by the technique IDs their KB entries cite. Techniques are sorted by worst severity then count. Click a row to open its per-technique detail, or follow the external link to attack.mitre.org for the authoritative definition.</p>
<section class="tiles tiles-3" aria-label="ATT&amp;CK coverage summary">
  <a class="tile tile-info" href="#attack-table">
    <div class="tile-count">{mapped}</div>
    <div class="tile-label">TECHNIQUES</div>
  </a>
  <a class="tile tile-info" href="severity.html">
    <div class="tile-count">{mapped_findings}</div>
    <div class="tile-label">MAPPED FINDINGS</div>
  </a>
  <a class="tile tile-medium{_unmapped_zero_cls}" href="#attack-unmapped">
    <div class="tile-count">{unmapped_count}</div>
    <div class="tile-label">UNMAPPED</div>
  </a>
</section>
<section class="card" id="attack-table">
  <table class="data filterable">
    <thead><tr><th>Severity</th><th>Technique</th><th class="num">Findings</th><th>Sample host · service</th><th>MITRE</th></tr></thead>
    <tbody>{''.join(tbody_parts)}</tbody>
  </table>
</section>
{unmapped_block}
"""
    return render_page("ATT&CK rollup", body, "ATT&CK")


def render_attack_detail(model: dict, technique_id: str) -> str:
    """Per-technique detail page: every finding carrying this attack_id."""
    rows = _attack_rollup(model)
    row = next((r for r in rows if r["id"] == technique_id), None)
    if row is None:
        body = f"<p>No findings carry ATT&amp;CK technique id <code class='mono'>{e(technique_id)}</code>.</p>"
        return render_page(f"ATT&CK {technique_id}", body, "ATT&CK")
    mitre_url = f"https://attack.mitre.org/techniques/{row['base_id']}/"
    if "." in row["id"]:
        sub = row["id"].split(".", 1)[1]
        mitre_url = f"https://attack.mitre.org/techniques/{row['base_id']}/{sub}/"
    row_parts: list[str] = []
    for f in row["findings"]:
        row_parts.append(f"""
        <tr>
          <td>{severity_chip(f['severity'])}</td>
          <td><strong>{e(f.get('title', 'Finding'))}</strong></td>
          <td><code class="mono small" title="{e(f.get('host', ''))}">{e(f.get('host', ''))}</code></td>
          <td><code class="mono small" title="{e(f.get('svc', ''))}">{e(f.get('svc', ''))}</code></td>
          <td><code class="mono small" title="{e(f.get('line', ''))}">{e(truncate(f.get('line', ''), 200))}</code></td>
          <td>{render_evidence_cell(f.get('evidence_path', ''))}</td>
        </tr>""")
    body = f"""
<p class="card-sub"><a href="attack.html">&larr; ATT&amp;CK rollup</a> · External: <a href="{e(mitre_url)}" rel="noopener">{e(mitre_url)}</a></p>
<section class="card">
  <h2 class="card-title">{e(row['id'])} — {row['count']} finding{'s' if row['count'] != 1 else ''}</h2>
  <table class="data">
    <thead><tr><th>Sev</th><th>Finding</th><th>Host</th><th>Service</th><th>Line</th><th>Evidence</th></tr></thead>
    <tbody>{''.join(row_parts)}</tbody>
  </table>
</section>
"""
    return render_page(f"ATT&CK {row['id']}", body, "ATT&CK")


# --------------------------------------------------------------- coverage matrix
def render_coverage(model: dict) -> str:
    services_per_host = model["services_per_host"]
    hosts_per_service = model["hosts_per_service"]
    all_services = sorted(hosts_per_service.keys())
    all_hosts = sorted(services_per_host.keys())

    if not all_services or not all_hosts:
        body = '<div class="card"><p class="muted">No coverage data — run auto-enum.sh first.</p></div>'
        return render_page("Coverage", body, "Coverage")

    # Build the matrix as a wide table. For very-many-hosts cases the row
    # count is bounded by host count, not the cross product.
    header_cells = "".join(
        f'<th class="rotated"><span>{e(s)}</span></th>' for s in all_services
    )
    rows = []
    for host in all_hosts:
        host_svcs = set(services_per_host.get(host, []))
        host_findings_by_svc = defaultdict(int)
        host_max_by_svc = {}
        for f in model["by_host"].get(host, []):
            host_findings_by_svc[f["service"]] += 1
            cur = host_max_by_svc.get(f["service"])
            if cur is None or SEVERITY_RANK[f["severity"]] < SEVERITY_RANK[cur]:
                host_max_by_svc[f["service"]] = f["severity"]
        cells = []
        for svc in all_services:
            if svc in host_svcs:
                ms = host_max_by_svc.get(svc, "info")
                n = host_findings_by_svc.get(svc, 0)
                cells.append(
                    f'<td class="cov cov-{e(ms)}" title="{e(svc)} on {e(host)}: {n} findings, max {e(ms)}">'
                    f'<span class="cov-n">{n if n else "•"}</span></td>'
                )
            else:
                cells.append('<td class="cov cov-empty"></td>')
        rows.append(
            f'<tr><td><a href="host_{e(safe_name(host))}.html">{e(host)}</a></td>{"".join(cells)}</tr>'
        )

    # R5-1 (DASHBOARD-UX-AUDIT-13DEC2026 round-5): the coverage matrix cell
    # colours (cov-critical / cov-high / cov-medium / cov-low / cov-info /
    # cov-empty) had no visual key on the page. Operators had to hover
    # every cell to learn what each colour meant. Render a compact inline
    # legend above the matrix, matching the chip palette used elsewhere.
    legend_items = []
    for s in ("critical", "high", "medium", "low", "info"):
        legend_items.append(
            f'<span class="cov-legend-item"><span class="cov-legend-swatch cov-{e(s)}"></span>{e(s)}</span>'
        )
    legend_items.append(
        '<span class="cov-legend-item"><span class="cov-legend-swatch cov-empty"></span>no dispatcher ran</span>'
    )
    legend_items.append(
        '<span class="cov-legend-item"><span class="cov-legend-dot">•</span>dispatcher ran, no finding</span>'
    )
    legend_html = f'<div class="cov-legend" aria-label="Coverage cell legend">{"".join(legend_items)}</div>'
    body = f"""
<section class="hero">
  <p class="hero-sub">
    Coverage matrix — which dispatchers ran against which hosts, with finding count + max severity per cell. Hover for detail.
  </p>
  {legend_html}
</section>

<section class="card scrollx">
  <table class="data coverage-matrix">
    <thead><tr><th class="sticky-l">Host</th>{header_cells}</tr></thead>
    <tbody>{"".join(rows)}</tbody>
  </table>
</section>
"""
    return render_page("Coverage", body, "Coverage")


# --------------------------------------------------------------- data.json
def export_data_json(model: dict) -> str:
    """Compact payload used for client-side search/jumping.

    H-2 (DASHBOARD-UX-AUDIT-11DEC2026): includes `findings[]` so the global
    search can show cross-page hits in a dropdown. Previously only summary
    rows (hosts, services, inbox titles) were exported — searching for a
    string that appeared only in a finding line returned no matches."""
    # H-2: compact per-finding rows. Severity + host + svc + title + line
    # (truncated) + destination page is enough to resolve a match to a
    # clickable result. `line` is capped so a pathological multi-KB finding
    # doesn't bloat data.json.
    findings_rows: list[dict] = []
    for f in model.get("findings", []):
        line = str(f.get("text") or "")
        if len(line) > 240:
            line = line[:237] + "…"
        findings_rows.append({
            "sev":   f.get("severity", "info"),
            "host":  f.get("host", ""),
            "svc":   f.get("service", ""),
            "title": str(f.get("title") or "")[:160],
            "line":  line,
            "page":  target_page(f),
        })
    payload = {
        "generated_at": model["generated_at"],
        "out_dir": model["out_dir"],
        "summary": {
            "counts": model["summary"]["counts"],
            "n_hosts": len(model["summary"]["hosts"]),
            "n_services": len(model["summary"]["services"]),
            "n_ports": len(model["inventory"]),
        },
        "findings": findings_rows,
        "inventory": [
            {
                "host":     r["host"],
                "port":     r["port"],
                "service":  r["service"],
                "state":    r["state"],
                "n":        r["n_findings"],
                "sev":      r["max_severity"],
                "page":     f"host_{safe_name(r['host'])}.html",
            }
            for r in model["inventory"]
        ],
        "hosts": [
            {
                "ip": h,
                "page": f"host_{safe_name(h)}.html",
                "findings": len(model["by_host"].get(h, [])),
                "max_severity": max_severity(model["by_host"].get(h, [])),
                "services": model["services_per_host"].get(h, []),
            }
            for h in sorted(set(list(model["by_host"].keys()) + list(model["services_per_host"].keys())))
        ],
        "services": [
            {
                "name": s,
                "page": f"service_{safe_name(s)}.html",
                "findings": len(model["by_service"].get(s, [])),
                "max_severity": max_severity(model["by_service"].get(s, [])),
                "hosts": model["hosts_per_service"].get(s, []),
            }
            for s in sorted(set(list(model["by_service"].keys()) + list(model["hosts_per_service"].keys())))
        ],
        "inbox": [
            {
                "status": f.get("triage_status", "new"),
                "priority": f.get("priority", 0),
                "severity": f.get("severity", "info"),
                "confidence": f.get("confidence", "medium"),
                "host": f.get("host", ""),
                "port": f.get("port", ""),
                "service": f.get("service", ""),
                "title": f.get("title", ""),
                "page": target_page(f),
            }
            for f in model.get("inbox", [])
        ],
        "guidance": model.get("guidance", []),
    }
    # ADR-008 (ADDENDUM-01 s3.6): the wrapper results ride in `summary`, as in findings.json, and only when
    # there are any; data.json gains no top-level key.
    if model.get("host_enum_results"):
        payload["summary"]["host_enum_results"] = model["host_enum_results"]
    return json.dumps(payload, indent=2, sort_keys=True)


# --------------------------------------------------------------- assets (CSS + JS)
CSS_TEMPLATE = r"""
/* aranum dashboard — minimal, modern, dark-by-default. Light theme via [data-theme="light"].
   No external deps. All sizes use rem; severity colours are CSS custom props. */
:root {
  --bg:           #0d1117;
  --bg-elev:     #161b22;
  --bg-elev-2:   #1c2128;
  --border:       #30363d;
  --border-soft:  #21262d;
  --text:         #e6edf3;
  --text-muted:   #7d8590;
  --text-strong:  #ffffff;
  --link:         #2f81f7;
  --link-hover:   #79c0ff;
  --code-bg:      #0d1117;
  --shadow:       0 1px 0 rgba(0,0,0,.04), 0 8px 24px rgba(0,0,0,.12);

  --sev-critical: #f04747;
  --sev-high:     #f0883e;
  --sev-medium:   #e3b341;
  --sev-low:      #56a5a0;
  --sev-info:     #7d8590;

  --radius:       8px;
  --radius-lg:    12px;
  --gap:          16px;
  --gap-lg:       24px;
  --maxw:         1400px;
  --font-sans:    -apple-system, ui-sans-serif, "Segoe UI", system-ui, "Helvetica Neue", Arial, sans-serif;
  --font-mono:    ui-monospace, SFMono-Regular, "JetBrains Mono", Menlo, Monaco, Consolas, monospace;
}

[data-theme="light"] {
  --bg:           #ffffff;
  --bg-elev:      #f6f8fa;
  --bg-elev-2:    #eef1f4;
  --border:       #d0d7de;
  --border-soft:  #e3e7eb;
  --text:         #1f2328;
  --text-muted:   #59636e;
  --text-strong:  #000000;
  --link:         #0969da;
  --link-hover:   #0550ae;
  --code-bg:      #f6f8fa;
}

* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  font-family: var(--font-sans);
  font-size: 14px;
  line-height: 1.5;
  color: var(--text);
  background: var(--bg);
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
}
a { color: var(--link); text-decoration: none; }
a:hover { color: var(--link-hover); text-decoration: underline; }
code, .mono { font-family: var(--font-mono); font-size: 12.5px; }
.mono.small { font-size: 11.5px; color: var(--text-muted); }
code { background: var(--code-bg); padding: 2px 5px; border-radius: 4px; border: 1px solid var(--border-soft); }

/* topnav */
.topnav {
  position: sticky; top: 0; z-index: 10;
  display: flex; align-items: center; gap: var(--gap-lg);
  flex-wrap: wrap;
  padding: 12px 24px;
  background: rgba(13,17,23,0.85);
  backdrop-filter: saturate(120%) blur(8px);
  -webkit-backdrop-filter: saturate(120%) blur(8px);
  border-bottom: 1px solid var(--border);
}
@media (max-width: 1100px) {
  .navlinks { flex-wrap: wrap; row-gap: 4px; }
  .search { width: 160px; }
}
@media (max-width: 760px) {
  .topnav { padding: 10px 16px; gap: 12px; }
  .navlinks { order: 3; width: 100%; }
  .navtools { order: 2; margin-left: auto; }
  .search { width: 100%; max-width: 280px; }
}
[data-theme="light"] .topnav { background: rgba(255,255,255,0.92); }
.brand { display: flex; align-items: baseline; gap: 8px; }
.brand-mark { color: var(--sev-low); font-size: 18px; transform: translateY(1px); }
.brand-text { font-weight: 700; color: var(--text-strong); letter-spacing: -0.01em; }
.brand-sub  { color: var(--text-muted); font-size: 12px; }
.navlinks { display: flex; gap: 4px; flex: 1; }
.nav-link {
  padding: 6px 12px; border-radius: 6px;
  color: var(--text-muted); font-weight: 500;
  text-decoration: none;
}
.nav-link:hover { color: var(--text); background: var(--bg-elev); text-decoration: none; }
/* R-5 (v0.36.25 G2 round-4): the active-tab "you are here" accent was
   just a slightly darker button background — easy to miss when the
   operator tabs across pages. Add a 2px colour bar under the pressed
   tab and bump font-weight so the active state reads at a glance on
   both themes without changing layout flow (box-shadow sits inside
   the padding, so neighbour tabs don't shift when the active one moves). */
.nav-link.active {
  color: var(--text-strong); background: var(--bg-elev-2);
  font-weight: 600;
  box-shadow: inset 0 -2px 0 0 var(--link);
}
/* H-1: parent-dashboard back-link on children. Separated from the regular nav
   items by a hairline so operators can tell "up one level" from "sibling page". */
.nav-link.nav-parent {
  color: var(--text); background: var(--bg-elev);
  border: 1px solid var(--border); margin-right: 6px;
}
.nav-link.nav-parent:hover { color: var(--text-strong); background: var(--bg-elev-2); }
/* U-5 (DASHBOARD-UX-AUDIT-12DEC2026): disclosure menu that holds the
   secondary nav links. `<details>` is keyboard-accessible out of the
   box; the summary acts as the toggle and the panel below it holds the
   overflow items. Panel positions below the summary on all viewports;
   secondary links also render inline on the strip so operators can
   still jump by hover on a wide screen. Marker is suppressed because
   we supply our own `▾` glyph. Class names .nm/.nmt/.nmp/.nma shortened
   in v0.36.21 (stop-hook #17) to recover the +313 B/page regression. */
.nm { position: relative; display: inline-block; }
.nm > summary { list-style: none; cursor: pointer; user-select: none; }
.nm > summary::-webkit-details-marker { display: none; }
.nm[open] > summary,
.nm.nma > summary { color: var(--text-strong); background: var(--bg-elev-2); }
/* R-10 (v0.36.25 G2 round-4): mirror the R-5 active-tab accent on the
   "More ▾" button when one of its child pages (Posture, Coverage …) is
   the current page, so operators don't miss where they are just because
   the page lives in the overflow menu. */
.nm.nma > summary { font-weight: 600; box-shadow: inset 0 -2px 0 0 var(--link); }
.nmp {
  position: absolute; top: 100%; right: 0; margin-top: 4px;
  display: flex; flex-direction: column; min-width: 180px; z-index: 10;
  background: var(--bg-elev); border: 1px solid var(--border);
  border-radius: 6px; padding: 6px; gap: 2px;
  box-shadow: 0 6px 24px rgba(0,0,0,0.35);
}
.nmp .nav-link { padding: 6px 10px; }
/* H-1: parent-dashboard totals strip. */
.totals {
  display: flex; flex-wrap: wrap; align-items: center; gap: 14px;
  background: var(--bg-elev); border: 1px solid var(--border);
  padding: 10px 14px; border-radius: var(--radius);
}
.totals-chips { display: inline-flex; gap: 6px; flex-wrap: wrap; }
.totals-meta  { color: var(--text-muted); font-size: 12.5px; margin-left: auto; }
.navtools { display: flex; gap: 8px; align-items: center; }
.search {
  background: var(--bg-elev); border: 1px solid var(--border);
  color: var(--text); padding: 6px 10px; border-radius: 6px;
  font-family: var(--font-sans); font-size: 13px; width: 220px;
  outline: none; transition: border-color .15s;
}
.search:focus { border-color: var(--link); }
.search-matches {
  font-size: 11.5px;
  color: var(--text-muted);
  min-width: 3ch;
  text-align: center;
}
.iconbtn {
  background: var(--bg-elev); border: 1px solid var(--border);
  color: var(--text); min-width: 32px; height: 32px; border-radius: 6px;
  cursor: pointer; font-size: 14px; padding: 0 10px;
  display: inline-flex; align-items: center; justify-content: center;
  gap: 6px; white-space: nowrap;
}
.iconbtn:hover { background: var(--bg-elev-2); }

/* layout */
.container { max-width: var(--maxw); margin: 0 auto; padding: 24px 24px 60px; }
.pagetitle { font-size: 22px; font-weight: 600; letter-spacing: -0.01em; margin: 8px 0 8px; color: var(--text-strong); }
/* F14 (stop-hook #18): engagement-source line between the page title and
   the first content section so every page identifies which engagement
   produted it. */
.engline { margin: 0 0 16px; }
.engchip {
  display: inline-block; font-size: 12.5px; color: var(--text-muted);
  background: var(--bg-elev); border: 1px solid var(--border-soft);
  border-radius: 999px; padding: 2px 10px;
}
.engchip code { color: var(--text); font-weight: 600; }
.breadcrumbs { color: var(--text-muted); font-size: 12.5px; margin-bottom: 8px; }
.breadcrumbs a { color: var(--text-muted); }
.breadcrumbs a:hover { color: var(--link); }
.muted { color: var(--text-muted); }
.footer { padding: 18px 24px; color: var(--text-muted); font-size: 12px; border-top: 1px solid var(--border-soft); text-align: center; }
/* F15 (stop-hook #18): per-page render-time + generated timestamp collapsed
   behind a disclosure so the operator-facing footer is just version + legend. */
.genmeta { display: inline; }
.genmeta > summary { display: inline; cursor: pointer; list-style: none; }
.genmeta > summary::-webkit-details-marker { display: none; }
.genmeta[open] > summary::after { content: " ▾"; }
.genmeta:not([open]) > summary::after { content: " ▸"; }

/* hero */
.hero { margin-bottom: 20px; }
.hero-sub { font-size: 14.5px; color: var(--text-muted); }
.hero-sub strong { color: var(--text-strong); }

/* tile grid (small severity tiles) */
.tiles {
  display: grid; gap: var(--gap);
  grid-template-columns: repeat(5, minmax(0, 1fr));
  margin-bottom: var(--gap-lg);
}
/* R7-1 / R7-2 (v0.36.31 stop-hook #27 G2): 3-column variant of .tiles for
   pages whose landing stat strip is 3-up rather than 5-up (ATT&CK
   rollup, Categories). Reuses .tile styles so the primary-number-first
   pattern on index/severity carries to these pages that were only
   "neutral" in the round-6 hand review. */
.tiles-3 {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}
.tile {
  display: flex; flex-direction: column; gap: 4px;
  padding: 16px 18px; border-radius: var(--radius-lg);
  background: var(--bg-elev);
  border: 1px solid var(--border);
  color: var(--text);
  text-decoration: none; transition: transform .12s, border-color .12s;
}
.tile:hover { transform: translateY(-1px); border-color: var(--text-muted); text-decoration: none; }
.tile-count { font-size: 28px; font-weight: 700; color: var(--text-strong); letter-spacing: -0.02em; }
.tile-label { font-size: 11px; font-weight: 700; color: var(--text-muted); letter-spacing: 0.06em; }
.tile-critical { border-left: 3px solid var(--sev-critical); }
.tile-high     { border-left: 3px solid var(--sev-high); }
.tile-medium   { border-left: 3px solid var(--sev-medium); }
.tile-low      { border-left: 3px solid var(--sev-low); }
/* R-6 (v0.36.25 G2 round-4): on the index-page severity tile row the
   label (CRITICAL/HIGH/…) was muted gray on every tile — the eye got no
   semantic colour cue from the label itself, only the thin left bar.
   The severity-landing bigtiles already colour-match their labels; mirror
   that on the index tiles so a glance at the row reads as colour-coded,
   not just number-coded. Overridden by .tile-zero below (muted). */
.tile-critical .tile-label { color: var(--sev-critical); }
.tile-high     .tile-label { color: var(--sev-high); }
.tile-medium   .tile-label { color: var(--sev-medium); }
.tile-low      .tile-label { color: var(--sev-low); }
/* F5/F-04 (stop-hook #18): zero-count tiles stay in the five-slot grid
   so the operator always sees the full severity range, in muted form so
   the eye immediately parses "nothing in this bucket" and the eye stays
   on the non-zero tiles. */
.tile-zero { opacity: 0.55; }
.tile-zero .tile-count { color: var(--text-muted); font-weight: 600; }
.tile-zero .tile-label { color: var(--text-muted); } /* R-6: suppress sev-colour on empties */
.tile-zero:hover { opacity: 0.85; transform: none; }
/* UX-26 (v0.36.12 stop-hook #8): zero-state card for runs with no
   severity tiles — replaces the previously-empty <section class="tiles">
   wrapper so the index doesn't render a visible gap on zero-findings
   runs.  Context-aware copy distinguishes "clean" from "bare" runs. */
.zero-state {
  border-left: 3px solid var(--text-muted);
  background: linear-gradient(0deg, var(--bg-elev), var(--bg));
}
.zero-state .card-title { color: var(--text-strong); }
.zero-state .card-foot a {
  color: var(--text-strong);
  text-decoration: underline; text-underline-offset: 2px;
}
.tile-info     { border-left: 3px solid var(--sev-info); }

/* big tiles (severity landing) */
.bigtiles { display: grid; gap: var(--gap); grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); }
.bigtile {
  display: block; padding: 22px; border-radius: var(--radius-lg);
  background: var(--bg-elev); border: 1px solid var(--border);
  text-decoration: none; color: var(--text);
}
.bigtile:hover { border-color: var(--text-muted); text-decoration: none; transform: translateY(-1px); }
.bigtile-count { font-size: 40px; font-weight: 700; color: var(--text-strong); }
.bigtile-label { font-size: 14px; font-weight: 700; letter-spacing: 0.05em; margin-top: 4px; }
.bigtile-sub   { color: var(--text-muted); font-size: 12px; margin-top: 4px; }
.bigtile-critical .bigtile-label { color: var(--sev-critical); }
.bigtile-high     .bigtile-label { color: var(--sev-high); }
.bigtile-medium   .bigtile-label { color: var(--sev-medium); }
.bigtile-low      .bigtile-label { color: var(--sev-low); }
.bigtile-info     .bigtile-label { color: var(--sev-info); }

/* cards + grid */
.grid2 { display: grid; gap: var(--gap-lg); grid-template-columns: 1fr 1fr; margin-bottom: var(--gap-lg); }
@media (max-width: 900px) { .grid2 { grid-template-columns: 1fr; } .tiles { grid-template-columns: repeat(2, 1fr); } }

.card {
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  padding: 18px 20px;
  margin-bottom: var(--gap-lg);
}
.card-title { font-size: 14px; font-weight: 600; color: var(--text-strong); margin: 0 0 4px; }
.card-sub { color: var(--text-muted); font-size: 12.5px; margin: 0 0 12px; }
.card-foot { margin: 10px 0 0; font-size: 12.5px; }
/* WCAG 2.5.5 target-size AA: card-foot + hero-cta anchors need >=24px
 * hit region. Padding adds vertical hit area without resizing text. */
.card-foot a,
.hero-cta a {
  display: inline-block;
  min-height: 24px;
  padding: 4px 6px;
  margin: -4px -6px;
  line-height: 16px;
  border-radius: 4px;
}
.card-foot a:hover,
.hero-cta a:hover { background: var(--bg-elev-2, rgba(0,0,0,0.04)); }
.card-foot a:focus-visible,
.hero-cta a:focus-visible { outline: 2px solid var(--accent, #4a7cff); outline-offset: 2px; }
.warn-banner { border-color: #e2b000; background: rgba(226, 176, 0, 0.08); }
.warn-banner p { margin: 0; }
.scrollx { overflow-x: auto; }

/* tables */
.data { width: 100%; border-collapse: collapse; }
.data th {
  text-align: left; padding: 8px 10px;
  font-weight: 600; font-size: 11.5px; letter-spacing: 0.04em;
  color: var(--text-muted); text-transform: uppercase;
  border-bottom: 1px solid var(--border);
  background: var(--bg-elev-2);
  position: sticky; top: 56px; z-index: 1;
}
.data td {
  padding: 8px 10px;
  border-bottom: 1px solid var(--border-soft);
  vertical-align: top;
}
.data tr:last-child td { border-bottom: none; }
.data tr:hover td { background: var(--bg-elev-2); }
.data .num { text-align: right; font-variant-numeric: tabular-nums; }
.data.sortable th[data-sort] { cursor: pointer; user-select: none; }
.data.sortable th[data-sort]:hover { color: var(--text); }
.data.sortable th[data-sort]::after { content: ""; display: inline-block; margin-left: 6px; opacity: 0.4; }
.data.sortable th[data-sort].asc::after  { content: " ▲"; opacity: 1; }
.data.sortable th[data-sort].desc::after { content: " ▼"; opacity: 1; }
.data-kv td:first-child { width: 220px; color: var(--text-muted); }

/* severity chips */
.chip {
  display: inline-block; padding: 2px 8px; border-radius: 4px;
  font-size: 10.5px; font-weight: 700; letter-spacing: 0.05em;
  vertical-align: middle; line-height: 1.5;
}
.chip-mini { padding: 0 6px; font-weight: 600; letter-spacing: 0.02em; }
.chip-critical { background: color-mix(in srgb, var(--sev-critical) 22%, transparent); color: var(--sev-critical); border: 1px solid color-mix(in srgb, var(--sev-critical) 40%, transparent); }
.chip-high     { background: color-mix(in srgb, var(--sev-high) 22%, transparent);     color: var(--sev-high);     border: 1px solid color-mix(in srgb, var(--sev-high) 40%, transparent); }
.chip-medium   { background: color-mix(in srgb, var(--sev-medium) 22%, transparent);   color: var(--sev-medium);   border: 1px solid color-mix(in srgb, var(--sev-medium) 40%, transparent); }
.chip-low      { background: color-mix(in srgb, var(--sev-low) 22%, transparent);      color: var(--sev-low);      border: 1px solid color-mix(in srgb, var(--sev-low) 40%, transparent); }
.chip-info     { background: color-mix(in srgb, var(--sev-info) 22%, transparent);     color: var(--sev-info);     border: 1px solid color-mix(in srgb, var(--sev-info) 40%, transparent); }
.chip-warn     { background: color-mix(in srgb, var(--sev-high) 22%, transparent);     color: var(--sev-high);     border: 1px solid color-mix(in srgb, var(--sev-high) 40%, transparent); }
.chip-auth     { background: color-mix(in srgb, #a371f7 22%, transparent);              color: #a371f7;              border: 1px solid color-mix(in srgb, #a371f7 40%, transparent); font-weight: 600; letter-spacing: 0.04em; }
/* F13 (stop-hook #18): zero-count variant of the severity chip. Keeps
   the five-slot pill row stable across pages without each zero pill
   screaming for attention in its native severity colour.
   R-4 (round-2, stop-hook #19): the 55%-alpha dashed border was too
   faint on light themes; raise to 75% as the default and bump to 85%
   under [data-theme="light"] so the dashes read on both themes. */
.chip-zero { background: transparent !important; color: var(--text-muted) !important;
  border: 1px dashed color-mix(in srgb, var(--text-muted) 75%, transparent) !important;
  font-weight: 600; }
[data-theme="light"] .chip-zero { border-color: color-mix(in srgb, var(--text-muted) 85%, transparent) !important; }
.sev-pill-row { display: inline-flex; flex-wrap: wrap; gap: 6px; }
/* F11 (stop-hook #18): posture empty-state two-pane layout. Operators who
   land on Posture before running `--with-posture` saw ~700 px of blank
   space; the new empty state shows an example card next to a copyable
   runnable one-liner. */
.empty-pair { display: grid; gap: var(--gap); grid-template-columns: 1fr 1fr; }
@media (max-width: 800px) { .empty-pair { grid-template-columns: 1fr; } }
.empty-sample, .empty-howto {
  background: var(--bg-elev); border: 1px solid var(--border-soft);
  border-radius: var(--radius); padding: 18px;
}
.empty-sample-title { font-weight: 600; margin-bottom: 10px; color: var(--text-strong); }
.empty-sample-table { margin-bottom: 10px; }
.empty-sample { opacity: 0.85; }
.empty-howto pre.copy-cmd {
  background: var(--bg); border: 1px solid var(--border-soft); padding: 8px 10px;
  border-radius: 6px; overflow-x: auto; font-size: 12.5px;
}
/* F8/F-05 (stop-hook #18): probed-only inventory rows disclosure. The
   wall-of-identical-prose rows get collapsed behind this summary and
   the finding-bearing rows stay above it. */
.probed-roll { margin-top: 16px; }
.probed-roll > summary { cursor: pointer; padding: 8px 12px; border-top: 1px dashed var(--border-soft); color: var(--text-muted); font-size: 13px; list-style: none; }
.probed-roll > summary::-webkit-details-marker { display: none; }
.probed-roll > summary::before { content: "▸ "; display: inline-block; }
.probed-roll[open] > summary::before { content: "▾ "; }
.probed-roll[open] > summary { color: var(--text); background: var(--bg-elev); }
/* H-2 — cross-page search dropdown */
.search-dropdown {
  position: absolute; z-index: 60;
  max-height: 60vh; overflow-y: auto;
  background: var(--bg-elev); border: 1px solid var(--border);
  border-radius: var(--radius); box-shadow: var(--shadow);
  padding: 4px 0; font-size: 0.9em;
}
.search-dropdown .sr-sec { padding: 4px 0; }
.search-dropdown .sr-sec + .sr-sec { border-top: 1px solid var(--border-soft); }
.search-dropdown .sr-h { padding: 4px 12px; font-size: 0.75em; text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-muted); }
.search-dropdown .sr-row {
  display: flex; align-items: center; gap: 8px;
  padding: 6px 12px; text-decoration: none; color: var(--text);
}
.search-dropdown .sr-row:hover,
.search-dropdown .sr-row:focus { background: var(--bg-elev-2); color: var(--text-strong); outline: none; }
.search-dropdown .sr-kind { display: inline-block; min-width: 36px; font-size: 0.75em; text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-muted); }
.search-dropdown .sr-title { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1 1 auto; }
.search-dropdown .sr-meta { margin-left: auto; font-size: 0.8em; }
.search-dropdown .sr-empty { padding: 10px 12px; color: var(--text-muted); }
/* H-3 Export dropdown — same visual family as .search-dropdown, but
   anchored under the Export button and populated from a static action
   list rather than a fetch. Rows for sibling files that don't exist
   (findings.sarif, posture.json) are hidden on open after a HEAD probe. */
.export-dropdown {
  position: absolute; z-index: 60;
  min-width: 260px; max-width: 360px;
  background: var(--bg-elev); border: 1px solid var(--border);
  border-radius: var(--radius); box-shadow: var(--shadow);
  padding: 4px 0; font-size: 0.9em;
}
.export-dropdown .exp-sec { padding: 4px 0; }
.export-dropdown .exp-sec + .exp-sec { border-top: 1px solid var(--border-soft); }
.export-dropdown .exp-h { padding: 4px 12px; font-size: 0.72em; text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-muted); }
.export-dropdown .exp-row {
  display: flex; align-items: center; gap: 10px;
  padding: 7px 12px; text-decoration: none;
  color: var(--text); background: none; border: 0; width: 100%;
  cursor: pointer; text-align: left; font: inherit;
}
.export-dropdown .exp-row:hover,
.export-dropdown .exp-row:focus { background: var(--bg-elev-2); color: var(--text-strong); outline: none; }
.export-dropdown .exp-kind { display: inline-block; min-width: 56px; font-size: 0.72em; text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-muted); }
.export-dropdown .exp-title { flex: 1 1 auto; }
.export-dropdown .exp-meta { font-size: 0.78em; color: var(--text-muted); }
.export-dropdown .exp-empty { padding: 10px 12px; color: var(--text-muted); font-style: italic; }
/* S3 — posture status chips + host x group matrix */
.chip-st-fail { background: color-mix(in srgb, var(--sev-high) 22%, transparent); color: var(--sev-high); border: 1px solid color-mix(in srgb, var(--sev-high) 40%, transparent); }
.chip-st-warn { background: color-mix(in srgb, var(--sev-medium) 22%, transparent); color: var(--sev-medium); border: 1px solid color-mix(in srgb, var(--sev-medium) 40%, transparent); }
.chip-st-pass { background: color-mix(in srgb, #3fb950 22%, transparent); color: #3fb950; border: 1px solid color-mix(in srgb, #3fb950 40%, transparent); }
.chip-st-info { background: color-mix(in srgb, var(--sev-low) 18%, transparent); color: var(--sev-low); border: 1px solid color-mix(in srgb, var(--sev-low) 35%, transparent); }
.chip-st-na   { color: var(--sev-info); border: 1px solid color-mix(in srgb, var(--sev-info) 40%, transparent); }
.chip-st-err  { color: var(--sev-critical); border: 1px dashed color-mix(in srgb, var(--sev-critical) 55%, transparent); }
.posture-group th { text-align: left; font-size: 0.8em; text-transform: uppercase; letter-spacing: 0.04em; opacity: 0.8; padding-top: 10px; }
.posture-matrix td.pm { font-family: var(--mono, monospace); font-size: 0.85em; text-align: center; }
.pm-fail { background: color-mix(in srgb, var(--sev-high) 16%, transparent); }
.pm-warn { background: color-mix(in srgb, var(--sev-medium) 14%, transparent); }
.pm-err  { background: color-mix(in srgb, var(--sev-critical) 8%, transparent); }
.pm-pass { background: color-mix(in srgb, #3fb950 12%, transparent); }
/* R-8 (v0.36.25 G2 round-4): tinted-background-only posture cells read
   semantically on skim but the status text itself was neutral body
   colour, so a copy/paste of a row lost the severity. Pair each tint
   with a matching text colour + semibold so the status word carries
   the state on its own (useful on both the empty-state 3-row table
   and inside the matrix "F1 W2" counts, which are colored by worst-
   status per the existing model). */
.pm.pm-fail { color: var(--sev-high);     font-weight: 600; }
.pm.pm-warn { color: var(--sev-medium);   font-weight: 600; }
.pm.pm-err  { color: var(--sev-critical); font-weight: 600; }
.pm.pm-pass { color: #3fb950;             font-weight: 600; }
/* S2 — KB test/remediation guidance + callouts */
.callout { border-radius: 8px; padding: 10px 14px; margin: 10px 0 16px 0; border: 1px solid var(--border); background: var(--bg-elev-2); font-size: 0.9em; }
.callout-warn { border-color: color-mix(in srgb, var(--sev-high) 45%, transparent); background: color-mix(in srgb, var(--sev-high) 10%, transparent); }
details.kb-guide { margin: 6px 0 2px 0; }
details.kb-guide > summary { cursor: pointer; color: var(--accent, #6af); font-size: 0.86em; user-select: none; }
.kb-body { margin: 6px 0 4px 0; padding: 8px 10px; border-left: 2px solid var(--border); background: var(--bg-elev-2); border-radius: 0 6px 6px 0; }
.kb-why { margin: 0 0 8px 0; font-size: 0.9em; }
.kb-block { margin: 6px 0; }
.kb-h { display: block; font-weight: 600; font-size: 0.8em; text-transform: uppercase; letter-spacing: 0.04em; opacity: 0.8; margin-bottom: 3px; }
.kb-cmd { margin: 3px 0; }
.kb-cmd-label { display: block; font-size: 0.82em; opacity: 0.85; }
.kb-cmd-line { display: flex; align-items: center; gap: 6px; }
.kb-cmd-line code { flex: 1; overflow-x: auto; }
.kb-fix { margin: 3px 0; font-size: 0.9em; }
.kb-fix-text { display: block; opacity: 0.95; }
.kb-refs { font-size: 0.82em; opacity: 0.8; margin-top: 6px; }
.copybtn { cursor: pointer; border: 1px solid var(--border); background: var(--bg-elev-2); color: var(--text); border-radius: 4px; padding: 1px 6px; font-size: 0.9em; line-height: 1.2; }
.copybtn.copied { color: var(--sev-low); border-color: var(--sev-low); }
.copybtn.copyfail { color: var(--sev-high); border-color: var(--sev-high); }
.chip-scope { background: var(--bg-elev-2); color: var(--text-dim); border: 1px solid var(--border); font-size: 0.75em; }
.chip-svc, .chip-host {
  background: var(--bg-elev-2); color: var(--text); border: 1px solid var(--border);
  margin-right: 4px; margin-bottom: 4px; text-decoration: none;
}
  .chip-svc:hover, .chip-host:hover { background: var(--bg-elev); color: var(--text-strong); text-decoration: none; }
  /* wiki quick-win pages */
  .wiki-cta {
    display: inline-block; margin-top: 6px; padding: 6px 12px; border-radius: 6px;
    background: var(--accent, #6ea8fe); color: #0b1020; font-weight: 600;
    text-decoration: none; border: 1px solid var(--border);
  }
  .wiki-cta:hover { filter: brightness(1.08); text-decoration: none; }
  .wiki-page h1 { font-size: 20px; margin: 4px 0 10px; }
  .wiki-page h2 { font-size: 15px; margin: 18px 0 6px; color: var(--text-strong); border-bottom: 1px solid var(--border); padding-bottom: 3px; }
  .wiki-page h3 { font-size: 13.5px; margin: 14px 0 4px; color: var(--text-strong); }
  .wiki-page blockquote { margin: 8px 0; padding: 6px 12px; border-left: 3px solid var(--accent, #6ea8fe); background: var(--bg-elev-2); color: var(--text-muted); }
  .wiki-page ul { margin: 4px 0 10px 18px; }
  .wiki-page li { margin: 2px 0; }
  pre.wiki-code {
    background: var(--bg-elev-2); border: 1px solid var(--border); border-radius: 6px;
    padding: 10px 12px; overflow-x: auto; margin: 6px 0 10px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; line-height: 1.5;
  }
  pre.wiki-code code { background: none; border: none; padding: 0; color: var(--text); white-space: pre; }
  .priority { font-weight: 700; color: var(--text-strong); font-variant-numeric: tabular-nums; }
  .status {
    display: inline-block; padding: 2px 7px; border-radius: 4px;
    font-size: 10.5px; font-weight: 700; letter-spacing: 0.03em;
    background: var(--bg-elev-2); color: var(--text-muted); border: 1px solid var(--border);
  }
  .status-new { color: var(--link-hover); border-color: color-mix(in srgb, var(--link) 45%, transparent); }
  .status-needs-validation { color: var(--sev-medium); border-color: color-mix(in srgb, var(--sev-medium) 45%, transparent); }
  .status-accepted { color: var(--sev-high); border-color: color-mix(in srgb, var(--sev-high) 45%, transparent); }
  .status-suppressed { color: var(--text-muted); opacity: .75; }

  /* coverage matrix */
.coverage-matrix { font-size: 12.5px; }
.coverage-matrix th.sticky-l { position: sticky; left: 0; z-index: 2; background: var(--bg-elev-2); }
/* R5-2 (DASHBOARD-UX-AUDIT-13DEC2026 round-5): on a tall matrix (many
   hosts), the rotated service headers scrolled off the top of the
   viewport once the reader moved past the first 20 rows, leaving them
   staring at an unlabelled grid of coloured cells. Pin the thead row to
   the top of the scroll container so service labels stay readable at any
   scroll offset. The intersection of sticky top + sticky left needs the
   highest z-index so the corner cell stays on top. */
.coverage-matrix thead th { position: sticky; top: 0; z-index: 3; background: var(--bg-elev-2); }
.coverage-matrix thead th.sticky-l { z-index: 4; }
.coverage-matrix th.rotated  { writing-mode: vertical-rl; transform: rotate(180deg); height: 140px; padding: 8px 4px; vertical-align: bottom; }
.coverage-matrix td.cov { text-align: center; padding: 4px 6px; min-width: 32px; }

/* R5-1 (DASHBOARD-UX-AUDIT-13DEC2026 round-5): inline legend above the
   matrix, using the same cov-* classes as the cells so palette changes
   stay DRY. */
.cov-legend {
  display: flex;
  flex-wrap: wrap;
  gap: 10px 14px;
  align-items: center;
  margin-top: 8px;
  font-size: 12.5px;
  color: var(--text-muted);
}
.cov-legend-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
}
.cov-legend-swatch {
  display: inline-block;
  width: 14px;
  height: 14px;
  border-radius: 3px;
  border: 1px solid var(--border);
}
.cov-legend-dot {
  display: inline-block;
  width: 14px;
  height: 14px;
  text-align: center;
  line-height: 14px;
  font-weight: 700;
  color: var(--text);
}
/* R-9 (v0.36.25 G2 round-4): on sparse-fixture renders (e.g. single-host
   coverage) the first-column host cell drifted to the top of the combined
   header+row band and clipped behind the rotated service header above it.
   Force the first-column body cell to bottom-align so the IP label sits
   on the row's own baseline rather than floating into the header strip,
   and clip header overflow to a determined box so rotated text can't
   bleed outside its header cell either. */
.coverage-matrix tbody th,
.coverage-matrix tbody td.sticky-l {
  vertical-align: middle;
  background: var(--bg-elev); white-space: nowrap;
}
.coverage-matrix th.rotated { overflow: hidden; }
/* R-1 (round-2, stop-hook #19): on tablet and narrower the sticky-l
   host column overlapped the first few rotated service headers and
   the 140px rotated-header height dominated the visible viewport.
   Drop sticky positioning and shrink the rotated column headers at
   <= 1024px so the matrix can scroll horizontally without stacking,
   and keep the host column readable in the first scroll position. */
@media (max-width: 1024px) {
  .coverage-matrix th.sticky-l { position: static; }
  .coverage-matrix th.rotated  { height: 100px; padding: 6px 3px; font-size: 11.5px; }
  .coverage-matrix td.cov      { min-width: 28px; padding: 3px 4px; }
}
@media (max-width: 720px) {
  .coverage-matrix th.rotated  { height: 80px; font-size: 11px; }
}
.cov-empty { background: transparent; }
.cov-critical { background: color-mix(in srgb, var(--sev-critical) 30%, transparent); color: var(--sev-critical); }
.cov-high     { background: color-mix(in srgb, var(--sev-high) 30%, transparent);     color: var(--sev-high); }
.cov-medium   { background: color-mix(in srgb, var(--sev-medium) 30%, transparent);   color: var(--sev-medium); }
.cov-low      { background: color-mix(in srgb, var(--sev-low) 30%, transparent);      color: var(--sev-low); }
.cov-info     { background: color-mix(in srgb, var(--sev-info) 20%, transparent);     color: var(--text-muted); }
.cov-n { font-variant-numeric: tabular-nums; font-weight: 600; }

/* event flavours */
.evt-begin td:nth-child(2) { color: var(--text); }
.evt-end   td:nth-child(2) { color: var(--text-muted); }
.evt-warn  { background: color-mix(in srgb, var(--sev-high) 8%, transparent); }

/* expandable rows (per-host port table + evidence) */
.hero-cta { margin-top: 6px; font-size: 13px; }
.hero-cta a { font-weight: 600; }

/* R5-3 (DASHBOARD-UX-AUDIT-13DEC2026 round-5): severity jump-bar
   inline on every severity_<sev>.html page so the operator can pivot
   between severity buckets in one click without bouncing through
   severity.html. */
.sev-jumpbar {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
  margin-top: 10px;
}
.sev-jump-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 8px;
  border: 1px solid var(--border);
  border-radius: 999px;
  font-size: 12.5px;
  color: var(--text);
  text-decoration: none;
  background: var(--bg-elev);
}
.sev-jump-chip:hover { background: var(--bg-elev-2); }
.sev-jump-chip .sev-jump-n {
  font-variant-numeric: tabular-nums;
  color: var(--text-muted);
}
.sev-jump-current {
  background: var(--bg-elev-2);
  border-color: var(--accent, #4a7cff);
  font-weight: 600;
  cursor: default;
}

/* v0.36.16 G2: dispatcher fleet-coverage strip on the hero.  Compact
 * three-chip readout — live-validated / client-blocked / unreachable
 * — plus the cumulative-release stamp.  Reads from
 * aranumtoolkit/network/dispatcher_validation.json at render time. */
.cov-strip {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-top: 8px;
  padding: 8px 10px;
  border: 1px solid var(--border);
  border-radius: var(--radius-md, 8px);
  background: var(--bg-elev);
  font-size: 12.5px;
  line-height: 1.45;
}
.cov-chip {
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
  padding: 2px 10px;
  border-radius: 999px;
  min-height: 24px;
  line-height: 20px;
  background: var(--bg-elev-2, rgba(255,255,255,0.03));
  color: var(--text-strong);
  border: 1px solid var(--border);
}
.cov-chip strong { font-weight: 700; }
.cov-chip .cov-pct { color: var(--text-muted); font-weight: 500; }
.cov-chip--ok    { border-color: rgba(70, 180,  80, 0.55); }
.cov-chip--warn  { border-color: rgba(226, 176,  0, 0.55); }
.cov-chip--muted { border-color: var(--border); color: var(--text-muted); }
.cov-release { color: var(--text-muted); margin-left: auto; font-size: 12px; }
.cov-release strong { color: var(--text-strong); font-weight: 600; }
details > summary {
  cursor: pointer; color: var(--link);
  list-style: none;
  user-select: none;
}
details > summary::-webkit-details-marker { display: none; }
details > summary::before {
  content: "▸"; display: inline-block; margin-right: 6px;
  transition: transform .12s; transform-origin: center;
  color: var(--text-muted); font-size: 10px;
}
details[open] > summary::before { transform: rotate(90deg); }
details > summary:hover { color: var(--link-hover); }
.expand-pane {
  margin-top: 10px; padding: 12px;
  background: var(--bg);
  border: 1px solid var(--border-soft);
  border-radius: var(--radius);
}
.data .data-inner {
  width: 100%; margin: 4px 0;
  border: 1px solid var(--border-soft);
  border-radius: var(--radius);
  background: var(--bg);
  max-width: 100%;
  overflow-x: auto;         /* L-24: narrow-pane friendly */
  display: block;
}
.data .data-inner th {
  background: transparent;
  position: static;
  font-size: 10.5px;
  padding: 6px 8px;
}
.data .data-inner td { padding: 6px 8px; border-bottom-color: var(--border-soft); }

/* H-6: severity-page roll-up expand control */
details.sev-group > summary {
  cursor: pointer;
  list-style: revert;
  padding: 2px 0;
}
details.sev-group[open] > summary { margin-bottom: 6px; }

/* evidence file list */
details.evidence-list { margin-top: 10px; }
details.evidence-list > summary { color: var(--text-muted); font-size: 12px; }
details.evidence-list ul {
  margin: 8px 0 0; padding-left: 18px;
  max-height: 240px; overflow-y: auto;
  font-family: var(--font-mono); font-size: 11.5px;
}
details.evidence-list li { padding: 1px 0; }
details.evidence-preview > summary { display: inline-block; color: var(--text-muted); }
details.evidence-preview pre {
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 280px;
  overflow: auto;
  margin: 8px 0 6px;
  padding: 10px;
  border: 1px solid var(--border-soft);
  border-radius: var(--radius);
  background: var(--code-bg);
  color: var(--text);
  font: 11.5px/1.45 var(--font-mono);
}

/* inventory + port tables tweaks */
#inventory-table td:nth-child(2),
#host-ports-table td:nth-child(1) { font-weight: 600; color: var(--text-strong); }

/* hosts page: expand-all toolbar + inline-detail rows */
.toolbar {
  display: flex; align-items: center; gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 10px;
}
.toolbar-info { color: var(--text-muted); font-size: 12.5px; flex: 1; min-width: 240px; }
.toolbar-actions { display: flex; gap: 6px; }
.btn {
  background: var(--bg-elev-2); border: 1px solid var(--border);
  color: var(--text); padding: 6px 12px; border-radius: 6px;
  font-family: var(--font-sans); font-size: 12px; font-weight: 500;
  cursor: pointer; transition: background .12s, border-color .12s;
}
.btn:hover { background: var(--bg-elev); border-color: var(--text-muted); }
.btn.active { background: var(--link); color: #ffffff; border-color: var(--link); }
.expand-btn {
  background: transparent; border: 1px solid var(--border-soft);
  color: var(--text-muted); width: 22px; height: 22px; line-height: 1;
  border-radius: 4px; cursor: pointer; font-size: 12px;
  margin-right: 8px; transition: transform .12s, color .12s, border-color .12s;
  display: inline-flex; align-items: center; justify-content: center;
}
.expand-btn:hover { color: var(--text); border-color: var(--text-muted); }
.expand-btn.open { transform: rotate(90deg); color: var(--link); border-color: var(--link); }

.hostdetail > td { padding: 0; background: var(--bg); }
.hostdetail-pane { padding: 14px 18px 16px; border-left: 3px solid var(--link); background: var(--bg); }
.hostdetail-head { display: flex; align-items: baseline; gap: 8px; margin-bottom: 10px; }
.hostdetail-head strong { color: var(--text-strong); }
.hostdetail-link { margin-left: auto; font-size: 12px; }
.hosts-with-detail tbody tr.hostrow:hover td { background: var(--bg-elev-2); cursor: default; }
.hosts-with-detail tbody tr.hostdetail:hover td { background: var(--bg); }

/* M-18 — print stylesheet. Chip fills are color-mix() translucent over the
   screen background; on paper the fill vanishes and the near-white text
   washes out. For print: force solid chip backgrounds on a white sheet
   with black text, hide interactive chrome (topnav/expand/copy/export/
   search dropdowns), expand every details block so collapsed KB guidance
   still prints, and switch the page to a white background with black
   text so the dark-theme CSS variables don't bleed through. Scoped
   under @media print so screen appearance is unchanged. */
@media print {
  :root, [data-theme="dark"] {
    --bg: #ffffff;
    --bg-elev: #ffffff;
    --bg-elev-2: #f3f3f3;
    --text: #000000;
    --text-strong: #000000;
    --text-muted: #333333;
    --border: #888888;
    --link: #0033cc;
  }
  body { background: #ffffff; color: #000000; }
  .topnav, .navtools, .expand-btn, .copybtn, #exportbtn,
  .search-dropdown, .export-dropdown, button.sr-only,
  input[type="search"], .scrollbar { display: none !important; }
  /* Make every chip readable on paper with a solid fill + black text. */
  .chip, .chip-critical, .chip-high, .chip-medium, .chip-low,
  .chip-info, .chip-auth, .chip-host {
    background: #e6e6e6 !important;
    color: #000000 !important;
    border: 1px solid #000000 !important;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }
  .chip-critical { background: #ffb3b3 !important; }
  .chip-high    { background: #ffd39a !important; }
  .chip-medium  { background: #fff3b0 !important; }
  .chip-low     { background: #cce5ff !important; }
  /* Expand every <details> so collapsed KB guidance + evidence still
     appears on the printed page. */
  details > * { display: block !important; }
  details[open] > summary { font-weight: 600; }
  details > summary::-webkit-details-marker { display: none; }
  /* Tables span the page and don't get cut mid-row where possible. */
  .data { width: 100%; }
  .data tr, .data tbody, .data thead { page-break-inside: avoid; }
  a { color: #0033cc !important; text-decoration: underline; }
  /* Avoid orphan page breaks right after a heading. */
  h1, h2, h3, h4 { page-break-after: avoid; }
  .skiplink, .helpdlg { display: none !important; }
}

/* v0.36.8 — stop-hook #5 Goal 2 UX reconfiguration:
   skip-link, keyboard-help dialog, focus rings, mobile-tap targets,
   perf badge. Everything is layered on top of the existing dashboard
   — no existing selector is overridden. */

/* Accessible skip-link: hidden off-screen until keyboard-focused. */
.skiplink {
  position: absolute; top: -40px; left: 8px; z-index: 100;
  background: var(--bg-elev-2); color: var(--text-strong);
  padding: 8px 14px; border-radius: var(--radius);
  border: 1px solid var(--link);
  text-decoration: none; font-weight: 600;
  transition: top .15s;
}
.skiplink:focus {
  top: 8px; outline: 2px solid var(--link); outline-offset: 2px;
}

/* Universal visible focus ring for keyboard users. Browsers without
   :focus-visible fall back to the regular :focus rule, which already
   has one on .search; this just raises the floor everywhere else. */
*:focus-visible {
  outline: 2px solid var(--link);
  outline-offset: 2px;
  border-radius: 4px;
}
.nav-link:focus-visible,
.iconbtn:focus-visible,
.tile:focus-visible,
.bigtile:focus-visible { outline-offset: 3px; }

/* Keyboard-shortcut dialog (native <dialog>). Backdrop uses the
   ::backdrop pseudo so the page behind dims without a bespoke
   overlay element. */
.helpdlg {
  padding: 0; border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  background: var(--bg-elev);
  color: var(--text);
  max-width: 720px; width: calc(100% - 32px);
  box-shadow: var(--shadow);
}
.helpdlg::backdrop {
  background: rgba(0,0,0,0.55);
  backdrop-filter: blur(2px);
}
[data-theme="light"] .helpdlg::backdrop { background: rgba(0,0,0,0.35); }
.helpdlg-inner { padding: 20px 24px 24px; }
.helpdlg-head {
  display: flex; align-items: center; justify-content: space-between;
  border-bottom: 1px solid var(--border-soft);
  margin: 0 0 14px; padding-bottom: 10px;
}
.helpdlg-title { margin: 0; font-size: 16px; font-weight: 600; color: var(--text-strong); }
.helpdlg-grid {
  display: grid; gap: 20px;
  grid-template-columns: repeat(3, minmax(0, 1fr));
}
@media (max-width: 760px) {
  .helpdlg-grid { grid-template-columns: 1fr; }
}
.helpdlg-sec-h {
  font-size: 11px; font-weight: 700; letter-spacing: 0.08em;
  color: var(--text-muted); text-transform: uppercase;
  margin-bottom: 6px;
}
.helpdlg dl {
  display: grid; grid-template-columns: auto 1fr; gap: 6px 12px;
  margin: 0;
}
.helpdlg dt { white-space: nowrap; }
.helpdlg dd { margin: 0; color: var(--text-muted); font-size: 13px; }
.helpdlg-foot { margin: 16px 0 0; font-size: 11.5px; }
kbd {
  display: inline-block; min-width: 1.6em; text-align: center;
  padding: 1px 6px;
  background: var(--bg-elev-2); border: 1px solid var(--border);
  border-bottom-width: 2px; border-radius: 4px;
  font-family: var(--font-mono); font-size: 11.5px;
  color: var(--text);
  line-height: 1.3;
}

/* Mobile tap targets: the nav icons are 32px on desktop, which is below
   the WCAG 2.5.5 Level AAA 44px minimum. Enlarge below the tablet
   breakpoint so one-thumb operation on a phone doesn't miss. */
@media (max-width: 760px) {
  .iconbtn { min-width: 44px; height: 44px; font-size: 16px; padding: 0 12px; }
  .nav-link { padding: 10px 14px; }
  .data th, .data td { padding: 10px 10px; }
  .tile { padding: 18px 16px; }
  .bigtile { padding: 20px 18px; }
}

/* Perf badge in the footer — JS populates with the dashboard's own
   nav-to-domInteractive timing. Zero cost if the Performance API is
   unavailable (badge stays "n/a"). */
#perfbadge { font-family: var(--font-mono); font-size: 11px; }
#perfbadge[data-slow="1"] { color: var(--sev-high); }

/* "g-chord" hint toast — brief overlay telling the operator what their
   first chord key did (e.g. "g — waiting for second key"). Vanishes on
   second key or 1.5s timeout. */
.chord-hint {
  position: fixed; bottom: 24px; right: 24px; z-index: 50;
  background: var(--bg-elev-2); color: var(--text);
  border: 1px solid var(--border); border-radius: var(--radius);
  padding: 8px 14px; font-size: 12.5px;
  box-shadow: var(--shadow);
  opacity: 0; transform: translateY(4px);
  transition: opacity .12s, transform .12s;
  pointer-events: none;
}
.chord-hint.show { opacity: 1; transform: translateY(0); }
.chord-hint kbd { background: var(--bg); }
"""

JS_TEMPLATE = r"""
// aranum dashboard — vanilla JS. No deps. ~150 lines.
(function () {
  "use strict";

  // ---- theme toggle (persists in localStorage) ----
  const THEME_KEY = "aranum-theme";
  const root = document.documentElement;
  const saved = localStorage.getItem(THEME_KEY);
  if (saved === "light") root.setAttribute("data-theme", "light");
  const themeBtn = document.getElementById("themetoggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const cur = root.getAttribute("data-theme");
      const next = cur === "light" ? "dark" : "light";
      root.setAttribute("data-theme", next);
      localStorage.setItem(THEME_KEY, next);
    });
  }

  // ---- global search: filters any .filterable table by row text ----
  const search = document.getElementById("globalsearch");
  const matchEl = document.getElementById("searchmatches");
  if (search) {
    // H-2: cross-page search dropdown. Rendered lazily under the search box
    // once typing starts; bounded to MAX_RESULTS so a short word on a big
    // report doesn't drop 500 rows into the DOM.
    const MAX_RESULTS = 15;
    let dataCache = null;
    const loadData = () =>
      dataCache ? Promise.resolve(dataCache)
                : fetch("data.json").then(r => r.json()).then(d => { dataCache = d; return d; }).catch(() => null);

    let dropdown = null;
    const ensureDropdown = () => {
      if (dropdown) return dropdown;
      dropdown = document.createElement("div");
      dropdown.id = "search-dropdown";
      dropdown.className = "search-dropdown";
      dropdown.hidden = true;
      // Live region so screen readers announce result-count changes; the
      // body of the dropdown is a plain list that `focus → tab` reaches.
      dropdown.setAttribute("role", "listbox");
      dropdown.setAttribute("aria-label", "Cross-page search results");
      document.body.appendChild(dropdown);
      return dropdown;
    };
    const hideDropdown = () => {
      if (dropdown) { dropdown.hidden = true; dropdown.innerHTML = ""; }
    };
    const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c =>
      ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    const positionDropdown = () => {
      if (!dropdown) return;
      const r = search.getBoundingClientRect();
      dropdown.style.left = (r.left + window.scrollX) + "px";
      dropdown.style.top = (r.bottom + window.scrollY + 4) + "px";
      dropdown.style.width = Math.max(r.width, 420) + "px";
    };
    const renderDropdown = async q => {
      const body = q.toLowerCase();
      const d = await loadData();
      if (!d) { hideDropdown(); return; }
      const sections = [];
      // Hosts (ip substring).
      const hosts = (d.hosts || []).filter(h => (h.ip || "").toLowerCase().includes(body)).slice(0, 4);
      // Services (name substring).
      const svcs = (d.services || []).filter(s => (s.name || "").toLowerCase().includes(body)).slice(0, 4);
      // Findings (title || line || host || svc).
      const matches = (d.findings || []).filter(f => {
        return (f.title || "").toLowerCase().includes(body)
            || (f.line || "").toLowerCase().includes(body)
            || (f.host || "").toLowerCase().includes(body)
            || (f.svc  || "").toLowerCase().includes(body);
      }).slice(0, MAX_RESULTS);
      if (hosts.length === 0 && svcs.length === 0 && matches.length === 0) {
        ensureDropdown().innerHTML = '<div class="sr-empty">no cross-page matches for <code>' + esc(q) + '</code></div>';
        positionDropdown(); dropdown.hidden = false; return;
      }
      if (hosts.length) {
        const rows = hosts.map(h =>
          '<a class="sr-row" href="' + esc(h.page) + '" role="option">'
          + '<span class="sr-kind">host</span>'
          + '<code class="mono">' + esc(h.ip) + '</code>'
          + '<span class="sr-meta muted">' + h.findings + ' findings · ' + esc(h.max_severity || "") + '</span>'
          + '</a>').join("");
        sections.push('<div class="sr-sec"><div class="sr-h">Hosts</div>' + rows + '</div>');
      }
      if (svcs.length) {
        const rows = svcs.map(s =>
          '<a class="sr-row" href="' + esc(s.page) + '" role="option">'
          + '<span class="sr-kind">svc</span>'
          + '<code class="mono">' + esc(s.name) + '</code>'
          + '<span class="sr-meta muted">' + s.findings + ' findings · ' + esc(s.max_severity || "") + '</span>'
          + '</a>').join("");
        sections.push('<div class="sr-sec"><div class="sr-h">Services</div>' + rows + '</div>');
      }
      if (matches.length) {
        const rows = matches.map(f =>
          '<a class="sr-row" href="' + esc(f.page) + '" role="option">'
          + '<span class="chip chip-' + esc((f.sev || "info").toLowerCase()) + '" data-severity="' + esc((f.sev || "info").toLowerCase()) + '">' + esc((f.sev || "info").toUpperCase()) + '</span>'
          + '<code class="mono">' + esc(f.host || "") + (f.svc ? ' · ' + esc(f.svc) : "") + '</code>'
          + '<span class="sr-title">' + esc(f.title || f.line || "") + '</span>'
          + '</a>').join("");
        const totalFinds = (d.findings || []).filter(f =>
          (f.title || "").toLowerCase().includes(body) || (f.line || "").toLowerCase().includes(body)
          || (f.host || "").toLowerCase().includes(body) || (f.svc || "").toLowerCase().includes(body)).length;
        const extra = totalFinds > matches.length ? ' <span class="muted">(+' + (totalFinds - matches.length) + ' more)</span>' : '';
        sections.push('<div class="sr-sec"><div class="sr-h">Findings' + extra + '</div>' + rows + '</div>');
      }
      ensureDropdown().innerHTML = sections.join("");
      positionDropdown(); dropdown.hidden = false;
    };

    const applyFilter = () => {
      const q = search.value.trim().toLowerCase();
      let total = 0, matched = 0;
      // L-22: posture-group header rows ride along with their data rows.
      // Hide a group only when every data row following it (until the next
      // group) is hidden; show it otherwise. Walk the posture tables first
      // in a separate pass so the normal filter loop can skip them.
      document.querySelectorAll("table.filterable").forEach(tbl => {
        const groups = tbl.querySelectorAll("tbody tr.posture-group");
        if (!groups.length) return;
        groups.forEach(g => { g.style.display = ""; }); // reset
      });
      document.querySelectorAll("table.filterable tbody tr").forEach(tr => {
        // Skip nested data-inner rows — they live inside expanded details
        // and are filtered transitively by their parent row visibility.
        if (tr.closest("table.data-inner")) return;
        // posture-group rows are counted + filtered in the group-aware
        // post-pass below, not here.
        if (tr.classList.contains("posture-group")) return;
        total += 1;
        if (!q) { tr.style.display = ""; matched += 1; return; }
        const text = tr.textContent.toLowerCase();
        if (text.indexOf(q) !== -1) { tr.style.display = ""; matched += 1; }
        else { tr.style.display = "none"; }
      });
      // L-22 post-pass: hide a posture-group header when every row after
      // it (until the next group) is hidden; otherwise keep it visible so
      // matched rows carry their label.
      document.querySelectorAll("table.filterable tbody tr.posture-group").forEach(g => {
        let any = false;
        let n = g.nextElementSibling;
        while (n && !n.classList.contains("posture-group")) {
          if (n.style.display !== "none") { any = true; break; }
          n = n.nextElementSibling;
        }
        g.style.display = any ? "" : "none";
      });
      if (matchEl) {
        if (!q) matchEl.textContent = "";
        else if (total === 0) matchEl.textContent = "";
        else matchEl.textContent = `${matched} / ${total}`;
      }
      // H-2: cross-page dropdown — only fire on >= 3 chars to keep single-key
      // typing fast and to skip the `>host` / `>svc` quick-jump prefix.
      if (q.length >= 3 && !q.startsWith(">")) { renderDropdown(q); }
      else { hideDropdown(); }
    };
    search.addEventListener("input", applyFilter);
    search.addEventListener("focus", () => {
      const q = search.value.trim();
      if (q.length >= 3 && !q.startsWith(">")) renderDropdown(q.toLowerCase());
    });
    // Blur hides the dropdown AFTER any click on it resolves (mousedown on a
    // result would otherwise trigger blur first and cancel the navigation).
    search.addEventListener("blur", () => { setTimeout(hideDropdown, 120); });
    window.addEventListener("resize", positionDropdown);
    window.addEventListener("scroll", positionDropdown, true);
    document.addEventListener("keydown", e => {
      if (e.key === "Escape" && dropdown && !dropdown.hidden) {
        hideDropdown();
        search.blur();
      }
    });

    // Quick-jump: pressing Enter when search starts with `>` jumps to a page.
    // > host 10.0.0.5  → host_10-0-0-5.html (best match from data.json)
    // > svc smb        → service_smb.html
    search.addEventListener("keydown", async e => {
      if (e.key !== "Enter") return;
      const q = search.value.trim();
      if (!q.startsWith(">")) return;
      const body = q.slice(1).trim().toLowerCase();
      const d = await loadData();
      if (!d) return;
      let candidates;
      if (body.startsWith("host ") || body.startsWith("h ")) {
        const term = body.split(/\s+/, 2)[1] || "";
        candidates = d.hosts.filter(h => h.ip.toLowerCase().includes(term));
        if (candidates[0]) window.location = candidates[0].page;
      } else if (body.startsWith("svc ") || body.startsWith("s ") || body.startsWith("service ")) {
        const term = body.split(/\s+/, 2)[1] || "";
        candidates = d.services.filter(s => s.name.toLowerCase().includes(term));
        if (candidates[0]) window.location = candidates[0].page;
      }
    });
  }

  // ---- H-3 Export menu ----
  // Dropdown under the Export button offering sibling-file downloads
  // (findings.json / findings.sarif / posture.json / data.json) and two
  // client-side CSV emitters (all findings + inbox = critical + high).
  // File-link rows for sibling files that return !ok from a HEAD probe
  // are hidden on first open, so a run that didn't write a SARIF doesn't
  // offer a broken download link.
  const exportBtn = document.getElementById("exportbtn");
  if (exportBtn) {
    let expDropdown = null;
    let expProbed = false;
    const ESC_CSV = v => {
      const s = v == null ? "" : String(v);
      return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
    };
    const buildCsvAllFindings = d => {
      const rows = [["sev", "host", "service", "page", "title", "line"]];
      (d.findings || []).forEach(f => rows.push([
        f.sev || "", f.host || "", f.svc || "", f.page || "",
        f.title || "", f.line || ""
      ]));
      return rows.map(r => r.map(ESC_CSV).join(",")).join("\n") + "\n";
    };
    const buildCsvInbox = d => {
      const rows = [["sev", "host", "service", "page", "title", "line"]];
      (d.findings || [])
        .filter(f => f.sev === "critical" || f.sev === "high")
        .forEach(f => rows.push([
          f.sev || "", f.host || "", f.svc || "", f.page || "",
          f.title || "", f.line || ""
        ]));
      return rows.map(r => r.map(ESC_CSV).join(",")).join("\n") + "\n";
    };
    const downloadBlob = (text, mime, filename) => {
      const blob = new Blob([text], {type: mime});
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = filename;
      document.body.appendChild(a); a.click();
      setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 100);
    };
    const ensureExpDropdown = () => {
      if (expDropdown) return expDropdown;
      expDropdown = document.createElement("div");
      expDropdown.id = "export-dropdown";
      expDropdown.className = "export-dropdown";
      expDropdown.hidden = true;
      expDropdown.setAttribute("role", "menu");
      expDropdown.setAttribute("aria-label", "Export findings");
      expDropdown.innerHTML = [
        '<div class="exp-sec">',
        '  <div class="exp-h">Structured</div>',
        '  <a class="exp-row" data-export="file" data-href="findings.json" role="menuitem" href="findings.json" download>',
        '    <span class="exp-kind">JSON</span><span class="exp-title">findings.json</span><span class="exp-meta">schema v2</span>',
        '  </a>',
        '  <a class="exp-row" data-export="file" data-href="findings.sarif" role="menuitem" href="findings.sarif" download>',
        '    <span class="exp-kind">SARIF</span><span class="exp-title">findings.sarif</span><span class="exp-meta">2.1.0</span>',
        '  </a>',
        '  <a class="exp-row" data-export="file" data-href="posture.json" role="menuitem" href="posture.json" download>',
        '    <span class="exp-kind">JSON</span><span class="exp-title">posture.json</span><span class="exp-meta">checks</span>',
        '  </a>',
        '  <a class="exp-row" data-export="file" data-href="data.json" role="menuitem" href="data.json" download>',
        '    <span class="exp-kind">JSON</span><span class="exp-title">data.json</span><span class="exp-meta">dashboard</span>',
        '  </a>',
        '</div>',
        '<div class="exp-sec">',
        '  <div class="exp-h">Spreadsheet</div>',
        '  <button class="exp-row" type="button" data-export="csv-all" role="menuitem">',
        '    <span class="exp-kind">CSV</span><span class="exp-title">All findings</span><span class="exp-meta" id="exp-csv-all-count">·</span>',
        '  </button>',
        '  <button class="exp-row" type="button" data-export="csv-inbox" role="menuitem">',
        '    <span class="exp-kind">CSV</span><span class="exp-title">Inbox (crit + high)</span><span class="exp-meta" id="exp-csv-inbox-count">·</span>',
        '  </button>',
        '</div>'
      ].join("");
      document.body.appendChild(expDropdown);
      expDropdown.addEventListener("click", async ev => {
        const row = ev.target.closest(".exp-row");
        if (!row) return;
        const kind = row.dataset.export;
        if (kind === "csv-all" || kind === "csv-inbox") {
          ev.preventDefault();
          try {
            const r = await fetch("data.json");
            const d = await r.json();
            if (kind === "csv-all") {
              downloadBlob(buildCsvAllFindings(d), "text/csv", "aranum-findings.csv");
            } else {
              downloadBlob(buildCsvInbox(d), "text/csv", "aranum-inbox.csv");
            }
            hideExpDropdown();
          } catch (e) { /* data.json unreachable — leave dropdown open */ }
        }
      });
      return expDropdown;
    };
    const positionExpDropdown = () => {
      if (!expDropdown) return;
      const r = exportBtn.getBoundingClientRect();
      // Right-align under the button so the dropdown doesn't spill off the viewport
      const width = Math.min(360, Math.max(260, r.width + 180));
      expDropdown.style.left = (Math.max(8, r.right - width) + window.scrollX) + "px";
      expDropdown.style.top = (r.bottom + window.scrollY + 4) + "px";
      expDropdown.style.width = width + "px";
    };
    const hideExpDropdown = () => {
      if (expDropdown) { expDropdown.hidden = true; }
      exportBtn.setAttribute("aria-expanded", "false");
    };
    const probeSiblings = async () => {
      if (expProbed) return;
      expProbed = true;
      const rows = expDropdown.querySelectorAll('.exp-row[data-export="file"]');
      // Also prefill the two CSV row counts from data.json.
      try {
        const r = await fetch("data.json");
        if (r.ok) {
          const d = await r.json();
          const total = (d.findings || []).length;
          const inbox = (d.findings || []).filter(f => f.sev === "critical" || f.sev === "high").length;
          const a = document.getElementById("exp-csv-all-count");
          const b = document.getElementById("exp-csv-inbox-count");
          if (a) a.textContent = total + " rows";
          if (b) b.textContent = inbox + " rows";
        }
      } catch (e) { /* ignore — csv rows still work, count just stays as '·' */ }
      await Promise.all(Array.from(rows).map(async row => {
        const href = row.dataset.href;
        try {
          const r = await fetch(href, {method: "HEAD"});
          if (!r.ok) row.hidden = true;
        } catch (e) { row.hidden = true; }
      }));
      // Hide empty sections.
      expDropdown.querySelectorAll(".exp-sec").forEach(sec => {
        const vis = sec.querySelectorAll(".exp-row:not([hidden])").length;
        sec.hidden = vis === 0;
      });
    };
    exportBtn.addEventListener("click", async ev => {
      ev.preventDefault();
      const dd = ensureExpDropdown();
      if (dd.hidden) {
        positionExpDropdown();
        dd.hidden = false;
        exportBtn.setAttribute("aria-expanded", "true");
        probeSiblings();
      } else {
        hideExpDropdown();
      }
    });
    document.addEventListener("click", ev => {
      if (!expDropdown || expDropdown.hidden) return;
      if (ev.target === exportBtn) return;
      if (expDropdown.contains(ev.target)) return;
      hideExpDropdown();
    });
    document.addEventListener("keydown", ev => {
      if (ev.key === "Escape") hideExpDropdown();
    });
    window.addEventListener("resize", () => expDropdown && !expDropdown.hidden && positionExpDropdown());
    window.addEventListener("scroll", () => expDropdown && !expDropdown.hidden && positionExpDropdown(), {passive: true});
  }

  // ---- sortable tables ----
  // For tables with paired hostrow/hostdetail rows (hosts page), sort pairs
  // so detail rows stay attached to their parent after sorting.
  const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4, none: 5 };
  document.querySelectorAll("table.sortable").forEach(table => {
    const ths = table.querySelectorAll("thead th[data-sort]");
    ths.forEach(th => {
      // Use the header's ACTUAL column position (its index among ALL header
      // cells), not its index among the data-sort headers: a non-sortable <th>
      // sitting before a sortable one would otherwise shift every body-cell
      // lookup, so the header reordered a DIFFERENT column than its label while
      // still toggling asc/desc (a silent wrong-result). (dashboard DEFECT 1.)
      const colIdx = Array.prototype.indexOf.call(th.parentNode.children, th);
      th.addEventListener("click", () => {
        const mode = th.getAttribute("data-sort");
        const asc = !th.classList.contains("asc");
        ths.forEach(o => o.classList.remove("asc", "desc"));
        th.classList.add(asc ? "asc" : "desc");
        const tbody = table.querySelector("tbody");
        // Build sort units: if a row has class "hostrow", pair it with its
        // immediately-following "hostdetail" sibling.
        // Direct child rows ONLY — NOT tbody.querySelectorAll("tr"), which also
        // descends into each host's nested port table (rendered inside the
        // hostdetail row) and would reparent those nested rows as stray top-level
        // host rows, corrupting the table. (dashboard DEFECT 3.)
        const allRows = Array.from(tbody.children).filter(r => r.tagName === "TR");
        const units = [];
        for (let i = 0; i < allRows.length; i++) {
          const r = allRows[i];
          if (r.classList.contains("hostdetail")) continue; // attached to prior
          const detail = (allRows[i + 1] && allRows[i + 1].classList.contains("hostdetail"))
              ? allRows[i + 1] : null;
          units.push({ head: r, detail });
        }
        const cmp = (a, b) => {
          let va = a.head.children[colIdx]?.textContent.trim() || "";
          let vb = b.head.children[colIdx]?.textContent.trim() || "";
          if (mode === "num") {
            return (parseFloat(va) || 0) - (parseFloat(vb) || 0);
          }
          if (mode === "severity") {
            return (SEVERITY_RANK[va.toLowerCase()] ?? 99) - (SEVERITY_RANK[vb.toLowerCase()] ?? 99);
          }
          return va.localeCompare(vb, undefined, { numeric: true });
        };
        units.sort(cmp);
        if (!asc) units.reverse();
        units.forEach(u => { tbody.appendChild(u.head); if (u.detail) tbody.appendChild(u.detail); });
      });
    });
  });

  // ---- hosts page: expand-all / collapse-all toolbar ----
  const toggleDetail = (btn, force) => {
    const id = btn.getAttribute("data-toggle");
    const detail = document.getElementById(id);
    if (!detail) return;
    const willOpen = (force === undefined) ? detail.hasAttribute("hidden") : force;
    if (willOpen) {
      detail.removeAttribute("hidden");
      btn.classList.add("open");
    } else {
      detail.setAttribute("hidden", "");
      btn.classList.remove("open");
    }
  };
  document.querySelectorAll(".expand-btn[data-toggle]").forEach(btn => {
    btn.addEventListener("click", () => toggleDetail(btn));
  });
  const expandAll = document.getElementById("expand-all-hosts");
  const collapseAll = document.getElementById("collapse-all-hosts");
  if (expandAll) {
    expandAll.addEventListener("click", () => {
      document.querySelectorAll(".expand-btn[data-toggle]").forEach(b => toggleDetail(b, true));
      expandAll.classList.add("active");
      collapseAll && collapseAll.classList.remove("active");
    });
  }
  if (collapseAll) {
    collapseAll.addEventListener("click", () => {
      document.querySelectorAll(".expand-btn[data-toggle]").forEach(b => toggleDetail(b, false));
      collapseAll.classList.add("active");
      expandAll && expandAll.classList.remove("active");
    });
  }

  // ---- filter awareness: when a hostrow is hidden by search, also hide its detail row ----
  if (search) {
    search.addEventListener("input", () => {
      document.querySelectorAll(".hostrow").forEach(tr => {
        const id = tr.getAttribute("data-detail-id");
        if (!id) return;
        const detail = document.getElementById(id);
        if (!detail) return;
        // Mirror visibility — but don't override expanded state when row visible
        if (tr.style.display === "none") {
          detail.style.display = "none";
        } else {
          detail.style.display = "";
        }
      });
    });
  }

  // ---- highlight active row on hover for tables ---- (CSS already does this)

  // ---- keyboard nav ---------------------------------------------------
  // v0.36.8 (Goal 2 UX reconfiguration): expanded from "/ to focus search"
  // to a vim-style chord map + help dialog + single-key toggles. Everything
  // below is additive to the original two behaviors.
  //
  //   /          focus search
  //   Esc        clear search / close dialog
  //   ?          show keyboard-shortcut help
  //   t          toggle light/dark theme
  //   e          open Export menu
  //   g i|h|s|v|k|d   go to Inbox / Hosts / Services / Severity / Wiki / Dashboard
  //
  // A chord starts on bare `g`, with a 1500 ms window for the follow-up
  // key; any other key cancels the chord. Chords are inert whenever the
  // focus is inside an input/textarea/contenteditable or the help dialog
  // is open, so typing a real `g` in the search box doesn't hijack it.
  const NAV_MAP = {
    i: "inbox.html",
    h: "hosts.html",
    s: "services.html",
    v: "severity.html",
    k: "wiki.html",
    d: "index.html",
    a: "ad.html",
    c: "categories.html",
    t: "timeline.html",
    g: "guidance.html",
    p: "posture.html",
    y: "inventory.html",    // "y" for inventorY — "i" already means Inbox
    o: "coverage.html",     // c is taken by Categories
    x: "attack.html"        // "x" ≈ att&ck
  };
  const isTyping = () => {
    const a = document.activeElement;
    if (!a) return false;
    const tag = a.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
    return a.isContentEditable === true;
  };
  const dlg = document.getElementById("helpdlg");
  const helpBtn = document.getElementById("helpbtn");
  const helpClose = document.getElementById("helpclose");
  const openHelp = () => {
    if (!dlg) return;
    if (typeof dlg.showModal === "function") { dlg.showModal(); }
    else { dlg.setAttribute("open", ""); }  // fallback for no-<dialog> support
  };
  const closeHelp = () => {
    if (!dlg) return;
    if (dlg.open && typeof dlg.close === "function") dlg.close();
    else dlg.removeAttribute("open");
  };
  if (helpBtn) helpBtn.addEventListener("click", openHelp);
  if (helpClose) helpClose.addEventListener("click", closeHelp);
  if (dlg) {
    // Click on backdrop (outside the inner card) closes.
    dlg.addEventListener("click", ev => {
      const inner = dlg.querySelector(".helpdlg-inner");
      if (inner && !inner.contains(ev.target)) closeHelp();
    });
  }

  // chord-hint toast
  let chordHintEl = null;
  const showChordHint = text => {
    if (!chordHintEl) {
      chordHintEl = document.createElement("div");
      chordHintEl.className = "chord-hint";
      chordHintEl.setAttribute("role", "status");
      chordHintEl.setAttribute("aria-live", "polite");
      document.body.appendChild(chordHintEl);
    }
    chordHintEl.innerHTML = text;
    requestAnimationFrame(() => chordHintEl.classList.add("show"));
  };
  const hideChordHint = () => {
    if (chordHintEl) chordHintEl.classList.remove("show");
  };

  let chordArmed = false;
  let chordTimer = null;
  const disarmChord = () => {
    chordArmed = false;
    if (chordTimer) { clearTimeout(chordTimer); chordTimer = null; }
    hideChordHint();
  };

  document.addEventListener("keydown", e => {
    // Preserve the original two behaviors (/, Esc on search) exactly.
    if (e.key === "/" && document.activeElement !== search) {
      if (search) { e.preventDefault(); search.focus(); search.select(); }
      disarmChord(); return;
    }
    if (e.key === "Escape" && document.activeElement === search) {
      search.value = ""; search.dispatchEvent(new Event("input")); search.blur();
      disarmChord(); return;
    }
    if (e.key === "Escape") {
      // Chord cancel + help-dialog close.
      if (dlg && dlg.open) { closeHelp(); return; }
      disarmChord();
      return;
    }

    if (isTyping()) return;
    if (dlg && dlg.open) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;

    // Single-key toggles.
    if (!chordArmed) {
      if (e.key === "?") { e.preventDefault(); openHelp(); return; }
      if (e.key === "t" && themeBtn) { e.preventDefault(); themeBtn.click(); return; }
      if (e.key === "e" && exportBtn) { e.preventDefault(); exportBtn.click(); return; }
      if (e.key === "g") {
        e.preventDefault();
        chordArmed = true;
        showChordHint('<kbd>g</kbd> &middot; waiting for second key (<kbd>i</kbd> inbox, <kbd>h</kbd> hosts, <kbd>s</kbd> services, <kbd>v</kbd> severity, <kbd>k</kbd> wiki)');
        chordTimer = setTimeout(disarmChord, 1500);
        return;
      }
      return;
    }

    // Chord continuation — a g-prefixed key.
    const dest = NAV_MAP[e.key.toLowerCase()];
    disarmChord();
    if (dest) {
      e.preventDefault();
      window.location = dest;
    }
  });

  // ---- perf badge: dashboard page-render timing in the footer ---------
  // Reads from PerformanceNavigationTiming when available, falls back to
  // document.readyState polling for older browsers. Marks the badge red
  // (via [data-slow="1"]) if domInteractive > 500ms so a slow run on an
  // older laptop is visible without opening DevTools.
  const perfBadge = document.getElementById("perfbadge");
  if (perfBadge) {
    const render = () => {
      try {
        let ms = null;
        if (performance.getEntriesByType) {
          const [e0] = performance.getEntriesByType("navigation");
          if (e0 && typeof e0.domInteractive === "number") {
            ms = Math.round(e0.domInteractive - e0.startTime);
          }
        }
        if (ms == null && performance.timing) {
          const t = performance.timing;
          if (t.navigationStart && t.domInteractive) {
            ms = t.domInteractive - t.navigationStart;
          }
        }
        if (ms == null) { perfBadge.textContent = "n/a"; return; }
        perfBadge.textContent = ms + " ms";
        if (ms > 500) perfBadge.setAttribute("data-slow", "1");
      } catch (err) {
        perfBadge.textContent = "n/a";
      }
    };
    if (document.readyState === "complete") render();
    else window.addEventListener("load", () => setTimeout(render, 0));
  }

  // ---- copy-to-clipboard for KB test/fix commands (delegated) ----
  document.addEventListener("click", async e => {
    const btn = e.target.closest("[data-copy]");
    if (!btn) return;
    const text = btn.getAttribute("data-copy") || "";
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
        document.body.appendChild(ta); ta.select();
        document.execCommand("copy"); document.body.removeChild(ta);
      }
      const old = btn.textContent;
      btn.textContent = "✓"; btn.classList.add("copied");
      setTimeout(() => { btn.textContent = old; btn.classList.remove("copied"); }, 1200);
    } catch (err) {
      // Clipboard blocked (e.g. a non-secure http:// context where neither the
      // async Clipboard API nor execCommand is permitted). Never leave the
      // button a silent no-op: flash a visible failure state + a hint so the
      // operator knows to select the command manually. (dashboard polish.)
      const old = btn.textContent;
      const prevTitle = btn.getAttribute("title") || "";
      btn.textContent = "⚠"; btn.classList.add("copyfail");
      btn.setAttribute("title", "copy blocked — select the command and copy manually");
      setTimeout(() => {
        btn.textContent = old; btn.classList.remove("copyfail");
        if (prevTitle) { btn.setAttribute("title", prevTitle); } else { btn.removeAttribute("title"); }
      }, 1600);
    }
  });

  // ---- M-13: lazy-load KB-guide bodies from window.ARANUM_KB (assets/kb.js) ----
  // Per-finding markup is just <details data-kb-id="X"><summary/><div.kb-body/></details>;
  // body is populated on first `open` of the <details>, so pages with repeated KB
  // classes ship a per-row stub (~80 chars) instead of the full body (~1-2 KB).
  document.querySelectorAll("details.kb-guide[data-kb-id]").forEach(d => {
    d.addEventListener("toggle", () => {
      if (!d.open) return;
      const body = d.querySelector(".kb-body");
      if (!body || body.dataset.loaded === "1") return;
      const id = d.getAttribute("data-kb-id") || "";
      const kb = (window.ARANUM_KB || {})[id];
      if (kb && typeof kb.body === "string") {
        body.innerHTML = kb.body;
      } else {
        // Catalog missing the id (page generated after KB JSON changed) — never
        // leave the panel as "Loading…"; say what happened, loudly enough to
        // read, so the operator knows to regenerate.
        body.innerHTML = '<p class="kb-why">Guidance unavailable (kb-id <code>' +
          id.replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c])) +
          '</code> not in kb.js — regenerate the dashboard).</p>';
      }
      body.dataset.loaded = "1";
    });
  });
})();
"""


# --------------------------------------------------------------- main
def render_wiki_page(page: dict) -> str:
    """Render one quick-win wiki page (already HTML from wiki.md_to_html)."""
    ports = f' <span class="muted">· {e(page["ports"])}</span>' if page.get("ports") else ""
    body = f"""
<section class="card wiki-page">
  <p class="muted small">Authorized testing only — quick-win reference, not a substitute for judgement.</p>
  {page["html"]}
</section>
"""
    return render_page(
        f'Wiki · {page["title"]}{ports}', body, "Wiki",
        breadcrumbs=[("Wiki", "wiki.html"), (page["title"], "")],
    )


def render_wiki_index() -> str:
    """Index of all quick-win wiki pages."""
    cards = []
    for key in sorted(_WIKI_PAGES):
        p = _WIKI_PAGES[key]
        ports = f'<span class="muted small"> · {e(p["ports"])}</span>' if p.get("ports") else ""
        cards.append(
            f'<a class="chip chip-svc" href="{e(wiki.page_filename(key))}">'
            f'📖 {e(p["title"])}{ports}</a>')
    grid = " ".join(cards) if cards else '<span class="muted">no wiki pages found in wiki/</span>'
    body = f"""
<section class="hero">
  <p class="hero-sub">Quick-win playbooks — when a service is found, jump straight to the
  concise commands for exploiting it. Service detail pages deep-link here.</p>
</section>
<section class="card">
  <h2 class="card-title">Service &amp; privesc playbooks ({len(_WIKI_PAGES)})</h2>
  <p>{grid}</p>
</section>
"""
    return render_page("Wiki", body, "Wiki")


# ------------------------------------------------------ KB guidance (S2/D2.2)
_FINDING_KB = rpt._load_finding_kb()


def _kb_class(f: dict) -> "dict | None":
    """The KB class for a finding, or None when it was not graded by a rule
    that has its own KB class (service-default or custom rules)."""
    if f.get("kb_match") == "rule" and f.get("kb_id"):
        cls = _FINDING_KB.get("classes", {}).get(f["kb_id"])
        if isinstance(cls, dict):
            return cls
    return None


def _short_ref(url: str) -> str:
    try:
        host = re.sub(r"^https?://(www\.)?", "", url).split("/", 1)[0]
        return host or url
    except Exception:
        return url


def _kb_cmd_row(label: str, cmd: str) -> str:
    """A labelled, copyable command line. The copy button reuses the delegated
    [data-copy] handler in dashboard.js."""
    return (f'<div class="kb-cmd"><span class="kb-cmd-label">{e(label)}</span>'
            f'<div class="kb-cmd-line"><code class="mono">{e(cmd)}</code>'
            f'<button class="copybtn" type="button" data-copy="{e(cmd)}" '
            f'title="Copy">⧉</button></div></div>')


def _kb_body_html(cls: dict) -> str:
    """Render the inner KB-guide body (tests + fixes + refs) for one KB class.

    Shared between `kb_guidance_html` (inline fallback) and the per-id dict
    emitted to `assets/kb.js` (M-13 — lazy-load path that lets per-row
    markup drop from 800-1500 chars to ~80 chars + a data-kb-id attribute).
    """
    parts: list[str] = []
    if cls.get("why"):
        parts.append(f'<p class="kb-why">{e(str(cls["why"]))}</p>')
    tests = [t for t in cls.get("test", []) if isinstance(t, dict) and t.get("cmd")]
    if tests:
        rows = "".join(_kb_cmd_row(str(t.get("label", "")), str(t["cmd"])) for t in tests)
        parts.append(f'<div class="kb-block"><span class="kb-h">How to test</span>{rows}</div>')
    fixes = [x for x in cls.get("fix", []) if isinstance(x, dict)]
    if fixes:
        frows = []
        for x in fixes:
            if x.get("cmd"):
                frows.append(_kb_cmd_row(str(x.get("label", "")), str(x["cmd"])))
            else:
                frows.append(f'<div class="kb-fix"><span class="kb-cmd-label">'
                             f'{e(str(x.get("label", "")))}</span>'
                             f'<span class="kb-fix-text">{e(str(x.get("text", "")))}</span></div>')
        parts.append(f'<div class="kb-block"><span class="kb-h">How to fix</span>{"".join(frows)}</div>')
    refs = [r for r in cls.get("refs", []) if isinstance(r, str)]
    if refs:
        links = " · ".join(f'<a href="{e(r)}" target="_blank" rel="noopener">{e(_short_ref(r))}</a>'
                           for r in refs)
        parts.append(f'<div class="kb-refs">References: {links}</div>')
    return "".join(parts)


def kb_guidance_html(f: dict) -> str:
    """Collapsible 'How to test / How to fix' guidance for one finding, drawn
    from its KB class. Empty string when there is no KB class for the finding.

    M-13: emit a lazy-expand placeholder when the finding has a kb_id — the
    body is served from `assets/kb.js` on first click. Legacy inline body
    stays as the fallback when no kb_id (rule-level info-card use case)."""
    cls = _kb_class(f)
    if not cls:
        return ""
    title = e(str(cls.get("title", "guidance")))
    kb_id = str(f.get("kb_id") or "").strip()
    if kb_id:
        # Placeholder — body lives in window.ARANUM_KB[kb_id] in assets/kb.js.
        # The lazy-expand handler in dashboard.js populates on first `open`.
        return (f'<details class="kb-guide" data-kb-id="{e(kb_id)}">'
                f'<summary>Test &amp; remediation — {title}</summary>'
                f'<div class="kb-body"><span class="muted">Loading…</span></div></details>')
    # No kb_id → inline fallback (keeps info-card and rule-level use cases working).
    body = _kb_body_html(cls)
    return (f'<details class="kb-guide"><summary>Test &amp; remediation — {title}</summary>'
            f'<div class="kb-body">{body}</div></details>')


def _build_kb_catalog() -> dict[str, dict[str, str]]:
    """M-13: per-kb_id {title, body_html} map, serialized to assets/kb.js.

    Every KB class from finding-kb.json is emitted — generation cost is
    constant (dozens of entries), and shipping the full catalog once is
    cheaper than inlining the per-id body N times across dozens of pages.
    """
    catalog: dict[str, dict[str, str]] = {}
    for kb_id, cls in (_FINDING_KB.get("classes") or {}).items():
        if not isinstance(cls, dict):
            continue
        catalog[str(kb_id)] = {
            "title": str(cls.get("title", "guidance")),
            "body": _kb_body_html(cls),
        }
    return catalog


def _render_kb_catalog_js() -> str:
    """Serialize the KB catalog to a `window.ARANUM_KB = {...}` script body.

    Uses json.dumps so embedded `</script>` sequences in KB bodies are
    escaped — any closing tag in a hint or shell snippet would otherwise
    terminate the script tag early."""
    import json
    payload = json.dumps(_build_kb_catalog(), ensure_ascii=False, separators=(",", ":"))
    # </script> inside a JS string literal would end the inline script; neutralize.
    payload = payload.replace("</", "<\\/")
    return f"window.ARANUM_KB = {payload};\n"


# AD attack-path families: rule_id substring -> family. First match wins.
_AD_FAMILIES = [
    ("Relay &amp; coercion", ["signing", "petitpotam", "webclient", "localaccounttoken",
                              "printnightmare", "esc8", "relay"]),
    ("Kerberoasting / AS-REP", ["kerberoast", "as-rep", "asrep"]),
    ("AD CS (certificate services)", ["esc-1-9", "esc8", "adcs", "cert"]),
    ("Delegation", ["unconstrained-delegation", "allowedtoact", "machineaccountquota", "delegation"]),
    ("Credential exposure", ["cpassword", "gpp", "laps", "wdigest", "ccm-logs", "sccm"]),
    ("Policy &amp; hygiene", []),  # catch-all for remaining AD findings
]


# A posture finding's family comes from its KB check group, not rule_id text.
_POSTURE_AD_FAMILY = {"relay": "Relay &amp; coercion", "credential-protection": "Credential exposure"}


def _finding_ad_family(f: dict) -> str:
    if f.get("service") == "posture":
        group = str(_check_meta(str(f.get("posture_check") or f.get("rule_id", ""))).get("group", ""))
        return _POSTURE_AD_FAMILY.get(group, "Policy &amp; hygiene")
    return _ad_family(str(f.get("rule_id", "")))


def _ad_family(rule_id: str) -> str:
    for name, subs in _AD_FAMILIES:
        for s in subs:
            if s in rule_id:
                return name
    return "Policy &amp; hygiene"


def _ad_correlation_callout(findings: "list[dict]", membership: "dict[str, dict]") -> str:
    """Domain correlation for AD signals. A finding is tied to a domain only
    when host posture from that same host established its membership; every
    other finding stays an uncorrelated signal."""
    tied: "dict[str, set[str]]" = defaultdict(set)
    loose = 0
    for f in findings:
        mem = membership.get(str(f.get("host", "")))
        if mem:
            tied[mem["domain"]].add(str(f.get("host", "")))
        else:
            loose += 1
    parts = []
    if tied:
        doms = "; ".join(f'<code class="mono">{e(d)}</code> ({len(hs)} host{"s" if len(hs) != 1 else ""})'
                         for d, hs in sorted(tied.items()))
        parts.append(f"""<div class="callout">
  <strong>Confirmed domain context.</strong> Host posture established domain membership for the hosts behind
  {sum(1 for f in findings if membership.get(str(f.get("host", ""))))} AD finding(s): {doms}. Findings sharing a
  domain below can be read together as one attack surface.
</div>""")
    if loose or not findings:
        parts.append(f"""<div class="callout callout-warn">
  <strong>Uncorrelated signals.</strong> {f"{loose} finding(s) below come" if findings else "Findings here come"} from hosts with
  no posture-established domain membership. They are grouped by attack-path family, not by domain, so two findings in
  different families are <em>not</em> confirmed to share a domain or be chainable. Treat each as an independent signal
  until confirmed (collect posture with <code class="mono">--with-posture</code>).
</div>""")
    return "\n".join(parts)


def render_ad(model: dict) -> str:
    """S2/D2.2 — Active Directory attack-surface page.

    Lists detected domain controllers, then AD findings grouped by attack-path
    family. Cross-family signals are labelled UNCORRELATED: S2 has no domain
    identity yet, so we cannot claim two findings share a domain. S3's domain
    rollup upgrades these to confirmed, domain-keyed chains."""
    # Domain-scope posture findings render in the Domain posture table, not as
    # per-host signals.
    findings = [f for f in model["findings"] if f.get("category") == "ad" and f.get("scope") != "domain"]
    membership = model.get("domain_membership", {})
    dcs = model.get("dc_hosts", [])
    dc_html = (", ".join(f'<a href="host_{e(safe_name(h))}.html"><code class="mono">{e(h)}</code></a>'
                         for h in dcs)
               if dcs else '<span class="muted">none positively identified (88 + 389/445)</span>')
    body = [f"""
<section class="card">
  <h2 class="card-title">Domain controllers</h2>
  <p class="card-sub">Hosts exposing Kerberos (88) with LDAP (389) or SMB (445).</p>
  <p>{dc_html}</p>
</section>
{_ad_correlation_callout(findings, membership)}
"""]
    body.append(render_domain_posture(model))
    if not findings:
        body.append('<section class="card"><p class="muted">No Active Directory findings.</p></section>')
        return render_page("Active Directory", "".join(body), "Active Directory")
    fam: "dict[str, list[dict]]" = defaultdict(list)
    for f in findings:
        fam[_finding_ad_family(f)].append(f)
    for name, _ in _AD_FAMILIES:
        group = fam.get(name)
        if not group:
            continue
        rows = []
        for f in sorted(group, key=lambda x: (SEVERITY_ORDER.index(x.get("severity"))
                                              if x.get("severity") in SEVERITY_ORDER else 9,
                                              str(x.get("host", "")))):
            guide = kb_guidance_html(f)
            host = str(f.get("host", ""))
            mem = membership.get(host)
            dom_html = (f'<code class="mono">{e(mem["domain"])}</code>'
                        f'{" (DC)" if mem["role"] == "dc" else ""}' if mem
                        else '<span class="muted">unconfirmed</span>')
            rows.append(f"""
            <tr>
              <td>{severity_chip(str(f.get('severity', '')))}</td>
              <td>{target_link(f, mono=True)}</td>
              <td>{dom_html}</td>
              <td><code class="mono">{e(truncate(clean_line(str(f.get('line', ''))), 200))}</code>{guide}</td>
            </tr>""")
        body.append(f"""
<section class="card">
  <h2 class="card-title">{name} <span class="chip chip-info">{len(group)}</span></h2>
  <table class="data">
    <thead><tr><th>Sev</th><th>Host</th><th>Domain</th><th>Signal &amp; guidance</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
</section>""")
    return render_page("Active Directory", "".join(body), "Active Directory")


def render_categories(model: dict) -> str:
    """S2/D2.2 — findings organised by KB category, each with test/fix guidance."""
    cats = _FINDING_KB.get("categories", {})
    findings = [f for f in model["findings"] if f.get("severity") in ("critical", "high", "medium")]
    by_cat: "dict[str, list[dict]]" = defaultdict(list)
    for f in findings:
        by_cat[str(f.get("category") or "network")].append(f)
    ordered = sorted(by_cat, key=lambda c: (cats.get(c, {}).get("order", 99), c))
    intro = """
<p class="card-sub">Findings grouped by category. Each row carries test and remediation guidance from
the finding knowledge base (<code class="mono">aranumtoolkit/network/finding-kb.json</code>).</p>
"""
    body = [intro]
    # R7-2 (v0.36.31 stop-hook #27 G2): top-3 categories tile row at the
    # head of categories.html. Before the reconfig, the page opened
    # straight into an alphabetical stack of per-category cards and the
    # operator had to scroll (plus scan chip counts) to spot "where's the
    # biggest cluster". Three tiles answer that in one glance and are
    # click-through anchors to the per-category card. On zero-finding
    # runs the tile strip is suppressed so the "no non-low findings"
    # card still carries the whole page.
    if ordered:
        _top3 = sorted(by_cat.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:3]
        _tile_slots: list[str] = []
        for _cat, _group in _top3:
            _title = cats.get(_cat, {}).get("title", _cat)
            _max_sev = max_severity(_group)
            _tile_cls = f"tile-{e(_max_sev)}" if _max_sev in SEVERITY_ORDER else "tile-info"
            _tile_slots.append(f"""
  <a class="tile {_tile_cls}" href="#{e(_cat)}">
    <div class="tile-count">{len(_group)}</div>
    <div class="tile-label">{e(_title.upper())}</div>
  </a>""")
        body.append(f"""
<section class="tiles tiles-3" aria-label="Top categories by finding count">{''.join(_tile_slots)}
</section>""")
    if not ordered:
        body.append('<section class="card"><p class="muted">No non-low findings.</p></section>')
    for cat in ordered:
        title = cats.get(cat, {}).get("title", cat)
        group = by_cat[cat]
        rows = []
        for f in sorted(group, key=lambda x: (SEVERITY_ORDER.index(x.get("severity"))
                                              if x.get("severity") in SEVERITY_ORDER else 9,
                                              str(x.get("host", "")))):
            guide = kb_guidance_html(f)
            host = str(f.get("host", ""))
            rows.append(f"""
            <tr>
              <td>{severity_chip(str(f.get('severity', '')))}</td>
              <td>{target_link(f, mono=True)}</td>
              <td><code class="mono">{e(truncate(clean_line(str(f.get('line', ''))), 200))}</code>{guide}</td>
            </tr>""")
        body.append(f"""
<section class="card">
  <h2 class="card-title" id="{e(cat)}">{e(title)} <span class="chip chip-info">{len(group)}</span></h2>
  <table class="data">
    <thead><tr><th>Sev</th><th>Host</th><th>Finding &amp; guidance</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
</section>""")
    return render_page("Categories", "".join(body), "Categories")


# --------------------------------------------------------------- S3 host posture
_POSTURE_STATUS_ORDER = ("FAIL", "WARN", "ERR", "INFO", "NA", "PASS")
_POSTURE_GROUP_TITLES = {
    "patching": "Patching", "kernel": "Kernel", "boot": "Boot", "accounts": "Accounts",
    "access-control": "Access control", "filesystem": "Filesystem", "remote-access": "Remote access",
    "network": "Network", "relay": "Relay surface", "credential-protection": "Credential protection",
    "endpoint-protection": "Endpoint protection", "logging": "Logging", "services": "Services",
    "domain": "Domain membership", "domain-policy": "Domain policy", "domain-privilege": "Domain privilege",
}
_JOIN_RE = re.compile(r"(?:^|\s)(?:domain|realm)=([A-Za-z0-9][A-Za-z0-9.-]*)")
_ROLE_RE = re.compile(r"(?:^|\s)role=(dc|member)(?:\s|$)")


def posture_chip(status: str) -> str:
    st = status if status in _POSTURE_STATUS_ORDER else "ERR"
    return f'<span class="chip chip-st-{st.lower()}">{e(st)}</span>'


def _check_meta(cid: str) -> dict:
    meta = _FINDING_KB.get("checks", {}).get(cid)
    return meta if isinstance(meta, dict) else {}


def _check_guidance(cid: str) -> str:
    """KB test/fix expander for a posture check (checks are projected into the
    KB classes keyed by id, so the finding-guidance renderer applies)."""
    return kb_guidance_html({"kb_match": "rule", "kb_id": cid})


def _group_title(group: str) -> str:
    return _POSTURE_GROUP_TITLES.get(group, group or "other")


def _norm_posture_status(v) -> str:
    # An unknown status is undetermined (ERR) -- never promoted to a determined one.
    return v if isinstance(v, str) and v in _POSTURE_STATUS_ORDER else "ERR"


def _norm_posture_check(c, with_observers: bool) -> "dict | None":
    if not isinstance(c, dict):
        return None
    out = {"status": _norm_posture_status(c.get("status")), "detail": str(c.get("detail", ""))}
    if with_observers:
        obs = c.get("observed_from")
        out["observed_from"] = [
            {"host": str(o.get("host", "")), "status": _norm_posture_status(o.get("status")),
             "detail": str(o.get("detail", ""))}
            for o in (obs if isinstance(obs, list) else []) if isinstance(o, dict)]
    return out


def _norm_posture_checks(raw, with_observers: bool) -> dict:
    out = {}
    for cid, c in (raw.items() if isinstance(raw, dict) else []):
        n = _norm_posture_check(c, with_observers)
        if n is not None:
            out[str(cid)] = n
    return out


def _normalize_posture(hosts, domains) -> "tuple[dict, dict]":
    """The model boundary for posture: every renderer below reads only what this
    returns. Dict-valued records only; malformed host/check/observer records are
    discarded; keys and details coerced to str; an unknown status becomes ERR.
    collect() builds a well-formed structure today; this keeps a future producer
    (or a hand-built Collection) from crashing every posture page."""
    nh = {}
    for h, rec in (hosts.items() if isinstance(hosts, dict) else []):
        if not isinstance(rec, dict):
            continue
        # Drop a blank/whitespace host key at the posture model boundary — the
        # posture page links host_{safe_name(host)}.html, and safe_name("") maps
        # to "unknown", i.e. a non-existent host_unknown.html page. (DEFECT 2 —
        # posture is a separate host population from by_host/inventory.)
        if not _real_host(h):
            continue
        nh[str(h)] = {
            "os": str(rec.get("os", "")), "source": str(rec.get("source", "")),
            "checks": _norm_posture_checks(rec.get("checks"), False),
            "domain_observations": _norm_posture_checks(rec.get("domain_observations"), False),
        }
    nd = {}
    for d, rec in (domains.items() if isinstance(domains, dict) else []):
        if not isinstance(rec, dict):
            continue
        nd[str(d)] = {"checks": _norm_posture_checks(rec.get("checks"), True)}
    return nh, nd


def _domain_membership(posture_hosts: dict, domains: dict) -> "dict[str, dict]":
    """host -> {domain, role} established by host posture: the host's own
    domain-join check (WIN-DOMAIN-JOINED / LIN-AD-JOINED), else being an
    observer of a domain's AD checks. Never inferred from the network layer."""
    out: "dict[str, dict]" = {}
    for host, rec in posture_hosts.items():
        checks = rec.get("checks", {}) if isinstance(rec, dict) else {}
        for cid in ("WIN-DOMAIN-JOINED", "LIN-AD-JOINED"):
            detail = str(checks.get(cid, {}).get("detail", ""))
            m = _JOIN_RE.search(detail)
            if m and "not joined" not in detail and "client only" not in detail:
                role = _ROLE_RE.search(detail)
                out[host] = {"domain": m.group(1).lower(), "role": role.group(1) if role else "member"}
                break
    for dom, drec in domains.items():
        for chk in (drec.get("checks", {}) if isinstance(drec, dict) else {}).values():
            for obs in chk.get("observed_from", []):
                h = obs.get("host") if isinstance(obs, dict) else None
                if h and h not in out:
                    out[h] = {"domain": dom, "role": "member"}
    return out


def _posture_quarantine_health(diags: "list[dict]") -> "list[dict]":
    """Run-health rows for quarantined posture lines, one per host."""
    by_host: "dict[str, dict]" = {}
    for d in diags:
        if d.get("type") != "posture_quarantine":
            continue
        host = str(d.get("host") or "(unknown)")
        slot = by_host.setdefault(host, {"service": f"posture {host}", "reason": "quarantined",
                                         "count": 0, "sample": f"{d.get('error', '')}: {d.get('line', '')}"})
        slot["count"] += 1
    return [by_host[h] for h in sorted(by_host)]


def _host_posture_counts(checks: dict) -> Counter:
    return Counter(str(v.get("status", "")) for v in checks.values() if isinstance(v, dict))


def _posture_score(counts: Counter) -> str:
    graded = counts.get("PASS", 0) + counts.get("FAIL", 0) + counts.get("WARN", 0)
    if not graded:
        return '<span class="muted">—</span>'
    return f"{round(100 * counts.get('PASS', 0) / graded)}%"


def render_host_posture_card(model: dict, host: str) -> str:
    rec = model.get("posture", {}).get(host)
    if not isinstance(rec, dict) or not rec.get("checks"):
        return ""
    checks = rec["checks"]
    counts = _host_posture_counts(checks)
    groups: "dict[str, list[str]]" = defaultdict(list)
    for cid in checks:
        groups[str(_check_meta(cid).get("group", ""))].append(cid)
    sections = []
    for group in sorted(groups, key=_group_title):
        rows = []
        for cid in sorted(groups[group], key=lambda c: (_POSTURE_STATUS_ORDER.index(checks[c].get("status"))
                                                        if checks[c].get("status") in _POSTURE_STATUS_ORDER
                                                        else 9, c)):
            st = str(checks[cid].get("status", ""))
            guide = _check_guidance(cid) if st in ("FAIL", "WARN") else ""
            rows.append(f"""
          <tr>
            <td>{posture_chip(st)}</td>
            <td>{e(str(_check_meta(cid).get('title', cid)))}<br><code class="mono small">{e(cid)}</code></td>
            <td><code class="mono small">{e(truncate(str(checks[cid].get('detail', '')), 200))}</code>{guide}</td>
          </tr>""")
        sections.append(f"""
      <tr class="posture-group"><th colspan="3">{e(_group_title(group))}</th></tr>{''.join(rows)}""")
    summary = " ".join(f'{posture_chip(s)} {counts[s]}' for s in _POSTURE_STATUS_ORDER if counts.get(s))
    member = model.get("domain_membership", {}).get(host)
    if member:
        if member["role"] == "dc":
            role_chip = '<span class="chip chip-info" title="domain controller">DC</span>'
            member_html = (f' · {role_chip} of '
                           f'<code class="mono">{e(member["domain"])}</code>')
        else:
            member_html = (f' · member of '
                           f'<code class="mono">{e(member["domain"])}</code>')
    else:
        member_html = ""
    return f"""
<section class="card" id="posture">
  <h2 class="card-title">Posture <span class="chip chip-info">{e(str(rec.get('os', '')))}</span></h2>
  <p class="card-sub">Read-only host hardening checks ({len(checks)}). Score {_posture_score(counts)}
  (PASS of PASS+FAIL+WARN){member_html}. {summary}</p>
  <table class="data filterable posture-host">
    <thead><tr><th>Status</th><th>Check</th><th>Detail &amp; guidance</th></tr></thead>
    <tbody>{''.join(sections)}</tbody>
  </table>
</section>"""


def render_posture(model: dict) -> str:
    """S3/D3.5 — host posture across the estate: a host x group matrix, then
    every check across hosts with test/fix guidance."""
    hosts: dict = model.get("posture", {})
    if not hosts:
        # F11 (stop-hook #18): the one-sentence empty state left ~700 px
        # of blank space on desktop and read as a render error on mobile.
        # Replace it with a two-pane layout: "what will populate here"
        # (an example posture card) on the left and "how to populate it"
        # (the one-liner the operator runs, plus a wiki link) on the
        # right. Clicking the one-liner copies it via JS fallback (the
        # `.copy-cmd` class triggers the same path as other copyable
        # blocks). Readers now see the shape of a populated page even on
        # a run with no posture data yet.
        body = """
<section class="empty-pair">
  <div class="empty-sample" aria-label="Example posture card — what populates this page">
    <div class="empty-sample-title">example posture · 10.0.1.42 <span class="muted small">(windows-10)</span></div>
    <table class="data data-kv empty-sample-table">
      <tbody>
        <tr><td>SeImpersonatePrivilege</td><td class="pm pm-fail" title="FAIL — token holds the privilege">FAIL</td></tr>
        <tr><td>SeBackupPrivilege</td><td class="pm pm-warn" title="WARN — disabled but present">WARN</td></tr>
        <tr><td>LAPS admin password rotation</td><td class="pm pm-pass" title="PASS — rotation current">PASS</td></tr>
      </tbody>
    </table>
    <p class="muted small">Each row is one host-level check. A real posture run shows every check for every host, grouped by category.</p>
  </div>
  <div class="empty-howto">
    <h2 class="card-title">Populate this page</h2>
    <p class="card-sub">Posture data is produced by the <code class="mono">--with-posture</code> flag on the bulk enumerators, or by the standalone collectors under <code class="mono">windows/</code> and <code class="mono">linux/</code>.</p>
    <pre class="copy-cmd"><code class="mono">./aranumtoolkit/network/auto-enum.sh --with-posture &lt;targets.txt&gt; &lt;outdir&gt;</code></pre>
    <p class="muted small">Re-generate this dashboard after the enumerator completes:</p>
    <pre class="copy-cmd"><code class="mono">./aranumtoolkit/network/report-dashboard.py --outdir &lt;outdir&gt; --output &lt;outdir&gt;/reports/dashboard</code></pre>
    <p><a class="wiki-cta" href="wiki/windows_privesc.html">📖 Posture collectors wiki page →</a></p>
  </div>
</section>"""
        return render_page("Posture", body, "Posture")
    total: Counter = Counter()
    groups: "set[str]" = set()
    per_check: "dict[str, dict[str, list[tuple[str, str]]]]" = defaultdict(lambda: defaultdict(list))
    for host, rec in hosts.items():
        for cid, v in (rec.get("checks", {}) if isinstance(rec, dict) else {}).items():
            st = str(v.get("status", ""))
            total[st] += 1
            groups.add(str(_check_meta(cid).get("group", "")))
            per_check[cid][st].append((host, str(v.get("detail", ""))))
    gorder = sorted(groups, key=_group_title)
    tiles = "".join(f"""
    <div class="tile"><span class="tile-count">{total.get(s, 0)}</span><span class="tile-label">{posture_chip(s)}</span></div>"""
                    for s in _POSTURE_STATUS_ORDER)
    head = "".join(f"<th>{e(_group_title(g))}</th>" for g in gorder)
    mrows = []
    for host in sorted(hosts):
        checks = hosts[host].get("checks", {})
        cells = []
        for g in gorder:
            c = Counter(str(v.get("status", "")) for cid, v in checks.items()
                        if str(_check_meta(cid).get("group", "")) == g)
            if not c:
                cells.append('<td class="muted">·</td>')
                continue
            worst = next((s for s in _POSTURE_STATUS_ORDER if c.get(s)), "NA")
            label = " ".join(f"{s[0]}{c[s]}" for s in ("FAIL", "WARN", "PASS") if c.get(s)) or worst
            cells.append(f'<td class="pm pm-{worst.lower()}" title="{e(dict(c))}">{e(label)}</td>')
        mrows.append(f'<tr><td><a href="host_{e(safe_name(host))}.html#posture"><code class="mono">{e(host)}</code></a>'
                     f' <span class="muted small">{e(str(hosts[host].get("os", "")))}</span></td>'
                     f'<td class="num">{_posture_score(_host_posture_counts(checks))}</td>{"".join(cells)}</tr>')

    def _check_key(cid: str):
        sts = per_check[cid]
        sev = str(_check_meta(cid).get("sev_fail") or "low")
        return (-len(sts.get("FAIL", [])), -len(sts.get("WARN", [])),
                SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else 9, cid)
    crows = []
    for cid in sorted(per_check, key=_check_key):
        sts = per_check[cid]
        meta = _check_meta(cid)
        counts = " ".join(f"{posture_chip(s)} {len(sts[s])}" for s in _POSTURE_STATUS_ORDER if sts.get(s))
        bad = sts.get("FAIL", []) + sts.get("WARN", [])
        bad_html = "".join(f'<div><a href="host_{e(safe_name(h))}.html#posture"><code class="mono">{e(h)}</code></a> '
                           f'<span class="mono small">{e(truncate(d, 120))}</span></div>' for h, d in bad[:12])
        if len(bad) > 12:
            bad_html += f'<div class="muted small">+{len(bad) - 12} more</div>'
        sev = str(meta.get("sev_fail") or "")
        crows.append(f"""
      <tr>
        <td>{e(str(meta.get('title', cid)))}<br><code class="mono small">{e(cid)}</code></td>
        <td>{e(_group_title(str(meta.get('group', ''))))}</td>
        <td>{severity_chip(sev) if sev else ''}</td>
        <td>{counts}</td>
        <td>{bad_html or '<span class="muted">none</span>'}{_check_guidance(cid) if bad else ''}</td>
      </tr>""")
    body = f"""
<section class="card">
  <h2 class="card-title">Host posture <span class="chip chip-info">{len(hosts)} host{'s' if len(hosts) != 1 else ''}</span></h2>
  <p class="card-sub">Check results across every host posture was collected from. FAIL/WARN are also findings at
  the check's KB severity; PASS/INFO/NA/ERR are recorded in <code class="mono">posture.json</code>. ERR means the
  check could not be evaluated (e.g. unreadable as non-root) — never a pass.</p>
  <div class="tiles" style="grid-template-columns: repeat(6, minmax(0, 1fr));">{tiles}</div>
</section>
<section class="card">
  <h2 class="card-title">Host × group</h2>
  <p class="card-sub">Cell = F(ail)/W(arn)/P(ass) counts, coloured by the worst status. Score = PASS of PASS+FAIL+WARN.</p>
  <table class="data sortable posture-matrix">
    <thead><tr><th data-sort="text">Host</th><th class="num" data-sort="num">Score</th>{head}</tr></thead>
    <tbody>{''.join(mrows)}</tbody>
  </table>
</section>
<section class="card">
  <h2 class="card-title">Checks across hosts</h2>
  <table class="data filterable">
    <thead><tr><th>Check</th><th>Group</th><th>Sev</th><th>Results</th><th>Failing hosts &amp; guidance</th></tr></thead>
    <tbody>{''.join(crows)}</tbody>
  </table>
</section>"""
    return render_page("Posture", body, "Posture")


def render_domain_posture(model: dict) -> str:
    """The AD page's Domain posture section: one canonical row per
    (domain, check) with every observer's status kept visible."""
    domains: dict = model.get("domains", {})
    if not domains:
        return ""
    out = []
    for dom in sorted(domains):
        checks = domains[dom].get("checks", {}) if isinstance(domains[dom], dict) else {}
        rows = []
        for cid in sorted(checks, key=lambda c: (_POSTURE_STATUS_ORDER.index(checks[c].get("status"))
                                                 if checks[c].get("status") in _POSTURE_STATUS_ORDER else 9, c)):
            rec = checks[cid]
            st = str(rec.get("status", ""))
            obs = rec.get("observed_from", [])
            obs_html = " ".join(f'<span title="{e(str(o.get("detail", "")))}"><code class="mono small">'
                                f'{e(str(o.get("host", "")))}</code>{posture_chip(str(o.get("status", "")))}</span>'
                                for o in obs if isinstance(o, dict))
            guide = _check_guidance(cid) if st in ("FAIL", "WARN") else ""
            rows.append(f"""
          <tr>
            <td>{posture_chip(st)}</td>
            <td>{e(str(_check_meta(cid).get('title', cid)))}<br><code class="mono small">{e(cid)}</code></td>
            <td><code class="mono small">{e(truncate(str(rec.get('detail', '')), 220))}</code>{guide}</td>
            <td>{obs_html}</td>
          </tr>""")
        out.append(f"""
<section class="card" id="domain-{e(safe_name(dom))}">
  <h2 class="card-title">Domain posture · <code class="mono">{e(dom)}</code> <span class="chip chip-info">{len(checks)}</span></h2>
  <p class="card-sub">Read-only directory checks reported by domain-joined hosts (<code class="mono">-AdChecks</code>).
  One canonical status per check: any determined result beats ERR/NA, the worst determined result wins, and
  disagreeing observers are flagged <code class="mono">conflict:</code>.</p>
  <table class="data">
    <thead><tr><th>Status</th><th>Check</th><th>Detail &amp; guidance</th><th>Observers</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
</section>""")
    return "".join(out)


def render_run_health_panel(model: dict) -> str:
    """A panel (used on the index) listing dispatcher coverage gaps (G10)."""
    rh = model.get("run_health", [])
    if not rh:
        return ""
    rows = "".join(f"""
      <tr>
        <td><code class="mono">{e(r['service'])}</code></td>
        <td><span class="chip chip-info">{e(r['reason'])}</span></td>
        <td class="num">{r['count']}</td>
        <td><code class="mono small">{e(truncate(r['sample'], 160))}</code></td>
      </tr>""" for r in rh)
    return f"""
<section class="card">
  <h2 class="card-title">Run health <span class="chip chip-warn">{len(rh)}</span></h2>
  <p class="card-sub">Dispatcher <code>[!]</code> warnings no rule graded — coverage gaps
  (tool missing, refused, timed out, errored) — and quarantined <code>POSTURE</code> lines
  (malformed, unknown check, duplicate, untagged domain check). Not findings.</p>
  <table class="data">
    <thead><tr><th>Service</th><th>Reason</th><th>Count</th><th>Sample</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</section>"""


# --------------------------------------------------------------- parent index (H-1)
def _load_child_source(child_dir: Path) -> dict | None:
    """Read a child dashboard's ``data.json`` and return a compact source descriptor
    for the parent index row, or ``None`` if the directory is not a child dashboard
    (no ``index.html`` + ``data.json`` generated by this tool).

    Shape::

        {
          "name":      "goad-enum-essos",
          "href":      "goad-enum-essos/index.html",
          "counts":    {"critical": 7, "high": 80, "medium": 23, "low": 3, "info": 0},
          "total":     113,
          "n_hosts":   2,
          "n_services":4,
          "generated_at": "2026-12-11T..",
        }

    Missing / malformed ``data.json`` entries degrade gracefully to zeros rather than
    crashing the whole parent render — a single stale child never blocks a sweep.
    """
    idx = child_dir / "index.html"
    dj = child_dir / "data.json"
    if not idx.is_file() or not dj.is_file():
        return None
    try:
        data = json.loads(dj.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        data = {}
    summary = (data.get("summary") or {}) if isinstance(data, dict) else {}
    counts_raw = summary.get("counts") or {}
    counts = {sev: int(counts_raw.get(sev, 0) or 0) for sev in SEVERITY_ORDER}
    total = sum(counts.values())
    return {
        "name":         child_dir.name,
        "href":         f"{child_dir.name}/index.html",
        "counts":       counts,
        "total":        total,
        "n_hosts":      int(summary.get("n_hosts", 0) or 0),
        "n_services":   int(summary.get("n_services", 0) or 0),
        "generated_at": data.get("generated_at", "") if isinstance(data, dict) else "",
    }


def discover_parent_sources(parent_dir: Path) -> list[dict]:
    """Scan ``parent_dir`` for sibling subdirectories that are generated child
    dashboards (have an ``index.html`` AND a ``data.json``). The ``assets/`` dir and
    anything hidden is skipped. Sorted by total findings descending so the heaviest
    sources sit at the top of the parent table — mirroring the hand-authored
    campaign index's reading order."""
    sources: list[dict] = []
    for child in sorted(parent_dir.iterdir()):
        if not child.is_dir() or child.name.startswith(".") or child.name == "assets":
            continue
        src = _load_child_source(child)
        if src is not None:
            sources.append(src)
    sources.sort(key=lambda s: s["total"], reverse=True)
    return sources


def render_parent_index(sources: list[dict], campaign_title: str = "campaign") -> str:
    """Render the parent dashboard's ``index.html``. Reuses CSS_TEMPLATE and
    ``render_navbar`` so the parent inherits every child's chrome (``data-theme``,
    ``.topnav``, ``.chip-*``, footer, version/generator meta). H-1 fix.

    ``sources`` is the output of ``discover_parent_sources``. Each row links to the
    child's ``index.html`` and the child's per-severity pages for a direct jump
    into the heaviest buckets, matching the hand-authored campaign index UX."""
    n_sources = len(sources)
    totals = {sev: sum(s["counts"].get(sev, 0) for s in sources) for sev in SEVERITY_ORDER}
    grand_total = sum(totals.values())
    total_hosts = sum(s["n_hosts"] for s in sources)
    total_services = sum(s["n_services"] for s in sources)

    title = f"aranum {campaign_title} · {n_sources} source{'s' if n_sources != 1 else ''} · {grand_total} findings"

    # Per-source table rows.
    def _sev_chip(sev: str, n: int, href: str) -> str:
        if n <= 0:
            return '<span class="muted">0</span>'
        return f'<a href="{e(href)}"><span class="chip chip-{sev}">{n}</span></a>'

    rows_html = []
    for s in sources:
        c = s["counts"]
        name = s["name"]
        rows_html.append(f"""
      <tr>
        <td><a href="{e(s['href'])}"><strong>{e(name)}</strong></a></td>
        <td class="num">{_sev_chip('critical', c['critical'], f'{name}/severity_critical.html')}</td>
        <td class="num">{_sev_chip('high',     c['high'],     f'{name}/severity_high.html')}</td>
        <td class="num">{_sev_chip('medium',   c['medium'],   f'{name}/severity_medium.html')}</td>
        <td class="num">{_sev_chip('low',      c['low'],      f'{name}/severity_low.html')}</td>
        <td class="num">{_sev_chip('info',     c['info'],     f'{name}/severity_info.html')}</td>
        <td class="num"><strong>{s['total']}</strong></td>
        <td class="num">{s['n_hosts']}</td>
        <td class="num">{s['n_services']}</td>
        <td><a href="{e(s['href'])}">Open &rarr;</a></td>
      </tr>""")
    body = f"""
<section class="card">
  <h2 class="card-title">Campaign totals <span class="chip chip-info">{n_sources} source{'s' if n_sources != 1 else ''}</span></h2>
  <p class="card-sub">Aggregated across every child dashboard in this directory. Each row links to its own
  full dashboard (hosts, services, severity, inventory, categories, MITRE coverage).</p>
  <div class="totals">
    <strong>{grand_total} total findings</strong>
    <span class="totals-chips">
      <span class="chip chip-critical">{totals['critical']} critical</span>
      <span class="chip chip-high">{totals['high']} high</span>
      <span class="chip chip-medium">{totals['medium']} medium</span>
      <span class="chip chip-low">{totals['low']} low</span>
      <span class="chip chip-info">{totals['info']} info</span>
    </span>
    <span class="totals-meta"><code>{total_hosts}</code> hosts · <code>{total_services}</code> services</span>
  </div>
</section>
<section class="card">
  <h2 class="card-title">Sources</h2>
  <table class="data sortable">
    <thead>
      <tr>
        <th data-sort="string">Source</th>
        <th data-sort="num" class="num">CRIT</th>
        <th data-sort="num" class="num">HIGH</th>
        <th data-sort="num" class="num">MED</th>
        <th data-sort="num" class="num">LOW</th>
        <th data-sort="num" class="num">INFO</th>
        <th data-sort="num" class="num">Total</th>
        <th data-sort="num" class="num">Hosts</th>
        <th data-sort="num" class="num">Services</th>
        <th>Dashboard</th>
      </tr>
    </thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>
</section>"""
    return render_page(title, body, "Dashboard")


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Generate a multi-page HTML dashboard from an aranum $OUTDIR.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("outdir", type=Path, nargs="?", default=None,
                    help="aranum output directory (the --output of auto-enum.sh). "
                         "Omit when using --parent-of.")
    ap.add_argument("--output", required=False, type=Path, default=None,
                    help="Destination directory for the dashboard (child mode). "
                         "Ignored in --parent-of mode (parent is written next to the children).")
    ap.add_argument("--bulk", action="store_true", help="Treat OUTDIR as a bulk-enum-standalones/linux/-windows tree.")
    ap.add_argument("--rules", type=Path, default=None, help="Optional --rules FILE passed to report.py (one JSON-line per rule).")
    ap.add_argument("--parent", type=str, default=None,
                    help="H-1: when generating a CHILD dashboard, prepend a `← campaign index` "
                         "back-link pointing at this path (typically `../index.html`).")
    ap.add_argument("--parent-of", type=Path, default=None,
                    help="H-1: parent-dashboard mode. Scan this directory for sibling child "
                         "dashboards and emit `<dir>/index.html` cross-linking them. Reuses "
                         "the shared CSS/topnav/footer so the parent matches the children.")
    ap.add_argument("--evidence-base", type=str, default=None,
                    help="M-14: when set, wrap each rendered evidence_path in an "
                         "<a href='<base>/<path>'> so operators can one-click open the raw "
                         "artifact. Default behaviour (no base) leaves evidence_path as plain "
                         "<code>, matching pre-v0.36.4 output. Pass `.` to link paths relative "
                         "to the dashboard dir when artifacts are mirrored next to it.")
    ap.add_argument("--inbox-limit", type=int, default=2000,
                    help="M-15: cap the inbox page at this many rows (default 2000). "
                         "Measured render floor: ~92ms + 2MB HTML at n=2000; browsers "
                         "scroll/filter smoothly up to that scale and degrade past 5MB. "
                         "With a cap set, the top N rows by priority render + a banner "
                         "names the omitted count. Pass 0 to render all rows (pre-M-15 "
                         "behaviour).")
    args = ap.parse_args()
    # M-14: expose the evidence-base to the render pipeline through a module-level
    # setter so every evidence-rendering site can read it without an API change.
    set_evidence_base(args.evidence_base)
    # M-15: same module-level setter idiom for the inbox cap.
    set_inbox_limit(args.inbox_limit)

    # H-1: parent-dashboard mode. Scans sibling subdirs for generated child
    # dashboards and emits one parent index that cross-links them.
    if args.parent_of is not None:
        parent_dir = args.parent_of
        if not parent_dir.is_dir():
            print(f"error: --parent-of directory does not exist: {parent_dir}", file=sys.stderr)
            return 2
        sources = discover_parent_sources(parent_dir)
        if not sources:
            print(f"error: no generated child dashboards found under {parent_dir}", file=sys.stderr)
            print("       (expected sibling subdirs each with index.html + data.json)", file=sys.stderr)
            return 2
        # Reuse the shared assets if an assets/ dir doesn't already exist here
        # (keeps the parent self-contained even if a child dir is later removed).
        assets_dir = parent_dir / "assets"
        assets_dir.mkdir(exist_ok=True)
        css_path = assets_dir / "dashboard.css"
        if not css_path.is_file():
            css_path.write_text(_minify_css(CSS_TEMPLATE), encoding="utf-8")
        js_path = assets_dir / "dashboard.js"
        if not js_path.is_file():
            js_path.write_text(_minify_js(JS_TEMPLATE), encoding="utf-8")
        # M-13: KB catalog — parent-index pages don't reference kb_id bodies,
        # but child pages they link do. Writing it here keeps the parent dir
        # self-contained when the shared assets/ get copied around.
        kb_path = assets_dir / "kb.js"
        if not kb_path.is_file():
            kb_path.write_text(_minify_js(_render_kb_catalog_js()), encoding="utf-8")
        campaign_title = parent_dir.parent.name or "campaign"
        html_out = render_parent_index(sources, campaign_title=campaign_title)
        # --output may override the default location so callers can generate a
        # new parent alongside a hand-authored one without overwriting it.
        if args.output is not None:
            out_path = args.output
            if out_path.is_dir() or (not out_path.suffix and not out_path.exists()):
                out_path.mkdir(parents=True, exist_ok=True)
                out_path = out_path / "index.html"
            else:
                out_path.parent.mkdir(parents=True, exist_ok=True)
        else:
            out_path = parent_dir / "index.html"
        out_path.write_text(html_out, encoding="utf-8")
        total = sum(s["total"] for s in sources)
        print(f"parent-dashboard: wrote {out_path.name} with {len(sources)} source(s), "
              f"{total} findings to {out_path.parent}", file=sys.stderr)
        print(f"  open:  file://{out_path.resolve()}", file=sys.stderr)
        return 0

    # Child mode (default).
    if args.outdir is None:
        print("error: outdir is required unless --parent-of is passed", file=sys.stderr)
        return 2
    if args.output is None:
        print("error: --output is required in child mode", file=sys.stderr)
        return 2

    # H-1: thread the optional parent back-link through render_navbar via a
    # module-level flag so every page we generate gets the `← campaign index`
    # link without plumbing an argument through every render_* call.
    if args.parent:
        global _PARENT_INDEX_HREF
        _PARENT_INDEX_HREF = args.parent

    if not args.outdir.is_dir():
        print(f"error: outdir does not exist or is not a directory: {args.outdir}", file=sys.stderr)
        return 2

    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    (out / "assets").mkdir(exist_ok=True)

    model = build_index(args.outdir, args.bulk, args.rules)

    # F14 (stop-hook #18): engagement-source name — the campaign directory
    # basename — carried into every page's chrome via set_engagement_name.
    # R-2 (round-2, stop-hook #19): when the campaign tree is rooted at
    # `<engagement>/raw/` the leaf is literally "raw" and reads as useless
    # chrome; walk up one directory in that case so the chip shows the real
    # engagement name (e.g. "goad-north-auth" instead of "raw").
    try:
        _out_path = Path(model.get("out_dir", ""))
        _leaf = _out_path.name
        if _leaf == "raw" and _out_path.parent.name:
            set_engagement_name(_out_path.parent.name)
        else:
            set_engagement_name(_leaf or None)
    except Exception:
        set_engagement_name(None)

    # Write all pages
    pages: list[tuple[str, str]] = []
    pages.append(("index.html", render_index(model)))
    pages.append(("inbox.html", render_inbox(model)))
    pages.append(("guidance.html", render_guidance(model)))
    pages.append(("hosts.html", render_hosts(model)))
    pages.append(("ad.html", render_ad(model)))
    pages.append(("posture.html", render_posture(model)))
    pages.append(("categories.html", render_categories(model)))
    pages.append(("inventory.html", render_inventory(model)))
    pages.append(("services.html", render_services(model)))
    pages.append(("severity.html", render_severity_landing(model)))
    for sev in SEVERITY_ORDER:
        pages.append((f"severity_{sev}.html", render_severity_detail(model, sev)))
    # M-16: ATT&CK rollup + per-technique detail pages
    pages.append(("attack.html", render_attack(model)))
    _attack_rows = _attack_rollup(model)
    for r in _attack_rows:
        if r["id"] == "UNMAPPED":
            continue
        pages.append((f"attack_{safe_name(r['id'])}.html", render_attack_detail(model, r["id"])))
    pages.append(("timeline.html", render_timeline(model)))
    pages.append(("coverage.html", render_coverage(model)))

    # Generate a detail page for EVERY host any page can link. Besides by_host /
    # services_per_host / posture, the INVENTORY is an authoritative link source:
    # inventory.html, data.json and the index link host_<ip>.html for every open
    # port — including a host known ONLY from a _targets_* line (no finding, no
    # service dir). Union inventory hosts in so those links resolve instead of
    # 404ing (the host-side of V-FINDING-5; inventory is _real_host-guarded, so no
    # blank host is reintroduced). (dashboard DEFECT 4.)
    all_hosts = sorted(set(list(model["by_host"].keys()) + list(model["services_per_host"].keys())
                           + list(model["posture"].keys())
                           + [r["host"] for r in model["inventory"]]))
    for host in all_hosts:
        pages.append((f"host_{safe_name(host)}.html", render_host_detail(model, host)))

    # V-FINDING-5: generate a detail page for EVERY service that any page can
    # link. The authoritative link source is the inventory (every open-port
    # (host,port,service) record) — host port×service tables, inventory.html and
    # hosts.html link service_<svc>.html from inventory rows for services that
    # have no findings, no evidence dir, and no services_per_host entry (e.g. an
    # open kerberos/rdp/winrm/mssql port that was never enumerated). Union the
    # inventory services in so those links resolve instead of 404ing.
    all_services = sorted(
        set(model["by_service"].keys())
        | set(model["hosts_per_service"].keys())
        | {svc for svcs in model["services_per_host"].values() for svc in svcs}
        | {r["service"] for r in model["inventory"] if r.get("service")})
    for svc in all_services:
        pages.append((f"service_{safe_name(svc)}.html", render_service_detail(model, svc)))

    # Quick-win wiki pages (service detail pages deep-link to these by category).
    pages.append(("wiki.html", render_wiki_index()))
    for key, page in _WIKI_PAGES.items():
        pages.append((wiki.page_filename(key), render_wiki_page(page)))

    for name, content in pages:
        (out / name).write_text(content, encoding="utf-8")

    # Assets + data. v0.36.24 G2 — _minify_css / _minify_js shrink the two
    # inline-asset templates at write time (comments and structural whitespace
    # only; no semantics change). Measured delta is in
    # docs/research/DASHBOARD-EFFICIENCY-POST-12DEC2026-v0.36.24.md.
    (out / "assets" / "dashboard.css").write_text(_minify_css(CSS_TEMPLATE), encoding="utf-8")
    (out / "assets" / "dashboard.js").write_text(_minify_js(JS_TEMPLATE), encoding="utf-8")
    (out / "assets" / "kb.js").write_text(_minify_js(_render_kb_catalog_js()), encoding="utf-8")
    (out / "data.json").write_text(export_data_json(model), encoding="utf-8")

    # Summary to stdout
    print(f"dashboard: wrote {len(pages)} page(s) + assets to {out}", file=sys.stderr)
    print(f"  hosts: {len(all_hosts)}  services: {len(all_services)}  findings: {len(model['findings'])}", file=sys.stderr)
    print(f"  open:  file://{out.resolve()}/index.html", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
