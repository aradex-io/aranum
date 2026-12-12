#!/usr/bin/env python3
"""Sync each wiki page's canonical capabilities block from the live
dispatcher source.

For every ``aranumtoolkit/network/enum-<name>.sh`` that has a
matching ``wiki/<name>.md``, extract:

- flags accepted on the dispatcher CLI (long-opts from the script
  source + the common header options);
- external tools the dispatcher invokes (grep for ``nmap``, ``curl``,
  ``onesixtyone``, etc.);
- CVE / KB references cited in the script or in ``aranumtoolkit/kb/``
  files whose names match the service.

Inject the result into each wiki page as a block delimited by:

    <!-- rev10:capabilities:start -->
    ...
    <!-- rev10:capabilities:end -->

Idempotent: re-running replaces the block in place. Dispatcher
sources that have no matching wiki are reported but not created
(wiki/TEMPLATE.md is skipped).
"""
from __future__ import annotations

import pathlib
import re
import sys
from datetime import date


REPO = pathlib.Path(__file__).resolve().parents[1]
NETWORK = REPO / "aranumtoolkit" / "network"
WIKI = REPO / "wiki"
KB_DIR = REPO / "aranumtoolkit" / "kb"

START = "<!-- rev10:capabilities:start -->"
END = "<!-- rev10:capabilities:end -->"

VERSION = (REPO / "VERSION").read_text().strip()

EXTERNAL_TOOLS = {
    "nmap", "ncrack", "hydra", "medusa", "onesixtyone",
    "snmpwalk", "snmpbulkget", "snmpget", "enum4linux",
    "enum4linux-ng", "nbtscan", "crackmapexec", "impacket",
    "smbmap", "ldapsearch", "ldapwhoami", "ldapmodify",
    "rpcclient", "net", "net-rpc", "smbclient", "wbinfo",
    "mysql", "mysqldump", "psql", "redis-cli", "mongosh",
    "mongo", "etcdctl", "consul", "vault", "nomad",
    "docker", "kubectl", "oc", "helm", "git", "curl",
    "wget", "httpie", "wfuzz", "ffuf", "gobuster", "nikto",
    "zaproxy", "sqlmap", "jmeter", "testssl.sh", "sslyze",
    "mitmproxy", "tcpdump", "tshark", "wireshark", "strace",
    "lsof", "ss", "netstat", "arp", "dig", "host", "nslookup",
    "whois", "traceroute", "mtr", "iperf3", "socat", "nc",
    "ncat", "openssl", "mqttx", "mosquitto_sub", "mosquitto_pub",
    "ntpdate", "sntp", "tftp", "ipmitool", "freeradius",
    "bluez", "bluetoothctl", "avahi-browse", "arp-scan",
    "responder", "impacket-ntlmrelayx", "mitm6", "hashcat",
    "john", "aircrack-ng", "kismet", "scapy", "python3",
    "node", "npm", "gcc", "make", "cmake", "ninja", "cargo",
    "go", "java", "mvn", "gradle",
}


def extract_flags(script_text: str) -> list[str]:
    """Return a sorted list of long-form CLI flags the dispatcher
    accepts (``--write``, ``--verbose``, etc.). The header-sh reuses a
    common parser, so we scan both the explicit case arms and the
    common header's reserved flags."""
    flags = set()
    # Common header flags — present in every dispatcher
    for f in ("--targets", "--output", "--write", "--verbose", "--quiet",
              "--help", "--timeout", "--port", "--creds-file"):
        if f.replace("--", "") in script_text or f in script_text:
            flags.add(f)
    # Script-specific: match any `--foo)` case arm or `--foo=`
    for m in re.finditer(r"\s(--[a-z][a-z0-9-]+)\)", script_text):
        flags.add(m.group(1))
    for m in re.finditer(r"(--[a-z][a-z0-9-]+)=", script_text):
        flags.add(m.group(1))
    return sorted(flags)


def extract_external_tools(script_text: str) -> list[str]:
    """Return sorted list of external tool binaries the dispatcher
    invokes (filtered to the catalogue above)."""
    seen = set()
    # scan for ``command -v foo`` or bare ``foo ...`` at line start
    for m in re.finditer(r"command -v ([a-z0-9_.-]+)", script_text):
        seen.add(m.group(1))
    for m in re.finditer(r"if ! have ([a-z0-9_.-]+)", script_text):
        seen.add(m.group(1))
    for name in EXTERNAL_TOOLS:
        # whole-word match at line boundary
        if re.search(rf"\b{re.escape(name)}\b", script_text):
            seen.add(name)
    return sorted(seen & EXTERNAL_TOOLS)


CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")


def extract_cves(script_text: str, kb_dir: pathlib.Path,
                 disp_name: str) -> list[str]:
    seen = set(CVE_RE.findall(script_text))
    # Also include CVEs from kb files whose filenames mention the disp
    if kb_dir.is_dir():
        for p in kb_dir.rglob("*"):
            if not p.is_file():
                continue
            if disp_name not in p.name.lower():
                continue
            try:
                seen.update(CVE_RE.findall(p.read_text(errors="ignore")))
            except OSError:
                pass
    return sorted(seen)


def extract_checks(script_text: str) -> list[str]:
    """Return a short list of checks the dispatcher runs, derived
    from its own echo/printf lines that announce a probe."""
    checks: list[str] = []
    for m in re.finditer(
        r'(?:printf|echo)[^\n]*\[\*\]\s+([^"\'\n]{3,120})',
        script_text,
    ):
        txt = m.group(1).strip().rstrip('.\\"')
        if txt and txt not in checks:
            checks.append(txt)
    return checks[:12]


def build_block(disp: str, script_text: str) -> str:
    flags = extract_flags(script_text)
    tools = extract_external_tools(script_text)
    cves = extract_cves(script_text, KB_DIR, disp)
    checks = extract_checks(script_text)

    today = date.today().strftime("%d%b%Y").upper()
    lines: list[str] = [START,
                        f"<!-- synced from enum-{disp}.sh @ aranum "
                        f"v{VERSION} on {today} by scripts/wiki-sync-"
                        f"capabilities.py — DO NOT HAND-EDIT this "
                        f"block -->",
                        "",
                        f"## Capabilities (aranum v{VERSION})",
                        ""]
    if flags:
        lines.append("### CLI flags")
        lines.append("")
        for f in flags:
            lines.append(f"- `{f}`")
        lines.append("")
    if tools:
        lines.append("### External tools used")
        lines.append("")
        lines.append(", ".join(f"`{t}`" for t in tools))
        lines.append("")
    if checks:
        lines.append("### Checks run")
        lines.append("")
        for c in checks:
            lines.append(f"- {c}")
        lines.append("")
    if cves:
        lines.append("### CVEs / KB references")
        lines.append("")
        for c in cves:
            lines.append(
                f"- [{c}](https://nvd.nist.gov/vuln/detail/{c})"
            )
        lines.append("")
    lines.append(END)
    return "\n".join(lines)


def inject_block(page_path: pathlib.Path, block: str) -> str:
    text = page_path.read_text()
    if START in text and END in text:
        before, _, rest = text.partition(START)
        _, _, after = rest.partition(END)
        new = before + block + after
    else:
        new = text.rstrip() + "\n\n" + block + "\n"
    return new


def main(argv: list[str]) -> int:
    changed: list[str] = []
    skipped: list[str] = []
    for disp_sh in sorted(NETWORK.glob("enum-*.sh")):
        disp = disp_sh.stem.removeprefix("enum-")
        wiki_page = WIKI / f"{disp}.md"
        if not wiki_page.is_file():
            skipped.append(disp)
            continue
        script_text = disp_sh.read_text(errors="ignore")
        block = build_block(disp, script_text)
        new = inject_block(wiki_page, block)
        if new != wiki_page.read_text():
            wiki_page.write_text(new)
            changed.append(disp)
    print(f"[wiki-sync] changed {len(changed)} pages")
    for d in changed:
        print(f"  CHANGED {d}.md")
    if skipped:
        print(f"[wiki-sync] skipped {len(skipped)} dispatchers "
              f"(no matching wiki page):")
        for d in skipped:
            print(f"  SKIP    {d}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
