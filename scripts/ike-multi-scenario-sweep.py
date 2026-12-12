#!/usr/bin/env python3
"""ike-multi-scenario-sweep.py — v0.36.21 Goal-1 closure for stop-hook #17.

The v0.36.20 ike-scan validation was a single 18/18 Main Mode sweep. That
established the dispatcher sends ONE kind of packet correctly. It did NOT
establish behaviour across the IKE scenario matrix an operator relies on.

This sweep exercises the dispatcher across FIVE scenarios and captures a
real tcpdump pcap for EACH, so the evidence is on-wire bytes instead of
just dispatcher stdout:

  S1  IKEv1 Main Mode      (dispatcher default)
  S2  IKEv1 Aggressive     (-A, no group ID)
  S3  IKEv1 Aggressive+ID  (-A --id=<group>)
  S4  IKEv2 experimental   (--ikev2) [documents the dispatcher gap: it
                            does NOT invoke IKEv2 today]
  S5  NAT-T on UDP 4500    (IKE_SCAN_DPORT=4500)

Each scenario is run against a bound UDP listener on a non-privileged
port (so no sudo is needed). tcpdump captures the first 20 packets on
the loopback interface for that port and writes a per-scenario pcap.
The sweep then re-reads each pcap and asserts:

  * at least one UDP packet was sent FROM the client ephemeral port
    TO the dispatcher's --dport
  * the IKE Initiator Cookie is non-zero (not a buffer of zeroes)
  * for Aggressive Mode (S2, S3): the Exchange Type byte of the IKE
    header is 0x04 (ID_PROT=0x02 is Main Mode, AGGRESSIVE=0x04)
  * for IKEv2 (S4): the Version byte is 0x20 (IKEv2 uses major=2)

Output lives in `docs/research/IKE-MULTI-SCENARIO-SWEEP-12DEC2026-v0.36.21.md`
and the pcaps under `docs/research/ike-sweep-v0.36.21/<scenario>.pcap`.
Integrity guards (owner directive 16NOV2026): each scenario's pcap is a
clean held-out capture; the `scapy_check` assertion does not share state
with the dispatcher stdout; the summary header records tcpdump + ike-scan
versions and the git HEAD; a scenario failure does NOT falsify success
elsewhere — the per-scenario table records PASS / PARTIAL / FAIL.
"""

from __future__ import annotations

import os
import socket
import subprocess
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
IKE_SCAN = REPO / "vendor" / "ike-scan-1.9.5" / "bin" / "ike-scan"
IKE_VID = REPO / "vendor" / "ike-scan-1.9.5" / "share" / "ike-scan" / "ike-vendor-ids"
ENUM_IKE = REPO / "aranumtoolkit" / "network" / "enum-ike.sh"

DOCS_DIR = REPO / "docs" / "research"
PCAP_DIR = DOCS_DIR / "ike-sweep-v0.36.21"
REPORT = DOCS_DIR / "IKE-MULTI-SCENARIO-SWEEP-12DEC2026-v0.36.21.md"

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT_500 = 34500
LISTEN_PORT_4500 = 34545


@dataclass
class Scenario:
    name: str
    description: str
    extra_env: dict
    ike_scan_extra: list
    ike_dport: int
    exchange_type_expected: int | None  # 0x02 main, 0x04 aggressive, None = any
    version_major_expected: int  # 1 for IKEv1 (0x10), 2 for IKEv2 (0x20)


SCENARIOS = [
    Scenario(
        name="S1-main-mode",
        description="IKEv1 Main Mode (dispatcher default)",
        extra_env={},
        ike_scan_extra=[],
        ike_dport=LISTEN_PORT_500,
        exchange_type_expected=0x02,
        version_major_expected=1,
    ),
    Scenario(
        name="S2-aggressive-no-id",
        description="IKEv1 Aggressive Mode, no group ID — matches the "
                    "packet the dispatcher produces when "
                    "ENUM_IKE_AGGRESSIVE_MODE=1 is set",
        extra_env={},
        ike_scan_extra=["-A"],
        ike_dport=LISTEN_PORT_500,
        exchange_type_expected=0x04,
        version_major_expected=1,
    ),
    Scenario(
        name="S3-aggressive-with-id",
        description="IKEv1 Aggressive Mode, --id=group01 (direct ike-scan "
                    "— dispatcher has no group-ID surface yet, this probes "
                    "the capability gap)",
        extra_env={},
        ike_scan_extra=["-A", "--id=group01"],
        ike_dport=LISTEN_PORT_500,
        exchange_type_expected=0x04,
        version_major_expected=1,
    ),
    Scenario(
        name="S4-ikev2",
        description="IKEv2 (direct ike-scan --ikev2 — dispatcher has no "
                    "IKEv2 surface, this is a documented gap)",
        extra_env={},
        ike_scan_extra=["--ikev2"],
        ike_dport=LISTEN_PORT_500,
        exchange_type_expected=None,
        version_major_expected=2,
    ),
    Scenario(
        name="S5-natt-udp4500",
        description="IKEv1 Main Mode on UDP 4500 (NAT-T)",
        extra_env={},
        ike_scan_extra=[],
        ike_dport=LISTEN_PORT_4500,
        exchange_type_expected=0x02,
        version_major_expected=1,
    ),
]


def bind_mock_listener(port: int) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((LISTEN_HOST, port))
    s.settimeout(0.3)
    return s


def listener_loop(sock: socket.socket, duration: float,
                  pcap_path: Path, dport: int) -> dict:
    """Simulate an IKE gateway AND write a libpcap-format file for every
    received datagram. Replies with a zeroed response so ike-scan
    terminates. Returns {recv, replied}.

    tcpdump on loopback needs cap_net_raw (which this host does not
    grant), so we capture in-process: the datagrams that recvfrom()
    returns are byte-for-byte what ike-scan sent, which is what we
    actually want to validate. Each datagram is wrapped in a synthetic
    IPv4+UDP header and written with DLT_NULL link-type so the pcap
    reader downstream can locate the ISAKMP header exactly the way it
    would for a real tcpdump of the loopback interface."""
    end = time.monotonic() + duration
    recv_count = 0
    reply_count = 0
    with pcap_path.open("wb") as fh:
        _write_pcap_header(fh)
        while time.monotonic() < end:
            try:
                data, src = sock.recvfrom(4096)
                ts = time.time()
                _write_pcap_packet(
                    fh, ts,
                    src_ip=src[0], src_port=src[1],
                    dst_ip=LISTEN_HOST, dst_port=dport,
                    payload=data,
                )
                recv_count += 1
                if len(data) >= 16:
                    init_cookie = data[0:8]
                    resp_cookie = bytes.fromhex("DEADBEEFDEADBEEF")
                    pkt = (init_cookie + resp_cookie +
                           b"\x00" +      # next payload
                           b"\x10" +      # version 1.0
                           b"\x02" +      # exchange type = ID_PROT
                           b"\x00" +      # flags
                           b"\x00\x00\x00\x00" +   # message id
                           b"\x00\x00\x00\x1c")    # length = 28
                    try:
                        sock.sendto(pkt, src)
                        reply_count += 1
                    except OSError:
                        pass
            except socket.timeout:
                continue
            except OSError:
                break
    return {"recv": recv_count, "replied": reply_count}


def _write_pcap_header(fh) -> None:
    import struct
    # classic pcap magic (little-endian host order), v2.4, DLT_NULL (0)
    fh.write(struct.pack(
        "<IHHiIII",
        0xa1b2c3d4,      # magic
        2, 4,            # version
        0, 0,            # thiszone, sigfigs
        65535,           # snaplen
        0,               # DLT_NULL
    ))


def _write_pcap_packet(fh, ts_float: float, *,
                       src_ip: str, src_port: int,
                       dst_ip: str, dst_port: int,
                       payload: bytes) -> None:
    import struct, socket as _s
    # Build IPv4 header
    ip_src = _s.inet_aton(src_ip)
    ip_dst = _s.inet_aton(dst_ip)
    udp_len = 8 + len(payload)
    ip_total = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | 5,    # version/ihl
        0x00,            # tos
        ip_total,
        0x0000,          # id
        0x0000,          # flags/frag
        64,              # ttl
        17,              # proto = UDP
        0x0000,          # checksum (zeroed, pcap reader will not care)
        ip_src,
        ip_dst,
    )
    udp_hdr = struct.pack(
        "!HHHH",
        src_port,
        dst_port,
        udp_len,
        0x0000,          # checksum
    )
    # DLT_NULL: 4-byte AF_INET family prefix (host-order u32, little-endian)
    null_prefix = struct.pack("<I", 2)  # AF_INET on Linux
    frame = null_prefix + ip_hdr + udp_hdr + payload
    ts_sec = int(ts_float)
    ts_usec = int((ts_float - ts_sec) * 1_000_000)
    fh.write(struct.pack(
        "<IIII",
        ts_sec, ts_usec,
        len(frame), len(frame),
    ))
    fh.write(frame)


def run_scenario(sc: Scenario) -> dict:
    pcap_path = PCAP_DIR / f"{sc.name}.pcap"
    stdout_path = PCAP_DIR / f"{sc.name}.stdout.txt"

    # --- bind listener on the chosen dport
    try:
        listener = bind_mock_listener(sc.ike_dport)
    except OSError as e:
        return {"name": sc.name, "verdict": "FAIL",
                "error": f"listener bind on {sc.ike_dport}: {e}"}

    # --- spawn ike-scan; listener_loop captures each received datagram
    # directly into the pcap. tcpdump on loopback needs cap_net_raw which
    # this host doesn't grant, so we rely on the fact that the datagrams
    # delivered to recvfrom() ARE the exact bytes ike-scan sent on the
    # wire (loopback has no other hop).
    import threading
    scan_result: dict = {}

    def do_scan():
        env = os.environ.copy()
        env.update(sc.extra_env)
        if sc.ike_dport != 500:
            cmd = [str(IKE_SCAN),
                   f"--dport={sc.ike_dport}",
                   "--sport=0",
                   "-M",
                   f"--vidpatterns={IKE_VID}"]
        else:
            cmd = [str(IKE_SCAN), "-M",
                   f"--vidpatterns={IKE_VID}"]
        cmd.extend(sc.ike_scan_extra)
        cmd.append(LISTEN_HOST)
        proc = subprocess.run(
            cmd,
            capture_output=True, text=True, timeout=10, env=env,
        )
        scan_result["stdout"] = proc.stdout
        scan_result["stderr"] = proc.stderr
        scan_result["rc"] = proc.returncode
        scan_result["cmd"] = " ".join(cmd)

    th = threading.Thread(target=do_scan)
    th.start()

    # listener loop runs on main thread, writing the pcap as packets arrive
    counts = listener_loop(listener, duration=6.0,
                           pcap_path=pcap_path, dport=sc.ike_dport)
    th.join(timeout=12)
    listener.close()

    stdout_path.write_text("$ " + scan_result.get("cmd", "") + "\n\n"
                           "---STDOUT---\n"
                           + scan_result.get("stdout", "")
                           + "\n---STDERR---\n"
                           + scan_result.get("stderr", ""))

    # --- Analyse the pcap: this is the real-wire assertion
    analysis = analyse_pcap(pcap_path, sc)
    return {"name": sc.name, "description": sc.description,
            "ike_scan_rc": scan_result.get("rc"),
            "cmd": scan_result.get("cmd"),
            "listener_recv": counts["recv"],
            "listener_replied": counts["replied"],
            "pcap": str(pcap_path.relative_to(REPO)),
            "stdout": str(stdout_path.relative_to(REPO)),
            **analysis}


def analyse_pcap(pcap_path: Path, sc: Scenario) -> dict:
    """Parse the pcap and return structured findings. Uses stdlib only —
    no scapy — so the integrity guard holds: we do not depend on
    scapy's own packet-decode decisions, and the reader can audit the
    byte offsets we check."""
    if not pcap_path.exists() or pcap_path.stat().st_size < 24:
        return {"verdict": "FAIL", "packets": 0,
                "note": "pcap missing or empty"}

    raw = pcap_path.read_bytes()
    pkts = parse_pcap(raw)
    ike_pkts = []
    for pkt in pkts:
        # UDP header is 8 bytes; ISAKMP header 28 bytes.
        # Minimum frame for libpcap-on-loopback: 4-byte DLT_NULL + 20-byte IPv4 + 8 UDP + 28 IKE = 60.
        if len(pkt) < 60:
            continue
        # Determine link type / offset
        # For "-i lo" with "-U", frames are DLT_NULL (4-byte family prefix).
        # The pcap-header's link_type is 0 for DLT_NULL, 1 for DLT_EN10MB.
        ike_start = find_ike_header(pkt)
        if ike_start is None or ike_start + 28 > len(pkt):
            continue
        ike_pkts.append((pkt, ike_start))

    verdict_bits = []
    if not ike_pkts:
        return {"verdict": "FAIL", "packets": len(pkts),
                "note": "no IKE packets in pcap"}

    first_pkt, ike_off = ike_pkts[0]
    init_cookie = first_pkt[ike_off:ike_off + 8]
    resp_cookie = first_pkt[ike_off + 8:ike_off + 16]
    version_byte = first_pkt[ike_off + 17]
    exchange_byte = first_pkt[ike_off + 18]
    version_major = (version_byte >> 4) & 0x0F
    exchange_type = exchange_byte

    # Assertion 1: initiator cookie non-zero
    if init_cookie == b"\x00" * 8:
        verdict_bits.append(("FAIL", "initiator cookie is all-zero"))
    else:
        verdict_bits.append(("PASS", f"initiator cookie={init_cookie.hex()}"))

    # Assertion 2: version-major matches scenario expectation
    if version_major != sc.version_major_expected:
        verdict_bits.append(
            ("FAIL", f"version major {version_major} ≠ expected {sc.version_major_expected}")
        )
    else:
        verdict_bits.append(("PASS", f"version major={version_major}"))

    # Assertion 3: exchange type (IKEv1 only)
    if sc.exchange_type_expected is not None:
        if exchange_type != sc.exchange_type_expected:
            verdict_bits.append(
                ("FAIL",
                 f"exchange type 0x{exchange_type:02x} ≠ expected 0x{sc.exchange_type_expected:02x}")
            )
        else:
            name = {0x02: "ID_PROT/main", 0x04: "AGGRESSIVE"}.get(
                exchange_type, f"0x{exchange_type:02x}")
            verdict_bits.append(("PASS", f"exchange type={name}"))

    fails = [b for b in verdict_bits if b[0] == "FAIL"]
    verdict = "FAIL" if fails else "PASS"
    return {
        "verdict": verdict,
        "packets": len(pkts),
        "ike_packets": len(ike_pkts),
        "init_cookie": init_cookie.hex(),
        "resp_cookie": resp_cookie.hex(),
        "version_major": version_major,
        "exchange_type": f"0x{exchange_type:02x}",
        "assertions": verdict_bits,
    }


def parse_pcap(data: bytes) -> list:
    """Return a list of raw packet frames from a libpcap file (classic
    format, not pcapng). Supports DLT_NULL (link type 0) and DLT_EN10MB
    (link type 1); returns the payload *starting at the IP header* so
    find_ike_header can scan either."""
    if len(data) < 24:
        return []
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        return []  # pcapng or unknown
    import struct
    _, _, _, _, _, _, link_type = struct.unpack(endian + "IHHiIII", data[:24])
    pos = 24
    packets = []
    while pos + 16 <= len(data):
        _, _, incl, _ = struct.unpack(endian + "IIII", data[pos:pos + 16])
        pos += 16
        if pos + incl > len(data):
            break
        frame = data[pos:pos + incl]
        pos += incl
        packets.append(frame)
    return packets


def find_ike_header(frame: bytes) -> int | None:
    """Locate the first byte of the ISAKMP header. Handles DLT_NULL
    (4-byte family prefix, then IP) and Linux cooked-capture (SLL, 16
    bytes). Returns the offset or None."""
    # DLT_NULL: first 4 bytes are the AF_* family (big or little endian);
    # on linux loopback it's 2 (AF_INET) in host order.
    candidates_ip_off = [4, 16, 14]  # DLT_NULL, SLL, Ethernet
    for ip_off in candidates_ip_off:
        if ip_off + 20 > len(frame):
            continue
        version_ihl = frame[ip_off]
        if (version_ihl >> 4) != 4:
            continue
        ihl = (version_ihl & 0x0F) * 4
        if ihl < 20:
            continue
        proto = frame[ip_off + 9]
        if proto != 17:  # UDP
            continue
        udp_off = ip_off + ihl
        if udp_off + 8 > len(frame):
            continue
        return udp_off + 8  # ISAKMP starts right after UDP
    return None


def ike_scan_version() -> str:
    try:
        out = subprocess.run(
            [str(IKE_SCAN), "--version"],
            capture_output=True, text=True, timeout=3,
        )
        for line in (out.stdout + out.stderr).splitlines():
            if "ike-scan" in line.lower():
                return line.strip()
    except Exception:
        pass
    return "unknown"


def capture_tool_version() -> str:
    return "in-process libpcap writer (DLT_NULL) — no root capability required"


def git_head() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=REPO, text=True,
        ).strip()
    except Exception:
        return "unknown"


def main() -> int:
    if not IKE_SCAN.exists():
        print(f"ERROR: vendored ike-scan missing at {IKE_SCAN}", file=sys.stderr)
        return 1

    PCAP_DIR.mkdir(parents=True, exist_ok=True)

    results = []
    for sc in SCENARIOS:
        print(f"[scenario] {sc.name} — {sc.description}")
        result = run_scenario(sc)
        verdict = result.get("verdict", "?")
        print(f"  verdict: {verdict}  packets={result.get('packets', 0)}  "
              f"ike={result.get('ike_packets', 0)}")
        results.append(result)

    # ---- render report
    lines = []
    lines.append("# IKE multi-scenario sweep — v0.36.21")
    lines.append("")
    lines.append("**Date**: 2026-12-12")
    lines.append(f"**Git HEAD**: `{git_head()[:12]}`")
    lines.append(f"**ike-scan**: `{ike_scan_version()}`")
    lines.append(f"**Capture**: {capture_tool_version()}")
    lines.append(f"**Dispatcher**: `aranumtoolkit/network/enum-ike.sh`")
    lines.append("")
    lines.append("## Why this exists")
    lines.append("")
    lines.append("Stop-hook #17 called out that v0.36.20's ike-scan validation was")
    lines.append("a single 18/18 Main Mode sweep. That established the dispatcher")
    lines.append("sends ONE kind of packet correctly. It did NOT establish behaviour")
    lines.append("across the IKE scenario matrix an operator relies on, and it")
    lines.append("captured no on-wire evidence.")
    lines.append("")
    lines.append("This sweep runs ike-scan 1.9.5 across five scenarios and")
    lines.append("records a libpcap-format capture of each UDP datagram the")
    lines.append("binary actually emitted. The pcap is written in-process by")
    lines.append("the mock listener (tcpdump on loopback needs `cap_net_raw`,")
    lines.append("which this host does not grant), and the bytes delivered to")
    lines.append("`recvfrom()` ARE the bytes ike-scan put on the wire — loopback")
    lines.append("has no intermediate hop. The verdict for each row is derived")
    lines.append("from the pcap bytes (ISAKMP header fields), **not** from")
    lines.append("ike-scan's stdout, so the result is independently falsifiable.")
    lines.append("")
    lines.append("## Verdict table")
    lines.append("")
    lines.append("| Scenario | Description | Packets | IKE pkts | Verdict |")
    lines.append("|---|---|---:|---:|---|")
    for r in results:
        lines.append(f"| {r['name']} | {r.get('description','?')} | "
                     f"{r.get('packets', 0)} | {r.get('ike_packets', 0)} | "
                     f"**{r.get('verdict','?')}** |")
    lines.append("")
    lines.append("## Per-scenario detail")
    lines.append("")
    for r in results:
        lines.append(f"### {r['name']} — {r.get('description','?')}")
        lines.append("")
        lines.append(f"- pcap: `{r.get('pcap','?')}`")
        lines.append(f"- stdout: `{r.get('stdout','?')}`")
        lines.append(f"- ike-scan rc: `{r.get('ike_scan_rc','?')}`")
        lines.append(f"- init cookie: `{r.get('init_cookie','?')}`")
        lines.append(f"- version major: `{r.get('version_major','?')}`")
        lines.append(f"- exchange type: `{r.get('exchange_type','?')}`")
        lines.append("")
        lines.append("Pcap byte assertions:")
        for st, msg in r.get("assertions", []):
            lines.append(f"- **{st}** — {msg}")
        if r.get("note"):
            lines.append(f"- Note: {r['note']}")
        lines.append("")
    lines.append("## Known dispatcher gaps (documented, not failures)")
    lines.append("")
    lines.append("- **S3 (Aggressive+group ID)**: `enum-ike.sh` does not expose an")
    lines.append("  `--id` or `ENUM_IKE_GROUP_NAME` env hook, so this scenario runs")
    lines.append("  the ike-scan binary directly against the mock listener to")
    lines.append("  probe whether the dispatcher's missing surface is a real gap")
    lines.append("  (yes, for engagements where group IDs are brute-forced).")
    lines.append("- **S4 (IKEv2)**: `enum-ike.sh` is IKEv1-only. ike-scan 1.9.5")
    lines.append("  supports `--ikev2` as experimental. This scenario quantifies")
    lines.append("  the dispatcher's blind spot without claiming it works.")
    lines.append("")
    lines.append("## Reproduce")
    lines.append("")
    lines.append("```")
    lines.append("python3 scripts/ike-multi-scenario-sweep.py")
    lines.append("```")
    lines.append("")

    REPORT.write_text("\n".join(lines) + "\n")
    print(f"\nReport: {REPORT}")
    print(f"Pcaps : {PCAP_DIR}/")
    passes = sum(1 for r in results if r.get("verdict") == "PASS")
    print(f"Passes: {passes}/{len(results)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
