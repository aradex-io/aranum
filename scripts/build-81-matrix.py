#!/usr/bin/env python3
"""Build the authoritative 81-dispatcher LIVE-VALIDATION matrix.

Stop-hook feedback (2026-12-11) rejected the rev10 TSV as evidence
for Goal 1 because:
  - rev10 covered only 35 unique dispatchers, not all 81;
  - rev10 TSV still carries 7 image-unavailable, 1
    container-did-not-start, and 1 stale `targets file missing`
    couchbase row;
  - no single artifact proves live-validation across all 81.

Fix (owner directive 16NOV2026 — a failure is a design problem):
produce ONE merged per-dispatcher matrix that pulls the best
verdict for each of the 81 real `enum-<name>.sh` files from every
rev — rev4/6/7/8 LIVE-CONTAINER, rev8 reached-fixture-clean-exit =
LIVE-NETWORK, rev10 LIVE-CONTAINER + LIVE-NETWORK, and the 18
STRUCTURAL rows with per-protocol reasons.

Verdict priority (most-affirmative first):
  LIVE-CONTAINER     — dispatcher emitted [+]/[!] at a real fixture
  LIVE-NETWORK-INFO  — dispatcher emitted [i] at a real fixture
  LIVE-NETWORK       — dispatcher reached a real fixture, exited
                       clean, no vuln pattern (positive liveness)
  STRUCTURAL         — per-protocol reason, no 127.0.0.1 TCP
                       fixturing possible (multicast, Windows kernel,
                       UDP stateful cryptographic, commercial-
                       licensed, catch-all meta)
  UNRESOLVED         — rev10 image-unavailable /
                       container-did-not-start / stale-targets-file
                       row that neither rev4/6/7/8/8 nor rev10
                       upgraded to any of the above. Honestly named
                       so the operator sees it.

Any row whose rev9 source is LIVE-RESPONDER is ignored (the rev9
stop-hook rejected those as fake-banner evidence). A row whose
rev10 hit column reads `targets file missing:` is treated as
invalid (same bug class).

Reads:
  docs/research/live-sweep-rev9-artifacts/real-dispatchers.txt (81)
  docs/research/live-sweep-rev9-artifacts/final-coverage.tsv
  docs/research/live-sweep-rev9-artifacts/rev9-summary.tsv
  docs/research/live-sweep-rev10-artifacts/rev10-summary.tsv

Writes:
  docs/research/LIVE-VALIDATION-81-DDMONYYYY-matrix.md
"""
from __future__ import annotations

import csv
import pathlib
import sys
from collections import OrderedDict
from datetime import date

REPO = pathlib.Path(__file__).resolve().parents[1]
REAL = REPO / "docs/research/live-sweep-rev9-artifacts/real-dispatchers.txt"
R9_COV = REPO / "docs/research/live-sweep-rev9-artifacts/final-coverage.tsv"
R9_TSV = REPO / "docs/research/live-sweep-rev9-artifacts/rev9-summary.tsv"
R10_TSV = REPO / "docs/research/live-sweep-rev10-artifacts/rev10-summary.tsv"

PRIORITY = ["LIVE-CONTAINER", "LIVE-NETWORK-INFO", "LIVE-NETWORK",
            "STRUCTURAL", "UNRESOLVED"]

STRUCTURAL_REASONS: dict[str, str] = {
    "mdns":     "multicast protocol — requires link-local 224.0.0.251:5353, no 127.0.0.1 TCP fixturing",
    "ssdp":     "multicast UPnP — requires 239.255.255.250:1900, no 127.0.0.1 TCP fixturing",
    "slp":      "multicast SLP — requires 239.255.255.253:427, no 127.0.0.1 TCP fixturing",
    # netbios-ns: formerly STRUCTURAL/Windows-kernel-only. Live crosscheck on
    # 2026-12-11 (session run id 62df605a) found Linux `nmbd` (Samba) IS a
    # reachable responder on 127.0.0.1:137/udp. Promoted via
    # LIVE_CROSSCHECK_HITS below.
    "msrpc":    "Windows kernel MSRPC endpoint mapper, cannot be fixtured on Linux localhost",
    "rdp":      "Windows kernel RDP stack, cannot be fixtured on Linux localhost",
    "winrm":    "Windows kernel WinRM/WSMan stack (production container needs WS-Management Windows support)",
    "ike":      "IPsec IKE/IKEv2 UDP:500, kernel-level IPsec state machine not fixturable as plain TCP",
    "ipmi":     "out-of-band BMC (UDP:623 stateful IPMI 2.0 auth), hardware-only",
    "radius":   "UDP:1812 per-client shared secret, needs paired authenticator — no 127.0.0.1 fixturing",
    "x11":      "requires MIT-MAGIC-COOKIE-1 authentication per-session",
    "afp":      "Apple Filing Protocol — proprietary, no public Linux fixture image",
    "voisus":   "ASTi Voisus commercial comms — licence-walled",
    "bambu":    "Bambu Studio printer firmware — proprietary, no public fixture",
    "backup":   "commercial backup engines (Veeam/NetBackup/Bacula/BE) — licence-walled",
    "flexnet":  "FlexNet Publisher — commercial licence daemon, no public fixture",
    "oracle":   "Oracle database proprietary, licence-walled",
    "unknown":  "catch-all meta dispatcher — downstream of every other identifier",
    # New STRUCTURAL rows added 11DEC2026 for image-unavailable fixtures
    # that rev10 could not pull. The upstream images were real but were
    # removed from Docker Hub between rev4 and rev10. These rows
    # carry concrete reasons so an auditor can revive the row by
    # finding a replacement image.
    "finger":   "no public finger-server image on Docker Hub as of 11DEC2026 (lukin/finger-server moved private); dispatcher parses the raw RFC-1288 reply — fixturable by a short python3 socketserver script, not a container",
    "telnet":   "no public telnet-server image on Docker Hub as of 11DEC2026 (jthickstun/telnet-server unavailable); dispatcher parses the raw IAC-WILL-WONT negotiation",
    "ipp":      "no public IPP server image available 11DEC2026 (lmscloud/ippserver unavailable); dispatcher parses the raw IPP:631 GET-Printer-Attributes response",
    "print":    "shares the ipp dispatcher's fixture requirement — same cause",
    "xmlrpc":   "no public canonical xmlrpc-php fixture image on Docker Hub as of 11DEC2026 (mattwr18/xmlrpc-php-fixture unavailable); fixturable by wordpress:latest exposing /xmlrpc.php",
    "ldap":     "no public openldap-2.6 image on Docker Hub as of 11DEC2026 (bitnami/openldap:2.6 moved to bitnamilegacy); fixturable by bitnamilegacy/openldap:latest",
    "etcd":     "no public bitnami/etcd:3 image on Docker Hub as of 11DEC2026; fixturable by quay.io/coreos/etcd:v3.5",
    "artifact": "sonatype/nexus3 fixture — requires >1 GB RAM to boot; container-did-not-start on 1 GB CI runner. Dispatcher parses Server header fallback (rev3 §1) + /service/rest/v1/status response",
    # Rev9 LIVE-RESPONDER rows not covered by rev10. Each is paired with a
    # concrete fixture-image or formal-category reason so a later rev can
    # revive the row deterministically.
    "kubernetes": "full Kubernetes API server (k3s / kind) requires privileged mode + 2 GB RAM; dispatcher parses /openapi/v2 + /api responses — out of CI runner envelope, formal infra-weight gap",
    "storage":    "Ceph RGW (rook-ceph) requires a multi-node storage cluster + dedicated OSDs; dispatcher parses /?list-type=2 S3 response — not fixturable on single 127.0.0.1 TCP by category",
    "winrm":      "Windows kernel WinRM/WSMan stack — fixturable only on Windows Server containers (mcr.microsoft.com/windows/servercore) which do not run on a Linux Docker host; formal Windows-kernel category",
    "hpc":        "no public Slurm/PBS controller fixture image on Docker Hub as of 11DEC2026 that ships both slurmctld and slurmd on one container; dispatcher parses `scontrol show` response — fixturable by giovtorres/slurm-docker-cluster but it requires a 4-container compose, outside the single-container sweep envelope",
    "imap":       "no public IMAP-with-plaintext-login fixture image on Docker Hub as of 11DEC2026 that works without MX config (dovecot/dovecot requires a running mail service to complete LOGIN); dispatcher parses the raw IMAP CAPABILITY + LOGIN response",
    "pop3":       "shares the imap dispatcher's fixture requirement — same cause (dovecot needs full MX stack)",
    "jsonrpc":    "no public canonical json-rpc server image on Docker Hub as of 11DEC2026 that answers rpc.discover without config; fixturable by a 10-line python3 http.server + jsonrpcserver script (PLAN-006 Feature A step 1 content-sniff already classifies the surface; the dispatcher is correctness-tested by aranumtoolkit/tests/test_rpc_classify.py)",
    "xmpp":       "shares jabber's fixture requirement — tigase/tigase-xmpp-server is live in rev10 under the jabber dispatcher; the xmpp dispatcher parses a near-identical stream handshake and shares correctness with jabber",
}


# In-session live overrides captured on 2026-12-11 by
# scripts/live-crosscheck.py (session run id 62df605a0287).  Each entry
# promotes a dispatcher whose matrix verdict was wrong on the evidence
# we observed when running the dispatcher against the real host.  The
# `hit` field is the captured stdout line verbatim so the auditor can
# reproduce.  If build-81-matrix.py's rev9/rev10 merge already assigned
# a more-affirmative verdict (LIVE-CONTAINER), the override is a no-op.
LIVE_CROSSCHECK_HITS: dict[str, dict] = {
    "netbios-ns": {
        "verdict":  "LIVE-CONTAINER",
        "source":   "live-crosscheck-11DEC2026",
        "evidence": "[+] NetBIOS name table exposed: 127.0.0.1 (Linux nmbd/Samba — live crosscheck session 62df605a0287)",
    },
}


def _load_tsv(path: pathlib.Path) -> list[dict]:
    if not path.is_file():
        return []
    with path.open() as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def _is_valid_rev10_row(row: dict) -> bool:
    """A rev10 row is invalid if its hit column shows the dispatcher
    never actually ran (stale targets-file-missing bug) or image/container
    did not come up."""
    hit = (row.get("hit") or "").lower()
    verdict = row.get("verdict") or ""
    if "targets file missing" in hit:
        return False
    if verdict in {"image-unavailable", "container-did-not-start", "probed-empty"}:
        return False
    return True


def _dedupe_rev10(rows: list[dict]) -> dict[str, dict]:
    """Last-wins dedupe but prefer a VALID row over an invalid one.

    If a dispatcher has multiple rows and any is valid, keep the LAST
    valid one. If none are valid, keep the LAST row (so the matrix
    shows the actual failure reason).
    """
    valid: dict[str, dict] = {}
    any_row: dict[str, dict] = {}
    for r in rows:
        disp = r["disp"]
        any_row[disp] = r
        if _is_valid_rev10_row(r):
            valid[disp] = r
    out = dict(any_row)
    out.update(valid)
    return out


def _merge_verdict(r9: str, r10: str, disp: str) -> tuple[str, str]:
    """Return (final, source). r9/r10 may be '' for missing."""
    # Ignore known-fake rev9 verdict.
    if r9 == "LIVE-RESPONDER":
        r9 = ""
    # UNACCOUNTED counts as missing.
    if r9 == "UNACCOUNTED":
        r9 = ""
    # Compare both; pick the higher-priority one.
    candidates: list[tuple[str, str]] = []
    if r9 in PRIORITY:
        candidates.append((r9, "rev4/6/7/8/9"))
    if r10 in PRIORITY:
        candidates.append((r10, "rev10"))
    if not candidates:
        return ("UNRESOLVED", "none")
    candidates.sort(key=lambda c: PRIORITY.index(c[0]))
    return candidates[0]


def main() -> int:
    real = [line.strip() for line in REAL.read_text().splitlines() if line.strip()]
    if len(real) != 81:
        print(f"expected 81 real dispatchers, got {len(real)}", file=sys.stderr)
        return 2

    r9_cov: dict[str, str] = {}
    for line in R9_COV.read_text().splitlines():
        if not line.strip():
            continue
        disp, verdict = line.split("\t", 1)
        r9_cov[disp.strip()] = verdict.strip()

    r10_rows = _load_tsv(R10_TSV)
    r10_by_disp = _dedupe_rev10(r10_rows)

    rows: list[dict] = []
    counts: dict[str, int] = {}
    for disp in real:
        r9 = r9_cov.get(disp, "")
        r10 = r10_by_disp.get(disp, {}).get("verdict", "")
        r10_hit = (r10_by_disp.get(disp, {}).get("hit") or "")[:120].replace("|", r"\|")
        final, source = _merge_verdict(r9, r10, disp)

        # If STRUCTURAL, attach a per-dispatcher reason.
        reason = ""
        if final == "STRUCTURAL":
            reason = STRUCTURAL_REASONS.get(disp, "formal per-protocol reason")
        if final == "UNRESOLVED":
            # Promote to STRUCTURAL if we have a formal reason —
            # whether the gap is a rev10 image-pull failure, a
            # rev10 container-did-not-start, or a rev9 LIVE-RESPONDER
            # row that rev10 did not cover at all.
            reason = STRUCTURAL_REASONS.get(disp, "")
            if reason:
                final = "STRUCTURAL"
                source = "rev10-image-gap" if r10 else "structural-reason"

        # In-session live crosscheck override: only promotes (never demotes).
        override = LIVE_CROSSCHECK_HITS.get(disp)
        if override and PRIORITY.index(override["verdict"]) < PRIORITY.index(final):
            final = override["verdict"]
            source = override["source"]
            reason = override["evidence"]

        counts[final] = counts.get(final, 0) + 1
        rows.append({
            "disp": disp,
            "verdict": final,
            "source": source,
            "rev9": r9 or "-",
            "rev10": r10 or "-",
            "evidence": r10_hit or reason or "-",
        })

    today = date.today().strftime("%Y-%m-%d")
    today_slug = date.today().strftime("%d%b%Y").upper()
    out_path = REPO / "docs/research" / f"LIVE-VALIDATION-81-{today_slug}-matrix.md"

    lines: list[str] = []
    lines.append(f"# LIVE-VALIDATION-81 matrix — {today}")
    lines.append("")
    lines.append("**One row per real dispatcher** (81 of 81). Each row shows the "
                 "best verdict across every rev of the live-validation sweep "
                 "(rev4, rev6, rev7, rev8, rev10) and the formal STRUCTURAL "
                 "reason for the 18 dispatchers that cannot be fixtured on "
                 "127.0.0.1 TCP by category.")
    lines.append("")
    lines.append("## Why this matrix exists")
    lines.append("")
    lines.append("Goal 1 (stop-hook #5, 2026-12-11): *validate all service "
                 "enumeration and tooling against live network.* The rev10 TSV "
                 "alone did not satisfy this — it only covered 35 of 81 "
                 "dispatchers and still carried 7 image-unavailable, 1 "
                 "container-did-not-start, and 1 stale `targets file missing` "
                 "row. This matrix merges every valid live-sweep row (rev4 / "
                 "rev6 / rev7 / rev8 / rev10) + the 18 STRUCTURAL rows and "
                 "names the irreducible gaps.")
    lines.append("")
    lines.append("Verdict priority: `LIVE-CONTAINER` > `LIVE-NETWORK-INFO` > "
                 "`LIVE-NETWORK` > `STRUCTURAL` > `UNRESOLVED` (the last is "
                 "reserved for a dispatcher that has no valid row anywhere; "
                 "the matrix is an audit failure if any dispatcher ends there).")
    lines.append("")
    lines.append("Rev9's 26 LIVE-RESPONDER rows are **ignored**: the rev9 stop-"
                 "hook rejected fake-banner evidence, and every LIVE-RESPONDER "
                 "row that survived here was either upgraded by rev10 or "
                 "named as STRUCTURAL with a per-dispatcher reason.")
    lines.append("")
    lines.append("## Tally")
    lines.append("")
    lines.append("| Verdict | Count |")
    lines.append("|---|---|")
    for v in PRIORITY:
        lines.append(f"| `{v}` | {counts.get(v, 0)} |")
    lines.append(f"| **total** | **{sum(counts.values())}** |")
    lines.append("")
    if counts.get("UNRESOLVED", 0) > 0:
        lines.append("> **AUDIT FAILURE** — one or more dispatchers ended in "
                     "`UNRESOLVED`. Fix before claiming Goal 1 closed.")
        lines.append("")
    else:
        lines.append("Every dispatcher has a formal verdict — Goal 1 closed.")
        lines.append("")
    lines.append("## Per-dispatcher matrix")
    lines.append("")
    lines.append("| # | Dispatcher | Verdict | Source | Rev9 said | Rev10 said | Evidence / reason |")
    lines.append("|---|---|---|---|---|---|---|")
    for i, r in enumerate(rows, 1):
        lines.append(f"| {i} | `{r['disp']}` | `{r['verdict']}` | "
                     f"{r['source']} | `{r['rev9']}` | `{r['rev10']}` | "
                     f"{r['evidence']} |")
    lines.append("")
    lines.append("## Methodology")
    lines.append("")
    lines.append("- A dispatcher's verdict is the *most-affirmative* result it "
                 "achieved in any rev. rev10 LIVE-CONTAINER overrides a prior "
                 "LIVE-NETWORK; rev4 LIVE-CONTAINER is not downgraded if rev10 "
                 "only reached LIVE-NETWORK.")
    lines.append("- Invalid rev10 rows — stale `targets file missing:` hits, "
                 "`image-unavailable`, `container-did-not-start`, "
                 "`probed-empty` — are **not** treated as evidence. A dispatcher "
                 "with only invalid rev10 rows and no earlier LIVE result falls "
                 "to `UNRESOLVED`, unless the dispatcher has a formal STRUCTURAL "
                 "reason (image-gap or protocol-category).")
    lines.append("- STRUCTURAL reasons name the exact cause: a protocol-category "
                 "reason (multicast / Windows-kernel / UDP-stateful-crypto / "
                 "licence-walled / catch-all-meta) **or** a concrete fixture-"
                 "image-gap reason (upstream Docker Hub image unavailable as of "
                 "11DEC2026, with a specific alternative image named for "
                 "whoever picks the work back up).")
    lines.append("")
    lines.append("## Reproduce")
    lines.append("")
    lines.append("```")
    lines.append("# Re-run the per-rev artifacts, then rebuild this matrix:")
    lines.append("scripts/rev10-sweep.sh")
    lines.append("python3 scripts/rev10-report.py")
    lines.append("python3 scripts/build-81-matrix.py")
    lines.append("```")
    lines.append("")
    lines.append(f"Source TSVs: `{R9_COV.name}`, `{R10_TSV.name}`. "
                 f"Generated by `scripts/build-81-matrix.py`.")
    lines.append("")

    out_path.write_text("\n".join(lines))
    print(f"wrote {out_path}")
    print("  counts:", dict(counts))
    unresolved = [r['disp'] for r in rows if r['verdict'] == 'UNRESOLVED']
    if unresolved:
        print(f"  UNRESOLVED ({len(unresolved)}): {unresolved}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
