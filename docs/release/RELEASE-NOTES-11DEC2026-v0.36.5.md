# aranum v0.36.5 — 2026-12-11

Fifth patch in the 11DEC2026 release train. Closes the M-18 print
stylesheet audit item (one of the three remaining "Later" deferrals),
extends live-container validation to four new dispatchers (cassandra,
rabbitmq, zookeeper, nats) via a scope-expansion rev7 sweep, and
cleans up the PLAN-004 heading mismatch noticed during the freshness
pass.

## Highlights

### Dashboard — M-18 landed (print stylesheet)

`network/report-dashboard.py` now ships a `@media print { ... }` block
inside its CSS template. Before this release, printing a dark-theme
dashboard produced either a wall of black (saturated ink) or a mess of
hidden collapsed sections. v0.36.5 gives operators a clean, white-paper
printable version of every page:

- Dark-theme vars are overridden inside `@media print`: `--bg` goes to
  `#ffffff`, `--text` to `#000000`, chip and link colors switch to
  print-safe palettes. One stylesheet, no per-page print mode toggle.
- Interactive chrome is hidden: `.topnav`, `.navtools`, `.expand-btn`,
  `.copybtn`, `#exportbtn`, search dropdown, export dropdown, scrollbar
  helpers, and any `button.sr-only` all disappear.
- Severity chips (`.chip-critical`, `-high`, `-medium`, `-low`,
  `-info`, `-auth`, `-host`) keep their shape with solid pastel fills
  (`-webkit-print-color-adjust: exact`); chips still read as chips on
  paper.
- Collapsed `<details>` is forced open (`details > * { display: block
  !important; }`), so the printed artifact mirrors the "everything
  expanded" state — no section hides behind a chevron.
- `.data` tables and `tr`/`thead`/`tbody` carry `page-break-inside:
  avoid`, headings carry `page-break-after: avoid`, so multi-page
  prints don't orphan rows or sever a table from its header.
- Links print as blue underlines; the WebKit `<details>` marker is
  suppressed in print.

Regression coverage: 5 new `TestPrintStylesheetM18` cases, all green.

### Live-network validation — rev7 (4 new dispatchers scored live)

Rev7 extends live-container coverage to four dispatchers that rev4
could not score because the fixture catalog did not include them:

| Dispatcher | Fixture | Rev7 outcome |
|---|---|---|
| `enum-cassandra.sh` | `cassandra:4.0` on 9042/tcp | `[+] Cassandra CQL native-transport responds: 127.0.0.1:9042 — proto=v5 cql=3.4.5` |
| `enum-rabbitmq.sh`  | `rabbitmq:3-management` on 15672/tcp | `[!] CRITICAL: RabbitMQ http://127.0.0.1:15672/api/overview returns 200 with guest/guest` |
| `enum-zookeeper.sh` | `zookeeper:3.8` + `ZOO_CFG_EXTRA="4lw.commands.whitelist=*"` on 2181/tcp | `[+] Zookeeper reachable (ruok=imok)`, `[+] 4LW exposed`, `[+] config exposed (HIGH-VALUE)` |
| `enum-nats.sh`      | `nats:latest` on 4222/tcp | `[+] NATS INFO banner on 127.0.0.1:4222` |

Live-validated dispatcher count is **now 24/37** at v0.36.5:

- Rev4 (18AUG-era, rebuilt 11DEC2026): 20 live rows
- Rev6 (11DEC2026): 4 rev5-gap closures (giop, mqtt, snmp, ftp)
- Rev7 (this release): 4 new scope-expansion rows (cassandra,
  rabbitmq, zookeeper, nats)

The remaining 13 dispatchers (mostly SCADA/OT —
`enum-s7.sh`/`enum-modbus.sh`/`enum-bacnet.sh`/`enum-dnp3.sh`/`enum-opcua.sh`
— plus specialty `enum-voisus.sh`/`enum-backup.sh` and a few niche
RPC/DB) still lack a live-container row. (This paragraph originally
also named `enum-chef.sh`, a planned Chef-infrastructure dispatcher
that was never shipped — the aranum-provisioner use case it was
intended for folded into `enum-platform.sh` instead. Corrected
11DEC2026 by the v0.36.14 page-walkthrough audit.) Rev8 scope: find
or build the missing fixtures, or formalize "no public fixture
available" in the per-dispatcher README matrix.

Full details in `docs/research/LIVE-SWEEP-REV7-11DEC2026-report.md`.

### PLAN-004 §A.3 naming cleanup

During the 11DEC freshness pass we caught PLAN-004 §A.3 still citing
the originally-proposed name `enum-backup-engine.sh`. Implementation
folded the three new vendor families (Bacula, BackupExec, NDMP) into
the pre-existing `network/enum-backup.sh` rather than shipping a new
file. The CHANGELOG (v0.36.0) and the on-disk dispatcher already
reflect that. The plan heading now does too, with a Naming note so
the audit trail stays readable.

## Audit status after v0.36.5

The DASHBOARD-UX-AUDIT-11DEC2026 originally listed 24 findings. After
v0.36.5:

- **21 landed**: all critical + high (H-1 .. H-9), all medium except
  M-15 and M-16, all low except the explicit "Later" tier.
- **3 explicit scope deferrals**: **M-15** (virtualized inbox — only
  material above ~2000 findings, not worth the complexity yet), **M-16**
  (ATT&CK rollup page — pending a product-shape decision), and **H-8
  full** (path tooltip on every page — half-landed via H-8 partial, full
  coverage is a mechanical sweep for the next audit).

The audit is effectively closed; the next dashboard pass will be a
fresh audit against the v0.36.5+ generator rather than more backlog
grinding on this document.

## Upgrade notes

- No CLI flag changes. No schema changes. No breaking changes.
- The print stylesheet is additive: unprinted pages render byte-stable
  against v0.36.4.

## Full CHANGELOG

See `[v0.36.5] — 2026-12-11` in `CHANGELOG.md`.

## Install / upgrade

```bash
git -C aranum pull --ff-only
git -C aranum checkout v0.36.5
```

## Regression suite

Full `aranumtoolkit/tests/` suite at release time: **893 passed, 1
skipped, 202 subtests passed** in 594 s. New regression tests this
release: `TestPrintStylesheetM18` (5 cases). All prior audit-item
tests (`TestEvidenceBaseM14`, `TestExportMenuH3`, `TestAuditQuickwinsL20L22`,
`TestCrossPageSearchH2`, `TestKbCatalogLazyLoad`, `TestAuthInventorySynth`,
`TestMqttProbe`) remain green.
