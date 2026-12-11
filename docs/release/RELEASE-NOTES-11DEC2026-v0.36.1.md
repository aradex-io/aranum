# aranum v0.36.1 release notes

Date: 2026-12-11

## Summary

**aranum v0.36.1** is a patch release focused on two concurrent threads kept
open after v0.36.0 shipped earlier the same day: the DASHBOARD-UX-AUDIT-11DEC2026
"needs plan" sprint and the live-sweep rev3 next-sprint seeds.

No breaking changes. No new dispatchers. Enhancement + fixes only.

## Highlights

### Smart-fuzz introspection for XML-RPC + JSON-RPC enumeration

The two RPC dispatchers (`network/enum-xmlrpc.sh`, `network/enum-jsonrpc.sh`)
now walk every method the endpoint advertises and classify it into
`SAFE / UNSAFE / CRITICAL / UNKNOWN` through a shared regex classifier
(`network/_rpc_classify.sh`), with per-method parameter metadata pulled from
`system.methodSignature` + `system.methodHelp` (XML-RPC) and OpenRPC
`rpc.discover` (JSON-RPC).

- Classification is **boundary-aware**: snake_case + camelCase normalization +
  word-boundary anchoring + a SAFE-literal whitelist, so `eth_blockNumber`
  (contains `lock`), `getSettings` (contains `set`), and `system.methodSignature`
  (contains `sign`) all stay SAFE instead of demoting to UNSAFE on a naive
  substring collision.
- Opt-in invocation under `ARANUM_RPC_INVOKE_SAFE=1` replays SAFE methods only
  (OpenRPC example params preferred when the schema carries one, else `[]`);
  `UNSAFE` / `CRITICAL` / `UNKNOWN` are **never invoked**, flag or no flag —
  preserving OPSEC §9 invariant #1.
- Live-validated against two stdlib stub servers: `SimpleXMLRPCServer` with
  `register_introspection_functions()` + 14 methods (7 SAFE / 2 UNSAFE / 5
  CRITICAL) and `ThreadingHTTPServer` serving a full OpenRPC doc + 10 methods
  (4 SAFE / 2 UNSAFE / 4 CRITICAL). In every live run, zero CRITICAL/UNSAFE
  methods were invoked.
- 11 new regression tests: 65 classifier verdicts in
  `aranumtoolkit/tests/test_rpc_classify.py`, 4 end-to-end dispatcher tests in
  `aranumtoolkit/tests/test_rpc_smart_fuzz.py`.

### Dashboard severity-page KB roll-up (H-6)

The severity-detail pages (`severity_{critical,high,medium,low,info}.html`)
were a flat per-host dump: the same KB class rendered N times for N hosts,
drowning triage in noise. In v0.36.1 they render **one row per KB class**,
with a `Hosts: .10, .11, .22 (+2)` column, a `#` findings count, and an
`<details class="sev-group">` expand control that reveals the original per-
host lines + `evidence_path`.

- Grouping key: KB rule id when the finding was graded by a KB-class-bearing
  rule; fallback is a normalized-line hash (IPs → `<ip>`, long numerics →
  `<n>`) so `Admin$ writable on 10.0.0.<x>` across 20 hosts collapses into
  one class.
- Hero now states both findings count AND class count — "N attributed
  findings across K classes" — so operators see triage shape at a glance.
- Scope-aware: domain-scope group members route through `target_page` so AD
  findings link to the AD page, not a non-existent `host_<domain>.html`;
  run-scope members render as a chip linking to the severity page.

### Dashboard quickwins

- **M-10**: Topnav now carries a `#searchmatches` span fed by `applyFilter`
  — operators see `N / M` row match counts as they type. Nested `.data-inner`
  rows are excluded so expand toggles don't skew the count.
- **M-10 (bonus)**: The search placeholder documents the `>host <ip>` and
  `>svc <name>` quick-jump syntax that was previously undocumented.
- **L-23**: `role=dc` renders as a `chip chip-info` labelled "DC" instead
  of parenthesized plain text — scannable at a glance on host pages.
- **L-24**: `.data-inner` nested tables get `max-width:100%; overflow-x:auto`
  so they stop bleeding on narrow panes (iPad + small-laptop viewports).

### Nexus fingerprint fallback via Server header (rev3 §1)

`network/enum-artifact.sh` lost Nexus 3.99+ fingerprinting when the
`/service/rest/v1/status` body returned empty (anonymous role pared back —
the live-sweep rev3 environment). The dispatcher now falls back to the
`Server: Nexus/3.99.2-01 (COMMUNITY)` header, present on every Nexus
response regardless of auth / endpoint. The JSON check still wins when it
can because it carries the edition.

### Prometheus JMX Exporter cross-check (rev3 §3)

`network/enum-jmx.sh` was built for the classic RMI-registry deployment
(`-Dcom.sun.management.jmxremote.port=…`), but modern bitnami helm charts,
K8s pod annotations, and OpenTelemetry-bridged apps expose JMX via the
Prometheus **JMX Exporter** — a plain HTTP `/metrics` endpoint, not RMI.
The dispatcher now probes `{http,https}://<ip>:<port>/metrics` and emits
`[+] Prometheus JMX Exporter reachable` when the response starts with the
canonical `# TYPE jmx_*` / `# HELP jvm_*` lines, extracting the version from
`jmx_exporter_build_info` when present.

## What's not in this release

- Rev3 seeds §2 (opt-in dispatcher env knob through the sweep driver), §4
  (vendored IPP + telnet fixture Dockerfiles), §5 (`auto-enum.sh --doctor`
  host-dependency preflight) remain deferred — they move into PLAN-005 or a
  dedicated rev3-close-out sprint.
- Dashboard "needs plan" items still open after v0.36.1: H-2 (cross-page
  search with `findings[]` in `data.json`), H-3 (export menu: JSON / SARIF /
  CSV), H-5 (AUTH chip + `DEFAULT_PORTS` synth for credentialed runs), M-13
  (KB panels moved to `assets/kb.js`). These are the next sprint.
- The dashboard-UX audit's "Later" tier: M-15 inbox pagination, M-16 real
  MITRE ATT&CK page, M-18 print stylesheet, full H-8 paths-tooltip-only.

## Verification evidence

- Full dashboard unit suite — 42 tests — green against commit `5b77270`.
- Smart-fuzz dispatcher suite — 11 tests, 5.82 s wall-clock — green against
  commit `09d3644`.
- Live-regenerated the 10DEC2026 live artifact's `goad-enum` sub-dashboard:
  `severity_high.html` dropped from 79 flat rows to 8 class rows (H-6 landed
  as designed).
- Rev3 live-validation evidence for the two fingerprint fallbacks is in
  `docs/research/LIVE-SWEEP-REV3-11DEC2026-report.md`.

## Upgrade notes

No behavior change on the default enumeration path. The only new operator-
facing surface is the opt-in env var `ARANUM_RPC_INVOKE_SAFE=1`, which
remains off by default — set it only when you want the RPC dispatchers to
replay SAFE methods against the target.

## Commits in this release

```
5b77270  enh(network): severity-page KB roll-up + search match counter + DC chip (H-6/M-10/L-23/L-24)
09d3644  enh(network): smart-fuzz XML-RPC + JSON-RPC enumeration via method/parameter introspection
3a60a3c  docs(repo): PLAN-005 — Tier-1 enterprise-attack-surface dispatchers + rev3 close-outs
4241281  enh(network): detect Prometheus JMX Exporter at /metrics alongside the RMI probe
61548c5  fix(network): score Nexus via Server-header banner when /service/rest/v1/status returns empty
```
