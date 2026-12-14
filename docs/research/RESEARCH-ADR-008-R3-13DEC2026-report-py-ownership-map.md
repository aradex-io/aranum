# R3 -- report.py / report-dashboard.py ownership map (ADR-008 prep)

Scope: factual contract of `aranumtoolkit/network/report.py` (3964 lines) and
`aranumtoolkit/network/report-dashboard.py` (5580 lines), plus an additive
integration path for the S1 `[RESULT]` envelope. Both files read in the sections
that matter and probed empirically. Neither file edited; nothing committed.
Probe trees and scripts: `/tmp/adr008-prep/probe/{A,B,C,dashB}`, `_probe_classify.py`, `_probe2.py`.

All line numbers are from the files as of this session (`report.py` mtime Dec 12 16:55,
`report-dashboard.py` mtime Dec 13 04:51).

---------------------------------------------------------------------------
## 0. Verdict on C-08 / C-09 / C-10, and what ADR-007 actually cites

| Defect | Where ADR-007 says it | Verified reality |
|---|---|---|
| C-08 | §2.10 L180: "`report.py` is then invoked on `enum.log` the same way it is today." Also §2.8 L150: `parse_result_line` "is called on every line of the collector output" in report.py. | CONFIRMED. `report.py` takes a directory (`ap.add_argument("out_dir")`, report.py:3775; `is_dir()` check 3788-3790, rc=2 otherwise). It never opens a lone log file. Writes `findings.json`, never `data.json`. |
| C-09 | §2.8 L152: "The `data.json` surface gains one new top-level key", attributed to report.py. | CONFIRMED. `data.json` is written only at report-dashboard.py:5570 via `export_data_json` (2784-2866). report.py contains no `data.json` string. |
| C-10 | §2.3 L43 grammar has no host/run/invocation field; §2.8 L165 requires a warning per `(host, collector)`. | CONFIRMED. No finding in report.py carries a collector slug (grep `collector` in report.py hits only comments + `_AUTH_OUTCOME_BY_STATUS["COLLECTOR_ERR"]`, 2801). A merged log gives no way to attribute a finding line to a collector. |

### Five further defects in ADR-007 found while mapping (not in the Codex list)

| ID | Defect | Evidence |
|---|---|---|
| X-1 | The ADR-007 tree `<outdir>/<host>/enum.log` is **not a recognised layout**. `report.py` reads 0 findings from it. | `_is_bulk_enum_dir` (1492-1504) needs `<sub>/_meta.json` AND `<sub>/linenum.txt` or `<sub>/winenum.txt`. Probe tree A (`web01/enum.log` + `_meta.json`, same content as fixture web01): `mode=auto-enum`, `n_findings=0`, `hosts=[]`. Same bytes renamed `linenum.txt` (tree B): `mode=bulk-enum`, 2 findings, per-host verdict `critical`. |
| X-2 | A new **top-level** key in `findings.json` violates the published schema. | `aranumtoolkit/schemas/findings-2.schema.json` L7 `"additionalProperties": false` on the envelope; L5 says "Envelope keys are closed". `summary` (L16-18) is `additionalProperties: true`. `tests/test_interop_contract.py:68` validates emitted bundles against it. |
| X-3 | `--redact` would leak real hostnames through a new host-keyed index. | The redact block (report.py:3861-3918) rewrites each host-bearing field explicitly; a new field is not covered until added. |
| X-4 | In the **flat** bulk layout the dashboard keys hosts by **directory name**, findings by `_meta.json["host"]`. If they differ the host splits in two. | report-dashboard.py:838-846 (`host_dir.name`) vs report.py:2734-2735 (`obj.get("host")`). Probe B (dir `web01`, `_meta.host=web01.lab.example`): `data.json.hosts` = `web01` (0 findings, services `[linenum]`) + `web01.lab.example` (2 findings, no services). |
| X-5 | `[RESULT]` collisions: bulk layout can hold several artifacts per canonical host (`pair-<sha256>` dirs: user/key/host/port). A `host_enum_results[host][collector]` key silently collides. | `_bulk_identity` 2758-2766 (pair dirs), `finalize_findings` dedup key includes `user,key,artifact_id` (1997-1999). |

Incidental (out of S1 scope, FYI): `export_data_json` reads `f.get("text")` (report-dashboard.py:2797) but findings carry `line`; every `data.json.findings[].line` is `""` (confirmed in probe `dashB`).

---------------------------------------------------------------------------
## 1. report.py -- entry / input / output contract

### 1.1 Entry signature
| Item | Value | Line |
|---|---|---|
| Invocation | `python3 report.py <out_dir> [flags]`; `aranum.py` wraps it as subcommand `report` (aranum.py:53) and sets env `ARANUM_PROG` (aranum.py:156) | main 3771 |
| Positional | `out_dir` -- an existing **directory** (the auto-enum `-o` dir, or a bulk tree). Not a file. | 3775, 3787-3790 |
| Flags | `--label`, `--severity-rules FILE`, `--redact`, `--no-html`, `--findings-only`, `--sarif` | 3776-3784 |
| Env vars read | `ARANUM_PROG` (argparse prog name only, 3772); `ARANUM_FINDING_KB` (alternate finding-kb.json path, 275) | 3772, 275 |
| Exit codes | 2 = not a dir; 1 = any non-posture diagnostic (`partial`); 0 = clean; 130 = Ctrl-C | 3790, 3941, 3964 |
| Side effects besides outputs | `MANIFEST.stage_begin(out_dir,"report",run_id)` / `stage_end` write `<out>/stages/report.json` + `<out>/bundle-manifest.json` | 3792, 3943, 3955 |
| Run id | first hit of `stages/run.json`, `stages/local.json`, `run-state.json` -> `.run_id` | `_report_run_id` 67-81 |

### 1.2 Layout detection (the three modes)
`collect()` (3705-3768) is the **single** collection path; `report.main` (3806) and `report-dashboard.build_index` (dashboard:779) both call it. Order:

1. `_bulk_roots(out_dir)` (1510-1519): top-level dirs holding marker file `_aranum_bulk_root` (const `BULK_ROOT_MARKER`, 1507). If any -> marked tree. Hosts one level down: `<root>/<host>/{_meta.json, linenum.txt|winenum.txt}`. Each root walked by `walk_findings_bulk(root, ..., rel_base=out_dir)` (3737); every other top-level dir (except `propagation`, `rediscovery`, generated dashboards) is walked as a service dir by `walk_findings` (3744). `mode = "mixed"` if any non-root top-level dir remains, else `"bulk-enum"` (3750).
2. `_is_bulk_enum_dir(out_dir)` (1492-1504): any direct subdir with `_meta.json` AND (`linenum.txt` or `winenum.txt`). -> `mode="bulk-enum"` (3756-3766), walker `walk_findings_bulk(out_dir, ...)`.
3. Else auto-enum: `walk_findings(out_dir, ...)` (3767-3768), `mode="auto-enum"`, `per_host=None`.

`_is_generated_dashboard_dir` (1522-1530) keeps a regenerated dashboard from being ingested as a service.

Quirk (pre-existing, empirical, tree C): in a marked tree `stages/` (created by `stage_begin`) counts as a non-root service dir, so `mode` reads `"mixed"` with `layout.service_findings=0`; and `_inventory_endpoints` (1585-1623) treats `linux/` as a service and `web01` as a host, emitting a phantom `summary.coverage` row `{host:"web01", service:"linux", status:"assessed_clean"}` and adding the dir name to `summary.hosts`.

### 1.3 Input tree shape
| Layout | Expected tree | Evidence read | Host identity |
|---|---|---|---|
| auto-enum | `<out>/<service>/<ip>[ _<port>]/<files>`; `<out>/<service>/_*.log\|txt` (dispatcher scratch); optional `<out>/<service>/<host>/_task-context.json` | every non-`.json/.xml/.pem/.html/.headers/.body` file under host dir (`_SKIP_SCAN_SUFFIXES` 926, `_SKIP_SCAN_NAMES` 942), 2633-2675; service-level `_*` files graded as host `"(dispatcher)"`, 2680-2708 | `_task-context.json` `target.{ip,port,proto}` (2614-2626) else dir name split on last `_<digits>` (2628-2632) |
| bulk (flat) | `<out>/<host>/{_meta.json, linenum.txt \| winenum.txt}` | only those two filenames (2931-2941) | `_meta.json` via `_bulk_identity` (2718-2779) |
| bulk (marked) | `<out>/<os>/_aranum_bulk_root`, `<out>/<os>/<host>/{_meta.json, linenum.txt\|winenum.txt}` | same | same |
| optional run-level | `inventory.json` / `raw/inventory.json`, `_targets_*.txt`, `queue.state.jsonl`, `run-state.json`, `sweep-summary.json`, `service-metadata.json`, `stages/*.json` | `_inventory_endpoints` 1533, `_coverage` 2022, `_load_sweep_summary` 3290, `_load_service_metadata` 123 | -- |

### 1.4 `_meta.json` (bulk only) -- exact keys read by `_bulk_identity` (2725-2779)
`host` (str, else dir name; 2734-2735) | `user` (2736) | `key` or `key_used` (2738) | `port` or `ssh_port` (int 1..65535 or `""`; 2740, 2746-2751) | `artifact_id` (default dir name; 2741) | `protocol` tcp/udp (default tcp; 2742, 2754-2756) | `transport` (2778; also `auth_outcomes[].transport`, 2838) | `invocation` + `domain` (2776-2777, feed `_auth_context` 209-236) | `status` (2920; also 2826) | `fail_reason` (2922).
Dirs named `pair-*` are strictly validated against sha256 of `[key,user,host,port]` (2758-2766). Malformed meta -> a `medium` synthetic finding with host `(metadata-error)` plus an `invalid_bulk_metadata` diagnostic (2885-2914).
`status` values with meaning: `OK`, `AUTH_FAIL`, `AUTH_LOCKOUT`, `UNREACHABLE`, `TIMEOUT`, `HOST_TIMEOUT`, `REMOTE_ERR`, `DEP_MISSING`, `COLLECTOR_ERR`, `SKIPPED` (2792-2802, 2827). Any `status` other than `OK` makes the walker emit a synthetic `"[bulk-enum] host NOT fully enumerated -- status=<S> (<reason>)"` finding (2920-2930; `medium` for AUTH_FAIL/UNREACHABLE/TIMEOUT/HOST_TIMEOUT, else `low`).

### 1.5 Outputs written (all in `<out_dir>`)
| File | Written | Line | Notes |
|---|---|---|---|
| `findings.json` | always | 3919 | shape below |
| `posture.json` | iff posture sink non-empty | 3932 | separate schema `posture-1` |
| `findings.sarif` | `--sarif` | 3937 | |
| `report.md` | unless `--findings-only` | 3948 | |
| `report.html` | unless `--findings-only` / `--no-html` | 3952 | |
| `stages/report.json`, `bundle-manifest.json` | always | 3792/3955 via manifest.py | `STAGE_ROOT_OUTPUTS["report"]` is a **fixed list** (manifest.py:68-72); a new root-level `*.json` would be flagged "unlisted" by importers |
| `data.json` | **never** | -- | owned by report-dashboard.py |

`findings.json` top level (3827-3860): `schema_version:"2"`, `run_id`, `label`, `generated_utc`, `redacted`, `mode`, `summary`, `findings[]`, `kb`, `auth_outcomes[]`; conditional: `posture_quarantine` (3840), `partial`+`errors` (3845-3846), `per_host` (3857, bulk only).
`summary` keys (3269-3287): `hosts, services, hosts_assessed, hosts_with_findings, services_attempted, services_with_findings, coverage_counts, coverage[], counts, by_service`, plus conditional `sweep` (3286), `posture`+`domains` (3817).

### 1.6 Finding-to-evidence association (current)
- `_structured_finding` (577-617) is the sole constructor. Keys: `host, port, protocol, service, severity, line, evidence_path, evidence_paths[], evidence_identity, finding_id, logical_id, rule_id, title, confidence, priority, tags, next_actions, triage_status, schema_version`; `finalize_findings` adds `scope, attribution, category/kb_*, auth_context`; bulk adds `user, key, artifact_id` (`_with_bulk_identity` 2782-2789).
- `evidence_path` = path relative to `rel_base` (`str(evidence.relative_to(rel_base))`, 2960). For bulk that is the whole `linenum.txt`; dedup merges more paths into `evidence_paths` (2006-2012).
- `service` is the evidence-file kind (`linenum`/`winenum`), or `posture`; `rule_id` names the rule. **No collector-slug field exists anywhere.** Verified in probe B/C: finding keys listed contain no `collector`.
- Dedup key (1997-1999): `host, port, protocol, service, severity, evidence_identity, user, key, artifact_id`.

### 1.7 Precedent that matters: the in-band POSTURE channel
`walk_findings_bulk` already carries one strictly framed in-band channel: `"POSTURE|" in line[:16]` (2944) -> `_ingest_posture_line` (3024-3070) -> sink (`_new_posture_sink` 2980) -> `Collection.posture` (3698-3702) -> `posture.json`. Anchored regex `_POSTURE_RE` (2971); malformed/duplicate/unknown lines are **quarantined** as diagnostics (3032-3041), never silently dropped; `posture_quarantine` diagnostics are excluded from `partial` (3823-3824). `[RESULT]` should be a second channel built the same way.

Empirical: existing rule sets (`_BULK_RULES`, `_BULK_RULES_WIN`, `_DEFAULT_RULES`+AD) classify none of `[RESULT]`, `[COLLECTOR-BEGIN]` lines for all four statuses (`_probe_classify.py`, `_probe2.py`) -- so adding them to a `linenum.txt` is inert for legacy code.

---------------------------------------------------------------------------
## 2. report-dashboard.py -- entry / input / output contract

### 2.1 Entry signature
| Item | Value | Line |
|---|---|---|
| Invocation | `python3 report-dashboard.py <outdir> --output <dashdir> [flags]` (child mode) or `--parent-of <dir>` (campaign index mode) | main 5374-5576 |
| Positional | `outdir` (`nargs="?"`) | 5379 |
| Flags | `--output`, `--bulk` (advisory no-op; overwritten by detected mode, 781), `--rules`, `--parent`, `--parent-of`, `--evidence-base`, `--inbox-limit` (default 2000) | 5382-5400 |
| Env vars | none read directly (no `os.environ`); inherits `ARANUM_FINDING_KB` through `import report as rpt` (121-123) | -- |
| Does it read `findings.json`? | **No.** Calls `rpt.collect()` itself (779). | 779 |
| Exit | 0, or 2 on arg/dir errors (5419-5479) | |

### 2.2 Input (beyond what `rpt.collect` reads)
`build_index` (763-1087): `rpt.collect(out_dir, rules, diagnostics=...)` (779); `rpt._summary` (805); `_targets_*.txt` (878); `<svc>/<host>/*` file names for port discovery (904-925); `run.log` (`read_run_log` 633-648); `guidance.json` (`read_guidance` 651-676); `**/_dispatcher.log` (`build_run_health` 696-725); marked trees: per-host `_meta.json["host"]` (795-803); legacy flat bulk: **dir name** as host (838-846).

### 2.3 Output artefacts
`index.html`, `inbox.html`, `guidance.html`, `hosts.html`, `ad.html`, `posture.html`, `categories.html`, `inventory.html`, `services.html`, `severity*.html`, `attack*.html`, `timeline.html`, `coverage.html`, `host_<safe>.html`, `service_<svc>.html`, `wiki*.html`, `assets/{dashboard.css,dashboard.js,kb.js}` (5505-5569) and **`data.json`** (5570).

### 2.4 `data.json` -- builder and shape
Builder: `export_data_json(model)` (2784-2866; payload literal 2808-2865), model from `build_index` return dict (1064-1087). Written 5570.
Top-level keys (verified from probe `dashB/data.json`): `generated_at, out_dir, summary{counts, n_hosts, n_services, n_ports}, findings[{sev,host,svc,title,line,page}], inventory[{host,port,service,state,n,sev,page}], hosts[{ip,page,findings,max_severity,services[]}], services[{name,page,findings,max_severity,hosts[]}], inbox[{status,priority,severity,confidence,host,port,service,title,page}], guidance`.
Per-host x per-collector dimension: **none**. Nearest: `hosts[].services` (names; `linenum`/`winenum` in bulk) and `inventory[].service`. No evidence path, no rc/status/duration.
Consumers of `data.json`: dashboard JS `fetch("data.json")` (3854, 4107, 4139) reading known keys; `_load_child_source` (5235-5275) reads only `summary` + `generated_at`. Test `tests/test_report_dashboard.py` asserts dict + host list (lines ~84, 443-450). New keys are ignored by all.

Slot for host-enum results: top-level sibling of `hosts[]`, keyed by the same host string as `hosts[].ip`: `"host_enum_results": {<host>: {<collector>: {...}}}` added to the payload literal at 2808-2865, sourced from `model["host_enum_results"]` set in the `build_index` return dict (1064-1087).

---------------------------------------------------------------------------
## 3. Ownership map (who owns what)

| Concern | Owner | Notes |
|---|---|---|
| Layout detection, walking, grading, identity, dedup | `report.py` `collect()` 3705 | one path; dashboard must not re-implement (docstring 3685-3694, dashboard 766-774) |
| `findings.json`, `posture.json`, `report.md/html`, SARIF | `report.py` `main()` 3771 | |
| `data.json`, all HTML pages, assets | `report-dashboard.py` `main()` 5374 | |
| Bundle stage records | `manifest.py` (called by report.py 3792/3955; local-enum.py 1441) | |
| Schema for `findings.json` | `schemas/findings-2.schema.json` (closed envelope) | `summary` open |
| In-band collector channels | `walk_findings_bulk` 2848 | POSTURE today; `[RESULT]` would be the second |

---------------------------------------------------------------------------
## 4. Correct additive integration for S1

### 4.1 Answers
| Question | Answer |
|---|---|
| Where does the `[RESULT]` parser live? | **report.py**, inside `walk_findings_bulk`, as a sibling of the POSTURE intercept. Not the dashboard (it has no walker and must consume `Collection`), not a new adapter (a second walker would diverge from `collect()`, which the D1.6 design forbids). |
| Where does `host_enum_results` go in `findings.json`? | `summary.host_enum_results` (+ `summary.host_enum_warnings`). `summary` is an open object in the schema (L16-18) and already hosts `coverage`, `posture`, `domains`, `sweep`. Zero schema change. A top-level key would need an edit to `findings-2.schema.json` L7-L62 (closed envelope) -- avoid for S1. Emit **only when non-empty** so legacy runs are byte-identical. |
| Where in `data.json`? | New top-level `host_enum_results`, only when non-empty (export payload 2808-2865). |
| How does host identity cross from driver into report.py? | **`_meta.json["host"]`** (`_bulk_identity` 2734-2735) -- the only canonical host source in bulk layout; the `[RESULT]` record is bound to a host by *containment* in that host dir's evidence file. NOT from a hostname line in the log, NOT from the directory name (fallback only; and see X-4). |
| How does run identity cross? | `stages/local.json` via `MANIFEST.stage_begin(out,"local",run_id,mint=True)` as local-enum.py does (local-enum.py:1441); `_report_run_id` (67-81) then stamps `findings.json.run_id`. |
| How does invocation identity cross (C-10)? | Driver mints a random `invocation_id` (>= 64 bits), writes it into `_meta.json["invocation_id"]` and passes it to the wrapper; wrapper prints `inv=<id>` in every framing line; parser drops lines whose `inv` differs (quarantine). Defends against target-controlled content (file names, banners) forging a `[RESULT]` line in the in-band stream. |
| How is a finding attributed to a collector (needed for the per-(host,collector) warning)? | Add a begin-marker line printed by the wrapper before each collector's output. A single merged log cannot attribute otherwise (C-10). Findings outside any BEGIN..RESULT window are "unframed" (all legacy output) and never warn. |

### 4.2 Record grammar proposal (replaces ADR-007 §2.3 L43; supersedes the ordering rule at L58)
```
[COLLECTOR-BEGIN] collector=<slug> inv=<hex16+>
...collector stdout...
[RESULT] collector=<slug> status=<completed|skipped_not_applicable|error|timeout> rc=<int|-> dur_ms=<n> bytes_out=<n> bytes_err=<n> inv=<hex16+> record_version=1
```
Both lines start at column 0, strict anchored regexes, parsed after `_clean_line` + CR/BOM strip exactly like `_parse_posture_line` (2989-2996). No host field in the line.

### 4.3 Parser state machine (per host evidence file, inside the 2943-2964 loop, before `_classify_line` at 2951)
- `BEGIN(S, I)`: if `I != meta.invocation_id` -> quarantine `host_enum_bad_inv`; else if a collector is already open without RESULT -> record missing-RESULT for the open one; open `S`.
- Finding line while `S` open -> `findings_by_collector[S] += 1` (optionally set additive `finding["collector"]=S`; the findings schema permits it, schema L46, and the dedup key 1997-1999 ignores it).
- `RESULT(S, I)` matching the open `S` and valid `I` -> `sink[host][S] = {status, rc, dur_ms, bytes_out, bytes_err, record_version}`; close. A second RESULT for the same `(host,S)` -> quarantine `host_enum_duplicate` (mirrors posture duplicate rule 3054-3055). RESULT with nothing open or slug mismatch -> quarantine `host_enum_orphan_result`.
- EOF with `S` still open -> **one** WARNING for `(host, S)` (stderr + `summary.host_enum_warnings[]`), regardless of finding count, because BEGIN-without-RESULT means the wrapper died; `findings_by_collector[S]` goes in the warning for context.
- Warning/quarantine diagnostic types must be excluded from `partial_diagnostics` at 3823-3824 (same as `posture_quarantine`), otherwise a warning flips the exit code to 1 (3941) and `findings.json.partial` to true.
- If the same canonical host appears under multiple artifacts (X-5), key the sink by `(host, artifact_id)` internally and collapse to `[host]` only when exactly one artifact exists; otherwise emit a diagnostic instead of silently overwriting.

### 4.4 Exact edit sites (all additive)
| # | File:lines | Change |
|---|---|---|
| R1 | report.py ~3071 (after `_ingest_posture_line`) | add `_BEGIN_RE`, `_RESULT_RE`, `parse_result_line()`, `_new_result_sink()`, `_ingest_result_line()` |
| R2 | report.py 2848-2855, 2943-2950 | `walk_findings_bulk(..., results=None)` param; intercept `[COLLECTOR-BEGIN] `/`[RESULT] ` prefixes before `_classify_line` (2951); `continue` after ingest; EOF flush after the per-file loop (2964) |
| R3 | report.py 3686-3702 | `Collection` gains trailing `host_enum_results: "dict | None" = None` (NamedTuple default; all three construction sites 3753/3764/3768 use keywords) |
| R4 | report.py 3735-3766 | pass the sink to both bulk branches; auto-enum branch leaves `None` |
| R5 | report.py 3814-3824 | `if collection.host_enum_results: summary["host_enum_results"], summary["host_enum_warnings"] = ...`; extend the diagnostic split |
| R6 | report.py 3861-3918 | redact host keys + warning hosts in the new summary fields |
| R7 | schemas/findings-2.schema.json L16-25 | optional: document `summary.host_enum_results` (non-breaking, `summary` already open) |
| D1 | report-dashboard.py 1064-1087 | `"host_enum_results": collection.host_enum_results or {}` in the model |
| D2 | report-dashboard.py 2808-2865 | add `host_enum_results` to `data.json` **only if non-empty** |
| D3 | (optional, later sprint) report-dashboard.py 1835-1909 `render_host_detail` | per-collector status table; ADR-007 §2.9 says dashboard unaffected in v0.37.0, so leave out of S1 |
| none | report-dashboard.py `main()` 5374-5576, `_load_child_source` 5235 | unchanged |

### 4.5 Zero-regression proof obligations (put these in ADR-008 §2.11)
1. Golden diff: `report.py <fixtures/bulk-enum> --findings-only` and dashboard `data.json` are byte-identical (modulo `generated_utc`/`generated_at`/`out_dir`) before and after the change.
2. A bulk tree with no framing lines yields no `host_enum_results`, no `host_enum_warnings` key, rc 0.
3. Auto-enum tree: output unchanged; `Collection.host_enum_results is None`.
4. Findings count unchanged when `[COLLECTOR-BEGIN]`/`[RESULT]` lines are added to a fixture `linenum.txt` (probe B showed 2 findings with and without the two `[RESULT]` lines).
5. `jsonschema` validation of a framed run's `findings.json` against `findings-2` passes (X-2).
6. `--redact` run leaks no host from `host_enum_results` (X-3).

---------------------------------------------------------------------------
## 5. Run-artefact tree for ADR-008 §2.10 (single host-enum run)

Normative (flat bulk layout; identical to what `bulk-enum-linux.sh` / `bulk-enum-windows.py` already emit, so `report.py` and the dashboard need **no layout change**):

```
<outdir>/                                   # the directory passed to `report.py <outdir>`
├── stages/local.json                       # RECOMMENDED: manifest.stage_begin(outdir,"local",run_id,mint=True) / stage_end
├── <host>/                                 # dir name MUST equal _meta.json["host"] byte-for-byte (X-4); sanitise to [A-Za-z0-9._-]
│   ├── _meta.json                          # REQUIRED -- see below
│   ├── linenum.txt                         # REQUIRED for Linux  (winenum.txt for Windows) -- the ONLY file the walker reads
│   ├── linenum.err                         # optional; stderr; never scanned
│   └── collectors/<slug>.out|.err          # optional raw per-collector capture; never scanned in bulk mode (2931-2941)
```
`linenum.txt` content = for each collector, in order: `[COLLECTOR-BEGIN] ...`, the collector's stdout, `[RESULT] ...`. The name `enum.log` is **dropped**: it is not recognised (X-1). Renaming the detector instead (1502, 2932-2933, 3229, dashboard 843/850) would touch layout detection, rule selection by OS and the `linenum`/`winenum` service labels -- a regression surface, so do not.

`_meta.json` (all keys already understood by `_bulk_identity` unless marked NEW):
```json
{"host": "<host>", "user": "", "port": "", "protocol": "tcp", "transport": "local",
 "artifact_id": "<host>", "status": "OK", "fail_reason": "", "rc": 0,
 "started": "<iso8601>", "elapsed_s": 0, "size_bytes": 0, "err_bytes": 0,
 "domain": "", "invocation": {}, "invocation_id": "<hex16+>  (NEW, S1)"}
```
`status` rule: `OK` when the driver ran every selected collector to a terminal `[RESULT]` (collector-level error/timeout is carried by `[RESULT]`, not by this field); `COLLECTOR_ERR` or `HOST_TIMEOUT` only for host-level failure (same semantics as local-enum.py:1193-1200). A non-`OK` status makes the walker emit its existing synthetic "host NOT fully enumerated" finding (2920-2930) -- no new code. `transport:"local"` yields `auth_outcomes[].outcome="anonymous"` (probe B/C), which is in the schema enum.

Alternative accepted layout (what `local-enum.py --self` writes): `<outdir>/<os>/_aranum_bulk_root` + `<outdir>/<os>/<host>/...`. It works (probe C: 2 findings, canonical host keyed correctly) but carries the two pre-existing quirks in 1.2 (`mode:"mixed"`, phantom `coverage` row for `<os>/<host>`), so the dedicated driver should use the flat layout.

Do **not** add: a `.results/` sidecar (second source of truth; the in-band record is the only channel that survives an SSH-stdout transport and a hand-run collector), or any new root-level `*.json` (manifest `STAGE_ROOT_OUTPUTS["report"]` is a fixed list, manifest.py:68-72).

---------------------------------------------------------------------------
## 6. Paste-ready text for ADR-008

### 6.1 §2.8 "`report.py` integration (additive, zero-regression)"
> `report.py` takes an output **directory**, not a log file, and writes `findings.json` (and `posture.json`, `report.md`, `report.html`); it never writes `data.json`. `report-dashboard.py` calls `report.collect()` and is the sole writer of `data.json`. ADR-008 preserves both ownerships.
>
> **Ingress.** `[COLLECTOR-BEGIN]` and `[RESULT]` records (§2.3) are parsed by a new in-band channel in `report.walk_findings_bulk`, implemented as a sibling of the existing `POSTURE|` channel: anchored regexes, applied before `_classify_line`, never produce findings, malformed or unauthenticated lines are quarantined as diagnostics rather than dropped. A host's identity is `_meta.json["host"]` of the directory that contains the evidence file; a record carries no host field. A record is accepted only if its `inv=` equals `_meta.json["invocation_id"]`.
>
> **Attribution.** A finding line is attributed to a collector iff it lies between a valid `[COLLECTOR-BEGIN]` and the matching `[RESULT]`. Lines outside any such window (every pre-v0.37.0 tree) are unframed and never produce a warning.
>
> **Egress.** `collect()` returns the index as a new trailing `Collection.host_enum_results` field (`None` when no valid `[RESULT]` was seen). `report.py` writes it to `findings.json` as `summary.host_enum_results[<host>][<collector>] = {status, rc, dur_ms, bytes_out, bytes_err, record_version}` and any missing-result warnings as `summary.host_enum_warnings[] = {host, collector, reason}`, **only when non-empty**; `summary` is an open object in `findings-2.schema.json`, so no schema bump. `report-dashboard.py` copies `collection.host_enum_results` into its model and emits it as the top-level `host_enum_results` key of `data.json`, only when non-empty. A `(host, collector)` pair that opened with `[COLLECTOR-BEGIN]` but has no `[RESULT]` at end of file produces exactly one WARNING and is absent from `host_enum_results`. Warnings do not set `partial` and do not change the exit code. `--redact` rewrites the host keys of both fields.
>
> **Regression guarantee.** For any tree containing no `[COLLECTOR-BEGIN]`/`[RESULT]` lines, `findings.json` and `data.json` are byte-identical to pre-change output (golden-diff test).

### 6.2 §2.10 (tree)
> The host-enum driver writes the flat bulk layout. For each host: `<outdir>/<host>/_meta.json` and `<outdir>/<host>/linenum.txt` (Linux) or `winenum.txt` (Windows), where `<host>` equals `_meta.json["host"]`. The driver does not write `enum.log`. `report.py <outdir>` is invoked on the **directory**; layout is auto-detected as `bulk-enum` (`report._is_bulk_enum_dir`).

### 6.3 §2.9 correction
> The existing dashboard pages are unaffected. `data.json` gains one optional top-level key, `host_enum_results`, present only when at least one valid `[RESULT]` was ingested; no page consumes it in v0.37.0, and `_load_child_source` and the dashboard JS ignore unknown keys. `findings.json` gains optional `summary.host_enum_results` / `summary.host_enum_warnings`; both validate against `findings-2` because `summary` is an open object. The statement "no change to `report.py`'s existing finding-ingestion path" in ADR-007 §2.7 is replaced by: "`walk_findings_bulk` gains one pre-classification intercept; the classification, grading, dedup and identity code paths are unchanged."

---------------------------------------------------------------------------
## 7. Open questions for ADR-008 (owner/reviewer decisions)

1. Accept the in-band `inv=` nonce, or declare reflected-content forgery out of scope? (Cheap; recommended.)
2. Optional additive `collector` key on `findings[]` when framed -- yes/no for S1? (Useful for S2; schema allows it.)
3. Multi-artifact hosts (`pair-*`): diagnostic-and-skip (recommended) vs nested `[artifact_id]` level.
4. Windows wrapper writes the same framing to `winenum.txt`; confirm `Invoke-WrappedCollector.ps1` can read the driver-minted `inv` (env var vs argument).
