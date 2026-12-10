# aranum live functionality & feature validation — 10DEC2026

Full checkout of aranum against real targets. Evidence under
`outputs/validation-10DEC2026/` (gitignored). Status filled as each is proven.

## Scope & safety
- **GOAD** `192.168.56.0/24` — DC01 `.10` (sevenkingdoms.local), DC02 `.11`
  (north.sevenkingdoms.local), DC03 `.12` (essos.local), SRV02 `.22`, SRV03 `.23`.
  Admin creds on file (GOAD-plan003 inventory). Reachable (5/5 up).
- **Docker** localhost services: postgres `:55440`, guacamole/http `:8080`, giop-labs.
- **Lab networks** only. **Corporate `192.168.118.0/24` + Tailscale = OUT OF SCOPE**
  (explicitly excluded in the 05DEC verification; not scanned without owner go).
- aranum is §9 enumeration-only — GOAD is not mutated; exec-write methods stay gated;
  known-good admin creds used so propagation cannot cause lockouts. (GOAD snapshot
  `purplesploit-pre-full-matrix-20261206` exists as a safety net.)
- Tooling (deps-check): nmap, nxc 1.5.1, ldapsearch, smbclient, rpcclient, kerbrute,
  GetUserSPNs/GetNPUsers, certipy, bloodhound-python, whatweb/httpx/nuclei, smbmap,
  psql, paramiko; **pywinrm 0.5.0 installed** into the pyenv python for the winrm layer;
  impacket-wmiexec present (exec tier). smbexec/psexec binaries absent (wmiexec suffices).

## Validation tracks (every feature → proof)
| T | Feature area | aranum surface | Target | Status |
|---|--------------|----------------|--------|--------|
| T1 | Discovery front-door | `sweep` (CIDR/list/nmap-file), `--input-kind`, `nmap-parse --service http/https/smb/...` | GOAD + docker | ⏳ |
| T2 | Service dispatch | `run <scan>` → enum-{smb,ldap,http,mssql,dns,rpc,kerberos,winrm,...}; `--only/--exclude` | GOAD + docker(postgres,http) | ⏳ |
| T3 | AD depth + structured findings | nxc/kerberoast/asrep/certipy/bloodhound/relay; report.py AD promoters → typed findings.json | GOAD (auth) | ⏳ |
| T4 | Access layer | `local`/`sweep` winrm→ssh→exec host posture + `--ad` domain posture (Windows); `--with-battery` + harvester (Linux) | GOAD(win) + Linux(--self/docker) | ⏳ |
| T5 | Recursion | `sweep --propagate --lockout-threshold K` wave fixed-point + lockout accountant + journal/resume; `--propagate-harvested` gate | GOAD (auth, admin creds) | ⏳ |
| T6 | Report + **dashboard UI** | `report` (md/html/json); `report-dashboard.py` serve → **Playwright: every page, buttons (copy/expanders), components, console, responsive** | GOAD run output | ⏳ |
| T7 | Utility / misc | `merge`, `iter`, `ssh-triage`, `ssh-key-triage`, `export-recce`, `queue`, `version`, `selftest`, `deps-check` | mixed | ⏳ |

## Method
Run live, capture evidence per track, mark PASS / PASS-after-fix / DEFECT. Any defect →
light dev-methodology fix (Codex where token-heavy) + re-validate + record. Dashboard UX
polish items feed a fix list. Final: a results summary + any committed fixes.

## Results log
(appended per track below as proven)

### Results (live)
- **T1 discovery front-door — PASS.** `sweep --dry-run` plans nmap for list/CIDR; nmap-file parses; classifier correct; real GOAD scan (5 hosts) parsed by `nmap-parse` into service categories. Evidence: goad.xml, t1-sweep-dryrun-list.txt.
- **T4-Linux battery — PASS (live over SSH).** `aranum local --with-battery` vs a disposable sshd container ran the full expanded battery remotely: PwnKit/Looney/overlayfs/capabilities/17×suid/19×cron/container/9×CVE/43×`POSTURE|LIN-`. 174 KB enum output; host owned (REMOTE_ERR = auth OK, a sub-script exited nonzero).
- **T5 harvester — PASS (core safety property live).** 186 evidence records, **0 usable** — every harvested credential (incl. a real `~op/.ssh/id_ed25519` and a db connection-string) is `usable=False` evidence by default; `--propagate-harvested` off. The untrusted-provenance decision (REVIEW-017) holds on real data.
- **T7 selftest — PASS.** `aranum selftest` version/release gates green (VERSION 0.35.0 == CHANGELOG == tag v0.35.0).

### Minor observations (non-blocking)
- **V-nit-1:** a non-usable key record (`bound:False usable:False evidence_only:True`) is filed in `harvested/creds.jsonl` rather than `evidence.jsonl` — correct flags (not sprayed), but inconsistent filing. 
- **V-nit-2:** a fully-successful remote enum (174 KB) is reported `REMOTE_ERR` because a battery sub-script exited nonzero; cosmetic (ownership still correct), but an operator may read it as an error.

- **V-FINDING-1 (ease-of-use):** `aranum local --targets <plain-IP-list> --transport winrm` silently SKIPS Windows hosts as "no-pathway": a plain IP has `os=unknown`, whose pathway ladder is `[ssh]` only, so `--transport winrm` (which only *selects* allowed pathways) never adds winrm. Workaround: mark `os=windows` per target line, or use `--from-inventory` (OS inferred from ports). **Candidate fix:** when `--transport` explicitly names a Windows-only pathway (winrm/exec) and OS is unknown, treat the host as windows (or warn). Logged for Phase-2 triage.

- **V-FINDING-2 (HIGH, functional — pre-existing PLAN-001 "N1"):** the **winrm** transport authenticates but FAILS to execute the full posture payload: `WSManFaultError: The filename or extension is too long` (HTTP 500) on both north hosts (.11 dc02, .22 srv02). Root cause: `bulk-enum-windows.py:_winrm_run` uses pywinrm `session.run_ps()`, which runs `cmd.exe /c powershell -EncodedCommand <base64>` — the base64 payload exceeds cmd.exe's ~8191-char command-line limit. SSH works because it pipes the script via `powershell -Command -` stdin (no cap). So winrm does NOT "carry the whole collector" as the ADR assumed. **Fix candidates:** invoke powershell via `Protocol.run_command(..., skip_cmd_shell=True)` (uses the ~32767 CreateProcess limit) and/or chunk the posture-check blocks per invocation; preserve the no-disk property. Re-validate vs GOAD after fix.

- **V-FINDING-3 (MEDIUM, finding-fidelity):** the `unknown`-service dispatcher's baseline-command **log lines** are misclassified as HIGH findings — 3 FPs (one per DC .10/.11/.12), rule `bunauth-b-802dcfe8`, title `UNKNOWN: [2026-12-10T00…`, line `[2026-12-10T00:41:22-05:00] baseline: timeout --kill-after=10 420s nmap --unprivileged -sT -Pn -n -sV …`. report.py's `_classify_line` marker guard skips `[!]`/`[+]`/bare-severity lines but not `[<ISO-timestamp>] …` / `baseline:` dispatcher command-echoes. **Fix:** extend the classifier guard to skip dispatcher timestamp/command-echo log lines. (Real criticals — SMB-relay, CORS — are correctly typed.)

### T2 service dispatch — PASS
10 dispatchers ran vs GOAD (dns/http/kerberos/ldap/msrpc/mssql/rdp/smb/winrm/unknown); 10 findings (8 high/2 critical) incl. the structured SMB-relay promoter + CORS; report md/html/json + a 106-page dashboard generated. (3 of the 10 findings are the V-FINDING-3 FPs.)

- **V-FINDING-2 payload fix — VERIFIED live:** after the Codex stdin-stream fix (pywinrm WSMan `powershell -Command -`, 48 KiB chunks), the `filename/extension too long` WSMan fault is **gone** vs GOAD essos/srv03. (Full posture capture blocked only by V-FINDING-4 below.)
- **V-FINDING-4 (HIGH, functional — winrm domain auth):** aranum's winrm transport cannot authenticate a **domain** account. Direct pywinrm proof vs srv03/.23: `administrator@essos.local` and `essos.local\administrator` → **OK**; bare `administrator` → **rejected**. But aranum sends the user **bare** (PLAN-002 A3 removed domain-prepending from `_win_user`), so `aranum local --transport winrm -d essos.local --auth-scope domain` → AUTH_FAIL. Creds-file workarounds also fail: `user@domain` in the creds file is mis-parsed by local-enum's spec parser into the HOST (`essos.local@192.168.56.23` → UNREACHABLE). **Fix:** form a domain-qualified winrm principal (`user@domain` or `DOMAIN\user`) for the pywinrm session when a domain is declared; and make the per-host creds/spec path carry a qualified username without mangling the target. Diagnosed; fix delegated.

### T6 dashboard UI — PASS (with 1 polish defect)
Playwright across 110 pages: **122 buttons clicked, 0 button failures, 0 load errors, mobile (390×844) OK, 112 screenshots.** Buttons/expanders/nav validated.
- **V-FINDING-5 (MEDIUM, UI polish):** 4 service pages 404 — the dashboard **links to `service_kerberos.html`, `service_rdp.html`, `service_winrm.html`, `service_mssql.html` which are never generated** (only dns/http/ldap/msrpc/smb/unknown service pages are written, though kerberos/rdp/winrm/mssql WERE enumerated). Dangling internal links → 404 on click. **Fix:** generate a service page for every enumerated service, or only link to pages that exist.

### T3 authenticated AD depth — PASS (structured promoters live)
Authenticated `aranum run` vs GOAD north (dc02/.11, srv02/.22): structured AD findings fired on real data — **unconstrained delegation**, **RBCD** (msDS-AllowedToActOnBehalfOf…), and the **SMB-relay** promoter attributed to the real host `.22`. (Kerberoast/AS-REP/ADCS not surfaced in the north-only scope — those roastable accounts/CA live in other GOAD domains; a sevenkingdoms-scoped run would exercise them.)

- **V-FINDING-6 (HIGH — regression in the V-2 payload fix, found live):** after the auth fix, winrm connects + authenticates (`whoami` → `essos\administrator` confirmed via direct pywinrm), but the full 67 KB posture run fails with `WinRMOperationTimeoutError` → aranum reports UNREACHABLE. The new stdin-stream output reader treats a WSMan **operation timeout** as fatal; operation timeouts are periodic keepalives during a long-running command and MUST be re-polled until the command completes (pywinrm's own `get_command_output` loop does this; the custom reader regressed it). **Fix:** the stdin-stream reader must loop on `WinRMOperationTimeoutError` (continue polling) until command-done, with operation/read timeouts sized for a multi-second posture run; a long run must never be misclassified UNREACHABLE.

- **V-FINDING-2 REWORK (live GOAD diagnosis):** the stdin-stream fix (commit e5fa7ce) is a **dead end** for winrm — the WSMan stdin `Send` to `powershell -Command -` **deadlocks/times out** for a large payload regardless of chunk size (confirmed live: 48K/4K/1K chunks all raise `WinRMOperationTimeoutError` during send at the operation-timeout; PowerShell buffers until EOF, the receive buffer fills, Send stalls). The `-EncodedCommand`+`skip_cmd_shell` path IS viable: base64 **24 KB delivers fine**, **≥40 KB → "filename or extension is too long"** (the ~32767 CreateProcess limit). **Correct fix = chunked EncodedCommand:** decompose the posture payload into self-contained batches ≤ ~24 KB base64 (helpers/prelude in each + a subset of `Invoke-PostureCheck`/privesc blocks), run each via `run_command(powershell, -EncodedCommand, skip_cmd_shell=True)` with the V-6 operation-timeout re-poll, concatenate output. Reuse local-enum's `ps_match_brace`/`extract_check_block`/`eligible_blocks` to split. (V-4 domain-auth + V-6 re-poll stay.)

- **V-FINDING-2 RESOLUTION (owner decision 10DEC):** full posture over winrm can't go via any command-line method (WinRS caps cmd ~8K, ignores skip_cmd_shell on GOAD, stdin deadlocks — all confirmed live). Owner chose **gated temp-file staging**: write the script to a target temp file over winrm, run by `-File`, delete it; a transient target-disk write gated behind an explicit flag + documented as a §9 exception (consistent with the exec/wmiexec tier). V-4 (domain auth) + V-6 (op-timeout re-poll) retained. Implementing + re-validating live.

### T4-Windows access layer (winrm) — PASS (via --winrm-stage)
After the 4-fix chain (V-2 gated temp-file staging + V-4 domain-auth + V-6 op-timeout re-poll), `aranum local --transport winrm --ad --winrm-stage` vs GOAD essos (dc03/.12 MEEREEN, srv03/.23) **captured the full posture live: 41 `POSTURE|WIN-` host checks + 15 AD checks + full Invoke-PrivEscEnum (SeImpersonatePrivilege ENABLED, Defender tasks, hotfixes, system info)**, ~46 KB/host, status OK. The gated temp file is written in 23 base64-slice appends and removed in a finally.
- **V-nit-3:** the staged winrm `winenum.txt` is flagged `file`=data (CRLF + some non-UTF8 bytes from the privesc human-readable output) — `grep -a`/report.py parse it fine, but plain `grep` treats it binary. Cosmetic.
- **Obs:** the 15 AD-* posture checks returned ERR ("LDAP://RootDSE ... provider does not support searching") on freshly-booted GOAD DCs — an AD-readiness / posture AD-query issue, NOT a winrm/staging defect (host checks all succeeded). Worth a separate look (the ADSI RootDSE query method).

- **V-FINDING-7 (LOW, release hygiene — pre-existing on main):** the v0.35.0 release bumped `VERSION` but did not regenerate `network/dispatchers.json`, which embeds `tool_version` (still `0.34.0`) → `test_dispatcher_registry_exactly_matches_tree_and_is_idempotent` fails on main since the release. Not a winrm regression (dispatchers.json last touched in 337cc7a). Fixed by regenerating (make fixtures-interop / gen-dispatchers.py).

### T5 recursion (`aranum sweep --propagate`) — PASS (live, headline feature) — 10DEC
`aranum sweep <essos plain-IP list> -u administrator -d essos.local --auth-scope domain --transport winrm --winrm-stage --propagate --lockout-threshold 5 --max-waves 3` vs GOAD essos (dc03/.12 MEEREEN, srv03/.23 BRAAVOS). First run **owned 0 / attempts 0 / fixed-point after wave 1** — exposing V-FINDING-8. After the fix: **wave 1 owned BOTH hosts over winrm (`owned_wave=1` each), wave 2 found nothing new → `fixed_point: true`, clean termination**; merged report = 4 hosts / 4 services / **233 findings** (full posture from both owned hosts). Journal (`sweep-state.json`) + summary (`sweep-summary.json`) + per-cell artifacts all written; lockout accountant engaged (threshold 5, 0 halts). The recursive discover→own→fixed-point→report loop is proven end-to-end against live Windows AD hosts.

- **V-FINDING-8 (HIGH, functional — the recursion-blinding defect, found live):** `aranum sweep`'s default discovery scan is `nmap -Pn -sV` = **top-1000 ports, which excludes WinRM (5985/5986)** (WinRM ranks ~1400 by frequency). `_host_records` (sweep.py) only seeds `ports["winrm"]` when the scan *observed* 5985/5986, and the wave's eligibility loop skips any transport whose `_transport_port(host, transport) is None`. So a WinRM-only Windows host — identified as Windows from its SMB/LDAP/RDP banners (all **inside** top-1000) — carries **no actionable WinRM endpoint**, the propagation wave makes **zero attempts**, and `--propagate` owns nothing on Windows. SSH (22) and SMB (445) are in top-1000, so only WinRM hosts are blinded — exactly the observed `owned: []`. The earlier direct-winrm proofs worked only because they bypassed discovery. **FIX (sweep.py `_host_records`):** a host classified `os=windows` with no discovered WinRM port gets a candidate `ports["winrm"]=5985` (WinRM is aranum's default Windows transport; `setdefault` preserves a real observed 5985/5986). Scoped to Windows — Linux/SSH hosts get no bogus WinRM transport. Unit-tested (3 cases: windows seeds / linux doesn't / discovered 5986 preserved) + **live-proven by the T5 re-run above.**

### Phase-2 fixes implemented (v0.35.1 patch batch) — 10DEC
- **V-FINDING-1 — FIXED** (`local-enum.py` `plan_host`): a plain-IP target (`os=unknown`) with an explicit **Windows-only** `--transport` (winrm/exec, ssh dropped) is now promoted to `os=windows` so the selected transport actually runs, instead of being skipped as "no-pathway". Scoped to the unambiguous case (ssh not selected AND winrm/exec selected); auto mode (ssh present) is unchanged — it still resolves OS by SSH banner. PLAN row carries `os=assumed-windows(explicit --transport)` for transparency. Dry-run proven vs the essos plain list; 2 unit tests (promote on explicit winrm / no-promote in auto mode).
- **V-FINDING-3 — FIXED** (`report.py` `_SUPPRESS_MARKERS`): the dispatch runner's **ISO-8601-timestamped command echo** (`[2026-12-10T01:04:44-05:00] baseline: nmap …` in `_nmap_commands.log`) is now suppressed like the existing `[HH:MM:SS]` `_lib.sh` log guard it sits beside. The 3 live FPs are gone; real criticals (UNAUTH Docker/Redis, admin:admin) and highs (ESC8, AJP) still classify (forgiving-by-default preserved — dispatcher findings carry `[!]`-style markers, never a full ISO timestamp). 2 unit tests (echo suppressed incl. `Z` form / real criticals preserved).
- **V-FINDING-5 — FIXED + live-proven** (`report-dashboard.py`): the service-page write loop (and the index `n_services` count) now union in **every service in the `inventory`** (open-port (host,port,service) records), not just services with findings/evidence. Root cause (found during audit): kerberos/rdp/winrm/mssql were open **ports only** — in neither `by_service`, `hosts_per_service`, nor `services_per_host` — but host/inventory/hosts pages link `service_<svc>.html` from inventory rows, so those links 404ed. Codex's first pass (union `services_per_host`) did not cover the live case because those services are inventory-only; the audit caught it and the fix was corrected to union the inventory. **Proven:** regenerating the goad-unauth dashboard now writes all 4 pages (services count 6→10), `curl service_kerberos.html → HTTP 200` (was 404), and **zero** linked-but-missing service pages remain. 2 unit tests (services_per_host-only [Codex] + inventory-only [the live case]).

### Independent security audit (Daybreak Blue, cyber-top) + resolutions — 10DEC
The v0.35.1 fix batch (V-1/V-3/V-8) was independently reviewed by a different model family (Daybreak Blue, `gpt-daybreak-blue-latest`, read-only). Verdict: **NO-GO**, with three issues — all now resolved and re-proven:

- **V-FINDING-8 FALSE OWNERSHIP (CRITICAL — audit-found, CONFIRMED live, FIXED):** the WinRM seed made WinRM-only Windows hosts eligible in `--propagate`; on the **non-staged** path the over-budget payload hits a pre-connection refuse (rc 126) that `_classify_winrm`/`_classify_smb` mapped to `REMOTE_ERR`, which `sweep.OWNED_OUTCOMES` counts as **owned** — so a wave marked hosts owned **without any authentication** and could declare a premature fixed point. Reproduced live (`sweep --transport winrm --propagate` without `--winrm-stage` → both essos hosts `REMOTE_ERR`, `owned_wave=1`). **Fix:** rc 126 (pre-connection local refuse — no session, no auth, no code exec) now classifies `UNREACHABLE` (non-owned), matching the rc 127 precedent. **Re-proven live:** non-staged propagate now owns **nothing** (both UNREACHABLE); staged propagate still owns **both** (OK, fixed point). Unit tests added for both classifiers. A refused TCP connect was already `UNREACHABLE` and never increments the lockout accountant (only `AUTH_FAIL`/`AUTH_LOCKOUT` do), so no lockout risk.
- **V-FINDING-1 (Fix B — audit noted the pasted diff was plan-only; already corrected):** the promotion must persist to `spec.os`, else `execute_plans` re-resolves os=unknown by SSH banner and assumes linux. Found independently via T4-win-exec live (below) and fixed (`spec.os = "windows"`) before the audit; audit confirmed SOUND in the current tree. Execution-routing unit test added.
- **V-FINDING-3 (Fix C — audit: regex too broad, could suppress an ISO-prefixed critical; TIGHTENED):** the marker now requires the dispatch command-journal shape `[<ISO-8601>] <label>: ` (a bare `[\w-]+:` label), so a genuine finding that carries both an ISO timestamp and a real `[!]`/`[+]` marker (e.g. `[<ISO>] [!] CRITICAL: …`) is **not** suppressed. Verified vs the audit's adversarial line (now preserved as critical) + the real FP (still suppressed). Test strengthened to supply ISO-prefixed criticals.
- **Pre-existing, tracked (not v0.35.1 blockers):** (a) a Linux Samba host (445 open) is classified Windows by the `445→exec→windows` heuristic and would receive the WinRM seed — a one extra UNREACHABLE attempt, no lockout; (b) a Windows host exposing only LDAP/RDP (no 445/22/5985) has no port entry and is dropped before seeding — discovery port-coverage widening is separate; (c) `--propagate` does not forward `--tls`, so a discovered 5986 endpoint is hit over HTTP. The V-8 comment was corrected to not overstate coverage.

### T4-Windows access layer (exec/wmiexec) — PASS (routing) — 10DEC
`aranum local --targets <plain-IP> --transport exec --win-exec wmiexec --use-smb-admin` vs GOAD .23. First live run wrongly ran the **linux ssh engine** (`ssh banner unreadable; assuming linux`) — the incomplete V-1 fix (plan-only). After persisting `spec.os=windows`, the live run correctly routes to **wmiexec** (windows dir, port 445, compact probe with the expected `POSTURE|WIN-*|NA|not carried by the wmiexec compact probe` annotations). The wmiexec **execution** needs `impacket` importable by the running python — installed via `python3-impacket` but not on the pyenv path (`PYTHONPATH=/usr/lib/python3/dist-packages` makes it importable); an environment/toolchain-discovery matter, not an aranum defect. Exec **transport routing** is proven; full exec execution is environment-gated.

### Independent re-review round 2 (Daybreak Blue) + resolutions — 10DEC
The audit resolutions were re-reviewed by the same independent cyber-top model. Verdict: **NO-GO** again, with three deeper gaps my first-pass fixes exposed — all now resolved with the correct, root-level fix:

- **Ownership false-positive (deeper than rc-126):** `OWNED_OUTCOMES = {"OK", "REMOTE_ERR"}` meant *any* unclassified error owned a host — a TLS `WRONG_VERSION_NUMBER`, an SMB `Name or service not known`, or any exception funnelled to rc 255 all fall through to `REMOTE_ERR`. My rc-126→`UNREACHABLE` fix only closed one sentinel. **Root fix:** `OWNED_OUTCOMES = {"OK"}` — ownership requires a positively-established authenticated enumeration; every ambiguous error is non-owned. Reverted the rc-126→`UNREACHABLE` special-case (unnecessary now, and it mis-reported a real remote `exit 126`). **Re-proven live:** staged owns both, non-staged owns nothing (`REMOTE_ERR` → not owned).
- **V-1 promotion captured real Linux hosts:** a Samba host (445, Samba product, no 22) resolves to `unknown` in `infer_os`, so `--transport exec` promoted it to Windows. **Root fix:** a positive non-Windows banner now resolves to `linux` in both `infer_os` and sweep's `_host_records`, so the 445/`exec` signal can't relabel it Windows or seed it WinRM. The promotion only ever fires for genuine `unknown`.
- **V-3 marker still over-broad:** `[<ISO>] CRITICAL:` has a valid `[\w-]+:` label, so a genuine unmarked critical would be suppressed; and the marker was in the wrong layer (the real FP came from the top-level `_*` service-dir scan reading `_nmap_commands.log`, not the per-host scan). **Root fix:** file-scoped exclusion — the walker never scans `_nmap_commands.log` (both scan loops); the ISO line-shape marker was dropped. A real finding carrying an ISO timestamp is never suppressed.

Full regression after round 2: **799 passed, 1 skipped, 126 subtests.** New/updated tests: ownership requires OK (constant + engine integration: a REMOTE_ERR-only host is not owned), Samba→linux (infer_os + sweep + not-promoted), command-journal excluded from `walk_findings` (integration), ISO-prefixed criticals preserved. A round-3 independent re-review is in progress before the v0.35.1 cut.

### Independent re-review round 3 (Daybreak Blue) + resolutions — 10DEC
Verdict: Gap 3 **CLOSED**; Gaps 1 & 2 **NOT-CLOSED** (both real edges the first-pass fixes missed). Both resolved:

- **Gap 1 — resume regression (introduced by `OWNED_OUTCOMES={"OK"}`):** a v0.35.0 `sweep-state-1` journal that owned a host via `REMOTE_ERR` was rejected as corrupt → forced a history-destroying `--reset`. **Fix:** schema → `sweep-state-2`; such a journal is migrated on load — chain verified (tamper still rejected), ownership recomputed from `OK`, stale markers cleared, re-sealed; attempts/reservations/lockout preserved. Tests: isolation migration, end-to-end load through strict validation, tamper-rejection.
- **Gap 2 — Samba host still Windows with `service=microsoft-ds`:** both loaders fold the nmap service name into the product evidence, and `microsoft-ds` carries the `microsoft` substring, which my check matched before the Samba banner (the earlier test used `netbios-ssn` and missed it). **Fix:** the non-Windows banner is now checked FIRST in both `infer_os` and `_host_records`, outranking `microsoft-ds` and the port signal. Microsoft IIS/SQL (no literal `windows`) still resolves Windows. Tests updated to the `microsoft-ds` case + an IIS control.
- **Gap 3 — command-journal exclusion:** confirmed CLOSED (file-scoped `_nmap_commands.log` exclusion in both walk loops; ISO line-shape marker removed; ISO-prefixed criticals preserved).

Full regression after round 3: **804 passed, 1 skipped, 126 subtests.** A round-4 focused re-review of the Gap 1 + Gap 2 resolutions is in progress before the v0.35.1 cut.

### Independent re-review round 4 (Daybreak Blue) + resolutions — 10DEC
Verdict: Gaps 1 & 2 **NOT-CLOSED** — two more real edges the round-3 fixes missed. Both resolved:

- **Gap 1a — migration produced an unsorted owned set:** the validator requires `owned` in canonical (sorted) order, but migration rebuilt it in attempt order, so a legacy journal whose hosts were owned out of lexical order still failed resume. **Fix:** migration now sorts the recomputed owned set.
- **Gap 1b — malformed-field laundering:** migration overwrote `owned_wave`/`chain_count` *before* the strict checks ran, so a malformed legacy entry (`owned_wave={"bad":true}`, missing field, bad `chain_count`) was sanitized through instead of rejected. **Fix:** migration now verifies exact attempt fields + `owned_wave`/`chain_count` types *before* transforming; a malformed journal is rejected.
- **Gap 2 — Windows false-demotion:** a genuine Windows host (`Microsoft Windows Server 2022`) running `Red Hat JBoss EAP` was demoted to Linux because `red hat` is in the non-Windows regex. **Fix:** OS evidence is now graded strongest-first in both paths — literal `windows` wins; `samba`/`xrdp` (non-Windows servers) outrank `microsoft-ds`; a bare `microsoft` is Windows; generic OS/distro tokens decide last. Samba→linux and IIS→windows controls still hold; the JBoss-on-Windows case is now windows + seeded.

Full regression after round 4: **808 passed, 1 skipped, 126 subtests.** A round-5 focused re-review of the Gap 1 + Gap 2 resolutions is in progress before the v0.35.1 cut.

### Independent re-review round 5 (Daybreak Blue) + resolutions — 10DEC
Verdict: Gap 2 **release-blocking**, Gap 1 **low-severity**. Both resolved:

- **Gap 2 (release-blocking — Windows false-PROMOTION, the mirror of round-4's demotion):** a Linux host running Microsoft SQL Server (`OpenSSH Ubuntu Linux` + `Microsoft SQL Server 2022`) was promoted to Windows because a bare `microsoft` app token was graded above explicit Linux OS tokens → routed to the Windows engine (local) / WinRM-seeded (sweep). **Fix:** reorder both classifiers so an explicit non-Windows OS banner outranks a bare `microsoft` app banner (while a literal `windows` still wins outright). The rule is now symmetric — an OS banner beats a cross-platform app banner in either direction. Test: Linux+MSSQL → linux (+ control: Windows+JBoss → windows).
- **Gap 1 (low operational severity — the reviewer's own grading; migration recomputes safe state, never creates ownership, so no false ownership):** closed anyway — migration now rejects a legacy `owned_wave` that is not `None`-or-a-positive-int-equal-to-`wave`, and a top-level `owned` that is not a list of strings, both *before* the ownership recompute, so a malformed journal is rejected rather than laundered. Fixed a weak sort test (now genuinely out-of-order).

Full regression after round 5: **812 passed, 1 skipped, 126 subtests.** A round-6 confirmation re-review is in progress; v0.35.1 ships on GO or negligible-only findings.

### Docker service-dispatcher validation (non-AD dispatchers) — 10DEC → v0.35.3
Addressed the goal's "docker containers" track (GOAD proved only the AD/Windows surface). Ran a real
`aranum run` against **10 live service containers** on the docker bridge — redis, memcached, mongo, mariadb,
postgres, elasticsearch, rabbitmq, nginx, couchdb, etcd — plus the Linux access path (ssh battery) against an
Ubuntu container (the v0.35.2 fix). **Correct detections confirmed live:** redis UNAUTH (crit), rabbitmq guest
mgmt API (crit), postgres TRUST AUTH, memcached UNAUTH, elastic/etcd unauth.

Three defect **classes** found + fixed over 3 independent (Daybreak Blue) review rounds, shipped as **v0.35.3**:
1. **Systemic `_hints.txt` false positives.** ~66 dispatchers append operator follow-up GUIDANCE (CORS/JWT/CVE
   keyword text) to a top-level `_hints.txt`; `report.py` line-scanned it and graded the keywords — 17 of 21
   findings in the sweep were false, incl. a false CRITICAL CORS on a default nginx. Fix: exclude `_hints.txt`
   from grading (guidance-only; real findings go to `_dispatcher.log` via `crit()/hit()/err()`).
2. **HEAD-vs-GET false negatives (6 REST dispatchers).** elastic/etcd/docker/kubernetes/nats/couchdb gated
   findings on a `curl -I` (HEAD) status, but the JSON APIs return 405 for HEAD / 200 for GET (confirmed live:
   ES + etcd) — so unauth Elasticsearch, unauth etcd, and the **unauth-Docker-daemon host-RCE** were silently
   missed. Fix: one GET capturing status+body, dropping the artifact on non-200.
3. **Operator-controlled-name body-scan FP.** The GET fix wrote response bodies as `.txt`, which the walker
   line-scans; an index/core/db literally named `critical-logs` graded as a false CRITICAL. Fix: save
   elastic/solr/mongo/nats-INFO bodies as `.json` (walker suffix-excludes `.json/.xml/.pem`). Plus etcd
   `/v2/keys` now requires HTTP 200 + the v2 JSON envelope (etcd 3.5's v2-disabled 404 page was a false crit).

Regression: **821 passed, 1 skipped, 126 subtests.** All test containers removed; images cached.
