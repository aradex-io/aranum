# aranum v0.36.4 — 2026-12-11

Fourth patch in the 11DEC2026 release train. Fixes a regex bug the live
rev6 campaign caught in the v0.36.3 SNMP info-line patch, closes the
last half-open DASHBOARD-UX-AUDIT item (M-14 clickable evidence paths),
and ships the rev6 gap-closure report.

## Highlights

### Live-network validation — rev6

The rev5 open gaps closed in v0.36.3 (giop + mqtt + snmp + ftp info
lines) have been **re-validated against live Docker containers** on
`127.0.0.1` in a scope-honest campaign:

| Dispatcher | Fixture | Rev6 outcome |
|---|---|---|
| snmp | `polinux/snmpd` on 161/udp | `[i] onesixtyone: 1 community-string response(s) seen` + `[+] SNMP accepted community 'public'` — **only after** the regex fix shipped in this release |
| ftp  | `fauria/vsftpd` on 21/tcp | `[i] FTP greeting reached on 127.0.0.1:21 — 220 (vsFTPd 3.0.2)` |
| giop | `payara/server-full` on 3700 | `[+] GIOP 1.0 Reply bytes=3128 — IDL:omg.org/CORBA/BAD_PARAM:1.0` (validated in v0.36.3 release cycle) |
| mqtt | `eclipse-mosquitto:2` on 1883 | `[+] MQTT UNAUTH broker` + `[+] MQTT broker version: mosquitto version 2.1.4`; auth-required broker: `[i] MQTT broker reached … but rejected anon CONNECT (connack-reject code=5)` (validated in v0.36.3 release cycle) |

Full details in `docs/research/LIVE-SWEEP-REV6-11DEC2026-report.md`.
Note: rev6 is a **narrow gap-closure campaign** — it does NOT re-run all
37 dispatchers; it validates the four rev5 open gaps. A broader re-sweep
is tracked as rev7 (not yet run).

### SNMP accepted-community regex — real bug caught

The v0.36.3 SNMP info-line patch assumed `onesixtyone` emitted
`[community] ip sysDescr` lines and matched `^\[`. onesixtyone actually
emits `<ip> [<community>] <sysDescr>` (IP first). Under the wrong regex
the dispatcher kept parking accepted communities silently in
`onesixtyone.txt` — the exact silent-by-design behaviour the rev5 patch
was supposed to close. Regex now matches on IP-first pattern; live-validated
against polinux/snmpd.

Lesson for future dispatcher patches: **a patch that didn't run against
a live container is a hope, not a fix** — the next time a dispatcher
grows a reach marker, a container-backed live validation is part of the
sprint, not an afterthought.

### Dashboard — M-14 closed (clickable evidence paths)

`network/report-dashboard.py` gains a new `--evidence-base URL` CLI arg
that wraps every rendered `evidence_path` in a one-click anchor. Default
behaviour (no base) is byte-stable with v0.36.3 — plain
`<code class="mono small">…</code>` cells — so untouched runs produce
identical output. With a base configured, every evidence cell wraps in:

```html
<a href="<base>/<path>" class="mono small evidence-link" rel="noopener">
  <code class="mono small">path</code>
</a>
```

Operators can point it at `.` (artifacts mirrored next to the dashboard),
a relative dir, or a full URL to a hosted artifact store. All five
render sites in `report-dashboard.py` were refactored to dispatch
through a new `render_evidence_cell(evidence_path)` helper; the `--evidence-base`
flag is piped in once at startup via `set_evidence_base()`.

Base normalization is defensive: trailing slashes on the base are
stripped (no double-slash URLs); leading slashes on evidence paths are
stripped so absolute-looking paths still join cleanly; both the path and
the href are HTML-escaped to keep XSS-safe.

**Audit status after v0.36.4**: 20/24 landed. The remaining 4 are
explicit scope deferrals (M-15 virtualized inbox, M-16 ATT&CK rollup,
M-18 print stylesheet, H-8 full path tooltip). The 24-item audit is
effectively closed.

### Documentation refresh

- `docs/review/DASHBOARD-UX-AUDIT-11DEC2026.md` gains a §8 fourth-pass
  status pass naming the M-14 landing.
- `docs/research/LIVE-SWEEP-REV6-11DEC2026-report.md` — new, scope-honest
  gap-closure campaign report.
- `wiki/mqtt.md` and `wiki/giop.md` refreshed in v0.36.3 for the stdlib
  probes; unchanged here.

## Upgrade notes

- No CLI flag changes beyond the additive `--evidence-base`. No schema
  changes. No breaking changes.
- `--evidence-base` is opt-in and does not change bytes in runs that
  don't pass it.

## Full CHANGELOG

See `[v0.36.4] — 2026-12-11` in `CHANGELOG.md`.

## Install / upgrade

```bash
git -C aranum pull --ff-only
git -C aranum checkout v0.36.4
```

## Regression suite

Full `aranumtoolkit/tests/` suite: **889 passed, 1 skipped, 202 subtests
passed** at release time (394 s). New regression tests in this release:
`TestEvidenceBaseM14` (6 cases). The existing `TestExportMenuH3`,
`TestAuditQuickwinsL20L22`, `TestMqttProbe`, and all previous audit-item
tests remain green.
