# aranum v0.36.3 — 2026-12-11

Third patch in the 11DEC2026 release train. Closes the remaining rev5
open-gap dispatcher work (giop + mqtt) and two more
`DASHBOARD-UX-AUDIT-11DEC2026` audit items on top of the dashboard H-3
Export menu landed in the same cycle.

## Highlights

### Service-enumeration validation against the live network

Two more rev5 open gaps closed, both re-validated against disposable
Docker containers on `127.0.0.1`:

- **giop (CORBA/IIOP)** — new `aranumtoolkit/network/_giop_probe.py` sends
  a CDR-aligned GIOP 1.0 `Request` on the `_non_existent` method against
  the `INIT` object key (big-endian, every primitive on its CDR-mandated
  alignment). Modern ORBs (Payara, newer TAO, recent OmniORB) silently
  dropped the legacy zero-body probe; the new helper elicits a
  Reply / LocateReply / MessageError / UserException from every compliant
  ORB. Live-validated against `payara/server-full:latest` (IIOP on 3700)
  — a 3128-byte GIOP 1.0 Reply carrying `IDL:omg.org/CORBA/BAD_PARAM:1.0`.
  `enum-giop.sh` prefers it when `python3` is available and emits `[i]`
  reach markers for the three reached-but-non-GIOP cases, so a
  reached-but-silent ORB registers as `probed-reached-info` in the
  sweep driver.

- **mqtt** — new `aranumtoolkit/network/_mqtt_probe.py` is a stdlib-only
  MQTT 3.1.1 `CONNECT` + `SUBSCRIBE $SYS/#` probe that removes the
  `mosquitto-clients` dependency that previously gated `enum-mqtt.sh`.
  Five stderr verdicts (`ok mqtt unauth connack=0 msgs=<N>` /
  `connack-reject code=<N>` / `not-mqtt` / `no-reply` / `tcp-error`). The
  `connack-reject` path translates into a `[i]` info-reach marker so an
  auth-required broker registers as `probed-reached-info`. Live-validated
  against `eclipse-mosquitto:2`: anon broker scores
  `[+] MQTT UNAUTH broker: 127.0.0.1:11883` + `[+] MQTT broker version:
  mosquitto version 2.1.4`; the same image with `allow_anonymous false`
  + a `password_file` returns `connack-reject code=5` and is recorded as
  `[i] MQTT broker reached … rejected anon CONNECT`.

Two additional `[i]` info-reach additions for rev5 open gap §2:

- **enum-snmp.sh** — emit a `[i]` info line + `hit` on every accepted
  community string `onesixtyone` discovers. Accepted default/common
  communities are themselves Low-severity info-disclosure findings.
- **enum-ftp.sh** — surface two more reached-service signals: the first
  `^220` greeting in the discovery phase, and a `226`-without-`530`
  anonymous-listing success in the enumeration phase.

### Dashboard UX — three more audit items landed

- **H-3 Export dropdown** — top-nav `⬇ Export` button exposes a
  *Structured* section (`findings.json` / `findings.sarif` /
  `posture.json` / `data.json`, each HEAD-probed so a run without a SARIF
  or posture snapshot doesn't offer a broken link) and a *Spreadsheet*
  section (two client-side CSV emitters: all findings, and
  inbox = critical + high). Row counts prefilled from
  `data.json.findings[]`; filenames `aranum-findings.csv` /
  `aranum-inbox.csv` built via `Blob` + `URL.createObjectURL` — no
  server round-trip. New `.export-dropdown` / `.exp-row` CSS mirrors the
  existing `.search-dropdown` family so dark + light themes work.
  Escape and outside-click close the dropdown; resize/scroll reposition
  it. New `TestExportMenuH3` regression test.

- **L-20 Quick service jump suppression** — host-detail "Quick service
  jump" card now hides only when the Port × Service inventory already
  carries an anchor to every service in `svcs`. Previously every
  host-detail page rendered a one-chip jump card whose only link was
  already in the port-rows table above it — visual duplication. A
  single-service host with no inventory rows still gets the jump card
  (it's the only service link on the page). New
  `_render_quick_service_jump(svcs, svc_chips, inv_rows)` helper.

- **L-22 Posture-table filter** — host-posture table gains
  `class="filterable"` with a group-aware carve-out in the filter JS:
  posture-group header rows don't count toward `matched / total`, but
  the post-pass hides a group header only when every data row beneath
  it is hidden, so matched rows never orphan from their group label.

Audit status after this release: **19 of the original 24 findings
landed**, 4 remain as explicit "Later" scope deferrals (M-15 virtualized
inbox, M-16 ATT&CK rollup, M-18 print stylesheet, H-8 full path
tooltip), and 1 half-open (M-14 clickable evidence paths, which needs an
`--evidence-base` CLI flag).

### Documentation refresh

- `README.md` Standalone-dashboard section updated to document the
  global search dropdown (v0.36.2), the Export dropdown (v0.36.3), and
  the AUTH-chip + DEFAULT_PORTS credentialed-run posture (v0.36.2).
- `docs/review/DASHBOARD-UX-AUDIT-11DEC2026.md` gains a §7 status pass
  listing every item landed in v0.36.2 and the v0.36.3 block.

## Upgrade notes

- No CLI flag changes, no schema changes, no breaking changes.
- `mosquitto-clients` is still accepted as a fallback for `enum-mqtt.sh`
  but is no longer required on hosts where `python3` is on PATH.

## Full CHANGELOG

See `[v0.36.3] — 2026-12-11` in `CHANGELOG.md` for the complete list of
entries landed in this release.

## Install / upgrade

```bash
git -C aranum pull --ff-only
git -C aranum checkout v0.36.3
```

## Regression suite

- Full `aranumtoolkit/tests/` suite green at release time.
- New regression tests in this release: `test_mqtt_probe.py`,
  `TestExportMenuH3`, `TestAuditQuickwinsL20L22` (4 cases), and the giop
  probe's dispatcher-level coverage.
