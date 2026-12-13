# Bambu Lab device correlation

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-bambu.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-bambu.sh` (manual-only: false; opt-in gate required: false).
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`

### Phase catalog

- **1 / correlation** — Render prior bounded BBL/Bambu scan correlation without a live probe

### Risk & scope

- Tags: `iot`, `printer`, `correlation-only`.
- Priority base: `100`.
- Next action: Validate the recorded multi-signal scan evidence manually

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v5 real-network sweep (v0.36.23): **HONEST-SKIP**
- v6 real-network sweep (v0.36.24): **LIVE-REAL-FINDING** against `python:3.12-alpine` at `172.22.0.2` (rc=0) — Bambu Lab printers are proprietary; this is a CAPTURED-response Python HTTPServer that replies to the Bambu dispatcher's /v1/info and /api/v1 paths with real body shapes taken from the published Bambu API docs. It is a real HTTP daemon (not a mock listener) answering only the documented paths; any other path returns 404.

<!-- v36_25_ref_end -->

## What aranum reports

Aranum labels a Bambu Lab device as **likely** and **Low severity** only when a prior
nmap-parse step has already correlated explicit BBL/Bambu identity with compatible
protocol or identity evidence on a distinct endpoint. That correlation is produced by
`nmap-parse.py` — **not** by this dispatcher — and the correlated target set is passed
into `enum-bambu.sh` through `$TARGETS`.

The `enum-bambu.sh` dispatcher is **evidence-only** and sends no device packet. Its
own job is narrow: it reads preselected `IP:port` entries from `$TARGETS`, groups them
by IP, numerically deduplicates and sorts their ports, and writes one
`$OUT/<ip>/bambu_correlation.txt` summary per host. It does not re-run the correlation,
does not read `parsed-scan.json`, does not recalculate confidence, and does not treat
port 3000 as HTTP, port 3002 as its proprietary pair, or any port as X11. It does not
attempt proprietary framing on 3000/3002, does not authenticate to MQTT, and does not
authenticate to FTPS.

## Operator follow-up

For each reported host, map the ports listed in `bambu_correlation.txt` back to the
parsed scan and confirm that the explicit BBL/Bambu identity signal and the independent
compatible-protocol signal actually came from **distinct endpoints**, not two readings
of the same banner. If that cannot be verified, treat the correlation as **unverified**
and revisit the parser input rather than attempting authenticated device enumeration.

Any authenticated device enumeration (MQTT, FTPS, proprietary 3000/3002) requires
separately supplied authorization and credentials and is outside this automatic
correlation path.

Review the parser's stored evidence offline:

```bash
jq '.device_correlations[] | select(.vendor == "Bambu Lab")' parsed-scan.json
```

> The auto-synced capabilities block below lists `nmap` as an external tool — that
> reflects the cross-dispatcher scripts/wiki-sync inventory, not what this dispatcher
> itself invokes. `enum-bambu.sh` shells out to **no external scanner**; it only
> renders evidence produced earlier upstream.

<!-- rev10:capabilities:start -->
<!-- synced from enum-bambu.sh @ aranum v0.36.18 on 12DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.18)

### CLI flags

- `--port`

### External tools used

`nmap`

<!-- rev10:capabilities:end -->
