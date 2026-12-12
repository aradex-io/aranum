# Bambu Lab device correlation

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
