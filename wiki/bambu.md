# Bambu Lab device correlation

## What aranum reports

Aranum labels a Bambu Lab device as **likely** and **Low severity** only when
Nmap evidence contains explicit BBL/Bambu identity plus compatible protocol or
identity evidence on another distinct endpoint. Multiple matches from one scan
record count once, and common or unidentified ports never identify the vendor.

The `enum-bambu.sh` dispatcher is evidence-only. It records the prior parser
correlation and sends no device packet. In particular, it does not treat port
3000 as HTTP, does not treat port 6000 as X11, does not attempt proprietary
framing, and does not authenticate to MQTT or FTPS.

## Operator follow-up

Validate the recorded scan evidence manually. Any authenticated device
enumeration requires separately supplied authorization and credentials and is
outside this automatic correlation path.

Review the parser's stored evidence offline:

```bash
jq '.device_correlations[] | select(.vendor == "Bambu Lab")' parsed-scan.json
```

<!-- rev10:capabilities:start -->
<!-- synced from enum-bambu.sh @ aranum v0.36.18 on 12DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.18)

### CLI flags

- `--port`

### External tools used

`nmap`

<!-- rev10:capabilities:end -->

<!-- capability-vocab:start -->

## Capability emit vocabulary

Tokens this dispatcher emits that the wiki didn't name
before.  Kept close to the dispatcher's own wording so a
future semantic check sees the coverage.

- `multi-signal` — emitted via `Bambu Lab likely: $ip (ports=$ports; multi-signal correlation, no live probe)`

<!-- capability-vocab:end -->

<!-- aranum:dispatcher-findings:start -->
## Dispatcher findings (emitted by `enum-bambu.sh`)

This list is auto-generated from the dispatcher source
(`aranumtoolkit/network/enum-bambu.sh`) — every `hit`
and `miss` category the dispatcher can write to `_findings.txt`.

### Finding categories (`hit` calls)

- Bambu Lab likely: … (ports=…; multi-signal correlation, no live probe)

<!-- aranum:dispatcher-findings:end -->
