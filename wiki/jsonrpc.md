---
service: jsonrpc
title: JSON-RPC (web + tcp)
ports: 8332, 8333, 8545, 8546, 8899, 9933, 30303
aliases: json-rpc, geth, erigon, bitcoin, solana
---

# JSON-RPC — quick wins

**When you see it:** an HTTP(S) endpoint that replies to
`{"jsonrpc":"2.0","method":"rpc.discover","id":1}` with an OpenRPC document, or to a
chain-identity probe (`web3_clientVersion`, `getnetworkinfo`, `getVersion`). A positive
identity reply is proof that **JSON-RPC is alive** on the endpoint — nothing more. What
the server actually exposes is established separately by method introspection
(`rpc.discover` → `system.listMethods` fallback) and by the classification table the
dispatcher writes alongside it.

`enum-jsonrpc.sh` speaks JSON-RPC over HTTP(S) exclusively — including on the "chain TCP"
ports 8332 / 8545 / 8546 / 8899 / 9933, where it still sends a `curl -X POST` and expects
the server to be fronted by an HTTP listener. It does **not** probe raw newline-delimited
TCP JSON streams; if a target speaks only cleartext line-framed JSON, use `nc` by hand.

> Authorized testing only. Triage is read-only method discovery — no `personal_*`,
> no `miner_*`, no `admin_*` invocation.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-jsonrpc.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-jsonrpc.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `8332, 8333, 8545, 8546, 8899, 9933, 30303`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`

### Phase catalog

- **1 / discovery** — JSON-RPC endpoint and identity probe
- **2 / enumeration** — rpc.discover/listMethods surface mapping

### Risk & scope

- Tags: `web`, `chain`, `api`, `rpc`.
- Priority base: `640`.
- Next action: Review discovered methods, especially admin_*, personal_*, miner_start

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
# HTTP branch — rpc.discover then fallback to system.listMethods.
# The dispatcher sweeps six paths in order — /rpc, /jsonrpc, /json-rpc,
# /api/jsonrpc, /api/v1/rpc, / — and stops at the first path that returns
# a parseable method list. Reproduce by hand against each:
for p in /rpc /jsonrpc /json-rpc /api/jsonrpc /api/v1/rpc /; do
  curl -sk -X POST -H 'Content-Type: application/json' \
    --data '{"jsonrpc":"2.0","method":"rpc.discover","id":1}' "http://H:8545${p}"
done
curl -sk -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","method":"system.listMethods","id":1,"params":[]}' "http://H:8545/"

# Chain-identity probes — note the JSON-RPC version the dispatcher actually sends:
#   - Bitcoin  uses jsonrpc 1.0 and omits `params` (match this when reproducing by hand)
#   - Ethereum uses jsonrpc 2.0 and omits `params`
#   - Solana   uses jsonrpc 2.0 and omits `params`
curl -sk -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","method":"web3_clientVersion","id":1}' "http://H:8545/"
curl -sk -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"1.0","method":"getnetworkinfo","id":1}'     "http://H:8332/"
curl -sk -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","method":"getVersion","id":1}'         "http://H:8899/"

# NOTE: port 8546 (Ethereum WebSocket/TLS variant) is auto-upgraded to https by the
# dispatcher's port→scheme table; use `https://H:8546/` when reproducing by hand.
```

## Quick wins

**Decision gate after the dispatcher run:** open the first-hit classified table —
`$OUT/<ip>/jsonrpc_<port>_<slug>_methods-classified.tsv` — before invoking anything.
The columns are `method \t class \t params \t summary`; sort on `class` and triage
`CRITICAL` rows first, then **manually** read `UNKNOWN` summaries (those are methods the
regex classifier could not match). `SAFE` rows are the only ones the opt-in fuzzer will
ever invoke.

### Ethereum geth/erigon — admin / personal / miner method exposure
`web3_clientVersion` fingerprints the client (Geth, Erigon, Nethermind, …). The
dispatcher then enumerates **individual methods** via `rpc.discover` (OpenRPC) or
`system.listMethods` — not via `rpc_modules`, which lists enabled **namespaces** rather
than methods. The classifier flags each individual admin / personal / miner method it
sees:
```sh
# Mirror the dispatcher's enumeration path
curl -sk -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","method":"rpc.discover","id":1}'                     "http://H:8545/"
curl -sk -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","method":"system.listMethods","id":1,"params":[]}'    "http://H:8545/"
```
*Why:* a CRITICAL hit on `admin_nodeInfo`, `admin_peers`, any `personal_*`, any
`miner_*`, `eth_sendTransaction`, `eth_sendRawTransaction`, any `eth_sign*`, any
`debug_*`, `trace_*`, or `txpool_*` is wallet-draining / control-plane surface on a
mainnet node. `rpc_modules`, if you still want the namespace summary, is a convenience
probe and not what the dispatcher relies on.

### Bitcoin / forks — getnetworkinfo discloses rpcauth gap
```sh
# JSON-RPC 1.0 — match the dispatcher's wire format when reproducing by hand
curl -sk -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"1.0","method":"getnetworkinfo","id":1}' "http://H:8332/"
```
*Why:* an unauthenticated `getnetworkinfo` on a Bitcoin Core node is **not** normal —
the dispatcher's own guidance treats it as a configuration bug (the `rpcauth=` / `rpcuser`
line is missing or has been bypassed). Any wallet method (`getwalletinfo`,
`listunspent`, `dumpprivkey`) answering without auth from the same endpoint escalates
severity to CRITICAL.

### Solana / Erigon chain-identity
`getVersion` on a Solana RPC returns the solana-core build. `eth_chainId` returns the
network id for any EVM chain — useful fingerprinting and often sufficient to confirm
that the endpoint is a non-test chain the engagement cares about.

## Avoid (don't do during triage)
- No `personal_sendTransaction`, `personal_unlockAccount`, `eth_sendTransaction`.
- No `miner_start` / `miner_stop`.
- No `admin_addPeer` or `admin_startRPC` — these alter node state.
- `rpc.discover` is the **primary** inventory probe but not the final word:
  when the server does not implement OpenRPC, the dispatcher falls back to
  `system.listMethods` — reproduce the fallback by hand if the first probe is empty.

## Smart-fuzz introspection (v0.36.1+)

Starting in v0.36.1, `enum-jsonrpc.sh` classifies every method returned by
`rpc.discover` / `system.listMethods` via a shared regex
(`aranumtoolkit/network/_rpc_classify.sh`) into `SAFE / UNSAFE / CRITICAL / UNKNOWN`.
When the server speaks OpenRPC, per-method parameter metadata (names, required flags,
example payloads) is kept and used when the SAFE-invocation opt-in is set.

- CRITICAL banners emit by name for Ethereum (admin/personal/miner/eth_send/
  debug/trace/txpool), Bitcoin (dumpprivkey, walletpassphrase, …), and Solana
  (requestAirdrop, setValidatorIdentity).
- Classification is boundary-aware — `eth_getBlockByNumber`, `getnetworkinfo`,
  `web3_clientVersion` stay SAFE, no substring collisions.

### Opt-in invocation of SAFE methods

```sh
ARANUM_RPC_INVOKE_SAFE=1 ./enum-jsonrpc.sh --targets ./targets --output ./out
# ARANUM_RPC_FUZZ_LIMIT=25   — max SAFE invocations per endpoint (default 25)
# ARANUM_RPC_FUZZ_TIMEOUT=6  — per-invocation seconds (default 6)
```

Parameter policy — carefully read before assuming a method will be called:
- If OpenRPC carries an example payload for the method, that example is used.
- If OpenRPC declares zero params, `[]` is used.
- If `system.listMethods` was the source (no schema at all), `[]` is used.
- Otherwise — method has params but no example — the method is **skipped**.
  The dispatcher never synthesises parameter values.
- CRITICAL / UNSAFE / UNKNOWN are never invoked — flag or no flag — per OPSEC §9.

Output per endpoint (slug = HTTP path with `/` and `.` mangled to `_`;
`/` on its own becomes `root`):
- `$OUT/<ip>/jsonrpc_<port>_<slug>.json` — the raw introspection response
- `$OUT/<ip>/jsonrpc_<port>_<slug>_methods.tsv` — parsed method rows
- `$OUT/<ip>/jsonrpc_<port>_<slug>_methods-classified.tsv` — method / class / params / summary
- `$OUT/<ip>/jsonrpc_<port>_<slug>_fuzz/<method>.json` — response capture per invoked SAFE method (opt-in; response only — the request is reconstructable from the method name and the `params` column of the classified table).

For a chain-TCP port with no HTTP-method match the dispatcher still writes
`jsonrpc_<port>_identity.json` (the raw chain-identity response).

<!-- rev10:capabilities:start -->
<!-- synced from enum-jsonrpc.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--help`
- `--port`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`curl`, `host`, `node`, `python3`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-jsonrpc.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `aranum-v8-jsonrpc:lab`

**Wire-protocol surface:** REAL-DAEMON — python:3.12 + the upstream `jsonrpcserver` PyPI library (v5.0.9) handling real JSON-RPC 2.0 parsing, method dispatch and error framing. Exposes Ethereum-style methods (web3_clientVersion, eth_blockNumber, eth_chainId, net_version). The dispatcher reads real JSON-RPC bytes from the real third-party library, not stdlib mimic.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.37s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

