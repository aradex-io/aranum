---
service: jsonrpc
title: JSON-RPC (web + tcp)
ports: 8332, 8333, 8545, 8546, 8899, 9933, 30303
aliases: json-rpc, geth, erigon, bitcoin, solana
---

# JSON-RPC — quick wins

**When you see it:** a plain-TCP JSON stream or an HTTP endpoint replying to
`{"jsonrpc":"2.0","method":"rpc.discover","id":1}` with an OpenRPC document, or to a
chain-identity probe (`web3_clientVersion`, `getnetworkinfo`, `getVersion`). Any of
these is a full programmatic API — frequently exposing wallet operations, mempool
inspection, or node admin without authentication.

> Authorized testing only. Triage is read-only method discovery — no `personal_*`,
> no `miner_*`, no `admin_*` invocation.

## Triage (read-only)
```sh
# HTTP branch — rpc.discover then fallback to system.listMethods
curl -sk -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","method":"rpc.discover","id":1}' "http://H:8545/"
curl -sk -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","method":"system.listMethods","id":1}' "http://H:8545/"

# Chain-identity probes
curl -sk -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","method":"web3_clientVersion","params":[],"id":1}' "http://H:8545/"
curl -sk -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","method":"getnetworkinfo","params":[],"id":1}' "http://H:8332/"
curl -sk -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","method":"getVersion","id":1}' "http://H:8899/"

# TCP branch — identity then rpc.discover
(printf '{"jsonrpc":"2.0","method":"web3_clientVersion","id":1}\n'; sleep 1) | nc -w 3 H 8545
```

## Quick wins

### Ethereum geth/erigon — admin / personal namespace exposure
`web3_clientVersion` returns `Geth/v1.x` or `erigon/v2.x`. If `admin_nodeInfo`,
`personal_listAccounts`, or `miner_start` appear in `rpc_modules`, the node is running
with those namespaces exposed over JSON-RPC — that is wallet-draining surface.
```sh
curl -sk -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","method":"rpc_modules","id":1}' "http://H:8545/"
```
*Why:* `rpc_modules` enumerates the enabled method namespaces. A non-empty `personal`
or `miner` namespace on a mainnet node is a critical finding; on a devnet the
engagement decides scope.

### Bitcoin / forks — getnetworkinfo discloses version + wallet state
```sh
# The reply discloses: "version", "subversion", "localaddresses"
# Combined with wallet RPC (getwalletinfo) when enabled → key-material oracle.
```
*Why:* unauthenticated `getnetworkinfo` is intended; `getwalletinfo` returning data
without basic-auth is a configuration bug and is usually in-scope to report.

### Solana / Erigon chain-identity
`getVersion` on a Solana RPC returns the solana-core build. `eth_chainId` returns the
network id for any EVM chain — useful fingerprinting and often sufficient to confirm
that the endpoint is a non-test chain the engagement cares about.

## Avoid (don't do during triage)
- No `personal_sendTransaction`, `personal_unlockAccount`, `eth_sendTransaction`.
- No `miner_start` / `miner_stop`.
- No `admin_addPeer` or `admin_startRPC` — these alter node state.
- No bulk-method invocation; `rpc.discover` is enough to inventory the surface.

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
# Uses OpenRPC example params when the schema carries one, else [].
# CRITICAL / UNSAFE / UNKNOWN are never invoked — flag or no flag — per OPSEC §9.
```

Output per endpoint:
- `<ip>_<port>/methods.txt` — plain method list
- `<ip>_<port>/methods-classified.tsv` — name / verdict / param_count / summary
- `<ip>_<port>/_fuzz/<method>.json` — the request+response capture (opt-in only)

<!-- rev10:capabilities:start -->
<!-- synced from enum-jsonrpc.sh @ aranum v0.36.18 on 12DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.18)

### CLI flags

- `--help`
- `--port`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`curl`, `host`, `node`, `python3`

<!-- rev10:capabilities:end -->

<!-- aranum:dispatcher-findings:start -->
## Dispatcher findings (emitted by `enum-jsonrpc.sh`)

This list is auto-generated from the dispatcher source
(`aranumtoolkit/network/enum-jsonrpc.sh`) — every `hit`
and `miss` category the dispatcher can write to `_findings.txt`.

### Finding categories (`hit` calls)

- jsonrpc at answered chain-identity probe — client=…
- jsonrpc at answered chain-identity probe — JSON-RPC alive
- jsonrpc at … answered introspection (…): … method(s) returned
- jsonrpc at … classified: SAFE=… UNSAFE=… CRITICAL=… UNKNOWN=…
- jsonrpc at … smart-fuzz invoked … SAFE method(s), … returned a result — see ${fuzz_dir#

<!-- aranum:dispatcher-findings:end -->
