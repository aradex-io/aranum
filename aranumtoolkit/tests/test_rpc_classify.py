#!/usr/bin/env python3
"""test_rpc_classify.py — regression for the shared RPC-safety classifier.

`_rpc_classify.sh` decides which XML-RPC / JSON-RPC methods are safe to
invoke during smart fuzzing. The boundary rules are subtle (dot/underscore
tokens, camelCase, substring collisions like `block`↔`lock` and
`settings`↔`set`) so every edge case is pinned here.

OPSEC: CRITICAL / UNSAFE / UNKNOWN must never be invoked regardless of
operator opt-in; only SAFE is reachable, and only under
ARANUM_RPC_INVOKE_SAFE=1 — that gate is enforced in the dispatchers, not
here. This file guards the classifier verdicts those dispatchers depend on.
"""
from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CLASSIFIER = REPO / "aranumtoolkit" / "network" / "_rpc_classify.sh"


def classify(name: str) -> str:
    script = (
        f'set -uo pipefail\n'
        f'. "{CLASSIFIER}"\n'
        f'rpc_classify "$1"\n'
    )
    r = subprocess.run(
        ["bash", "-c", script, "bash", name],
        capture_output=True, text=True, timeout=5,
    )
    if r.returncode != 0:
        raise RuntimeError(f"classifier exit {r.returncode}: {r.stderr}")
    return r.stdout.strip()


SAFE_CASES = [
    # Introspection
    "system.listMethods",
    "system.methodSignature",   # NOT UNSAFE despite containing "sign"
    "system.methodHelp",
    "system.getCapabilities",
    "rpc.discover",
    "rpc.describe",
    # Ethereum reads (classifier must not false-positive on "block"↔"lock"
    # or on substring matches like "number" / "balance").
    "web3_clientVersion",
    "eth_blockNumber",
    "eth_getBalance",
    "eth_getBlockByNumber",
    "eth_chainId",
    "eth_gasPrice",
    "net_version",
    "net_peerCount",
    # Bitcoin / Solana / Polkadot reads
    "getVersion",
    "getIdentity",
    "getnetworkinfo",
    "getBlockCount",
    "getpeerinfo",
    "uptime",
    # Generic reader patterns
    "listUsers",
    "describeThing",
    "fetchData",
    "getSettings",      # NOT UNSAFE despite containing "set"
    "listClockDrift",
    "clockGet",
]

UNSAFE_CASES = [
    # Reader-prefixed names with an embedded mutator — demote to UNSAFE.
    "listAndDelete",
    "getOrCreateUser",
    "getOrSet",
    "fetchAndSave",
    # Pure mutators
    "setUser",
    "deleteAccount",
    "runCommand",
    "createProject",
    "sendMessage",
    "putItem",
    "dropTable",
    # Reader with "open" token — "open" is a mutator and demotes.
    "getOpenSSLVersion",
]

CRITICAL_CASES = [
    # Known exploitation primitives
    "pingback.ping",
    "wp.getUsersBlogs",
    "supervisor.readProcessStderrLog",
    "supervisor.startProcess",
    "system.multicall",
    # Ethereum state-changing / admin / debug / trace / txpool
    "eth_sendTransaction",
    "eth_sendRawTransaction",
    "eth_sign",
    "admin_nodeInfo",
    "admin_addPeer",
    "personal_listAccounts",
    "personal_unlockAccount",
    "miner_start",
    "miner_stop",
    "debug_traceTransaction",
    "txpool_content",
    # Exec / shell / wallet / password / root segments
    "rce.cmd",
    "system.exec",
    "runtime.exec",
    "shell.eval",
    "shell_exec",
    "wallet.unlock",
    "foo.admin.bar",
    "resetPassword",
    "showPassword",
    "WalletGetBalance",
]

UNKNOWN_CASES = [
    "fooBar",
    "someMethod",
    "doStuff",
    "listening_server",   # not "list" token — "listening" has no boundary
    "",
    "ethereum.blockchain.height",   # no classifier signal
]


class TestRpcClassify(unittest.TestCase):
    def _assert_class(self, name: str, expected: str) -> None:
        got = classify(name)
        self.assertEqual(got, expected,
                         f"classify({name!r}) → {got}, expected {expected}")

    def test_safe(self):
        for n in SAFE_CASES:
            with self.subTest(name=n):
                self._assert_class(n, "SAFE")

    def test_unsafe(self):
        for n in UNSAFE_CASES:
            with self.subTest(name=n):
                self._assert_class(n, "UNSAFE")

    def test_critical(self):
        for n in CRITICAL_CASES:
            with self.subTest(name=n):
                self._assert_class(n, "CRITICAL")

    def test_unknown(self):
        for n in UNKNOWN_CASES:
            with self.subTest(name=n):
                self._assert_class(n, "UNKNOWN")

    def test_invoke_gate_default_off(self):
        """rpc_invoke_safe_enabled is a hard opt-in via env var."""
        script = (
            f'set -uo pipefail\n'
            f'. "{CLASSIFIER}"\n'
            f'rpc_invoke_safe_enabled && echo on || echo off\n'
        )
        env_off = subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True,
            env={"PATH": "/usr/bin:/bin"}, timeout=5,
        )
        self.assertEqual(env_off.stdout.strip(), "off")
        env_on = subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True,
            env={"PATH": "/usr/bin:/bin", "ARANUM_RPC_INVOKE_SAFE": "1"},
            timeout=5,
        )
        self.assertEqual(env_on.stdout.strip(), "on")


if __name__ == "__main__":
    unittest.main()
