#!/usr/bin/env python3
"""Pure tests for the S3 fail-closed lockout accountant."""

from __future__ import annotations

import importlib.util
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]
LOCKOUT_PATH = REPO / "aranumtoolkit" / "network" / "lockout.py"


def _load():
    spec = importlib.util.spec_from_file_location("aranum_lockout_tests", LOCKOUT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


LOCKOUT = _load()
ACCOUNT = ("domain", "CORP\\alice")


def test_k3_allows_exactly_two_failures_and_blocks_third():
    accountant = LOCKOUT.LockoutAccountant(3)

    assert accountant.reserve(ACCOUNT) is True
    accountant.record(ACCOUNT, "AUTH_FAIL")
    assert accountant.reserve(ACCOUNT) is True
    accountant.record(ACCOUNT, "AUTH_FAIL")

    assert accountant.failure_count(ACCOUNT) == 2
    assert accountant.reserve(ACCOUNT) is False


def test_observed_lockout_halts_immediately():
    accountant = LOCKOUT.LockoutAccountant(10)
    assert accountant.reserve(ACCOUNT) is True

    accountant.record(ACCOUNT, "server returned STATUS_ACCOUNT_LOCKED_OUT")

    assert accountant.is_halted(ACCOUNT) is True
    assert accountant.reserve(ACCOUNT) is False


def test_unknown_threshold_and_unknown_scope_fail_closed():
    assert LOCKOUT.LockoutAccountant(None).reserve(ACCOUNT) is False
    assert LOCKOUT.LockoutAccountant(3).reserve(("", "alice")) is False


def test_unresolved_reservation_is_restored_as_used_attempt():
    accountant = LOCKOUT.LockoutAccountant(3)
    accountant.restore([{
        "auth_scope": "domain", "account": "CORP\\alice",
        "reserved": True, "outcome": None,
    }])

    assert accountant.failure_count(ACCOUNT) == 1
    assert accountant.reserve(ACCOUNT) is True
    accountant.record(ACCOUNT, "AUTH_FAIL")
    assert accountant.reserve(ACCOUNT) is False


def test_accounts_can_reserve_in_parallel_but_two_transports_charge_twice():
    accountant = LOCKOUT.LockoutAccountant(4)
    bob = ("domain", "CORP\\bob")

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(accountant.reserve, [ACCOUNT, bob]))
    assert results == [True, True]
    accountant.record(ACCOUNT, "AUTH_FAIL")
    accountant.record(bob, "OK")

    # Alice's separate WinRM then SSH cells each take their own reservation.
    assert accountant.reserve(ACCOUNT) is True
    accountant.record(ACCOUNT, "AUTH_FAIL")
    assert accountant.failure_count(ACCOUNT) == 2
    assert accountant.failure_count(bob) == 0


def test_same_account_contention_never_exceeds_k_minus_one():
    accountant = LOCKOUT.LockoutAccountant(3)
    workers = 12
    ready = threading.Barrier(workers)

    def contend(_index):
        ready.wait()
        return accountant.reserve(ACCOUNT)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(contend, range(workers)))

    assert results.count(True) == 2
    assert accountant.failure_count(ACCOUNT) == 2
    assert accountant.reserve(ACCOUNT) is False


def test_restore_unknown_outcome_keeps_reservation_charged():
    accountant = LOCKOUT.LockoutAccountant(2)
    accountant.restore([{
        "auth_scope": "domain", "account": "CORP\\alice",
        "reserved": True, "outcome": "SOME_NEW_SUCCESS",
    }])

    assert accountant.failure_count(ACCOUNT) == 1
    assert accountant.reserve(ACCOUNT) is False

