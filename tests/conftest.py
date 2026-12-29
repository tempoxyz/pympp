from __future__ import annotations

import os
import time

import httpx
import pytest
from hypothesis import HealthCheck, settings

from mpp.methods.tempo import TempoAccount
from mpp.methods.tempo._defaults import PATH_USD
from mpp.methods.tempo.intents import ChargeIntent
from tests.network import TEMPO

# How long the first integration test waits for the node to answer, like
# mppx's test/setup.global.ts. A fresh localnet container takes a few seconds.
NODE_READY_TIMEOUT = 60.0


def _wait_for_node(rpc_url: str, timeout: float = NODE_READY_TIMEOUT) -> None:
    """Wait until the node answers `eth_blockNumber` with a produced block."""
    deadline = time.monotonic() + timeout
    error: object = None
    with httpx.Client(timeout=10) as client:
        while True:
            try:
                resp = client.post(
                    rpc_url,
                    json={"jsonrpc": "2.0", "method": "eth_blockNumber", "params": [], "id": 1},
                )
                if int(resp.json()["result"], 16) > 0:
                    return
                error = "no block produced yet"
            except (httpx.HTTPError, KeyError, TypeError, ValueError) as exc:
                error = exc
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    f"Tempo {TEMPO.network} node at {rpc_url} not ready after {timeout:.0f}s "
                    f"({error}). Start the localnet with `make node`."
                )
            time.sleep(0.5)


# Selected by [tool.mutmut]: mutmut reruns tests in one process (which trips
# differing_executors) and times mutants itself, so runs must be deterministic.
settings.register_profile(
    "mutmut",
    database=None,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.differing_executors],
)


@pytest.fixture(scope="session")
def rpc_url():
    if not TEMPO.enabled:
        pytest.skip("TEMPO_NETWORK not set (localnet or moderato)")
    _wait_for_node(TEMPO.rpc_url)
    return TEMPO.rpc_url


@pytest.fixture(scope="session")
def chain_id(rpc_url):
    with httpx.Client(timeout=30) as client:
        resp = client.post(
            rpc_url,
            json={"jsonrpc": "2.0", "method": "eth_chainId", "params": [], "id": 1},
        )
        return int(resp.json()["result"], 16)


@pytest.fixture(scope="session")
def currency():
    if os.environ.get("TEMPO_CURRENCY"):
        return os.environ["TEMPO_CURRENCY"]
    return PATH_USD


@pytest.fixture
def charge_intent(rpc_url):
    return ChargeIntent(rpc_url=rpc_url)


def _tip20_balance(rpc_url: str, token: str, address: str, client: httpx.Client) -> int:
    call_data = "0x70a08231" + "0" * 24 + address[2:].lower()
    resp = client.post(
        rpc_url,
        json={
            "jsonrpc": "2.0",
            "method": "eth_call",
            "params": [{"to": token, "data": call_data}, "latest"],
            "id": 1,
        },
    )
    return int(resp.json()["result"], 16)


def _fund_account(rpc_url: str, address: str, currency: str) -> None:
    """Fund an account with the node's `tempo_fundAddress` faucet (localnet or Moderato)."""
    with httpx.Client(timeout=30) as client:
        resp = client.post(
            rpc_url,
            json={
                "jsonrpc": "2.0",
                "method": "tempo_fundAddress",
                "params": [address],
                "id": 1,
            },
        )
        result = resp.json()
        if "error" in result:
            raise RuntimeError(f"tempo_fundAddress failed: {result['error']}")
        if not result.get("result"):
            raise RuntimeError("tempo_fundAddress returned no transaction hashes")
        for _ in range(100):
            if _tip20_balance(rpc_url, currency, address, client) > 0:
                return
            time.sleep(0.2)
    raise RuntimeError(f"Account {address} not funded after tempo_fundAddress")


def _funded_account(rpc_url: str, currency: str, key_var: str) -> TempoAccount:
    """A pre-funded account from `key_var` when set, else a fresh one from the faucet.

    A fresh localnet holds no funds for configured (Moderato) keys, so it always uses the faucet.
    """
    if os.environ.get(key_var) and not TEMPO.is_localnet:
        return TempoAccount.from_env(key_var)
    account = TempoAccount.from_key("0x" + os.urandom(32).hex())
    _fund_account(rpc_url, account.address, currency)
    return account


@pytest.fixture(scope="session")
def funded_payer(rpc_url, currency):
    return _funded_account(rpc_url, currency, "TEMPO_TEST_PRIVATE_KEY")


@pytest.fixture(scope="session")
def funded_recipient(rpc_url, currency):
    return _funded_account(rpc_url, currency, "TEMPO_TEST_RECIPIENT_KEY")


@pytest.fixture(autouse=True)
def _implicit_memory_store(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Hand tempo and stripe charges built without a store an explicit MemoryStore.

    Production code never falls back to memory: a charge without a store raises (see
    mpp._replay_store.require_explicit_store). Most tests are about something else, so they get
    the opt-in here; a test about the store itself opts out with
    @pytest.mark.no_default_store.
    """
    if request.node.get_closest_marker("no_default_store") is not None:
        return
    from mpp.methods.stripe import intents as stripe_intents
    from mpp.store import MemoryStore

    for cls in (ChargeIntent, stripe_intents.ChargeIntent):
        original = cls.__init__

        def init(self, *args, _original=original, store=None, **kwargs):
            _original(self, *args, store=MemoryStore() if store is None else store, **kwargs)

        monkeypatch.setattr(cls, "__init__", init)


@pytest.fixture(autouse=True)
def _development_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run tests as development, whatever platform or environment runs them.

    Production runtimes refuse the in-memory replay store fallback (mpp._replay_store).
    """
    from mpp import _replay_store

    for name in (*_replay_store._PLATFORM_VARS, *_replay_store._ENVIRONMENT_VARS):  # pyright: ignore[reportPrivateUsage]
        monkeypatch.delenv(name, raising=False)
