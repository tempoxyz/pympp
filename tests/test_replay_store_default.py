"""A missing replay store is an error for charges; sessions and x402 keep their fallback."""

from __future__ import annotations

import logging
from typing import Any

import pytest

from mpp import _replay_store
from mpp.methods.evm import intents as evm_intents
from mpp.methods.stripe import server as stripe
from mpp.methods.tempo import intents as tempo_intents
from mpp.methods.tempo import server as tempo
from mpp.methods.tempo.session.server import _session as session
from mpp.server import Mpp
from mpp.store import MemoryStore

pytest.importorskip("eth_account")
from mpp.methods.evm import BASE_USDC  # noqa: E402
from mpp.methods.evm import server as evm  # noqa: E402

pytestmark = pytest.mark.no_default_store

RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
SECRET = "test-secret"
PRODUCTION = [
    ("AWS_LAMBDA_FUNCTION_NAME", "handler"),
    ("DYNO", "web.1"),
    ("FLY_APP_NAME", "api"),
    ("K_SERVICE", "api"),
    ("MPP_ENV", "production"),
    ("NETLIFY", "true"),
    ("NODE_ENV", "Production"),
    ("RAILWAY_ENVIRONMENT", "production"),
    ("RENDER", "true"),
    ("VERCEL", "1"),
]


def _tempo_charge(**options: object) -> Any:
    return tempo.charge(recipient=RECIPIENT, rpc_url="https://rpc.test", **options)  # type: ignore[arg-type]


def _stripe_charge(**options: object) -> Any:
    return stripe.charge(network_id="internal", secret_key="sk_test_123", **options)  # type: ignore[arg-type]


async def _never_settle(*args: object) -> str:
    raise AssertionError("not settled")


def _evm_charge(**options: object) -> Any:
    return evm.charge(currency=BASE_USDC, recipient=RECIPIENT, settle=_never_settle, **options)  # type: ignore[arg-type]


def _tempo_session(**options: object) -> Any:
    return tempo.session(recipient=RECIPIENT, chain_id=4217, **options)  # type: ignore[arg-type]


# Charges that settle through the replay ledger have no fallback: a missing store is an error.
REQUIRED = {"tempo.charge": _tempo_charge, "stripe.charge": _stripe_charge}
# Still on the per-process fallback outside production.
FALLBACK = {"evm.charge": _evm_charge, "tempo.session": _tempo_session}
METHODS = {**REQUIRED, **FALLBACK}


@pytest.mark.parametrize(("name", "value"), PRODUCTION)
def test_production_runtime_detects_platforms_and_environments(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    assert _replay_store.production_runtime() in (name, f"{name}=production")


@pytest.mark.parametrize(("name", "value"), [("MPP_ENV", "development"), ("NODE_ENV", "test")])
def test_production_runtime_ignores_other_environments(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    assert _replay_store.production_runtime() is None


@pytest.mark.parametrize("method", FALLBACK)
def test_development_keeps_the_fallback_with_a_warning(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    monkeypatch.setattr(evm_intents, "_warned_fallback_store", False)
    monkeypatch.setattr(session, "_warned_fallback_store", False)
    Mpp(methods=FALLBACK[method](), secret_key=SECRET)
    with caplog.at_level(logging.WARNING):
        store = {
            "evm.charge": evm_intents._fallback_store,  # pyright: ignore[reportPrivateUsage]
            "tempo.session": session._fallback_store,  # pyright: ignore[reportPrivateUsage]
        }[method]()
    assert isinstance(store, MemoryStore)
    assert [r.getMessage().startswith(f"{method} has no store") for r in caplog.records] == [True]


@pytest.mark.parametrize("production", [False, True])
@pytest.mark.parametrize("method", REQUIRED)
def test_a_charge_without_a_store_raises_at_construction(
    monkeypatch: pytest.MonkeyPatch, method: str, production: bool
) -> None:
    if production:
        monkeypatch.setenv("VERCEL", "1")
    with pytest.raises(RuntimeError, match=rf"{method} has no store configured") as error:
        Mpp(methods=REQUIRED[method](), secret_key=SECRET)
    assert "mpp.stores.RedisStore" in str(error.value)
    assert "mpp.stores.MemoryStore() explicitly" in str(error.value)


@pytest.mark.parametrize("method", FALLBACK)
def test_production_raises_at_construction_without_a_store(
    monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    monkeypatch.setenv("VERCEL", "1")
    with pytest.raises(
        RuntimeError, match=rf"{method} has no store configured.*\(VERCEL\)"
    ) as error:
        Mpp(methods=FALLBACK[method](), secret_key=SECRET)
    assert "mpp.stores.RedisStore" in str(error.value)
    assert "mpp.stores.MemoryStore() explicitly" in str(error.value)


@pytest.mark.parametrize(
    "fallback",
    [
        evm_intents._fallback_store,  # pyright: ignore[reportPrivateUsage]
        session._fallback_store,  # pyright: ignore[reportPrivateUsage]
    ],
    ids=["x402", "tempo.session"],
)
def test_production_refuses_the_fallback_without_mpp(
    monkeypatch: pytest.MonkeyPatch, fallback: object
) -> None:
    monkeypatch.setenv("MPP_ENV", "production")
    with pytest.raises(RuntimeError, match=r"MPP_ENV=production"):
        fallback()  # type: ignore[operator]


@pytest.mark.parametrize("method", METHODS)
@pytest.mark.parametrize("where", ["method", "mpp"])
@pytest.mark.parametrize("production", [False, True])
def test_an_explicit_memory_store_is_accepted(
    monkeypatch: pytest.MonkeyPatch, method: str, where: str, production: bool
) -> None:
    if production:
        monkeypatch.setenv("FLY_APP_NAME", "api")
    if where == "method":
        mpp = Mpp(methods=METHODS[method](store=MemoryStore()), secret_key=SECRET)
    else:
        mpp = Mpp(methods=METHODS[method](), secret_key=SECRET, store=MemoryStore())
    assert all(m._has_store is None or m._has_store() for m in mpp.methods)


@pytest.mark.asyncio
@pytest.mark.parametrize("production", [False, True])
async def test_a_direct_tempo_intent_without_a_store_refuses_before_challenging(
    monkeypatch: pytest.MonkeyPatch, production: bool
) -> None:
    """A direct intent without a store refuses before a payer can pay, not at verification."""
    from mpp.server.verify import verify_or_challenge

    if production:
        monkeypatch.setenv("K_SERVICE", "api")
    with pytest.raises(RuntimeError, match=r"tempo.charge has no store configured"):
        await verify_or_challenge(
            authorization=None,
            intent=tempo_intents.ChargeIntent(rpc_url="https://rpc.test"),
            request={"amount": "1000", "currency": RECIPIENT, "recipient": RECIPIENT},
            realm="api.example.com",
            secret_key=SECRET,
        )


@pytest.mark.asyncio
async def test_a_tempo_intent_without_a_store_refuses_to_settle() -> None:
    from mpp.methods.tempo.intents import ChargeIntent

    intent = ChargeIntent(rpc_url="https://rpc.test")
    with pytest.raises(RuntimeError, match=r"tempo.charge has no store configured"):
        await intent.broadcast(None, {})  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_a_stripe_intent_without_a_store_refuses_to_settle() -> None:
    from mpp.methods.stripe.intents import ChargeIntent

    intent = ChargeIntent(secret_key="sk_test_123")
    with pytest.raises(RuntimeError, match=r"stripe.charge has no store configured"):
        _ = intent._store  # pyright: ignore[reportPrivateUsage]


def test_mpp_supplies_the_store_to_a_stripe_charge() -> None:
    store = MemoryStore()
    [method] = [_stripe_charge()]  # type: ignore[list-item]
    mpp = Mpp(methods=[method], secret_key=SECRET, store=store)
    assert mpp.methods[0]._has_store is not None and mpp.methods[0]._has_store()  # pyright: ignore[reportPrivateUsage]
