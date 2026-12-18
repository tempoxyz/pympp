"""Recovering a Stripe charge whose outcome was unknown (mppx#1572, mppx#1590)."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from mpp import ChallengeEcho, Credential
from mpp.errors import (
    CredentialReplayedError,
    InternalPaymentError,
    PaymentOutcomeUnknownError,
)
from mpp.methods.stripe import ChargeIntent
from mpp.methods.stripe.analytics import sdk_identifier
from mpp.methods.stripe.connect import ConnectSettlement
from mpp.methods.stripe.intents import _charge_key
from mpp.store import MemoryStore

REQUEST: dict[str, Any] = {
    "amount": "150",
    "currency": "usd",
    "methodDetails": {"networkId": "bn_test", "paymentMethodTypes": ["card"]},
}


def credential(spt: str = "spt_test_abc") -> Credential:
    return Credential(
        challenge=ChallengeEcho(
            id="challenge-1",
            realm="api.example.com",
            method="stripe",
            intent="charge",
            request="eyJ0ZXN0IjoidHJ1ZSJ9",
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        ),
        payload={"spt": spt},
        source="stripe:test",
    )


def replay(status: str, pi: str = "pi_1") -> Any:
    headers = {"idempotent-replayed": "true"}
    return SimpleNamespace(id=pi, status=status, last_response=SimpleNamespace(headers=headers))


def fresh(status: str = "succeeded", pi: str = "pi_1") -> Any:
    return SimpleNamespace(id=pi, status=status, last_response=SimpleNamespace(headers={}))


class Intents:
    def __init__(self, *responses: Any, statuses: tuple[str, ...] = ()) -> None:
        self.responses = list(responses)
        self.statuses = list(statuses)
        self.created: list[tuple[dict[str, Any], dict[str, Any]]] = []
        self.retrieved: list[tuple[str, dict[str, Any]]] = []

    async def create_async(self, body: dict[str, Any], options: dict[str, Any]) -> Any:
        self.created.append((body, options))
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response

    async def retrieve_async(self, payment_intent: str, options: dict[str, Any]) -> Any:
        self.retrieved.append((payment_intent, options))
        return SimpleNamespace(id=payment_intent, status=self.statuses.pop(0))


def intent(*responses: Any, store: Any = None, statuses: tuple[str, ...] = ()) -> ChargeIntent:
    return ChargeIntent(
        client=SimpleNamespace(payment_intents=Intents(*responses, statuses=statuses)),
        store=store,
    )


def calls(charge: ChargeIntent) -> Intents:
    return charge._client.payment_intents  # pyright: ignore[reportOptionalMemberAccess]


class ServerError(Exception):
    def __init__(self, status: int, *, replayed: bool = False) -> None:
        super().__init__("Stripe error")
        self.http_status = status
        self.headers = {"idempotent-replayed": "true"} if replayed else {}


async def test_unknown_outcome_then_same_credential_recovers_once() -> None:
    charge = intent(TimeoutError("lost reply"), replay("succeeded"))
    paid = credential()
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(paid, REQUEST)
    assert caught.value.retry_after == 2
    receipt = await charge.verify(paid, REQUEST)
    assert receipt.reference == "pi_1"
    keys = [options["idempotency_key"] for _, options in calls(charge).created]
    assert keys == ["mpp_challenge-1_spt_test_abc"] * 2
    with pytest.raises(CredentialReplayedError, match="already been processed"):
        await charge.verify(paid, REQUEST)
    assert len(calls(charge).created) == 2


async def test_replayed_processing_payment_intent_is_read_again() -> None:
    charge = intent(
        TimeoutError("lost reply"), replay("processing"), statuses=("processing", "succeeded")
    )
    paid = credential()
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(paid, REQUEST)
    # The replay keeps returning the first response, so its PaymentIntent is read again.
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(paid, REQUEST)
    assert caught.value.retry_after == 2
    # Once its PaymentIntent is known, it is read without sending the charge again.
    receipt = await charge.verify(paid, REQUEST)
    assert receipt.reference == "pi_1"
    assert len(calls(charge).created) == 2
    assert [pi for pi, _ in calls(charge).retrieved] == ["pi_1", "pi_1"]
    with pytest.raises(CredentialReplayedError):
        await charge.verify(paid, REQUEST)


async def test_secret_key_path_reads_a_replayed_processing_payment_intent() -> None:
    http_client = AsyncMock(spec=httpx.AsyncClient)
    http_client.post.side_effect = [
        httpx.ReadTimeout("lost reply"),
        httpx.Response(
            200,
            json={"id": "pi_1", "status": "processing"},
            headers={"idempotent-replayed": "true"},
        ),
    ]
    http_client.get.return_value = httpx.Response(200, json={"id": "pi_1", "status": "succeeded"})
    charge = ChargeIntent(secret_key="sk_test", http_client=http_client)
    paid = credential()
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(paid, REQUEST)
    receipt = await charge.verify(paid, REQUEST)
    assert receipt.reference == "pi_1"
    url = http_client.get.await_args.args[0]
    assert url == "https://api.stripe.com/v1/payment_intents/pi_1"
    assert "Stripe-Account" not in http_client.get.await_args.kwargs["headers"]


async def test_fresh_success_after_unknown_outcome_is_served_once() -> None:
    charge = intent(TimeoutError("lost reply"), fresh("succeeded"))
    paid = credential()
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(paid, REQUEST)
    assert (await charge.verify(paid, REQUEST)).reference == "pi_1"
    with pytest.raises(CredentialReplayedError):
        await charge.verify(paid, REQUEST)


async def test_credentials_with_different_spts_keep_separate_records() -> None:
    charge = intent(TimeoutError("lost reply"), fresh("succeeded", "pi_2"), replay("succeeded"))
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(credential("spt_a"), REQUEST)
    assert (await charge.verify(credential("spt_b"), REQUEST)).reference == "pi_2"
    assert (await charge.verify(credential("spt_a"), REQUEST)).reference == "pi_1"


async def test_replay_of_an_unrecorded_charge_is_a_replayed_credential() -> None:
    # A separate store holds no pending record, so Stripe's replay can't pay for this request.
    charge = intent(replay("succeeded"))
    with pytest.raises(CredentialReplayedError, match="already been processed"):
        await charge.verify(credential(), REQUEST)
    # Its reservation was released.
    assert await charge._store.get(_charge_key("challenge-1", "spt_test_abc")) is None


async def test_instances_sharing_a_store_recover() -> None:
    shared = MemoryStore()
    with pytest.raises(PaymentOutcomeUnknownError):
        await intent(TimeoutError("lost reply"), store=shared).verify(credential(), REQUEST)
    other = intent(replay("succeeded"), store=shared)
    assert (await other.verify(credential(), REQUEST)).reference == "pi_1"


async def test_store_that_cannot_write_stops_the_charge() -> None:
    store = MemoryStore()
    store.compare_and_set = AsyncMock(side_effect=RuntimeError("down"))  # type: ignore[method-assign]
    charge = intent(fresh(), store=store)
    with pytest.raises(InternalPaymentError):
        await charge.verify(credential(), REQUEST)
    assert calls(charge).created == []


async def test_store_failure_while_recovering_is_not_a_replay() -> None:
    store = MemoryStore()
    charge = intent(TimeoutError("lost reply"), replay("succeeded"), store=store)
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(credential(), REQUEST)
    store.get = AsyncMock(side_effect=RuntimeError("down"))  # type: ignore[method-assign]
    with pytest.raises(InternalPaymentError):
        await charge.verify(credential(), REQUEST)


async def test_unwritable_pending_record_has_no_retry_after() -> None:
    store = MemoryStore()
    original = store.compare_and_set
    writes = 0

    async def compare_and_set(key: str, expected: Any, value: Any) -> bool:
        nonlocal writes
        writes += 1
        if writes > 1:
            raise RuntimeError("down")
        return await original(key, expected, value)

    store.compare_and_set = compare_and_set  # type: ignore[method-assign]
    charge = intent(TimeoutError("lost reply"), store=store)
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(credential(), REQUEST)
    assert caught.value.retry_after is None


async def test_replayed_stripe_5xx_has_no_retry_after() -> None:
    charge = intent(ServerError(500, replayed=True))
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(credential(), REQUEST)
    assert caught.value.retry_after is None


async def test_replayed_refusal_settles_a_pending_charge() -> None:
    refusal = ServerError(402, replayed=True)
    refusal.json_body = {"error": {"type": "card_error", "code": "card_declined"}}  # type: ignore[attr-defined]
    charge = intent(TimeoutError("lost reply"), refusal)
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(credential(), REQUEST)
    with pytest.raises(Exception) as caught:
        await charge.verify(credential(), REQUEST)
    assert getattr(caught.value, "code", None) == "stripe.card_declined"
    assert await charge._store.get(_charge_key("challenge-1", "spt_test_abc")) is None


async def test_pending_charge_stays_on_its_connect_account() -> None:
    charge = intent(TimeoutError("lost reply"), replay("succeeded"))
    paid = credential()
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(paid, REQUEST, connect=ConnectSettlement(stripe_account="acct_a"))
    # Another account would make a new charge: the pending charge is not sent there.
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(paid, REQUEST, connect=ConnectSettlement(stripe_account="acct_b"))
    assert len(calls(charge).created) == 1
    receipt = await charge.verify(paid, REQUEST, connect=ConnectSettlement(stripe_account="acct_a"))
    assert receipt.reference == "pi_1"


async def test_recovered_charge_sends_the_sdk_identifier_it_was_first_sent_with() -> None:
    store = MemoryStore()
    key = _charge_key("challenge-1", "spt_test_abc")
    expires = (datetime.now(UTC) + timedelta(hours=1)).timestamp() * 1000
    # A charge left pending by another version.
    record = {"expires": expires, "sdk": "pympp/0.0.1", "type": "mppx:stripe:pending"}
    await store.put(key, json.dumps(record))
    charge = intent(replay("succeeded"), store=store)
    assert (await charge.verify(credential(), REQUEST)).reference == "pi_1"
    body, _ = calls(charge).created[0]
    assert body["metadata"]["mpp_sdk"] == "pympp/0.0.1"


async def test_pending_record_keeps_the_sdk_identifier_options_set() -> None:
    charge = intent(TimeoutError("lost reply"), replay("succeeded"))
    paid = credential()
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(paid, REQUEST, {"metadata": {"mpp_sdk": "custom"}})
    stored = await charge._store.get(_charge_key("challenge-1", "spt_test_abc"))
    assert json.loads(stored)["sdk"] == "custom"
    # The retry sends the identifier the create was first sent with, whatever the options say now.
    await charge.verify(paid, REQUEST, {"metadata": {"mpp_sdk": "changed"}})
    body, _ = calls(charge).created[1]
    assert body["metadata"]["mpp_sdk"] == "custom"


async def test_reservation_records_this_builds_sdk_identifier() -> None:
    charge = intent(TimeoutError("lost reply"))
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(credential(), REQUEST)
    stored = await charge._store.get(_charge_key("challenge-1", "spt_test_abc"))
    assert json.loads(stored)["sdk"] == sdk_identifier()


def test_store_without_compare_and_set_is_refused() -> None:
    class PlainStore:
        async def get(self, key: str) -> Any: ...
        async def put(self, key: str, value: Any) -> None: ...
        async def delete(self, key: str) -> None: ...

    with pytest.raises(TypeError, match="compare_and_set"):
        ChargeIntent(secret_key="sk_test", store=PlainStore())  # type: ignore[arg-type]


async def test_cleanup_timers_are_one_per_record_and_forgotten_once_fired(monkeypatch) -> None:
    import mpp.methods.stripe.intents as intents

    monkeypatch.setattr(intents, "_record_expiry", lambda _expires: intents._now_ms() + 50)
    charge = intent(TimeoutError("lost reply"), TimeoutError("lost again"))
    paid = credential()
    for _ in range(2):
        with pytest.raises(PaymentOutcomeUnknownError):
            await charge.verify(paid, REQUEST)
    key = _charge_key("challenge-1", "spt_test_abc")
    assert list(charge._timers) == [key]
    await asyncio.sleep(0.2)
    assert charge._timers == {}
    assert await charge._store.get(key) is None


async def test_aclose_cancels_pending_cleanup_timers() -> None:
    charge = intent(TimeoutError("lost reply"))
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(credential(), REQUEST)
    (handle,) = charge._timers.values()
    await charge.aclose()
    assert charge._timers == {}
    assert handle.cancelled()


async def test_records_in_a_shared_memory_store_are_cleaned_up_too() -> None:
    charge = intent(TimeoutError("lost reply"), store=MemoryStore())
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(credential(), REQUEST)
    assert list(charge._timers) == [_charge_key("challenge-1", "spt_test_abc")]
    await charge.aclose()


async def test_store_refusing_compare_and_set_keeps_charges_in_this_process(caplog) -> None:
    class NoScripting(MemoryStore):
        async def compare_and_set(self, key: str, expected: Any, value: Any) -> bool:
            raise NotImplementedError("Redis server refused EVAL")

    store = NoScripting()
    charge = intent(TimeoutError("lost reply"), replay("succeeded"), store=store)
    paid = credential()
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(paid, REQUEST)
    assert caught.value.retry_after == 2
    assert "cannot compare_and_set" in caplog.text
    # Recovery still works within this process.
    assert (await charge.verify(paid, REQUEST)).reference == "pi_1"
    with pytest.raises(CredentialReplayedError):
        await charge.verify(paid, REQUEST)
    assert await store.get(_charge_key("challenge-1", "spt_test_abc")) is None


async def test_unwritable_served_record_leaves_the_charge_pending_with_its_payment_intent() -> None:
    store = MemoryStore()
    original = store.compare_and_set

    async def compare_and_set(key: str, expected: Any, value: Any) -> bool:
        if value is not None and json.loads(value)["type"] == "mppx:stripe:served":
            store.compare_and_set = original  # type: ignore[method-assign]
            raise RuntimeError("down")
        return await original(key, expected, value)

    store.compare_and_set = compare_and_set  # type: ignore[method-assign]
    charge = intent(fresh("succeeded"), store=store, statuses=("succeeded",))
    paid = credential()
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(paid, REQUEST)
    # A resend can recover at once, not only after this request's lease runs out.
    assert caught.value.retry_after == 2
    raw = await store.get(_charge_key("challenge-1", "spt_test_abc"))
    assert raw is not None
    stored = json.loads(raw)
    assert stored["type"] == "mppx:stripe:pending"
    assert stored["paymentIntent"] == "pi_1"
    assert (await charge.verify(paid, REQUEST)).reference == "pi_1"
    assert len(calls(charge).created) == 1
    assert [pi for pi, _ in calls(charge).retrieved] == ["pi_1"]


async def test_stale_payment_intent_is_not_paired_with_another_account() -> None:
    from mpp.errors import StripeChargeError

    charge = intent()
    key = _charge_key("challenge-1", "spt_test_abc")
    expires = (datetime.now(UTC) + timedelta(hours=1)).timestamp() * 1000
    record = {"expires": expires, "stripeAccount": "acct_b", "type": "mppx:stripe:pending"}
    await charge._store.put(key, json.dumps(record))
    error = StripeChargeError("stripe.outcome_unknown", stripe={"payment_intent": "pi_a"})
    assert await charge._unsettled(error, key, expires, "acct_a", None) == expires
    stored = json.loads(await charge._store.get(key))
    assert stored["stripeAccount"] == "acct_b"
    assert "paymentIntent" not in stored
    await charge.aclose()


async def test_receipt_does_not_wait_for_the_served_record_expiry_write() -> None:
    store = MemoryStore()
    blocked = asyncio.Event()

    async def put_until(key: str, value: Any, expires_at: float) -> None:
        await blocked.wait()

    store.put_until = put_until  # type: ignore[method-assign]
    charge = intent(fresh("succeeded"), store=store)
    receipt = await asyncio.wait_for(charge.verify(credential(), REQUEST), timeout=1)
    assert receipt.reference == "pi_1"
    blocked.set()
    await asyncio.gather(*charge._cleanups)
