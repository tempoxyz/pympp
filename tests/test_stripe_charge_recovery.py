"""Recovering a Stripe charge whose outcome was unknown (mppx#1572, mppx#1590)."""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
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
    StripeChargeError,
)
from mpp.methods.stripe import ChargeIntent
from mpp.methods.stripe.analytics import sdk_identifier
from mpp.methods.stripe.connect import ConnectSettlement
from mpp.methods.stripe.intents import _charge_key, _record_expiry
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
    store.update = AsyncMock(side_effect=RuntimeError("down"))  # type: ignore[method-assign]
    charge = intent(fresh(), store=store)
    with pytest.raises(InternalPaymentError):
        await charge.verify(credential(), REQUEST)
    assert calls(charge).created == []


async def test_store_failure_while_recovering_is_not_a_replay() -> None:
    store = MemoryStore()
    charge = intent(TimeoutError("lost reply"), replay("succeeded"), store=store)
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(credential(), REQUEST)
    store.update = AsyncMock(side_effect=RuntimeError("down"))  # type: ignore[method-assign]
    with pytest.raises(InternalPaymentError):
        await charge.verify(credential(), REQUEST)


async def test_unwritable_pending_record_has_no_retry_after() -> None:
    store = MemoryStore()
    original = store.update
    writes = 0

    async def update(key: str, fn: Any) -> Any:
        nonlocal writes
        writes += 1
        if writes > 1:
            raise RuntimeError("down")
        return await original(key, fn)

    store.update = update  # type: ignore[method-assign]
    charge = intent(TimeoutError("lost reply"), store=store)
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(credential(), REQUEST)
    assert caught.value.retry_after is None


async def test_replayed_stripe_5xx_has_no_retry_after() -> None:
    charge = intent(ServerError(500, replayed=True))
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(credential(), REQUEST)
    assert caught.value.retry_after is None


async def test_resend_with_mismatched_parameters_stays_pending_without_retry_after() -> None:
    # Stripe refuses a resend whose parameters differ from the first create's (such as
    # PaymentIntent options resolved again), and would refuse every retry the same way.
    mismatch = ServerError(400)
    mismatch.json_body = {"error": {"type": "idempotency_error"}}  # type: ignore[attr-defined]
    charge = intent(TimeoutError("lost reply"), mismatch, replay("succeeded"))
    paid = credential()
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(paid, REQUEST)
    assert caught.value.retry_after == 2
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(paid, REQUEST)
    assert caught.value.retry_after is None
    # The charge stays pending, so a resend Stripe replays recovers it.
    assert (await stored_record(charge._store))["type"] == "mppx:stripe:pending"
    assert (await charge.verify(paid, REQUEST)).reference == "pi_1"


async def test_secret_key_resend_with_mismatched_parameters_has_no_retry_after() -> None:
    http_client = AsyncMock(spec=httpx.AsyncClient)
    http_client.post.side_effect = [
        httpx.ReadTimeout("lost reply"),
        httpx.Response(400, json={"error": {"type": "idempotency_error"}}),
    ]
    charge = ChargeIntent(secret_key="sk_test", http_client=http_client)
    paid = credential()
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(paid, REQUEST)
    assert caught.value.retry_after == 2
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(paid, REQUEST)
    assert caught.value.retry_after is None
    assert (await stored_record(charge._store))["type"] == "mppx:stripe:pending"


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
    assert json.loads(stored or "")["sdk"] == "custom"
    # The retry sends the identifier the create was first sent with, whatever the options say now.
    await charge.verify(paid, REQUEST, {"metadata": {"mpp_sdk": "changed"}})
    body, _ = calls(charge).created[1]
    assert body["metadata"]["mpp_sdk"] == "custom"


async def test_reservation_records_this_builds_sdk_identifier() -> None:
    charge = intent(TimeoutError("lost reply"))
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(credential(), REQUEST)
    stored = await charge._store.get(_charge_key("challenge-1", "spt_test_abc"))
    assert json.loads(stored or "")["sdk"] == sdk_identifier()


def test_store_without_update_is_refused() -> None:
    class PlainStore:
        async def get(self, key: str) -> Any: ...
        async def put(self, key: str, value: Any) -> None: ...
        async def delete(self, key: str) -> None: ...

    with pytest.raises(TypeError, match="update"):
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


async def test_store_refusing_atomic_updates_keeps_charges_in_this_process(caplog) -> None:
    class NoScripting(MemoryStore):
        async def update(self, key: str, fn: Any) -> Any:
            raise NotImplementedError("Redis server refused EVAL")

    store = NoScripting()
    charge = intent(TimeoutError("lost reply"), replay("succeeded"), store=store)
    paid = credential()
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(paid, REQUEST)
    assert caught.value.retry_after == 2
    assert "cannot update records atomically" in caplog.text
    # Recovery still works within this process.
    assert (await charge.verify(paid, REQUEST)).reference == "pi_1"
    with pytest.raises(CredentialReplayedError):
        await charge.verify(paid, REQUEST)
    assert await store.get(_charge_key("challenge-1", "spt_test_abc")) is None


async def test_unwritable_served_record_leaves_the_charge_pending_with_its_payment_intent() -> None:
    store = MemoryStore()
    original = store.update

    async def update(key: str, fn: Any) -> Any:
        value = fn(await store.get(key)).value
        if value is not None and json.loads(value)["type"] == "mppx:stripe:served":
            store.update = original  # type: ignore[method-assign]
            raise RuntimeError("down")
        return await original(key, fn)

    store.update = update  # type: ignore[method-assign]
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
    charge = intent()
    key = _charge_key("challenge-1", "spt_test_abc")
    expires = (datetime.now(UTC) + timedelta(hours=1)).timestamp() * 1000
    record = {"expires": expires, "stripeAccount": "acct_b", "type": "mppx:stripe:pending"}
    await charge._store.put(key, json.dumps(record))
    error = StripeChargeError("stripe.outcome_unknown", stripe={"payment_intent": "pi_a"})
    assert await charge._unsettled(error, key, expires, "acct_a", None) == expires
    stored = json.loads(await charge._store.get(key) or "")
    assert stored["stripeAccount"] == "acct_b"
    assert "paymentIntent" not in stored
    await charge.aclose()


async def test_receipt_does_not_wait_for_the_served_record_expiry_write() -> None:
    store = MemoryStore()
    blocked = asyncio.Event()

    async def put(key: str, value: Any, *, ttl_ms: float | None = None) -> None:
        await blocked.wait()

    store.put = put  # type: ignore[method-assign]
    charge = intent(fresh("succeeded"), store=store)
    receipt = await asyncio.wait_for(charge.verify(credential(), REQUEST), timeout=1)
    assert receipt.reference == "pi_1"
    blocked.set()
    await asyncio.gather(*charge._cleanups)


KEY = _charge_key("challenge-1", "spt_test_abc")


def in_an_hour() -> float:
    return (datetime.now(UTC) + timedelta(hours=1)).timestamp() * 1000


async def seed(store: Any, kind: str, **fields: Any) -> None:
    record = {"expires": in_an_hour(), "type": f"mppx:stripe:{kind}", **fields}
    await store.put(KEY, json.dumps(record))


async def stored_record(store: Any) -> dict[str, Any]:
    return json.loads(await store.get(KEY) or "{}")


def fail_updates_after(store: MemoryStore, allowed: int) -> None:
    """Let the first *allowed* updates through, then fail every later one."""
    original = store.update
    updates = 0

    async def update(key: str, fn: Any) -> Any:
        nonlocal updates
        updates += 1
        if updates > allowed:
            raise RuntimeError("down")
        return await original(key, fn)

    store.update = update  # type: ignore[method-assign]


@pytest.mark.parametrize(
    "raw",
    [
        b"\xff",
        "not json",
        "[]",
        '{"type":"mppx:stripe:served"}',
        '{"expires":1,"type":"mppx:stripe:served"}',
        '{"expires":9999999999999,"type":"other"}',
        '{"expires":9999999999999,"type":"mppx:stripe:reserved"}',
    ],
)
async def test_unreadable_or_expired_record_does_not_block_a_charge(raw: Any) -> None:
    store = MemoryStore()
    await store.put(KEY, raw)
    receipt = await intent(fresh(), store=store).verify(credential(), REQUEST)
    assert receipt.reference == "pi_1"
    assert (await stored_record(store))["type"] == "mppx:stripe:served"


async def test_reservation_in_flight_refuses_a_copy() -> None:
    store = MemoryStore()
    await seed(store, "reserved", lease=in_an_hour(), owner="other")
    charge = intent(store=store)
    with pytest.raises(CredentialReplayedError, match="already being processed"):
        await charge.verify(credential(), REQUEST)
    assert calls(charge).created == []


async def test_reservation_whose_lease_ran_out_is_recovered() -> None:
    store = MemoryStore()
    await seed(store, "reserved", lease=1, owner="other", sdk="pympp/0.0.1")
    charge = intent(replay("succeeded"), store=store)
    assert (await charge.verify(credential(), REQUEST)).reference == "pi_1"
    body, _ = calls(charge).created[0]
    assert body["metadata"]["mpp_sdk"] == "pympp/0.0.1"


async def test_two_retries_of_a_pending_charge_are_served_once() -> None:
    store = MemoryStore()
    await seed(store, "pending", sdk=sdk_identifier())
    both_sent = asyncio.Barrier(2)

    class Together(Intents):
        async def create_async(self, body: dict[str, Any], options: dict[str, Any]) -> Any:
            await both_sent.wait()
            return await super().create_async(body, options)

    def instance() -> ChargeIntent:
        client = SimpleNamespace(payment_intents=Together(replay("succeeded")))
        return ChargeIntent(client=client, store=store)

    results = await asyncio.gather(
        instance().verify(credential(), REQUEST),
        instance().verify(credential(), REQUEST),
        return_exceptions=True,
    )
    assert sorted(type(result).__name__ for result in results) == [
        "CredentialReplayedError",
        "Receipt",
    ]


async def test_late_unknown_outcome_keeps_a_served_record() -> None:
    charge = intent()
    await seed(charge._store, "served")
    error = StripeChargeError("stripe.outcome_unknown", stripe={"payment_intent": "pi_1"})
    assert await charge._unsettled(error, KEY, in_an_hour(), None, None) is None
    assert (await stored_record(charge._store))["type"] == "mppx:stripe:served"
    assert charge._timers == {}


@pytest.mark.parametrize("error", [ServerError(409), ServerError(500, replayed=True)])
async def test_answer_that_does_not_settle_a_pending_charge_keeps_it(error: Exception) -> None:
    store = MemoryStore()
    await seed(store, "pending")
    charge = intent(error, replay("succeeded"), store=store)
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(credential(), REQUEST)
    assert (await stored_record(store))["type"] == "mppx:stripe:pending"
    assert (await charge.verify(credential(), REQUEST)).reference == "pi_1"
    await charge.aclose()


async def test_store_lost_after_the_charge_waits_out_the_lease() -> None:
    store = MemoryStore()
    fail_updates_after(store, 1)
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await intent(fresh(), store=store).verify(credential(), REQUEST)
    # The record still says reserved, so a retry can only recover once its lease runs out.
    retry_after = caught.value.retry_after
    assert retry_after is not None and 80 < retry_after <= 90


async def test_store_lost_before_recording_the_sdk_identifier_stops_the_charge() -> None:
    store = MemoryStore()
    fail_updates_after(store, 1)
    charge = intent(fresh(), store=store)
    with pytest.raises(InternalPaymentError):
        await charge.verify(credential(), REQUEST, {"metadata": {"mpp_sdk": "custom"}})
    assert calls(charge).created == []


async def test_lost_reservation_stops_the_charge() -> None:
    store = MemoryStore()
    charge = intent(fresh(), store=store)

    async def options(*_args: Any) -> dict[str, Any]:
        # Another request takes the record while the options are resolved.
        await seed(store, "reserved", lease=in_an_hour(), owner="other")
        return {"metadata": {"mpp_sdk": "custom"}}

    with pytest.raises(InternalPaymentError):
        await charge.verify(credential(), REQUEST, options)
    assert calls(charge).created == []
    assert (await stored_record(store))["owner"] == "other"


@pytest.mark.parametrize("expires", [None, "not a date"])
def test_record_without_a_readable_challenge_expiry_lasts_a_day(expires: str | None) -> None:
    day = (datetime.now(UTC) + timedelta(hours=24)).timestamp() * 1000
    assert _record_expiry(expires) == pytest.approx(day, abs=5_000)


async def test_challenge_without_an_expiry_can_be_recovered() -> None:
    paid = credential()
    paid = replace(paid, challenge=replace(paid.challenge, expires=None))
    charge = intent(TimeoutError("lost reply"), replay("succeeded"))
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(paid, REQUEST)
    assert caught.value.retry_after == 2
    assert (await charge.verify(paid, REQUEST)).reference == "pi_1"


async def test_served_record_expiry_write() -> None:
    store = MemoryStore()
    put = AsyncMock(side_effect=RuntimeError("down"))
    store.put = put  # type: ignore[method-assign]
    charge = intent(store=store)
    # A record already past its expiry is not written again.
    await charge._expire_served(KEY, 1)
    put.assert_not_awaited()
    # A failed write is logged; the record is served either way.
    await charge._expire_served(KEY, in_an_hour())
    put.assert_awaited_once()


async def test_records_in_another_store_have_no_cleanup_timer() -> None:
    class Shared:
        """An atomic store that isn't a ``MemoryStore``."""

        def __init__(self) -> None:
            inner = MemoryStore()
            self.get, self.put, self.delete = inner.get, inner.put, inner.delete
            self.update = inner.update

    charge = intent(TimeoutError("lost reply"), store=Shared())
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(credential(), REQUEST)
    assert charge._timers == {}


async def test_known_payment_intent_is_read_on_its_connect_account() -> None:
    store = MemoryStore()
    await seed(store, "pending", paymentIntent="pi_1", stripeAccount="acct_a")
    charge = intent(store=store, statuses=("succeeded",))
    assert (await charge.verify(credential(), REQUEST)).reference == "pi_1"
    ((_, options),) = calls(charge).retrieved
    assert options["stripe_account"] == "acct_a"


async def test_secret_key_path_reads_on_the_connect_account() -> None:
    store = MemoryStore()
    await seed(store, "pending", paymentIntent="pi_1", stripeAccount="acct_a")
    http_client = AsyncMock(spec=httpx.AsyncClient)
    http_client.get.side_effect = [
        httpx.Response(500),
        httpx.Response(200, json={"id": "pi_1"}),
        httpx.Response(200, json={"id": "pi_1", "status": "succeeded"}),
    ]
    charge = ChargeIntent(secret_key="sk_test", http_client=http_client, store=store)
    # A failed read, or one without a status, leaves the outcome unknown.
    for _ in range(2):
        with pytest.raises(PaymentOutcomeUnknownError):
            await charge.verify(credential(), REQUEST)
    assert (await charge.verify(credential(), REQUEST)).reference == "pi_1"
    assert http_client.get.await_args.kwargs["headers"]["Stripe-Account"] == "acct_a"
    http_client.post.assert_not_awaited()
    await charge.aclose()


async def test_synchronous_client_reads_the_payment_intent() -> None:
    store = MemoryStore()
    await seed(store, "pending", paymentIntent="pi_1")
    payment_intents = SimpleNamespace(
        create=None,
        retrieve=lambda payment_intent, options: SimpleNamespace(
            id=payment_intent, status="succeeded"
        ),
    )
    charge = ChargeIntent(client=SimpleNamespace(payment_intents=payment_intents), store=store)
    assert (await charge.verify(credential(), REQUEST)).reference == "pi_1"


async def test_client_that_cannot_read_payment_intents_leaves_the_outcome_unknown() -> None:
    store = MemoryStore()
    await seed(store, "pending", paymentIntent="pi_1")
    charge = ChargeIntent(
        client=SimpleNamespace(payment_intents=SimpleNamespace(create=None)), store=store
    )
    with pytest.raises(PaymentOutcomeUnknownError):
        await charge.verify(credential(), REQUEST)
    await charge.aclose()


async def test_a_reservation_left_by_a_cancelled_request_is_dropped_once_it_expires(
    monkeypatch,
) -> None:
    import mpp.methods.stripe.intents as intents

    monkeypatch.setattr(intents, "_record_expiry", lambda _expires: intents._now_ms() + 50)
    store = MemoryStore(max_entries=1)
    charge = intent(store=store)

    async def cancelled(_context: Any) -> dict[str, Any]:
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await charge.verify(credential(), REQUEST, cancelled)
    key = _charge_key("challenge-1", "spt_test_abc")
    assert await store.get(key) is not None
    await asyncio.sleep(0.2)
    assert await store.get(key) is None
    assert charge._timers == {}


@pytest.mark.parametrize("kind", ["pending", "reserved"])
async def test_a_record_whose_account_is_not_a_string_stays_pending(kind: str) -> None:
    store = MemoryStore()
    lapsed = {"lease": 1, "owner": "crashed"} if kind == "reserved" else {}
    await seed(store, kind, paymentIntent="pi_1", stripeAccount=["acct_a"], **lapsed)
    before = await stored_record(store)
    charge = intent(replay("succeeded"), store=store, statuses=("succeeded",))
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await charge.verify(credential(), REQUEST)
    assert caught.value.retry_after is None
    assert calls(charge).created == [] and calls(charge).retrieved == []
    assert await stored_record(store) == before


async def test_an_unknown_outcome_keeps_an_account_that_is_not_a_string() -> None:
    store = MemoryStore()
    await seed(store, "pending", paymentIntent="pi_1", stripeAccount=["acct_a"])
    before = await stored_record(store)
    charge = intent(store=store)
    error = StripeChargeError("stripe.outcome_unknown", stripe={"payment_intent": "pi_2"})
    assert await charge._unsettled(error, KEY, in_an_hour(), None, None) == before["expires"]
    assert await stored_record(store) == before


async def test_a_deadline_that_passed_before_the_write_reserves_nothing() -> None:
    charge = intent(fresh())
    with pytest.raises(CredentialReplayedError, match="already being processed"):
        await charge._reserve(KEY, datetime.now(UTC).timestamp() * 1000 - 1, None)
    assert await stored_record(charge._store) == {}
