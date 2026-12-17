"""Crypto PaymentIntent amounts must not exceed the settled on-chain amount."""

import asyncio
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from mpp import Challenge, Credential, Receipt
from mpp.methods.stripe import crypto_payment_recorder
from mpp.methods.stripe.crypto_payment_recorder import RecordErrorPayment, record_crypto_payment
from tests.test_stripe_machine_payments import FakeStripeClient


async def drain_hooks() -> None:
    """Wait for the ``on_record_error`` tasks the recorder started."""
    while crypto_payment_recorder._hook_tasks:
        await asyncio.gather(*crypto_payment_recorder._hook_tasks, return_exceptions=True)
        # Let the tasks' done callbacks, which drop them from the set, run.
        await asyncio.sleep(0)


@pytest.mark.parametrize("network", ["tempo", "base", "solana"])
@pytest.mark.parametrize(
    "amount,cents",
    [
        ("0", 0),
        ("9999", 0),
        ("10000", 1),
        ("14999", 1),
        ("15000", 1),
        ("19999", 1),
        ("20000", 2),
        ("9007199254749999", 900719925474),
    ],
)
async def test_records_whole_cents_only(network: str, amount: str, cents: int) -> None:
    client = FakeStripeClient()
    await record_crypto_payment(
        client=client,
        network=network,
        metadata=None,
        credential=None,
        request={"amount": amount},
        receipt=Receipt.success("0xtest", method="tempo"),
    )

    if cents == 0:
        assert client.payment_intents.calls == []
    else:
        assert len(client.payment_intents.calls) == 1
        params, _ = client.payment_intents.calls[0]
        assert params["amount"] == cents


async def test_passes_a_failed_recording_to_on_record_error() -> None:
    client = FakeStripeClient()
    failure = RuntimeError("No such deposit address")
    client.payment_intents.error = failure
    calls: list[tuple[Exception, RecordErrorPayment]] = []

    async def on_record_error(error: Exception, payment: RecordErrorPayment) -> None:
        calls.append((error, payment))

    await record_crypto_payment(
        client=client,
        network="base",
        metadata=None,
        credential=None,
        request={"amount": "500000"},
        receipt=Receipt.success("0xtx123", method="evm"),
        payment_intent_options={"metadata": {"order": "o_1"}},
        on_record_error=on_record_error,
    )
    await drain_hooks()

    assert calls == [
        (
            failure,
            RecordErrorPayment(
                amount="500000",
                network="base",
                reference="0xtx123",
                metadata={"machine_payment": "true", "order": "o_1"},
                idempotency_key="0xtx123",
            ),
        )
    ]


async def test_logs_an_on_record_error_that_raises_instead_of_raising(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = FakeStripeClient()
    client.payment_intents.error = RuntimeError("Connection reset")

    def on_record_error(error: Exception, payment: RecordErrorPayment) -> None:
        raise ValueError("queue down: secret")

    await record_crypto_payment(
        client=client,
        network="tempo",
        metadata=None,
        credential=None,
        request={"amount": "500000"},
        receipt=Receipt.success("0xtx123", method="tempo"),
        on_record_error=on_record_error,
    )
    await drain_hooks()

    assert "on_record_error raised: ValueError" in caplog.text
    assert "queue down" not in caplog.text


async def test_on_record_error_is_not_called_for_a_recorded_payment() -> None:
    client = FakeStripeClient()
    calls: list[RecordErrorPayment] = []

    await record_crypto_payment(
        client=client,
        network="tempo",
        metadata=None,
        credential=None,
        request={"amount": "500000"},
        receipt=Receipt.success("0xtx123", method="tempo"),
        on_record_error=lambda _error, payment: calls.append(payment),
    )
    await drain_hooks()

    assert len(client.payment_intents.calls) == 1
    assert calls == []


class ScriptedPaymentIntents:
    """Raise each scripted error in turn, recording every attempted request."""

    def __init__(self, *errors: Exception) -> None:
        self.errors = list(errors)
        self.calls: list[tuple[dict[str, Any], dict[str, Any]]] = []

    async def create_async(self, params: dict[str, Any], *, options: dict[str, Any]) -> Any:
        self.calls.append((params, options))
        raise self.errors.pop(0)


async def test_reports_the_fallback_request_when_the_fallback_recording_fails() -> None:
    import stripe

    intents = ScriptedPaymentIntents(
        stripe.InvalidRequestError("No such customer", "customer"), RuntimeError("stripe down")
    )
    client = SimpleNamespace(v1=SimpleNamespace(payment_intents=intents))
    calls: list[RecordErrorPayment] = []

    await record_crypto_payment(
        client=client,
        network="tempo",
        metadata=None,
        credential=None,
        request={"amount": "500000"},
        receipt=Receipt.success("0xtx123", method="tempo"),
        payment_intent_options={"customer": "cus_1", "metadata": {"order": "o_1"}},
        on_record_error=lambda _error, payment: calls.append(payment),
    )
    await drain_hooks()

    [payment] = calls
    fallback_params, fallback_options = intents.calls[-1]
    assert payment.idempotency_key == "0xtx123_fallback" == fallback_options["idempotency_key"]
    assert payment.metadata == {"machine_payment": "true"} == fallback_params["metadata"]
    assert payment.payment_intent_options == {}


async def test_reports_the_options_sent_with_a_failed_recording() -> None:
    client = FakeStripeClient()
    client.payment_intents.error = RuntimeError("Connection reset")
    calls: list[RecordErrorPayment] = []

    await record_crypto_payment(
        client=client,
        network="tempo",
        metadata=None,
        credential=None,
        request={"amount": "500000"},
        receipt=Receipt.success("0xtx123", method="tempo"),
        payment_intent_options={"customer": "cus_1", "metadata": {"order": "o_1"}},
        on_record_error=lambda _error, payment: calls.append(payment),
    )
    await drain_hooks()

    [payment] = calls
    assert payment.payment_intent_options == {"customer": "cus_1"}
    assert payment.metadata == {"machine_payment": "true", "order": "o_1"}


async def test_reports_the_zone_idempotency_key_of_a_failed_recording() -> None:
    client = FakeStripeClient()
    client.payment_intents.error = RuntimeError("Connection reset")
    calls: list[RecordErrorPayment] = []
    issued = Challenge(
        id="c_1", method="tempo", intent="charge", request={"amount": "500000"}, realm="api"
    )
    credential = Credential(
        challenge=issued.to_echo(),
        payload={"type": "zone", "hash": "0xtx123", "senderTag": "0xABCD", "zoneId": 3},
    )

    await record_crypto_payment(
        client=client,
        network="tempo",
        metadata=None,
        credential=credential,
        request={"amount": "500000"},
        receipt=Receipt.success("0xtx123", method="tempo"),
        on_record_error=lambda _error, payment: calls.append(payment),
    )
    await drain_hooks()

    [payment] = calls
    assert payment.idempotency_key == "0xtx123:0xabcd"


async def test_a_stalled_or_cancelled_on_record_error_does_not_hold_the_recording(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(crypto_payment_recorder, "_HOOK_WAIT", 0.05)
    client = FakeStripeClient()
    client.payment_intents.error = RuntimeError("Connection reset")
    release = asyncio.Event()

    async def stalled(_error: Exception, _payment: RecordErrorPayment) -> None:
        await release.wait()

    async def cancelled(_error: Exception, _payment: RecordErrorPayment) -> None:
        raise asyncio.CancelledError

    for hook in (stalled, cancelled):
        await asyncio.wait_for(
            record_crypto_payment(
                client=client,
                network="tempo",
                metadata=None,
                credential=None,
                request={"amount": "500000"},
                receipt=Receipt.success("0xtx123", method="tempo"),
                on_record_error=hook,
            ),
            timeout=1,
        )
    release.set()
    await drain_hooks()

    assert "on_record_error was cancelled" in caplog.text


async def test_logs_a_skipped_sub_cent_recording(caplog: pytest.LogCaptureFixture) -> None:
    client = FakeStripeClient()

    await record_crypto_payment(
        client=client,
        network="tempo",
        metadata=None,
        credential=None,
        request={"amount": "9999"},
        receipt=Receipt.success("0xtx123", method="tempo"),
    )

    assert client.payment_intents.calls == []
    assert "floors to 0 cents" in caplog.text


def test_runs_on_record_error_in_a_trio_system_task(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    trio = pytest.importorskip("trio")
    monkeypatch.setattr(crypto_payment_recorder, "_HOOK_WAIT", 0.05)
    trio_testing = pytest.importorskip("trio.testing")

    client = FakeStripeClient()
    client.payment_intents.error = RuntimeError("Connection reset")
    calls: list[RecordErrorPayment] = []

    async def main() -> None:
        release = trio.Event()

        async def on_record_error(_error: Exception, payment: RecordErrorPayment) -> None:
            await release.wait()
            calls.append(payment)
            raise ValueError("queue down")

        with trio.fail_after(1):
            await record_crypto_payment(
                client=client,
                network="tempo",
                metadata=None,
                credential=None,
                request={"amount": "500000"},
                receipt=Receipt.success("0xtx123", method="tempo"),
                on_record_error=on_record_error,
            )
        assert calls == []
        release.set()
        await trio_testing.wait_all_tasks_blocked()

    trio.run(main)

    assert [payment.reference for payment in calls] == ["0xtx123"]
    assert "on_record_error raised: ValueError" in caplog.text


def test_a_base_exception_from_on_record_error_leaves_the_trio_run_alone(
    caplog: pytest.LogCaptureFixture,
) -> None:
    trio = pytest.importorskip("trio")
    trio_testing = pytest.importorskip("trio.testing")
    client = FakeStripeClient()
    client.payment_intents.error = RuntimeError("Connection reset")

    class HookExit(BaseException):
        pass

    def on_record_error(_error: Exception, _payment: RecordErrorPayment) -> None:
        raise HookExit

    async def main() -> str:
        await record_crypto_payment(
            client=client,
            network="tempo",
            metadata=None,
            credential=None,
            request={"amount": "500000"},
            receipt=Receipt.success("0xtx123", method="tempo"),
            on_record_error=on_record_error,
        )
        await trio_testing.wait_all_tasks_blocked()
        return "served"

    assert trio.run(main) == "served"
    assert "on_record_error raised: HookExit" in caplog.text


def test_a_trio_system_task_for_on_record_error_ends_with_the_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    trio = pytest.importorskip("trio")
    monkeypatch.setattr(crypto_payment_recorder, "_HOOK_WAIT", 0.05)
    client = FakeStripeClient()
    client.payment_intents.error = RuntimeError("Connection reset")
    finished: list[bool] = []

    async def on_record_error(_error: Exception, _payment: RecordErrorPayment) -> None:
        await trio.sleep_forever()
        finished.append(True)

    async def main() -> None:
        await record_crypto_payment(
            client=client,
            network="tempo",
            metadata=None,
            credential=None,
            request={"amount": "500000"},
            receipt=Receipt.success("0xtx123", method="tempo"),
            on_record_error=on_record_error,
        )

    trio.run(main)
    assert finished == []


async def test_waits_for_a_quick_on_record_error_before_returning() -> None:
    client = FakeStripeClient()
    client.payment_intents.error = RuntimeError("Connection reset")
    finished: list[str] = []

    async def on_record_error(_error: Exception, payment: RecordErrorPayment) -> None:
        await asyncio.sleep(0.01)
        finished.append(payment.reference)

    await record_crypto_payment(
        client=client,
        network="tempo",
        metadata=None,
        credential=None,
        request={"amount": "500000"},
        receipt=Receipt.success("0xtx123", method="tempo"),
        on_record_error=on_record_error,
    )

    assert finished == ["0xtx123"]


async def test_runs_an_async_callable_on_record_error_on_the_event_loop() -> None:
    client = FakeStripeClient()
    client.payment_intents.error = RuntimeError("Connection reset")

    class Queue:
        def __init__(self) -> None:
            self.items: list[str] = []

        async def __call__(self, _error: Exception, payment: RecordErrorPayment) -> None:
            self.items.append(payment.reference)

    queue = Queue()
    await record_crypto_payment(
        client=client,
        network="tempo",
        metadata=None,
        credential=None,
        request={"amount": "500000"},
        receipt=Receipt.success("0xtx123", method="tempo"),
        on_record_error=queue,
    )

    assert queue.items == ["0xtx123"]


async def test_an_interruption_still_carries_on_when_on_record_error_cannot_start(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def fail(*_args: Any) -> None:
        raise RuntimeError("loop closing")

    monkeypatch.setattr(crypto_payment_recorder, "_dispatch", fail)
    client = FakeStripeClient()
    started = asyncio.Event()

    async def hang(params: dict[str, Any], *, options: dict[str, Any]) -> Any:
        started.set()
        await asyncio.Event().wait()

    client.payment_intents.create_async = hang  # type: ignore[method-assign]
    recording = asyncio.ensure_future(
        record_crypto_payment(
            client=client,
            network="tempo",
            metadata=None,
            credential=None,
            request={"amount": "500000"},
            receipt=Receipt.success("0xtx123", method="tempo"),
            on_record_error=lambda _error, _payment: None,
        )
    )
    await started.wait()
    recording.cancel()
    with pytest.raises(asyncio.CancelledError):
        await recording
    assert "could not start on_record_error: RuntimeError" in caplog.text


async def test_a_failed_recording_returns_when_on_record_error_cannot_start(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def fail(*_args: Any) -> None:
        raise RuntimeError("loop closing")

    monkeypatch.setattr(crypto_payment_recorder, "_dispatch", fail)
    client = FakeStripeClient()
    client.payment_intents.error = RuntimeError("Connection reset")

    await record_crypto_payment(
        client=client,
        network="tempo",
        metadata=None,
        credential=None,
        request={"amount": "500000"},
        receipt=Receipt.success("0xtx123", method="tempo"),
        on_record_error=lambda _error, _payment: None,
    )

    assert "could not start on_record_error: RuntimeError" in caplog.text


async def test_reports_a_recording_cancelled_while_stripe_answers() -> None:
    client = FakeStripeClient()
    started = asyncio.Event()

    async def hang(params: dict[str, Any], *, options: dict[str, Any]) -> Any:
        started.set()
        await asyncio.Event().wait()

    client.payment_intents.create_async = hang  # type: ignore[method-assign]
    reported: list[tuple[Exception, RecordErrorPayment]] = []

    def on_record_error(error: Exception, payment: RecordErrorPayment) -> None:
        reported.append((error, payment))

    recording = asyncio.ensure_future(
        record_crypto_payment(
            client=client,
            network="tempo",
            metadata=None,
            credential=None,
            request={"amount": "500000"},
            receipt=Receipt.success("0xtx123", method="tempo"),
            on_record_error=on_record_error,
        )
    )
    await started.wait()
    recording.cancel()
    with pytest.raises(asyncio.CancelledError):
        await recording
    await drain_hooks()

    assert [(type(error), payment.idempotency_key) for error, payment in reported] == [
        (RuntimeError, "0xtx123")
    ]


async def test_logs_a_base_exception_from_an_on_record_error_task(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = FakeStripeClient()
    client.payment_intents.error = RuntimeError("Connection reset")

    def on_record_error(_error: Exception, _payment: RecordErrorPayment) -> None:
        raise SystemExit(1)

    await record_crypto_payment(
        client=client,
        network="tempo",
        metadata=None,
        credential=None,
        request={"amount": "500000"},
        receipt=Receipt.success("0xtx123", method="tempo"),
        on_record_error=on_record_error,
    )
    await drain_hooks()

    assert "on_record_error raised: SystemExit" in caplog.text


def test_a_trio_on_record_error_task_keeps_the_request_context() -> None:
    trio = pytest.importorskip("trio")
    trio_testing = pytest.importorskip("trio.testing")
    import contextvars

    request_id: contextvars.ContextVar[str] = contextvars.ContextVar("request_id")
    client = FakeStripeClient()
    client.payment_intents.error = RuntimeError("Connection reset")
    seen: list[str] = []

    def on_record_error(_error: Exception, _payment: RecordErrorPayment) -> None:
        seen.append(request_id.get("missing"))

    async def main() -> None:
        request_id.set("req_1")
        await record_crypto_payment(
            client=client,
            network="tempo",
            metadata=None,
            credential=None,
            request={"amount": "500000"},
            receipt=Receipt.success("0xtx123", method="tempo"),
            on_record_error=on_record_error,
        )
        await trio_testing.wait_all_tasks_blocked()

    trio.run(main)
    assert seen == ["req_1"]


def test_runs_on_record_error_inline_without_an_event_loop_to_hand_it_to(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    trio = pytest.importorskip("trio")
    monkeypatch.setattr(crypto_payment_recorder, "_spawn_trio_task", lambda *_args: None)
    client = FakeStripeClient()
    client.payment_intents.error = RuntimeError("Connection reset")
    calls: list[RecordErrorPayment] = []

    def on_record_error(_error: Exception, payment: RecordErrorPayment) -> None:
        calls.append(payment)

    async def main() -> None:
        await record_crypto_payment(
            client=client,
            network="tempo",
            metadata=None,
            credential=None,
            request={"amount": "500000"},
            receipt=Receipt.success("0xtx123", method="tempo"),
            on_record_error=on_record_error,
        )
        assert [payment.reference for payment in calls] == ["0xtx123"]

    trio.run(main)


def test_spawns_no_trio_task_when_trio_is_missing_or_not_running(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mpp.methods.stripe.crypto_payment_recorder import _spawn_trio_task

    def hook(_error: Exception, _payment: RecordErrorPayment) -> None:
        raise AssertionError("not called")

    payment = RecordErrorPayment(amount="1", network="tempo", reference="0x", metadata={})
    assert _spawn_trio_task(hook, RuntimeError(), payment) is None
    monkeypatch.setitem(sys.modules, "trio", None)
    assert _spawn_trio_task(hook, RuntimeError(), payment) is None
