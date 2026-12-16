"""Crypto PaymentIntent amounts must not exceed the settled on-chain amount."""

import pytest

from mpp import Receipt
from mpp.methods.stripe.crypto_payment_recorder import RecordErrorPayment, record_crypto_payment
from tests.test_stripe_machine_payments import FakeStripeClient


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

    assert calls == [
        (
            failure,
            RecordErrorPayment(
                amount="500000",
                network="base",
                reference="0xtx123",
                metadata={"machine_payment": "true", "order": "o_1"},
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

    assert len(client.payment_intents.calls) == 1
    assert calls == []
