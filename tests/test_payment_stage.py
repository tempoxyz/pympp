"""Payment verification stages reported on payment.failed (mppx's PaymentStage)."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from mpp import Credential, _payment_stage
from mpp.errors import InternalPaymentError, VerificationError
from mpp.methods.tempo.intents import ChargeIntent
from mpp.server import Mpp, PaymentRequired
from mpp.store import MemoryStore
from tests import challenge, http_request, make_credential, server_method
from tests.test_tempo import mock_response

REALM = "api.example.com"
SECRET = "test-secret"


class TestPaymentStage:
    def test_records_the_step_of_a_failure(self) -> None:
        error = ValueError("boom")
        with pytest.raises(ValueError), _payment_stage.run("assertTransactionPolicy"):
            raise error
        assert _payment_stage.of(error) == "assertTransactionPolicy"

    async def test_records_the_step_of_an_awaited_failure(self) -> None:
        error = RuntimeError("async")

        async def fail() -> None:
            raise error

        with pytest.raises(RuntimeError), _payment_stage.run("sendRawTransaction"):
            await fail()
        assert _payment_stage.of(error) == "sendRawTransaction"

    def test_keeps_the_innermost_step_and_finds_it_through_the_cause_chain(self) -> None:
        cause = RuntimeError("reverted")
        with (
            pytest.raises(RuntimeError),
            _payment_stage.run("preflightSponsorship"),
            _payment_stage.run("fillHostedFeePayerTransaction"),
        ):
            raise cause
        assert _payment_stage.of(cause) == "fillHostedFeePayerTransaction"
        wrapped = InternalPaymentError()
        wrapped.__cause__ = cause
        assert _payment_stage.of(wrapped) == "fillHostedFeePayerTransaction"

    def test_returns_nothing_for_unrecorded_errors(self) -> None:
        with _payment_stage.run("tryClaim"):
            value = 1
        assert value == 1
        assert _payment_stage.of(RuntimeError("other")) is None
        assert _payment_stage.of(None) is None
        assert _payment_stage.failure_fields(RuntimeError("other")) == {}


def make_server(error: Exception) -> Mpp:
    async def verify(_context: Any) -> Any:
        raise error

    return Mpp(
        methods=server_method(request={"amount": "1"}, broadcast=verify),
        realm=REALM,
        secret_key=SECRET,
    )


async def fail_payment(error: Exception) -> list[dict[str, Any]]:
    server = make_server(error)
    failures: list[dict[str, Any]] = []
    server.on("payment.failed", failures.append)
    handler = server.charge()
    issued = challenge(await handler(http_request()))
    credential = Credential(challenge=issued.to_echo(), payload={"token": "valid"})
    result = await handler(http_request(credential.to_authorization()))
    assert isinstance(result, PaymentRequired)
    return failures


class TestPaymentFailedStage:
    async def test_reports_the_stage_of_a_failed_payment(self) -> None:
        cause = _payment_stage.tag(RuntimeError("execution reverted"), "sendRawTransaction")
        error = VerificationError("Transaction submission failed")
        error.__cause__ = cause

        [failure] = await fail_payment(error)

        assert failure["error"] is error
        assert failure["stage"] == "sendRawTransaction"

    async def test_leaves_out_the_stage_when_the_method_names_none(self) -> None:
        [failure] = await fail_payment(VerificationError("invalid"))

        assert "stage" not in failure


class TestTempoChargeStages:
    async def test_a_rejected_broadcast_reports_send_raw_transaction(self) -> None:
        intent = ChargeIntent(rpc_url="https://rpc.test")

        async def post(url: str, *, json: dict) -> httpx.Response:
            if json["method"] == "eth_getTransactionReceipt":
                # Not included, before or after the rejected broadcast.
                return mock_response(200, {"jsonrpc": "2.0", "result": None, "id": 1})
            return mock_response(
                200, {"jsonrpc": "2.0", "error": {"message": "insufficient funds"}, "id": 1}
            )

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        credential = make_credential(
            payload={"type": "transaction", "signature": "0xabcdef1234567890"},
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )

        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )

        assert _payment_stage.of(raised.value) == "sendRawTransaction"

    async def test_a_failing_store_claim_reports_try_claim(self) -> None:
        intent = ChargeIntent(rpc_url="https://rpc.test")

        class DownStore(MemoryStore):
            def try_claim(self, key: str, expires: float, owner: str | None = None) -> bool:
                raise ConnectionError("down")

        intent._store = DownStore()

        with pytest.raises(ConnectionError) as raised:
            await intent._claim_replay(
                "mpp:charge:",
                "0x" + "ab" * 32,
                time.time() * 1000 + 60_000,
                replayed="Transaction hash already used",
            )

        assert _payment_stage.of(raised.value) == "tryClaim"
