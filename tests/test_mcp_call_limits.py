"""Per-call limits for new payments and resends over MCP (mppx maxPayments, maxResends)."""

from __future__ import annotations

import pickle
from typing import Any
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel

from mpp import Challenge, ChallengeEcho, Credential
from mpp.errors import PaymentLimitExceededError, PaymentOutcomeUnknownError
from mpp.extensions.mcp import META_CREDENTIAL, McpClient
from mpp.methods import Method
from mpp.runtime import AttemptOutcome, ClientMethod, CredentialParams

exceptions = pytest.importorskip("mcp.shared.exceptions")
types = pytest.importorskip("mcp.types")

PROBLEMS = "https://paymentauth.org/problems/"
VERIFICATION_FAILED = -32043


class _Model(BaseModel):
    pass


def offer(id: str, amount: str = "1", **fields: Any) -> dict[str, Any]:
    return {
        "id": id,
        "realm": "api.example.com",
        "method": "tempo",
        "intent": "charge",
        "request": {"amount": amount},
        "expires": "2099-01-01T00:00:00Z",
        **fields,
    }


def required(*challenges: dict[str, Any], code: int = -32042, **data: Any) -> Exception:
    return exceptions.McpError(
        types.ErrorData(
            code=code,
            message="Payment Required",
            data={"httpStatus": 402, "challenges": list(challenges), **data},
        )
    )


def problem(name: str) -> dict[str, Any]:
    return {"problem": {"type": PROBLEMS + name, "title": name, "status": 402}}


class Setup:
    """A client whose server gives each call the next answer, and content once they run out."""

    def __init__(self, *answers: Exception, settle: AsyncMock | None = None, **config: Any) -> None:
        self.answers = list(answers)
        self.sent: list[dict[str, Any]] = []
        self.created: list[Challenge] = []
        self.payload_type = "transaction"
        self.settle = settle
        session = AsyncMock()
        session.call_tool = AsyncMock(side_effect=self._call)
        self.calls = session.call_tool

        async def create(params: CredentialParams) -> str:
            self.created.append(params.challenge)
            if self.settle is not None:
                assert params.attempt is not None
                params.attempt.settle = self.settle
            signature = f"0x{len(self.created)}"
            payload = {"type": self.payload_type, "signature": signature, "hash": signature}
            return Credential(
                challenge=params.challenge.to_echo(), payload=payload
            ).to_authorization()

        method = ClientMethod(
            method=Method(
                name="tempo", intent="charge", request_model=_Model, payload_model=_Model
            ),
            create_credential=create,
        )
        self.client = McpClient(
            session, [method], trusted_tempo_realms=["api.example.com"], **config
        )

    async def _call(self, name: str, arguments: Any, **kwargs: Any) -> Any:
        credential = (kwargs.get("meta") or {}).get(META_CREDENTIAL)
        if credential is not None:
            self.sent.append(credential)
        if self.answers:
            raise self.answers.pop(0)
        return types.CallToolResult(content=[])

    @property
    def signatures(self) -> list[str]:
        return [credential["payload"]["signature"] for credential in self.sent]

    async def pay(self, **limits: Any) -> Any:
        return await self.client.call_tool("paid_tool", {}, **limits)

    async def limited(self, limit: str, **limits: Any) -> PaymentLimitExceededError:
        with pytest.raises(PaymentLimitExceededError) as raised:
            await self.pay(**limits)
        assert (raised.value.reason, raised.value.limit) == ("count", limit)
        assert raised.value.code == "payment_limit_exceeded"
        return raised.value


A, B = offer("a"), offer("b")


async def test_without_limits_a_new_challenge_is_paid_and_the_same_one_resent() -> None:
    renewed = Setup(required(A), required(B))
    await renewed.pay()
    assert renewed.signatures == ["0x1", "0x2"]

    # The method decides whether its credential goes again, as before.
    kept = Setup(required(A), required(A), settle=AsyncMock(return_value=False))
    await kept.pay()
    assert kept.signatures == ["0x1", "0x1"]
    settled = Setup(required(A), required(A), settle=AsyncMock(return_value=True))
    await settled.pay()
    assert settled.signatures == ["0x1", "0x2"]


@pytest.mark.parametrize("limits", [{"max_payments": 1}, {"max_resends": 1}])
@pytest.mark.parametrize("again", [{}, problem("payment-required")])
async def test_the_same_challenge_gets_the_same_credential(
    limits: dict[str, int], again: dict[str, Any]
) -> None:
    # A method that would sign again isn't asked: the credential counts as a resend.
    settle = AsyncMock(return_value=True)
    setup = Setup(required(A), required(A, **again), settle=settle, **limits)
    await setup.pay()
    assert len(setup.created) == 1
    assert setup.sent[0] == setup.sent[1]
    # The method learns only the final outcome.
    outcomes: list[AttemptOutcome] = [call.args[0] for call in settle.await_args_list]
    assert [outcome.status for outcome in outcomes] == ["accepted"]


async def test_max_resends_ends_the_call_without_sending_again() -> None:
    settle = AsyncMock(return_value=True)
    answer = required(A)
    setup = Setup(required(A), required(A), answer, max_resends=1, settle=settle)
    error = await setup.limited("max_resends")
    assert error.__cause__ is answer
    assert error.credential.payload["signature"] == "0x1"
    assert "max_resends" in str(error)
    assert setup.signatures == ["0x1", "0x1"]
    # The method releases what it kept for the credential.
    assert [call.args[0].status for call in settle.await_args_list] == ["rejected"]


async def test_max_payments_ends_the_call_at_a_new_challenge() -> None:
    answer = required(B)
    setup = Setup(required(A), answer, max_payments=1)
    error = await setup.limited("max_payments")
    assert error.__cause__ is answer
    assert error.credential.payload["signature"] == "0x1"
    assert "max_payments" in str(error)
    assert [challenge.id for challenge in setup.created] == ["a"]
    assert setup.signatures == ["0x1"]


async def test_max_payments_zero_creates_and_sends_nothing() -> None:
    answer = required(A)
    setup = Setup(answer, max_payments=0)
    error = await setup.limited("max_payments")
    assert error.__cause__ is answer and error.credential is None
    assert setup.created == [] and setup.calls.await_count == 1


async def test_a_zero_amount_proof_counts_as_a_payment() -> None:
    setup = Setup(required(offer("proof", "0")), required(A), max_payments=1)
    await setup.limited("max_payments")
    assert [challenge.id for challenge in setup.created] == ["proof"]


@pytest.mark.parametrize(
    "changed",
    [
        {"request": {"amount": "2"}},
        {"expires": "2098-01-01T00:00:00Z"},
        {"digest": "sha-256=:RBNvo1WzZ4oRRq0W9+hknpT7T8If536DEMBg9hyq/4o=:"},
        {"opaque": {"order": "2"}},
    ],
)
async def test_the_same_id_with_other_terms_is_a_new_payment(changed: dict[str, Any]) -> None:
    blocked = Setup(required(A), required({**A, **changed}), max_payments=1)
    await blocked.limited("max_payments")
    assert blocked.signatures == ["0x1"]

    paid = Setup(required(A), required({**A, **changed}), max_payments=2, max_resends=0)
    await paid.pay()
    assert paid.signatures == ["0x1", "0x2"]


@pytest.mark.parametrize(
    "refusal",
    [
        problem("verification-failed"),
        {"failure": {"reason": "verification-failed"}},
        {"code": VERIFICATION_FAILED},
    ],
)
async def test_a_refused_credential_is_replaced(refusal: dict[str, Any]) -> None:
    blocked = Setup(required(A), required(A, **refusal), max_payments=1)
    await blocked.limited("max_payments")
    assert blocked.signatures == ["0x1"]

    paid = Setup(required(A), required(A, **refusal), max_payments=2, max_resends=0)
    await paid.pay()
    assert paid.signatures == ["0x1", "0x2"]


async def test_an_earlier_credential_goes_again_when_its_challenge_comes_back() -> None:
    setup = Setup(required(A), required(B), required(A), max_payments=2, max_resends=1)
    await setup.pay()
    assert setup.signatures == ["0x1", "0x2", "0x1"]

    refused_b = Setup(
        required(A),
        required(B),
        required(A, **problem("verification-failed")),
        max_payments=2,
        max_resends=1,
    )
    await refused_b.pay()
    assert refused_b.signatures == ["0x1", "0x2", "0x1"]


async def test_a_refused_credential_never_goes_again_in_a_later_round() -> None:
    setup = Setup(
        required(A), required(B, **problem("verification-failed")), required(A), max_payments=2
    )
    await setup.limited("max_payments")
    assert setup.signatures == ["0x1", "0x2"]


async def test_only_max_resends_still_pays_a_new_challenge() -> None:
    setup = Setup(required(A), required(B), max_resends=0)
    await setup.pay()
    assert setup.signatures == ["0x1", "0x2"]


async def test_max_resends_stops_the_resend_after_payment_expired() -> None:
    answer = required(A, **problem("payment-expired"))
    setup = Setup(required(A), answer, max_resends=0)
    error = await setup.limited("max_resends")
    assert error.__cause__ is answer
    assert setup.signatures == ["0x1"]

    resent = Setup(
        required(A), required(A, **problem("payment-expired")), max_payments=1, max_resends=1
    )
    await resent.pay()
    assert resent.signatures == ["0x1", "0x1"]


@pytest.mark.parametrize("resends", [0, 1])
async def test_max_resends_keeps_an_unknown_outcome_as_the_cause(resends: int) -> None:
    unknown = [required(**problem("payment-outcome-unknown")) for _ in range(resends + 1)]
    setup = Setup(required(A), *unknown, max_resends=resends)
    error = await setup.limited("max_resends")
    cause = error.__cause__
    assert isinstance(cause, PaymentOutcomeUnknownError)
    assert cause.challenge.id == "a" and cause.credential is error.credential
    assert cause.cause is unknown[-1]
    assert setup.signatures == ["0x1"] * (resends + 1)


async def test_an_unknown_outcome_answered_by_its_challenge_stays_the_cause() -> None:
    setup = Setup(
        required(A), required(**problem("payment-outcome-unknown")), required(A), max_resends=1
    )
    error = await setup.limited("max_resends")
    assert isinstance(error.__cause__, PaymentOutcomeUnknownError)
    assert setup.signatures == ["0x1", "0x1"]


async def test_a_payment_already_on_chain_is_reported_before_a_limit() -> None:
    setup = Setup(required(A), required(B), max_payments=1)
    setup.payload_type = "hash"
    with pytest.raises(PaymentOutcomeUnknownError) as raised:
        await setup.pay()
    assert raised.value.challenge.id == "a" and raised.value.transaction_hash == "0x1"


async def test_the_round_cap_still_applies() -> None:
    setup = Setup(*(required(A) for _ in range(5)), max_payments=9, max_resends=9)
    with pytest.raises(PaymentOutcomeUnknownError):
        await setup.pay()
    assert setup.signatures == ["0x1"] * 3


async def test_a_replacement_the_method_refuses_ends_the_call() -> None:
    # The method says the credential it sent may still settle, so nothing else is paid or resent.
    unsettled = PaymentOutcomeUnknownError(
        ChallengeEcho(id="a", realm="r", method="tempo", intent="charge", request="e30"),
        TimeoutError(),
    )
    settle = AsyncMock(side_effect=unsettled)
    setup = Setup(required(A), required(B), max_payments=2, settle=settle)
    with pytest.raises(PaymentOutcomeUnknownError) as raised:
        await setup.pay()
    assert raised.value is unsettled
    assert setup.signatures == ["0x1"]


async def test_per_call_limits_override_the_clients_and_each_call_counts_afresh() -> None:
    setup = Setup(required(A), required(B), max_payments=1)
    await setup.limited("max_payments")
    assert setup.signatures == ["0x1"]
    setup.answers = [required(A), required(B)]
    await setup.pay(max_payments=2)
    assert setup.signatures == ["0x1", "0x2", "0x3"]
    # A limit the call doesn't set falls back to the client's.
    setup.answers = [required(A), required(B)]
    await setup.limited("max_payments", max_resends=0)
    assert setup.signatures == ["0x1", "0x2", "0x3", "0x4"]


@pytest.mark.parametrize("name", ["max_payments", "max_resends"])
@pytest.mark.parametrize(
    ("value", "error"), [(-1, ValueError), (1.5, TypeError), (True, TypeError), ("1", TypeError)]
)
async def test_invalid_limits_are_refused_before_the_call(
    name: str, value: Any, error: type[Exception]
) -> None:
    with pytest.raises(error, match=f"{name} must be a non-negative integer"):
        Setup(**{name: value})
    setup = Setup()
    with pytest.raises(error, match=f"{name} must be a non-negative integer"):
        await setup.pay(**{name: value})
    setup.calls.assert_not_awaited()


def test_the_limit_error_pickles_with_its_credential() -> None:
    error = PaymentLimitExceededError("count", limit="max_resends", credential="credential")
    copied = pickle.loads(pickle.dumps(error))
    assert (str(copied), copied.reason, copied.limit, copied.credential) == (
        str(error),
        "count",
        "max_resends",
        "credential",
    )
