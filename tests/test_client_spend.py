"""Client spending options independent of the payment method (mppx Spend)."""

from __future__ import annotations

from typing import Any

import pytest

from mpp import Challenge
from mpp.client.spend import AssetLimit, Context, Plan, check, requirement
from mpp.errors import PaymentExpiredError, PaymentLimitExceededError


def challenge(**request: Any) -> Challenge:
    defaults: dict[str, Any] = {"amount": "1000", "currency": "USD", "recipient": "merchant"}
    return Challenge(
        id="ch",
        method=request.pop("method", "tempo"),
        intent=request.pop("intent", "charge"),
        request={**defaults, **request},
        expires="2099-01-01T00:00:00Z",
        description="Costs 1 cent",
    )


def test_requirement_names_the_chain_when_the_challenge_does() -> None:
    assert requirement(challenge()).network == "tempo"
    detailed = challenge(methodDetails={"chainId": 4217})
    assert requirement(detailed).network == "eip155:4217"
    assert requirement(detailed).amount == 1000
    assert requirement(detailed).recipient == "merchant"


async def test_no_options_allow_every_payment() -> None:
    await check(challenge(intent="session"), max_payment=None, authorize=None)


@pytest.mark.parametrize(
    ("request_fields", "reason"),
    [
        ({"amount": "1001"}, "amount"),
        ({"currency": "EUR"}, "asset"),
        ({"intent": "session"}, "intent"),
        ({"amount": "abc"}, "asset"),
    ],
)
async def test_max_payment_refuses(request_fields: dict[str, Any], reason: str) -> None:
    with pytest.raises(PaymentLimitExceededError) as raised:
        await check(
            challenge(**request_fields),
            max_payment=[AssetLimit(network="tempo", asset="usd", amount=1000)],
            authorize=None,
        )
    assert raised.value.reason == reason


async def test_max_payment_allows_a_payment_within_it() -> None:
    await check(
        challenge(amount="1000"),
        max_payment=[AssetLimit(network="tempo", asset="USD", amount=1000)],
        authorize=None,
    )


async def test_authorize_sees_the_requirement_and_can_refuse() -> None:
    seen: list[tuple[Plan, Context]] = []

    async def authorize(plan: Plan, context: Context) -> None:
        seen.append((plan, context))
        if plan.requirement.recipient != "merchant":
            raise ValueError("recipient not allowed")

    await check(challenge(), max_payment=None, authorize=authorize)
    with pytest.raises(ValueError, match="recipient"):
        await check(challenge(recipient="stranger"), max_payment=None, authorize=authorize)
    assert seen[0][0].requirement.amount == 1000
    assert seen[0][1].challenge.description == "Costs 1 cent"


async def test_an_expired_challenge_is_never_authorized() -> None:
    expired = Challenge(
        id="ch",
        method="tempo",
        intent="charge",
        request={"amount": "1", "currency": "USD"},
        expires="2020-01-01T00:00:00Z",
    )
    with pytest.raises(PaymentExpiredError):
        await check(expired, max_payment=None, authorize=lambda plan, context: None)
