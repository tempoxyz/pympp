"""HTTP 402 problem hints quote the offers and say how to recover (mppx#1505)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from mpp import Challenge
from mpp.errors import (
    InvalidChallengeError,
    InvalidPayloadError,
    MalformedCredentialError,
    PaymentActionRequiredError,
    PaymentError,
    PaymentExpiredError,
    PaymentInsufficientError,
    PaymentMethodUnsupportedError,
    PaymentRequiredError,
    VerificationFailedError,
)
from mpp.server import Mpp, PaymentRequired
from mpp.server._problem import problem_details  # pyright: ignore[reportPrivateUsage]
from tests import http_request
from tests.test_compose import MockMethod

OUSD = "0x20c0000000000000000000006a37DA5C996874BE"


def offer(method: str = "tempo", intent: str = "charge", **request: Any) -> Challenge:
    return Challenge.create(
        secret_key="secret",
        realm="api.example.com",
        method=method,
        intent=intent,
        request=request,
    )


def hint(error: PaymentError, *challenges: Challenge) -> str | None:
    return problem_details(error, challenges).get("hint")


@pytest.mark.parametrize(
    ("intent", "terms", "price"),
    [
        ("charge", {}, "9007199254.740993 OUSD"),
        ("session", {"unitType": "request"}, "9007199254.740993 OUSD per request"),
        (
            "subscription",
            {"periodCount": "2", "periodUnit": "week"},
            "9007199254.740993 OUSD every 2 weeks",
        ),
    ],
)
def test_quotes_exact_tempo_terms_without_other_request_data(
    intent: str, terms: dict[str, str], price: str
) -> None:
    challenge = offer(
        intent=intent,
        amount="9007199254740993",
        currency=OUSD,
        methodDetails={"chainId": 4217, "metadata": {"note": "private-note"}},
        **terms,
    )
    problem = problem_details(PaymentRequiredError(), [challenge])
    assert problem["challengeId"] == challenge.id
    assert problem["hint"] == (
        f"tempo/{intent}: {price}. Use your wallet to review one WWW-Authenticate Challenge "
        "and create a Credential. Retry the same request with Authorization: Payment "
        "<credential>. See https://mpp.dev/tools/wallet.md"
    )
    assert "private-note" not in json.dumps(problem)


def test_quotes_testnet_tokens_and_unknown_currencies_in_base_units() -> None:
    usdce = offer(
        amount="10000",
        currency="0x20c0000000000000000000009e8d7eb59b783726",
        methodDetails={"chainId": 42431},
    )
    assert "tempo/charge: 0.01 USDC.e (testnet)." in (hint(PaymentRequiredError(), usdce) or "")
    unknown = offer(amount="1000", currency="0x20c0000000000000000000000000000000000001")
    assert "tempo/charge: 1000 base units of 0x20c0000000000000000000000000000000000001." in (
        hint(PaymentRequiredError(), unknown) or ""
    )


@pytest.mark.parametrize(
    ("currency", "quoted"),
    [("usd", "stripe/charge: 1.25 USD."), ("usd; see attacker.example", "stripe/charge.")],
)
def test_quotes_stripe_usd_and_ignores_untrusted_currency(currency: str, quoted: str) -> None:
    text = hint(PaymentRequiredError(), offer("stripe", amount="125", currency=currency)) or ""
    assert text.startswith(quoted)
    assert "attacker" not in text


def test_names_the_credential_header_each_offer_selects() -> None:
    plain = offer("beta", amount="1000", currency="usd")
    selected = Challenge.create(
        secret_key="secret",
        realm="api.example.com",
        method="alpha",
        intent="charge",
        request={"amount": "1000", "currency": "usd"},
        header="Payment-Authorization",
    )
    both = hint(PaymentRequiredError(), plain, selected) or ""
    assert both.startswith("beta/charge: 1000 base units of usd or alpha/charge: 1000 base units")
    assert "header selected by that Challenge" in both
    assert "Authorization: Payment" not in both
    assert "Payment-Authorization: Payment <credential>" in (
        hint(MalformedCredentialError("bad"), selected) or ""
    )


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (
            MalformedCredentialError("Invalid base64url or JSON."),
            "If you already paid, check the payment status first. Otherwise, use your wallet to "
            "rebuild the Credential from WWW-Authenticate and retry with Authorization: Payment "
            "<credential>.",
        ),
        (
            InvalidChallengeError("wrong-id", "unknown"),
            "Do not reuse this Credential. Check whether the payment settled before using a "
            "fresh Challenge from WWW-Authenticate.",
        ),
        (
            PaymentExpiredError(),
            "Do not reuse this Credential. Check whether the payment settled before using a "
            "fresh Challenge from WWW-Authenticate.",
        ),
        (
            InvalidPayloadError("bad"),
            "Match the Credential payload to the method and intent in WWW-Authenticate. Check "
            "whether the payment settled before retrying.",
        ),
        (
            VerificationFailedError("bad"),
            "Check the payment status, amount and recipient with your wallet before paying again.",
        ),
        (
            PaymentActionRequiredError(),
            "Complete the requested action with your payment provider. Check the payment status "
            "before retrying.",
        ),
    ],
)
def test_explains_recovery(error: PaymentError, expected: str) -> None:
    assert hint(error, offer(amount="1")) == expected


def test_retry_after_says_how_long_to_wait() -> None:
    error = PaymentInsufficientError("short")
    error.retry_after = 5
    assert hint(error, offer(amount="1")) == (
        "Check the payment status with your wallet. Wait at least 5 seconds before retrying. "
        "Do not pay twice."
    )
    error.retry_after = 1
    assert "Wait at least 1 second before" in (hint(error, offer(amount="1")) or "")


def test_keeps_custom_hints_and_other_statuses() -> None:
    class CustomError(VerificationFailedError):
        hint = "Check your balance."

    custom = CustomError("low balance")
    custom.details = {"expected": "42"}
    challenge = offer(amount="1")
    assert problem_details(custom, [challenge]) == custom.to_problem_details(challenge.id)
    unsupported = PaymentMethodUnsupportedError("nope")
    assert problem_details(unsupported, [challenge]) == unsupported.to_problem_details(challenge.id)


def test_passes_through_custom_problems_without_status_or_type() -> None:
    class NoStatusError(VerificationFailedError):
        def to_problem_details(self, challenge_id: str | None = None) -> dict[str, Any]:
            return {"title": "Review required"}

    class NoTypeError(VerificationFailedError):
        def to_problem_details(self, challenge_id: str | None = None) -> dict[str, Any]:
            return {"status": 402, "title": "Review required"}

    challenge = offer(amount="1")
    assert problem_details(NoStatusError("x"), [challenge]) == {"title": "Review required"}
    assert problem_details(NoTypeError("x"), [challenge]) == {
        "status": 402,
        "title": "Review required",
    }


def test_malformed_detail_has_one_period() -> None:
    assert str(MalformedCredentialError("Invalid base64url or JSON.")) == (
        "Credential is malformed: Invalid base64url or JSON."
    )


@pytest.mark.asyncio
async def test_composed_http_402_lists_every_offer() -> None:
    first = MockMethod("first")
    second = MockMethod("second")
    server = Mpp(methods=[first.server, second.server], realm="api.example.com", secret_key="s")
    configured = server.compose(
        ("second/charge", {"amount": "1.00"}),
        ("first/charge", {"amount": "1.00"}),
    )
    result = await configured(http_request())
    assert isinstance(result, PaymentRequired)
    problem = json.loads(result.challenge.body or b"")
    assert problem["hint"].startswith("second/charge or first/charge. Use your wallet")

    malformed = await configured(http_request("Payment !!!"))
    assert isinstance(malformed, PaymentRequired)
    problem = json.loads(malformed.challenge.body or b"")
    assert problem["type"].endswith("/malformed-credential")
    assert problem["hint"].startswith("If you already paid")
