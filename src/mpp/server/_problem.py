"""Payment hints for HTTP 402 problem details, as mppx's HTTP transport sends them.

A hint quotes only canonical payment terms from the Challenges, never other request data,
metadata or URLs, and never replaces a custom hint.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from mpp import AUTHORIZATION_HEADER, PAYMENT_AUTHORIZATION_HEADER, Challenge
from mpp._typing import is_mapping
from mpp.errors import Hints, PaymentError

_BASE = "https://paymentauth.org/problems"
_REQUIRED = f"{_BASE}/payment-required"
_MALFORMED = f"{_BASE}/malformed-credential"

_METHOD = re.compile(r"[a-z]{1,32}")
_INTENT = re.compile(r"[a-z][a-z0-9-]{0,31}")
_AMOUNT = re.compile(r"[0-9]{1,78}")
_CURRENCY = re.compile(r"[a-zA-Z]{3}|0x[0-9a-fA-F]{40}")
_UNIT = re.compile(r"[a-zA-Z0-9_-]{1,32}")
_PERIOD = re.compile(r"[1-9][0-9]{0,19}")

_MAINNET = 4217
_MODERATO = 42431

# Known Tempo stablecoins quoted in their own units: (symbol, decimals, address by chain ID).
_TOKENS: tuple[tuple[str, int, Mapping[int, str]], ...] = (
    (
        "OUSD",
        6,
        {
            _MAINNET: "0x20c0000000000000000000006a37DA5C996874BE",
            _MODERATO: "0x20c0000000000000000000006a37DA5C996874BE",
        },
    ),
    (
        "pathUSD",
        6,
        {
            _MAINNET: "0x20c0000000000000000000000000000000000000",
            _MODERATO: "0x20c0000000000000000000000000000000000000",
        },
    ),
    (
        "USDC.e",
        6,
        {
            _MAINNET: "0x20c000000000000000000000b9537d11c60e8b50",
            _MODERATO: "0x20c0000000000000000000009e8d7eb59b783726",
        },
    ),
)


def problem_details(error: PaymentError, challenges: Sequence[Challenge]) -> dict[str, Any]:
    """Problem details for an HTTP response offering ``challenges``, with a payment hint.

    A 402 payment-required or malformed-credential problem with the default hint gets one
    that quotes the offers and says how to retry; another 402 problem without a hint gets
    recovery guidance for its type. Custom hints and other statuses are unchanged.
    """
    problem = error.to_problem_details(challenges[0].id if challenges else None)
    # A custom serializer may leave out the optional status and type members.
    if problem.get("status") != 402 or not challenges:
        return problem
    kind = problem.get("type") or ""
    if (kind == _REQUIRED and error.hint == Hints.payment_required) or (
        kind == _MALFORMED and error.hint == Hints.malformed_credential
    ):
        return {**problem, "hint": _payment_hint(kind, challenges)}
    if error.hint is not None:
        return problem
    # Method-specific errors can share a problem type without sharing a class.
    hint: str | None = None
    if kind in (f"{_BASE}/payment-expired", f"{_BASE}/invalid-challenge"):
        hint = (
            "Do not reuse this Credential. Check whether the payment settled before using a "
            "fresh Challenge from WWW-Authenticate."
        )
    elif kind == f"{_BASE}/invalid-payload":
        hint = (
            "Match the Credential payload to the method and intent in WWW-Authenticate. "
            "Check whether the payment settled before retrying."
        )
    elif kind in (f"{_BASE}/verification-failed", f"{_BASE}/payment-insufficient"):
        seconds = error.retry_after
        hint = (
            "Check the payment status, amount and recipient with your wallet before paying again."
            if seconds is None
            else "Check the payment status with your wallet. Wait at least "
            f"{seconds} {'second' if seconds == 1 else 'seconds'} before retrying. "
            "Do not pay twice."
        )
    elif kind == f"{_BASE}/payment-action-required":
        hint = (
            "Complete the requested action with your payment provider. "
            "Check the payment status before retrying."
        )
    return problem if hint is None else {**problem, "hint": hint}


def _payment_hint(kind: str, challenges: Sequence[Challenge]) -> str:
    headers = {
        PAYMENT_AUTHORIZATION_HEADER if challenge.header is not None else AUTHORIZATION_HEADER
        for challenge in challenges
    }
    retry = (
        f"{next(iter(headers))}: Payment <credential>"
        if len(headers) == 1
        else "Payment <credential> in the header selected by that Challenge "
        "(default: Authorization)"
    )
    if kind == _MALFORMED:
        return (
            "If you already paid, check the payment status first. Otherwise, use your wallet "
            f"to rebuild the Credential from WWW-Authenticate and retry with {retry}."
        )
    offers = " or ".join(_offer(challenge) for challenge in challenges)
    return (
        f"{offers}. Use your wallet to review one WWW-Authenticate Challenge and create a "
        f"Credential. Retry the same request with {retry}. See https://mpp.dev/tools/wallet.md"
    )


def _matches(pattern: re.Pattern[str], value: object) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _offer(challenge: Challenge) -> str:
    """One offer's price and terms, from canonical request fields only."""
    method, intent, request = challenge.method, challenge.intent, challenge.request
    if not _matches(_METHOD, method) or not _matches(_INTENT, intent):
        return "Payment"
    name = f"{method}/{intent}"
    amount = request.get("amount")
    currency = request.get("currency")
    if not isinstance(amount, str) or not isinstance(currency, str):
        return name
    if not _matches(_AMOUNT, amount) or not _matches(_CURRENCY, currency):
        return name

    price = f"{amount} base units of {currency}"
    if method == "stripe" and currency.lower() == "usd":
        price = f"{_format_units(amount, 2)} USD"
    if method == "tempo":
        details = request.get("methodDetails")
        chain_id = details.get("chainId") if is_mapping(details) else None
        if type(chain_id) is int and chain_id in (_MAINNET, _MODERATO):
            for symbol, decimals, addresses in _TOKENS:
                if addresses[chain_id].lower() == currency.lower():
                    testnet = " (testnet)" if chain_id == _MODERATO else ""
                    price = f"{_format_units(amount, decimals)} {symbol}{testnet}"
                    break

    if intent == "charge":
        return f"{name}: {price}"
    if intent == "session":
        unit = request.get("unitType")
        return f"{name}: {price} per {unit if _matches(_UNIT, unit) else 'unit'}"
    period_count = request.get("periodCount")
    period_unit = request.get("periodUnit")
    if (
        intent == "subscription"
        and isinstance(period_count, str)
        and _matches(_PERIOD, period_count)
        and period_unit in ("day", "week", "month")
    ):
        every = period_unit if period_count == "1" else f"{period_count} {period_unit}s"
        return f"{name}: {price} every {every}"
    return name


def _format_units(amount: str, decimals: int) -> str:
    """Format base units exactly, without trailing zeros: ``1250000`` at 6 decimals is 1.25."""
    digits = amount.lstrip("0").rjust(decimals + 1, "0")
    whole, fraction = digits[:-decimals], digits[-decimals:].rstrip("0")
    return f"{whole}.{fraction}" if fraction else whole
