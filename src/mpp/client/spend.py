"""Client spending options, independent of the payment method (mppx ``Spend``).

``PaymentTransport(max_payment=..., authorize=...)`` checks each ``charge`` challenge before any
credential is created, reading only its request and expiry, never its description
(draft-httpauth-payment, client security). With either set, other intents are refused: a
session or subscription keeps paying after one check.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from mpp import Challenge
from mpp._typing import is_dict
from mpp.errors import InvalidChallengeError, PaymentExpiredError, PaymentLimitExceededError

__all__ = ["AssetLimit", "Authorize", "Context", "Plan", "Requirement"]


@dataclass(frozen=True, slots=True)
class AssetLimit:
    """Most a single payment may cost in one asset on one network, in atomic units."""

    network: str
    """Network the asset is paid on: ``eip155:<chainId>`` when the challenge names a chain,
    otherwise the method name (such as ``stripe``)."""
    asset: str
    """Asset on ``network``: a token address (any case) or a currency such as ``usd``."""
    amount: int
    """Atomic amount."""


@dataclass(frozen=True, slots=True)
class Requirement:
    """The payment a selected ``charge`` challenge asks for, normalized across methods."""

    method: str
    """Payment method, such as ``tempo`` or ``stripe``."""
    intent: str
    """Payment intent: ``charge``."""
    network: str
    """``eip155:<chainId>`` when ``methodDetails.chainId`` names the chain, else the method."""
    asset: str
    """The challenge request's ``currency``."""
    amount: int
    """Atomic amount the credential pays in all."""
    recipient: str | None = None
    """The challenge request's ``recipient``, when it names one."""


@dataclass(frozen=True, slots=True)
class Plan:
    """A payment that passed ``max_payment``, handed to ``authorize``."""

    requirement: Requirement


@dataclass(frozen=True, slots=True)
class Context:
    """The paid request an ``authorize`` hook runs for."""

    challenge: Challenge
    """The selected challenge. Server data: never trust it, or its description, for limits."""


Authorize = Callable[[Plan, Context], Awaitable[None] | None]
"""Approves a payment after ``max_payment`` and before the credential is created; raise to
refuse it."""


def requirement(challenge: Challenge) -> Requirement:
    """Normalize a ``charge`` challenge, or raise :class:`PaymentLimitExceededError` when its
    request names no checkable amount and asset."""
    request: Any = challenge.request
    if not is_dict(request):
        raise PaymentLimitExceededError("asset")
    amount, asset = request.get("amount"), request.get("currency")
    if not isinstance(amount, str) or not amount.isdigit() or not isinstance(asset, str):
        raise PaymentLimitExceededError("asset")
    details = request.get("methodDetails")
    chain_id = details.get("chainId") if is_dict(details) else None
    network = (
        f"eip155:{chain_id}"
        if isinstance(chain_id, int) and not isinstance(chain_id, bool)
        else challenge.method
    )
    recipient = request.get("recipient")
    return Requirement(
        method=challenge.method,
        intent=challenge.intent,
        network=network,
        asset=asset,
        amount=int(amount),
        recipient=recipient if isinstance(recipient, str) else None,
    )


async def check(
    challenge: Challenge,
    *,
    max_payment: Sequence[AssetLimit] | None,
    authorize: Authorize | None,
) -> None:
    """Refuse a payment the spending options don't allow, before a credential is created."""
    if max_payment is None and authorize is None:
        return
    limit: Literal["max_payment", "authorize"] = (
        "max_payment" if max_payment is not None else "authorize"
    )
    if challenge.intent != "charge":
        raise PaymentLimitExceededError("intent", limit=limit)
    if challenge.expires:
        # An expired challenge cannot be paid, so nothing is authorized for it.
        try:
            expires = datetime.fromisoformat(challenge.expires.replace("Z", "+00:00"))
        except ValueError as error:
            raise InvalidChallengeError(challenge.id, "invalid expires") from error
        if expires.tzinfo is None:
            raise InvalidChallengeError(challenge.id, "invalid expires")
        if expires <= datetime.now(UTC):
            raise PaymentExpiredError(challenge.expires)
    needed = requirement(challenge)
    if max_payment is not None:
        limits = [
            entry
            for entry in max_payment
            if entry.network == needed.network and entry.asset.lower() == needed.asset.lower()
        ]
        if not limits:
            raise PaymentLimitExceededError("asset", limit=limit)
        if needed.amount > min(entry.amount for entry in limits):
            raise PaymentLimitExceededError("amount", limit=limit)
    if authorize is not None:
        result = authorize(Plan(needed), Context(challenge))
        if inspect.isawaitable(result):
            await result
