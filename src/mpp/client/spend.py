"""Client spending options, independent of the payment method (mppx ``Spend``).

``PaymentTransport(max_payment=..., authorize=...)`` checks each ``charge`` challenge before any
credential is created, reading only its request and expiry, never its description
(draft-httpauth-payment, client security). A fee the payment method pays on top of the
amount (such as a Zone withdrawal fee) counts toward both. With either set, other intents are
refused: a session or subscription keeps paying after one check.
"""

from __future__ import annotations

import inspect
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Literal

from mpp import Challenge
from mpp._typing import is_dict, is_list
from mpp.errors import InvalidChallengeError, PaymentExpiredError, PaymentLimitExceededError
from mpp.x402._client import is_x402_challenge

__all__ = ["AssetLimit", "Authorize", "Context", "Plan", "Requirement", "Split"]

_ATOMIC = re.compile(r"[0-9]+")
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")

SpendingOption = Literal["max_payment", "authorize"]
"""The spending option a refusal names."""


@dataclass(frozen=True, slots=True)
class AssetLimit:
    """Most a single payment may cost in one asset on one network, in atomic units."""

    network: str
    """Network the asset is paid on: ``eip155:<chainId>`` when the challenge names the chain
    the method signs on, otherwise the method name (such as ``stripe``)."""
    asset: str
    """Asset on ``network``: a token address (any case) or a Stripe currency such as ``usd``
    (any case). Other assets match exactly."""
    amount: int
    """Atomic amount."""


@dataclass(frozen=True, slots=True)
class Split:
    """A payee a credential pays out of the requirement's amount."""

    recipient: str
    """The split's recipient."""
    amount: int
    """Atomic share of the requirement's amount."""


@dataclass(frozen=True, slots=True)
class Requirement:
    """The payment a selected ``charge`` challenge asks for, normalized across methods."""

    method: str
    """Payment method, such as ``tempo`` or ``stripe``."""
    intent: str
    """Payment intent: ``charge``."""
    network: str
    """``eip155:<chainId>`` when ``methodDetails.chainId`` (or an x402 offer's ``network``)
    names the chain, else the method."""
    asset: str
    """The challenge request's ``currency`` (an x402 offer's ``asset``)."""
    amount: int
    """Atomic amount the credential pays in all, ``splits`` included, plus any fee the payment
    method quotes on top of it (such as a Zone withdrawal fee)."""
    recipient: str | None = None
    """Payee the credential pays: the request's ``recipient`` (an x402 offer's ``payTo``), or for
    Stripe the Business Network profile (``methodDetails.networkId``) its token is created for."""
    splits: tuple[Split, ...] = ()
    """Other payees and their shares, paid out of ``amount``; ``recipient`` gets the rest. Empty for
    Stripe, whose token pays ``recipient`` the whole amount."""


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


def _atomic(value: object, limit: SpendingOption) -> int:
    # ASCII digits only, as the signers parse them: str.isdigit() also accepts other digits.
    if not isinstance(value, str) or not _ATOMIC.fullmatch(value):
        raise PaymentLimitExceededError("asset", limit=limit)
    # Parsed as the signers parse it, with int() on the whole string: one it refuses, such as
    # a zero-padded value past int()'s digit limit, is no payable amount.
    try:
        amount = int(value)
    except ValueError:
        raise PaymentLimitExceededError("asset", limit=limit) from None
    # At most a uint256: a larger value is no payable amount.
    if amount.bit_length() > 256:
        raise PaymentLimitExceededError("asset", limit=limit)
    return amount


def _splits(value: object, amount: int, limit: SpendingOption) -> tuple[Split, ...]:
    if not is_list(value) and value is not None:
        raise PaymentLimitExceededError("asset", limit=limit)
    # The Tempo signer pays an empty list as no splits, so it is read exactly as an absent one.
    if not value:
        return ()
    splits: list[Split] = []
    for entry in value:
        recipient = entry.get("recipient") if is_dict(entry) else None
        if not isinstance(recipient, str) or not recipient:
            raise PaymentLimitExceededError("asset", limit=limit)
        splits.append(Split(recipient=recipient, amount=_atomic(entry.get("amount"), limit)))
    # The signer refuses splits that leave the primary recipient nothing.
    if sum(split.amount for split in splits) >= amount:
        raise PaymentLimitExceededError("asset", limit=limit)
    return tuple(splits)


def requirement(challenge: Challenge, *, limit: SpendingOption = "max_payment") -> Requirement:
    """Normalize a ``charge`` challenge, or raise :class:`PaymentLimitExceededError` when its
    request names no checkable amount, asset, chain or payee."""
    request: Any = challenge.request
    if not is_dict(request):
        raise PaymentLimitExceededError("asset", limit=limit)
    if is_x402_challenge(challenge):
        asset, pay_to = request.get("asset"), request.get("payTo")
        if not isinstance(asset, str) or not asset:
            raise PaymentLimitExceededError("asset", limit=limit)
        return Requirement(
            method=challenge.method,
            intent=challenge.intent,
            network=_x402_network(request["network"], limit),
            asset=asset,
            amount=_atomic(request.get("amount"), limit),
            recipient=pay_to if isinstance(pay_to, str) else None,
        )
    asset = request.get("currency")
    if not isinstance(asset, str) or not asset:
        raise PaymentLimitExceededError("asset", limit=limit)
    amount = _atomic(request.get("amount"), limit)
    details: Any = request.get("methodDetails")
    if details is None:
        details = {}
    if not is_dict(details):
        raise PaymentLimitExceededError("asset", limit=limit)
    if challenge.method == "stripe":
        # Stripe pays no chain and creates its token for ``networkId``, ignoring ``recipient``.
        network_id = details.get("networkId")
        if not isinstance(network_id, str) or not network_id:
            raise PaymentLimitExceededError("asset", limit=limit)
        # Its token pays the whole amount, so splits the request lists are never paid.
        network, recipient, splits = challenge.method, network_id, ()
    else:
        chain_id = details.get("chainId")
        # Only a positive integer names one chain: any other form could be read as another.
        if chain_id is not None and (
            not isinstance(chain_id, int) or isinstance(chain_id, bool) or chain_id <= 0
        ):
            raise PaymentLimitExceededError("asset", limit=limit)
        if "chainId" in request and request.get("chainId") != chain_id:
            raise PaymentLimitExceededError("asset", limit=limit)
        network = challenge.method if chain_id is None else f"eip155:{chain_id}"
        payee = request.get("recipient")
        recipient = payee if isinstance(payee, str) else None
        splits = _splits(details.get("splits"), amount, limit)
    return Requirement(
        method=challenge.method,
        intent=challenge.intent,
        network=network,
        asset=asset,
        amount=amount,
        recipient=recipient,
        splits=splits,
    )


def _x402_network(network: str, limit: SpendingOption) -> str:
    """An x402 offer's network, with an ``eip155:`` chain ID read as the signer reads it.

    The signer parses the reference with ``int()``, so ``eip155:08453`` pays chain 8453: it
    is checked against the limits for ``eip155:8453``. A reference ``int()`` refuses, or a
    chain ID below 1, names no chain the signer pays.
    """
    prefix, separator, reference = network.partition(":")
    if prefix != "eip155" or not separator:
        return network
    try:
        chain_id = int(reference)
    except ValueError:
        raise PaymentLimitExceededError("asset", limit=limit) from None
    if chain_id <= 0:
        raise PaymentLimitExceededError("asset", limit=limit)
    return f"eip155:{chain_id}"


def _asset_key(network: str, asset: str) -> tuple[str, str]:
    # Token addresses and Stripe currencies are case-insensitive; other asset ids may not be.
    canonical = asset.lower() if _ADDRESS.fullmatch(asset) or network == "stripe" else asset
    return network, canonical


def limit(
    challenge: Challenge,
    *,
    max_payment: Sequence[AssetLimit] | None,
    authorize: Authorize | None,
) -> Requirement | None:
    """Return the challenge's requirement when ``max_payment`` allows it, or raise
    :class:`PaymentLimitExceededError`. Runs no hook, so the transport can try each offer."""
    if max_payment is None and authorize is None:
        return None
    refusing = option(max_payment)
    if challenge.intent != "charge":
        raise PaymentLimitExceededError("intent", limit=refusing)
    needed = requirement(challenge, limit=refusing)
    _check_amount(needed, max_payment, refusing)
    return needed


def _check_amount(
    needed: Requirement, max_payment: Sequence[AssetLimit] | None, option: SpendingOption
) -> None:
    if max_payment is not None:
        key = _asset_key(needed.network, needed.asset)
        limits = [entry for entry in max_payment if _asset_key(entry.network, entry.asset) == key]
        if not limits:
            raise PaymentLimitExceededError("asset", limit=option)
        if needed.amount > min(entry.amount for entry in limits):
            raise PaymentLimitExceededError("amount", limit=option)


def option(max_payment: Sequence[AssetLimit] | None) -> SpendingOption:
    """The spending option a refusal names."""
    return "max_payment" if max_payment is not None else "authorize"


def with_fee(
    needed: Requirement, fee: int, *, max_payment: Sequence[AssetLimit] | None
) -> Requirement:
    """Return ``needed`` with the fee its payment method pays on top of the amount, or raise
    :class:`PaymentLimitExceededError` when ``max_payment`` doesn't allow both (mppx)."""
    if fee < 0:
        raise ValueError("A payment method quoted a negative fee.")
    if fee == 0:
        return needed
    needed = replace(needed, amount=needed.amount + fee)
    _check_amount(needed, max_payment, option(max_payment))
    return needed


def fee_headroom(needed: Requirement, max_payment: Sequence[AssetLimit] | None) -> int | None:
    """Return the most fee ``max_payment`` allows on top of ``needed``, or ``None`` when it
    sets no limit."""
    if max_payment is None:
        return None
    key = _asset_key(needed.network, needed.asset)
    amounts = [
        entry.amount for entry in max_payment if _asset_key(entry.network, entry.asset) == key
    ]
    if not amounts:
        return 0
    return max(min(amounts) - needed.amount, 0)


def payable(
    challenge: Challenge,
    *,
    max_payment: Sequence[AssetLimit] | None,
    authorize: Authorize | None,
) -> Requirement | None:
    """Return the requirement of a challenge that is unexpired and that ``max_payment`` allows,
    or raise. Runs no hook."""
    if max_payment is None and authorize is None:
        return None
    if challenge.intent != "charge":
        limit(challenge, max_payment=max_payment, authorize=authorize)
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
    return limit(challenge, max_payment=max_payment, authorize=authorize)


async def approve(authorize: Authorize, needed: Requirement, challenge: Challenge) -> None:
    """Run the ``authorize`` hook; whatever it raises refuses the payment."""
    result = authorize(Plan(needed), Context(challenge))
    if inspect.isawaitable(result):
        await result


async def check(
    challenge: Challenge,
    *,
    max_payment: Sequence[AssetLimit] | None,
    authorize: Authorize | None,
) -> None:
    """Refuse a payment the spending options don't allow, before a credential is created."""
    needed = payable(challenge, max_payment=max_payment, authorize=authorize)
    if authorize is not None and needed is not None:
        await approve(authorize, needed, challenge)
