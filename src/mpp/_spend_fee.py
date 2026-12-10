"""The fee a payment's spending checks counted (mppx ``SpendHooks.Constraints.fee``)."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mpp import Challenge


@dataclass(frozen=True, slots=True)
class FeeLimit:
    """The most fee one payment may pay on top of its amount, and the option that counted it."""

    challenge_id: str
    """ID of the Challenge the payment pays: only that payment is held to it."""
    fee: int
    """Atomic fee, in the challenge's currency."""
    option: str
    """The spending option a refusal names: ``max_payment`` or ``authorize``."""


_FEE_LIMIT: ContextVar[FeeLimit | None] = ContextVar("mpp_spend_fee_limit", default=None)


def fee_limit(challenge: Challenge) -> FeeLimit | None:
    """The fee limit the caller's spending checks set for paying ``challenge``, if any.

    A limit set for another Challenge, such as the payment whose event handler started this
    one, doesn't apply.
    """
    limit = _FEE_LIMIT.get()
    if limit is None or limit.challenge_id != challenge.id:
        return None
    return limit


@contextmanager
def limit_fee(challenge: Challenge, fee: int, option: str) -> Generator[None]:
    """Hold the payment of ``challenge`` created in this context to ``fee``.

    Tasks created in the context copy it, so a Zone withdrawal its signing starts in a
    task is held to it too. A limit already set for the same Challenge still applies.
    """
    outer = fee_limit(challenge)
    if outer is not None and outer.fee < fee:
        fee = outer.fee
    token = _FEE_LIMIT.set(FeeLimit(challenge_id=challenge.id, fee=fee, option=option))
    try:
        yield
    finally:
        _FEE_LIMIT.reset(token)
