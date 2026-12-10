"""The fee a payment's spending checks counted (mppx ``SpendHooks.Constraints.fee``)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mpp import Challenge


@dataclass(frozen=True, slots=True)
class FeeLimit:
    """The fee one payment's spending checks counted on top of its amount."""

    challenge_id: str
    """ID of the Challenge the payment pays: only that payment is held to it."""
    fee: int
    """Atomic fee, in the challenge's currency."""
    check: Callable[[int], Awaitable[None]]
    """Runs the client's spending checks again for the amount plus a larger atomic fee, and
    raises when they refuse it. A payment that pays more than ``fee`` (its fee rose since it
    was counted, or it replaces one counted as already paid, such as a Zone withdrawal found
    bounced) runs it before anything is sent."""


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
def limit_fee(
    challenge: Challenge, fee: int, check: Callable[[int], Awaitable[None]]
) -> Generator[None]:
    """Hold the payment of ``challenge`` created in this context to ``fee``, or to a larger
    fee ``check`` allows.

    Tasks created in the context copy it, so a Zone withdrawal its signing starts in a
    task is held to it too. A limit already set for the same Challenge still applies.
    """
    limit = FeeLimit(challenge_id=challenge.id, fee=fee, check=check)
    outer = fee_limit(challenge)
    if outer is not None:

        async def both(larger: int) -> None:
            await outer.check(larger)
            await check(larger)

        limit = FeeLimit(challenge_id=challenge.id, fee=min(fee, outer.fee), check=both)
    token = _FEE_LIMIT.set(limit)
    try:
        yield
    finally:
        _FEE_LIMIT.reset(token)
