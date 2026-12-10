"""The fee a payment's spending checks counted (mppx ``SpendHooks.Constraints.fee``)."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class FeeLimit:
    """The most fee a payment may pay on top of its amount, and the option that counted it."""

    fee: int
    """Atomic fee, in the challenge's currency."""
    option: str
    """The spending option a refusal names: ``max_payment`` or ``authorize``."""


_FEE_LIMIT: ContextVar[FeeLimit | None] = ContextVar("mpp_spend_fee_limit", default=None)


def fee_limit() -> FeeLimit | None:
    """The fee limit the caller's spending checks set, if any."""
    return _FEE_LIMIT.get()


@contextmanager
def limit_fee(fee: int, option: str) -> Generator[None]:
    """Hold a payment created in this context to ``fee``, and to any limit already set.

    Tasks created in the context copy it, so a Zone withdrawal its signing starts in a
    task is held to it too.
    """
    outer = _FEE_LIMIT.get()
    if outer is not None and outer.fee < fee:
        fee = outer.fee
    token = _FEE_LIMIT.set(FeeLimit(fee=fee, option=option))
    try:
        yield
    finally:
        _FEE_LIMIT.reset(token)
