"""Record which payment verification step raised an error, for ``payment.failed``.

Mirrors mppx's ``PaymentStage``: a method names the step that failed (such as Tempo
charge's ``sendRawTransaction``) without changing the error itself, and the server
reports it as the event's ``stage``.
"""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from typing import TypeVar

_E = TypeVar("_E", bound=BaseException)

_ATTRIBUTE = "_mpp_payment_stage"
# How deep a cause chain is searched for a recorded step.
_MAX_CAUSE_DEPTH = 8


def tag(error: _E, stage: str) -> _E:
    """Record ``stage`` as the step that raised ``error``, unless it has one, and return it."""
    if getattr(error, _ATTRIBUTE, None) is None:
        try:
            setattr(error, _ATTRIBUTE, stage)
        except (AttributeError, TypeError):
            pass
    return error


@contextmanager
def run(stage: str) -> Generator[None]:
    """Record ``stage`` as the step that raised any exception the block raises.

    The innermost step wins: an error that already has a step keeps it.
    """
    try:
        yield
    except Exception as error:
        tag(error, stage)
        raise


def of(error: BaseException | None) -> str | None:
    """Return the step recorded for ``error`` or the nearest error in its cause chain."""
    current = error
    for _ in range(_MAX_CAUSE_DEPTH):
        if current is None:
            return None
        stage = getattr(current, _ATTRIBUTE, None)
        if isinstance(stage, str):
            return stage
        current = current.__cause__
    return None


def failure_fields(error: BaseException) -> dict[str, str]:
    """The ``stage`` field of a ``payment.failed`` payload for ``error``, if it has one."""
    stage = of(error)
    return {"stage": stage} if stage is not None else {}
