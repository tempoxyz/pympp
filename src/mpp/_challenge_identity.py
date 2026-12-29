"""Recognizing the same Challenge offered again on a payment retry (mppx ``Fetch``)."""

from __future__ import annotations

from mpp import Challenge


def payment_key(method: object, challenge: Challenge) -> tuple[int, tuple[object, ...]]:
    """The key a payment lifecycle gives the Challenge ``method`` pays.

    Two keys are equal exactly when the same method pays the same Challenge (as
    :func:`same_challenge` compares them), so only the same method may send its Credential again
    for it.
    """
    return id(method), _terms(challenge)


def same_challenge(offered: Challenge, answered: Challenge) -> bool:
    """Whether ``offered`` is the Challenge ``answered`` was paid for.

    Its id binds its terms, so the id and the terms it binds identify it; display fields
    such as the description do not.
    """
    return _terms(offered) == _terms(answered)


def _terms(challenge: Challenge) -> tuple[object, ...]:
    return (
        challenge.id,
        challenge.method,
        challenge.intent,
        challenge.realm,
        challenge.request,
        challenge.digest,
        challenge.expires,
        challenge.opaque,
        challenge.header,
    )
