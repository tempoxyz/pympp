"""Negotiation of the Accept-Payment request header (mppx ``AcceptPayment``)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Protocol, TypeVar

from mpp import Challenge
from mpp.server._accept_payment import negotiate as _negotiate
from mpp.server.http import HeadersInput, make_headers

__all__ = ["negotiate"]

_ChallengeT = TypeVar("_ChallengeT", bound=Challenge)


class _HasHeaders(Protocol):
    """A request with ``headers``: ``mpp.server.Request``, or a framework's own."""

    @property
    def headers(self) -> Any: ...


def negotiate(
    challenges: Sequence[_ChallengeT], input: _HasHeaders | HeadersInput
) -> list[_ChallengeT]:
    """Order the Challenges a server built itself by a request's ``Accept-Payment`` header, by the
    rules composed routes use for their own offers (mppx ``AcceptPayment.negotiate``).

    Returns the Challenges the client accepts, highest ``q`` first, keeping the given order between
    equal ones. A Challenge the header doesn't name, or names with ``q=0``, is left out. Returns
    every Challenge in the given order when the header is absent, malformed or accepts none of them.

    Args:
        challenges: The Challenges the server offers, in its own order of preference.
        input: The request, or its headers. Any request with ``headers`` works, such as a
            Starlette, Django or Flask one.

    Returns:
        A new list with the Challenges to send, in order.

    Example:
        from mpp.server import Response, accept_payment

        challenges = accept_payment.negotiate([alpha, beta], request)
        return Response(
            402,
            [("WWW-Authenticate", c.to_www_authenticate(realm)) for c in challenges],
        )
    """
    headers: Any = getattr(input, "headers", input)
    return _negotiate(
        make_headers(headers).get("Accept-Payment"),
        challenges,
        lambda challenge: (challenge.method, challenge.intent),
    )
