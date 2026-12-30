"""The public accept_payment.negotiate for Challenges a server built itself (mppx AcceptPayment)."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from mpp import Challenge
from mpp.server import Request, accept_payment


@dataclass(frozen=True)
class FrameworkRequest:
    headers: dict[str, str]


def offer(method: str, intent: str = "charge") -> Challenge:
    return Challenge(
        id=f"{method}-{intent}",
        method=method,
        intent=intent,
        request={"amount": "1"},
        realm="api.example.com",
    )


ALPHA, BETA, SESSION = offer("alpha"), offer("beta"), offer("beta", "session")
OFFERS = [ALPHA, BETA, SESSION]


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("beta/charge, alpha/charge;q=0.5", [BETA, ALPHA]),
        # Ties keep the given order, whatever the header's.
        ("beta/session, beta/charge, alpha/charge", OFFERS),
        ("*/*", OFFERS),
        ("beta/*", [BETA, SESSION]),
        ("*/*;q=0.5, beta/charge;q=0, beta/session", [SESSION, ALPHA]),
    ],
)
def test_negotiate_orders_and_filters(header: str, expected: list[Challenge]) -> None:
    assert accept_payment.negotiate(OFFERS, {"Accept-Payment": header}) == expected


@pytest.mark.parametrize(
    "header",
    [
        "not a valid header",
        "beta/charge, alpha",
        "beta/charge;q=2",
        "",
        "gamma/charge",
        "*/*;q=0",
    ],
)
def test_negotiate_returns_every_challenge_when_the_header_selects_none(header: str) -> None:
    offers = list(reversed(OFFERS))
    assert accept_payment.negotiate(offers, {"Accept-Payment": header}) == offers


@pytest.mark.parametrize("input", [None, {}, Request("GET", "https://api.example.com")])
def test_negotiate_without_the_header_returns_a_new_list(input: Request | None) -> None:
    negotiated = accept_payment.negotiate(OFFERS, input)
    assert negotiated == OFFERS
    assert negotiated is not OFFERS
    assert accept_payment.negotiate([], input) == []


def test_negotiate_reads_a_request_or_its_headers_joining_repeated_lines() -> None:
    lines = [("accept-payment", "alpha/charge;q=0.1"), ("Accept-Payment", "beta/charge")]
    request = Request("GET", "https://api.example.com", headers=lines)
    for input in (request, request.headers, lines):
        assert accept_payment.negotiate([ALPHA, BETA], input) == [BETA, ALPHA]


def test_negotiate_reads_a_starlette_request_or_its_headers() -> None:
    requests = pytest.importorskip("starlette.requests")
    raw = [(b"accept-payment", b"alpha/charge;q=0.1"), (b"accept-payment", b"beta/charge")]
    request = requests.Request({"type": "http", "method": "GET", "path": "/", "headers": raw})
    assert accept_payment.negotiate([ALPHA, BETA], request) == [BETA, ALPHA]
    assert accept_payment.negotiate([ALPHA, BETA], request.headers) == [BETA, ALPHA]


def test_negotiate_reads_any_request_with_headers() -> None:
    request = FrameworkRequest({"accept-payment": "beta/charge"})
    assert accept_payment.negotiate([ALPHA, BETA], request) == [BETA]


def test_negotiate_keeps_challenges_that_share_an_id() -> None:
    first, second = offer("alpha"), offer("alpha")
    negotiated = accept_payment.negotiate([first, second], {"Accept-Payment": "alpha/charge"})
    assert [id(challenge) for challenge in negotiated] == [id(first), id(second)]
