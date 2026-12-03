"""Server Accept-Payment negotiation of composed routes (mppx AcceptPayment.rank)."""

from __future__ import annotations

import pytest

from mpp.server._accept_payment import negotiate  # pyright: ignore[reportPrivateUsage]

OFFERS = [("conformance", "charge"), ("tempo", "charge"), ("tempo", "session")]


def keys(header: str | None) -> list[tuple[str, str]]:
    return negotiate(header, OFFERS, lambda offer: offer)


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (None, OFFERS),
        ("", OFFERS),
        ("conformance/charge;q=0.5, tempo/charge", [OFFERS[1], OFFERS[0]]),
        ("tempo/charge, conformance/charge;q=0", [OFFERS[1]]),
        ("tempo/*, tempo/session;q=0", [OFFERS[1]]),
        ("*/*;q=0.1, tempo/session", [OFFERS[2], OFFERS[0], OFFERS[1]]),
        ("other/charge", OFFERS),
        ("tempo/charge;q=0, */*;q=0", OFFERS),
        ("not a header", OFFERS),
        ("tempo/charge;q=2", OFFERS),
        ("Tempo/charge", OFFERS),
        ("tempo/charge;q=0.2, tempo/charge;q=0.9, tempo/*;q=0.5", [OFFERS[1], OFFERS[2]]),
        ("tempo/*;q=0.3, */charge;q=0.4", [OFFERS[0], OFFERS[1], OFFERS[2]]),
        ("tempo/check_status, tempo/charge;q=0", OFFERS),
        ("tempo/charge;x=a;\nq=0, conformance/charge", OFFERS),
        ("tempo/charge;x=a;\r\n q=0, conformance/charge", OFFERS),
        ("conformance/charge;x=a;\nq=0.5, tempo/charge", OFFERS),
        ("tempo/charge;x=a;\u2028q=0, conformance/charge", OFFERS),
        ("tempo/charge;x=a;q=0,\r\n conformance/charge", [OFFERS[0]]),
        ("tempo/\x85charge;q=0, conformance/charge", OFFERS),
        ("tempo\x1c/charge;q=0, conformance/charge", OFFERS),
        ("tempo/charge;q=0\x85, conformance/charge", OFFERS),
        ("tempo / charge ;\xa0q=0, conformance/charge", [OFFERS[0]]),
    ],
)
def test_negotiate(header: str | None, expected: list[tuple[str, str]]) -> None:
    assert keys(header) == expected


def test_whitespace_runs_parse_in_linear_time() -> None:
    header = "tempo/charge" + " " * 200_000 + "x, conformance/charge ;" + " " * 200_000 + "q=0"
    assert keys(header) == OFFERS


def test_a_whitespace_run_before_a_newline_parses_in_linear_time() -> None:
    import time

    header = "tempo/charge;" + " " * 200_000 + "x\nq=0"
    started = time.perf_counter()
    assert keys(header) == OFFERS
    assert time.perf_counter() - started < 1
