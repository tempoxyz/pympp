"""Tests for Challenge.is_same_payment."""

from __future__ import annotations

import dataclasses
from typing import Any, cast

import pytest

from mpp import Challenge

BASE = Challenge(
    id="ch_1",
    realm="api.example.com",
    method="tempo",
    intent="charge",
    request={"amount": "1000", "currency": "0x20c0000000000000000000000000000000000001"},
    expires="2026-12-02T23:00:00.000Z",
    opaque={"order": "one", "_mpp_nonce": "a"},
)


@pytest.mark.parametrize(
    "nonce", ["_mpp_nonce", "_mppx_nonce", "_mppx_identity", "_mppx_expiry_grace"]
)
def test_ignores_id_expires_and_issuance_metadata(nonce: str) -> None:
    nxt = dataclasses.replace(
        BASE,
        id="ch_2",
        expires="2026-12-02T23:05:00.000Z",
        opaque={"order": "one", nonce: "b"},
    )
    assert BASE.is_same_payment(nxt)


def test_reads_challenges_as_received() -> None:
    received = Challenge.from_www_authenticate(BASE.to_www_authenticate(BASE.realm))
    nxt = dataclasses.replace(BASE, id="ch_2", opaque={"order": "one", "_mpp_nonce": "b"})
    nxt = Challenge.from_www_authenticate(nxt.to_www_authenticate(nxt.realm))
    assert received.is_same_payment(nxt)


def test_ignores_tempo_session_snapshots() -> None:
    def session(snapshot: str) -> Challenge:
        return dataclasses.replace(
            BASE,
            intent="session",
            request={"amount": "1000", "methodDetails": {"sessionSnapshot": snapshot}},
        )

    assert session("a").is_same_payment(session("b"))
    assert not session("a").is_same_payment(
        dataclasses.replace(session("a"), request={"amount": "2000", "methodDetails": {}})
    )


@pytest.mark.parametrize(
    "change",
    [
        {"request": {**BASE.request, "amount": "2000"}},
        {"realm": "other.example.com"},
        {"intent": "session"},
        {"description": "Something else"},
        {"digest": "sha-256=:abc:"},
        {"opaque": {"order": "two", "_mpp_nonce": "a"}},
    ],
)
def test_rejects_changed_payment_terms(change: dict[str, object]) -> None:
    assert not BASE.is_same_payment(dataclasses.replace(BASE, **change))  # pyright: ignore[reportArgumentType]


def test_non_object_opaque_compares_without_raising() -> None:
    approved = dataclasses.replace(BASE, opaque=cast("Any", "raw"))
    assert approved.is_same_payment(dataclasses.replace(approved, id="ch_2"))
    assert not approved.is_same_payment(dataclasses.replace(BASE, opaque=cast("Any", "other")))
