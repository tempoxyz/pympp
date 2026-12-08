"""Tempo charge accepts push and proof credentials only for a challenge with a nonce (mppx)."""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from mpp import Challenge
from mpp._canonical import canonical_b64url
from mpp.errors import InvalidChallengeError
from mpp.methods.tempo import ChargeIntent
from mpp.server.verify import verify_or_challenge
from tests import make_credential

ASSET = "0x20c0000000000000000000000000000000000000"
RECIPIENT = "0x4567890123456789012345678901234567890123"
HASH = "0x" + "ab" * 32
REQUEST: dict[str, Any] = {"amount": "1000", "currency": ASSET, "recipient": RECIPIENT}

PUSH_AND_PROOF = [
    ({"type": "hash", "hash": HASH}, REQUEST),
    ({"type": "zone", "hash": HASH, "senderTag": "0x" + "cd" * 32, "zoneId": 6}, REQUEST),
    ({"type": "proof", "signature": "0x" + "11" * 65}, {**REQUEST, "amount": "0"}),
]


def _expires() -> str:
    return (datetime.now(UTC) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")


@pytest.mark.parametrize(("payload", "request_"), PUSH_AND_PROOF, ids=["hash", "zone", "proof"])
async def test_push_and_proof_credentials_need_a_challenge_nonce(
    payload: dict[str, Any], request_: dict[str, Any]
) -> None:
    intent = ChargeIntent(rpc_url="https://rpc.test")
    credential = make_credential(payload, challenge_id="c1", expires=_expires(), nonce=None)

    with pytest.raises(
        InvalidChallengeError, match=f"{payload['type']} credentials need a challenge with a nonce"
    ):
        await intent.verify(credential, request_)


@pytest.mark.parametrize("opaque", [{"order": "1"}, {"_mpp_nonce": 1}, "not-base64url!"])
async def test_opaque_without_a_string_nonce_is_no_nonce(opaque: Any) -> None:
    intent = ChargeIntent(rpc_url="https://rpc.test")
    credential = make_credential({"type": "hash", "hash": HASH}, expires=_expires(), nonce=None)
    encoded = opaque if isinstance(opaque, str) else canonical_b64url(opaque)
    credential = replace(credential, challenge=replace(credential.challenge, opaque=encoded))

    with pytest.raises(InvalidChallengeError, match="need a challenge with a nonce"):
        await intent.verify(credential, REQUEST)


def test_legacy_nonce_key_counts_as_a_nonce() -> None:
    intent = ChargeIntent(rpc_url="https://rpc.test")
    credential = make_credential({"type": "hash", "hash": HASH}, expires=_expires(), nonce=None)
    opaque = canonical_b64url({"_mppx_nonce": "abc"})
    credential = replace(credential, challenge=replace(credential.challenge, opaque=opaque))

    _, payload = intent._prepare_credential(credential, REQUEST)
    assert payload.type == "hash"


def test_pull_credentials_do_not_need_a_challenge_nonce() -> None:
    intent = ChargeIntent(rpc_url="https://rpc.test")
    credential = make_credential(
        {"type": "transaction", "signature": "0x76abcdef"}, expires=_expires(), nonce=None
    )

    _, payload = intent._prepare_credential(credential, REQUEST)
    assert payload.type == "transaction"


class _Paid:
    name = "charge"

    async def verify(self, credential: Any, request: Any) -> Any:  # pragma: no cover
        raise AssertionError("not called")


async def test_issued_nonce_is_16_random_bytes_base64url() -> None:
    challenge = await verify_or_challenge(
        authorization=None,
        intent=_Paid(),
        request={"amount": "100"},
        realm="example.com",
        secret_key="secret",
    )
    assert isinstance(challenge, Challenge)
    assert challenge.opaque is not None
    assert re.fullmatch(r"[A-Za-z0-9_-]{22}", challenge.opaque["_mpp_nonce"])
