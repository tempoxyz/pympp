"""Retry challenges after a failed verification: the retry is the original challenge, as in mppx."""

from __future__ import annotations

from typing import Any

from mpp import Challenge, Credential, Receipt
from mpp.errors import VerificationFailedError
from mpp.server import Mpp, RequestContext, VerifyContext
from tests import challenge, http_request, server_method

REALM = "api.example.com"
SECRET = "test-secret"


def authorization(issued: Challenge) -> str:
    return Credential(challenge=issued.to_echo(), payload={"hash": "tx"}).to_authorization()


async def reject(_context: VerifyContext) -> Receipt:
    raise VerificationFailedError("rejected")


async def test_retry_challenge_is_the_original() -> None:
    calls = 0

    def resolve_request(context: RequestContext) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return context.request

    method = server_method(
        request={"currency": "usd"}, broadcast=reject, resolve_request=resolve_request
    )
    handler = Mpp(methods=method, realm=REALM, secret_key=SECRET).charge(amount="1")

    issued = challenge(await handler(http_request()))
    calls = 0

    retry = challenge(await handler(http_request(authorization(issued))))
    # Only the credential's own resolve_request call runs; the retry is not rebuilt.
    assert calls == 1
    assert retry.request == issued.request
