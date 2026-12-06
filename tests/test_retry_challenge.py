"""Retry challenges after a failed verification (mppx `rebuildChallengeOnFailure`)."""

from __future__ import annotations

import asyncio
import importlib
from dataclasses import replace
from typing import Any

import anyio
import pytest

from mpp import Challenge, Credential, Receipt, _body_digest
from mpp._parsing import _b64_decode
from mpp.errors import VerificationFailedError
from mpp.server import Mpp, RequestContext, RespondContext, VerifyContext
from tests import challenge, http_request, server_method

# `mpp.server.compose` is shadowed by the `compose` function `mpp.server` exports.
compose_module = importlib.import_module("mpp.server.compose")

REALM = "api.example.com"
SECRET = "test-secret"


def authorization(issued: Challenge) -> str:
    return Credential(challenge=issued.to_echo(), payload={"hash": "tx"}).to_authorization()


async def reject(_context: VerifyContext) -> Receipt:
    raise VerificationFailedError("rejected")


def paid_recipient(credential: Credential | None) -> str | None:
    if credential is None:
        return None
    request = _b64_decode(credential.challenge.request)
    return request.get("recipient") if isinstance(request, dict) else None


async def test_retry_challenge_after_a_failed_verify_runs_resolve_request_again() -> None:
    state = {"next": 1, "current": "addr-1"}
    spent: set[str] = set()

    def resolve_request(context: RequestContext) -> dict[str, Any]:
        paid = paid_recipient(context.credential)
        recipient = paid if paid is not None and paid not in spent else state["current"]
        return {**context.request, "recipient": recipient}

    async def verify(context: VerifyContext) -> Receipt:
        # The payment was refunded, and its single-use recipient is retired.
        spent.add(context.challenge.request["recipient"])
        state["next"] += 1
        state["current"] = f"addr-{state['next']}"
        raise VerificationFailedError("payment was refunded")

    method = server_method(
        verify=verify,
        resolve_request=resolve_request,
        rebuild_challenge_on_failure=True,
        stable_binding=lambda request: {
            key: request.get(key) for key in ("amount", "currency", "recipient")
        },
    )
    handler = Mpp(methods=method, realm=REALM, secret_key=SECRET).charge(amount="1", currency="usd")

    issued = challenge(await handler(http_request()))
    payments = [issued.request["recipient"]]
    for _ in range(2):
        issued = challenge(await handler(http_request(authorization(issued))))
        payments.append(issued.request["recipient"])

    # Each retry offers the recipient set after the last verify, never a retired one.
    assert payments == ["addr-1", "addr-2", "addr-3"]
    assert payments[-1] == state["current"]


async def test_retry_challenge_rebuild_passes_no_credential_and_keeps_the_body_digest() -> None:
    credentials: list[Credential | None] = []

    def resolve_request(context: RequestContext) -> dict[str, Any]:
        credentials.append(context.credential)
        return context.request

    method = server_method(
        request={"currency": "usd"},
        verify=reject,
        resolve_request=resolve_request,
        rebuild_challenge_on_failure=True,
    )
    body = b'{"prompt":"hello"}'
    handler = Mpp(methods=method, realm=REALM, secret_key=SECRET).charge(
        amount="1", body=lambda request: request.body
    )

    issued = challenge(await handler(http_request(method="POST", body=body)))
    credentials.clear()

    retry = challenge(await handler(http_request(authorization(issued), method="POST", body=body)))
    # The first call carries the credential; the rebuild runs as a fresh 402 would.
    assert len(credentials) == 2
    assert credentials[0] is not None
    assert credentials[1] is None
    assert retry.digest == _body_digest.compute(body)
    assert retry.id != issued.id


async def test_retry_challenge_reuses_the_original_without_the_option() -> None:
    calls = 0

    def resolve_request(context: RequestContext) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return context.request

    method = server_method(
        request={"currency": "usd"}, verify=reject, resolve_request=resolve_request
    )
    handler = Mpp(methods=method, realm=REALM, secret_key=SECRET).charge(amount="1")

    issued = challenge(await handler(http_request()))
    calls = 0

    retry = challenge(await handler(http_request(authorization(issued))))
    # Only the credential's own resolve_request call runs; the retry is not rebuilt.
    assert calls == 1
    assert retry.request == issued.request


@pytest.mark.parametrize("failure", ["raises", "hangs"])
async def test_retry_challenge_rebuild_falls_back_to_the_original(
    failure: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(compose_module, "_RETRY_CHALLENGE_TIMEOUT", 0.05)
    broken = False

    async def resolve_request(context: RequestContext) -> dict[str, Any]:
        if broken and context.credential is None:
            if failure == "raises":
                raise RuntimeError("quote service unavailable")
            await asyncio.Event().wait()
        return {**context.request, "quote": "q-1"}

    method = server_method(
        request={"currency": "usd"},
        verify=reject,
        resolve_request=resolve_request,
        rebuild_challenge_on_failure=True,
    )
    server = Mpp(methods=method, realm=REALM, secret_key=SECRET)
    failed: list[Any] = []
    server.on_payment_failed(failed.append)
    handler = server.charge(amount="1")

    issued = challenge(await handler(http_request()))
    broken = True

    retry = challenge(await handler(http_request(authorization(issued))))
    # The 402 goes out with the original challenge once the rebuild fails or its bound passes.
    assert retry.id == issued.id
    assert retry.request == issued.request
    assert len(failed) == 1


def test_rebuild_challenge_on_failure_defaults_off() -> None:
    method = server_method(verify=reject)
    assert method.rebuild_challenge_on_failure is False
    assert replace(method, rebuild_challenge_on_failure=True).rebuild_challenge_on_failure


def test_retry_challenge_rebuild_runs_under_trio() -> None:
    async def run() -> None:
        state = {"current": "addr-1"}

        def resolve_request(context: RequestContext) -> dict[str, Any]:
            paid = paid_recipient(context.credential)
            return {**context.request, "recipient": paid or state["current"]}

        async def verify(_context: VerifyContext) -> Receipt:
            state["current"] = "addr-2"
            raise VerificationFailedError("payment was refunded")

        method = server_method(
            verify=verify, resolve_request=resolve_request, rebuild_challenge_on_failure=True
        )
        handler = Mpp(methods=method, realm=REALM, secret_key=SECRET).charge(
            amount="1", currency="usd"
        )

        issued = challenge(await handler(http_request()))
        retry = challenge(await handler(http_request(authorization(issued))))
        # The bound is backend-neutral, so trio gets the rebuilt Challenge, not the fallback.
        assert issued.request["recipient"] == "addr-1"
        assert retry.request["recipient"] == "addr-2"

    anyio.run(run, backend="trio")


async def test_retry_challenge_is_not_rebuilt_after_settlement() -> None:
    credentials: list[Credential | None] = []

    def resolve_request(context: RequestContext) -> dict[str, Any]:
        credentials.append(context.credential)
        return context.request

    async def verify(_context: VerifyContext) -> Receipt:
        return Receipt.success("0xpaid")

    async def respond(_context: RespondContext) -> None:
        raise VerificationFailedError("respond failed")

    method = server_method(
        request={"currency": "usd"},
        verify=verify,
        respond=respond,
        resolve_request=resolve_request,
        rebuild_challenge_on_failure=True,
    )
    handler = Mpp(methods=method, realm=REALM, secret_key=SECRET).charge(amount="1")

    issued = challenge(await handler(http_request()))
    credentials.clear()

    retry = challenge(await handler(http_request(authorization(issued))))
    # The payment settled, so the client is asked to resend it, not to pay a new Challenge.
    assert retry.id == issued.id
    assert None not in credentials
