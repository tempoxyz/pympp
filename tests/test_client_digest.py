"""A client refuses Challenges that bind another request body's digest (mppx Fetch.digest)."""

from __future__ import annotations

import base64
import hashlib
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from mpp import Challenge
from mpp._body_digest import compute
from mpp.client import PaymentTransport
from mpp.errors import PaymentError
from mpp.events import PAYMENT_FAILED
from mpp.methods import Method
from mpp.runtime import AttemptOutcome, ClientMethod, CredentialParams
from tests import make_credential

BODY = b'{"op":"read"}'
URL = "https://api.example.com/resource"
REFUSAL = "Refusing to pay a Challenge whose digest does not match the request body."


def offer(recipient: str, digest: str | None = None) -> Challenge:
    return Challenge(
        id=f"id-{recipient}",
        method="test",
        intent="test",
        request={"amount": "1", "recipient": recipient},
        digest=digest,
    )


def required(*challenges: Challenge) -> httpx.Response:
    headers = [("www-authenticate", c.to_www_authenticate("api.example.com")) for c in challenges]
    return httpx.Response(402, headers=headers)


class Server(httpx.AsyncBaseTransport):
    """Answers unpaid requests with a 402 offering ``challenges`` and paid ones from a script."""

    def __init__(self, *challenges: Challenge, paid: list[httpx.Response] | None = None) -> None:
        self.challenges = challenges
        self.paid = paid or []
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if "authorization" not in request.headers:
            return required(*self.challenges)
        return self.paid.pop(0) if self.paid else httpx.Response(200, content=b"OK")

    @property
    def authorizations(self) -> list[str]:
        return [r.headers["authorization"] for r in self.requests if "authorization" in r.headers]


class Payer:
    """A method whose credential names the recipient of the offer it pays."""

    def __init__(self) -> None:
        self.paid: list[str] = []
        self.outcomes: list[str] = []

        async def create(params: CredentialParams) -> str:
            recipient = params.challenge.request["recipient"]
            self.paid.append(recipient)
            if params.attempt is not None:

                async def settle(outcome: AttemptOutcome) -> bool:
                    self.outcomes.append(outcome.status)
                    return True

                params.attempt.settle = settle
            return make_credential(
                payload={"recipient": recipient},
                challenge_id=params.challenge.id,
                method="test",
                intent="test",
            ).to_authorization()

        self.method = ClientMethod(
            method=Method(name="test", intent="test", request_model=dict, payload_model=dict),
            create_credential=create,
        )


def setup(*challenges: Challenge, **kwargs: Any) -> tuple[PaymentTransport, Server, Payer]:
    server = Server(*challenges, **kwargs)
    payer = Payer()
    return PaymentTransport(methods=[payer.method], inner=server), server, payer


def colonless(body: bytes, *, padded: bool) -> str:
    encoded = base64.b64encode(hashlib.sha256(body).digest()).decode()
    return f"sha-256={encoded if padded else encoded.rstrip('=')}"


@pytest.mark.parametrize(
    "digest",
    [
        compute(BODY),
        colonless(BODY, padded=True),
        colonless(BODY, padded=False),
        None,
    ],
    ids=["byte-sequence", "colonless", "colonless-unpadded", "none"],
)
async def test_pays_a_challenge_binding_the_body(digest: str | None) -> None:
    transport, server, payer = setup(offer("a", digest))
    response = await transport.handle_async_request(httpx.Request("POST", URL, content=BODY))
    assert response.status_code == 200
    assert payer.paid == ["a"]
    assert len(server.authorizations) == 1


async def test_pays_a_challenge_binding_the_empty_body_of_a_request_without_one() -> None:
    transport, _, payer = setup(offer("a", compute("")))
    response = await transport.handle_async_request(httpx.Request("GET", URL))
    assert response.status_code == 200
    assert payer.paid == ["a"]


@pytest.mark.parametrize(
    "request_",
    [
        httpx.Request("POST", URL, content=BODY),
        httpx.Request("POST", URL, data={"op": "read"}),
        httpx.Request("POST", URL, files={"file": ("f", b"x" * 2_000_000)}),
    ],
    ids=["bytes", "form", "multipart"],
)
async def test_checks_the_digest_of_the_bytes_sent(request_: httpx.Request) -> None:
    sent = request_.read()
    transport, _, payer = setup(offer("a", compute(b'{"op":"delete"}')), offer("b", compute(sent)))
    response = await transport.handle_async_request(request_)
    assert response.status_code == 200
    assert payer.paid == ["b"]


@pytest.mark.parametrize(
    ("digest", "request_"),
    [
        (compute(b'{"op":"delete"}'), httpx.Request("POST", URL, content=BODY)),
        (compute(BODY), httpx.Request("GET", URL)),
    ],
    ids=["another-body", "body-on-request-without-one"],
)
async def test_refuses_a_challenge_binding_another_body(
    digest: str, request_: httpx.Request
) -> None:
    transport, server, payer = setup(offer("a", digest))
    failed: list[Any] = []
    transport.on(PAYMENT_FAILED, failed.append)
    with pytest.raises(PaymentError, match=REFUSAL) as raised:
        await transport.handle_async_request(request_)
    assert payer.paid == []
    assert len(server.requests) == 1
    assert len(failed) == 1 and failed[0]["error"] is raised.value


async def test_skips_an_offer_binding_another_body_and_pays_a_later_one() -> None:
    transport, _, payer = setup(offer("a", compute(b'{"op":"delete"}')), offer("b", compute(BODY)))
    response = await transport.handle_async_request(httpx.Request("POST", URL, content=BODY))
    assert response.status_code == 200
    assert payer.paid == ["b"]


async def test_a_402_after_a_paid_request_binding_another_body_is_final() -> None:
    other = required(offer("c", compute(b'{"op":"delete"}')))
    transport, server, payer = setup(offer("a"), paid=[other])
    response = await transport.handle_async_request(httpx.Request("POST", URL, content=BODY))
    assert response.status_code == 402
    assert payer.paid == ["a"]
    assert payer.outcomes == ["rejected"]
    assert len(server.authorizations) == 1


async def test_a_streaming_body_is_not_read_for_a_digest() -> None:
    async def stream() -> AsyncIterator[bytes]:
        yield BODY

    transport, _, payer = setup(offer("a", compute(BODY)))
    # A stream can't be sent again: its 402 is never paid, so it is not hashed.
    with pytest.raises(PaymentError, match="Streaming request bodies"):
        await transport.handle_async_request(httpx.Request("POST", URL, content=stream()))
    assert payer.paid == []
