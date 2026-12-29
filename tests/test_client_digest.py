"""A client refuses Challenges that bind another request body's digest (mppx Fetch.digest)."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import AsyncIterator, Sequence
from typing import Any

import httpx
import pytest

from mpp import Challenge
from mpp._body_digest import compute
from mpp.client import ANY_ORIGIN, PaymentTransport
from mpp.errors import PaymentError
from mpp.events import PAYMENT_FAILED
from mpp.methods import Method
from mpp.runtime import AttemptOutcome, ChallengeCandidate, ClientMethod, CredentialParams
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
    return (
        PaymentTransport(methods=[payer.method], inner=server, allowed_origins=ANY_ORIGIN),
        server,
        payer,
    )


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
        "",
    ],
    ids=["byte-sequence", "colonless", "colonless-unpadded", "none", "empty"],
)
async def test_pays_a_challenge_binding_the_body(digest: str | None) -> None:
    transport, server, payer = setup(offer("a", digest))
    response = await transport.handle_async_request(httpx.Request("POST", URL, content=BODY))
    assert response.status_code == 200
    assert payer.paid == ["a"]
    assert len(server.authorizations) == 1


@pytest.mark.parametrize("sent", [b'{"b": 1, "a": "\\u00e9"}', '{ "b":1,\n"a":"é" }'.encode()])
async def test_pays_a_challenge_binding_the_json_object_sent(sent: bytes) -> None:
    # A server given the parsed body digests its compact JSON, whatever spacing was sent.
    transport, _, payer = setup(
        offer("a", compute({"b": 2, "a": "é"})), offer("b", compute({"b": 1, "a": "é"}))
    )
    response = await transport.handle_async_request(httpx.Request("POST", URL, content=sent))
    assert response.status_code == 200
    assert payer.paid == ["b"]


@pytest.mark.parametrize("sent", [b"[1, 2]", b"not json", b"\xff", b"[" * 100_000])
async def test_refuses_another_digest_for_a_body_that_is_not_a_json_object(sent: bytes) -> None:
    transport, _, payer = setup(offer("a", compute(BODY)))
    with pytest.raises(PaymentError, match=REFUSAL):
        await transport.handle_async_request(httpx.Request("POST", URL, content=sent))
    assert payer.paid == []


async def test_pays_a_challenge_binding_the_json_object_with_sorted_keys() -> None:
    # Earlier pympp releases digest a parsed body with its keys sorted.
    transport, _, payer = setup(offer("a", colonless(b'{"a":2,"b":1}', padded=True)))
    request = httpx.Request("POST", URL, content=b'{"b": 1, "a": 2}')
    response = await transport.handle_async_request(request)
    assert response.status_code == 200
    assert payer.paid == ["a"]


async def test_parses_the_body_once_for_every_offer(monkeypatch: pytest.MonkeyPatch) -> None:
    parsed: list[Any] = []
    loads = json.loads

    def counting(value: Any, **kwargs: Any) -> Any:
        if value == BODY:
            parsed.append(value)
        return loads(value, **kwargs)

    monkeypatch.setattr("mpp.client.transport.json.loads", counting)
    others = [offer(str(i), compute(str(i))) for i in range(5)]
    transport, _, payer = setup(*others, offer("b", compute(BODY)))
    response = await transport.handle_async_request(httpx.Request("POST", URL, content=BODY))
    assert response.status_code == 200
    assert payer.paid == ["b"]
    assert len(parsed) == 1


async def test_order_hook_sees_only_offers_binding_the_body() -> None:
    # A hook that keeps one offer must not keep one the client then refuses.
    server = Server(offer("a", compute(b"other")), offer("b", compute(BODY)), offer("c"))
    payer = Payer()
    seen: list[list[str]] = []

    def order(candidates: Sequence[ChallengeCandidate]) -> Sequence[ChallengeCandidate]:
        seen.append([c.challenge.request["recipient"] for c in candidates])
        return candidates[:1]

    transport = PaymentTransport(
        methods=[payer.method], inner=server, order_challenges=order, allowed_origins=ANY_ORIGIN
    )
    response = await transport.handle_async_request(httpx.Request("POST", URL, content=BODY))
    assert response.status_code == 200
    assert seen == [["b", "c"]]
    assert payer.paid == ["b"]


async def test_order_hook_is_not_called_when_every_offer_binds_another_body() -> None:
    server = Server(offer("a", compute(b"other")))
    payer = Payer()

    def order(_: Sequence[ChallengeCandidate]) -> Sequence[ChallengeCandidate]:
        raise AssertionError("no offer to order")

    transport = PaymentTransport(
        methods=[payer.method], inner=server, order_challenges=order, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentError, match=REFUSAL):
        await transport.handle_async_request(httpx.Request("POST", URL, content=BODY))
    assert payer.paid == []


async def test_leaves_the_list_a_runtime_returns_unchanged() -> None:
    transport, _, payer = setup(offer("a", compute(b"other")), offer("b"))
    runtime = transport._runtime  # pyright: ignore[reportPrivateUsage]
    returned: list[list[ChallengeCandidate]] = []
    original = runtime.order_challenges

    async def order_challenges(*args: Any, **kwargs: Any) -> list[ChallengeCandidate]:
        returned.append(await original(*args, **kwargs))
        return returned[-1]

    runtime.order_challenges = order_challenges
    response = await transport.handle_async_request(httpx.Request("POST", URL, content=BODY))
    assert response.status_code == 200
    assert payer.paid == ["b"]
    assert len(returned[0]) == 2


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
