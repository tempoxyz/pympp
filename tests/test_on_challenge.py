"""The client's on_challenge hook over HTTP and MCP (mppx onChallenge)."""

from __future__ import annotations

import asyncio
import pickle
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import replace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from pydantic import BaseModel

from mpp import Challenge, Client, Credential
from mpp.client import ANY_ORIGIN, PaymentClient, PaymentTransport
from mpp.client.spend import AssetLimit
from mpp.errors import (
    PaymentDeclinedError,
    PaymentExpiredError,
    PaymentLimitExceededError,
    PaymentOutcomeUnknownError,
    code,
    find,
)
from mpp.events import CHALLENGE_RECEIVED, PAYMENT_FAILED
from mpp.extensions.mcp import META_CREDENTIAL, McpClient
from mpp.identity import PrepareContext, ProveContext, Prover
from mpp.methods import Method
from mpp.runtime import ClientMethod, CredentialParams, OnChallenge
from tests import make_credential

URL = "https://example.com/report"
BODY = b'{"title":"Payment Required"}'
EXPIRED = "2000-01-01T00:00:00Z"


class _Model(BaseModel):
    pass


def challenge(id: str = "ch", *, amount: str = "1000", expires: str | None = None) -> Challenge:
    return Challenge(
        id=id,
        method="tempo",
        intent="charge",
        request={"amount": amount, "currency": "USD", "recipient": "merchant"},
        realm="example.com",
        expires=expires or "2099-01-01T00:00:00Z",
    )


def payer(settled: bool | None = None) -> tuple[ClientMethod, AsyncMock]:
    """A method and the mock called with each Challenge it creates a credential for. With
    ``settled`` it keeps state for its credential, and says whether an outcome settled it."""
    created = AsyncMock()

    async def create(params: CredentialParams) -> str:
        await created(params.challenge)
        if settled is not None:
            assert params.attempt is not None
            params.attempt.settle = AsyncMock(return_value=settled)
        credential = Credential(
            challenge=params.challenge.to_echo(), payload={"type": "transaction", "signature": "0x"}
        )
        return credential.to_authorization()

    method = Method(name="tempo", intent="charge", request_model=_Model, payload_model=_Model)
    return ClientMethod(method=method, create_credential=create), created


def ids(created: AsyncMock) -> list[str]:
    return [call.args[0].id for call in created.await_args_list]


def offer(*challenges: Challenge, stream: httpx.AsyncByteStream | None = None) -> httpx.Response:
    headers = [("www-authenticate", c.to_www_authenticate("example.com")) for c in challenges]
    if stream is not None:
        return httpx.Response(402, headers=headers, stream=stream)
    return httpx.Response(402, headers=headers, content=BODY)


class Server(httpx.AsyncBaseTransport):
    """Answers each request with the next response."""

    def __init__(self, *responses: httpx.Response) -> None:
        self.responses = list(responses)
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.responses[len(self.requests) - 1]


class Stream(httpx.AsyncByteStream):
    """A body that records when it is closed."""

    def __init__(self, *chunks: bytes) -> None:
        self.chunks = chunks
        self.closed = False

    async def __aiter__(self):
        for chunk in self.chunks:
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


class Unread(Stream):
    """A body no one may read."""

    async def __aiter__(self):
        raise AssertionError("the body was read")
        yield b""


class Stalled(Stream):
    """A body whose end never arrives."""

    async def __aiter__(self):
        yield b"early"
        await asyncio.sleep(60)


def transport(
    method: ClientMethod,
    server: httpx.AsyncBaseTransport,
    on_challenge: OnChallenge,
    **options: Any,
) -> PaymentTransport:
    return PaymentTransport(
        [method], server, allowed_origins=ANY_ORIGIN, on_challenge=on_challenge, **options
    )


def answers(decision: Any) -> list[Callable[[Challenge], Any]]:
    async def later(challenge: Challenge) -> Any:
        await asyncio.sleep(0)
        return decision

    return [lambda challenge: decision, later]


@pytest.mark.parametrize("on_challenge", answers(False), ids=["sync", "async"])
async def test_http_decline_returns_the_unpaid_402(on_challenge: OnChallenge) -> None:
    method, created = payer()
    server = Server(offer(challenge("first"), challenge("second")))
    payments = transport(method, server, on_challenge)
    events: list[str] = []
    payments.on("*", lambda event: events.append(event.name))
    async with httpx.AsyncClient(transport=payments) as client:
        response = await client.get(URL)

    assert response.status_code == 402
    assert response.content == BODY
    assert response.headers["www-authenticate"]
    # No credential, no other offer, no paid retry.
    created.assert_not_awaited()
    assert len(server.requests) == 1
    assert "authorization" not in server.requests[0].headers
    assert events == []


@pytest.mark.parametrize("on_challenge", [*answers(True), *answers(None)])
async def test_http_allow_pays_the_selected_challenge(on_challenge: OnChallenge) -> None:
    method, created = payer()
    server = Server(offer(challenge("first"), challenge("second")), httpx.Response(200))
    seen: list[str] = []

    def record(challenge: Challenge) -> Any:
        seen.append(challenge.id)
        return on_challenge(challenge)

    async with httpx.AsyncClient(transport=transport(method, server, record)) as client:
        response = await client.get(URL)

    assert response.status_code == 200
    assert seen == ids(created) == ["first"]


@pytest.mark.parametrize("error", [RuntimeError("lookup failed"), PaymentExpiredError("hook")])
async def test_http_hook_failure_propagates_unpaid(error: Exception) -> None:
    method, created = payer()
    server = Server(offer(challenge("first"), challenge("second")))

    async def fail(challenge: Challenge) -> bool:
        raise error

    payments = transport(method, server, fail)
    failures: list[Any] = []
    payments.on(PAYMENT_FAILED, lambda payload: failures.append(payload["error"]))
    async with httpx.AsyncClient(transport=payments) as client:
        with pytest.raises(type(error)) as raised:
            await client.get(URL)

    assert raised.value is error
    assert failures == [error]
    created.assert_not_awaited()
    assert len(server.requests) == 1


@pytest.mark.parametrize("decision", [0, "", "Payment abc"])
async def test_a_decision_that_is_not_a_bool_pays_nothing(decision: Any) -> None:
    method, created = payer()
    payments = transport(method, Server(offer(challenge())), lambda challenge: decision)
    async with httpx.AsyncClient(transport=payments) as client:
        with pytest.raises(TypeError, match="on_challenge must return a bool or None"):
            await client.get(URL)
    created.assert_not_awaited()


async def test_http_decline_cuts_and_flags_a_large_body() -> None:
    method, _ = payer()
    stream = Stream(b"a" * 70_000, b"b" * 30_000)

    def on_challenge(challenge: Challenge) -> bool:
        # The connection is free while the hook decides.
        assert stream.closed
        return False

    payments = transport(method, Server(offer(challenge(), stream=stream)), on_challenge)
    async with httpx.AsyncClient(transport=payments) as client:
        response = await client.get(URL)
    assert response.status_code == 402
    assert response.content == b"a" * 65_536
    assert response.extensions["mpp.body_truncated"] is True


async def test_http_decline_keeps_a_body_already_in_memory_whole() -> None:
    method, _ = payer()
    body = b"a" * 100_000
    response = httpx.Response(402, headers=offer(challenge()).headers, content=body)
    payments = transport(method, Server(response), lambda challenge: False)
    async with httpx.AsyncClient(transport=payments) as client:
        declined = await client.get(URL)
    assert (declined.status_code, declined.content) == (402, body)
    assert "mpp.body_truncated" not in declined.extensions


@pytest.mark.parametrize("problem", [None, "payment-expired"])
async def test_http_closes_a_402_unread_when_its_credential_goes_again(problem: str | None) -> None:
    method, created = payer()
    stream = Unread()
    again = offer(challenge(), stream=stream)
    if problem is not None:
        body = b'{"type":"https://paymentauth.org/problems/' + problem.encode() + b'"}'
        stream = Stream(body)
        again = offer(challenge(), stream=stream)
        again.headers["content-type"] = "application/problem+json"
    server = Server(offer(challenge()), again, httpx.Response(200))
    asked = AsyncMock(return_value=True)
    async with httpx.AsyncClient(transport=transport(method, server, asked)) as client:
        assert (await client.get(URL)).status_code == 200
    assert asked.await_count == created.await_count == 1
    assert stream.closed


async def test_http_decline_cuts_and_flags_a_slow_body(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("mpp.client.transport._ERROR_BODY_TIMEOUT", 0.01)
    method, created = payer()
    payments = transport(method, Server(offer(challenge(), stream=Stalled())), lambda c: False)
    async with httpx.AsyncClient(transport=payments) as client:
        response = await asyncio.wait_for(client.get(URL), 5)
    assert (response.status_code, response.content) == (402, b"early")
    assert response.extensions["mpp.body_truncated"] is True
    created.assert_not_awaited()


@pytest.mark.parametrize(("size", "cut"), [(65_536, False), (65_537, True)])
async def test_http_decline_after_a_fee_quote_keeps_the_same_bound(size: int, cut: bool) -> None:
    # max_payment quotes the method's fee before the hook runs, which reads the body too.
    method, created = payer()
    method = replace(method, spending_fee=AsyncMock(return_value=0))
    server = Server(offer(challenge(), stream=Stream(b"a" * size)))
    limit = AssetLimit(network="tempo", asset="USD", amount=1000)
    async with httpx.AsyncClient(
        transport=transport(method, server, lambda c: False, max_payment=[limit])
    ) as client:
        response = await client.get(URL)
    assert (response.status_code, response.content) == (402, b"a" * 65_536)
    assert response.extensions.get("mpp.body_truncated", False) is cut
    created.assert_not_awaited()


@pytest.mark.parametrize("size", [100, 100_000])
@pytest.mark.parametrize("allow", [False, True])
async def test_http_callbacks_can_send_requests_through_a_single_connection_pool(
    size: int, allow: bool
) -> None:
    header = challenge().to_www_authenticate("example.com")
    paths: list[str] = []

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with suppress(asyncio.IncompleteReadError, ConnectionError):
            while head := await reader.readuntil(b"\r\n\r\n"):
                paths.append(head.split()[1].decode())
                status, extra, body = "200 OK", "", b"ok"
                if paths[-1] == "/report" and b"authorization: payment" not in head.lower():
                    status, body = "402 Payment Required", b"x" * size
                    extra = f"WWW-Authenticate: {header}\r\n"
                writer.write(
                    f"HTTP/1.1 {status}\r\n{extra}Content-Length: {len(body)}\r\n\r\n".encode()
                    + body
                )
                await writer.drain()
        writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    origin = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"

    async def prove(request: httpx.Request, context: ProveContext) -> httpx.Request:
        return request

    async def prepare(response: httpx.Response, context: PrepareContext) -> None:
        await client.get(f"{origin}/nonce")

    async def on_challenge(challenge: Challenge) -> bool:
        await client.get(f"{origin}/purchases")
        return allow

    method, created = payer()
    payments = transport(
        method,
        httpx.AsyncHTTPTransport(limits=httpx.Limits(max_connections=1)),
        on_challenge,
        identity=[Prover(scope="*", prove=prove, prepare=prepare)],
    )
    async with server, httpx.AsyncClient(transport=payments, timeout=5) as client:
        response = await client.get(f"{origin}/report")
    assert response.status_code == (200 if allow else 402)
    assert response.content == (b"ok" if allow else b"x" * min(size, 65_536))
    assert paths == ["/report", "/nonce", "/purchases", *(["/report"] if allow else [])]
    assert created.await_count == allow


async def test_http_does_not_ask_about_an_expired_challenge() -> None:
    method, created = payer()
    asked = AsyncMock(return_value=False)
    payments = transport(method, Server(offer(challenge(expires=EXPIRED))), asked)
    async with httpx.AsyncClient(transport=payments) as client:
        with pytest.raises(PaymentExpiredError):
            await client.get(URL)
    asked.assert_not_awaited()
    created.assert_not_awaited()


async def test_http_asks_before_a_listener_can_supply_a_credential() -> None:
    method, created = payer()
    server = Server(offer(challenge()))
    payments = transport(method, server, lambda challenge: False)
    listener = AsyncMock(return_value=make_credential({"type": "transaction"}))
    payments.on(CHALLENGE_RECEIVED, listener)
    async with httpx.AsyncClient(transport=payments) as client:
        assert (await client.get(URL)).status_code == 402
    listener.assert_not_awaited()
    created.assert_not_awaited()
    assert len(server.requests) == 1


async def test_http_runs_between_max_payment_and_authorize() -> None:
    order: list[str] = []

    def on_challenge(challenge: Challenge) -> None:
        order.append("on_challenge")

    options: dict[str, Any] = {
        "max_payment": [AssetLimit(network="tempo", asset="USD", amount=1000)],
        "authorize": lambda plan, context: order.append("authorize"),
    }
    method, created = payer()
    server = Server(offer(challenge()), httpx.Response(200))
    async with httpx.AsyncClient(
        transport=transport(method, server, on_challenge, **options)
    ) as client:
        assert (await client.get(URL)).status_code == 200
    assert order == ["on_challenge", "authorize"]

    order.clear()
    server = Server(offer(challenge(amount="1001")))
    async with httpx.AsyncClient(
        transport=transport(method, server, on_challenge, **options)
    ) as client:
        with pytest.raises(PaymentLimitExceededError):
            await client.get(URL)
    assert order == []
    assert len(ids(created)) == 1


async def test_http_asks_again_for_the_charge_after_a_proof() -> None:
    method, created = payer()
    server = Server(offer(challenge("proof", amount="0")), offer(challenge("charge")))
    async with httpx.AsyncClient(
        transport=transport(method, server, lambda challenge: challenge.id != "charge")
    ) as client:
        response = await client.get(URL)
    assert (response.status_code, response.content) == (402, BODY)
    assert ids(created) == ["proof"]
    assert len(server.requests) == 2


async def test_http_returns_a_later_expired_challenge_without_asking() -> None:
    method, created = payer()
    server = Server(
        offer(challenge("proof", amount="0")), offer(challenge("late", expires=EXPIRED))
    )
    asked = AsyncMock(return_value=True)
    async with httpx.AsyncClient(transport=transport(method, server, asked)) as client:
        response = await client.get(URL)
    assert (response.status_code, response.content) == (402, BODY)
    assert ids(asked) == ids(created) == ["proof"]


@pytest.mark.parametrize(("settled", "asks"), [(False, 1), (True, 2)])
async def test_http_asks_once_per_credential(settled: bool, asks: int) -> None:
    # A credential its method still holds goes again as it is; a settled one is created anew.
    method, created = payer(settled)
    server = Server(offer(challenge()), offer(challenge()), httpx.Response(200))
    asked = AsyncMock(return_value=True)
    async with httpx.AsyncClient(transport=transport(method, server, asked)) as client:
        assert (await client.get(URL)).status_code == 200
    assert asked.await_count == created.await_count == asks
    assert len(server.requests) == 3


@pytest.mark.parametrize("kind", ["Client", "PaymentClient"])
async def test_http_clients_take_the_hook(kind: str) -> None:
    method, created = payer()
    server = Server(offer(challenge()))
    options: dict[str, Any] = {
        "allowed_origins": ANY_ORIGIN,
        "on_challenge": lambda challenge: False,
    }
    if kind == "Client":
        async with Client(method, transport=server, **options) as client:
            response = await client.get(URL)
    else:
        async with PaymentClient([method], **options) as payment:
            payment.payment_transport._inner = server
            response = await payment.fetch(URL)
    assert (response.status_code, response.content) == (402, BODY)
    created.assert_not_awaited()


def test_declined_error_has_a_stable_code_and_pickles() -> None:
    error = PaymentDeclinedError("ch")
    assert (code(error), str(error)) == ("payment_declined", "Payment declined.")
    copied = pickle.loads(pickle.dumps(error))
    assert (type(copied), str(copied), copied.challenge) == (type(error), str(error), "ch")


# ---------------------------------------------------------------------------
# MCP
# ---------------------------------------------------------------------------


def required(*challenges: Challenge) -> Exception:
    exceptions = pytest.importorskip("mcp.shared.exceptions")
    types = pytest.importorskip("mcp.types")
    offered = [
        {
            "id": c.id,
            "realm": c.realm,
            "method": c.method,
            "intent": c.intent,
            "request": c.request,
            "expires": c.expires,
        }
        for c in challenges
    ]
    return exceptions.McpError(
        types.ErrorData(code=-32042, message="Payment Required", data={"challenges": offered})
    )


def mcp(
    method: ClientMethod, answers: Sequence[Any], on_challenge: OnChallenge
) -> tuple[McpClient, AsyncMock]:
    session = AsyncMock()
    session.call_tool = AsyncMock(side_effect=answers)
    client = McpClient(
        session, [method], trusted_tempo_realms=["example.com"], on_challenge=on_challenge
    )
    return client, session.call_tool


def tool_result() -> Any:
    types = pytest.importorskip("mcp.types")
    return types.CallToolResult(content=[])


@pytest.mark.parametrize("on_challenge", answers(False), ids=["sync", "async"])
async def test_mcp_decline_raises_payment_declined(on_challenge: OnChallenge) -> None:
    method, created = payer()
    error = required(challenge("first"), challenge("second"))
    client, call_tool = mcp(method, [error], on_challenge)
    with pytest.raises(PaymentDeclinedError) as raised:
        await client.call_tool("report", {})

    assert raised.value.challenge.id == "first"
    assert raised.value.__cause__ is error
    created.assert_not_awaited()
    call_tool.assert_awaited_once()


@pytest.mark.parametrize("on_challenge", [*answers(True), *answers(None)])
async def test_mcp_allow_pays_the_selected_challenge(on_challenge: OnChallenge) -> None:
    method, created = payer()
    client, call_tool = mcp(
        method, [required(challenge("first"), challenge("second")), tool_result()], on_challenge
    )
    await client.call_tool("report", {})
    assert ids(created) == ["first"]
    assert META_CREDENTIAL in call_tool.await_args_list[1].kwargs["meta"]


async def test_mcp_hook_failure_propagates_unpaid() -> None:
    method, created = payer()
    failure = RuntimeError("lookup failed")

    async def fail(challenge: Challenge) -> bool:
        raise failure

    client, call_tool = mcp(method, [required(challenge("first"), challenge("second"))], fail)
    with pytest.raises(RuntimeError) as raised:
        await client.call_tool("report", {})
    assert raised.value is failure
    created.assert_not_awaited()
    call_tool.assert_awaited_once()


async def test_mcp_does_not_ask_about_an_expired_challenge() -> None:
    method, created = payer()
    asked = AsyncMock(return_value=False)
    client, _ = mcp(method, [required(challenge(expires=EXPIRED))], asked)
    with pytest.raises(PaymentExpiredError):
        await client.call_tool("report", {})
    asked.assert_not_awaited()
    created.assert_not_awaited()


async def test_mcp_decline_of_the_charge_after_a_proof() -> None:
    method, created = payer()
    client, call_tool = mcp(
        method,
        [required(challenge("proof", amount="0")), required(challenge("charge"))],
        lambda challenge: challenge.id != "charge",
    )
    with pytest.raises(PaymentDeclinedError) as raised:
        await client.call_tool("report", {})
    assert raised.value.challenge.id == "charge"
    assert ids(created) == ["proof"]
    assert call_tool.await_count == 2


async def test_mcp_decline_after_a_refused_payment_reports_the_credential_sent() -> None:
    # The first charge's credential reached the server, so the caller still reconciles it.
    method, created = payer()
    refusal = required(challenge("second"))
    client, _ = mcp(
        method, [required(challenge("first")), refusal], lambda challenge: challenge.id == "first"
    )
    with pytest.raises(PaymentOutcomeUnknownError) as raised:
        await client.call_tool("report", {})
    assert raised.value.challenge.id == "first"
    assert raised.value.cause is refusal
    declined = find(raised.value, PaymentDeclinedError)
    assert declined is not None and declined.challenge.id == "second"
    assert ids(created) == ["first"]


async def test_mcp_decline_after_a_charge_and_a_proof_reports_the_charge() -> None:
    method, created = payer()
    refusal = required(challenge("proof", amount="0"))
    client, _ = mcp(
        method,
        [required(challenge("first")), refusal, required(challenge("second"))],
        lambda challenge: challenge.id != "second",
    )
    with pytest.raises(PaymentOutcomeUnknownError) as raised:
        await client.call_tool("report", {})
    assert raised.value.challenge.id == "first"
    assert raised.value.cause is refusal
    assert find(raised.value, PaymentDeclinedError) is not None
    assert ids(created) == ["first", "proof"]


@pytest.mark.parametrize("sent", [False, True])
async def test_mcp_hook_payment_error_never_replaces_the_credential_sent(sent: bool) -> None:
    # The hook pays for something else, whose outcome is unknown.
    method, _ = payer()
    nested = PaymentOutcomeUnknownError(challenge("nested"), TimeoutError())

    def on_challenge(challenge: Challenge) -> bool:
        if challenge.id == "first" and sent:
            return True
        raise nested

    client, _ = mcp(
        method, [required(challenge("first")), required(challenge("second"))], on_challenge
    )
    with pytest.raises(PaymentOutcomeUnknownError) as raised:
        await client.call_tool("report", {})
    if sent:
        assert raised.value.challenge.id == "first"
        assert raised.value.__cause__ is nested
    else:
        assert raised.value is nested


async def test_mcp_does_not_ask_when_the_credential_is_sent_again() -> None:
    method, created = payer(settled=False)
    asked = AsyncMock(return_value=True)
    client, call_tool = mcp(
        method, [required(challenge()), required(challenge()), tool_result()], asked
    )
    await client.call_tool("report", {})
    assert asked.await_count == created.await_count == 1
    assert call_tool.await_count == 3


@pytest.mark.parametrize(("limit", "asks"), [(0, []), (1, ["first"])])
async def test_mcp_checks_max_payments_before_asking(limit: int, asks: list[str]) -> None:
    method, created = payer()
    asked = AsyncMock(return_value=True)
    client, _ = mcp(method, [required(challenge("first")), required(challenge("second"))], asked)
    with pytest.raises(PaymentLimitExceededError) as raised:
        await client.call_tool("report", {}, max_payments=limit)
    assert raised.value.limit == "max_payments"
    assert ids(asked) == ids(created) == asks


async def test_mcp_does_not_ask_when_an_earlier_credential_goes_again() -> None:
    method, created = payer()
    asked = AsyncMock(return_value=True)
    first, second = required(challenge("first")), required(challenge("second"))
    client, call_tool = mcp(
        method, [first, second, required(challenge("first")), tool_result()], asked
    )
    await client.call_tool("report", {}, max_payments=2)
    assert ids(asked) == ids(created) == ["first", "second"]
    assert call_tool.await_count == 4
