"""A PaymentTransport never pays below another PaymentTransport."""

import asyncio
import contextvars
from collections.abc import AsyncIterator, Callable

import httpx
import pytest

from mpp import Challenge, PaymentError
from mpp.client import ANY_ORIGIN, PaymentTransport
from tests.test_client import MockMethod


def _challenge() -> Challenge:
    return Challenge(
        id="nested",
        realm="example.com",
        method="tempo",
        intent="charge",
        request={"amount": "1", "currency": "USD"},
    )


class _Server(httpx.AsyncBaseTransport):
    """Answers a request without a Credential with a 402, and a paid one with a 200."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if "authorization" in request.headers:
            return httpx.Response(200)
        return httpx.Response(
            402, headers={"WWW-Authenticate": _challenge().to_www_authenticate("example.com")}
        )


class _Wrapper(httpx.AsyncBaseTransport):
    """Hands each request, or one it builds from it, to another transport."""

    def __init__(
        self,
        forward: Callable[[httpx.Request], httpx.Request],
        inner: httpx.AsyncBaseTransport,
    ) -> None:
        self.forward = forward
        self.inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self.inner.handle_async_request(self.forward(request))


def _forward(request: httpx.Request) -> httpx.Request:
    return request


def _rewrite_path(request: httpx.Request) -> httpx.Request:
    url = request.url.copy_with(path="/v1" + request.url.path)
    return httpx.Request(request.method, url, headers=request.headers)


def _rewrite_origin(request: httpx.Request) -> httpx.Request:
    url = request.url.copy_with(host="upstream.test")
    return httpx.Request(request.method, url, headers=request.headers)


def _new_request(request: httpx.Request) -> httpx.Request:
    return httpx.Request("POST", "https://upstream.test/data", headers={"Accept-Payment": "tempo"})


def test_refuses_payment_transport_as_inner() -> None:
    inner = PaymentTransport(methods=[MockMethod().client], allowed_origins=ANY_ORIGIN)
    with pytest.raises(ValueError, match="cannot send through another PaymentTransport"):
        PaymentTransport(methods=[MockMethod().client], inner=inner)


@pytest.mark.parametrize("forward", [_forward, _rewrite_path, _rewrite_origin, _new_request])
async def test_refuses_payment_below_inner_transport(
    forward: Callable[[httpx.Request], httpx.Request],
) -> None:
    server = _Server()
    inner_method, outer_method = MockMethod(), MockMethod()
    inner = PaymentTransport(
        methods=[inner_method.client], inner=server, allowed_origins=ANY_ORIGIN
    )
    outer = PaymentTransport(
        methods=[outer_method.client], inner=_Wrapper(forward, inner), allowed_origins=ANY_ORIGIN
    )
    async with httpx.AsyncClient(transport=outer) as client:
        with pytest.raises(PaymentError, match="cannot send through another PaymentTransport"):
            await client.get("https://example.com/paid")
    inner_method.create_credential.assert_not_awaited()
    outer_method.create_credential.assert_not_awaited()
    assert server.requests == []


async def test_hook_request_is_paid() -> None:
    server = _Server()
    hook_method = MockMethod()
    hook_client = httpx.AsyncClient(
        transport=PaymentTransport(
            methods=[hook_method.client], inner=server, allowed_origins=ANY_ORIGIN
        )
    )

    async def on_challenge(challenge: Challenge) -> None:
        response = await hook_client.get("https://example.com/hook")
        assert response.status_code == 200

    outer = PaymentTransport(
        methods=[MockMethod().client],
        inner=server,
        allowed_origins=ANY_ORIGIN,
        on_challenge=on_challenge,
    )
    async with hook_client, httpx.AsyncClient(transport=outer) as client:
        response = await client.get("https://example.com/paid")
    assert response.status_code == 200
    hook_method.create_credential.assert_awaited_once()


async def test_separate_request_in_new_context_is_paid() -> None:
    server = _Server()
    upstream_method = MockMethod()
    upstream = httpx.AsyncClient(
        transport=PaymentTransport(
            methods=[upstream_method.client], inner=server, allowed_origins=ANY_ORIGIN
        )
    )

    class Handler(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            task = asyncio.create_task(
                upstream.get("https://example.com/data"), context=contextvars.Context()
            )
            assert (await task).status_code == 200
            return await server.handle_async_request(request)

    outer = PaymentTransport(
        methods=[MockMethod().client], inner=Handler(), allowed_origins=ANY_ORIGIN
    )
    async with upstream, httpx.AsyncClient(transport=outer) as client:
        response = await client.get("https://example.com/paid")
    assert response.status_code == 200
    upstream_method.create_credential.assert_awaited()


async def test_never_paid_request_passes_below_inner_transport() -> None:
    server = _Server()
    inner_method = MockMethod()
    inner = PaymentTransport(
        methods=[inner_method.client], inner=server, allowed_origins=ANY_ORIGIN
    )

    class Handler(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            keys = httpx.Request(
                "GET",
                "https://example.com/keys",
                extensions={"mpp.payment_attempted": True},
            )
            assert (await inner.handle_async_request(keys)).status_code == 402
            return httpx.Response(200)

    outer = PaymentTransport(
        methods=[MockMethod().client], inner=Handler(), allowed_origins=ANY_ORIGIN
    )
    async with httpx.AsyncClient(transport=outer) as client:
        response = await client.get("https://example.com/paid")
    assert response.status_code == 200
    inner_method.create_credential.assert_not_awaited()
    assert [str(request.url) for request in server.requests] == ["https://example.com/keys"]


async def test_task_started_below_inner_transport_pays_after_request() -> None:
    server = _Server()
    worker_method = MockMethod()
    worker = httpx.AsyncClient(
        transport=PaymentTransport(
            methods=[worker_method.client], inner=server, allowed_origins=ANY_ORIGIN
        )
    )
    started = asyncio.Event()
    finished = asyncio.Event()
    responses: list[httpx.Response] = []

    async def work() -> None:
        await started.wait()
        responses.append(await worker.get("https://example.com/data"))

    tasks: list[asyncio.Task[None]] = []

    class Handler(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            tasks.append(asyncio.create_task(work()))
            finished.set()
            return httpx.Response(200)

    outer = PaymentTransport(
        methods=[MockMethod().client], inner=Handler(), allowed_origins=ANY_ORIGIN
    )
    async with worker, httpx.AsyncClient(transport=outer) as client:
        assert (await client.get("https://example.com/paid")).status_code == 200
        await finished.wait()
        started.set()
        await asyncio.gather(*tasks)
    assert responses[0].status_code == 200
    worker_method.create_credential.assert_awaited_once()


async def test_streamed_body_producer_pays_its_own_request() -> None:
    server = _Server()
    producer_method = MockMethod()
    producer = httpx.AsyncClient(
        transport=PaymentTransport(
            methods=[producer_method.client], inner=server, allowed_origins=ANY_ORIGIN
        )
    )

    async def body() -> AsyncIterator[bytes]:
        response = await producer.get("https://example.com/data")
        assert response.status_code == 200
        yield b"chunk"

    class Reader(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            assert await request.aread() == b"chunk"
            return httpx.Response(200)

    outer = PaymentTransport(
        methods=[MockMethod().client], inner=Reader(), allowed_origins=ANY_ORIGIN
    )
    async with producer, httpx.AsyncClient(transport=outer) as client:
        response = await client.post("https://example.com/upload", content=body())
    assert response.status_code == 200
    producer_method.create_credential.assert_awaited_once()


async def test_streamed_body_keeps_an_outer_mark() -> None:
    server = _Server()
    producer_method = MockMethod()
    producer = httpx.AsyncClient(
        transport=PaymentTransport(
            methods=[producer_method.client], inner=server, allowed_origins=ANY_ORIGIN
        )
    )
    errors: list[Exception] = []

    async def body() -> AsyncIterator[bytes]:
        try:
            await producer.get("https://example.com/data")
        except PaymentError as error:
            errors.append(error)
        yield b"chunk"

    class Reader(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            assert await request.aread() == b"chunk"
            return httpx.Response(200)

    middle = PaymentTransport(
        methods=[MockMethod().client], inner=Reader(), allowed_origins=ANY_ORIGIN
    )

    class Handler(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            upload = httpx.Request(
                "POST",
                "https://example.com/upload",
                content=body(),
                extensions={"mpp.payment_attempted": True},
            )
            return await middle.handle_async_request(upload)

    outer = PaymentTransport(
        methods=[MockMethod().client], inner=Handler(), allowed_origins=ANY_ORIGIN
    )
    async with producer, httpx.AsyncClient(transport=outer) as client:
        response = await client.get("https://example.com/paid")
    assert response.status_code == 200
    assert len(errors) == 1
    producer_method.create_credential.assert_not_awaited()


async def test_multipart_body_stays_replayable() -> None:
    seen: list[httpx.Request] = []

    class Reader(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            seen.append(request)
            assert isinstance(request.stream, httpx.SyncByteStream)
            return httpx.Response(200)

    outer = PaymentTransport(
        methods=[MockMethod().client], inner=Reader(), allowed_origins=ANY_ORIGIN
    )
    async with httpx.AsyncClient(transport=outer) as client:
        response = await client.post("https://example.com/upload", files={"file": b"data"})
    assert response.status_code == 200
    assert len(seen) == 1


async def test_body_the_inner_transport_buffered_is_kept() -> None:
    class Reader(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            assert await request.aread() == b"chunk"
            return httpx.Response(200)

    async def body() -> AsyncIterator[bytes]:
        yield b"chunk"

    outer = PaymentTransport(
        methods=[MockMethod().client], inner=Reader(), allowed_origins=ANY_ORIGIN
    )
    async with httpx.AsyncClient(transport=outer) as client:
        response = await client.post("https://example.com/upload", content=body())
    assert response.status_code == 200
    assert isinstance(response.request.stream, httpx.ByteStream)
