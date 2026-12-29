"""Tests for client-side transport."""

import asyncio
import base64
import gzip
import json
import random
import warnings
import zlib
from collections.abc import Callable, Sequence
from contextlib import suppress
from typing import cast
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from pytest_httpx import HTTPXMock

from mpp import (
    Challenge,
    ChallengeEcho,
    Credential,
    LegacyUnicodeEscapedChallengeError,
    NoMethodFoundError,
    ParseError,
    PaymentError,
    PaymentOutcomeUnknownError,
)
from mpp.client import ANY_ORIGIN, PaymentClient, PaymentTransport
from mpp.errors import PaymentExpiredError
from mpp.events import (
    CHALLENGE_RECEIVED,
    CREDENTIAL_CREATED,
    PAYMENT_FAILED,
    PAYMENT_RESPONSE,
    ClientPaymentFailedPayload,
    EventDispatcher,
    PaymentEvent,
    PaymentEventName,
)
from mpp.methods import Method
from mpp.runtime import (
    AttemptOutcome,
    ChallengeCandidate,
    ClientMethod,
    CredentialParams,
    PaymentRuntime,
)
from tests import make_credential

_NOISE_GZIP = gzip.compress(random.Random(0).randbytes(100_000))
_SMALL_GZIP = gzip.compress(b"settle failed")


def _gzip_head(body: bytes) -> bytes:
    return f"Content-Encoding: gzip\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body


class MockMethod:
    """Mock payment method for testing; its client method is ``client``."""

    def __init__(
        self,
        transaction_hash: Callable[[Credential], str | None] | None = None,
        *,
        intent: str = "charge",
    ) -> None:
        self.create_credential = AsyncMock(
            return_value=make_credential(
                payload={"hash": "0xabc"},
                challenge_id="test-id",
            )
        )

        async def create(params: CredentialParams) -> str:
            return (await self.create_credential(params.challenge)).to_authorization()

        self.client = ClientMethod(
            method=Method(name="tempo", intent=intent, request_model=dict, payload_model=dict),
            create_credential=create,
            transaction_hash=transaction_hash,
        )


def _lookup_fails(credential: Credential) -> str | None:
    raise RuntimeError("lookup failed")


class MockTransport(httpx.AsyncBaseTransport):
    """Mock transport that returns configurable responses."""

    def __init__(self, responses: Sequence[httpx.Response | Exception]) -> None:
        self.responses = responses
        self.requests: list[httpx.Request] = []
        self._index = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        response = self.responses[self._index]
        self._index += 1
        if isinstance(response, Exception):
            raise response
        return response

    async def aclose(self) -> None:
        pass


class ChunkedStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks

    async def __aiter__(self):
        for chunk in self.chunks:
            yield chunk

    async def aclose(self) -> None:
        pass


class TrackedStream(httpx.AsyncByteStream):
    def __init__(self, *, close_error: bool = False) -> None:
        self.closed = False
        self.reads = 0
        self.close_error = close_error

    async def __aiter__(self):
        self.reads += 1
        yield b"unread response body"

    async def aclose(self) -> None:
        self.closed = True
        if self.close_error:
            raise OSError("close failed")


class TestPaymentTransport:
    def test_runtime_configuration_is_unambiguous(self) -> None:
        class FalseyRuntime(PaymentRuntime):
            def __bool__(self) -> bool:
                return False

        runtime = FalseyRuntime()

        with pytest.raises(TypeError, match="exactly one"):
            PaymentTransport(allowed_origins=ANY_ORIGIN)
        with pytest.raises(TypeError, match="exactly one"):
            PaymentTransport([], runtime=runtime, allowed_origins=ANY_ORIGIN)
        with pytest.raises(TypeError, match="events belongs"):
            PaymentTransport(runtime=runtime, events=EventDispatcher(), allowed_origins=ANY_ORIGIN)
        assert PaymentTransport(runtime=runtime, allowed_origins=ANY_ORIGIN)._runtime is runtime

    @pytest.mark.asyncio
    async def test_passes_through_non_402(self) -> None:
        """Should pass through non-402 responses unchanged."""
        inner = MockTransport([httpx.Response(200, content=b'{"data": "ok"}')])
        transport = PaymentTransport(methods=[], inner=inner, allowed_origins=ANY_ORIGIN)

        request = httpx.Request("GET", "https://example.com")
        response = await transport.handle_async_request(request)

        assert response.status_code == 200
        assert len(inner.requests) == 1
        assert "Accept-Payment" not in inner.requests[0].headers

    @pytest.mark.asyncio
    async def test_advertises_supported_payment_capabilities(self) -> None:
        methods = [MockMethod().client, MockMethod(intent="session").client]
        inner = MockTransport([httpx.Response(200)])
        transport = PaymentTransport(methods=methods, inner=inner, allowed_origins=ANY_ORIGIN)

        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert inner.requests[0].headers["Accept-Payment"] == "tempo/charge, tempo/session"

    @pytest.mark.asyncio
    async def test_preserves_explicit_accept_payment_header(self) -> None:
        inner = MockTransport([httpx.Response(200)])
        transport = PaymentTransport(
            methods=[MockMethod().client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        request = httpx.Request(
            "GET",
            "https://example.com",
            headers={"Accept-Payment": "custom/charge;q=0.5"},
        )

        await transport.handle_async_request(request)

        assert inner.requests[0].headers["Accept-Payment"] == "custom/charge;q=0.5"

    @pytest.mark.asyncio
    async def test_handles_402_with_matching_method(self) -> None:
        """Should retry 402 with credentials when method matches."""
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")

        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
                httpx.Response(200, content=b'{"data": "ok"}'),
            ]
        )

        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        request = httpx.Request("GET", "https://example.com")
        response = await transport.handle_async_request(request)

        assert response.status_code == 200
        assert len(inner.requests) == 2

        retry_request = inner.requests[1]
        assert "Authorization" in retry_request.headers
        assert retry_request.headers["Authorization"].startswith("Payment ")

        method.create_credential.assert_called_once()

    @pytest.mark.asyncio
    async def test_retry_uses_advertised_payment_authorization_header(self) -> None:
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
            header="Payment-Authorization",
        )
        www_auth = challenge.to_www_authenticate("example.com")

        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
                httpx.Response(200, content=b'{"data": "ok"}'),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        request = httpx.Request(
            "GET",
            "https://example.com",
            headers={"Authorization": "Bearer app-token"},
        )
        response = await transport.handle_async_request(request)

        assert response.status_code == 200
        retry_request = inner.requests[1]
        assert retry_request.headers["Authorization"] == "Bearer app-token"
        assert retry_request.headers["Payment-Authorization"].startswith("Payment ")
        method.create_credential.assert_called_once()

    @pytest.mark.asyncio
    async def test_skips_unsupported_intent_for_same_method(self) -> None:
        """Should pay a later challenge whose method and intent are supported."""
        session = Challenge(
            id="session-id",
            method="tempo",
            intent="session",
            request={"amount": "1000"},
        )
        charge = Challenge(
            id="charge-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        inner = MockTransport(
            [
                httpx.Response(
                    402,
                    headers=[
                        ("www-authenticate", session.to_www_authenticate("example.com")),
                        ("www-authenticate", charge.to_www_authenticate("example.com")),
                    ],
                ),
                httpx.Response(200, content=b'{"data": "ok"}'),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        method.create_credential.assert_awaited_once()
        await_args = method.create_credential.await_args
        assert await_args is not None
        selected = await_args.args[0]
        assert selected.id == "charge-id"
        assert selected.intent == "charge"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "target_url",
        [
            "https://target.example/paid",
            "http://source.example/paid",
            "https://source.example:444/paid",
        ],
    )
    async def test_rejects_cross_origin_redirect_before_402(
        self,
        target_url: str,
    ) -> None:
        challenge = Challenge(
            id="redirected",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        inner = MockTransport(
            [
                httpx.Response(307, headers={"location": target_url}),
                httpx.Response(
                    402,
                    headers={
                        "www-authenticate": challenge.to_www_authenticate(
                            httpx.URL(target_url).host
                        )
                    },
                ),
            ]
        )
        method = MockMethod()
        failed: list[Exception] = []
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        transport.on("payment.failed", lambda payload: failed.append(payload["error"]))

        async with httpx.AsyncClient(
            transport=transport,
            follow_redirects=True,
        ) as client:
            with pytest.raises(
                PaymentError,
                match="Refusing to send payment credential across redirect",
            ):
                await client.get("https://source.example/start")

        assert len(inner.requests) == 2
        assert all("authorization" not in request.headers for request in inner.requests)
        method.create_credential.assert_not_awaited()
        assert len(failed) == 1
        assert isinstance(failed[0], PaymentError)
        assert str(failed[0]) == "Refusing to send payment credential across redirect"

    @pytest.mark.asyncio
    async def test_allows_same_origin_redirect_before_402(self) -> None:
        challenge = Challenge(
            id="redirected",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        inner = MockTransport(
            [
                httpx.Response(307, headers={"location": "/paid"}),
                httpx.Response(
                    402,
                    headers={"www-authenticate": challenge.to_www_authenticate("source.example")},
                ),
                httpx.Response(200, content=b'{"paid":true}'),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        async with httpx.AsyncClient(
            transport=transport,
            follow_redirects=True,
        ) as client:
            response = await client.get("https://source.example/start")

        assert response.status_code == 200
        assert len(inner.requests) == 3
        assert "authorization" not in inner.requests[1].headers
        assert "authorization" in inner.requests[2].headers
        method.create_credential.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_paid_retry_replays_request_body(self) -> None:
        """The paid retry must carry the original bytes request body.

        Regression: the retry previously reused the already-consumed request
        stream, so a POST body was dropped on the (paying) retry.
        """
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")

        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
                httpx.Response(200, content=b'{"data": "ok"}'),
            ]
        )
        transport = PaymentTransport(
            methods=[MockMethod().client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        body = b'{"prompt": "expensive question"}'
        request = httpx.Request("POST", "https://example.com", content=body)
        await transport.handle_async_request(request)

        assert len(inner.requests) == 2
        retry_request = inner.requests[1]
        assert retry_request.content == body
        assert retry_request.headers["content-length"] == str(len(body))

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("transport_kwargs", "client_timeout", "expected_retry_timeout"),
        [
            pytest.param({}, 5.0, httpx.Timeout(5.0, read=35.0), id="default-read-floor"),
            pytest.param({}, 60.0, httpx.Timeout(60.0), id="default-keeps-longer"),
            pytest.param({}, None, httpx.Timeout(None), id="default-keeps-no-timeout"),
            pytest.param({"paid_retry_timeout": 5.0}, 60.0, httpx.Timeout(5.0), id="explicit-5s"),
            pytest.param(
                {"paid_retry_timeout": None}, 12.0, httpx.Timeout(12.0), id="none-inherits"
            ),
        ],
    )
    async def test_paid_retry_timeout(
        self,
        transport_kwargs: dict,
        client_timeout: float | None,
        expected_retry_timeout: httpx.Timeout,
    ) -> None:
        """Only the paid retry uses ``paid_retry_timeout``."""
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")
        inner = MockTransport(
            [httpx.Response(402, headers={"www-authenticate": www_auth}), httpx.Response(200)]
        )
        transport = PaymentTransport(
            methods=[MockMethod().client],
            inner=inner,
            **transport_kwargs,
            allowed_origins=ANY_ORIGIN,
        )

        async with httpx.AsyncClient(transport=transport, timeout=client_timeout) as client:
            await client.get("https://example.com/paid")

        first, retry = (sent.extensions["timeout"] for sent in inner.requests)
        assert first == httpx.Timeout(client_timeout).as_dict()
        assert retry == expected_retry_timeout.as_dict()

    @pytest.mark.asyncio
    async def test_fetch_uses_httpx_default_timeout(self) -> None:
        """PaymentClient.fetch() times out like httpx, and the paid retry gets the read floor."""
        challenge = Challenge(
            id="test-id", method="tempo", intent="charge", request={"amount": "1000"}
        )
        www_auth = challenge.to_www_authenticate("example.com")
        async with PaymentClient(methods=[MockMethod().client], allowed_origins=ANY_ORIGIN) as mpp:
            inner = MockTransport(
                [
                    httpx.Response(402, headers={"www-authenticate": www_auth}),
                    httpx.Response(200),
                    httpx.Response(200),
                ]
            )
            mpp.payment_transport._inner = inner
            await mpp.fetch("https://example.com/paid")
            await mpp.fetch("https://example.com/free", timeout=60.0)
        first, retry, explicit = (sent.extensions["timeout"] for sent in inner.requests)
        assert first == httpx.Timeout(5.0).as_dict()
        assert retry == httpx.Timeout(5.0, read=35.0).as_dict()
        assert explicit == httpx.Timeout(60.0).as_dict()

    @pytest.mark.asyncio
    async def test_paid_retry_replays_multipart_body(self) -> None:
        """The paid retry must carry the original multipart (files=) body."""
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")

        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
                httpx.Response(200, content=b'{"data": "ok"}'),
            ]
        )
        transport = PaymentTransport(
            methods=[MockMethod().client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        file_content = b"hello from file"
        request = httpx.Request(
            "POST",
            "https://example.com",
            files={"upload": ("report.txt", file_content, "text/plain")},
        )
        await transport.handle_async_request(request)

        assert len(inner.requests) == 2
        initial_body = inner.requests[0].content
        retry_body = inner.requests[1].content
        assert retry_body == initial_body
        assert b"hello from file" in retry_body
        assert b"report.txt" in retry_body

    @pytest.mark.asyncio
    async def test_paid_retry_replays_put_body(self) -> None:
        """The paid retry must carry the original body for PUT requests."""
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")

        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
                httpx.Response(200, content=b'{"updated": true}'),
            ]
        )
        transport = PaymentTransport(
            methods=[MockMethod().client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        body = b'{"name": "updated"}'
        request = httpx.Request("PUT", "https://example.com/item/1", content=body)
        await transport.handle_async_request(request)

        assert len(inner.requests) == 2
        retry_request = inner.requests[1]
        assert retry_request.method == "PUT"
        assert retry_request.content == body
        assert retry_request.headers["content-length"] == str(len(body))

    @pytest.mark.asyncio
    async def test_paid_retry_replays_patch_body(self) -> None:
        """The paid retry must carry the original body for PATCH requests."""
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")

        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
                httpx.Response(200, content=b'{"patched": true}'),
            ]
        )
        transport = PaymentTransport(
            methods=[MockMethod().client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        body = b'{"status": "active"}'
        request = httpx.Request("PATCH", "https://example.com/item/1", content=body)
        await transport.handle_async_request(request)

        assert len(inner.requests) == 2
        retry_request = inner.requests[1]
        assert retry_request.method == "PATCH"
        assert retry_request.content == body
        assert retry_request.headers["content-length"] == str(len(body))

    @pytest.mark.asyncio
    async def test_paid_retry_raises_for_streaming_body(self) -> None:
        """Should raise after a 402 for an async generator body.

        Streaming bodies cannot be reliably buffered and replayed: the generator
        may be infinite, already partially consumed, or tied to a one-shot source.
        A descriptive error is better than a silent empty body on the paid retry.
        """
        from mpp.errors import PaymentError

        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")

        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
                httpx.Response(200, content=b'{"data": "ok"}'),
            ]
        )
        transport = PaymentTransport(
            methods=[MockMethod().client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        async def async_body_gen():
            yield b"chunk1"
            yield b"chunk2"

        request = httpx.Request("POST", "https://example.com", content=async_body_gen())
        with pytest.raises(PaymentError, match="Streaming request bodies"):
            await transport.handle_async_request(request)

        assert len(inner.requests) == 1

    @pytest.mark.asyncio
    async def test_streaming_body_passes_through_non_402(self) -> None:
        inner = MockTransport([httpx.Response(200)])
        transport = PaymentTransport(methods=[], inner=inner, allowed_origins=ANY_ORIGIN)

        async def body():
            yield b"one-shot"

        response = await transport.handle_async_request(
            httpx.Request("POST", "https://example.com", content=body())
        )

        assert response.status_code == 200
        assert len(inner.requests) == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "www_authenticate",
        [
            None,
            "Bearer realm=test",
            Challenge(
                id="test-id",
                method="stripe",
                intent="charge",
                request={"amount": "1000"},
            ).to_www_authenticate("example.com"),
        ],
    )
    async def test_streaming_body_raises_for_unmatched_402(
        self, www_authenticate: str | None
    ) -> None:
        headers = {"www-authenticate": www_authenticate} if www_authenticate else {}
        inner = MockTransport([httpx.Response(402, headers=headers, content=b"unmatched")])
        transport = PaymentTransport(
            methods=[MockMethod().client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        async def body():
            yield b"one-shot"

        with pytest.raises(NoMethodFoundError, match="No method found for challenges"):
            await transport.handle_async_request(
                httpx.Request("POST", "https://example.com", content=body())
            )

        assert len(inner.requests) == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "mode", ["missing", "malformed", "unmatched", "retry", "error", "cancel"]
    )
    async def test_402_body_is_not_buffered(self, mode: str) -> None:
        class StreamingBody(httpx.AsyncByteStream):
            closed = False
            reads = 0

            async def __aiter__(self):
                self.reads += 1
                yield b"body remains available to the caller"

            async def aclose(self) -> None:
                self.closed = True

        stream = StreamingBody()
        challenge = Challenge(
            id="test-id",
            method="stripe" if mode == "unmatched" else "tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        headers = {"www-authenticate": challenge.to_www_authenticate("example.com")}
        if mode == "missing":
            headers = {}
        elif mode == "malformed":
            headers = {"www-authenticate": 'Payment id="broken"'}
        original = httpx.Response(402, headers=headers, stream=stream)
        inner = MockTransport([original, httpx.Response(200)])
        method = MockMethod()
        if mode in ("error", "cancel"):
            method.create_credential.side_effect = (
                asyncio.CancelledError() if mode == "cancel" else RuntimeError("signing failed")
            )
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        request = httpx.Request("GET", "https://example.com")
        if mode in ("error", "cancel"):
            with pytest.raises(asyncio.CancelledError if mode == "cancel" else RuntimeError):
                await transport.handle_async_request(request)
            assert stream.closed
        elif mode in ("missing", "malformed", "unmatched"):
            with pytest.raises(NoMethodFoundError):
                await transport.handle_async_request(request)
            assert stream.reads == 0
            assert stream.closed
        else:
            response = await transport.handle_async_request(request)
            assert stream.reads == 0
            assert response.status_code == 200
            assert stream.closed
            assert len(inner.requests) == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "mode", ["cross_origin", "malformed", "unmatched", "credential_error", "success"]
    )
    async def test_cancelled_observer_closes_owned_response(self, mode: str) -> None:
        challenge = Challenge(
            id="test-id",
            method="stripe" if mode == "unmatched" else "tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        headers = {"www-authenticate": challenge.to_www_authenticate("example.com")}
        if mode == "malformed":
            headers = {"www-authenticate": 'Payment id="broken"'}
        stream = TrackedStream()
        response = httpx.Response(402, headers=headers, stream=stream)
        method = MockMethod()
        if mode == "credential_error":
            method.create_credential.side_effect = RuntimeError("signing failed")
        responses = [response]
        if mode == "success":
            stream = TrackedStream()
            responses.append(httpx.Response(200, stream=stream))
        transport = PaymentTransport(
            methods=[method.client], inner=MockTransport(responses), allowed_origins=ANY_ORIGIN
        )
        entered = asyncio.Event()

        async def observer(_payload):
            entered.set()
            await asyncio.Future()

        if mode == "success":
            transport.on("payment.response", observer)
        else:
            transport.on("payment.failed", observer)
        request = httpx.Request("GET", "https://example.com")
        if mode == "cross_origin":
            from mpp.client.transport import _ORIGINAL_ORIGIN_EXTENSION

            request.extensions[_ORIGINAL_ORIGIN_EXTENSION] = ("https", "other.example", 443)
        task = asyncio.create_task(transport.handle_async_request(request))
        await asyncio.wait_for(entered.wait(), timeout=1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert stream.closed
        assert stream.reads == 0

    @pytest.mark.asyncio
    @pytest.mark.parametrize("mode", ["retry", "error", "cancel", "invalid"])
    async def test_close_failure_does_not_replace_payment_outcome(self, mode: str) -> None:
        from mpp.errors import InvalidChallengeError

        challenge = Challenge(
            id="test-id", method="tempo", intent="charge", request={"amount": "1000"}
        )
        stream = TrackedStream(close_error=True)
        original = httpx.Response(
            402,
            headers={
                "www-authenticate": challenge.to_www_authenticate("example.com"),
                "content-length": "1000000",
            },
            stream=stream,
        )
        method = MockMethod()
        if mode != "retry":
            method.create_credential.side_effect = {
                "error": RuntimeError("signing failed"),
                "cancel": asyncio.CancelledError(),
                "invalid": InvalidChallengeError("test-id", "invalid"),
            }[mode]
        transport = PaymentTransport(
            methods=[method.client],
            inner=MockTransport([original, httpx.Response(200)]),
            allowed_origins=ANY_ORIGIN,
        )
        request = httpx.Request("GET", "https://example.com")
        if mode in ("error", "cancel", "invalid"):
            with pytest.raises(
                {
                    "error": RuntimeError,
                    "cancel": asyncio.CancelledError,
                    "invalid": InvalidChallengeError,
                }[mode]
            ) as raised:
                await transport.handle_async_request(request)
            assert raised.value is method.create_credential.side_effect
        else:
            response = await transport.handle_async_request(request)
            assert response.status_code == 200
            assert await response.aread() == b""
        assert stream.closed
        assert stream.reads == 0

    @pytest.mark.asyncio
    async def test_credential_callback_can_reuse_single_connection_pool(self) -> None:
        pool = asyncio.Semaphore(1)
        challenge = Challenge(
            id="test-id", method="tempo", intent="charge", request={"amount": "1000"}
        )

        class PoolStream(TrackedStream):
            async def aclose(self) -> None:
                await super().aclose()
                pool.release()

        stream = PoolStream()

        class SingleConnectionTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request):
                await pool.acquire()
                if request.url.path == "/auxiliary" or "Authorization" in request.headers:
                    pool.release()
                    return httpx.Response(200)
                return httpx.Response(
                    402,
                    headers={"www-authenticate": challenge.to_www_authenticate("example.com")},
                    stream=stream,
                )

        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=SingleConnectionTransport(), allowed_origins=ANY_ORIGIN
        )
        async with httpx.AsyncClient(transport=transport) as client:

            async def create_credential(_challenge):
                assert (await client.get("https://example.com/auxiliary")).status_code == 200
                return make_credential(payload={"hash": "0xabc"}, challenge_id="test-id")

            method.create_credential.side_effect = create_credential
            response = await asyncio.wait_for(client.get("https://example.com/paid"), timeout=1)
            assert response.status_code == 200
        assert stream.reads == 0

    @pytest.mark.asyncio
    async def test_emits_client_payment_events(self) -> None:
        """Should emit challenge, credential, and response events in order."""
        events: list[str] = []
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")
        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
                httpx.Response(200, content=b'{"data": "ok"}'),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        transport.on(
            "challenge.received",
            lambda payload: events.append(f"challenge:{payload['challenge'].id}"),
        )
        transport.on(
            "credential.created",
            lambda payload: events.append(f"credential:{payload['challenge'].id}"),
        )
        transport.on(
            "payment.response",
            lambda payload: events.append(f"response:{payload['response'].status_code}"),
        )
        transport.on("*", lambda event: events.append(f"*:{event.name}"))

        request = httpx.Request("GET", "https://example.com")
        response = await transport.handle_async_request(request)

        assert response.status_code == 200
        assert events == [
            "challenge:test-id",
            "*:challenge.received",
            "credential:test-id",
            "*:credential.created",
            "response:200",
            "*:payment.response",
        ]

    @pytest.mark.asyncio
    async def test_challenge_received_handler_can_provide_credential(self) -> None:
        """A challenge.received handler can provide the credential used for retry."""
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")
        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
                httpx.Response(200, content=b'{"data": "ok"}'),
            ]
        )
        method = MockMethod()
        event_credential = make_credential(payload={"hash": "0xevent"}, challenge_id="event-id")
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        transport.on("challenge.received", lambda payload: event_credential)

        request = httpx.Request("GET", "https://example.com")
        response = await transport.handle_async_request(request)

        assert response.status_code == 200
        assert inner.requests[1].headers["Authorization"] == event_credential.to_authorization()
        method.create_credential.assert_not_called()

    @pytest.mark.asyncio
    async def test_challenge_received_uses_first_returned_credential(self) -> None:
        """Should stop challenge.received handlers after a credential is returned."""
        events: list[str] = []
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")
        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
                httpx.Response(200, content=b'{"data": "ok"}'),
            ]
        )
        first_credential = make_credential(payload={"hash": "0xfirst"}, challenge_id="first")
        second_credential = make_credential(payload={"hash": "0xsecond"}, challenge_id="second")
        transport = PaymentTransport(
            methods=[MockMethod().client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        def first(payload: object) -> Credential:
            events.append("first")
            return first_credential

        def second(payload: object) -> Credential:
            events.append("second")
            return second_credential

        transport.on("challenge.received", first)
        transport.on("challenge.received", second)

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        assert events == ["first"]
        assert inner.requests[1].headers["Authorization"] == first_credential.to_authorization()

    @pytest.mark.asyncio
    async def test_raises_when_no_matching_method(self) -> None:
        """Should raise, as mppx does, when no configured method pays a challenge."""
        failed_payloads: list[dict] = []
        challenge = Challenge(
            id="test-id",
            method="stripe",  # No stripe method configured
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")

        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
            ]
        )

        tempo_method = MockMethod()  # Only tempo configured
        transport = PaymentTransport(
            methods=[tempo_method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        transport.on("payment.failed", lambda payload: failed_payloads.append(payload))

        request = httpx.Request("GET", "https://example.com")
        with pytest.raises(NoMethodFoundError) as raised:
            await transport.handle_async_request(request)

        assert str(raised.value) == (
            "No method found for challenges: stripe.charge. Available: tempo.charge"
        )
        assert isinstance(raised.value, PaymentError)
        assert len(inner.requests) == 1
        assert len(failed_payloads) == 1
        payload = failed_payloads[0]
        assert payload["challenge"] is None
        assert len(payload["challenges"]) == 1
        assert payload["challenges"][0].id == challenge.id
        assert payload["challenges"][0].method == challenge.method
        assert payload["credential"] is None
        assert payload["error"] is raised.value
        assert payload["method"] is None
        assert payload["request"] is request
        assert payload["response"] is inner.responses[0]

    @pytest.mark.asyncio
    async def test_raises_without_payment_header(self) -> None:
        """A 402 without a Payment challenge offers nothing to pay (mppx Fetch)."""
        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": "Bearer realm=test"}),
            ]
        )

        transport = PaymentTransport(
            methods=[MockMethod().client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        request = httpx.Request("GET", "https://example.com")
        with pytest.raises(NoMethodFoundError) as raised:
            await transport.handle_async_request(request)

        assert str(raised.value) == "No method found for challenges: . Available: tempo.charge"

    @pytest.mark.asyncio
    async def test_raises_on_parse_error(self) -> None:
        """An unparseable challenge leaves nothing to pay; the parse error is the cause."""
        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": "Payment invalid-base64!!"}),
            ]
        )

        transport = PaymentTransport(
            methods=[MockMethod().client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        request = httpx.Request("GET", "https://example.com")
        with pytest.raises(NoMethodFoundError) as raised:
            await transport.handle_async_request(request)

        assert isinstance(raised.value.__cause__, ParseError)

    @pytest.mark.asyncio
    async def test_returns_unpayable_402_after_paid_retry(self) -> None:
        """A 402 answering a paid retry is the server's final answer (mppx Fetch)."""
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        rejected = httpx.Response(402, headers={"www-authenticate": "Bearer realm=test"})
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                rejected,
            ]
        )
        failed: list[object] = []
        transport = PaymentTransport(
            methods=[MockMethod().client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        transport.on("payment.failed", failed.append)

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response is rejected
        assert len(inner.requests) == 2
        assert failed == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("payload_type", ["hash", "zone"])
    async def test_never_pays_again_after_a_pushed_payment_is_refused(
        self, payload_type: str
    ) -> None:
        """A hash or zone credential reports a payment already on chain: a 402 with a new
        Challenge answering it raises with the transaction hash to reconcile, and the
        client never signs and broadcasts a second payment (mppx Fetch)."""
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        offer = {"www-authenticate": challenge.to_www_authenticate("example.com")}
        fresh = Challenge(id="fresh-id", method="tempo", intent="charge", request={})
        new_offer = {"www-authenticate": fresh.to_www_authenticate("example.com")}
        inner = MockTransport(
            [
                httpx.Response(402, headers=offer),
                httpx.Response(402, headers=new_offer, content=b"payment refused"),
            ]
        )
        method = MockMethod()
        credential = make_credential(
            payload={"type": payload_type, "hash": "0x" + "ab" * 32}, challenge_id="test-id"
        )
        method.create_credential.return_value = credential
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        failed: list[dict[str, object]] = []
        transport.on("payment.failed", failed.append)

        with pytest.raises(PaymentOutcomeUnknownError) as raised:
            await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert raised.value.challenge.id == "test-id"
        assert raised.value.credential == credential
        assert raised.value.transaction_hash == "0x" + "ab" * 32
        assert method.create_credential.await_count == 1
        assert len(inner.requests) == 2
        assert [event["error"] for event in failed] == [raised.value]

    @pytest.mark.asyncio
    async def test_returns_a_402_without_a_new_challenge_after_a_pushed_payment(self) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        offer = {"www-authenticate": challenge.to_www_authenticate("example.com")}
        settled = httpx.Response(402, headers={"payment-receipt": "receipt"}, content=b"settled")
        inner = MockTransport([httpx.Response(402, headers=offer), settled])
        method = MockMethod()
        method.create_credential.return_value = make_credential(
            payload={"type": "hash", "hash": "0x" + "ab" * 32}, challenge_id="test-id"
        )
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 402
        assert response.headers["payment-receipt"] == "receipt"
        assert await response.aread() == b"settled"
        assert method.create_credential.await_count == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("problem_type", "payments"),
        [
            # A replayed credential may already have paid: the 402 is final (mppx Fetch).
            ("https://paymentauth.org/problems/invalid-challenge", 1),
            # Any other refusal of a pull credential still pays the fresh challenge.
            ("https://paymentauth.org/problems/verification-failed", 2),
        ],
    )
    async def test_never_pays_again_after_an_invalid_challenge_answer(
        self, problem_type: str, payments: int
    ) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        fresh = Challenge(id="fresh-id", method="tempo", intent="charge", request={})
        body = json.dumps({"type": problem_type, "status": 402}).encode()
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                httpx.Response(
                    402,
                    headers={
                        "www-authenticate": fresh.to_www_authenticate("example.com"),
                        "content-type": "application/problem+json",
                    },
                    content=body,
                ),
                httpx.Response(200, content=b"ok"),
            ]
        )
        method = MockMethod()
        method.create_credential.side_effect = [
            make_credential(payload={"type": "transaction", "signature": "0x01"}),
            make_credential(payload={"type": "transaction", "signature": "0x02"}),
        ]
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert method.create_credential.await_count == payments
        if payments == 1:
            assert response.status_code == 402
            assert await response.aread() == body
            assert len(inner.requests) == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("verb", "headers", "content"),
        [
            # A 402 to HEAD has no body to tell a replay apart.
            ("HEAD", {}, b""),
            # A problem body that can't be read can't rule a replay out.
            ("GET", {"content-type": "application/problem+json"}, b"{not json"),
        ],
    )
    async def test_an_unreadable_refusal_of_a_sent_credential_is_final(
        self, verb: str, headers: dict[str, str], content: bytes
    ) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        fresh = Challenge(id="fresh-id", method="tempo", intent="charge", request={})
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                httpx.Response(
                    402,
                    headers={
                        "www-authenticate": fresh.to_www_authenticate("example.com"),
                        **headers,
                    },
                    content=content,
                ),
                httpx.Response(200, content=b"ok"),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request(verb, "https://example.com"))

        assert response.status_code == 402
        assert method.create_credential.await_count == 1
        assert len(inner.requests) == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("content", "encoding", "payments"),
        [
            # A large problem body can't be classified within the bound: final, and whole.
            (
                json.dumps({"type": "about:blank", "detail": "x" * 70 * 1024}).encode(),
                None,
                1,
            ),
            # A compressed body that expands past the bound is not fully decoded.
            (
                gzip.compress(json.dumps({"type": "about:blank", "detail": "x" * 2**22}).encode()),
                "gzip",
                1,
            ),
            (gzip.compress(b'{"type": "about:blank"}'), "gzip", 2),
            (gzip.compress(b'{"type": "about:blank"}'), "compress", 1),
            (zlib.compress(b'{"type": "about:blank"}')[2:-4], "deflate", 2),
            (b"not gzip", "gzip", 1),
            (
                gzip.compress(
                    json.dumps(
                        {"type": "https://paymentauth.org/problems/invalid-challenge"}
                    ).encode()
                ),
                "gzip",
                1,
            ),
        ],
        ids=[
            "large",
            "gzip-bomb",
            "gzip-payable",
            "unknown-encoding",
            "raw-deflate",
            "corrupt-gzip",
            "gzip-replay",
        ],
    )
    async def test_classifies_a_problem_body_within_its_bound(
        self, content: bytes, encoding: str | None, payments: int
    ) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        fresh = Challenge(id="fresh-id", method="tempo", intent="charge", request={})
        headers = {
            "www-authenticate": fresh.to_www_authenticate("example.com"),
            "content-type": "application/problem+json",
        }
        if encoding is not None:
            headers["content-encoding"] = encoding
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                httpx.Response(
                    402,
                    headers=headers,
                    # Streamed in chunks, as a live response is, so peeking must keep the rest.
                    stream=ChunkedStream(
                        [content[i : i + 4096] for i in range(0, len(content), 4096)]
                    ),
                ),
                httpx.Response(200, content=b"ok"),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert method.create_credential.await_count == payments
        if payments == 1:
            assert response.status_code == 402
            if encoding is None:
                assert await response.aread() == content
            assert response.extensions.get("mpp.body_truncated") is None

    @pytest.mark.asyncio
    async def test_a_slow_problem_body_is_final(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("mpp.client.transport._ERROR_BODY_TIMEOUT", 0.05)

        class SlowBody(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield b'{"type": '
                await asyncio.sleep(5)
                yield b'"about:blank"}'

        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        fresh = Challenge(id="fresh-id", method="tempo", intent="charge", request={})
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                httpx.Response(
                    402,
                    headers={
                        "www-authenticate": fresh.to_www_authenticate("example.com"),
                        "content-type": "application/problem+json",
                    },
                    stream=SlowBody(),
                ),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 402
        assert method.create_credential.await_count == 1
        assert response.extensions.get("mpp.body_truncated") is True
        assert await response.aread() == b'{"type": '

    def test_classifies_a_problem_body_under_trio(self) -> None:
        trio = pytest.importorskip("trio")
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        fresh = Challenge(id="fresh-id", method="tempo", intent="charge", request={})
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                httpx.Response(
                    402,
                    headers={
                        "www-authenticate": fresh.to_www_authenticate("example.com"),
                        "content-type": "application/problem+json",
                    },
                    stream=ChunkedStream([b'{"type": "about:blank"}']),
                ),
                httpx.Response(200, content=b"ok"),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        async def main() -> httpx.Response:
            return await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        response = trio.run(main)

        assert response.status_code == 200
        assert method.create_credential.await_count == 2

    @pytest.mark.asyncio
    async def test_a_problem_body_read_error_reaches_the_caller(self) -> None:
        async def chunks():
            yield b'{"type": '
            raise httpx.ReadError("connection reset")

        class FailingBody(httpx.AsyncByteStream):
            """One-shot, as a network stream is: a second read sees what the first left."""

            def __init__(self) -> None:
                self.chunks = chunks()

            def __aiter__(self):
                return self.chunks

        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        fresh = Challenge(id="fresh-id", method="tempo", intent="charge", request={})
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                httpx.Response(
                    402,
                    headers={
                        "www-authenticate": fresh.to_www_authenticate("example.com"),
                        "content-type": "application/problem+json",
                    },
                    stream=FailingBody(),
                ),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 402
        assert method.create_credential.await_count == 1
        received = bytearray()
        with pytest.raises(httpx.ReadError):
            async for chunk in response.aiter_raw():
                received += chunk
        assert received == b'{"type": '

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("accept", "expected"),
        [
            ("gzip, deflate, br, zstd", "gzip, deflate"),
            ("br;q=1.0, GZIP;q=0.5", "GZIP;q=0.5"),
            ("gzip, br, *;q=0", "gzip, *;q=0"),
            # No decodable coding is acceptable: the caller's negotiation is left alone.
            ("br", "br"),
            ("br, *;q=0", "br, *;q=0"),
            ("br, identity;q=0", "br, identity;q=0"),
            ("gzip;q=0, br", "gzip;q=0, br"),
            ("gzip;q=bad, br", "gzip;q=bad, br"),
            (None, None),
        ],
    )
    async def test_paid_retry_accepts_only_decodable_encodings(
        self, accept: str | None, expected: str | None
    ) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                httpx.Response(200, content=b"ok"),
            ]
        )
        transport = PaymentTransport(
            methods=[MockMethod().client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        headers = {} if accept is None else {"accept-encoding": accept}

        await transport.handle_async_request(
            httpx.Request("GET", "https://example.com", headers=headers)
        )

        assert inner.requests[0].headers.get("accept-encoding") == accept
        assert inner.requests[1].headers.get("accept-encoding") == expected

    @pytest.mark.asyncio
    async def test_head_pays_the_charge_after_a_zero_amount_proof(self) -> None:
        proof = Challenge(id="proof-id", method="tempo", intent="charge", request={"amount": "0"})
        charge = Challenge(
            id="charge-id", method="tempo", intent="charge", request={"amount": "100"}
        )
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": proof.to_www_authenticate("example.com")}
                ),
                httpx.Response(
                    402, headers={"www-authenticate": charge.to_www_authenticate("example.com")}
                ),
                httpx.Response(200),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(
            httpx.Request("HEAD", "https://example.com")
        )

        assert response.status_code == 200
        assert method.create_credential.await_count == 2
        assert len(inner.requests) == 3

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "headers",
        [
            {"Authorization": "Bearer token, Payment abc"},
            {"Authorization": "Bearer token,Payment abc"},
            {"Payment-Authorization": "abc"},
        ],
    )
    async def test_request_carrying_a_payment_credential_is_never_paid(
        self, headers: dict[str, str]
    ) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        refused = httpx.Response(
            402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
        )
        inner = MockTransport([refused])
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(
            httpx.Request("GET", "https://example.com", headers=headers)
        )

        assert response is refused
        method.create_credential.assert_not_awaited()
        assert len(inner.requests) == 1

    @pytest.mark.asyncio
    async def test_a_quoted_payment_auth_param_is_not_a_payment_credential(self) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                httpx.Response(200),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(
            httpx.Request(
                "GET",
                "https://example.com",
                headers={"Authorization": 'Digest realm="a, Payment x"'},
            )
        )

        assert response.status_code == 200
        assert method.create_credential.await_count == 1

    @pytest.mark.asyncio
    async def test_order_challenges_selects_the_paid_challenge(self) -> None:
        """order_challenges filters and sorts candidates before signing (mppx)."""
        first = Challenge(id="first", method="tempo", intent="charge", request={"n": 1})
        second = Challenge(id="second", method="tempo", intent="charge", request={"n": 2})
        header = ", ".join(c.to_www_authenticate("example.com") for c in (first, second))
        inner = MockTransport(
            [httpx.Response(402, headers={"www-authenticate": header}), httpx.Response(200)]
        )
        method = MockMethod()
        seen: list[list[str]] = []

        async def prefer_second(
            candidates: Sequence[ChallengeCandidate],
        ) -> list[ChallengeCandidate]:
            seen.append([candidate.challenge.id for candidate in candidates])
            assert [candidate.index for candidate in candidates] == [0, 1]
            assert all(candidate.method is method.client for candidate in candidates)
            return [c for c in candidates if c.challenge.id == "second"]

        transport = PaymentTransport(
            methods=[method.client],
            inner=inner,
            order_challenges=prefer_second,
            allowed_origins=ANY_ORIGIN,
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        assert seen == [["first", "second"]]
        assert method.create_credential.await_args is not None
        assert method.create_credential.await_args.args[0].id == "second"

    @pytest.mark.asyncio
    async def test_order_challenges_rejecting_all_raises(self) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                )
            ]
        )
        method = MockMethod()
        async with PaymentClient(
            methods=[method.client],
            order_challenges=lambda candidates: [],
            allowed_origins=ANY_ORIGIN,
        ) as mpp:
            mpp.payment_transport._inner = inner
            with pytest.raises(
                NoMethodFoundError, match="No method found for challenges: tempo.charge"
            ):
                await mpp.fetch("https://example.com")
        method.create_credential.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_aclose(self) -> None:
        """Should close inner transport."""
        inner = MockTransport([])
        transport = PaymentTransport(methods=[], inner=inner, allowed_origins=ANY_ORIGIN)
        await transport.aclose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("expires", ["2020-01-01T00:00:00Z"])
    async def test_skips_invalid_or_expired_challenge(self, expires: str) -> None:
        """An expired challenge raises without paying, as in mppx."""
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
            expires=expires,
        )
        www_auth = challenge.to_www_authenticate("example.com")

        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
            ]
        )

        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        request = httpx.Request("GET", "https://example.com")
        with pytest.raises(PaymentExpiredError):
            await transport.handle_async_request(request)

        assert len(inner.requests) == 1
        method.create_credential.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("expires", ["2020-01-01T00:00:00", "not-a-date"])
    async def test_malformed_expires_is_an_unparseable_challenge(self, expires: str) -> None:
        """A non-RFC 3339 expires fails parsing, as in mppx, so nothing is paid."""
        # Written by hand: pympp refuses to format such a challenge.
        www_auth = (
            'Payment id="test-id", realm="example.com", method="tempo", intent="charge", '
            f'request="eyJhbW91bnQiOiIxMDAwIn0", expires="{expires}"'
        )
        inner = MockTransport([httpx.Response(402, headers={"www-authenticate": www_auth})])
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        with pytest.raises(NoMethodFoundError) as info:
            await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert isinstance(info.value.__cause__, ParseError)
        assert len(inner.requests) == 1
        method.create_credential.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("header", ["Authorization", "X-Payment", ""])
    async def test_unsupported_credential_header_challenge_is_skipped(self, header: str) -> None:
        """A challenge selecting any field but Payment-Authorization gets no credential."""
        valid = Challenge(id="valid", method="tempo", intent="charge", request={"amount": "1"})
        unsupported = (
            'Payment id="unsupported", realm="example.com", method="tempo", '
            f'intent="charge", request="e30", header="{header}"'
        )
        inner = MockTransport(
            [
                httpx.Response(
                    402,
                    headers=[
                        ("www-authenticate", unsupported),
                        ("www-authenticate", valid.to_www_authenticate("example.com")),
                    ],
                ),
                httpx.Response(200),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        method.create_credential.assert_called_once()
        assert method.create_credential.call_args.args[0].id == "valid"
        assert "authorization" in inner.requests[1].headers

    @pytest.mark.asyncio
    @pytest.mark.parametrize("header", ["Authorization", "X-Payment"])
    async def test_only_unsupported_credential_header_challenge_is_not_paid(
        self, header: str
    ) -> None:
        unsupported = (
            'Payment id="unsupported", realm="example.com", method="tempo", '
            f'intent="charge", request="e30", header="{header}"'
        )
        inner = MockTransport([httpx.Response(402, headers={"www-authenticate": unsupported})])
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        with pytest.raises(NoMethodFoundError) as info:
            await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert isinstance(info.value.__cause__, ParseError)
        assert len(inner.requests) == 1
        method.create_credential.assert_not_called()

    @pytest.mark.asyncio
    async def test_credential_header_case_variant_is_echoed_unchanged(self) -> None:
        """The field is canonical Payment-Authorization; the echo keeps the issuer's spelling."""
        www_authenticate = (
            'Payment id="lower", realm="example.com", method="tempo", '
            'intent="charge", request="e30", header="payment-authorization"'
        )
        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_authenticate}),
                httpx.Response(200),
            ]
        )

        async def create(params: CredentialParams) -> str:
            return Credential(challenge=params.challenge.to_echo(), payload={}).to_authorization()

        client = ClientMethod(
            method=Method(name="tempo", intent="charge", request_model=dict, payload_model=dict),
            create_credential=create,
        )
        transport = PaymentTransport(methods=[client], inner=inner, allowed_origins=ANY_ORIGIN)

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        retry = inner.requests[1]
        assert "authorization" not in retry.headers
        names = [name for name, _ in retry.headers.raw if name.lower() == b"payment-authorization"]
        assert names == [b"Payment-Authorization"]
        sent = Credential.from_authorization(retry.headers["payment-authorization"])
        assert sent.challenge.header == "payment-authorization"

        """Should find matching method across multiple WWW-Authenticate headers."""
        tempo_challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        tempo_auth = tempo_challenge.to_www_authenticate("example.com")

        inner = MockTransport(
            [
                httpx.Response(
                    402,
                    headers=[
                        ("www-authenticate", "Bearer realm=test"),
                        ("www-authenticate", tempo_auth),
                    ],
                ),
                httpx.Response(200, content=b'{"data": "ok"}'),
            ]
        )

        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        request = httpx.Request("GET", "https://example.com")
        response = await transport.handle_async_request(request)

        assert response.status_code == 200
        assert len(inner.requests) == 2
        method.create_credential.assert_called_once()

    @pytest.mark.asyncio
    async def test_handles_merged_www_authenticate_challenges(self) -> None:
        first = Challenge(
            id="first",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
            description='one "two", three',
        )
        second = Challenge(
            id="second",
            method="stripe",
            intent="charge",
            request={"amount": "1000"},
        )
        header = ", ".join(
            [
                'Bearer realm="example"',
                first.to_www_authenticate("example.com"),
                'Basic realm="other"',
                second.to_www_authenticate("example.com"),
            ]
        )
        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": header}),
                httpx.Response(200),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        received: list[Challenge] = []
        transport.on("challenge.received", lambda payload: received.extend(payload["challenges"]))

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        assert [(item.id, item.description) for item in received] == [
            ("first", 'one "two", three'),
            ("second", None),
        ]
        assert method.create_credential.call_args.args[0].id == "first"

    @pytest.mark.asyncio
    async def test_does_not_retry_when_method_rejects_challenge(self) -> None:
        """Should not send an Authorization retry when the method rejects the challenge."""
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000", "methodDetails": {"chainId": 42431}},
        )
        www_auth = challenge.to_www_authenticate("example.com")

        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
            ]
        )

        method = MockMethod()
        method.create_credential.side_effect = ValueError(
            "Challenge requests chain ID 42431, but client is restricted to 4217"
        )
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        request = httpx.Request("GET", "https://example.com")

        with pytest.raises(ValueError, match="client is restricted to 4217"):
            await transport.handle_async_request(request)

        assert len(inner.requests) == 1
        method.create_credential.assert_called_once()

    @pytest.mark.asyncio
    async def test_emits_payment_failed_when_credential_creation_fails(self) -> None:
        """Should emit payment.failed when automatic payment handling raises."""
        events: list[str] = []
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")
        inner = MockTransport([httpx.Response(402, headers={"www-authenticate": www_auth})])
        method = MockMethod()
        method.create_credential.side_effect = ValueError("no account")
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        transport.on(
            "payment.failed",
            lambda payload: events.append(
                f"failed:{payload['challenge'].id}:{type(payload['error']).__name__}"
            ),
        )

        request = httpx.Request("GET", "https://example.com")
        with pytest.raises(ValueError, match="no account"):
            await transport.handle_async_request(request)

        assert events == ["failed:test-id:ValueError"]

    @pytest.mark.asyncio
    async def test_emits_payment_failed_when_retry_raises(self) -> None:
        """Should emit payment.failed when paid retry raises."""
        events: list[str] = []
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )

        class FailingRetryTransport(MockTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                self.requests.append(request)
                if len(self.requests) == 1:
                    return httpx.Response(
                        402,
                        headers={"www-authenticate": challenge.to_www_authenticate("example.com")},
                    )
                raise RuntimeError("network failed")

        method = MockMethod(transaction_hash=lambda credential: "0xhash")
        transport = PaymentTransport(
            methods=[method.client], inner=FailingRetryTransport([]), allowed_origins=ANY_ORIGIN
        )
        transport.on(
            "payment.failed",
            lambda payload: events.append(
                f"failed:{payload['challenge'].id}:{type(payload['error']).__name__}"
            ),
        )

        with pytest.raises(PaymentOutcomeUnknownError, match="Do not blindly retry") as raised:
            await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert isinstance(raised.value.__cause__, RuntimeError)
        assert raised.value.challenge.id == challenge.id
        assert raised.value.credential is not None
        assert raised.value.request.url == httpx.URL("https://example.com")
        assert raised.value.transaction_hash == "0xhash"
        assert events == ["failed:test-id:PaymentOutcomeUnknownError"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("status", "outcome_events"),
        [
            (200, [PAYMENT_RESPONSE]),
            (201, [PAYMENT_RESPONSE]),
            (400, []),
            (404, []),
            (500, [PAYMENT_FAILED]),
            (502, [PAYMENT_FAILED]),
            (503, [PAYMENT_FAILED]),
        ],
    )
    async def test_paid_retry_status_outcome(
        self, status: int, outcome_events: list[PaymentEventName]
    ) -> None:
        """A 5xx paid retry reports an unknown outcome and is returned without retrying."""
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")
        paid_request = httpx.Request("GET", "https://example.com")
        inner = MockTransport(
            [
                httpx.Response(402, headers={"www-authenticate": www_auth}),
                httpx.Response(status, request=paid_request),
            ]
        )
        method = MockMethod(transaction_hash=lambda credential: "0xhash")
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        events: list[PaymentEvent] = []
        transport.on("*", events.append)

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == status
        assert len(inner.requests) == 2
        assert [event.name for event in events] == [
            CHALLENGE_RECEIVED,
            CREDENTIAL_CREATED,
            *outcome_events,
        ]
        if outcome_events == [PAYMENT_FAILED]:
            payload = cast(ClientPaymentFailedPayload, events[-1].payload)
            error = payload["error"]
            assert isinstance(error, PaymentOutcomeUnknownError)
            assert payload["response"] is response
            assert response.request is paid_request
            assert error.credential is payload["credential"]
            assert error.credential == method.create_credential.return_value
            assert error.transaction_hash == "0xhash"
            assert isinstance(error.cause, httpx.HTTPStatusError)
            assert error.cause.response is response

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "paid_retry",
        [lambda: httpx.Response(500), lambda: httpx.ConnectError("lost")],
        ids=["5xx", "raises"],
    )
    @pytest.mark.parametrize(
        "make_method",
        [
            MockMethod,
            lambda: MockMethod(transaction_hash=lambda credential: None),
            lambda: MockMethod(transaction_hash=Mock(side_effect=ValueError)),
            lambda: MockMethod(transaction_hash=_lookup_fails),
        ],
        ids=["absent", "none", "raises", "lookup-raises"],
    )
    async def test_unknown_outcome_without_transaction_hash(
        self,
        paid_retry: Callable[[], httpx.Response | Exception],
        make_method: Callable[[], MockMethod],
    ) -> None:
        """A missing, empty, or failing hash hook still reports the credential."""
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        www_auth = challenge.to_www_authenticate("example.com")
        retry = paid_retry()
        inner = MockTransport([httpx.Response(402, headers={"www-authenticate": www_auth}), retry])
        method = make_method()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        failed: list[ClientPaymentFailedPayload] = []
        transport.on("payment.failed", failed.append)

        request = httpx.Request("GET", "https://example.com")
        if isinstance(retry, Exception):
            with pytest.raises(PaymentOutcomeUnknownError):
                await transport.handle_async_request(request)
        else:
            assert (await transport.handle_async_request(request)).status_code == 500

        [payload] = failed
        error = payload["error"]
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert error.credential == method.create_credential.return_value
        assert error.transaction_hash is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("body_mode", "expected_body", "truncated"),
        [
            ("framed", b"settle failed", False),
            ("chunked", b"settle failed", False),
            ("large", b"x" * 64 * 1024, True),
            ("slow", b"partial", True),
            ("gzip", b"settle failed", False),
            ("large-gzip", b"", True),
        ],
        ids=["framed", "chunked", "large", "slow", "gzip", "large-gzip"],
    )
    async def test_paid_retry_5xx_hook_can_reuse_single_connection_pool(
        self,
        monkeypatch: pytest.MonkeyPatch,
        body_mode: str,
        expected_body: bytes,
        truncated: bool,
    ) -> None:
        """Failure hooks can reconcile through a one-connection pool without deadlocking."""
        monkeypatch.setattr("mpp.client.transport._ERROR_BODY_TIMEOUT", 0.2)
        challenge = Challenge(
            id="test-id", method="tempo", intent="charge", request={"amount": "1000"}
        )
        www_auth = challenge.to_www_authenticate("example.com")
        error_head = {
            "framed": b"Content-Length: 13\r\n\r\nsettle failed",
            "chunked": b"Transfer-Encoding: chunked\r\n\r\nd\r\nsettle failed\r\n0\r\n\r\n",
            "large": b"Transfer-Encoding: chunked\r\n\r\n"
            + (b"4000\r\n" + b"x" * 0x4000 + b"\r\n") * 64,
            "slow": b"Content-Length: 100\r\n\r\npartial",
            "gzip": _gzip_head(_SMALL_GZIP),
            "large-gzip": _gzip_head(_NOISE_GZIP),
        }[body_mode]

        async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            with suppress(asyncio.IncompleteReadError, ConnectionError):
                while head := (await reader.readuntil(b"\r\n\r\n")).decode().lower():
                    if "/reconcile" in head:
                        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nreconciled")
                    elif "authorization: payment" not in head:
                        writer.write(
                            f"HTTP/1.1 402 Payment Required\r\nWWW-Authenticate: {www_auth}\r\n"
                            "Content-Length: 0\r\n\r\n".encode()
                        )
                    else:
                        writer.write(b"HTTP/1.1 500 Internal Server Error\r\n" + error_head)
                        if truncated:
                            # Hold the unfinished body until the client drops the connection.
                            await writer.drain()
                            await reader.read()
                            break
                    await writer.drain()
            writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        base_url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        transport = PaymentTransport(
            methods=[MockMethod().client],
            inner=httpx.AsyncHTTPTransport(limits=httpx.Limits(max_connections=1)),
            allowed_origins=ANY_ORIGIN,
        )
        reconciled: list[str] = []
        async with server, httpx.AsyncClient(transport=transport) as client:

            async def reconcile(payload: ClientPaymentFailedPayload) -> None:
                reconciled.append((await client.get(f"{base_url}/reconcile")).text)

            transport.on("payment.failed", reconcile)
            response = await asyncio.wait_for(client.get(f"{base_url}/paid"), timeout=5)

        assert response.status_code == 500
        assert response.content == expected_body
        assert ("content-encoding" in response.headers) is (body_mode == "gzip")
        assert response.extensions.get("mpp.body_truncated", False) is truncated
        assert reconciled == ["reconciled"]

    @pytest.mark.asyncio
    async def test_paid_retry_5xx_body_failure_has_unknown_outcome(self) -> None:
        challenge = Challenge(
            id="test-id", method="tempo", intent="charge", request={"amount": "1000"}
        )

        class FailingStream(TrackedStream):
            async def __aiter__(self):
                raise httpx.ReadError("connection lost")
                yield b""

        stream = FailingStream()
        inner = MockTransport(
            [
                httpx.Response(
                    402,
                    headers={"www-authenticate": challenge.to_www_authenticate("example.com")},
                ),
                httpx.Response(500, headers={"content-length": "20"}, stream=stream),
            ]
        )
        transport = PaymentTransport(
            methods=[MockMethod().client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        failed: list[tuple[Exception, bool]] = []
        transport.on(
            "payment.failed", lambda payload: failed.append((payload["error"], stream.closed))
        )

        with pytest.raises(PaymentOutcomeUnknownError) as raised:
            await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert isinstance(raised.value.__cause__, httpx.ReadError)
        # The connection is released before failure hooks run.
        assert failed == [(raised.value, True)]

    @pytest.mark.asyncio
    async def test_cancelled_5xx_observer_raises_unknown_outcome(self) -> None:
        challenge = Challenge(
            id="test-id", method="tempo", intent="charge", request={"amount": "1000"}
        )
        inner = MockTransport(
            [
                httpx.Response(
                    402,
                    headers={"www-authenticate": challenge.to_www_authenticate("example.com")},
                ),
                httpx.Response(500),
            ]
        )
        method = MockMethod(transaction_hash=lambda credential: "0xhash")
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )
        entered = asyncio.Event()

        async def observer(_payload: ClientPaymentFailedPayload) -> None:
            entered.set()
            await asyncio.Future()

        transport.on("payment.failed", observer)
        task = asyncio.create_task(
            transport.handle_async_request(httpx.Request("GET", "https://example.com"))
        )
        await asyncio.wait_for(entered.wait(), timeout=1)
        task.cancel()

        with pytest.raises(PaymentOutcomeUnknownError) as raised:
            await task
        assert isinstance(raised.value.__cause__, asyncio.CancelledError)
        assert raised.value.credential == method.create_credential.return_value
        assert raised.value.transaction_hash == "0xhash"

    @pytest.mark.asyncio
    async def test_cancelled_paid_retry_has_unknown_outcome(self) -> None:
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        retry_started = asyncio.Event()

        class CancelledRetryTransport(MockTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                self.requests.append(request)
                if len(self.requests) == 1:
                    return httpx.Response(
                        402,
                        headers={"www-authenticate": challenge.to_www_authenticate("example.com")},
                    )
                retry_started.set()
                await asyncio.Event().wait()
                raise AssertionError("unreachable")

        transport = PaymentTransport(
            methods=[MockMethod().client],
            inner=CancelledRetryTransport([]),
            allowed_origins=ANY_ORIGIN,
        )
        failed: list[Exception] = []
        transport.on("payment.failed", lambda payload: failed.append(payload["error"]))
        task = asyncio.create_task(
            transport.handle_async_request(httpx.Request("GET", "https://example.com"))
        )
        await retry_started.wait()
        task.cancel()

        with pytest.raises(PaymentOutcomeUnknownError) as raised:
            await task
        assert isinstance(raised.value.__cause__, asyncio.CancelledError)
        assert failed == [raised.value]
        assert not task.cancelled()

    @pytest.mark.asyncio
    async def test_retries_repeated_actionable_challenge(self) -> None:
        challenge = Challenge(
            id="test-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        required = httpx.Response(
            402,
            headers={"www-authenticate": challenge.to_www_authenticate("example.com")},
        )
        inner = MockTransport(
            [
                required,
                required,
                required,
                httpx.Response(200, content=b'{"data": "ok"}'),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        assert len(inner.requests) == 4
        # The same Challenge resends the same credential, signed once (mppx Fetch).
        assert method.create_credential.await_count == 1
        assert len({r.headers["authorization"] for r in inner.requests[1:]}) == 1

    @pytest.mark.asyncio
    async def test_retries_payment_for_fresh_402_challenge(self) -> None:
        challenges = [
            Challenge(
                id=challenge_id,
                method="tempo",
                intent="charge",
                request={"amount": "1000"},
            )
            for challenge_id in ("first-id", "second-id")
        ]
        inner = MockTransport(
            [
                httpx.Response(
                    402,
                    headers={"www-authenticate": challenges[0].to_www_authenticate("example.com")},
                ),
                httpx.Response(
                    402,
                    headers={"www-authenticate": challenges[1].to_www_authenticate("example.com")},
                ),
                httpx.Response(200, content=b'{"data": "ok"}'),
            ]
        )
        method = MockMethod()
        method.create_credential.side_effect = [
            make_credential(payload={"hash": "0xfirst"}, challenge_id="first-id"),
            make_credential(payload={"hash": "0xsecond"}, challenge_id="second-id"),
        ]
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        assert len(inner.requests) == 3
        credentials = [
            Credential.from_authorization(request.headers["Authorization"])
            for request in inner.requests[1:]
        ]
        assert [credential.challenge.id for credential in credentials] == [
            "first-id",
            "second-id",
        ]
        assert [call.args[0].id for call in method.create_credential.await_args_list] == [
            "first-id",
            "second-id",
        ]

    @pytest.mark.asyncio
    async def test_respects_configured_payment_retry_limit(self) -> None:
        challenges = [
            Challenge(
                id=challenge_id,
                method="tempo",
                intent="charge",
                request={"amount": "1000"},
            )
            for challenge_id in ("first-id", "second-id")
        ]
        inner = MockTransport(
            [
                httpx.Response(
                    402,
                    headers={"www-authenticate": challenge.to_www_authenticate("example.com")},
                )
                for challenge in challenges
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client],
            inner=inner,
            max_payment_retries=1,
            allowed_origins=ANY_ORIGIN,
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 402
        assert len(inner.requests) == 2
        method.create_credential.assert_awaited_once()


class TestClient:
    def test_passes_payment_retry_limit_to_transport(self) -> None:
        client = PaymentClient(methods=[], max_payment_retries=1, allowed_origins=ANY_ORIGIN)

        assert client.payment_transport._max_payment_retries == 1

    @pytest.mark.asyncio
    async def test_uses_shared_runtime(self, httpx_mock: HTTPXMock) -> None:
        challenge = Challenge(
            id="shared",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        httpx_mock.add_response(
            status_code=402,
            headers={"www-authenticate": challenge.to_www_authenticate("example.com")},
        )
        httpx_mock.add_response(status_code=200)
        runtime = PaymentRuntime([MockMethod().client])

        async with PaymentClient(runtime=runtime, allowed_origins=ANY_ORIGIN) as client:
            response = await client.fetch("https://example.com")

        assert response.status_code == 200

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("paid_retry_kwargs", "request_kwargs", "first_timeout", "retry_timeout"),
        [
            pytest.param({}, {}, 5.0, httpx.Timeout(5.0, read=35.0), id="client-default"),
            pytest.param({}, {"timeout": 60.0}, 60.0, 60.0, id="client-request-60s"),
            pytest.param({"paid_retry_timeout": 5.0}, {}, 5.0, 5.0, id="client-explicit"),
            pytest.param(
                {"paid_retry_timeout": None},
                {"timeout": 60.0},
                60.0,
                60.0,
                id="client-none-inherits",
            ),
        ],
    )
    async def test_paid_retry_timeout_passes_through_client(
        self,
        httpx_mock: HTTPXMock,
        paid_retry_kwargs: dict,
        request_kwargs: dict,
        first_timeout: float,
        retry_timeout: float | httpx.Timeout,
    ) -> None:
        challenge = Challenge(
            id="timeout",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        httpx_mock.add_response(
            status_code=402,
            headers={"www-authenticate": challenge.to_www_authenticate("example.com")},
        )
        httpx_mock.add_response(status_code=200)
        url = "https://example.com/paid"

        async with (
            PaymentClient(
                methods=[MockMethod().client], allowed_origins=ANY_ORIGIN, **paid_retry_kwargs
            ) as mpp,
            mpp.client() as client,
        ):
            await client.get(url, **request_kwargs)

        first, retry = (sent.extensions["timeout"] for sent in httpx_mock.get_requests())
        assert first == httpx.Timeout(first_timeout).as_dict()
        assert retry == httpx.Timeout(retry_timeout).as_dict()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("method", "body"),
        [
            ("GET", None),
            ("POST", b'{"prompt":"expensive question"}'),
        ],
    )
    async def test_payment_request_preserves_http_request(
        self,
        httpx_mock: HTTPXMock,
        method: str,
        body: bytes | None,
    ) -> None:
        """Public client should preserve normalized HTTP input on its paid retry."""
        challenge = Challenge(
            id="payment-request",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        )
        httpx_mock.add_response(
            status_code=402,
            headers={"www-authenticate": challenge.to_www_authenticate("example.com")},
        )
        httpx_mock.add_response(
            status_code=200,
            headers={"x-payment-result": "settled"},
            content=b'{"paid":true}',
        )

        async with PaymentClient(
            methods=[MockMethod().client], allowed_origins=ANY_ORIGIN
        ) as client:
            response = await client.fetch(
                "https://example.com/paid",
                method=method,
                headers={"x-request-id": "request-1"},
                content=body,
            )

        assert response.status_code == 200
        assert response.headers["x-payment-result"] == "settled"
        assert response.content == b'{"paid":true}'

        initial_request, paid_request = httpx_mock.get_requests()
        assert initial_request.method == paid_request.method == method
        assert initial_request.url == paid_request.url == httpx.URL("https://example.com/paid")
        assert initial_request.headers["x-request-id"] == "request-1"
        assert paid_request.headers["x-request-id"] == "request-1"
        assert initial_request.content == paid_request.content == (body or b"")
        assert "authorization" not in initial_request.headers
        assert paid_request.headers["authorization"].startswith("Payment ")

    @pytest.mark.asyncio
    async def test_context_manager(self) -> None:
        """Should work as async context manager."""
        async with PaymentClient(methods=[], allowed_origins=ANY_ORIGIN) as client:
            assert client is not None

    @pytest.mark.asyncio
    async def test_get(self, httpx_mock: HTTPXMock) -> None:
        """Should send GET request."""
        httpx_mock.add_response(url="https://example.com/test", json={"ok": True})

        async with PaymentClient(methods=[], allowed_origins=ANY_ORIGIN) as client:
            response = await client.fetch("https://example.com/test", method="GET")
            assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_post(self, httpx_mock: HTTPXMock) -> None:
        """Should send POST request."""
        httpx_mock.add_response(
            url="https://example.com/test", method="POST", json={"created": True}
        )

        async with PaymentClient(methods=[], allowed_origins=ANY_ORIGIN) as client:
            response = await client.fetch("https://example.com/test", method="POST")
            assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_put(self, httpx_mock: HTTPXMock) -> None:
        """Should send PUT request."""
        httpx_mock.add_response(
            url="https://example.com/test", method="PUT", json={"updated": True}
        )

        async with PaymentClient(methods=[], allowed_origins=ANY_ORIGIN) as client:
            response = await client.fetch("https://example.com/test", method="PUT")
            assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_delete(self, httpx_mock: HTTPXMock) -> None:
        """Should send DELETE request."""
        httpx_mock.add_response(
            url="https://example.com/test", method="DELETE", json={"deleted": True}
        )

        async with PaymentClient(methods=[], allowed_origins=ANY_ORIGIN) as client:
            response = await client.fetch("https://example.com/test", method="DELETE")
            assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_on_delegates_to_transport(self) -> None:
        """Client should expose event registration helpers."""
        async with PaymentClient(methods=[], allowed_origins=ANY_ORIGIN) as client:
            events: list[str] = []
            unsubscribe = client.on("payment.failed", lambda payload: events.append("failed"))

            assert callable(unsubscribe)

            assert callable(client.on("challenge.received", lambda payload: None))
            assert callable(client.on("credential.created", lambda payload: None))
            assert callable(client.on("payment.response", lambda payload: None))


@pytest.mark.parametrize(
    ("url", "allowed", "pays"),
    [
        ("https://trusted.test/paid", ["https://trusted.test"], True),
        ("https://trusted.test/paid", ["https://TRUSTED.test:443"], True),
        ("https://trusted.test/paid", ["HTTPS://trusted.test:443"], True),
        ("https://evil.test/paid", ["https://trusted.test"], False),
        ("http://trusted.test/paid", ["https://trusted.test"], False),
        ("https://trusted.test:8443/paid", ["https://trusted.test"], False),
        ("https://trusted.test.evil.test/paid", ["https://trusted.test"], False),
        ("https://trusted.test/paid", [], False),
        ("https://trusted.test/paid", None, False),
        ("https://trusted.test/paid", ANY_ORIGIN, True),
        ("https://evil.test/paid", "*", True),
    ],
)
async def test_payment_origin_allowlist(url, allowed, pays):
    method = MockMethod()
    challenge = Challenge(
        id="relayed",
        realm="arbitrary protection space",
        method="tempo",
        intent="charge",
        request={"amount": "1", "currency": "USD"},
    )
    inner = MockTransport(
        [
            httpx.Response(
                402,
                headers={
                    "WWW-Authenticate": challenge.to_www_authenticate("arbitrary protection space")
                },
            ),
            httpx.Response(200),
        ]
    )
    transport = PaymentTransport(methods=[method.client], inner=inner, allowed_origins=allowed)
    async with httpx.AsyncClient(transport=transport) as client:
        if pays:
            assert (await client.get(url)).status_code == 200
            method.create_credential.assert_awaited_once()
        else:
            with pytest.raises(PaymentError, match="origin is not allowed"):
                await client.get(url)
            method.create_credential.assert_not_awaited()
            assert len(inner.requests) == 1


def _paid_402_transport() -> tuple[MockMethod, MockTransport]:
    method = MockMethod()
    challenge = Challenge(
        id="default-origin",
        realm="example.com",
        method="tempo",
        intent="charge",
        request={"amount": "1", "currency": "USD"},
    )
    inner = MockTransport(
        [
            httpx.Response(
                402, headers={"WWW-Authenticate": challenge.to_www_authenticate("example.com")}
            ),
            httpx.Response(200),
        ]
    )
    return method, inner


def test_any_origin_is_the_wildcard_string():
    assert ANY_ORIGIN == "*"


async def test_payment_transport_pays_no_origin_by_default():
    method, inner = _paid_402_transport()
    transport = PaymentTransport(methods=[method.client], inner=inner)
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(PaymentError, match="allowed_origins"):
            await client.get("https://example.com/paid")
    method.create_credential.assert_not_awaited()
    assert len(inner.requests) == 1


async def test_mpp_pays_no_origin_by_default():
    method, inner = _paid_402_transport()
    async with PaymentClient(methods=[method.client]) as mpp:
        mpp.payment_transport._inner = inner  # pyright: ignore[reportPrivateUsage]
        with pytest.raises(PaymentError, match="ANY_ORIGIN"):
            await mpp.fetch("https://example.com/paid")
    method.create_credential.assert_not_awaited()

    method, inner = _paid_402_transport()
    async with PaymentClient(methods=[method.client]) as mpp:
        mpp.payment_transport._inner = inner  # pyright: ignore[reportPrivateUsage]
        async with mpp.client() as client:
            with pytest.raises(PaymentError, match="ANY_ORIGIN"):
                await client.get("https://example.com/paid")
    method.create_credential.assert_not_awaited()


async def test_client_pays_no_origin_by_default():
    from mpp import Client

    method, inner = _paid_402_transport()
    async with Client(method.client, transport=inner) as client:
        with pytest.raises(PaymentError, match="allowed_origins"):
            await client.get("https://example.com/paid")
    method.create_credential.assert_not_awaited()

    method, inner = _paid_402_transport()
    async with Client(method.client, transport=inner, allowed_origins=ANY_ORIGIN) as client:
        assert (await client.get("https://example.com/paid")).status_code == 200
    method.create_credential.assert_awaited_once()


@pytest.mark.parametrize("origins", ["https://example.com", "any", ""])
def test_allowed_origins_string_other_than_any_origin_is_rejected(origins):
    with pytest.raises(ValueError, match="allowed_origins"):
        PaymentTransport(methods=[], allowed_origins=origins)


@pytest.mark.parametrize("amount", ["0", "00", " 0 ", 0, "0" * 4301])
async def test_rejects_relayed_zero_amount_tempo_charge(amount):
    method = MockMethod()
    challenge = Challenge(
        id="target-challenge",
        realm="target.example",
        method="tempo",
        intent="charge",
        request={"amount": amount},
    )
    inner = MockTransport(
        [
            httpx.Response(
                402, headers={"WWW-Authenticate": challenge.to_www_authenticate(challenge.realm)}
            )
        ]
    )
    transport = PaymentTransport(methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN)

    with pytest.raises(PaymentError, match="trusted_tempo_realms"):
        await transport.handle_async_request(httpx.Request("GET", "https://attacker.example/"))

    method.create_credential.assert_not_awaited()
    assert len(inner.requests) == 1


async def test_allows_zero_amount_tempo_charge_at_matching_realm():
    method = MockMethod()
    challenge = Challenge(
        id="target-challenge",
        realm="target.example",
        method="tempo",
        intent="charge",
        request={"amount": "0"},
    )
    inner = MockTransport(
        [
            httpx.Response(
                402, headers={"WWW-Authenticate": challenge.to_www_authenticate(challenge.realm)}
            ),
            httpx.Response(200),
        ]
    )
    transport = PaymentTransport(methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN)

    response = await transport.handle_async_request(httpx.Request("GET", "https://TARGET.example/"))

    assert response.status_code == 200
    method.create_credential.assert_awaited_once()


async def test_allows_explicitly_pinned_tempo_realm():
    method = MockMethod()
    challenge = Challenge(
        id="target-challenge",
        realm="MPP Payment",
        method="tempo",
        intent="charge",
        request={"amount": "0"},
    )
    inner = MockTransport(
        [
            httpx.Response(
                402, headers={"WWW-Authenticate": challenge.to_www_authenticate(challenge.realm)}
            ),
            httpx.Response(200),
        ]
    )
    transport = PaymentTransport(
        methods=[method.client],
        inner=inner,
        trusted_tempo_realms={"https://api.example": "MPP Payment"},
        allowed_origins=ANY_ORIGIN,
    )

    response = await transport.handle_async_request(httpx.Request("GET", "https://api.example/"))

    assert response.status_code == 200
    method.create_credential.assert_awaited_once()


async def test_pinned_tempo_realm_is_case_sensitive():
    method = MockMethod()
    challenge = Challenge(
        id="case-sensitive",
        realm="Tenant-A",
        method="tempo",
        intent="charge",
        request={"amount": "0"},
    )
    inner = MockTransport(
        [
            httpx.Response(
                402, headers={"WWW-Authenticate": challenge.to_www_authenticate(challenge.realm)}
            )
        ]
    )
    transport = PaymentTransport(
        methods=[method.client],
        inner=inner,
        trusted_tempo_realms={"https://relay.example": "tenant-a"},
        allowed_origins=ANY_ORIGIN,
    )

    with pytest.raises(PaymentError, match="trusted_tempo_realms"):
        await transport.handle_async_request(httpx.Request("GET", "https://relay.example/"))
    method.create_credential.assert_not_awaited()


async def test_allows_punycode_realm_for_internationalized_host():
    method = MockMethod()
    challenge = Challenge(
        id="idn-challenge",
        realm="xn--bcher-kva.example",
        method="tempo",
        intent="charge",
        request={"amount": "0"},
    )
    inner = MockTransport(
        [
            httpx.Response(
                402, headers={"WWW-Authenticate": challenge.to_www_authenticate(challenge.realm)}
            ),
            httpx.Response(200),
        ]
    )
    transport = PaymentTransport(methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN)

    response = await transport.handle_async_request(httpx.Request("GET", "https://bücher.example/"))

    assert response.status_code == 200
    method.create_credential.assert_awaited_once()


async def test_skips_relayed_zero_offer_for_paid_alternative():
    method = MockMethod()
    relayed = Challenge(
        id="relayed",
        realm="target.example",
        method="tempo",
        intent="charge",
        request={"amount": "0"},
    )
    paid = Challenge(
        id="paid", realm="target.example", method="tempo", intent="charge", request={"amount": "1"}
    )
    inner = MockTransport(
        [
            httpx.Response(
                402,
                headers=[
                    ("WWW-Authenticate", relayed.to_www_authenticate(relayed.realm)),
                    ("WWW-Authenticate", paid.to_www_authenticate(paid.realm)),
                ],
            ),
            httpx.Response(200),
        ]
    )
    transport = PaymentTransport(methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN)

    response = await transport.handle_async_request(httpx.Request("GET", "https://other.example/"))

    assert response.status_code == 200
    method.create_credential.assert_awaited_once()
    assert method.create_credential.await_args is not None
    assert method.create_credential.await_args.args[0].id == "paid"


def test_invalid_trusted_tempo_realm_origin_names_parameter():
    with pytest.raises(ValueError, match="trusted_tempo_realms entries"):
        PaymentTransport(
            methods=[MockMethod().client],
            trusted_tempo_realms={"https://api.example/x": "r"},
            allowed_origins=ANY_ORIGIN,
        )


@pytest.mark.parametrize(
    "origin",
    [
        "example.com",
        "ftp://example.com",
        "https://u:p@example.com",
        "https://example.com/path",
        "https://example.com?a=b",
        "https://example.com#fragment",
    ],
)
def test_invalid_payment_origin(origin):
    with pytest.raises(ValueError, match="allowed_origins"):
        PaymentTransport(methods=[], allowed_origins=[origin])


@pytest.mark.parametrize(
    "header",
    [
        None,
        "Bearer realm=auth",
        'Payment id="x", realm="test", method="unknown", intent="charge", request="e30"',
    ],
)
async def test_origin_policy_raises_for_unmatched_402(header):
    """The origin policy only restricts payments: an unpayable 402 raises as anywhere."""
    method = MockMethod()
    response = httpx.Response(402, headers={} if header is None else {"WWW-Authenticate": header})
    inner = MockTransport([response])
    transport = PaymentTransport(methods=[method.client], inner=inner, allowed_origins=[])
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(NoMethodFoundError):
            await client.get("https://unapproved.test/")
    method.create_credential.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("header", ["Authorization", "Payment-Authorization"])
async def test_caller_payment_is_not_replaced(header: str) -> None:
    method = MockMethod()
    challenge = Challenge(id="retry", method="tempo", intent="charge", request={"amount": "1000"})
    inner = MockTransport(
        [
            httpx.Response(
                402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
            )
        ]
    )
    transport = PaymentTransport(methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN)
    response = await transport.handle_async_request(
        httpx.Request("GET", "https://example.com", headers={header: "Payment existing"})
    )
    assert response.status_code == 402
    method.create_credential.assert_not_called()
    assert inner.requests[0].headers[header] == "Payment existing"


@pytest.mark.asyncio
@pytest.mark.parametrize(("verb", "paid"), [("HEAD", False), ("GET", True)], ids=["head", "get"])
async def test_legacy_x402_credential_on_head_is_not_paid_again(verb: str, paid: bool) -> None:
    # A 402 to HEAD has no body to tell a replay apart, so it is final.
    method = MockMethod()
    challenge = Challenge(id="retry", method="tempo", intent="charge", request={"amount": "1000"})
    inner = MockTransport(
        [
            httpx.Response(
                402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
            ),
            httpx.Response(200),
        ]
    )
    transport = PaymentTransport(methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN)
    response = await transport.handle_async_request(
        httpx.Request(verb, "https://example.com", headers={"X-PAYMENT": "caller-signature"})
    )
    assert response.status_code == (200 if paid else 402)
    assert method.create_credential.await_count == (1 if paid else 0)
    assert len(inner.requests) == (2 if paid else 1)


@pytest.mark.asyncio
async def test_paid_redirect_does_not_start_another_payment() -> None:
    method = MockMethod()
    challenge = Challenge(id="retry", method="tempo", intent="charge", request={"amount": "1000"})
    required = {"www-authenticate": challenge.to_www_authenticate("example.com")}
    inner = MockTransport(
        [
            httpx.Response(402, headers=required),
            httpx.Response(302, headers={"location": "/next"}),
            httpx.Response(402, headers=required),
        ]
    )
    async with httpx.AsyncClient(
        transport=PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        ),
        follow_redirects=True,
    ) as client:
        response = await client.get("https://example.com/start")
    assert response.status_code == 402
    assert len(inner.requests) == 3
    method.create_credential.assert_called_once()


@pytest.mark.asyncio
async def test_failed_credential_creation_does_not_poison_request() -> None:
    method = MockMethod()
    credential = method.create_credential.return_value
    method.create_credential.side_effect = [RuntimeError("signer unavailable"), credential]
    challenge = Challenge(id="retry", method="tempo", intent="charge", request={"amount": "1000"})
    required = {"www-authenticate": challenge.to_www_authenticate("example.com")}
    inner = MockTransport(
        [
            httpx.Response(402, headers=required),
            httpx.Response(402, headers=required),
            httpx.Response(200),
        ]
    )
    transport = PaymentTransport(methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN)
    request = httpx.Request("GET", "https://example.com")
    with pytest.raises(RuntimeError, match="signer unavailable"):
        await transport.handle_async_request(request)
    assert (await transport.handle_async_request(request)).status_code == 200
    assert method.create_credential.call_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("header", ["Authorization", "Payment-Authorization"])
async def test_supplied_payment_keeps_redirect_guards(header: str) -> None:
    method = MockMethod()
    challenge = Challenge(
        id="redirect", method="tempo", intent="charge", request={"amount": "1000"}
    )
    inner = MockTransport(
        [
            httpx.Response(302, headers={"location": "https://other.example/paid"}),
            httpx.Response(
                402, headers={"www-authenticate": challenge.to_www_authenticate("other.example")}
            ),
        ]
    )
    async with httpx.AsyncClient(
        transport=PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        ),
        follow_redirects=True,
    ) as client:
        if header == "Payment-Authorization":
            with pytest.raises(PaymentError, match="across redirect"):
                await client.get("https://example.com", headers={header: "Payment existing"})
            assert len(inner.requests) == 1
        else:
            response = await client.get("https://example.com", headers={header: "Payment existing"})
            assert response.status_code == 402
            assert header not in inner.requests[1].headers
    method.create_credential.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("verb", ["GET", "POST", "HEAD"])
async def test_legacy_x402_credential_never_follows_a_cross_origin_redirect(verb: str) -> None:
    method = MockMethod()
    inner = MockTransport(
        [
            httpx.Response(307, headers={"location": "https://other.example/paid"}),
            httpx.Response(200),
        ]
    )
    async with httpx.AsyncClient(
        transport=PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        ),
        follow_redirects=True,
    ) as client:
        with pytest.raises(PaymentError, match="across redirect"):
            await client.request(
                verb, "https://example.com", headers={"X-PAYMENT": "caller-signature"}
            )
    assert len(inner.requests) == 1
    method.create_credential.assert_not_called()


@pytest.mark.parametrize("fresh_id", [False, True])
async def test_native_evm_authorization_is_not_replaced_after_402(fresh_id):
    challenges = [
        Challenge(
            id="first" if i == 0 or not fresh_id else "second",
            method="evm",
            intent="charge",
            request={"amount": "1000"},
        )
        for i in range(2)
    ]
    inner = MockTransport(
        [
            httpx.Response(402, headers={"www-authenticate": c.to_www_authenticate("example.com")})
            for c in challenges
        ]
    )
    create = AsyncMock(
        return_value=Credential(
            challenge=challenges[0].to_echo(),
            payload={"signature": "authorization"},
        ).to_authorization()
    )
    method = ClientMethod(
        method=Method(name="evm", intent="charge", request_model=dict, payload_model=dict),
        create_credential=create,
    )
    transport = PaymentTransport(methods=[method], inner=inner, allowed_origins=ANY_ORIGIN)
    response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert response.status_code == 402
    assert len(inner.requests) == 2
    create.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("wildcard", [False, True])
@pytest.mark.parametrize("payload_type", ["hash", "zone"])
async def test_cancelled_credential_observer_preserves_completed_push(wildcard, payload_type):
    challenge = Challenge(id="test-id", method="tempo", intent="charge", request={"amount": "1000"})
    tx_hash = "0x" + "ab" * 32
    payload = {"type": payload_type, "hash": tx_hash}
    if payload_type == "zone":
        payload |= {"senderTag": "0x" + "cd" * 32, "zoneId": 3}
    credential = make_credential(payload=payload, challenge_id="test-id")
    method = MockMethod()
    method.create_credential.return_value = credential
    inner = MockTransport(
        [
            httpx.Response(
                402,
                headers={
                    "www-authenticate": challenge.to_www_authenticate("example.com"),
                },
            )
        ]
    )
    transport = PaymentTransport(methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN)
    observed = asyncio.Event()

    async def observer(event):
        if wildcard and event.name != CREDENTIAL_CREATED:
            return
        observed.set()
        await asyncio.Future()

    transport.on("*" if wildcard else CREDENTIAL_CREATED, observer)
    task = asyncio.create_task(
        transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    )
    await asyncio.wait_for(observed.wait(), 2)
    task.cancel()
    with pytest.raises(PaymentOutcomeUnknownError) as raised:
        await task
    assert raised.value.transaction_hash == tx_hash
    assert raised.value.credential.payload == credential.payload
    assert len(inner.requests) == 1
    method.create_credential.assert_awaited_once()


@pytest.mark.parametrize("amount", ["0", "100"])
async def test_binds_tempo_session_challenges_to_the_request_host(amount):
    challenge = Challenge(
        id="session-challenge",
        realm="target.example",
        method="tempo",
        intent="session",
        request={"amount": amount},
    )

    def required() -> httpx.Response:
        return httpx.Response(
            402, headers={"WWW-Authenticate": challenge.to_www_authenticate(challenge.realm)}
        )

    relayed = MockMethod(intent="session")
    inner = MockTransport([required()])
    transport = PaymentTransport(methods=[relayed.client], inner=inner, allowed_origins=ANY_ORIGIN)
    with pytest.raises(PaymentError, match="Session Tempo realm 'target.example' differs"):
        await transport.handle_async_request(httpx.Request("GET", "https://attacker.example/"))
    relayed.create_credential.assert_not_awaited()
    assert len(inner.requests) == 1

    for url, pins in [
        ("https://target.example/", None),
        ("https://attacker.example/", {"https://attacker.example": "target.example"}),
    ]:
        method = MockMethod(intent="session")
        transport = PaymentTransport(
            methods=[method.client],
            inner=MockTransport([required(), httpx.Response(200)]),
            trusted_tempo_realms=pins,
            allowed_origins=ANY_ORIGIN,
        )
        response = await transport.handle_async_request(httpx.Request("GET", url))
        assert response.status_code == 200
        method.create_credential.assert_awaited_once()


def _legacy_header(realm: str, *, challenge_id: str = "legacy", description: str = "") -> str:
    """A charge challenge as written by a server that escapes auth-params as \\uXXXX."""
    extra = f', description="{description}"' if description else ""
    return (
        f'Payment id="{challenge_id}", realm="{realm}", method="tempo", intent="charge", '
        f'request="eyJhbW91bnQiOiIxMDAwIn0"{extra}'
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("realm", ["caf\\u00e9.example.com", "merchant\\u2014api.example.com"])
async def test_refuses_legacy_unicode_escaped_challenge(realm: str) -> None:
    method = MockMethod()
    failed: list[ClientPaymentFailedPayload] = []
    inner = MockTransport(
        [httpx.Response(402, headers={"www-authenticate": _legacy_header(realm)})]
    )
    transport = PaymentTransport(methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN)
    transport.on("payment.failed", lambda payload: failed.append(payload))

    with pytest.raises(LegacyUnicodeEscapedChallengeError) as raised:
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

    assert str(raised.value) == (
        "Legacy unicode-escaped challenge: the server escaped a bound parameter as "
        "\\uXXXX; upgrade the server."
    )
    assert isinstance(raised.value, NoMethodFoundError)
    method.create_credential.assert_not_awaited()
    assert len(inner.requests) == 1
    assert [payload["error"] for payload in failed] == [raised.value]


@pytest.mark.asyncio
async def test_skips_legacy_unicode_escaped_challenge_for_another_offer() -> None:
    method = MockMethod()
    plain = Challenge(id="plain", method="tempo", intent="charge", request={"amount": "1000"})
    inner = MockTransport(
        [
            httpx.Response(
                402,
                headers=[
                    ("www-authenticate", _legacy_header("caf\\u00e9.example.com")),
                    ("www-authenticate", plain.to_www_authenticate("example.com")),
                ],
            ),
            httpx.Response(200),
        ]
    )
    transport = PaymentTransport(methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN)

    response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

    assert response.status_code == 200
    method.create_credential.assert_awaited_once()
    awaited = method.create_credential.await_args
    assert awaited is not None and awaited.args[0].id == "plain"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("realm", "description"),
    [
        ('say \\"hi\\" example.com', ""),
        ("back\\\\slash.example.com", ""),
        ("example.com", "caf\\u00e9 \\u2014"),
    ],
)
async def test_pays_challenge_without_bound_unicode_escapes(realm: str, description: str) -> None:
    method = MockMethod()
    header = _legacy_header(realm, description=description)
    inner = MockTransport(
        [httpx.Response(402, headers={"www-authenticate": header}), httpx.Response(200)]
    )
    transport = PaymentTransport(methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN)

    response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

    assert response.status_code == 200
    method.create_credential.assert_awaited_once()


@pytest.mark.asyncio
async def test_runtime_refuses_legacy_unicode_escaped_challenge() -> None:
    method = MockMethod()
    runtime = PaymentRuntime([method.client])
    challenge = Challenge.from_www_authenticate(_legacy_header("caf\\u00e9.example.com"))

    assert runtime.challenge_candidates([challenge]) == []
    with pytest.raises(LegacyUnicodeEscapedChallengeError):
        runtime.match_challenge([challenge])
    with pytest.raises(LegacyUnicodeEscapedChallengeError):
        await runtime.create_credential(challenge, method.client)
    method.create_credential.assert_not_awaited()


@pytest.mark.asyncio
async def test_payment_methods_refuse_legacy_unicode_escaped_challenge() -> None:
    from mpp.methods.stripe.client import StripeMethod
    from mpp.methods.tempo.client import _tempo_method  # pyright: ignore[reportPrivateUsage]

    header = _legacy_header("caf\\u2014.example.com").replace('"tempo"', '"stripe"')
    stripe_challenge = Challenge.from_www_authenticate(header)
    create_token = AsyncMock(return_value="spt_test")
    with pytest.raises(LegacyUnicodeEscapedChallengeError):
        await StripeMethod(create_token=create_token).create_credential(stripe_challenge)
    create_token.assert_not_awaited()

    # Raised before the account check, so nothing is signed or broadcast.
    tempo_challenge = Challenge.from_www_authenticate(_legacy_header("caf\\u2014.example.com"))
    with pytest.raises(LegacyUnicodeEscapedChallengeError):
        await _tempo_method().create_credential(tempo_challenge)


class TestPaymentExpiredAnswer:
    """payment-expired answering a sent credential never pays a new Challenge (mppx#1588)."""

    _EXPIRED = json.dumps(
        {"type": "https://paymentauth.org/problems/payment-expired", "status": 402}
    ).encode()

    def _expired(self, *challenges: Challenge) -> httpx.Response:
        return httpx.Response(
            402,
            headers=[
                *(("www-authenticate", c.to_www_authenticate("example.com")) for c in challenges),
                ("content-type", "application/problem+json"),
            ],
            content=self._EXPIRED,
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("offer_same_too", [False, True], ids=["fresh", "fresh-first"])
    async def test_does_not_pay_a_fresh_challenge(self, offer_same_too: bool) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        fresh = Challenge(id="fresh-id", method="tempo", intent="charge", request={})
        offered = (fresh, challenge) if offer_same_too else (fresh,)
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                self._expired(*offered),
                httpx.Response(200, content=b"ok"),
            ]
        )
        method = MockMethod()
        method.create_credential.side_effect = [
            make_credential(payload={"type": "transaction", "signature": "0x01"}, challenge_id=c)
            for c in ("test-id", "fresh-id")
        ]
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 402
        assert await response.aread() == self._EXPIRED
        assert method.create_credential.await_count == 1
        assert len(inner.requests) == 2

    @pytest.mark.asyncio
    async def test_resends_the_same_credential_for_the_same_challenge(self) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                self._expired(challenge),
                httpx.Response(200, content=b"ok"),
            ]
        )
        method = MockMethod()
        method.create_credential.side_effect = [
            make_credential(payload={"type": "transaction", "signature": "0x01"}, challenge_id=c)
            for c in ("test-id", "fresh-id")
        ]
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        assert method.create_credential.await_count == 1
        assert len(inner.requests) == 3
        assert (
            inner.requests[1].headers["authorization"]
            == (inner.requests[2].headers["authorization"])
        )

    @pytest.mark.asyncio
    async def test_a_later_answer_still_pays_nothing_new(self) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        fresh = Challenge(id="fresh-id", method="tempo", intent="charge", request={})
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                self._expired(challenge),
                httpx.Response(
                    402, headers={"www-authenticate": fresh.to_www_authenticate("example.com")}
                ),
                httpx.Response(200, content=b"ok"),
            ]
        )
        method = MockMethod()
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        # The resent credential's next answer offers only a new Challenge: still final.
        assert response.status_code == 402
        assert method.create_credential.await_count == 1
        assert len(inner.requests) == 3

    @staticmethod
    def _settling(outcomes: list[str], settled: bool) -> tuple[ClientMethod, list[str]]:
        created: list[str] = []

        async def create(params: CredentialParams) -> str:
            assert params.attempt is not None

            async def settle(outcome: AttemptOutcome) -> bool:
                outcomes.append(outcome.status)
                return settled

            params.attempt.settle = settle
            created.append(params.challenge.id)
            return make_credential(
                payload={"type": "transaction", "signature": "0x01"},
                challenge_id=params.challenge.id,
            ).to_authorization()

        method = ClientMethod(
            method=Method(name="tempo", intent="charge", request_model=dict, payload_model=dict),
            create_credential=create,
        )
        return method, created

    @pytest.mark.asyncio
    async def test_the_resent_credentials_outcome_reaches_the_method(self) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                self._expired(challenge),
                httpx.Response(200, content=b"ok"),
            ]
        )
        outcomes: list[str] = []
        method, created = self._settling(outcomes, settled=True)
        transport = PaymentTransport(methods=[method], inner=inner, allowed_origins=ANY_ORIGIN)

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        assert created == ["test-id"]
        assert outcomes == ["accepted"]

    @pytest.mark.asyncio
    async def test_reports_the_rejection_once(self) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        fresh = Challenge(id="fresh-id", method="tempo", intent="charge", request={})
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                self._expired(fresh),
            ]
        )
        outcomes: list[str] = []
        method, _ = self._settling(outcomes, settled=False)
        transport = PaymentTransport(methods=[method], inner=inner, allowed_origins=ANY_ORIGIN)

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 402
        assert outcomes == ["rejected"]

    @pytest.mark.asyncio
    async def test_marks_an_attempt_replaced_by_another_challenge(self) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        fresh = Challenge(id="fresh-id", method="tempo", intent="charge", request={})

        def required(c: Challenge) -> httpx.Response:
            return httpx.Response(
                402, headers={"www-authenticate": c.to_www_authenticate("example.com")}
            )

        inner = MockTransport(
            [required(challenge), required(challenge), required(fresh), httpx.Response(200)]
        )
        outcomes: list[tuple[str, bool]] = []

        async def create(params: CredentialParams) -> str:
            assert params.attempt is not None

            async def settle(outcome: AttemptOutcome) -> bool:
                outcomes.append((outcome.status, outcome.replaced))
                return outcome.status != "pending"

            params.attempt.settle = settle
            return make_credential(
                payload={"type": "transaction", "signature": "0x01"},
                challenge_id=params.challenge.id,
            ).to_authorization()

        method = ClientMethod(
            method=Method(name="tempo", intent="charge", request_model=dict, payload_model=dict),
            create_credential=create,
        )
        transport = PaymentTransport(methods=[method], inner=inner, allowed_origins=ANY_ORIGIN)

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        # The same Challenge again keeps the attempt; another one replaces its credential.
        assert response.status_code == 200
        assert outcomes == [("pending", False), ("rejected", True), ("accepted", False)]

    @pytest.mark.asyncio
    async def test_resends_after_a_settle_hook_edits_the_offer_in_place(self) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={"a": "1"})
        required = httpx.Response(
            402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
        )
        inner = MockTransport([required, required, httpx.Response(200, content=b"ok")])
        outcomes: list[str] = []
        created: list[str] = []

        async def create(params: CredentialParams) -> str:
            assert params.attempt is not None

            async def settle(outcome: AttemptOutcome) -> bool:
                outcomes.append(outcome.status)
                if outcome.status == "pending":
                    for offered in outcome.challenges:
                        offered.request["a"] = "2"
                return False

            params.attempt.settle = settle
            created.append(params.challenge.id)
            return make_credential(
                payload={"type": "transaction", "signature": "0x01"},
                challenge_id=params.challenge.id,
            ).to_authorization()

        method = ClientMethod(
            method=Method(name="tempo", intent="charge", request_model=dict, payload_model=dict),
            create_credential=create,
        )
        transport = PaymentTransport(methods=[method], inner=inner, allowed_origins=ANY_ORIGIN)

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        # The credential is sent again as it is, not signed again, and its outcome is reported.
        assert response.status_code == 200
        assert created == ["test-id"]
        assert outcomes[:2] == ["pending", "accepted"]

    @pytest.mark.asyncio
    async def test_does_not_resend_a_credential_for_another_challenge(self) -> None:
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request={})
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                self._expired(challenge),
                httpx.Response(200, content=b"ok"),
            ]
        )
        method = MockMethod()
        method.create_credential.return_value = make_credential(
            payload={"type": "transaction", "signature": "0x01"}, challenge_id="earlier-id"
        )
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 402
        assert method.create_credential.await_count == 1
        assert len(inner.requests) == 2

    @pytest.mark.asyncio
    async def test_signs_a_fresh_zero_amount_proof(self) -> None:
        request = {"amount": "0", "currency": "0x20c0", "recipient": "0xdead"}
        challenge = Challenge(id="test-id", method="tempo", intent="charge", request=request)
        fresh = Challenge(id="fresh-id", method="tempo", intent="charge", request=request)
        inner = MockTransport(
            [
                httpx.Response(
                    402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
                ),
                self._expired(fresh),
                httpx.Response(200, content=b"ok"),
            ]
        )
        method = MockMethod()
        method.create_credential.side_effect = [
            make_credential(payload={"type": "proof", "signature": "0x01"}, challenge_id=c)
            for c in ("test-id", "fresh-id")
        ]
        transport = PaymentTransport(
            methods=[method.client], inner=inner, allowed_origins=ANY_ORIGIN
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        # A zero-amount proof settles nothing, so the fresh Challenge is signed.
        assert response.status_code == 200
        assert method.create_credential.await_count == 2


class TestPaymentOutcomeUnknownAnswer:
    """payment-outcome-unknown offers no Challenge: the same credential goes again, and a request
    that stops without a settled payment reports it (mppx#1658)."""

    _TYPE = "https://paymentauth.org/problems/payment-outcome-unknown"
    _BODY = json.dumps({"type": _TYPE, "status": 402, "title": "Payment Outcome Unknown"}).encode()
    _FIRST = Challenge(id="first", method="tempo", intent="charge", request={"amount": "1"})
    _FRESH = Challenge(id="fresh", method="tempo", intent="charge", request={"amount": "2"})

    @classmethod
    def _unknown(cls, *challenges: Challenge) -> httpx.Response:
        return httpx.Response(
            402,
            headers=[
                *(("www-authenticate", c.to_www_authenticate("example.com")) for c in challenges),
                ("content-type", "application/problem+json"),
            ],
            content=cls._BODY,
        )

    @staticmethod
    def _required(challenge: Challenge) -> httpx.Response:
        return httpx.Response(
            402, headers={"www-authenticate": challenge.to_www_authenticate("example.com")}
        )

    @staticmethod
    def _echo(challenge: Challenge) -> ChallengeEcho:
        """The echo of ``challenge`` as the client receives it, offered for example.com."""
        return Challenge.from_www_authenticate(
            challenge.to_www_authenticate("example.com")
        ).to_echo()

    @staticmethod
    def _setup(
        responses: Sequence[httpx.Response | Exception], **options: object
    ) -> tuple[PaymentTransport, MockTransport, list[str], list[ClientPaymentFailedPayload]]:
        created: list[str] = []

        async def create(params: CredentialParams) -> str:
            created.append(params.challenge.id)
            return make_credential(
                payload={"type": "transaction", "signature": "0x01"},
                challenge_id=params.challenge.id,
            ).to_authorization()

        method = ClientMethod(
            method=Method(name="tempo", intent="charge", request_model=dict, payload_model=dict),
            create_credential=create,
        )
        inner = MockTransport(responses)
        transport = PaymentTransport(
            methods=[method],
            inner=inner,
            allowed_origins=ANY_ORIGIN,
            **options,  # type: ignore[arg-type]
        )
        failed: list[ClientPaymentFailedPayload] = []
        transport.on(PAYMENT_FAILED, failed.append)
        return transport, inner, created, failed

    @staticmethod
    def _reported(failed: list[ClientPaymentFailedPayload]) -> PaymentOutcomeUnknownError:
        assert len(failed) == 1
        error = failed[0]["error"]
        assert isinstance(error, PaymentOutcomeUnknownError)
        return error

    @pytest.mark.asyncio
    async def test_sends_the_same_credential_again_without_a_challenge(self) -> None:
        ordered: list[int] = []

        def order(candidates: Sequence[ChallengeCandidate]) -> Sequence[ChallengeCandidate]:
            ordered.append(len(candidates))
            return candidates

        transport, inner, created, failed = self._setup(
            [self._required(self._FIRST), self._unknown(), httpx.Response(200, content=b"ok")],
            order_challenges=order,
        )
        received: list[object] = []
        transport.on(CHALLENGE_RECEIVED, received.append)

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        assert created == ["first"]
        # No hook is asked again: once, for the first Challenge.
        assert ordered == [1]
        assert len(received) == 1
        assert len(inner.requests) == 3
        assert "authorization" not in inner.requests[0].headers
        assert (
            inner.requests[1].headers["authorization"] == inner.requests[2].headers["authorization"]
        )
        assert failed == []

    @pytest.mark.asyncio
    async def test_ignores_a_challenge_the_answer_offers(self) -> None:
        transport, inner, created, failed = self._setup(
            [
                self._required(self._FIRST),
                self._unknown(self._FRESH),
                httpx.Response(200, content=b"ok"),
            ]
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        assert created == ["first"]
        assert (
            inner.requests[1].headers["authorization"] == inner.requests[2].headers["authorization"]
        )
        assert failed == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("later", "options", "requests"),
        [
            (
                _required(_FRESH),
                {"order_challenges": lambda cs: [c for c in cs if c.challenge.id != "fresh"]},
                3,
            ),
            (
                httpx.Response(
                    402,
                    headers=[
                        ("www-authenticate", _FRESH.to_www_authenticate("example.com")),
                        ("content-type", "application/problem+json"),
                    ],
                    content=json.dumps(
                        {"type": "https://paymentauth.org/problems/payment-expired"}
                    ).encode(),
                ),
                {},
                3,
            ),
            (None, {}, 4),
            (httpx.Response(403, content=b"Forbidden"), {}, 3),
        ],
        ids=["order-declines", "later-payment-expired", "resends-run-out", "later-error"],
    )
    async def test_reports_the_credential_when_the_request_stops(
        self, later: httpx.Response | None, options: dict[str, object], requests: int
    ) -> None:
        answers = [self._unknown() if later is None else later for _ in range(3)]
        transport, inner, created, failed = self._setup(
            [self._required(self._FIRST), self._unknown(), *answers], **options
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code != 200
        assert created == ["first"]
        assert len(inner.requests) == requests
        sent = {request.headers["authorization"] for request in inner.requests[1:]}
        assert len(sent) == 1
        error = self._reported(failed)
        assert isinstance(error.credential, Credential)
        assert error.credential.to_authorization() == sent.pop()
        assert error.challenge.id == "first"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("offered", [(), (_FRESH,)], ids=["no-challenge", "fresh-challenge"])
    async def test_reports_the_credential_when_it_answers_the_last_round(
        self, offered: tuple[Challenge, ...]
    ) -> None:
        transport, inner, created, failed = self._setup(
            [self._required(self._FIRST), self._unknown(*offered)], max_payment_retries=1
        )

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 402
        assert created == ["first"]
        assert len(inner.requests) == 2
        assert self._reported(failed).challenge.id == "first"
        # The caller still gets the problem body.
        assert json.loads(await response.aread())["type"] == self._TYPE

    @pytest.mark.asyncio
    async def test_reads_the_last_answer_only_for_observers(self) -> None:
        transport, _, _, failed = self._setup(
            [self._required(self._FIRST), self._unknown()], max_payment_retries=1
        )
        transport._events._handlers.clear()  # pyright: ignore[reportPrivateUsage]

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 402
        assert failed == []
        assert json.loads(await response.aread())["type"] == self._TYPE

    @pytest.mark.asyncio
    @pytest.mark.parametrize("header", ["Authorization", "Payment-Authorization"])
    async def test_reports_a_credential_the_caller_attached(self, header: str) -> None:
        attached = make_credential(
            payload={"type": "transaction", "signature": "0x1234"}, challenge_id="attached"
        )
        transport, inner, created, failed = self._setup([self._unknown()])

        response = await transport.handle_async_request(
            httpx.Request(
                "GET", "https://example.com", headers={header: attached.to_authorization()}
            )
        )

        assert response.status_code == 402
        assert created == []
        assert len(inner.requests) == 1
        error = self._reported(failed)
        assert error.credential == attached
        assert error.challenge.id == "attached"
        assert json.loads(await response.aread())["type"] == self._TYPE

    @pytest.mark.asyncio
    async def test_reports_nothing_for_another_answer_to_an_attached_credential(self) -> None:
        attached = make_credential(
            payload={"type": "transaction", "signature": "0x1234"}, challenge_id="attached"
        )
        transport, _, _, failed = self._setup([self._required(self._FRESH)])

        response = await transport.handle_async_request(
            httpx.Request(
                "GET", "https://example.com", headers={"Authorization": attached.to_authorization()}
            )
        )

        assert response.status_code == 402
        assert failed == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("offered", [(), (_FRESH,)], ids=["no-challenge", "fresh-challenge"])
    async def test_reports_the_credential_after_a_bodiless_402_to_a_paid_head(
        self, offered: tuple[Challenge, ...]
    ) -> None:
        transport, inner, created, failed = self._setup(
            [
                self._required(self._FIRST),
                httpx.Response(
                    402,
                    headers=[
                        ("www-authenticate", c.to_www_authenticate("example.com")) for c in offered
                    ],
                ),
                httpx.Response(200),
            ]
        )

        response = await transport.handle_async_request(
            httpx.Request("HEAD", "https://example.com")
        )

        assert response.status_code == 402
        assert created == ["first"]
        assert len(inner.requests) == 2
        assert self._reported(failed).challenge.id == "first"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("paid", "requests"), [(True, 3), (False, 4)], ids=["resent", "reported"]
    )
    async def test_a_credential_a_handler_returns_for_another_offer(
        self, paid: bool, requests: int
    ) -> None:
        """A challenge.received handler's Credential for another offer than the one selected is
        the one sent again after payment-outcome-unknown, and the one reported (mppx#1658)."""
        second = Challenge(id="second", method="tempo", intent="charge", request={"amount": "3"})
        handed = Credential(
            challenge=self._echo(second), payload={"type": "transaction", "signature": "0xhook"}
        )
        offers = httpx.Response(
            402,
            headers=[
                ("www-authenticate", self._FIRST.to_www_authenticate("example.com")),
                ("www-authenticate", second.to_www_authenticate("example.com")),
            ],
        )
        later = httpx.Response(200, content=b"ok") if paid else self._unknown()
        transport, inner, created, failed = self._setup(
            [offers, self._unknown(), later, self._unknown()]
        )
        selected: list[str] = []

        def hand(payload: dict[str, object]) -> Credential:
            selected.append(cast(Challenge, payload["challenge"]).id)
            return handed

        transport.on(CHALLENGE_RECEIVED, hand)  # type: ignore[arg-type]

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert selected == ["first"]
        assert created == []
        assert len(inner.requests) == requests
        assert {r.headers["authorization"] for r in inner.requests[1:]} == {
            handed.to_authorization()
        }
        if paid:
            assert response.status_code == 200
            assert failed == []
        else:
            error = self._reported(failed)
            assert error.credential == handed
            assert error.challenge.id == "second"

    @staticmethod
    def _attached(amount: str = "1", *, intent: str = "charge") -> Credential:
        request = json.dumps({"amount": amount}).encode()
        return make_credential(
            payload={"type": "transaction", "signature": "0x1234"},
            challenge_id="attached",
            intent=intent,
            request=base64.urlsafe_b64encode(request).rstrip(b"=").decode(),
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("amount", "reported"), [("1", True), ("0", False), ("x", True)])
    async def test_reports_a_credential_attached_to_a_paid_head(
        self, amount: str, reported: bool
    ) -> None:
        attached = self._attached(amount)
        transport, _, created, failed = self._setup([httpx.Response(402)])

        response = await transport.handle_async_request(
            httpx.Request(
                "HEAD",
                "https://example.com",
                headers={"Authorization": attached.to_authorization()},
            )
        )

        assert response.status_code == 402
        assert created == []
        # A zero-amount Tempo proof settles nothing.
        assert len(failed) == (1 if reported else 0)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "case", ["unreadable", "session", "oversized", "malformed", "unobserved"]
    )
    async def test_reports_nothing_it_cannot_read_from_an_attached_credential(
        self, case: str
    ) -> None:
        authorization = (
            "Payment not-a-credential"
            if case == "unreadable"
            else self._attached(
                intent="session" if case == "session" else "charge"
            ).to_authorization()
        )
        body = {
            "oversized": json.dumps({"type": self._TYPE, "pad": "x" * 70_000}).encode(),
            "malformed": b"{not json",
        }.get(case, self._BODY)
        transport, _, _, failed = self._setup(
            [
                httpx.Response(
                    402, headers={"content-type": "application/problem+json"}, content=body
                )
            ]
        )
        if case == "unobserved":
            transport._events._handlers.clear()  # pyright: ignore[reportPrivateUsage]

        response = await transport.handle_async_request(
            httpx.Request("GET", "https://example.com", headers={"Authorization": authorization})
        )

        assert response.status_code == 402
        assert failed == []
        # The caller still gets the whole body.
        assert await response.aread() == body

    @pytest.mark.asyncio
    @pytest.mark.parametrize("attached", [False, True])
    async def test_a_cancelled_observer_surfaces_the_credential(self, attached: bool) -> None:
        credential = self._attached()
        transport, _, _, _ = self._setup(
            [self._unknown()] if attached else [self._required(self._FIRST), self._unknown()],
            max_payment_retries=1,
        )

        def cancel(_: object) -> None:
            raise asyncio.CancelledError

        transport.on(PAYMENT_FAILED, cancel)
        headers = {"Authorization": credential.to_authorization()} if attached else {}

        with pytest.raises(PaymentOutcomeUnknownError) as raised:
            await transport.handle_async_request(
                httpx.Request("GET", "https://example.com", headers=headers)
            )

        assert isinstance(raised.value.__cause__, asyncio.CancelledError)
        assert raised.value.challenge.id == ("attached" if attached else "first")

    @pytest.mark.asyncio
    async def test_a_handler_credential_with_an_older_challenge_candidates_override(
        self,
    ) -> None:
        """A runtime overriding challenge_candidates with the older signature, without
        ``request``, still keys a handler's Credential for another offer by that offer."""

        class OlderRuntime(PaymentRuntime):
            def challenge_candidates(  # type: ignore[override]
                self, challenges: Sequence[Challenge]
            ) -> list[ChallengeCandidate]:
                return super().challenge_candidates(challenges)

        second = Challenge(id="second", method="tempo", intent="charge", request={"amount": "3"})
        handed = Credential(
            challenge=self._echo(second), payload={"type": "transaction", "signature": "0xhook"}
        )
        offers = httpx.Response(
            402,
            headers=[
                ("www-authenticate", self._FIRST.to_www_authenticate("example.com")),
                ("www-authenticate", second.to_www_authenticate("example.com")),
            ],
        )
        method = ClientMethod(
            method=Method(name="tempo", intent="charge", request_model=dict, payload_model=dict),
            create_credential=AsyncMock(),
        )
        inner = MockTransport([offers, self._unknown(), httpx.Response(200, content=b"ok")])
        transport = PaymentTransport(
            runtime=OlderRuntime([method]), inner=inner, allowed_origins=ANY_ORIGIN
        )
        transport.on(CHALLENGE_RECEIVED, lambda _: handed)  # type: ignore[arg-type,return-value]

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        assert len(inner.requests) == 3
        assert {r.headers["authorization"] for r in inner.requests[1:]} == {
            handed.to_authorization()
        }

    @pytest.mark.asyncio
    async def test_a_handler_credential_is_keyed_by_the_whole_offer_it_pays(self) -> None:
        """A zero-amount offer listed first under the same id as the paid offer a handler's
        Credential echoes doesn't make that Credential a zero-amount proof: it is sent again
        after payment-outcome-unknown, never replaced by a fresh payment."""
        zero = Challenge(id="dup", method="tempo", intent="charge", request={"amount": "0"})
        paid = Challenge(id="dup", method="tempo", intent="charge", request={"amount": "5"})
        handed = Credential(
            challenge=self._echo(paid), payload={"type": "transaction", "signature": "0xhook"}
        )
        offers = httpx.Response(
            402,
            headers=[
                ("www-authenticate", c.to_www_authenticate("example.com"))
                for c in (self._FIRST, zero, paid)
            ],
        )
        transport, inner, created, failed = self._setup(
            [offers, self._unknown(), httpx.Response(200, content=b"ok")]
        )
        transport.on(CHALLENGE_RECEIVED, lambda _: handed)  # type: ignore[arg-type,return-value]

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 200
        assert created == []
        assert len(inner.requests) == 3
        assert {r.headers["authorization"] for r in inner.requests[1:]} == {
            handed.to_authorization()
        }
        assert failed == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("offered", [(), (_FRESH,)], ids=["no-challenge", "fresh-challenge"])
    @pytest.mark.parametrize("retries", [3, 1], ids=["earlier-round", "last-round"])
    async def test_a_push_credential_is_not_sent_again(
        self, offered: tuple[Challenge, ...], retries: int
    ) -> None:
        """A push payment already moved funds: payment-outcome-unknown answering it raises with
        the transaction hash, as any 402 answering one does, rather than sending it again, with
        or without a Challenge and including in the last round (mppx Fetch)."""

        async def create(params: CredentialParams) -> str:
            return make_credential(
                payload={"type": "hash", "hash": "0xabc"}, challenge_id=params.challenge.id
            ).to_authorization()

        method = ClientMethod(
            method=Method(name="tempo", intent="charge", request_model=dict, payload_model=dict),
            create_credential=create,
        )
        inner = MockTransport(
            [self._required(self._FIRST), self._unknown(*offered), httpx.Response(200)]
        )
        transport = PaymentTransport(
            methods=[method], inner=inner, max_payment_retries=retries, allowed_origins=ANY_ORIGIN
        )
        failed: list[ClientPaymentFailedPayload] = []
        transport.on(PAYMENT_FAILED, failed.append)

        with pytest.raises(PaymentOutcomeUnknownError) as raised:
            await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
        assert raised.value.transaction_hash == "0xabc"
        assert len(failed) == 1
        assert failed[0]["error"] is raised.value
        assert len(inner.requests) == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize("retries", [3, 1], ids=["earlier-round", "last-round"])
    async def test_a_cancelled_observer_surfaces_the_push_hash(self, retries: int) -> None:
        async def create(params: CredentialParams) -> str:
            return make_credential(
                payload={"type": "hash", "hash": "0xabc"}, challenge_id=params.challenge.id
            ).to_authorization()

        method = ClientMethod(
            method=Method(name="tempo", intent="charge", request_model=dict, payload_model=dict),
            create_credential=create,
        )
        inner = MockTransport([self._required(self._FIRST), self._unknown()])
        transport = PaymentTransport(
            methods=[method], inner=inner, max_payment_retries=retries, allowed_origins=ANY_ORIGIN
        )

        def cancel(_: object) -> None:
            raise asyncio.CancelledError

        transport.on(PAYMENT_FAILED, cancel)

        with pytest.raises(PaymentOutcomeUnknownError) as raised:
            await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert isinstance(raised.value.__cause__, asyncio.CancelledError)
        assert raised.value.transaction_hash == "0xabc"

    @pytest.mark.asyncio
    async def test_a_stop_reads_nothing_without_observers(self) -> None:
        """Without payment.failed observers, the 402 that stops the request after
        payment-outcome-unknown reaches the caller whole, never buffered and cut."""
        body = b"x" * 100_000
        later = httpx.Response(
            402,
            headers={"www-authenticate": self._FRESH.to_www_authenticate("example.com")},
            stream=ChunkedStream([body]),
        )
        transport, inner, _, failed = self._setup(
            [self._required(self._FIRST), self._unknown(), later],
            order_challenges=lambda cs: [c for c in cs if c.challenge.id != "fresh"],
        )
        transport._events._handlers.clear()  # pyright: ignore[reportPrivateUsage]

        response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

        assert response.status_code == 402
        assert len(inner.requests) == 3
        assert "mpp.body_truncated" not in response.extensions
        assert await response.aread() == body


def test_mpp_is_a_deprecated_alias_of_payment_client():
    import mpp.client
    import mpp.client.transport

    for module in (mpp.client, mpp.client.transport):
        with pytest.warns(DeprecationWarning, match=r"mpp.client.PaymentClient"):
            alias = module.Mpp
        assert alias is PaymentClient
    assert "Mpp" not in mpp.client.__all__
    assert "PaymentClient" in mpp.client.__all__
    with pytest.raises(AttributeError):
        mpp.client.Unknown  # noqa: B018

    # The names clash only on the server: `mpp.server.Mpp` is untouched.
    from mpp.server import Mpp as Server

    assert Server is not PaymentClient
    namespace: dict[str, object] = {}
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        exec("from mpp.client import *", namespace)
    assert namespace["PaymentClient"] is PaymentClient
    assert "Mpp" not in namespace
