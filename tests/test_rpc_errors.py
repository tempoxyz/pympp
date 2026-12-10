"""Errors from Tempo JSON-RPC calls."""

from __future__ import annotations

import httpx
import pytest

from mpp.methods.tempo._rpc import _rpc_call  # pyright: ignore[reportPrivateUsage]

RPC_URL = "https://zone.example/rpc/secret-key?token=secret-token"


async def test_http_error_leaves_out_the_rpc_url() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(401, text="unauthorized"))

    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(httpx.HTTPStatusError) as raised:
            await _rpc_call(RPC_URL, "eth_chainId", [], client=client)

    assert str(raised.value) == "RPC request failed with HTTP 401"
    assert "secret" not in str(raised.value)
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None
    assert raised.value.response.status_code == 401
    assert str(raised.value.request.url) == RPC_URL


async def test_http_error_raised_by_the_client_leaves_out_the_rpc_url() -> None:
    async def raise_for_status(response: httpx.Response) -> None:
        response.raise_for_status()

    transport = httpx.MockTransport(lambda request: httpx.Response(503))

    async with httpx.AsyncClient(
        transport=transport, event_hooks={"response": [raise_for_status]}
    ) as client:
        with pytest.raises(httpx.HTTPStatusError) as raised:
            await _rpc_call(RPC_URL, "eth_chainId", [], client=client)

    assert str(raised.value) == "RPC request failed with HTTP 503"
    assert raised.value.response.status_code == 503
    assert raised.value.__context__ is None
