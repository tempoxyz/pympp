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
    assert raised.value.response.status_code == 401
    assert str(raised.value.request.url) == RPC_URL
