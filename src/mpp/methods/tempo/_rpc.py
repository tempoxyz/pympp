"""Low-level JSON-RPC helpers for Tempo."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any

from mpp._defaults import DEFAULT_TIMEOUT


class RpcError(RuntimeError):
    """A JSON-RPC error response; ``response`` is the whole response object."""

    def __init__(self, response: dict[str, Any]) -> None:
        super().__init__(f"RPC error: {response['error']}")
        self.response = response


def _status_error(error: Any) -> Any:
    """Return a copy of an ``httpx.HTTPStatusError`` whose message leaves out the URL."""
    import httpx

    # httpx names the request URL in this message, and an RPC URL may hold
    # an API key in its path or query.
    return httpx.HTTPStatusError(
        f"RPC request failed with HTTP {error.response.status_code}",
        request=error.request,
        response=error.response,
    )


def _raise_for_status(response: Any) -> None:
    """Raise like ``response.raise_for_status()``, without the request URL in the message."""
    import httpx

    try:
        response.raise_for_status()
    except httpx.HTTPStatusError as error:
        status_error = _status_error(error)
    else:
        return
    # Raised outside the handler, so the original error is not kept as its context.
    raise status_error


async def _post(
    rpc_url: str,
    payload: dict[str, Any],
    client: Any | None,
    *,
    headers: Mapping[str, str] | None = None,
) -> Any:
    """POST ``payload``; an HTTP status error the client raises leaves out the URL."""
    import httpx

    from mpp._proxy import async_client

    kwargs: dict[str, Any] = {"json": payload}
    if headers is not None:
        kwargs["headers"] = headers
    try:
        if client is not None:
            return await client.post(rpc_url, **kwargs)
        async with async_client(timeout=DEFAULT_TIMEOUT) as c:
            return await c.post(rpc_url, **kwargs)
    except httpx.HTTPStatusError as error:
        # A caller's client can raise this itself, for example from a response hook.
        status_error = _status_error(error)
    raise status_error


async def _rpc_call(
    rpc_url: str,
    method: str,
    params: list[Any],
    *,
    client: Any | None = None,
) -> Any:
    """Make a JSON-RPC call."""
    payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}

    resp = await _post(rpc_url, payload, client)
    _raise_for_status(resp)
    result = resp.json()
    if "error" in result:
        raise RpcError(result)
    return result["result"]


# Used by client.py and intents.py; pyright only counts uses in this module.
async def _tip20_balance(  # pyright: ignore[reportUnusedFunction]
    rpc_url: str,
    token: str,
    address: str,
    *,
    client: Any | None = None,
) -> int:
    """Return an address's TIP-20 balance."""
    data = "0x70a08231" + address.removeprefix("0x").lower().zfill(64)
    result = await _rpc_call(
        rpc_url,
        "eth_call",
        [{"to": token, "data": data}, "latest"],
        client=client,
    )
    return int(result, 16)


async def get_tx_params(
    rpc_url: str, sender: str, *, client: Any | None = None
) -> tuple[int, int, int]:
    """Fetch chain_id, nonce, and gas_price for building a transaction.

    All three RPC calls are issued concurrently via asyncio.gather.
    """
    chain_id_hex, nonce_hex, gas_hex = await asyncio.gather(
        _rpc_call(rpc_url, "eth_chainId", [], client=client),
        _rpc_call(
            rpc_url,
            "eth_getTransactionCount",
            [sender, "pending"],
            client=client,
        ),
        _rpc_call(rpc_url, "eth_gasPrice", [], client=client),
    )
    return int(chain_id_hex, 16), int(nonce_hex, 16), int(gas_hex, 16)


async def estimate_gas(
    rpc_url: str,
    from_addr: str,
    to: str,
    data: str,
    *,
    key_id: str | None = None,
    client: Any | None = None,
) -> int:
    """Estimate gas for a call via eth_estimateGas.

    ``key_id`` names the access key that signs for ``from_addr``, so the node checks its
    spending limits.
    """
    request: dict[str, Any] = {"from": from_addr, "to": to, "data": data}
    if key_id is not None:
        request["keyId"] = key_id
    result = await _rpc_call(rpc_url, "eth_estimateGas", [request, "latest"], client=client)
    return int(result, 16)
