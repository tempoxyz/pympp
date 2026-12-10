"""Low-level JSON-RPC helpers for Tempo."""

from __future__ import annotations

import asyncio
from typing import Any

from mpp._defaults import DEFAULT_TIMEOUT


class RpcError(RuntimeError):
    """A JSON-RPC error response; ``response`` is the whole response object."""

    def __init__(self, response: dict[str, Any]) -> None:
        super().__init__(f"RPC error: {response['error']}")
        self.response = response


async def _rpc_call(
    rpc_url: str,
    method: str,
    params: list[Any],
    *,
    client: Any | None = None,
) -> Any:
    """Make a JSON-RPC call."""
    import httpx

    payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}

    if client is not None:
        resp = await client.post(rpc_url, json=payload)
    else:
        async with httpx.AsyncClient(timeout=DEFAULT_TIMEOUT) as c:
            resp = await c.post(rpc_url, json=payload)

    try:
        resp.raise_for_status()
    except httpx.HTTPStatusError as error:
        # httpx names the request URL in this message, and an RPC URL may hold
        # an API key in its path or query.
        raise httpx.HTTPStatusError(
            f"RPC request failed with HTTP {error.response.status_code}",
            request=error.request,
            response=error.response,
        ) from None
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
