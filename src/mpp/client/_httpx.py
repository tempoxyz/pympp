"""Async HTTPX client with the MPP payment transport."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

import httpx

from mpp.client.spend import AssetLimit, Authorize
from mpp.client.transport import PaymentTransport
from mpp.runtime import ClientMethod, OnChallenge


class Client(httpx.AsyncClient):
    """An async HTTPX client that pays with one or more explicit methods.

    Use with ``async with``. The optional transport is the inner HTTP transport,
    owned by the client. Without it, requests use the environment's proxy settings unless
    ``trust_env`` is false. For custom payment runtimes use ``mpp.client.PaymentClient.client()``.

    It pays only the origins in ``allowed_origins``: without it, a ``402`` raises a
    :class:`~mpp.errors.PaymentError`. Pass ``mpp.client.ANY_ORIGIN`` (``"*"``) to pay any origin,
    only when every URL you request is trusted.
    """

    def __init__(
        self,
        methods: ClientMethod | Sequence[ClientMethod | Sequence[ClientMethod]],
        *,
        allowed_origins: Sequence[str] | Literal["*"] | None = None,
        max_payment: Sequence[AssetLimit] | None = None,
        authorize: Authorize | None = None,
        on_challenge: OnChallenge | None = None,
        base_url: str | httpx.URL = "",
        headers: dict[str, str] | None = None,
        timeout: float | httpx.Timeout | None = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
        trust_env: bool = True,
    ) -> None:
        payments = PaymentTransport(
            [methods] if isinstance(methods, ClientMethod) else methods,
            inner=transport,
            allowed_origins=allowed_origins,
            max_payment=max_payment,
            authorize=authorize,
            on_challenge=on_challenge,
            trust_env=trust_env,
        )
        super().__init__(
            transport=payments,
            base_url=base_url,
            headers=headers,
            timeout=timeout,
            trust_env=trust_env,
        )
