"""Async HTTPX client with the MPP payment transport."""

from collections.abc import Sequence

import httpx

from mpp.client.spend import AssetLimit, Authorize
from mpp.client.transport import PaymentTransport
from mpp.runtime import ClientMethod


class Client(httpx.AsyncClient):
    """An async HTTPX client that pays with one or more explicit methods.

    Use with ``async with``. The optional transport is the inner HTTP transport,
    owned by the client. For custom payment runtimes use ``mpp.client.Mpp.client()``.
    """

    def __init__(
        self,
        methods: ClientMethod | Sequence[ClientMethod | Sequence[ClientMethod]],
        *,
        allowed_origins: Sequence[str] | None = None,
        max_payment: Sequence[AssetLimit] | None = None,
        authorize: Authorize | None = None,
        base_url: str | httpx.URL = "",
        headers: dict[str, str] | None = None,
        timeout: float | httpx.Timeout | None = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        payments = PaymentTransport(
            [methods] if isinstance(methods, ClientMethod) else methods,
            inner=transport,
            allowed_origins=allowed_origins,
            max_payment=max_payment,
            authorize=authorize,
        )
        super().__init__(transport=payments, base_url=base_url, headers=headers, timeout=timeout)
