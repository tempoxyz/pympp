"""Client payment engine: automatic 402 payment handling for httpx.

Example:
    from mpp.client import PaymentClient
    from mpp.methods.tempo import client as tempo

    async with PaymentClient(
        methods=[tempo.charge(account=my_account)],
        allowed_origins=["https://api.example.com"],
    ) as mpp:
        response = await mpp.fetch("https://api.example.com/resource")

    # Or plug the transport into your own client:
    async with httpx.AsyncClient(transport=mpp.payment_transport) as client:
        response = await client.get("https://api.example.com/resource")

Without ``allowed_origins`` a client pays no origin; pass the origins to pay, or
``ANY_ORIGIN`` to pay whichever origin a request goes to.

`PaymentClient` was named `Mpp`, like the server's `mpp.server.Mpp`; `mpp.client.Mpp` is a
deprecated alias of it.
"""

from __future__ import annotations

import warnings
from typing import TYPE_CHECKING, Any

from mpp import _expires as Expires
from mpp.client.transport import ANY_ORIGIN, PaymentClient, PaymentTransport
from mpp.events import (
    CHALLENGE_RECEIVED,
    CREDENTIAL_CREATED,
    PAYMENT_FAILED,
    PAYMENT_RESPONSE,
    WILDCARD_EVENT,
    EventDispatcher,
    PaymentEvent,
    PaymentEventName,
)
from mpp.methods import Method
from mpp.runtime import ChallengeCandidate, ClientMethod, CredentialParams, PaymentRuntime

if TYPE_CHECKING:
    Mpp = PaymentClient

# Deprecated name -> replacement. Left out of `__all__` so a star import doesn't warn; the
# public API snapshot reads it.
_DEPRECATED_ALIASES = {"Mpp": "PaymentClient"}


def __getattr__(name: str) -> Any:
    if name in _DEPRECATED_ALIASES:
        warnings.warn(
            f"mpp.client.{name} is deprecated; use mpp.client.{_DEPRECATED_ALIASES[name]}",
            DeprecationWarning,
            stacklevel=2,
        )
        return PaymentClient
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "ANY_ORIGIN",
    "CHALLENGE_RECEIVED",
    "CREDENTIAL_CREATED",
    "ChallengeCandidate",
    "ClientMethod",
    "CredentialParams",
    "EventDispatcher",
    "Expires",
    "Method",
    "PAYMENT_FAILED",
    "PAYMENT_RESPONSE",
    "PaymentEvent",
    "PaymentClient",
    "PaymentEventName",
    "PaymentRuntime",
    "PaymentTransport",
    "WILDCARD_EVENT",
]
