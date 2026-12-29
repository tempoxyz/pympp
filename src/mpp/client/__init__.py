"""Client payment engine: automatic 402 payment handling for httpx.

Example:
    from mpp.client import Mpp
    from mpp.methods.tempo import client as tempo

    async with Mpp(
        methods=[tempo.charge(account=my_account)],
        allowed_origins=["https://api.example.com"],
    ) as mpp:
        response = await mpp.fetch("https://api.example.com/resource")

    # Or plug the transport into your own client:
    async with httpx.AsyncClient(transport=mpp.payment_transport) as client:
        response = await client.get("https://api.example.com/resource")

Without ``allowed_origins`` a client pays no origin; pass the origins to pay, or
``ANY_ORIGIN`` to pay whichever origin a request goes to.
"""

from mpp import _expires as Expires
from mpp.client.transport import ANY_ORIGIN, Mpp, PaymentTransport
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
    "Mpp",
    "PAYMENT_FAILED",
    "PAYMENT_RESPONSE",
    "PaymentEvent",
    "PaymentEventName",
    "PaymentRuntime",
    "PaymentTransport",
    "WILDCARD_EVENT",
]
