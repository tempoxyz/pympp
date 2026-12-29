"""The seam between core and the optional x402 module (``mpp.x402``).

Core never imports ``mpp.x402`` at module level: x402 is optional (``pympp[x402]``) and a
client or server that never meets an x402 offer or payment should not load it. This module
holds the few things core needs to recognize x402 on the wire (header names, the
challenge and credential markers, the intent protocol and the request context) and the
lazy handles it uses to reach the rest, which import ``mpp.x402`` on first use.

``mpp.x402`` re-exports every name defined here, so existing imports keep working.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from types import ModuleType
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from mpp import Challenge, Credential

if TYPE_CHECKING:
    from mpp.x402 import _client as client
    from mpp.x402 import _header as header
    from mpp.x402 import _server as server
    from mpp.x402 import _types as types
    from mpp.x402 import siwx
    from mpp.x402._types import PaymentPayload, PaymentRequirements

__all__ = [
    "CREDENTIAL_HEADERS",
    "EXACT_SCHEME",
    "INSTALL_HINT",
    "LEGACY_PAYMENT_SIGNATURE_HEADER",
    "PAYMENT_REQUIRED_HEADER",
    "PAYMENT_RESPONSE_HEADER",
    "PAYMENT_SIGNATURE_HEADER",
    "SIWX_HEADER",
    "SYNTHETIC_CHALLENGE_ID_PREFIX",
    "X402Challenge",
    "X402FormatError",
    "X402Input",
    "X402Intent",
    "client",
    "header",
    "is_x402_challenge",
    "is_x402_credential",
    "server",
    "siwx",
    "types",
]

PAYMENT_REQUIRED_HEADER = "PAYMENT-REQUIRED"
"""HTTP header carrying a base64-encoded x402 payment-required response."""

PAYMENT_SIGNATURE_HEADER = "PAYMENT-SIGNATURE"
"""HTTP header carrying a base64-encoded x402 payment payload."""

LEGACY_PAYMENT_SIGNATURE_HEADER = "X-PAYMENT"
"""Header carrying an x402 version 1 payment payload."""

PAYMENT_RESPONSE_HEADER = "PAYMENT-RESPONSE"
"""HTTP header carrying a base64-encoded x402 settlement response."""

CREDENTIAL_HEADERS = (PAYMENT_REQUIRED_HEADER, PAYMENT_RESPONSE_HEADER, PAYMENT_SIGNATURE_HEADER)
"""x402 headers cleared before a fresh credential is attached (mppx ``credentialHeaders``)."""

SIWX_HEADER = "SIGN-IN-WITH-X"
"""Request header that carries a signed SIWX proof as base64-encoded JSON."""

EXACT_SCHEME = "exact"
"""The only x402 scheme supported by this package."""

SYNTHETIC_CHALLENGE_ID_PREFIX = "x402:"
"""Prefix of the local challenge IDs given to credentials converted from x402."""

INSTALL_HINT = "x402 support is optional: install it with `pip install 'pympp[x402]'`."


class X402FormatError(ValueError):
    """An x402 value is not valid for the supported wire format."""


@dataclass(frozen=True, slots=True)
class X402Challenge(Challenge):
    """An ``evm/charge`` challenge synthesized from an x402 ``accepts`` entry.

    ``request`` holds the entry's payment requirements plus the response's
    ``resource`` and ``extensions``.
    """


def is_x402_challenge(challenge: object) -> bool:
    """Return whether a challenge came from an x402 ``PAYMENT-REQUIRED`` offer."""
    if not isinstance(challenge, X402Challenge):
        return False
    request = challenge.request
    return request.get("scheme") == EXACT_SCHEME and isinstance(request.get("network"), str)


def is_x402_credential(credential: Credential) -> bool:
    """Return whether a credential was converted from an x402 payment payload."""
    return credential.challenge.id.startswith(SYNTHETIC_CHALLENGE_ID_PREFIX)


@dataclass(frozen=True, slots=True)
class X402Input:
    """x402 request context for one paid route.

    Attributes:
        resource_url: Absolute URL of the protected resource. x402 responses
            advertise it, and x402 payloads that echo a resource must match it.
        payment_signature: The request's ``PAYMENT-SIGNATURE`` header value.
        http_method: The request's HTTP method, bound into the route binding.
    """

    resource_url: str
    payment_signature: str | None = None
    http_method: str = "GET"


@runtime_checkable
class X402Intent(Protocol):
    """An intent that x402 ``exact`` clients can also pay."""

    name: str

    def x402_requirements(self, request: dict[str, Any]) -> PaymentRequirements:
        """Return the x402 requirements that pay this canonical request."""
        ...

    def x402_credential_payload(
        self, payment: PaymentPayload, request: dict[str, Any]
    ) -> tuple[dict[str, Any], str | None]:
        """Convert a bound x402 payload to the native payload and its source DID."""
        ...


class _LazyModule(ModuleType):
    """A module handle that imports the real module on first attribute access."""

    def __init__(self, target: str) -> None:
        super().__init__(f"mpp._x402.{target.rpartition('.')[2]}")
        self.__dict__["_target"] = target

    def __getattr__(self, name: str) -> Any:
        target: str = self.__dict__["_target"]
        try:
            module = importlib.import_module(target)
        except ImportError as error:
            raise ImportError(f"Cannot import {target}: {error}. {INSTALL_HINT}") from error
        return getattr(module, name)


if not TYPE_CHECKING:
    # Typed as the real modules above, so call sites keep their signatures.
    client = _LazyModule("mpp.x402._client")
    header = _LazyModule("mpp.x402._header")
    server = _LazyModule("mpp.x402._server")
    types = _LazyModule("mpp.x402._types")
    siwx = _LazyModule("mpp.x402.siwx")
