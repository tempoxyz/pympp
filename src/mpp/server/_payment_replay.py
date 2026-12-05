"""Recovering a paid request whose response was lost (mppx ``PaymentReplay``).

A server method may keep the Receipt of a payment it settled through a route, so that the
same Credential sent again for the same request (such as after a lost response) gets that
Receipt once instead of settling again. The method registers its lookup as
``ServerMethod._recover``; the route flow calls it only for a request :func:`applies` to,
when the Credential's Challenge expired or settlement reports the Credential already used.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, cast

from mpp._parsing import ParseError, _b64_decode

if TYPE_CHECKING:
    from mpp import Credential, Receipt
    from mpp.server.http import Request

RecoverFn = Callable[["Request", "Credential", bool], Awaitable["Receipt | None"]]
"""Returns the Receipt the Credential already settled for this request, or ``None``.

With ``take`` true it uses the one replay the payment allows; otherwise it only reads it.
"""

_NONCE_KEYS = ("_mpp_nonce", "_mppx_nonce")


def has_nonce(challenge: Any) -> bool:
    """Whether a Challenge echo carries a per-issuance nonce in its opaque metadata."""
    opaque: object = getattr(challenge, "opaque", None)
    if isinstance(opaque, str):
        try:
            opaque = _b64_decode(opaque)
        except (ParseError, ValueError, TypeError):
            return False
    if not isinstance(opaque, dict):
        return False
    values = cast("dict[str, object]", opaque)
    return any(isinstance(values.get(key), str) for key in _NONCE_KEYS)


def applies(request: Request | None, challenge: Any) -> bool:
    """Whether the payment of ``request`` may be recovered by sending its Credential again.

    Only for an HTTP ``GET`` or ``HEAD``, or a request whose Challenge binds its body digest,
    so the Credential sent again can only repeat the request it paid for. The Challenge must
    also carry a per-issuance nonce: without one, every requester of the route gets the same
    Challenge, and a copy of the Credential could be presented by someone other than the payer.
    """
    if request is None or not request.url.startswith(("http://", "https://")):
        return False
    if not has_nonce(challenge):
        return False
    return request.method in ("GET", "HEAD") or getattr(challenge, "digest", None) is not None
