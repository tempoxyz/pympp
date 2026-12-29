"""Stripe charge for clients.

:func:`charge` returns the :class:`~mpp.runtime.ClientMethod` that pays Stripe
charge challenges with Shared Payment Tokens (SPTs); :class:`StripeMethod`
implements its credential creation.
"""

from __future__ import annotations

import inspect
import math
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from mpp import Challenge, Credential
from mpp._parsing import assert_not_legacy_unicode_escaped
from mpp._typing import is_dict, is_list
from mpp.runtime import ClientMethod, CredentialParams


@dataclass(frozen=True)
class OnChallengeParameters:
    """Parameters passed to the ``create_token`` callback.

    Attributes:
        amount: Payment amount in smallest currency unit (e.g. ``"150"`` for $1.50).
        challenge: The full payment challenge from the server.
        currency: Three-letter ISO currency code (e.g. ``"usd"``).
        external_id: Optional authenticated external identifier from the challenge.
        expires_at: SPT expiration as a Unix timestamp (seconds).
        metadata: Optional metadata from the challenge's methodDetails.
        network_id: Stripe Business Network profile ID.
        payment_method_types: Stripe payment method types allowed by the challenge.
        payment_method: Stripe payment method ID (e.g. ``"pm_card_visa"``).
        livemode: Whether the seller's Stripe account is in live mode, when the
            challenge says (``methodDetails.livemode``).
    """

    amount: str
    challenge: Challenge
    currency: str
    external_id: str | None
    expires_at: int
    metadata: dict[str, str] | None
    network_id: str
    payment_method_types: list[str]
    payment_method: str
    livemode: bool | None = None


CreateTokenFn = Callable[[OnChallengeParameters], Awaitable[str]]


@dataclass(frozen=True)
class SptTerms:
    """A challenge's payment terms, given to an ``spt`` callback.

    The same fields as :class:`OnChallengeParameters`, without ``payment_method``.
    """

    amount: str
    challenge: Challenge
    currency: str
    external_id: str | None
    expires_at: int
    metadata: dict[str, str] | None
    network_id: str
    payment_method_types: list[str]
    livemode: bool | None = None


SptFn = Callable[[SptTerms], str | Awaitable[str]]


@dataclass
class StripeMethod:
    """Creates Stripe SPT credentials. Create it with :func:`charge`."""

    name: str = "stripe"
    create_token: CreateTokenFn | None = None
    payment_method: str | None = None
    external_id: str | None = None
    spt: str | SptFn | None = field(default=None, repr=False)
    livemode: bool | None = None

    async def create_credential(self, challenge: Challenge) -> Credential:
        """Create a credential to satisfy the given challenge.

        Uses the held ``spt`` (or calls it with the challenge's terms), or else
        calls the ``create_token`` callback to obtain an SPT, then wraps it in a
        credential for the Authorization header.

        Args:
            challenge: The payment challenge from the server.

        Returns:
            A credential with the SPT payload.

        Raises:
            ValueError: If neither ``spt`` nor a ``create_token`` callback with a
                ``payment_method`` is configured, the SPT is empty, or the challenge
                is for the other Stripe mode.
        """
        assert_not_legacy_unicode_escaped(challenge)
        if self.spt is None and self.create_token is None:
            raise ValueError("No create_token callback configured")

        request = challenge.request
        method_details = request.get("methodDetails", {})
        challenge_livemode = _challenge_livemode(challenge)
        mismatch = _mode_mismatch(self.livemode, challenge)
        if mismatch is not None:
            raise ValueError(mismatch)

        amount = str(request.get("amount", ""))
        currency = str(request.get("currency", ""))
        raw_external_id = request.get("externalId")
        external_id = raw_external_id if isinstance(raw_external_id, str) else None
        network_id = method_details.get("networkId") if is_dict(method_details) else None
        if not network_id:
            raise ValueError("networkId is required in challenge.methodDetails")
        payment_method_types = (
            method_details.get("paymentMethodTypes") if is_dict(method_details) else None
        )
        if (
            not is_list(payment_method_types)
            or not payment_method_types
            or not all(isinstance(value, str) for value in payment_method_types)
        ):
            raise ValueError("paymentMethodTypes is required in challenge.methodDetails")
        metadata = method_details.get("metadata") if is_dict(method_details) else None
        if is_dict(metadata) and "externalId" in metadata:
            raise ValueError(
                "methodDetails.metadata.externalId is reserved; use request externalId instead"
            )

        if challenge.expires:
            expires_at = math.floor(_parse_iso_timestamp(challenge.expires))
        else:
            expires_at = math.floor(time.time()) + 3600

        spt: object
        if self.spt is not None:
            if isinstance(self.spt, str):
                spt = self.spt
            else:
                spt = self.spt(
                    SptTerms(
                        amount=amount,
                        challenge=challenge,
                        currency=currency,
                        external_id=external_id,
                        expires_at=expires_at,
                        metadata=metadata,
                        network_id=network_id,
                        payment_method_types=payment_method_types,
                        livemode=challenge_livemode,
                    )
                )
                if inspect.isawaitable(spt):
                    spt = await spt
        else:
            create_token = self.create_token
            if create_token is None:
                raise ValueError("No create_token callback configured")
            payment_method = self.payment_method
            if not payment_method:
                raise ValueError("payment_method is required")
            spt = await create_token(
                OnChallengeParameters(
                    amount=amount,
                    challenge=challenge,
                    currency=currency,
                    external_id=external_id,
                    expires_at=expires_at,
                    metadata=metadata,
                    network_id=network_id,
                    payment_method_types=payment_method_types,
                    payment_method=payment_method,
                    livemode=challenge_livemode,
                )
            )
        if not isinstance(spt, str) or not spt:
            raise ValueError("An SPT is required to pay")

        # A request-bound externalId is echoed and takes precedence, as in mppx.
        payload_external_id = external_id if external_id is not None else self.external_id
        payload: dict[str, Any] = {"spt": spt}
        if payload_external_id is not None:
            payload["externalId"] = payload_external_id
        return Credential(challenge=challenge.to_echo(), payload=payload)


def _mode(livemode: bool) -> str:
    """Name a Stripe mode in errors."""
    return "live" if livemode else "test"


def _challenge_livemode(challenge: Challenge) -> bool | None:
    """The Stripe mode a challenge says it is for (``methodDetails.livemode``), if any."""
    method_details = challenge.request.get("methodDetails")
    raw = method_details.get("livemode") if is_dict(method_details) else None
    return raw if isinstance(raw, bool) else None


def _mode_mismatch(livemode: bool | None, challenge: Challenge) -> str | None:
    """Why a client in ``livemode`` does not pay ``challenge``, or ``None`` when it does."""
    challenge_livemode = _challenge_livemode(challenge)
    if livemode is None or challenge_livemode is None or livemode == challenge_livemode:
        return None
    return (
        f"This client pays in {_mode(livemode)} mode, "
        f"but the challenge is for {_mode(challenge_livemode)} mode."
    )


def _parse_iso_timestamp(iso_str: str) -> float:
    """Parse an ISO 8601 timestamp to a Unix timestamp (seconds)."""
    from datetime import datetime

    dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
    return dt.timestamp()


def charge(
    *,
    create_token: CreateTokenFn | None = None,
    payment_method: str | None = None,
    external_id: str | None = None,
    spt: str | SptFn | None = None,
    livemode: bool | None = None,
) -> ClientMethod:
    """Create the client method that pays Stripe charge challenges.

    Pass either ``create_token`` and ``payment_method``, or ``spt`` for a wallet
    that already holds a Shared Payment Token.

    Args:
        create_token: Callback that creates an SPT, usually through your
            backend. Receives :class:`OnChallengeParameters` and returns the SPT.
        payment_method: Stripe payment method ID (e.g. ``"pm_card_visa"``).
        external_id: External reference echoed in credentials for challenges
            that carry no ``externalId``.
        spt: The SPT to pay with, or a callback (sync or async) that returns it
            for the challenge's terms (:class:`SptTerms`). Can't be combined
            with ``create_token`` or ``payment_method``.
        livemode: Whether this client pays with live (``True``) or test
            (``False``) SPTs. A challenge whose ``methodDetails.livemode`` says
            it is for the other mode is skipped, so another offer in the same
            ``402`` can be paid, and never reaches ``create_token`` or ``spt``; a
            challenge that does not say is paid as before.

    Raises:
        ValueError: If neither ``create_token`` nor ``spt`` is given, or
            ``spt`` is combined with ``create_token`` or ``payment_method``.

    Example:
        from mpp.client import PaymentClient
        from mpp.methods.stripe import client as stripe

        async with PaymentClient(
            methods=[stripe.charge(create_token=create_spt, payment_method="pm_card_visa")],
            allowed_origins=["https://api.example.com"],
        ) as client:
            response = await client.fetch("https://api.example.com/resource")

        # With an SPT the wallet already holds
        stripe.charge(spt="spt_...")
    """
    from mpp.methods.stripe.schemas import charge as definition

    if spt is None and create_token is None:
        raise ValueError("stripe.charge() requires either create_token or spt")
    if spt is not None and (create_token is not None or payment_method is not None):
        raise ValueError(
            "stripe.charge() spt can't be combined with create_token or payment_method"
        )

    method = StripeMethod(
        create_token=create_token,
        payment_method=payment_method,
        external_id=external_id,
        spt=spt,
        livemode=livemode,
    )

    async def create_credential(params: CredentialParams) -> str:
        return (await method.create_credential(params.challenge)).to_authorization()

    if livemode is None:
        return ClientMethod(method=definition, create_credential=create_credential)

    def rejection_reason(challenge: Challenge) -> str | None:
        return _mode_mismatch(livemode, challenge)

    # A challenge for the other mode is skipped like any offer this client can't pay, so
    # another offer in the same 402 can still be paid.
    return ClientMethod(
        method=definition,
        create_credential=create_credential,
        can_handle_challenge=lambda challenge: rejection_reason(challenge) is None,
        rejection_reason=rejection_reason,
    )
