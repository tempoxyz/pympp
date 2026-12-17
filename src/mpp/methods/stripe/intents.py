"""Stripe payment intents (server-side verification).

Implements the charge intent using Stripe's Shared Payment Token (SPT) flow.
"""

from __future__ import annotations

import asyncio
import base64
from datetime import UTC, datetime
from typing import Any, cast

import mpp.methods.stripe._defaults as stripe_defaults
from mpp import Credential, Receipt
from mpp._defaults import DEFAULT_TIMEOUT
from mpp._typing import is_dict
from mpp.errors import (
    CredentialReplayedError,
    InvalidChallengeError,
    PaymentActionRequiredError,
    PaymentExpiredError,
    PaymentOutcomeUnknownError,
    VerificationFailedError,
)
from mpp.methods.stripe.analytics import merge_metadata
from mpp.methods.stripe.connect import ConnectInput, ConnectSettlement, resolve_settlement
from mpp.methods.stripe.payment_intent_options import PaymentIntentInput, resolve_options
from mpp.methods.stripe.schemas import ChargeRequest, StripeCredentialPayload


def _resolve_payment_intents(client: Any) -> Any:
    """Resolve the payment_intents accessor from a Stripe client.

    Supports both the modern ``StripeClient`` (``client.v1.payment_intents``)
    and legacy/custom clients (``client.payment_intents``).
    """
    v1 = getattr(client, "v1", None)
    if v1 is not None:
        pi = getattr(v1, "payment_intents", None)
        if pi is not None:
            return pi
    pi = getattr(client, "payment_intents", None)
    if pi is not None:
        return pi
    raise TypeError("Unsupported Stripe client: expected .v1.payment_intents or .payment_intents")


async def _create_payment_intent(client: Any, body: dict[str, Any], options: dict[str, Any]) -> Any:
    """Create through either an asynchronous or synchronous Stripe client."""
    payment_intents = _resolve_payment_intents(client)
    if callable(create_async := getattr(payment_intents, "create_async", None)):
        return await cast(Any, create_async)(body, options=options)
    return await asyncio.to_thread(payment_intents.create, body, options=options)


def _is_idempotent_replay(headers: Any) -> bool:
    """Return whether Stripe replayed a cached idempotent response."""
    if headers is None or not callable(items := getattr(headers, "items", None)):
        return False
    return any(
        str(name).lower() == "idempotent-replayed" and str(value).lower() == "true"
        for name, value in cast(Any, items)()
    )


class _StripeOutcomeUnknown(Exception):
    """A Stripe submission may have reached the processor."""


class ChargeIntent:
    """Stripe charge intent for one-time payments via SPTs.

    Verifies payment by creating a Stripe PaymentIntent with the
    client-supplied Shared Payment Token (SPT).

    Accepts either a ``client`` (a pre-configured Stripe SDK instance)
    or a raw ``secret_key``. Using ``client`` is recommended.

    Example:
        import stripe as stripe_sdk
        from mpp.methods.stripe import ChargeIntent

        client = stripe_sdk.StripeClient("sk_...")
        intent = ChargeIntent(client=client)

        # Or with a raw secret key (no Stripe SDK needed):
        intent = ChargeIntent(secret_key="sk_...")
    """

    name = "charge"

    def __init__(
        self,
        client: Any | None = None,
        secret_key: str | None = None,
        http_client: Any | None = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        """Initialize the charge intent.

        Args:
            client: Pre-configured Stripe SDK instance (duck-typed).
                Supports ``client.payment_intents`` and ``client.v1.payment_intents``.
            secret_key: Stripe secret API key for raw HTTP verification.
                Used only when ``client`` is not provided.
            http_client: Optional httpx client for raw HTTP calls.
                If provided, the caller is responsible for closing it.
            timeout: Request timeout in seconds (default: 30).

        Raises:
            ValueError: If neither ``client`` nor ``secret_key`` is provided.
        """
        if client is None and secret_key is None:
            raise ValueError("Either client or secret_key is required")
        self._client = client
        self._secret_key = secret_key
        self._http_client = http_client
        self._owns_client = http_client is None
        self._timeout = timeout

    async def __aenter__(self) -> ChargeIntent:
        """Enter async context, creating HTTP client if needed."""
        if self._client is None:
            await self._get_http_client()
        return self

    async def __aexit__(self, *args: Any) -> None:
        """Exit async context, closing owned HTTP client."""
        await self.aclose()

    async def aclose(self) -> None:
        """Close the HTTP client if we own it."""
        if self._owns_client and self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None

    async def _get_http_client(self) -> Any:
        """Get or create an httpx async client."""
        if self._http_client is None:
            from mpp._proxy import async_client

            self._http_client = async_client(timeout=self._timeout)
        return self._http_client

    async def verify(
        self,
        credential: Credential,
        request: dict[str, Any],
        payment_intent_options: PaymentIntentInput = None,
        connect: ConnectInput = None,
    ) -> Receipt:
        """Verify a Stripe charge credential.

        Creates a Stripe PaymentIntent using the SPT from the credential
        payload, then checks that payment succeeded.

        Args:
            credential: The payment credential from the client.
            request: The original payment request parameters.
            payment_intent_options: Private PaymentIntent input, resolved
                immediately before the PaymentIntent is created.
            connect: Stripe Connect settlement, or a resolver for it, applied
                to the PaymentIntent.

        Returns:
            A receipt indicating success.

        Raises:
            VerificationFailedError: If the SPT is missing or PaymentIntent fails.
            PaymentExpiredError: If the challenge has expired.
            PaymentActionRequiredError: If 3DS or other action is needed.
        """
        challenge = credential.challenge

        if challenge.expires:
            expires = datetime.fromisoformat(challenge.expires.replace("Z", "+00:00"))
            if expires <= datetime.now(UTC):
                raise PaymentExpiredError(challenge.expires)

        try:
            parsed = StripeCredentialPayload.model_validate(credential.payload)
        except Exception as err:
            raise VerificationFailedError(
                "Invalid credential payload: missing or malformed spt"
            ) from err
        try:
            parsed_request = ChargeRequest.model_validate(request)
        except Exception as err:
            raise VerificationFailedError(
                "Invalid charge request: missing or malformed Stripe method details"
            ) from err

        # A request-bound externalId must be echoed unchanged, as in mppx.
        request_external_id = parsed_request.externalId
        if request_external_id is not None and parsed.externalId != request_external_id:
            raise InvalidChallengeError(
                challenge.id, "credential externalId does not match this route request"
            )

        spt = parsed.spt
        if not spt.strip():
            raise VerificationFailedError("Invalid credential payload: empty spt")

        user_metadata = parsed_request.methodDetails.metadata
        settlement = await resolve_settlement(connect, credential, request)
        payment_options = await resolve_options(payment_intent_options, credential, request)
        resolved_metadata = merge_metadata(credential, user_metadata, payment_options)

        try:
            if self._client is not None:
                pi = await self._create_with_client(
                    client=self._client,
                    challenge_id=challenge.id,
                    request=parsed_request,
                    spt=spt,
                    metadata=resolved_metadata,
                    payment_options=payment_options,
                    settlement=settlement,
                )
            else:
                pi = await self._create_with_secret_key(
                    secret_key=self._secret_key,  # type: ignore[arg-type]
                    challenge_id=challenge.id,
                    request=parsed_request,
                    spt=spt,
                    metadata=resolved_metadata,
                    payment_options=payment_options,
                    settlement=settlement,
                )
        except _StripeOutcomeUnknown as err:
            raise PaymentOutcomeUnknownError(
                challenge, err, credential=credential, request=request
            ) from err

        # A replayed response is the PaymentIntent an earlier request with this
        # Challenge and SPT created, whatever its status, so the Credential was
        # already used. As in mppx, that is a replayed Credential (invalid-challenge),
        # which tells a client to stop rather than pay the fresh Challenge.
        if pi["replayed"]:
            raise CredentialReplayedError("Payment has already been processed")
        if pi["status"] not in {
            "succeeded",
            "requires_action",
            "requires_payment_method",
            "canceled",
        }:
            raise PaymentOutcomeUnknownError(
                challenge,
                RuntimeError("Stripe settlement requires reconciliation"),
                credential=credential,
                request=request,
            )
        if pi["status"] == "requires_action":
            raise PaymentActionRequiredError("Stripe PaymentIntent requires action")
        if pi["status"] != "succeeded":
            raise VerificationFailedError(f"Stripe PaymentIntent status: {pi['status']}")

        return Receipt.success(
            reference=pi["id"],
            method="stripe",
            external_id=parsed_request.externalId,
        )

    async def _create_with_client(
        self,
        client: Any,
        challenge_id: str,
        request: ChargeRequest,
        spt: str,
        metadata: dict[str, str],
        payment_options: dict[str, Any],
        settlement: ConnectSettlement | None = None,
    ) -> dict[str, Any]:
        """Create a PaymentIntent using the Stripe SDK client."""
        try:
            body = {
                **{k: v for k, v in payment_options.items() if k != "metadata"},
                "amount": int(request.amount),
                "confirm": True,
                "currency": request.currency,
                "metadata": metadata,
                "payment_method_types": list(request.methodDetails.paymentMethodTypes),
                "shared_payment_granted_token": spt,
                **(settlement.params() if settlement else {}),
            }
            options: dict[str, Any] = {
                "headers": {"X-Request-Source": stripe_defaults.STRIPE_REQUEST_SOURCE},
                "idempotency_key": f"mpp_{challenge_id}_{spt}",
                # Keep replay responses attributable to separate verify calls.
                "max_network_retries": 0,
                "stripe_version": stripe_defaults.MACHINE_PAYMENTS_API_VERSION,
            }
            if settlement and settlement.stripe_account is not None:
                options["stripe_account"] = settlement.stripe_account

        except Exception as err:
            raise VerificationFailedError("Invalid Stripe PaymentIntent parameters") from err
        _resolve_payment_intents(client)
        try:
            result = await _create_payment_intent(client, body, options)
            last_response = getattr(result, "last_response", None)
            replayed = _is_idempotent_replay(getattr(last_response, "headers", None))
            return {"id": result.id, "status": result.status, "replayed": replayed}
        except (Exception, asyncio.CancelledError) as err:
            error_body = getattr(err, "json_body", None)
            error_detail = error_body.get("error") if is_dict(error_body) else None
            # The first request with this key may still complete, and a different
            # Challenge uses a different key, so this credential is spent, as in mppx.
            if (
                type(err).__name__ == "IdempotencyError"
                or getattr(err, "http_status", None) == 409
                or getattr(err, "code", None) == "idempotency_key_in_use"
                or (
                    is_dict(error_detail)
                    and (
                        error_detail.get("type") == "idempotency_error"
                        or error_detail.get("code") == "idempotency_key_in_use"
                    )
                )
            ):
                raise CredentialReplayedError("Payment is already being processed") from err
            # A replayed error below 500 is the first request's final answer, as in mppx.
            status = getattr(err, "http_status", None)
            if (
                isinstance(status, int)
                and status < 500
                and _is_idempotent_replay(getattr(err, "headers", None))
            ):
                raise CredentialReplayedError("Payment has already been processed") from err
            if getattr(err, "http_status", None) in {
                400,
                401,
                402,
                403,
                404,
                422,
                429,
            }:
                raise VerificationFailedError("Stripe PaymentIntent failed") from err
            raise _StripeOutcomeUnknown() from err

    async def _create_with_secret_key(
        self,
        secret_key: str,
        challenge_id: str,
        request: ChargeRequest,
        spt: str,
        metadata: dict[str, str],
        payment_options: dict[str, Any],
        settlement: ConnectSettlement | None = None,
    ) -> dict[str, Any]:
        """Create a PaymentIntent using raw HTTP with a secret key."""
        http_client = await self._get_http_client()

        auth_value = base64.b64encode(f"{secret_key}:".encode()).decode()

        body: dict[str, str] = {
            "amount": request.amount,
            "confirm": "true",
            "currency": request.currency,
            "shared_payment_granted_token": spt,
        }
        for index, payment_method_type in enumerate(request.methodDetails.paymentMethodTypes):
            body[f"payment_method_types[{index}]"] = payment_method_type
        for key, value in metadata.items():
            body[f"metadata[{key}]"] = value
        for key in ("customer", "receipt_email"):
            if key in payment_options:
                body[key] = payment_options[key]
        if "hooks" in payment_options:
            body["hooks[inputs][tax][calculation]"] = payment_options["hooks"]["inputs"]["tax"][
                "calculation"
            ]
        headers = {
            "Authorization": f"Basic {auth_value}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Idempotency-Key": f"mpp_{challenge_id}_{spt}",
            "Stripe-Version": stripe_defaults.MACHINE_PAYMENTS_API_VERSION,
            "X-Request-Source": stripe_defaults.STRIPE_REQUEST_SOURCE,
        }
        if settlement:
            for key, value in settlement.params().items():
                if is_dict(value):
                    for field, item in value.items():
                        body[f"{key}[{field}]"] = str(item)
                else:
                    body[key] = str(value)
            if settlement.stripe_account is not None:
                headers["Stripe-Account"] = settlement.stripe_account

        try:
            response = await http_client.post(
                f"{stripe_defaults.STRIPE_API_BASE}/payment_intents", headers=headers, data=body
            )
        except (Exception, asyncio.CancelledError) as err:
            raise _StripeOutcomeUnknown() from err

        if not response.is_success:
            # A 409 means the first request with this key is still in flight; a
            # replayed error is its final answer. A different Challenge uses a
            # different key, so this credential is spent, as in mppx.
            if response.status_code == 409:
                raise CredentialReplayedError("Payment is already being processed")
            # A replayed 5xx keeps the first request's unknown outcome, as in mppx.
            if response.status_code < 500 and _is_idempotent_replay(response.headers):
                raise CredentialReplayedError("Payment has already been processed")
            try:
                error_detail = response.json().get("error")
            except Exception:
                error_detail = None
            if is_dict(error_detail) and (
                error_detail.get("type") == "idempotency_error"
                or error_detail.get("code") == "idempotency_key_in_use"
            ):
                raise CredentialReplayedError("Payment is already being processed")
        if not response.is_success and response.status_code not in {
            400,
            401,
            402,
            403,
            404,
            422,
            429,
        }:
            raise _StripeOutcomeUnknown("Stripe settlement requires reconciliation")
        if not response.is_success:
            # Stripe's text can echo server-only options and Connect accounts.
            if not payment_options and settlement is None:
                try:
                    error = response.json().get("error", {})
                    detail = error.get("message") or error.get("code")
                except Exception:
                    detail = response.text[:200] if response.text else None
                raise VerificationFailedError(
                    detail or f"Stripe PaymentIntent failed (HTTP {response.status_code})"
                )
            raise VerificationFailedError(
                f"Stripe PaymentIntent failed (HTTP {response.status_code})"
            )

        try:
            result = response.json()
            return {
                "id": result["id"],
                "status": result["status"],
                "replayed": _is_idempotent_replay(response.headers),
            }
        except Exception as err:
            raise _StripeOutcomeUnknown() from err
