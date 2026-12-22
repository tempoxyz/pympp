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
    StripeChargeError,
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

    def __init__(self, charge_error: StripeChargeError) -> None:
        super().__init__(str(charge_error))
        self.charge_error = charge_error


_NOT_CHARGED_STATUSES = frozenset({"canceled", "requires_confirmation", "requires_payment_method"})
"""PaymentIntent statuses that hold no charge. Any other status that is not ``succeeded``
(``processing``, ``requires_capture``, or one this code does not know) may still charge."""

_REFUSED_STATUS_CODES = frozenset({400, 401, 402, 403, 404, 422, 429})
"""HTTP statuses Stripe answers a refused request with. Any other status, or none, may have
charged."""


def _string(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _api_error_fields(error: object) -> dict[str, Any]:
    """Stripe's fields from a REST error body's ``error`` object."""
    if not is_dict(error):
        return {}
    payment_intent = error.get("payment_intent")
    # Stripe expands the PaymentIntent into an object; a bare ID names it too.
    details = payment_intent if is_dict(payment_intent) else {}
    fields = {
        "type": _string(error.get("type")),
        "code": _string(error.get("code")),
        "decline_code": _string(error.get("decline_code")),
        "param": _string(error.get("param")),
        "payment_intent": _string(details.get("id")) or _string(payment_intent),
        "status": _string(details.get("status")),
    }
    return {key: value for key, value in fields.items() if value is not None}


def _sdk_error_fields(error: BaseException) -> dict[str, Any]:
    """Stripe's fields from an error the Stripe SDK raised.

    An error without an HTTP status (a connection error, a timeout) got no answer from
    Stripe, so it carries no ``status_code``.
    """
    body = getattr(error, "json_body", None)
    fields = _api_error_fields(body.get("error") if is_dict(body) else None)
    status_code = getattr(error, "http_status", None)
    if isinstance(status_code, int) and not isinstance(status_code, bool):
        fields["status_code"] = status_code
    if request_id := _string(getattr(error, "request_id", None)):
        fields["request_id"] = request_id
    return fields


def _carries_payment_intent(error: object) -> bool:
    """Whether a REST error body's ``error`` object references a PaymentIntent in any form."""
    return is_dict(error) and error.get("payment_intent") is not None


def _charge_error(stripe: dict[str, Any], *, payment_intent: bool = False) -> StripeChargeError:
    """Classify a failed PaymentIntent request from Stripe's structured fields, never its message.

    Only a status Stripe refuses requests with is a definitive refusal, and only when any
    PaymentIntent it carries holds no charge; a PaymentIntent without a status may hold one.
    Otherwise the request may have charged (``stripe.outcome_unknown``). See
    https://docs.stripe.com/error-low-level.

    ``payment_intent`` says the error referenced a PaymentIntent even when no usable ID or
    status survived in ``stripe``: such a reference still needs a status that holds no charge.
    """
    status = stripe.get("status")
    no_charge = (
        status in _NOT_CHARGED_STATUSES
        if status is not None
        else not payment_intent and "payment_intent" not in stripe
    )
    refused = (
        stripe.get("status_code") in _REFUSED_STATUS_CODES
        and stripe.get("type") != "api_error"
        and no_charge
    )
    if not refused:
        code = "stripe.outcome_unknown"
    elif stripe.get("code") == "amount_too_small":
        code = "stripe.amount_too_small"
    elif stripe.get("type") == "card_error":
        code = "stripe.card_declined"
    elif "shared_payment_granted_token" in (stripe.get("param") or ""):
        code = "stripe.token_rejected"
    else:
        code = "stripe.request_rejected"
    return StripeChargeError(code, stripe=stripe)


def _charge_failure(error: StripeChargeError, cause: BaseException | None = None) -> Exception:
    """The exception a create raises: the error itself when Stripe did not charge, so the client
    may pay another way, or one that marks the outcome unknown, so the client does not pay again.
    """
    if cause is not None:
        error.__cause__ = cause
    return error if error.outcome == "not_charged" else _StripeOutcomeUnknown(error)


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
                challenge, err.charge_error, credential=credential, request=request
            ) from err.charge_error

        # A replayed response is the PaymentIntent an earlier request with this
        # Challenge and SPT created, whatever its status, so the Credential was
        # already used. As in mppx, that is a replayed Credential (invalid-challenge),
        # which tells a client to stop rather than pay the fresh Challenge.
        if pi["replayed"]:
            raise CredentialReplayedError("Payment has already been processed")
        status_fields = {"payment_intent": pi["id"], "status": pi["status"]}
        if (
            pi["status"] not in {"succeeded", "requires_action"}
            and pi["status"] not in _NOT_CHARGED_STATUSES
        ):
            unknown = StripeChargeError("stripe.outcome_unknown", stripe=status_fields)
            raise PaymentOutcomeUnknownError(
                challenge, unknown, credential=credential, request=request
            ) from unknown
        if pi["status"] == "requires_action":
            raise PaymentActionRequiredError("Stripe PaymentIntent requires action")
        if pi["status"] != "succeeded":
            raise StripeChargeError("stripe.payment_failed", stripe=status_fields)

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
            fields = _sdk_error_fields(err)
            # Without a readable error, nothing shows the request was refused.
            if not is_dict(error_detail):
                raise _charge_failure(
                    StripeChargeError("stripe.outcome_unknown", stripe=fields), err
                ) from err
            raise _charge_failure(
                _charge_error(fields, payment_intent=_carries_payment_intent(error_detail)), err
            ) from err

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
            # No response: Stripe may have created and confirmed the PaymentIntent.
            raise _charge_failure(StripeChargeError("stripe.outcome_unknown"), err) from err

        if not response.is_success:
            # A 409 means the first request with this key is still in flight; a
            # replayed error is its final answer. A different Challenge uses a
            # different key, so this credential is spent, as in mppx.
            if response.status_code == 409:
                raise CredentialReplayedError("Payment is already being processed")
            # A replayed 5xx keeps the first request's unknown outcome, as in mppx.
            if response.status_code < 500 and _is_idempotent_replay(response.headers):
                raise CredentialReplayedError("Payment has already been processed")
            fields: dict[str, Any] = {"status_code": response.status_code}
            if request_id := _string(response.headers.get("request-id")):
                fields["request_id"] = request_id
            try:
                error_body: Any = response.json()
            except Exception:
                error_body = None
            stripe_error = error_body.get("error") if is_dict(error_body) else None
            if is_dict(stripe_error) and (
                stripe_error.get("type") == "idempotency_error"
                or stripe_error.get("code") == "idempotency_key_in_use"
            ):
                raise CredentialReplayedError("Payment is already being processed")
            # Without a readable error, nothing shows the request was refused. Stripe's message
            # stays out of the error: it can echo server-only options and Connect accounts.
            if not is_dict(stripe_error):
                raise _charge_failure(StripeChargeError("stripe.outcome_unknown", stripe=fields))
            raise _charge_failure(
                _charge_error(
                    {**_api_error_fields(stripe_error), **fields},
                    payment_intent=_carries_payment_intent(stripe_error),
                )
            )

        try:
            result = response.json()
            return {
                "id": result["id"],
                "status": result["status"],
                "replayed": _is_idempotent_replay(response.headers),
            }
        except Exception as err:
            raise _charge_failure(
                StripeChargeError(
                    "stripe.outcome_unknown", stripe={"status_code": response.status_code}
                ),
                err,
            ) from err
