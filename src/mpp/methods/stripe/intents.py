"""Stripe payment intents (server-side verification).

Implements the charge intent using Stripe's Shared Payment Token (SPT) flow.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import math
import time
import uuid
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime
from typing import Any, TypeVar, cast
from urllib.parse import quote

from pydantic import ValidationError

import mpp.methods.stripe._defaults as stripe_defaults
from mpp import Credential, Receipt
from mpp._defaults import DEFAULT_TIMEOUT
from mpp._replay_store import require_explicit_store
from mpp._typing import is_dict
from mpp.errors import (
    CredentialReplayedError,
    InternalPaymentError,
    InvalidChallengeError,
    PaymentActionRequiredError,
    PaymentExpiredError,
    PaymentOutcomeUnknownError,
    StripeChargeError,
    VerificationFailedError,
)
from mpp.methods.stripe.analytics import merge_metadata, sdk_identifier
from mpp.methods.stripe.connect import ConnectInput, ConnectSettlement, resolve_settlement
from mpp.methods.stripe.payment_intent_options import PaymentIntentInput, resolve_options
from mpp.methods.stripe.schemas import ChargeRequest, StripeCredentialPayload
from mpp.replay import STRIPE_CHARGE, ReplayLedger
from mpp.store import AtomicStore, Change, MemoryStore

_logger = logging.getLogger(__name__)

_R = TypeVar("_R")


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


def _charge_failure(
    error: StripeChargeError, cause: BaseException | None = None
) -> StripeChargeError:
    """The error a create raises; ``verify`` answers an ``unknown`` one without inviting the
    client to pay again, and records it so the same Credential sent again can recover it."""
    if cause is not None:
        error.__cause__ = cause
    return error


_RETRY_AFTER_SECONDS = 2
"""Seconds a client waits before sending a Credential with an unknown outcome again."""

_LEASE_MS = 90_000
"""How long a reservation stands for its request while it waits on Stripe, as mppx. Past it,
the reservation counts as pending."""

_RESERVED = "mppx:stripe:reserved"
_PENDING = "mppx:stripe:pending"
_SERVED = "mppx:stripe:served"


class _Noop:
    """Marks an update that leaves the record as it is."""


_NOOP = _Noop()


class _ReplayedUnknown(Exception):
    """Stripe replayed a 5xx for this idempotency key: the first request's outcome is unknown,
    and sending the Credential again replays the same 5xx, so it gets no ``retry_after``."""

    def __init__(self, charge_error: StripeChargeError) -> None:
        super().__init__(str(charge_error))
        self.charge_error = charge_error


class _IdempotencyMismatch(CredentialReplayedError):
    """Stripe refused the create with a 400 ``idempotency_error``: its parameters differ from
    the earlier request's with the same idempotency key (such as PaymentIntent options resolved
    again), so sending the Credential again gets the same answer. A 409 or
    ``idempotency_key_in_use`` is a request still in flight instead."""

    type = CredentialReplayedError.type
    title = CredentialReplayedError.title


def _idempotency_mismatch(status_code: object, error_type: object, code: object) -> bool:
    in_use = code == "idempotency_key_in_use"
    return status_code == 400 and error_type == "idempotency_error" and not in_use


def _now_ms() -> float:
    return time.time() * 1000


def _charge_key(challenge_id: str, spt: str) -> str:
    """Store key of one Credential's charge: its Challenge and a digest of its SPT, as mppx."""
    digest = hashlib.sha256(f"{challenge_id}:{spt}".encode()).hexdigest()
    return f"{STRIPE_CHARGE}0x{digest}"


def _record_expiry(challenge_expires: str | None) -> float:
    """When a charge record expires, in Unix ms: a minute after the Challenge does, but no later
    than 24 hours from now, as long as Stripe keeps an idempotency key's result."""
    window = _now_ms() + 24 * 60 * 60 * 1000
    if not challenge_expires:
        return window
    try:
        expires = datetime.fromisoformat(challenge_expires.replace("Z", "+00:00"))
    except ValueError:
        return window
    return min(expires.timestamp() * 1000 + 60_000, window)


def _number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _live(raw: Any) -> dict[str, Any] | None:
    """The charge record stored as *raw*, when it is one that hasn't expired."""
    if isinstance(raw, bytes):
        raw = raw.decode(errors="replace")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return None
    if not is_dict(raw):
        return None
    record = dict(raw)
    expires = record.get("expires")
    if not _number(expires) or cast(float, expires) <= _now_ms():
        return None
    kind = record.get("type")
    if kind in (_PENDING, _SERVED):
        return record
    if kind == _RESERVED and _number(record.get("lease")) and isinstance(record.get("owner"), str):
        return record
    return None


def _sdk_of(record: dict[str, Any]) -> str | None:
    """The SDK identifier a record holds, when it is a string: a record written by another
    build may hold none or a malformed one, and the charge is then sent with this build's."""
    sdk = record.get("sdk")
    return sdk if isinstance(sdk, str) else None


def _account_of(record: dict[str, Any]) -> str | None:
    account = record.get("stripeAccount")
    return account if isinstance(account, str) and account else None


def _malformed_account(record: dict[str, Any]) -> bool:
    """Whether a record holds an account that isn't a string, so can't name the one its charge
    was sent to."""
    account = record.get("stripeAccount")
    return account is not None and not isinstance(account, str)


def _record(**fields: Any) -> str:
    return json.dumps(
        {key: value for key, value in fields.items() if value is not None}, separators=(",", ":")
    )


async def _update(ledger: ReplayLedger, key: str, fn: Callable[[Any | None], tuple[Any, _R]]) -> _R:
    """Atomically apply *fn* to the record at *key* with the ledger's ``update``.

    *fn* returns the value to write (``None`` deletes, ``_NOOP`` keeps the record) and a result.
    """

    def change(raw: Any | None) -> Change[_R]:
        value, result = fn(raw)
        if value is _NOOP:
            return Change.noop(result)
        return Change.delete(result) if value is None else Change.set(value, result)

    return await ledger.update(STRIPE_CHARGE, key.removeprefix(STRIPE_CHARGE), change)


def _settles(error: BaseException) -> bool:
    """Whether a refusal answering a resent Credential also settles the earlier request's charge
    as not made: Stripe replayed the earlier refusal, or ran this request (a 400 or 402), which
    it would not do had the earlier request run with the same idempotency key."""
    if not isinstance(error, StripeChargeError) or error.outcome != "not_charged":
        return False
    return error.stripe.get("replayed") is True or error.stripe.get("status_code") in (400, 402)


def _status_error(payment_intent: str, status: str) -> StripeChargeError:
    """The error for a PaymentIntent that did not succeed: unknown while it may still charge."""
    return StripeChargeError(
        "stripe.payment_failed" if status in _NOT_CHARGED_STATUSES else "stripe.outcome_unknown",
        stripe={"payment_intent": payment_intent, "status": status},
    )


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
        store: AtomicStore | None = None,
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
            store: Atomic store (``mpp.store.AtomicStore``) recording each Credential's charge,
                keyed by its Challenge and a digest of its SPT. A charge is reserved before it
                is sent to Stripe; one whose outcome is unknown is recorded as pending, and the
                same Credential sent again recovers Stripe's result for the first request and
                pays for that request once. Share one store across instances so a retry can
                land on any of them. Required before the first Credential: ``Mpp(store=...)``
                supplies it, and ``mpp.stores.MemoryStore()`` accepts records scoped to this
                process.

        Raises:
            ValueError: If neither ``client`` nor ``secret_key`` is provided.
            TypeError: If ``store`` has no ``update``.
        """
        if client is None and secret_key is None:
            raise ValueError("Either client or secret_key is required")
        if store is not None and not isinstance(store, AtomicStore):
            raise TypeError(
                "stripe.charge store must be atomic (mpp.store.AtomicStore) with update()"
            )
        self._configured_store: AtomicStore | None = store
        self._ledger_cache: ReplayLedger | None = None
        # Whether records are kept in a store this intent swapped in for one that can't update.
        self._store_in_process = False
        # Each record's pending cleanup timer, by key, while the store is in memory.
        self._timers: dict[str, asyncio.TimerHandle] = {}
        self._cleanups: set[asyncio.Task[None]] = set()
        self._client = client
        self._secret_key = secret_key
        self._http_client = http_client
        self._owns_client = http_client is None
        self._timeout = timeout

    @property
    def _store(self) -> AtomicStore:
        """The store holding charge records.

        Raises:
            RuntimeError: If none was configured, directly or through ``Mpp(store=...)``.
        """
        if self._configured_store is None:
            require_explicit_store("stripe.charge", "stripe.charge(store=...) or Mpp(store=...)")
        return self._configured_store

    @_store.setter
    def _store(self, store: AtomicStore) -> None:
        self._configured_store = store

    def _records(self) -> ReplayLedger:
        """The ledger over :attr:`_store`, which charge records are kept in."""
        store = self._store
        if self._ledger_cache is None or self._ledger_cache.store is not store:
            self._ledger_cache = ReplayLedger(store, name="stripe.charge")
        return self._ledger_cache

    async def __aenter__(self) -> ChargeIntent:
        """Enter async context, creating HTTP client if needed."""
        if self._client is None:
            await self._get_http_client()
        return self

    async def __aexit__(self, *args: Any) -> None:
        """Exit async context, closing owned HTTP client."""
        await self.aclose()

    async def aclose(self) -> None:
        """Close the HTTP client if we own it, and cancel pending record cleanups."""
        for handle in self._timers.values():
            handle.cancel()
        self._timers.clear()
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
        except ValidationError as err:
            if any(issue["loc"][:1] == ("amount",) for issue in err.errors()):
                raise VerificationFailedError(
                    "Invalid charge request: amount must be a string of digits in the smallest "
                    "currency unit"
                ) from err
            raise VerificationFailedError(
                "Invalid charge request: missing or malformed Stripe method details"
            ) from err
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
        stripe_account = settlement.stripe_account if settlement else None

        def outcome_unknown(
            error: StripeChargeError,
            retry_after: float | None = None,
            record_expires: float | None = None,
        ) -> PaymentOutcomeUnknownError:
            """The error for a charge whose outcome is unknown, with ``retry_after`` when a retry
            after that many seconds can still land before the Challenge and its record expire."""
            unknown = PaymentOutcomeUnknownError(
                challenge, error, credential=credential, request=request
            )
            deadline = record_expires if record_expires is not None else math.inf
            if challenge.expires:
                challenge_deadline = (
                    datetime.fromisoformat(challenge.expires.replace("Z", "+00:00")).timestamp()
                    * 1000
                )
                deadline = min(deadline, challenge_deadline)
            if (
                retry_after is not None
                and _now_ms() + max(math.ceil(retry_after), 0) * 1000 < deadline
            ):
                unknown.retry_after = retry_after
            return unknown

        # The same Credential always sends the same idempotency key, so sending it again after
        # an unknown outcome gets Stripe's stored result for the first request, not a new charge.
        key = _charge_key(challenge.id, spt)
        reserved = await self._reserve(key, _record_expiry(challenge.expires), stripe_account)
        # The platform isn't the account a malformed record names: the charge stays pending, its
        # record untouched, without asking Stripe.
        if reserved.get("malformed_account"):
            unknown = StripeChargeError("stripe.outcome_unknown")
            raise outcome_unknown(unknown) from unknown
        record_expires: float = reserved["expires"]
        pending_intent: str | None = reserved.get("payment_intent")
        recorded_account: str | None = reserved.get("stripe_account")
        recorded_sdk: str | None = reserved.get("sdk")
        # This request's reservation, or none when recovering a charge an earlier request left
        # pending.
        owner: str | None = reserved.get("owner")
        lease: float | None = reserved.get("lease")
        sent = {"sdk": recorded_sdk}

        async def pending(
            error: StripeChargeError, account: str | None = stripe_account
        ) -> PaymentOutcomeUnknownError:
            """Record the charge as pending; ``account`` is the one its PaymentIntent, if any,
            was created on."""
            recorded = await self._unsettled(error, key, record_expires, account, sent["sdk"])
            if recorded is None:
                return outcome_unknown(error)
            return outcome_unknown(error, _RETRY_AFTER_SECONDS, recorded)

        async def read(payment_intent: str, status: str, account: str | None) -> str:
            """Read a PaymentIntent's status again; a failed read leaves the outcome unknown."""
            try:
                return await self._retrieve(payment_intent, account)
            except Exception as error:
                unknown = _status_error(payment_intent, status)
                raise await pending(unknown, account) from error

        # Stripe keeps idempotency keys per account: on another account, sending the charge
        # again would make a new charge. A pending charge stays pending until its Credential is
        # sent to the account it was first sent to.
        if owner is None and pending_intent is None and recorded_account != stripe_account:
            unknown = StripeChargeError("stripe.outcome_unknown")
            raise await pending(unknown) from unknown

        if pending_intent is not None:
            # A pending charge whose PaymentIntent is known is read from Stripe directly, on the
            # account recorded with it.
            pi: dict[str, Any] = {
                "id": pending_intent,
                "replayed": True,
                "status": await read(pending_intent, "processing", recorded_account),
            }
        else:
            try:
                # Options are resolved only when a PaymentIntent is created. A failure here sent
                # nothing to Stripe; it is handled below like a refusal.
                payment_options = await resolve_options(payment_intent_options, credential, request)
                resolved_metadata = merge_metadata(credential, user_metadata, payment_options)
                # A retry must send the create's parameters unchanged for Stripe to replay its
                # result, so a recovered charge sends the SDK identifier its record holds.
                if owner is None and recorded_sdk is not None:
                    resolved_metadata["mpp_sdk"] = recorded_sdk
                effective_sdk = resolved_metadata.get("mpp_sdk")
                if owner is not None:
                    # The options can set another ``mpp_sdk``: the reservation records the one the
                    # create is sent with, before it is sent.
                    if effective_sdk != recorded_sdk:
                        await self._record_sdk(key, owner, effective_sdk)
                    sent["sdk"] = effective_sdk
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
            except Exception as error:
                # An error Stripe replayed answered an earlier request that this server did not
                # leave pending: the Credential is being used again.
                if (
                    owner is not None
                    and isinstance(error, StripeChargeError)
                    and error.stripe.get("replayed") is True
                ):
                    await self._release(key, owner)
                    raise CredentialReplayedError("Payment has already been processed") from error
                if isinstance(error, StripeChargeError) and error.outcome == "unknown":
                    raise await pending(error) from error
                if owner is not None:
                    # Stripe did not charge for this request: its reservation is released.
                    await self._release(key, owner)
                    if isinstance(error, _ReplayedUnknown):
                        raise outcome_unknown(error.charge_error) from error.charge_error
                    raise
                # Recovering: a refusal that settles the earlier request's charge releases the
                # pending record and is the answer, but only from the account it was sent to.
                if recorded_account == stripe_account and _settles(error):
                    await self._release(key, None)
                    raise
                # Stripe refused the resend because its parameters differ from the first
                # create's: every retry gets the same answer, so the charge stays pending and
                # the answer has no ``retry_after``.
                if isinstance(error, _IdempotencyMismatch):
                    unknown = StripeChargeError(
                        "stripe.outcome_unknown",
                        stripe={"status_code": 400, "type": "idempotency_error"},
                    )
                    unknown.__cause__ = error
                    raise outcome_unknown(unknown) from error
                # A replayed Stripe 5xx keeps its answer; any other (such as a 429) says nothing
                # about the earlier request's charge, which stays pending.
                if isinstance(error, _ReplayedUnknown):
                    raise outcome_unknown(error.charge_error) from error.charge_error
                unknown = StripeChargeError(
                    "stripe.outcome_unknown",
                    stripe=error.stripe if isinstance(error, StripeChargeError) else {},
                )
                unknown.__cause__ = error
                raise await pending(unknown) from error

        # Stripe's stored result for an earlier request that this server did not leave pending:
        # the Credential is being used again, as in mppx.
        if pi["replayed"] and owner is not None:
            await self._release(key, owner)
            raise CredentialReplayedError("Payment has already been processed")
        # When recovering, a replayed status that may still change is read again from Stripe,
        # since a replay keeps returning the first response.
        status: str = pi["status"]
        if (
            pi["replayed"]
            and pending_intent is None
            and status != "succeeded"
            and status not in _NOT_CHARGED_STATUSES
        ):
            status = await read(pi["id"], status, stripe_account)
        if status == "requires_action":
            await self._release(key, owner)
            raise PaymentActionRequiredError("Stripe PaymentIntent requires action")
        # The account the PaymentIntent was created on.
        pi_account = recorded_account if pending_intent is not None else stripe_account
        if status != "succeeded":
            failed = _status_error(pi["id"], status)
            if failed.outcome == "unknown":
                raise await pending(failed, pi_account) from failed
            await self._release(key, owner)
            raise failed
        claimed = await self._claim(key, record_expires)
        if claimed is None:
            unknown = StripeChargeError(
                "stripe.outcome_unknown", stripe={"payment_intent": pi["id"], "status": "succeeded"}
            )
            # Record the charge as pending with its PaymentIntent, so the same Credential sent
            # again reads it from Stripe at once instead of waiting out this request's lease.
            recorded = await self._unsettled(unknown, key, record_expires, pi_account, sent["sdk"])
            if recorded is not None:
                raise outcome_unknown(unknown, _RETRY_AFTER_SECONDS, recorded) from unknown
            retry_after = (lease - _now_ms()) / 1000 if lease is not None else _RETRY_AFTER_SECONDS
            raise outcome_unknown(unknown, retry_after, record_expires) from unknown
        if not claimed:
            raise CredentialReplayedError("Payment has already been processed")

        return Receipt.success(
            reference=pi["id"],
            method="stripe",
            external_id=parsed_request.externalId,
        )

    async def _update_record(self, key: str, fn: Callable[[Any | None], tuple[Any, _R]]) -> _R:
        """Apply *fn* to a charge record with ``_update``.

        A store that refuses atomic updates (such as Redis denying EVAL) is replaced, for this
        intent, by an in-memory store, so charges keep working with recovery scoped to this
        process, as ``tempo.charge`` does for its sponsor budget.
        """
        try:
            return await _update(self._records(), key, fn)
        except NotImplementedError:
            if self._store_in_process:
                raise
            _logger.warning(
                "stripe.charge's store cannot update records atomically, so charge records are "
                "kept in this process. Pass a store that supports it to recover charges on any "
                "instance."
            )
            self._store = MemoryStore()
            self._store_in_process = True
            return await _update(self._records(), key, fn)

    async def _reserve(
        self, key: str, expires: float, stripe_account: str | None
    ) -> dict[str, Any]:
        """Reserve a Credential's charge before it is sent to Stripe, as mppx's ``reserve``.

        Returns this request's reservation (``owner``, ``lease``), or none when an earlier request
        left the charge pending: the only case in which Stripe's replayed result can pay for
        this request. A Credential already served is a replay, one reserved by a request still
        in flight is already being processed, and a store that can't be written stops the charge
        before Stripe sees it. A reservation whose lease ran out counts as pending.
        """
        owner = uuid.uuid4().hex
        lease = _now_ms() + _LEASE_MS
        sdk = sdk_identifier()

        def change(raw: Any | None) -> tuple[Any, dict[str, Any] | str]:
            current = _live(raw)
            if current is None:
                # As with a marker claim, a deadline that passed before the write grants nothing.
                if expires <= _now_ms():
                    return _NOOP, _RESERVED
                value = _record(
                    expires=expires,
                    lease=lease,
                    owner=owner,
                    sdk=sdk,
                    stripeAccount=stripe_account,
                    type=_RESERVED,
                )
                return value, {
                    "expires": expires,
                    "owner": owner,
                    "lease": lease,
                    "sdk": sdk,
                    "stripe_account": stripe_account,
                }
            lapsed = current["type"] == _RESERVED and current["lease"] <= _now_ms()
            if (lapsed or current["type"] == _PENDING) and _malformed_account(current):
                return _NOOP, {"expires": current["expires"], "malformed_account": True}
            if lapsed:
                value = _record(
                    expires=current["expires"],
                    sdk=_sdk_of(current),
                    stripeAccount=_account_of(current),
                    type=_PENDING,
                )
                return value, {
                    "expires": current["expires"],
                    "sdk": _sdk_of(current),
                    "stripe_account": _account_of(current),
                }
            if current["type"] == _PENDING:
                payment_intent = current.get("paymentIntent")
                return _NOOP, {
                    "expires": current["expires"],
                    "payment_intent": payment_intent if isinstance(payment_intent, str) else None,
                    "sdk": _sdk_of(current),
                    "stripe_account": _account_of(current),
                }
            return _NOOP, cast(str, current["type"])

        try:
            state = await self._update_record(key, change)
        except Exception as error:
            raise InternalPaymentError() from error
        if state == _SERVED:
            raise CredentialReplayedError("Payment has already been processed")
        if state == _RESERVED:
            raise CredentialReplayedError("Payment is already being processed")
        reservation = cast(dict[str, Any], state)
        if "owner" in reservation:
            # A request cancelled before it settles leaves its reservation: with an in-memory
            # store it is dropped once it expires, and doesn't hold a slot for good.
            self._drop_expired(key, reservation["expires"])
        return reservation

    async def _record_sdk(self, key: str, owner: str, sdk: str | None) -> None:
        """Record in this request's reservation the SDK identifier its create is sent with.

        A reservation that is no longer this request's, or a store that can't be written,
        stops the charge before Stripe sees it.
        """

        def change(raw: Any | None) -> tuple[Any, bool]:
            current = _live(raw)
            if current is None or current["type"] != _RESERVED or current["owner"] != owner:
                return _NOOP, False
            rest = {k: v for k, v in current.items() if k != "sdk"}
            return _record(**rest, **({"sdk": sdk} if sdk is not None else {})), True

        try:
            recorded = await self._update_record(key, change)
        except Exception as error:
            raise InternalPaymentError() from error
        if not recorded:
            raise InternalPaymentError() from RuntimeError(
                "The charge reservation was lost before the charge was sent."
            )

    async def _release(self, key: str, owner: str | None) -> None:
        """Delete a Credential's record once Stripe has definitively not charged for it: this
        request's own reservation or, when recovering, the pending record."""

        def change(raw: Any | None) -> tuple[Any, None]:
            current = _live(raw)
            matches = current is not None and (
                current["type"] == _RESERVED and current["owner"] == owner
                if owner is not None
                else current["type"] == _PENDING
            )
            return (None if matches else _NOOP), None

        with contextlib.suppress(Exception):
            await self._update_record(key, change)

    async def _unsettled(
        self,
        error: StripeChargeError,
        key: str,
        expires: float,
        stripe_account: str | None,
        sent_sdk: str | None,
    ) -> float | None:
        """Record a charge whose outcome is unknown as pending, with its PaymentIntent when known,
        so the same Credential sent again recovers Stripe's result. ``stripe_account`` is the
        account the error's PaymentIntent, if any, was created on. Returns the record's expiry,
        or ``None`` when it wasn't written or the Credential was already served."""

        def change(raw: Any | None) -> tuple[Any, float | None]:
            current = _live(raw)
            if current is not None and current["type"] == _SERVED:
                return _NOOP, None
            kept = current["expires"] if current is not None else expires
            # The record keeps the account the charge was first sent to, any PaymentIntent it
            # has, and the SDK identifier its create was sent with, which a retry must send
            # unchanged. A record that holds none keeps none.
            account = _account_of(current) if current is not None else stripe_account
            if current is not None and _malformed_account(current):
                account = current["stripeAccount"]  # Kept as stored: it names no known account.
            sdk = _sdk_of(current) if current is not None else sent_sdk
            recorded_intent = (
                current.get("paymentIntent")
                if current is not None and current["type"] == _PENDING
                else None
            )
            # The error's PaymentIntent is recorded only with the account it was created on, so
            # a stale request can't pair it with another account in a newer record.
            payment_intent = (
                recorded_intent
                if isinstance(recorded_intent, str)
                else _string(error.stripe.get("payment_intent"))
                if account == stripe_account
                else None
            )
            value = _record(
                expires=kept,
                paymentIntent=payment_intent,
                sdk=sdk,
                stripeAccount=account,
                type=_PENDING,
            )
            return value, kept

        try:
            recorded = await self._update_record(key, change)
        except Exception:
            return None
        if recorded is not None:
            self._drop_expired(key, recorded)
        return recorded

    async def _claim(self, key: str, expires: float) -> bool | None:
        """Mark a success as served for its request, once. Returns whether this request claimed
        it, or ``None`` when the record couldn't be written."""

        def change(raw: Any | None) -> tuple[Any, bool]:
            current = _live(raw)
            if current is not None and current["type"] == _SERVED:
                return _NOOP, False
            return _record(expires=expires, type=_SERVED), True

        try:
            claimed = await self._update_record(key, change)
        except Exception:
            self._drop_expired(key, expires)
            return None
        if claimed:
            # In the background: a cancellation landing on this write must not cost the request
            # its Receipt now that the record is served.
            self._spawn(self._expire_served(key, expires))
        return claimed

    async def _expire_served(self, key: str, expires: float) -> None:
        """Give a served record its expiry in the store's backend, so the store can reclaim it.
        Served is final, so writing it again can't undo a transition."""
        ttl_ms = expires - _now_ms()
        if ttl_ms <= 0:
            return
        try:
            await self._store.put(key, _record(expires=expires, type=_SERVED), ttl_ms=ttl_ms)
        except Exception as error:
            _logger.error("pympp: stripe charge record failed: %s", type(error).__name__)

    def _spawn(self, coroutine: Coroutine[Any, Any, None]) -> None:
        """Run *coroutine* in a task kept referenced until it finishes."""
        task = asyncio.get_running_loop().create_task(coroutine)
        self._cleanups.add(task)
        task.add_done_callback(self._cleanups.discard)

    def _drop_expired(self, key: str, expires: float) -> None:
        """With an in-memory store, delete a record left pending or reserved once it expires.
        Other stores keep it until the key is written again or their own cleanup runs.

        Each record has at most one pending timer, and a timer is forgotten once it fires.
        """
        if not isinstance(self._store, MemoryStore):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return

        def drop() -> None:
            if self._timers.get(key) is handle:
                del self._timers[key]

            async def run() -> None:
                def change(raw: Any | None) -> tuple[Any, None]:
                    return (None if raw is not None and _live(raw) is None else _NOOP), None

                with contextlib.suppress(Exception):
                    await self._update_record(key, change)

            self._spawn(run())

        if (previous := self._timers.pop(key, None)) is not None:
            previous.cancel()
        handle = loop.call_later(max(0.0, expires - _now_ms()) / 1000 + 0.001, drop)
        self._timers[key] = handle

    async def _retrieve(self, payment_intent: str, stripe_account: str | None) -> str:
        """Read a PaymentIntent's current status on the Connect account it was created on."""
        if self._client is not None:
            payment_intents = _resolve_payment_intents(self._client)
            options: dict[str, Any] = {
                "stripe_version": stripe_defaults.MACHINE_PAYMENTS_API_VERSION
            }
            if stripe_account is not None:
                options["stripe_account"] = stripe_account
            if callable(retrieve_async := getattr(payment_intents, "retrieve_async", None)):
                result = await cast(Any, retrieve_async)(payment_intent, options=options)
            elif callable(retrieve := getattr(payment_intents, "retrieve", None)):
                result = await asyncio.to_thread(
                    cast(Any, retrieve), payment_intent, options=options
                )
            else:
                raise TypeError("Stripe client cannot retrieve PaymentIntents")
            status = getattr(result, "status", None)
        else:
            http_client = await self._get_http_client()
            auth_value = base64.b64encode(f"{self._secret_key}:".encode()).decode()
            headers = {
                "Authorization": f"Basic {auth_value}",
                "Stripe-Version": stripe_defaults.MACHINE_PAYMENTS_API_VERSION,
            }
            if stripe_account is not None:
                headers["Stripe-Account"] = stripe_account
            path = quote(payment_intent, safe="")
            url = f"{stripe_defaults.STRIPE_API_BASE}/payment_intents/{path}"
            response = await http_client.get(url, headers=headers)
            if not response.is_success:
                raise RuntimeError(f"Stripe PaymentIntent retrieve failed: {response.status_code}")
            body: Any = response.json()
            status = body.get("status") if is_dict(body) else None
        if not isinstance(status, str):
            raise TypeError("Stripe PaymentIntent has no status")
        return status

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
                "amount": request.amount.atomic,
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
            detail = error_detail if is_dict(error_detail) else {}
            if _idempotency_mismatch(
                getattr(err, "http_status", None),
                "idempotency_error"
                if type(err).__name__ == "IdempotencyError"
                else detail.get("type"),
                getattr(err, "code", None) or detail.get("code"),
            ):
                raise _IdempotencyMismatch("Payment is already being processed") from err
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
            fields = _sdk_error_fields(err)
            replayed = _is_idempotent_replay(getattr(err, "headers", None))
            status = fields.get("status_code")
            # Stripe stored a 5xx for this idempotency key: sending it again replays the same 5xx.
            if replayed and isinstance(status, int) and status >= 500:
                raise _ReplayedUnknown(
                    _charge_failure(StripeChargeError("stripe.outcome_unknown", stripe=fields), err)
                ) from err
            # A replayed error is the first request's final answer.
            if replayed:
                fields["replayed"] = True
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
            "amount": str(request.amount),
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
            fields: dict[str, Any] = {"status_code": response.status_code}
            if request_id := _string(response.headers.get("request-id")):
                fields["request_id"] = request_id
            replayed = _is_idempotent_replay(response.headers)
            # Stripe stored a 5xx for this idempotency key: the first request's outcome stays
            # unknown, and sending it again replays the same 5xx.
            if replayed and response.status_code >= 500:
                raise _ReplayedUnknown(StripeChargeError("stripe.outcome_unknown", stripe=fields))
            # A 409 means the first request with this key is still in flight. A different
            # Challenge uses a different key, so this credential is spent, as in mppx.
            if response.status_code == 409:
                raise CredentialReplayedError("Payment is already being processed")
            # A replayed error is the first request's final answer.
            if replayed:
                fields["replayed"] = True
            try:
                error_body: Any = response.json()
            except Exception:
                error_body = None
            stripe_error = error_body.get("error") if is_dict(error_body) else None
            if is_dict(stripe_error) and _idempotency_mismatch(
                response.status_code, stripe_error.get("type"), stripe_error.get("code")
            ):
                raise _IdempotencyMismatch("Payment is already being processed")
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
