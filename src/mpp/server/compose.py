"""Route handlers: configured server payment offers and their composition."""

from __future__ import annotations

import contextlib
import importlib
import inspect
import json
import re
import threading
import time
import weakref
from collections import deque
from collections.abc import Awaitable, Callable, Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, TypeAlias, cast

import anyio
from pydantic import ValidationError

from mpp import PAYMENT_AUTHORIZATION_HEADER, Challenge, Credential, Receipt, _body_digest, _https
from mpp._parsing import (
    ParseError,
    _b64_decode,
    _validate_expires,
    parse_received_authorization,
)
from mpp._typing import is_dict, is_mapping
from mpp._validation import Validation
from mpp.errors import (
    BadRequestError,
    CredentialReplayedError,
    InternalPaymentError,
    InvalidChallengeError,
    InvalidPayloadError,
    MalformedCredentialError,
    MultipleCredentialsError,
    OfferUnavailableError,
    PaymentError,
    PaymentOutcomeUnknownError,
    PaymentRequiredError,
    VerificationFailedError,
)
from mpp.events import PAYMENT_FAILED, PAYMENT_SUCCESS
from mpp.identity import _EMPTY_ROUTE, PaymentCheck, PaymentCheckInput, Rejected, Results, Route
from mpp.identity import _requirements as identity_requirements
from mpp.server import _payment_replay
from mpp.server._accept_payment import negotiate
from mpp.server._identity import (
    PAYER_MISMATCH,
    PAYER_UNKNOWN,
    X402_REJECTED,
    IdentityContext,
    IdentityRejectedError,
)
from mpp.server._problem import problem_details
from mpp.server.http import (
    PaymentRequired,
    PaymentResult,
    PaymentVerified,
    Request,
    Response,
    _DeferredPaymentVerified,
    _private,
)
from mpp.server.method import (
    SETTLING_METHOD,
    PreflightContext,
    RequestContext,
    RespondContext,
    ServerMethod,
    ValidateContext,
    VerifyContext,
    resolve,
)
from mpp.server.verify import (
    _application_meta,
    _authenticate_echo,
    _challenge_from_echo,
    _extract_payment_scheme,
    _payment_credential_count,
    _requests_match,
    _verify_or_challenge,
)
from mpp.x402 import siwx
from mpp.x402._header import InvalidHeaderError, decode_payment_signature
from mpp.x402._server import (
    X402Input,
    _contains_extensions,
    challenges_payment_required_header,
    route_extensions,
)
from mpp.x402._types import (
    PAYMENT_REQUIRED_HEADER,
    PAYMENT_SIGNATURE_HEADER,
    PaymentPayload,
    PaymentRequirements,
    requirements_match,
)

if TYPE_CHECKING:
    import httpx

    from mpp.server.mpp import Mpp
    from mpp.x402.siwx import SiwxOptions

BodyType = str | bytes | dict[str, Any]
BodyParamsType = BodyType | Callable[[Request], BodyType | Awaitable[BodyType]] | None
ROUTE_OPTION_KEYS = frozenset({"body", "description", "expires", "expires_in", "identity", "meta"})

MCP_URL_PREFIX = "mcp:"
"""URL prefix of MCP tool calls, which carry credentials in _meta, not an HTTP field."""


@dataclass
class ComposedChallenges:
    """Challenges issued by an unpaid handler.

    ``error`` is set when a submitted credential matched no offer, such as an
    x402 payment for requirements this route does not offer.
    """

    challenges: tuple[Challenge, ...]
    error: Exception | None = None
    x402: tuple[Challenge, ...] | None = None
    """The Challenges, in server order, that x402's ``PAYMENT-REQUIRED`` header describes.

    Accept-Payment orders and filters only the Payment Challenges: the x402 retry pays the
    first offer in server order whose requirements match, and SIWX rides on its offer.
    Defaults to ``challenges``.
    """


ComposedResult: TypeAlias = ComposedChallenges | tuple[Credential, Receipt]


_AFTER_HANDLER_MIN_VALID_SECONDS = 60
"""Seconds an after-handler authorization must stay valid past admission, to settle it later."""

_MAX_AFTER_HANDLER_CLAIMS = 100_000
"""Most pending claims, and most settled claims, kept at once (each key is under 200 bytes)."""


_MAX_AFTER_HANDLER_CLAIM_SECONDS = 24 * 60 * 60
"""Longest a claim lasts, however far off its authorization's ``validBefore`` is."""


class _Claim:
    """One pending claim on a Credential: only the request that made it can settle or end it."""

    __slots__ = ("key",)

    def __init__(self, key: str) -> None:
        self.key = key


class _CredentialClaims:
    """Process-local claims on Credentials answered by ``settle="after-handler"`` routes, so one
    Credential runs the paid handler once (mppx ``createCredentialClaims``).

    Shared by every route and thread in the process. A claim ends when it is released (nothing
    was charged), or when its Challenge expires (default: 15 minutes) and its authorization's
    ``validBefore`` has passed. Pending claims (handler not settled yet) are never evicted: when
    they are full, new Credentials are refused until some finish. Settled claims are evicted
    oldest first, since the token has spent their nonce and the facilitator's ``/verify``
    refuses a copy anyway.
    """

    def __init__(self, max_claims: int = _MAX_AFTER_HANDLER_CLAIMS) -> None:
        self._max = max_claims
        self._pending: dict[str, tuple[float, _Claim]] = {}
        self._settled: dict[str, float] = {}
        self._lock = threading.Lock()
        # Claims of dropped results, released by the next call that holds the lock: a
        # garbage-collection finalizer can run on a thread already holding it.
        self._dropped: deque[_Claim] = deque()
        # Expired claims are swept at most once a minute, so a claim costs O(1) on average.
        self._next_sweep = 0.0
        self._next_full_sweep = 0.0

    def _sweep(self, now: float) -> None:
        for key in [key for key, (until, _) in self._pending.items() if until <= now]:
            del self._pending[key]
        for key in [key for key, until in self._settled.items() if until <= now]:
            del self._settled[key]

    def claim(
        self, key: str, expires: str | None, valid_before: int | None = None
    ) -> _Claim | Literal["full", "replayed"]:
        """Claim ``key``: ``"replayed"`` for a live claim, ``"full"`` when too many are pending.

        The claim lasts until the Challenge expires, and at least until ``valid_before`` (Unix
        seconds), while a copy of the authorization could still be paid.
        """
        with self._lock:
            self._release_dropped()
            now = time.time()
            if now >= self._next_sweep:
                self._sweep(now)
                self._next_sweep = now + 60
            pending = self._pending.get(key)
            if pending is not None:
                if pending[0] > now:
                    return "replayed"
                del self._pending[key]
            settled = self._settled.get(key)
            if settled is not None:
                if settled > now:
                    return "replayed"
                del self._settled[key]
            # When full, expired claims are swept at most once a second, so refusing stays O(1).
            if len(self._pending) >= self._max and now >= self._next_full_sweep:
                self._sweep(now)
                self._next_full_sweep = now + 1
            if len(self._pending) >= self._max:
                return "full"
            until = _expiry_timestamp(expires)
            if until is None or until <= now:
                until = now + 15 * 60
            if valid_before is not None:
                until = max(until, min(valid_before, now + _MAX_AFTER_HANDLER_CLAIM_SECONDS))
            claim = _Claim(key)
            self._pending[key] = (until, claim)
            return claim

    def settle(self, claim: _Claim) -> None:
        """Mark a claim as settled, which lets it be evicted once settled claims are full."""
        with self._lock:
            self._release_dropped()
            pending = self._pending.get(claim.key)
            if pending is None or pending[1] is not claim:
                return
            del self._pending[claim.key]
            self._settled[claim.key] = pending[0]
            if len(self._settled) <= self._max:
                return
            # Evicts the oldest tenth in one pass, so eviction costs O(1) per claim on average.
            for evicted in list(self._settled)[: max(1, self._max // 10)]:
                del self._settled[evicted]

    def release(self, claim: _Claim) -> None:
        """End a pending claim: nothing was charged, so the Credential can be used again.

        A claim made since by another request for the same Credential is kept.
        """
        with self._lock:
            self._release_dropped()
            self._release(claim)

    def release_dropped(self, claim: _Claim) -> None:
        """Release a dropped result's claim at the next call, without taking the lock."""
        self._dropped.append(claim)

    def _release_dropped(self) -> None:
        while self._dropped:
            self._release(self._dropped.popleft())

    def _release(self, claim: _Claim) -> None:
        pending = self._pending.get(claim.key)
        if pending is not None and pending[1] is claim:
            del self._pending[claim.key]


def _expiry_timestamp(expires: str | None) -> float | None:
    try:
        return datetime.fromisoformat((expires or "").replace("Z", "+00:00")).timestamp()
    except (ValueError, TypeError, OverflowError):
        return None


_after_handler_claims = _CredentialClaims()


def _authorization_claim_key(payload: Any, request: Mapping[str, Any]) -> str:
    """Key on what the token spends once (chain, token, payer and EIP-3009 nonce), which a
    copy repeats however its payload is re-encoded or its Challenge rebuilt (x402)."""
    details = request.get("methodDetails")
    chain_id = details.get("chainId") if is_mapping(details) else None
    fields: Mapping[str, Any] = cast("Mapping[str, Any]", payload) if is_mapping(payload) else {}
    parts = (
        "evm/charge",
        chain_id,
        request.get("currency"),
        fields.get("from"),
        fields.get("nonce"),
    )
    return ":".join(str(part).lower() for part in parts)


@dataclass(frozen=True, slots=True)
class _Deferred:
    """A ``settle="after-handler"`` Credential that passed its checks and waits to settle."""

    context: VerifyContext
    credential: Credential
    request: dict[str, Any]
    claim: _Claim
    match: _PayerMatch


class _MethodIntent:
    """Runs a server method's hooks for one prepared offer."""

    # With a stable binding, the hooks settle against the Credential's whole echoed
    # request, not the route's current one (see _context).
    _settles_echo = True

    def __init__(
        self,
        method: ServerMethod,
        input: dict[str, Any],
        http_request: Request | None = None,
        gate: _PaymentGate | None = None,
        after_handler: bool = False,
    ) -> None:
        self.name = method.intent
        # settle="after-handler": verify checks the Credential and leaves settlement to
        # ``deferred``, run by the result's with_receipt().
        self._after_handler = after_handler
        # Named so no other intent passed to verify_or_challenge has it by chance.
        self._after_handler_deferred: _Deferred | None = None
        self._method = method
        self._credential_grace = method._credential_grace
        self._issue_expiry_grace = method._issue_expiry_grace
        self._input = input
        self._http_request = http_request
        # The route's identity payment check, run after authentication and before settlement.
        self._gate = gate
        # The management response the method's ``respond`` hook returned, if any.
        self.response: Response | None = None
        # Set once settlement returned a receipt, so a later failure (the payer match or the
        # ``respond`` hook) is known to follow a payment that may have landed.
        self.settled = False
        # The payer match the payment check returned for this Credential, once it passed.
        self._match: _PayerMatch | None = None

    def _context(self, credential: Credential, request: dict[str, Any]) -> VerifyContext:
        """The verify context of ``credential``, its payload parsed by the method's model."""
        try:
            payload = self._method.method.parse_payload(credential.payload)
        except ValidationError as error:
            raise InvalidPayloadError(str(error)) from error
        echo = credential.challenge
        try:
            opaque = _b64_decode(echo.opaque) if echo.opaque else None
        except ParseError:
            opaque = None
        if self._method.stable_binding is not None and echo.request:
            # The challenge pays this request by binding, so it is the echoed request the
            # client signed, not the route's current one.
            with contextlib.suppress(ParseError):
                echoed = _b64_decode(echo.request)
                if is_dict(echoed):
                    request = echoed
        return VerifyContext(
            credential=replace(credential, payload=payload),
            request=self._input,
            challenge=_challenge_from_echo(
                echo, request, opaque if isinstance(opaque, dict) else None
            ),
            input=self._http_request,
        )

    async def recover_settled(self, credential: Credential, *, take: bool) -> Receipt | None:
        """The Receipt ``credential`` already settled for this request, if it may be recovered.

        With ``take``, uses the one replay the payment allows, and only after the route's
        payment check passed for this Credential and its vetted payer (if any) matches the
        recovered Receipt's payer, as a new settlement would be held to. A mismatch raises
        and leaves the record in place. Store errors recover nothing.
        """
        recover = self._method._recover
        request = self._http_request
        # A copy of an after-handler Credential gets no Receipt replay, which would run the
        # handler without settling.
        if recover is None or request is None or self._after_handler:
            return None
        if not _payment_replay.applies(request, credential.challenge):
            return None
        match = self._match
        # Taken only once the payment check passed for this Credential (``verify`` or
        # ``recover_expired`` sets the match).
        if take and match is None:
            return None
        try:
            receipt = await recover(request, credential, False)
        except Exception:  # noqa: BLE001 - a failing lookup recovers nothing
            return None
        if receipt is None or not take:
            return receipt
        assert match is not None
        match.after_settle(receipt)
        try:
            return await recover(request, credential, True)
        except Exception:  # noqa: BLE001 - a failing lookup recovers nothing
            return None

    async def recover_expired(
        self, credential: Credential, request: dict[str, Any]
    ) -> Receipt | None:
        """Recover the payment of an expired Challenge's Credential after its checks pass.

        The payload is validated and the route's payment check runs first, so a failed check
        leaves the one replay for a retry.
        """
        if self._after_handler:
            return None
        context = self._context(credential, request)
        self._match = (
            await self._gate(context.credential, context.challenge)
            if self._gate is not None
            else _PayerMatch()
        )
        return await self.recover_settled(credential, take=True)

    async def verify(self, credential: Credential, request: dict[str, Any]) -> Receipt:
        context = self._context(credential, request)
        match = _PayerMatch()
        if self._gate is not None:
            match = await self._gate(context.credential, context.challenge)
        self._match = match
        if self._after_handler:
            return await self._check(context, credential, request, match)
        receipt, _ = await self._method.settle(context, before_broadcast=match.before_broadcast)
        self.settled = True
        match.after_settle(receipt)
        if self._method.respond is not None:
            # Like mppx, after verification and before ``payment.success``.
            response = await resolve(
                self._method.respond(
                    RespondContext(
                        credential=context.credential,
                        request=context.request,
                        challenge=context.challenge,
                        input=context.input,
                        receipt=receipt,
                    )
                )
            )
            if response is not None and not isinstance(response, Response):
                raise TypeError("respond must return a Response or None")
            self.response = response
        return receipt

    async def _check(
        self,
        context: VerifyContext,
        credential: Credential,
        request: dict[str, Any],
        match: _PayerMatch,
    ) -> Receipt:
        """Check an after-handler Credential without spending it, and claim it.

        The claim stops a copy, sent again or concurrently, from running the paid handler while
        this one is in flight or after it settled. It lives in this process: across instances,
        settlement still accepts the authorization only once. Returns a placeholder Receipt that
        never leaves the engine: nothing has settled until the deferred settlement runs.
        """
        payload: Any = credential.payload
        if not is_mapping(payload):
            payload = context.credential.payload
            dump = getattr(payload, "model_dump", None)
            payload = dump(mode="json", by_alias=True) if callable(dump) else {}
        # The authorization must outlive the handler, or it could expire before it settles and
        # the handler would have run unpaid.
        try:
            valid_before = int(str(payload.get("validBefore")))
        except ValueError:
            valid_before = None
        if (
            valid_before is None
            or valid_before < int(time.time()) + _AFTER_HANDLER_MIN_VALID_SECONDS
        ):
            raise VerificationFailedError(
                f"authorization must stay valid at least {_AFTER_HANDLER_MIN_VALID_SECONDS} "
                "seconds to settle after the handler"
            )
        # Authenticated first (the facilitator's read-only /verify): a Credential that fails it
        # claims nothing, so it can neither hold nor reveal another payment's claim.
        assert self._method.validate is not None
        validation = await self._method.validate(
            ValidateContext(
                credential=context.credential,
                request=context.request,
                challenge=context.challenge,
                input=context.input,
                _http_request=context._http_request,
                operation="validate",
            )
        )
        if not isinstance(validation, Validation):
            raise VerificationFailedError("Intent returned an invalid validation result")
        match.before_broadcast(validation)
        claim = _after_handler_claims.claim(
            _authorization_claim_key(payload, request), credential.challenge.expires, valid_before
        )
        if claim == "replayed":
            raise CredentialReplayedError()
        if claim == "full":
            raise VerificationFailedError("too many payments are settling", retry_after=1)
        self._after_handler_deferred = _Deferred(context, credential, request, claim, match)
        return Receipt(
            status="success",
            timestamp=datetime.now(UTC),
            reference="",
            method=credential.challenge.method,
            payer=validation.payer,
        )


class _AfterHandlerSettlement:
    """Settles a ``settle="after-handler"`` payment in ``with_receipt()`` (mppx ``withReceipt``).

    A handler response with status 400 or more charges nothing and releases the claim. Any other
    settles once: later calls get the same outcome. A result dropped before ``with_receipt()``
    (its handler raised, say) releases the claim when it is collected, since nothing settled.
    """

    def __init__(
        self,
        handler: ComposedHandler,
        request: Request,
        call: _Call,
        offer: _PreparedOffer,
        deferred: _Deferred,
    ) -> None:
        self._handler = handler
        self._request = request
        self._call = call
        self._offer = offer
        self._deferred = deferred
        self._lock = anyio.Lock()
        self._outcome: Any = None
        self._error: Exception | None = None
        self._state = _SettlementState()
        weakref.finalize(self, _release_unsettled, self._state, deferred.claim)

    def __call__(self, response: Any) -> Awaitable[Any]:
        status = getattr(response, "status", None)
        if not isinstance(status, int):
            status = getattr(response, "status_code", None)
        if isinstance(status, bool) or not isinstance(status, int):
            raise TypeError("with_receipt() needs a response with an HTTP status")
        if status >= 400:
            # Nothing was charged, so the Credential can be used again.
            if not self._state.started:
                _after_handler_claims.release(self._deferred.claim)
            return _resolved(_private_response(response))
        self._state.started = True
        return self._settle_once(response)

    async def _settle_once(self, response: Any) -> Any:
        async with self._lock:
            # A raised outcome (one that may have landed) is kept too: settling again would
            # answer a payment that may have gone through with a fresh 402.
            if self._outcome is None and self._error is None:
                try:
                    self._outcome = await self._settle(response)
                except Exception as error:
                    self._error = error
                except BaseException:
                    if self._state.broadcasting:
                        # Cancelled once the payment may have gone out: later calls answer
                        # as for an unknown outcome and the claim stays.
                        self._error = InternalPaymentError()
                    else:
                        # Cancelled before anything was sent: the Credential can pay again.
                        self._state.started = False
                        _after_handler_claims.release(self._deferred.claim)
                    raise
            if self._error is not None:
                raise self._error
            return self._outcome

    async def _settle(self, response: Any) -> Any:
        deferred = self._deferred
        offer = self._offer
        method = offer.offer.method
        events = offer.offer.server._events
        token = SETTLING_METHOD.set(method)
        state = self._state

        def before_broadcast(validation: Validation) -> None:
            deferred.match.before_broadcast(validation)
            state.broadcasting = True

        try:
            try:
                receipt, _ = await method.settle(
                    deferred.context, before_broadcast=before_broadcast
                )
                deferred.match.after_settle(receipt)
            except Exception as error:
                _after_handler_claims.release(deferred.claim)
                await events.emit(
                    PAYMENT_FAILED,
                    {
                        "challenge": deferred.context.challenge,
                        "credential": deferred.credential,
                        "error": error,
                        "intent": method.intent,
                        "method": method.name,
                        "request": deferred.request,
                    },
                )
                if isinstance(error, PaymentError):
                    failed = await self._failure(error)
                    if failed is not None:
                        return _like(response, failed)
                raise
            _after_handler_claims.settle(deferred.claim)
            await events.emit(
                PAYMENT_SUCCESS,
                {
                    "challenge": deferred.context.challenge,
                    "credential": deferred.credential,
                    "intent": method.intent,
                    "method": method.name,
                    "receipt": receipt,
                    "request": deferred.request,
                },
            )
        finally:
            SETTLING_METHOD.reset(token)
        return PaymentVerified(credential=deferred.credential, receipt=receipt).with_receipt(
            response
        )

    async def _failure(self, error: PaymentError) -> Response | None:
        """The response replacing the handler's when settlement failed, as before the handler.

        A payment that may have landed (``InternalPaymentError``, ``PaymentOutcomeUnknownError``)
        is raised, as it is on a route that settles first, rather than invite a second payment.
        """
        if isinstance(error, (InternalPaymentError, PaymentOutcomeUnknownError)):
            return None
        if error.status == 403:
            headers = {"Cache-Control": "no-store", "Content-Type": "application/problem+json"}
            if error.retry_after is not None:
                headers["Retry-After"] = str(error.retry_after)
            return Response(
                status=403, headers=headers, body=json.dumps(error.to_problem_details())
            )
        # An ``expires_in`` Challenge counts from now, not from before the handler ran.
        offer = replace(self._offer, expires=_offer_expires(self._offer.offer))
        challenge = await offer.verify(None)
        if not isinstance(challenge, Challenge):
            return None
        return await self._handler._challenge_response(
            self._request, (challenge,), error, self._call
        )


@dataclass(slots=True)
class _SettlementState:
    """Whether an after-handler payment's settlement started, and whether it may have sent the
    payment (its broadcast began), read when its result is dropped."""

    started: bool = False
    broadcasting: bool = False


def _release_unsettled(state: _SettlementState, claim: _Claim) -> None:
    """Release the claim of a result dropped before its payment could have gone out.

    Runs as a garbage-collection finalizer, so it never takes the claim store's lock.
    """
    if not state.broadcasting:
        _after_handler_claims.release_dropped(claim)


async def _resolved(value: Any) -> Any:
    return value


def _like(handler_response: Any, response: Response) -> Any:
    """``response`` in the handler response's kind, so a framework endpoint can return it.

    Starlette (and FastAPI), Django and Flask (werkzeug) responses get a response of their own
    framework; any other kind gets the engine :class:`Response`.
    """
    if isinstance(handler_response, Response):
        return response
    modules = {cls.__module__.split(".", 1)[0] for cls in type(handler_response).__mro__}
    body = response.body or b""
    if "starlette" in modules:
        from mpp.server.decorator import to_framework_response

        return to_framework_response(response)
    if "django" in modules:
        http: Any = importlib.import_module("django.http")
        result = http.HttpResponse(body, status=response.status)
        for name in response.headers:
            if name.lower() != "content-length":
                result[name] = ", ".join(response.headers.get_list(name))
        return result
    if "werkzeug" in modules or "flask" in modules:
        wrappers: Any = importlib.import_module("werkzeug.wrappers")
        return wrappers.Response(
            body,
            status=response.status,
            headers=[
                (name, value)
                for name, value in response.headers.multi_items()
                if name.lower() != "content-length"
            ],
        )
    return response


def _private_response(response: Any) -> Any:
    """Keep a failed after-handler response, answered for one payer, out of shared caches."""
    if isinstance(response, Response):
        headers = response.headers.copy()
        headers["Cache-Control"] = _private(headers.get("cache-control"))
        return response.copy(headers=headers)
    target = getattr(response, "headers", None)
    with contextlib.suppress(TypeError, AttributeError):
        if target is not None:
            target["Cache-Control"] = _private(target.get("cache-control"))
    return response


class _X402MethodIntent(_MethodIntent):
    """A method intent that x402 clients can also pay."""

    @property
    def route_binding(self) -> str:
        return getattr(self._method.x402, "route_binding", "required")

    def x402_requirements(self, request: dict[str, Any]) -> PaymentRequirements:
        assert self._method.x402 is not None
        return self._method.x402.x402_requirements(request)

    def x402_credential_payload(
        self, payment: PaymentPayload, request: dict[str, Any]
    ) -> tuple[dict[str, Any], str | None]:
        assert self._method.x402 is not None
        return self._method.x402.x402_credential_payload(payment, request)

    async def x402_offers_network(self, request: dict[str, Any]) -> bool:
        """Whether the method offers x402 for this request's network (its facilitator's check)."""
        offers_network = getattr(self._method.x402, "x402_offers_network", None)
        if offers_network is None:
            return True
        return bool(await offers_network(request))

    @property
    def extensions(self) -> Mapping[str, Any] | None:
        """The x402 extensions the method declares in ``PAYMENT-REQUIRED``, if any."""
        return getattr(self._method.x402, "x402_extensions", None) or None

    @property
    def siwx(self) -> SiwxOptions | None:
        """The method's x402 ``sign-in-with-x`` options, when it accepts SIWX."""
        return getattr(self._method.x402, "siwx", None)

    @staticmethod
    def siwx_chain_id(request: Mapping[str, Any]) -> int | None:
        """EVM chain ID that SIWX proofs for this offer are signed for."""
        details = request.get("methodDetails")
        chain_id = details.get("chainId") if is_mapping(details) else None
        if isinstance(chain_id, bool) or not isinstance(chain_id, int):
            return None
        return chain_id


@dataclass(frozen=True, slots=True, eq=False)
class ServerOffer:
    """An eligible offer passed to ``Mpp(select_offers=...)``, selected by identity.

    ``request`` is the offer's read-only wire request for this call.
    """

    key: str
    method: ServerMethod
    request: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class OfferSelectionContext:
    """Context passed to ``select_offers``."""

    request: Request


SelectOffers: TypeAlias = Callable[
    [tuple[ServerOffer, ...], OfferSelectionContext],
    Sequence[ServerOffer] | Awaitable[Sequence[ServerOffer]],
]


@dataclass
class _Offer:
    """One payment offer configured on a particular Mpp server.

    Offers sharing a ``selection`` token pass through their server's ``select_offers``
    together; offers without one are never selected.
    """

    server: Mpp
    method: ServerMethod
    options: dict[str, Any]
    selection: object | None = None
    identity: Route = _EMPTY_ROUTE
    # Whether the route settles after its handler (settle="after-handler").
    after_handler: bool = False

    def owns(self, credential: Credential) -> bool:
        """Return whether this offer's server authenticated the credential."""
        if credential.challenge.realm != self.server.realm:
            return False
        try:
            _authenticate_echo(credential, secret_key=self.server.secret_keys)
        except (InvalidChallengeError, MalformedCredentialError):
            return False
        return True

    @property
    def meta(self) -> dict[str, str] | None:
        return self.options.get("meta")


@dataclass
class _PreparedOffer:
    """One configured offer resolved for the current request."""

    offer: _Offer
    intent: _MethodIntent
    request: dict[str, Any]
    expires: str | None
    body: BodyType | None
    header: str | None = None
    # Why this offer rejected the request's credential, when a fresh Challenge answered it.
    rejection: Exception | None = None
    # The HTTP request's own body, which a credential's digest must match when the offer binds
    # no body, as in mppx. None (an MCP tool call, or a body the integration didn't read) can't
    # prove a digest.
    http_body: bytes | None = None

    async def is_available(self) -> bool:
        """Return whether the method wants to advertise this prepared offer."""
        callback = self.offer.method.can_offer
        if callback is None:
            return True
        available = callback(deepcopy(self.request))
        if inspect.isawaitable(available):
            available = await available
        if not isinstance(available, bool):
            raise ValueError("can_offer must return bool")
        return available

    async def verify(
        self, authorization: str | None, x402: X402Input | None = None
    ) -> Challenge | tuple[Credential, Receipt]:
        """Verify this offer using its originating server."""
        server = self.offer.server
        token = SETTLING_METHOD.set(self.offer.method)
        try:
            return await self._verify(server, authorization, x402)
        finally:
            SETTLING_METHOD.reset(token)

    async def _verify(
        self, server: Mpp, authorization: str | None, x402: X402Input | None
    ) -> Challenge | tuple[Credential, Receipt]:
        rejections: list[Exception] = []
        result = await _verify_or_challenge(
            authorization=authorization,
            intent=self.intent,
            request=self.request,
            realm=server.realm,
            secret_key=server.secret_keys,
            method=self.offer.method.name,
            description=self.offer.options.get("description"),
            meta=self.offer.meta,
            expires=self.expires,
            body=self.body,
            events=server._events,
            header=self.header,
            unique_challenges=server.unique_challenges,
            x402=x402,
            stable_binding=self.offer.method.stable_binding,
            rejections=rejections,
            http_body=self.http_body,
        )
        if rejections:
            self.rejection = rejections[0]
        return result


@dataclass(frozen=True, slots=True)
class _PayerMatch:
    """Holds a settlement to the account a payment check vetted (none: anything matches).

    A method that validates before it broadcasts is held to it before any funds move; one that
    only verifies, after settlement.
    """

    vetted: str | None = None

    def before_broadcast(self, validation: Validation) -> None:
        self._match(validation.payer, settled=False)

    def after_settle(self, receipt: Receipt) -> None:
        self._match(receipt.payer, settled=True)

    def _match(self, payer: str | None, *, settled: bool) -> None:
        # A method that cannot say who paid cannot prove it was the vetted account.
        if not self.vetted:
            return
        if not payer:
            raise IdentityRejectedError("payment", PAYER_UNKNOWN, settled=settled)
        if payer.lower() != self.vetted.lower():
            raise IdentityRejectedError("payment", PAYER_MISMATCH, settled=settled)


_PaymentGate: TypeAlias = Callable[[Credential, Challenge], Awaitable[_PayerMatch]]


@dataclass
class _Call:
    """State shared by the offers prepared for one request.

    ``identity`` runs each identity verifier once for the whole call; ``settled`` is the offer
    that settled a payment, and ``checked`` the payment check values its gate recorded.
    ``issuers`` holds the ids of the prepared offers whose Challenges this call issued, and
    ``x402_networks`` whether each one's facilitator settles x402 on its network.
    """

    bodies: dict[int, BodyType | None] = field(default_factory=dict[int, BodyType | None])
    prepared: list[_PreparedOffer] = field(default_factory=list[_PreparedOffer])
    issuers: set[int] = field(default_factory=set[int])
    x402_networks: dict[int, bool] = field(default_factory=dict[int, bool])
    identity: IdentityContext | None = None
    settled: _PreparedOffer | None = None
    checked: dict[PaymentCheck[Any], Any] = field(default_factory=dict[PaymentCheck[Any], Any])

    def gate(self, offer: _Offer, request: Request) -> _PaymentGate | None:
        """The payment check gate of an offer, or None when it has no payment check."""
        check = offer.identity.payment
        context = self.identity
        if check is None or context is None:
            return None

        async def run(credential: Credential, challenge: Challenge) -> _PayerMatch:
            outcome = await context.check(
                check,
                PaymentCheckInput(request=request, challenge=challenge, credential=credential),
            )
            if isinstance(outcome, Rejected):
                # The client may already have pushed this payment: reject without a fresh 402.
                raise IdentityRejectedError("payment", outcome)
            self.checked[check] = outcome.value
            return _PayerMatch(check.payer(outcome.value) if check.payer is not None else None)

        return run

    async def request_identity(self, offer: _Offer) -> Results | Rejected:
        """The outcome of an offer's request verifiers (valid with no values when it has none)."""
        if not offer.identity.request or self.identity is None:
            return Results()
        return await self.identity.verify(offer.identity)


class _AmbiguousOffersError(Exception):
    """Credential authenticates against indistinguishable configured offers."""

    def __init__(self, offers: Sequence[_PreparedOffer]) -> None:
        self.offers = tuple(offers)
        super().__init__("credential matches multiple configured offers")


def _carries_payment_credential(headers: httpx.Headers) -> bool:
    """Whether ``Authorization`` or ``Payment-Authorization`` carries a Payment Credential.

    As mppx's ``paymentCredentialCount(headers) > 0``: an identity 403 for such a request must
    not say that no payment was settled.
    """
    return any(
        _extract_payment_scheme(value) is not None
        for name in ("Authorization", PAYMENT_AUTHORIZATION_HEADER)
        for value in headers.get_list(name)
    )


def _parse_credential(authorization: str | None) -> Credential | None:
    """Parse a Payment authorization header for offer routing."""
    payment_scheme = _extract_payment_scheme(authorization) if authorization else None
    try:
        return parse_received_authorization(payment_scheme) if payment_scheme else None
    except ParseError:
        return None


async def _prepare_offer(
    offer: _Offer,
    request: Request,
    credential: Credential | None,
    call: _Call,
) -> _PreparedOffer:
    """Resolve an offer's wire request, expiry and body for this call."""
    method = offer.method
    options = {
        key: value
        for key, value in offer.options.items()
        if key not in ROUTE_OPTION_KEYS and value is not None
    }
    input = {**(method.defaults or {}), **options}
    if method.resolve_request is not None:
        input = await resolve(
            method.resolve_request(
                RequestContext(request=input, credential=credential, input=request)
            )
        )
    wire = method.method.normalize_request(input)
    scope: dict[str, Any] = request.scope()
    if wire.get("_mppx_scope") is not None:
        scope = {**scope, "custom": wire["_mppx_scope"]}
    wire = {**wire, "_mppx_scope": scope}

    expires = _offer_expires(offer)

    body = offer.options.get("body")
    key = id(body)
    if key not in call.bodies:
        value: Any = body(request) if callable(body) else body
        if inspect.isawaitable(value):
            value = await value
        call.bodies[key] = value
    # MCP tool calls carry credentials in _meta, not an HTTP field: bind no header.
    mcp = request.url.startswith(MCP_URL_PREFIX)
    header = None if mcp else offer.server.credential_header
    prepared = _PreparedOffer(
        offer,
        _intent(method, input, request, call.gate(offer, request), offer.after_handler),
        wire,
        expires,
        call.bodies[key],
        header,
        http_body=None if mcp else request.body,
    )
    call.prepared.append(prepared)
    return prepared


async def _prepare_offers(
    offers: Sequence[_Offer],
    request: Request,
    credential: Credential | None,
    call: _Call,
    *,
    allow_empty: bool = False,
) -> list[_PreparedOffer]:
    """Prepare ``offers`` for this call, dropping any that can't be made for it.

    Like mppx's compose, an offer whose method raises :class:`~mpp.errors.OfferUnavailableError`
    is dropped and the others still go out. The error is raised only when no offer is left,
    unless ``allow_empty`` is set.
    """
    prepared: list[_PreparedOffer] = []
    # Keep only the message: the caught error's traceback references this call's frames,
    # including the request body.
    unavailable: str | None = None
    for offer in offers:
        try:
            prepared.append(await _prepare_offer(offer, request, credential, call))
        except OfferUnavailableError as error:
            unavailable = str(error)
    if unavailable is not None and not prepared and not allow_empty:
        raise OfferUnavailableError(unavailable)
    return prepared


_RETRY_CHALLENGE_TIMEOUT = 2.0
"""Longest wait, in seconds, for a ``rebuild_challenge_on_failure`` rebuild of the retry challenge.

The failed-verification 402 waits on it, so a ``resolve_request`` hook that stays pending can
delay it by at most this long before the original challenge is used (mppx
``retryChallengeTimeoutMs``).
"""


async def _rebuild_retry_challenge(
    offer: _Offer, request: Request, call: _Call
) -> Challenge | None:
    """Issue the challenge a fresh 402 would after verification fails, or None when the
    rebuild fails or outlasts :data:`_RETRY_CHALLENGE_TIMEOUT`.

    Verification can retire what ``resolve_request`` offered (a single-use recipient, a
    quote), so the rebuild runs it again without the credential. It reuses the call's body,
    so the challenge keeps the request's body digest.
    """

    async def rebuild() -> Challenge | None:
        prepared = await _prepare_offer(offer, request, None, call)
        result = await _issue(call, prepared, None)
        return result if isinstance(result, Challenge) else None

    try:
        # anyio, not asyncio.wait_for, so the bound also holds under trio.
        with anyio.fail_after(_RETRY_CHALLENGE_TIMEOUT):
            return await rebuild()
    except Exception:
        return None


async def _rebuild_failed_retry_challenge(
    prepared: _PreparedOffer, error: PaymentError, request: Request, call: _Call
) -> None:
    """Replace a failed verification's retry challenge when the offer's method opts in.

    Like mppx, only a failure before settlement returned a receipt is rebuilt: after it (the
    ``respond`` hook), the original challenge stays so the client resends the same payment
    instead of making a second one.
    """
    if (
        prepared.offer.method.rebuild_challenge_on_failure
        and isinstance(error.retry_challenge, Challenge)
        and not prepared.intent.settled
    ):
        rebuilt = await _rebuild_retry_challenge(prepared.offer, request, call)
        if rebuilt is not None:
            error.retry_challenge = rebuilt


def _offer_expires(offer: _Offer) -> str | None:
    """The challenge expiry an offer's route options set, if any."""
    expires_in = offer.options.get("expires_in")
    if expires_in is not None:
        return (datetime.now(UTC) + expires_in).isoformat()
    return offer.options.get("expires")


def _intent(
    method: ServerMethod,
    input: dict[str, Any],
    request: Request,
    gate: _PaymentGate | None,
    after_handler: bool = False,
) -> _MethodIntent:
    if method.x402 is not None:
        return _X402MethodIntent(method, input, request, gate, after_handler)
    return _MethodIntent(method, input, request, gate, after_handler)


def _validate_options(  # pyright: ignore[reportUnusedFunction]  # used by mpp.server.mpp
    options: Mapping[str, Any],
) -> dict[str, Any]:
    """Check route options shared by every method."""
    if options.get("expires") is not None and options.get("expires_in") is not None:
        raise ValueError("expires and expires_in cannot both be set")
    expires = options.get("expires")
    # Non-string values fall back to the default expiry in create_challenge.
    if isinstance(expires, str) and expires:
        _validate_expires(expires)
    expires_in = options.get("expires_in")
    if expires_in is not None and not isinstance(expires_in, timedelta):
        raise ValueError("expires_in must be a timedelta")
    description = options.get("description")
    if isinstance(description, str) and re.search(r"[\x00-\x08\x0a-\x1f\x7f]", description):
        # The Challenge's quoted-string cannot carry control characters other than HTAB.
        raise ValueError("description must not contain control characters")
    meta = options.get("meta")
    if meta is not None and (
        not is_dict(meta)
        or any(
            not isinstance(key, str) or not isinstance(value, str) for key, value in meta.items()
        )
    ):
        raise ValueError("meta must be a dict[str, str]")
    return dict(options)


class ComposedHandler:
    """A route handler presenting one or more payment offers.

    Call it with a :class:`~mpp.server.Request` to get :class:`~mpp.server.PaymentRequired`
    or :class:`~mpp.server.PaymentVerified`.
    """

    _offers: tuple[_Offer, ...]
    _composed: bool

    def __init__(self, *handlers: ComposedHandler) -> None:
        """Combine previously configured handlers."""
        if not handlers:
            raise ValueError("compose() requires at least one configured handler")
        if any(not isinstance(handler, ComposedHandler) for handler in handlers):
            raise TypeError("compose() accepts only configured handlers")
        self._offers = tuple(offer for handler in handlers for offer in handler._offers)
        if any(offer.after_handler for offer in self._offers):
            raise TypeError("compose() doesn't support routes with settle='after-handler' yet.")
        self._composed = True
        _check_identity_composition(self._offers)

    @classmethod
    def _from_offers(cls, offers: Sequence[_Offer], *, composed: bool) -> ComposedHandler:
        """Create a handler from newly configured offers."""
        handler = cls.__new__(cls)
        handler._offers = tuple(offers)
        handler._composed = composed
        _check_identity_composition(handler._offers)
        return handler

    @property
    def _binds_request_body(self) -> bool:
        """Whether an offer binds the Challenge to the request body (``digest=True`` or a
        ``body`` callable), so a body that can't be read must not read as no body."""
        return any(callable(offer.options.get("body")) for offer in self._offers)

    @property
    def needs_request_body(self) -> bool:
        """Whether an offer reads the request body.

        True when an offer's ``body`` option is a callable reading the request, or its
        method's ``resolve_request`` reads it (:attr:`ServerMethod.needs_request_body`).
        """
        return any(
            callable(offer.options.get("body"))
            or offer.method.needs_request_body
            # An identity verifier or payment check that reads the body (body=True).
            or offer.identity.body
            # An x402 sign-in-with-x grant that reads the body (SiwxOptions.body).
            or _siwx_reads_body(offer.method)
            for offer in self._offers
        )

    @property
    def methods(self) -> tuple[ServerMethod, ...]:
        """The configured method of each offer."""
        return tuple(offer.method for offer in self._offers)

    async def __call__(self, request: Request) -> PaymentResult:
        """Verify the request's credential, or return the challenges to pay.

        A route with identity runs its verifiers first: an offer whose verifiers reject is not
        offered, and when every offer rejects (or the credential's offer does), the result is
        the rejection. The payment check runs on the paid retry before settlement.
        """
        if request.url.startswith(MCP_URL_PREFIX) and any(
            not offer.identity.empty for offer in self._offers
        ):
            raise TypeError("Route identity requires the HTTP transport.")
        if request.url.startswith(MCP_URL_PREFIX) and any(
            offer.after_handler for offer in self._offers
        ):
            raise TypeError("settle='after-handler' needs the HTTP transport.")
        call = _Call(identity=IdentityContext(request))
        try:
            return await self._call(request, call)
        except IdentityRejectedError as rejected:
            # Only a 403 body reads the credential flag, so other codes skip the header scan.
            if rejected.rejection.stage == "request" and rejected.rejected.code == 403:
                rejected.credential = _carries_payment_credential(request.headers)
            return PaymentRequired(rejected.response, rejection=rejected.rejection)

    async def _call(self, request: Request, call: _Call) -> PaymentResult:
        server = self._offers[0].server
        refusal: BadRequestError | None = None
        if (
            # Any composed server's HTTPS-only mode covers the route, whatever the offer order.
            any(offer.server.require_https for offer in self._offers)
            and request.url.startswith(("http://", "https://"))
            and not _https.allows_request(request.url, request.headers)
        ):
            # Challenges and Credentials don't cross plain HTTP in HTTPS-only mode (mppx).
            refusal = BadRequestError("Payment requires HTTPS")
        elif (
            not request.url.startswith(MCP_URL_PREFIX)
            and _payment_credential_count(request.headers) > 1
        ):
            # More than one Payment credential is a bad request: 400 and no challenge, before
            # any preflight hook could answer with its own (mppx MultipleCredentialsError).
            refusal = MultipleCredentialsError()
        if refusal is not None:
            return PaymentRequired(
                Response(
                    status=refusal.status,
                    headers={
                        "Cache-Control": "no-store",
                        "Content-Type": "application/problem+json",
                    },
                    body=json.dumps(refusal.to_problem_details()),
                )
            )
        authorization = request.headers.get(
            PAYMENT_AUTHORIZATION_HEADER if server.requires_auth else "Authorization"
        )
        x402 = (
            X402Input(
                resource_url=request.url,
                payment_signature=request.headers.get(PAYMENT_SIGNATURE_HEADER),
                http_method=request.method,
            )
            if request.url.startswith(("http://", "https://"))
            else None
        )
        handled = await self._preflight(request, authorization, call)
        if handled is not None:
            return PaymentRequired(handled)
        try:
            result = await self._verify(authorization, request, x402, call)
        except PaymentError as error:
            if isinstance(error.retry_challenge, Challenge):
                return PaymentRequired(
                    await self._challenge_response(request, (error.retry_challenge,), error, call)
                )
            if error.status == 403:
                headers = {
                    "Cache-Control": "no-store",
                    "Content-Type": "application/problem+json",
                }
                if error.retry_after is not None:
                    headers["Retry-After"] = str(error.retry_after)
                return PaymentRequired(
                    Response(
                        status=error.status,
                        headers=headers,
                        body=json.dumps(error.to_problem_details()),
                    )
                )
            raise
        if isinstance(result, ComposedChallenges):
            return PaymentRequired(
                await self._challenge_response(
                    request, result.challenges, result.error, call, result.x402
                )
            )
        credential, receipt = result
        identity = Results()
        if call.settled is not None:
            requested = await call.request_identity(call.settled.offer)
            assert isinstance(requested, Results)
            identity = Results({**requested.values, **call.checked})
            deferred = call.settled.intent._after_handler_deferred
            if deferred is not None:
                # Nothing has settled: the result's with_receipt() settles after the handler.
                return _DeferredPaymentVerified(
                    credential=credential,
                    receipt=None,  # pyright: ignore[reportArgumentType]
                    identity=identity,
                    settle=_AfterHandlerSettlement(self, request, call, call.settled, deferred),
                )
            if call.settled.offer.after_handler:
                # A grant that charges nothing (SIGN-IN-WITH-X) keeps the route's awaitable
                # with_receipt(), which only attaches the receipt.
                granted = PaymentVerified(credential=credential, receipt=receipt, identity=identity)
                return _DeferredPaymentVerified(
                    credential=credential,
                    receipt=receipt,
                    identity=identity,
                    settle=lambda response: _resolved(granted.with_receipt(response)),
                )
        verified = PaymentVerified(credential=credential, receipt=receipt, identity=identity)
        response = next(
            (offer.intent.response for offer in call.prepared if offer.intent.response is not None),
            None,
        )
        if response is None:
            return verified
        # The management response carries the receipt headers the route's would.
        return replace(verified, response=verified.with_receipt(response))

    async def _preflight(
        self, request: Request, authorization: str | None, call: _Call
    ) -> Response | None:
        """Run the offers' preflight hooks in order (mppx ``preflight``); the first response wins.

        Like mppx, only HTTP requests are preflighted, not MCP tool calls.
        """
        hooks = [offer for offer in self._offers if offer.method.preflight is not None]
        if not hooks or request.url.startswith(MCP_URL_PREFIX):
            return None
        # Like mppx, a route runs its identity verifiers before its preflight hook.
        hooks = [
            offer for offer in hooks if isinstance(await call.request_identity(offer), Results)
        ]
        credential = _parse_credential(authorization)
        if self._composed and any(
            offer.method.can_offer is not None or offer.selection is not None
            for offer in self._offers
        ):
            # Like mppx's compose, only offers can_offer and select_offers keep run their
            # preflight hook.
            call = _Call()
            try:
                prepared = await _prepare_offers(self._offers, request, None, call)
                kept = {
                    id(offer.offer) for offer in await self._advertised(prepared, request, call)
                }
            except ValueError:
                return None
            hooks = [offer for offer in hooks if id(offer) in kept]
        for offer in hooks:
            assert offer.method.preflight is not None
            options = {
                key: value
                for key, value in offer.options.items()
                if key not in ROUTE_OPTION_KEYS and value is not None
            }
            response = await resolve(
                offer.method.preflight(
                    PreflightContext(
                        input=request,
                        request={**(offer.method.defaults or {}), **options},
                        credential=credential,
                        realm=offer.server.realm,
                        secret_key=offer.server.secret_key,
                        secret_keys=offer.server.secret_keys,
                        expires=_offer_expires(offer),
                        header=offer.server.credential_header,
                    )
                )
            )
            if response is not None:
                if not isinstance(response, Response):
                    raise TypeError("preflight must return a Response or None")
                return response
        return None

    async def _challenge_response(
        self,
        request: Request,
        challenges: Sequence[Challenge],
        error: Exception | None,
        call: _Call,
        x402_challenges: Sequence[Challenge] | None = None,
    ) -> Response:
        """Build a 402 (or 410) challenge response with RFC 9457 problem details."""
        realm = self._offers[0].server.realm
        problem = (
            error
            if isinstance(error, PaymentError)
            else PaymentRequiredError(realm=realm, description=challenges[0].description)
        )
        headers = [
            ("WWW-Authenticate", challenge.to_www_authenticate(challenge.realm or realm))
            for challenge in challenges
        ]
        headers += [("Cache-Control", "no-store"), ("Content-Type", "application/problem+json")]
        # Tells the client when it may retry a temporary failure (core spec, Retry Behavior).
        if problem.retry_after is not None:
            headers.append(("Retry-After", str(problem.retry_after)))
        # Matched by terms, not request: a retained session Challenge may carry an older
        # request, and offers with the same terms share their payment check.
        issuers = _issuers(call, challenges, same_request=False)
        requirements = identity_requirements.merge(
            offer.offer.identity.requirements for offer in issuers
        )
        if requirements:
            headers.append(
                (identity_requirements.HEADER, identity_requirements.serialize(requirements))
            )
        # The payment check's own 402 headers cover every Challenge of the 402, not one offer's,
        # even when it lists no identity requirements (composed offers share one check). Offers
        # that issued a Challenge with its request decide, so one filtered out of this 402 (by
        # its identity verifiers or can_offer) with the same method and realm does not.
        check = next(
            (
                offer.offer.identity.payment
                for offer in (_issuers(call, challenges) or issuers)
                if offer.offer.identity.payment is not None
                and offer.offer.identity.payment.challenge is not None
            ),
            None,
        )
        if request.url.startswith(("http://", "https://")):
            # Withhold only the x402 offers whose facilitator doesn't settle their network:
            # the MPP offers and other x402 offers still go out.
            offered = [
                challenge
                for challenge in (challenges if x402_challenges is None else x402_challenges)
                if await _x402_offers_network(call, challenge)
            ]
            x402 = challenges_payment_required_header(
                offered,
                lambda challenge: _x402_accepts(call, challenge),
                request.url,
                request.method,
                str(error) if error is not None else None,
                lambda challenge: _x402_siwx(call, challenge, request.url),
                lambda challenge: _x402_extensions(call, challenge),
            )
            if x402 is not None:
                headers.append((PAYMENT_REQUIRED_HEADER, x402))
        if check is not None and check.challenge is not None and challenges:
            # Copies, once the 402's own headers are built: the hook can't change their terms.
            headers = _with_payment_check_headers(
                headers, check, await check.challenge(tuple(deepcopy(c) for c in challenges))
            )
        # A channel that is gone (session channel-not-found or channel-finalized) answers 410
        # as mppx's HTTP transport does; every other rejection stays a retryable 402.
        # Over HTTP the hint quotes every offer and says how to recover, as mppx's does.
        details = (
            problem_details(problem, challenges)
            if request.url.startswith(("http://", "https://"))
            else problem.to_problem_details(challenges[0].id)
        )
        return Response(
            status=410 if problem.status == 410 else 402,
            headers=headers,
            body=json.dumps(details),
        )

    async def _available(self, offer: _PreparedOffer) -> bool:
        """Whether to advertise a prepared offer; a direct single-offer handler always does."""
        return not self._composed or await offer.is_available()

    async def _verify(
        self, authorization: str | None, request: Request, x402: X402Input | None, call: _Call
    ) -> ComposedResult:
        """Verify a matching credential or issue every configured challenge.

        Without a Payment credential, an x402 ``PAYMENT-SIGNATURE`` pays the offer
        whose x402 requirements it echoes.
        """
        credential = _parse_credential(authorization)
        if credential is None and x402 is not None and x402.payment_signature:
            x402_result = await self._verify_x402(x402, request, call)
            if x402_result is not None:
                return x402_result
        if credential is not None:
            # Offers whose identity verifiers reject were never advertised to this caller, so
            # they cannot make the credential's offer ambiguous.
            prepared_offers = await self._identified(
                await _prepare_offers(
                    [
                        offer
                        for offer in self._offers
                        if offer.method.name == credential.challenge.method
                        and offer.method.intent == credential.challenge.intent
                    ],
                    request,
                    credential,
                    call,
                    # An unavailable offer matches no credential; the full offer list below
                    # still serves the others.
                    allow_empty=True,
                ),
                call,
            )
            try:
                selected_offer = self._select_offer(credential, prepared_offers)
            except _AmbiguousOffersError as error:
                challenges: list[Challenge] = []
                if request.url.startswith(("http://", "https://")):
                    await _check_x402_networks(call, error.offers)
                for prepared_offer in error.offers:
                    result = await _issue(call, prepared_offer, None)
                    if not isinstance(result, Challenge):
                        raise RuntimeError(
                            "offer without a credential returned a receipt"
                        ) from error
                    challenges.append(result)
                return ComposedChallenges(tuple(challenges))
            if selected_offer is not None:
                try:
                    result = await _issue(call, selected_offer, authorization)
                except PaymentError as error:
                    await _rebuild_failed_retry_challenge(selected_offer, error, request, call)
                    raise
                if isinstance(result, Challenge):
                    # Like mppx, the 402 names why the credential was rejected.
                    return ComposedChallenges(
                        (result,), error=_http_rejection(request, selected_offer)
                    )
                call.settled = selected_offer
                return result

        prepared = await self._identified(
            await _prepare_offers(self._offers, request, None, call), call
        )
        advertised = await self._advertised(prepared, request, call)
        siwx_error: Exception | None = None
        if credential is None:
            signed_in = await self._sign_in(request, advertised, call)
            if isinstance(signed_in, Exception):
                siwx_error = signed_in
            elif signed_in is not None:
                return signed_in
        challenges: list[Challenge] = []
        if request.url.startswith(("http://", "https://")):
            await _check_x402_networks(call, advertised)
        for prepared_offer in advertised:
            result = await _issue(call, prepared_offer, authorization)
            if not isinstance(result, Challenge):
                call.settled = prepared_offer
                return result
            challenges.append(result)
        issued = tuple(challenges)
        if self._composed:
            # Like mppx's compose, offers follow the client's Accept-Payment preferences.
            challenges = negotiate(
                request.headers.get("Accept-Payment"),
                challenges,
                lambda challenge: (challenge.method, challenge.intent),
            )
        if siwx_error is not None and challenges:
            # Report the rejected proof like a rejected Payment credential, as mppx does.
            reporter = next(offer for offer in advertised if _siwx_offer(offer) is not None)
            await reporter.offer.server._events.emit(
                PAYMENT_FAILED,
                {
                    "challenge": issued[0],
                    "credential": None,
                    "error": siwx_error,
                    "intent": reporter.intent.name,
                    "method": reporter.offer.method.name,
                    "request": reporter.request,
                },
            )
        # A credential no offer accepted gets the problem type of the first rejection.
        rejection = next(
            (
                rejected
                for offer in advertised
                if (rejected := _http_rejection(request, offer)) is not None
            ),
            None,
        )
        return ComposedChallenges(tuple(challenges), error=siwx_error or rejection, x402=issued)

    @staticmethod
    async def _sign_in(
        request: Request, advertised: Sequence[_PreparedOffer], call: _Call
    ) -> tuple[Credential, Receipt] | Exception | None:
        """Grant a request with a valid x402 ``SIGN-IN-WITH-X`` proof (mppx ``authorize``).

        Returns the credential and receipt of a granted wallet, nothing for a request
        without a proof or one ``grant`` refuses (it gets the route's 402), and the error
        for an invalid proof, whose 402 carries the spec's code.
        """
        header = request.headers.get(siwx.HEADER)
        if not header or request.url.startswith(MCP_URL_PREFIX):
            return None
        offers = [
            (offer, accepted)
            for offer in advertised
            if (accepted := _siwx_offer(offer)) is not None
        ]
        if not offers:
            return None
        try:
            payload = siwx.decode(header)
        except siwx.InvalidProofError as error:
            return VerificationFailedError(error.code)
        # Every offer on the proof's chain checks it with its own options, in order: its
        # verifier and origin, then its nonce store, then its grant, so a later offer's
        # policy can still grant the wallet. With none on that chain, the first offer
        # rejects the proof as an unsupported chain.
        candidates = [
            entry for entry in offers if payload["chainId"] == f"eip155:{entry[1][1]}"
        ] or offers[:1]
        rejection: siwx.InvalidProofError | None = None
        verified = False
        granted_offer: tuple[_PreparedOffer, siwx.VerifiedProof] | None = None
        # Stores this request already claimed the nonce in: offers sharing a store share the
        # claim, so a later offer can still grant the wallet, and no claim is ever released.
        claimed: list[object] = []
        for candidate, (options, chain_id) in candidates:
            try:
                proof = await siwx.verify(
                    chain_id=chain_id,
                    origin=options.origin,
                    store=options.store,
                    payload=payload,
                    verifier=options.verifier,
                    claim_nonce=False,
                )
                verified = True
                # Reserve the nonce before grant, so a replayed proof never reaches grant.
                if not any(store is options.store for store in claimed):
                    await siwx.claim(store=options.store, payload=payload)
                    claimed.append(options.store)
            except siwx.InvalidProofError as error:
                if error.code == "invalid_siwx_nonce" and verified:
                    return VerificationFailedError(error.code)
                rejection = rejection or error
                continue
            result = options.grant(proof.address, proof.chain_id, request)
            if inspect.isawaitable(result):
                result = await result
            granted = result is True
            if granted:
                granted_offer = (candidate, proof)
                break
        if granted_offer is None:
            if not verified and rejection is not None:
                return VerificationFailedError(rejection.code)
            return None
        offer, proof = granted_offer
        challenge = await offer.verify(None)
        if not isinstance(challenge, Challenge):
            raise RuntimeError("offer without a credential returned a receipt")
        call.settled = offer
        receipt = Receipt.success(
            reference=f"did:pkh:eip155:{proof.chain_id}:{proof.address}",
            method=offer.offer.method.name,
        )
        return Credential(challenge=challenge.to_echo(), payload={}), receipt

    @staticmethod
    async def _identified(prepared: Sequence[_PreparedOffer], call: _Call) -> list[_PreparedOffer]:
        """The prepared offers whose identity verifiers pass.

        Raises:
            IdentityRejectedError: The first offer's rejection, when every offer rejects.
        """
        kept: list[_PreparedOffer] = []
        rejections: list[Rejected] = []
        for offer in prepared:
            outcome = await call.request_identity(offer.offer)
            if isinstance(outcome, Rejected):
                rejections.append(outcome)
            else:
                kept.append(offer)
        if not kept and rejections:
            raise IdentityRejectedError("request", rejections[0])
        return kept

    async def _advertised(
        self, prepared: Sequence[_PreparedOffer], request: Request, call: _Call
    ) -> list[_PreparedOffer]:
        """The prepared offers to advertise: available ones, then server offer selection."""
        eligible = [offer for offer in prepared if await self._available(offer)]
        if not eligible:
            raise ValueError("No payment offers are available for this request")
        groups: dict[int, list[_PreparedOffer]] = {}
        for offer in eligible:
            if offer.offer.selection is not None:
                groups.setdefault(id(offer.offer.selection), []).append(offer)
        dropped: set[int] = set()
        for group in groups.values():
            kept = {id(offer) for offer in await _select_offers(group, request)}
            dropped.update(id(offer) for offer in group if id(offer) not in kept)
        advertised = [offer for offer in eligible if id(offer) not in dropped]
        # x402 requirements are looked up by challenge: never from an offer selection dropped.
        selected = {id(offer.offer) for offer in advertised}
        unselected = {id(offer.offer) for offer in eligible if id(offer) in dropped} - selected
        call.prepared = [offer for offer in call.prepared if id(offer.offer) not in unselected]
        return advertised

    async def _verify_x402(
        self,
        x402: X402Input,
        request: Request,
        call: _Call,
    ) -> ComposedResult | None:
        """Pay the offer an x402 payload addresses, or return every challenge."""
        prepared = await self._identified(
            await _prepare_offers(self._offers, request, None, call), call
        )
        x402_offers = [offer for offer in prepared if isinstance(offer.intent, _X402MethodIntent)]
        if not x402_offers:
            return None
        assert x402.payment_signature is not None
        advertised = await self._advertised(prepared, request, call)
        error: Exception
        try:
            payment = decode_payment_signature(x402.payment_signature)
        except InvalidHeaderError as decode_error:
            error = MalformedCredentialError(
                f"invalid {PAYMENT_SIGNATURE_HEADER} header: {decode_error}"
            )
        else:
            # Like a native credential, an x402 payment can only pay an offer this request
            # would have advertised.
            candidates = [
                offer
                for offer in x402_offers
                if any(offer is candidate for candidate in advertised)
                and requirements_match(
                    payment["accepted"],
                    cast(_X402MethodIntent, offer.intent).x402_requirements(offer.request),
                )
            ]
            if len(candidates) > 1:
                # Offers with the same terms: a payment carrying mppx's route binding pays the
                # offer whose binding it echoes, whatever the facilitators answer now.
                bound = [offer for offer in candidates if _x402_binds(payment, offer, x402)]
                if bound:
                    candidates = bound
            if len(candidates) > 1:
                # Otherwise pay through one whose facilitator settles x402 on the network, the
                # one the 402 advertised, before one whose facilitator does not.
                await _check_x402_networks(call, candidates)
                candidates.sort(key=lambda offer: call.x402_networks.get(id(offer)) is False)
            if candidates:
                offer = candidates[0]
                if offer.offer.identity.payment is not None:
                    # An x402 payment names no Challenge a proof could bind to.
                    raise IdentityRejectedError("payment", X402_REJECTED)
                try:
                    result = await _issue(call, offer, None, x402)
                except PaymentError as error:
                    await _rebuild_failed_retry_challenge(offer, error, request, call)
                    raise
                if isinstance(result, Challenge):
                    return ComposedChallenges((result,))
                call.settled = offer
                return result
            error = VerificationFailedError(
                "x402 payment payload does not match route requirements"
            )
        challenges: list[Challenge] = []
        await _check_x402_networks(call, advertised)
        for offer in advertised:
            result = await _issue(call, offer, None)
            if not isinstance(result, Challenge):
                raise RuntimeError("offer without a credential returned a receipt")
            challenges.append(result)
        # Report the rejected payment like a rejected Payment credential.
        reporter = x402_offers[0]
        await reporter.offer.server._events.emit(
            PAYMENT_FAILED,
            {
                "challenge": challenges[0],
                "credential": None,
                "error": error,
                "intent": reporter.intent.name,
                "method": reporter.offer.method.name,
                "request": reporter.request,
            },
        )
        return ComposedChallenges(tuple(challenges), error=error)

    @staticmethod
    def _select_offer(
        credential: Credential,
        offers: Sequence[_PreparedOffer],
    ) -> _PreparedOffer | None:
        """Choose the offer addressed by a credential."""
        try:
            echoed_request = (
                _b64_decode(credential.challenge.request) if credential.challenge.request else {}
            )
            echoed_meta = (
                _b64_decode(credential.challenge.opaque) if credential.challenge.opaque else None
            )
        except ParseError:
            return None

        if echoed_meta is not None and not isinstance(echoed_meta, dict):
            return None
        request_matches = [
            offer
            for offer in offers
            if _requests_match(echoed_request, offer.request, offer.offer.method.stable_binding)
        ]
        digest = credential.challenge.digest
        # Offers share the request's body, so hash each body at most once per credential.
        digest_checks: dict[int, bool] = {}

        def digest_matches(body: Any) -> bool:
            if digest is None:
                return False
            key = id(body)
            if key not in digest_checks:
                digest_checks[key] = _body_digest.verify(digest, body)
            return digest_checks[key]

        meta_matches = [
            offer
            for offer in request_matches
            if _application_meta(echoed_meta) == _application_meta(offer.offer.meta)
        ]
        # Authenticate the echo before hashing a body, so a forged echo costs no body scan.
        owned = {id(offer) for offer in meta_matches if offer.offer.owns(credential)}
        binding_matches = [
            offer
            for offer in meta_matches
            if (
                # An offer that binds no body takes a digest that matches the request's own body.
                digest is None
                or (
                    id(offer) in owned
                    and offer.http_body is not None
                    and digest_matches(offer.http_body)
                )
                if offer.body is None
                else digest_matches(offer.body)
            )
        ]
        authenticated_matches = [offer for offer in binding_matches if id(offer) in owned]
        if digest is not None:
            # An offer that binds the digest's body outranks one that only matches the
            # request's own body, so composing a method with and without digest=True stays
            # unambiguous.
            bound = [offer for offer in authenticated_matches if offer.body is not None]
            authenticated_matches = bound or authenticated_matches
        if len(authenticated_matches) > 1:
            # Like mppx, offers matched by stable binding (reusable challenges) may differ only
            # in unbound fields such as the quoted amount: the first configured one pays.
            if all(
                offer.offer.method.stable_binding is not None for offer in authenticated_matches
            ):
                # The offer whose request the client signed pays at that price; a reusable
                # challenge quoting a since-changed price falls back to the first.
                exact = [
                    offer
                    for offer in authenticated_matches
                    if _requests_match(echoed_request, offer.request, None)
                ]
                return (exact or authenticated_matches)[0]
            raise _AmbiguousOffersError(authenticated_matches)
        if authenticated_matches:
            return authenticated_matches[0]

        for prepared_offer in (*binding_matches, *request_matches, *offers):
            if prepared_offer.offer.owns(credential):
                return prepared_offer
        if binding_matches:
            return binding_matches[0]
        if request_matches:
            return request_matches[0]
        return offers[0] if offers else None


async def _select_offers(group: Sequence[_PreparedOffer], request: Request) -> list[_PreparedOffer]:
    """Apply the server's ``select_offers`` to offers of one selection group."""
    select = group[0].offer.server.select_offers
    assert select is not None
    offers = tuple(
        ServerOffer(
            key=offer.offer.method.key, method=offer.offer.method, request=_freeze(offer.request)
        )
        for offer in group
    )
    selected = await resolve(select(offers, OfferSelectionContext(request)))
    if not isinstance(selected, Sequence) or isinstance(selected, str | bytes):
        raise TypeError("select_offers must return a sequence of offers")
    if not selected:
        raise ValueError("select_offers must select at least one offer")
    kept: list[_PreparedOffer] = []
    previous = -1
    for offer in selected:
        index = next((i for i, candidate in enumerate(offers) if candidate is offer), -1)
        if index == -1:
            raise ValueError("select_offers must return only offers from its input")
        if index <= previous:
            raise ValueError("select_offers must preserve offer order and not repeat offers")
        previous = index
        kept.append(group[index])
    return kept


def _freeze(value: Any) -> Any:
    """Return a read-only deep copy of a JSON-like value."""
    if is_mapping(value):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list | tuple):
        return tuple(_freeze(item) for item in cast("list[Any] | tuple[Any, ...]", value))
    return value


def _http_rejection(request: Request, offer: _PreparedOffer) -> Exception | None:
    """Why an offer rejected an HTTP request's credential, for the 402's problem type.

    MCP tool calls keep answering a rejected credential with a fresh -32042 challenge.
    """
    return None if request.url.startswith(MCP_URL_PREFIX) else offer.rejection


def _x402_accepts(call: _Call, challenge: Challenge) -> PaymentRequirements | None:
    """Return the x402 requirements of the prepared offer that issued a challenge.

    Composed servers may share a realm with different tokens: the issuing offer's
    method decides the EIP-712 domain.
    """
    for prepared in _issued_by(call, challenge):
        # A route with a payment check does not accept x402, so it does not offer it.
        if _offers_x402(prepared):
            assert isinstance(prepared.intent, _X402MethodIntent)
            return prepared.intent.x402_requirements(challenge.request)
    return None


async def _issue(
    call: _Call, prepared: _PreparedOffer, authorization: str | None, x402: X402Input | None = None
) -> Challenge | tuple[Credential, Receipt]:
    """Verify a prepared offer, recording it as the issuer of any Challenge it answers with."""
    call.issuers.add(id(prepared))
    return await prepared.verify(authorization, x402)


def _x402_binds(payment: PaymentPayload, prepared: _PreparedOffer, x402: X402Input) -> bool:
    """Whether an x402 payment echoes the route binding this offer advertises."""
    body = prepared.body
    expected = route_extensions(
        http_method=x402.http_method,
        scope=prepared.request.get("_mppx_scope"),
        digest=_body_digest.canonical(_body_digest.compute(body)) if body is not None else None,
        meta=prepared.offer.meta,
    )
    return _contains_extensions(payment.get("extensions"), expected)


def _offers_x402(prepared: _PreparedOffer) -> bool:
    """Whether a prepared offer offers x402: a route with a payment check does not."""
    return (
        isinstance(prepared.intent, _X402MethodIntent) and prepared.offer.identity.payment is None
    )


async def _check_x402_networks(call: _Call, offers: Sequence[_PreparedOffer]) -> None:
    """Run the facilitator network checks of the offers about to issue Challenges.

    The checks run together, and before the Challenges are issued, so waiting on a
    facilitator neither adds up across offers nor shortens a Challenge's validity.
    """

    async def check(prepared: _PreparedOffer) -> None:
        assert isinstance(prepared.intent, _X402MethodIntent)
        call.x402_networks[id(prepared)] = await prepared.intent.x402_offers_network(
            prepared.request
        )

    pending = [
        prepared
        for prepared in offers
        if _offers_x402(prepared) and id(prepared) not in call.x402_networks
    ]
    if not pending:
        return
    if len(pending) == 1:
        await check(pending[0])
    else:
        async with anyio.create_task_group() as group:
            for prepared in pending:
                group.start_soon(check, prepared)
    # An ``expires_in`` Challenge counts its validity from when it is issued, after the wait.
    for prepared in offers:
        if prepared.offer.options.get("expires_in") is not None:
            prepared.expires = _offer_expires(prepared.offer)


async def _x402_offers_network(call: _Call, challenge: Challenge) -> bool:
    """Whether an offer that issued a challenge still offers x402 on its network.

    Only the offers that issued the challenge ask their facilitators: an offer with the same
    terms that issued nothing (its identity verifier or ``can_offer`` refused) is not asked.
    Offers with the same terms issue the same challenge, which x402 offers when any of their
    facilitators settles it.
    """
    issued = [
        prepared
        for prepared in _issuers(call, (challenge,))
        if id(prepared) in call.issuers and _offers_x402(prepared)
    ]
    if not issued:
        return True
    for prepared in issued:
        offered = call.x402_networks.get(id(prepared))
        if offered is None:
            assert isinstance(prepared.intent, _X402MethodIntent)
            offered = call.x402_networks[id(prepared)] = await prepared.intent.x402_offers_network(
                challenge.request
            )
        if offered:
            return True
    return False


def _x402_extensions(call: _Call, challenge: Challenge) -> Mapping[str, Any] | None:
    """Return the x402 extensions the offer that issued a challenge declares."""
    for prepared in _issuers(call, (challenge,)):
        if isinstance(prepared.intent, _X402MethodIntent):
            return prepared.intent.extensions
    return None


def _siwx_reads_body(method: Any) -> bool:
    """Whether a method's x402 ``sign-in-with-x`` grant reads the request body."""
    options = getattr(getattr(method, "x402", None), "siwx", None)
    return bool(getattr(options, "body", False))


def _siwx_offer(offer: _PreparedOffer) -> tuple[SiwxOptions, int] | None:
    """An offer's SIWX options and chain, when it accepts x402 ``sign-in-with-x``.

    Like mppx, an offer whose route has a payment check doesn't: a proof carries no
    Credential the check could vet.
    """
    intent = offer.intent
    if not isinstance(intent, _X402MethodIntent) or offer.offer.identity.payment is not None:
        return None
    options = intent.siwx
    chain_id = intent.siwx_chain_id(offer.request)
    if options is None or chain_id is None:
        return None
    return options, chain_id


def _x402_siwx(call: _Call, challenge: Challenge, url: str) -> siwx.Extension | None:
    """Return the x402 ``sign-in-with-x`` extension of the offer that issued a challenge."""
    for prepared in _issued_by(call, challenge):
        accepted = _siwx_offer(prepared)
        if accepted is not None:
            options, chain_id = accepted
            return siwx.create_extension(chain_id=chain_id, origin=options.origin, url=url)
    return None


def _issued_by(call: _Call, challenge: Challenge) -> list[_PreparedOffer]:
    """The prepared offers that may have issued a challenge, best match first.

    Offers this call issued come first, those whose facilitator settles x402 on the network
    before those whose facilitator does not. An offer with the same terms that issued nothing
    (its identity verifier, ``can_offer`` or offer selection refused it) comes last.
    """

    def rank(offer: _PreparedOffer) -> int:
        if id(offer) not in call.issuers:
            return 2
        return 1 if call.x402_networks.get(id(offer)) is False else 0

    return sorted(_issuers(call, (challenge,)), key=rank)


def _with_payment_check_headers(
    headers: list[tuple[str, str]],
    check: PaymentCheck[Any],
    extra: Mapping[str, str] | None,
) -> list[tuple[str, str]]:
    """Set a payment check's 402 headers, each of which it must list in ``response_headers``.

    Raises:
        TypeError: For a header the check does not list.
    """
    if not extra:
        return headers
    allowed = {name.lower() for name in check.response_headers}
    names = {name.lower() for name in extra}
    for name in names:
        if name not in allowed:
            raise TypeError(
                f'Payment check header "{name}" must be listed in its response_headers.'
            )
    return [(name, value) for name, value in headers if name.lower() not in names] + [
        (name, value) for name, value in extra.items()
    ]


def _issuers(
    call: _Call, challenges: Sequence[Challenge], *, same_request: bool = True
) -> list[_PreparedOffer]:
    """The prepared offers that issued ``challenges`` (by method, intent and realm, and
    unless ``same_request`` is False, request)."""
    return [
        prepared
        for prepared in call.prepared
        if any(
            prepared.offer.method.name == challenge.method
            and prepared.offer.method.intent == challenge.intent
            and prepared.offer.server.realm == challenge.realm
            and (not same_request or prepared.request == challenge.request)
            for challenge in challenges
        )
    ]


def _check_identity_composition(offers: Sequence[_Offer]) -> None:
    """Refuse compositions where a Credential could skip a payment check.

    A Credential names no offer, so it may reach any offer with the same terms: every offer
    with a payment check must share it, and offers with the same terms must agree on having it.
    """
    checks = {id(offer.identity.payment) for offer in offers if offer.identity.payment is not None}
    if len(checks) > 1:
        raise TypeError("Offers in a composed route must use the same identity payment check.")
    if not checks:
        return
    by_terms: dict[str, set[bool]] = {}
    for offer in offers:
        options = {k: v for k, v in offer.options.items() if k != "identity"}
        terms = json.dumps(
            [id(offer.server), offer.method.name, offer.method.intent, options],
            sort_keys=True,
            default=repr,
        )
        by_terms.setdefault(terms, set()).add(offer.identity.payment is not None)
    if any(len(kinds) > 1 for kinds in by_terms.values()):
        raise TypeError(
            "A composed route cannot pair offers with the same payment terms where only one "
            "has an identity payment check."
        )


def compose(*handlers: ComposedHandler) -> ComposedHandler:
    """Combine configured handlers while preserving each handler's server."""
    return ComposedHandler(*handlers)
