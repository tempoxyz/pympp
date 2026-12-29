"""Core verification logic for server-side payment handling."""

from __future__ import annotations

import base64
import re
import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, TypeVar, cast

import rfc8785

from mpp import (
    Challenge,
    ChallengeEcho,
    Credential,
    Receipt,
    _body_digest,
    _challenge_input,
    _challenge_mac,
    _constant_time_equal,
    _credential_expiry,
    _payment_stage,
)
from mpp._canonical import canonical_b64url
from mpp._parsing import (
    MAX_AUTHORIZATION_SIZE,
    ParseError,
    _b64_decode,
    count_payment_credentials,
    is_valid_payment_method_id,
    parse_received_authorization,
    with_received_credential_header,
)
from mpp._replay_store import check_fallback_allowed
from mpp._typing import is_dict, is_list
from mpp._units import transform_units
from mpp._validation import Validation
from mpp.errors import (
    CredentialReplayedError,
    InternalPaymentError,
    InvalidChallengeError,
    InvalidPayloadError,
    MalformedCredentialError,
    PaymentError,
    PaymentExpiredError,
    PaymentOutcomeUnknownError,
    VerificationError,
    VerificationFailedError,
    _BroadcastOutcomeUnknownError,
)
from mpp.events import CHALLENGE_CREATED, PAYMENT_FAILED, PAYMENT_SUCCESS, EventDispatcher
from mpp.x402._server import X402Input, X402Intent, x402_credential

DEFAULT_EXPIRES_MINUTES = 5


class Intent(Protocol):
    """Verification hooks for one intent: ``verify``, or ``validate`` and ``broadcast``."""

    name: str


async def _settle(intent: Any, credential: Credential, request: dict[str, Any]) -> Receipt:
    """Run ``validate`` then ``broadcast`` when the intent has them, else ``verify``.

    The validation's ``payer`` is copied to the receipt unless it already has one, and an
    invalid receipt ``method`` is replaced by the credential's. A broadcast whose outcome is
    unknown raises :class:`PaymentOutcomeUnknownError` for the credential.
    """
    # Imported here so this module's import list stays as on main.
    from mpp._parsing import receipt_with_valid_method

    try:
        if hasattr(intent, "broadcast"):
            validation = await intent.validate(credential, request)
            if not isinstance(validation, Validation):
                raise VerificationFailedError("Intent returned an invalid validation result")
            receipt: Receipt = await intent.broadcast(credential, request)
            if validation.payer is not None and receipt.payer is None:
                receipt = replace(receipt, payer=validation.payer)
            return receipt_with_valid_method(receipt, credential.challenge.method)
        return receipt_with_valid_method(
            await intent.verify(credential, request), credential.challenge.method
        )
    except _BroadcastOutcomeUnknownError as error:
        # The payment may still settle: the server answers without a Challenge, so the client
        # sends this credential again, which settles the same transaction (mppx).
        cause = error.__cause__ or error
        raise PaymentOutcomeUnknownError(
            credential.challenge,
            cause,
            credential=credential,
            request=request,
            transaction_hash=error.transaction_hash,
        ) from cause


def _settles_later(intent: Any) -> bool:
    """Whether the intent only checked the Credential and settles after the route's handler
    (``settle="after-handler"``), so ``payment.success`` waits for that settlement."""
    return getattr(intent, "_after_handler_deferred", None) is not None


async def _recover_settled(intent: Any, credential: Credential, *, take: bool) -> Receipt | None:
    """The Receipt a route intent recovers for an already settled ``credential``, if any.

    Only route intents that can recover a payment (``recover_settled``) ever return one.
    """
    recover = getattr(intent, "recover_settled", None)
    if recover is None:
        return None
    return await recover(credential, take=take)


async def _recover_expired(
    intent: Any, credential: Credential, request: dict[str, Any]
) -> Receipt | None:
    """Recover an expired Challenge's settled payment once its payload and payment check pass."""
    recover = getattr(intent, "recover_expired", None)
    if recover is None:
        return None
    return await recover(credential, request)


async def verify_or_challenge(
    *,
    authorization: str | None,
    intent: Intent,
    request: dict[str, Any],
    realm: str,
    secret_key: str | Sequence[str],
    method: str | None = None,
    description: str | None = None,
    meta: dict[str, str] | None = None,
    expires: str | None = None,
    body: str | bytes | dict[str, Any] | None = None,
    events: EventDispatcher | None = None,
    header: str | None = None,
    unique_challenges: bool = True,
    x402: X402Input | None = None,
    stable_binding: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
) -> Challenge | tuple[Credential, Receipt]:
    """Verify a payment credential or generate a new challenge.

    Set ``unique_challenges=False`` only for a verifier-first rolling upgrade. Tempo charge
    then accepts only pull (transaction) credentials, so set its ``supported_modes`` to
    ``["pull"]``. A zero-amount Tempo charge accepts only proof credentials, so it needs
    ``unique_challenges=True``.

    This is the core server-side function for handling payment authentication.
    It checks for an Authorization header, verifies the credential if present,
    or generates a new challenge if not.

    When `secret_key` is provided, the challenge ID is computed as HMAC-SHA256
    over the challenge parameters (realm|method|intent|request|expires|digest),
    cryptographically binding the ID to its contents. This enables stateless
    verification - the server can verify a challenge was issued by it without
    storing state.

    Args:
        authorization: The Authorization header value (or None if missing).
        intent: The payment intent to verify against.
        request: The payment request parameters.
        realm: The realm for the WWW-Authenticate header.
        secret_key: Server secret for HMAC-bound challenge IDs. Required.
            Enables stateless challenge verification by computing challenge IDs
            as HMAC-SHA256 over the challenge parameters. A sequence
            ``[current, *previous]`` rotates the secret: challenges are issued with the
            first and verified with any, as in mppx.
        method: The payment method name (defaults to "tempo").
        description: Optional human-readable description for newly issued challenges.
        meta: Optional opaque challenge metadata.
        expires: Challenge expiration (ISO 8601). Defaults to now + 5 minutes.
        body: Actual request body bytes, string, or JSON-like dict to bind with
            a SHA-256 digest. If provided, new challenges include a digest and
            submitted credentials must echo a matching digest.
        events: Optional dispatcher for challenge/payment lifecycle events.
        header: Optional HTTP field for the Payment credential. When set to
            ``Payment-Authorization``, issued challenges advertise that field
            so ``Authorization`` can carry application authentication.
        x402: Optional x402 request context. When the intent supports x402
            (:class:`~mpp.x402.X402Intent`) and the request carries no Payment
            credential, its ``PAYMENT-SIGNATURE`` value is bound to this route
            and verified instead.
        stable_binding: Compare only these fields of the echoed request with ``request``
            (plus the route scope) instead of requiring the two to be equal, as mppx does for
            a method's ``stableBinding``.

    Returns:
        If no valid Authorization header:
            A Challenge that should be returned as a 402 response.
        If Authorization is valid:
            A tuple of (Credential, Receipt) for the successful payment.

    Raises:
        ValueError: If ``method`` is not lowercase letters only. It is checked before any
            Challenge is issued or any intent hook runs, so an x402 payment never settles
            for a route whose Receipt could not be sent.

    Example:
        result = await verify_or_challenge(
            authorization=request.headers.get("Authorization"),
            intent=ChargeIntent(client),
            request={"amount": "1000", ...},
            realm="api.example.com",
            secret_key="my-server-secret",  # Enables HMAC-bound IDs
        )

        if isinstance(result, Challenge):
            return Response(
                status=402,
                headers={"WWW-Authenticate": result.to_www_authenticate(realm)},
            )

        credential, receipt = result
        return Response(
            {"data": "..."},
            headers={"Payment-Receipt": receipt.to_payment_receipt()},
        )
    """
    return await _verify_or_challenge(
        authorization=authorization,
        intent=intent,
        request=request,
        realm=realm,
        secret_key=secret_key,
        method=method,
        description=description,
        meta=meta,
        expires=expires,
        body=body,
        events=events,
        header=header,
        unique_challenges=unique_challenges,
        x402=x402,
        stable_binding=stable_binding,
    )


_E = TypeVar("_E", bound=BaseException)


def _without_tracebacks(error: _E) -> _E:
    """Drop the tracebacks of an error and the errors it chains, and return it.

    A traceback holds the frames that raised it, including the verifier's, which hold the
    request body and the list the error is recorded in. Kept past the request, that cycle
    would hold the body until the cyclic garbage collector runs.
    """
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        current.__traceback__ = None
        current = current.__cause__ or current.__context__
    return error


async def _verify_or_challenge(
    *,
    authorization: str | None,
    intent: Intent,
    request: dict[str, Any],
    realm: str,
    secret_key: str | Sequence[str],
    method: str | None = None,
    description: str | None = None,
    meta: dict[str, str] | None = None,
    expires: str | None = None,
    body: str | bytes | dict[str, Any] | None = None,
    events: EventDispatcher | None = None,
    header: str | None = None,
    unique_challenges: bool = True,
    x402: X402Input | None = None,
    stable_binding: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
    rejections: list[Exception] | None = None,
    http_body: bytes | None = None,
) -> Challenge | tuple[Credential, Receipt]:
    """:func:`verify_or_challenge`, recording in ``rejections`` why a credential was
    rejected when a fresh Challenge answers it, so a route can name that problem type.

    ``http_body`` is the HTTP request's own body, when read: a route that binds no ``body``
    checks a credential's digest against it, as mppx does."""
    secret_keys = _secret_keys(secret_key)
    secret_key = secret_keys[0]
    method_name = method or "tempo"
    # The x402 path builds its Credential from this name rather than parsing one, so check
    # it here: a name the grammar rejects would only fail once the payment had settled.
    if not is_valid_payment_method_id(method_name):
        raise ValueError(
            f"Invalid payment method name {method_name!r}: use lowercase letters only (a-z)."
        )
    request = transform_units(request)
    if method_name == "tempo" and intent.name == "charge":
        # Issued and matched alike, so a Challenge never offers push for a server memo.
        request = dict(_offer_pull_for_server_memo(request))

    # A direct intent left to fall back to an in-memory replay store would only fail
    # once a Credential arrives, after a payer may have paid on-chain. Refuse before
    # issuing any Challenge instead. Relay-backed intents have no local store.
    if getattr(intent, "_store", True) is None:
        check_fallback_allowed(
            f"{method_name}.{intent.name}", f"{type(intent).__name__}(store=...)"
        )

    async def new_challenge(offered: dict[str, Any] | None = None) -> Challenge:
        offered = request if offered is None else offered
        challenge = _create_challenge(
            method_name,
            intent.name,
            offered,
            realm,
            secret_key,
            description,
            # Marks the challenge when the intent accepts some credentials past its expiry.
            _credential_expiry.issuance_meta(intent, meta),
            expires,
            body,
            header,
            unique_challenges,
        )
        if events is not None:
            await events.emit(
                CHALLENGE_CREATED,
                {
                    "challenge": challenge,
                    "intent": intent.name,
                    "method": method_name,
                    "request": offered,
                },
            )
        return challenge

    async def fail(error: Exception, credential: Credential | None = None) -> Challenge:
        # Preserve the existing challenge-on-failure flow while giving hooks a
        # typed reason for why the submitted credential was rejected.
        challenge = await new_challenge()
        await emit_failure(error, challenge, credential)
        if rejections is not None:
            rejections.append(_without_tracebacks(error))
        return challenge

    # Events report the route's own request until the credential passes every
    # route-binding check, then the request it settles against (below).
    event_request = request

    async def emit_failure(
        error: Exception,
        challenge: Challenge,
        credential: Credential | None = None,
    ) -> None:
        if events is not None:
            await events.emit(
                PAYMENT_FAILED,
                {
                    "challenge": challenge,
                    "credential": credential,
                    "error": error,
                    "intent": intent.name,
                    "method": method_name,
                    "request": event_request,
                    **_payment_stage.failure_fields(error),
                },
            )

    async def verify_x402(x402_input: X402Input) -> tuple[Credential, Receipt]:
        assert isinstance(intent, X402Intent)
        assert x402_input.payment_signature is not None
        try:
            credential = x402_credential(
                x402_input.payment_signature,
                intent,
                method=method_name,
                request=request,
                realm=realm,
                resource_url=x402_input.resource_url,
                http_method=x402_input.http_method,
                digest=_body_digest.canonical(_body_digest.compute(body))
                if body is not None
                else None,
                meta=meta,
            )
        except PaymentError as error:
            error.retry_challenge = await new_challenge()
            await emit_failure(error, error.retry_challenge)
            raise
        submitted_challenge = Challenge(
            id=credential.challenge.id,
            realm=realm,
            method=method_name,
            intent=intent.name,
            request=request,
            request_b64=credential.challenge.request,
        )
        try:
            receipt = await _settle(intent, credential, request)
        except (InternalPaymentError, PaymentOutcomeUnknownError) as error:
            # The payment may have landed; a retryable 402 would invite a second one.
            await emit_failure(error, submitted_challenge, credential)
            raise
        except PaymentError as error:
            if error.status != 403:
                error.retry_challenge = await new_challenge()
            await emit_failure(error, submitted_challenge, credential)
            raise
        except Exception as error:
            await emit_failure(error, submitted_challenge, credential)
            raise
        if events is not None and not _settles_later(intent):
            await events.emit(
                PAYMENT_SUCCESS,
                {
                    "challenge": submitted_challenge,
                    "credential": credential,
                    "intent": intent.name,
                    "method": method_name,
                    "receipt": receipt,
                    "request": request,
                },
            )
        return (credential, receipt)

    payment_scheme = None
    if authorization is not None:
        # Reject oversized values before extraction. Report them as a rejected
        # credential only when they carry a Payment scheme, so oversized
        # non-payment auth (e.g. a large Bearer token) stays a silent challenge.
        if len(authorization) > MAX_AUTHORIZATION_SIZE:
            if _PAYMENT_SCHEME_RE.search(authorization) is not None:
                return await fail(
                    MalformedCredentialError("Authorization header exceeds maximum size")
                )
        else:
            payment_scheme = _extract_payment_scheme(authorization)
    if payment_scheme is None:
        # A Payment credential takes precedence; otherwise accept an x402
        # payment for intents that support it, like mppx (MPP, then x402).
        if x402 is not None and x402.payment_signature and isinstance(intent, X402Intent):
            return await verify_x402(x402)
        return await new_challenge()

    try:
        credential = parse_received_authorization(payment_scheme)
    except ParseError as error:
        return await fail(MalformedCredentialError(str(error)))

    # Authenticate the echoed Challenge and bind it to this route once, before any method hook
    # runs: the hooks then settle against the route's own request, never the echo.
    try:
        bound = _bind_credential(
            credential,
            realm=realm,
            method=method_name,
            intent=intent.name,
            request=request,
            secret_key=secret_keys,
            meta=meta,
            body=body,
            http_body=http_body,
            stable_binding=stable_binding,
            settles_echo=getattr(intent, "_settles_echo", False),
        )
    except (MalformedCredentialError, InvalidChallengeError) as error:
        return await fail(error, credential)
    echo = credential.challenge
    echo_request, echo_opaque = bound.echo_request, bound.echo_opaque
    settle_request = bound.request
    expires_dt = bound.expires_at
    # An elapsed expiry is checked here rather than in the binding: a credential that already
    # paid for this request is recovered after the payment check.
    expired: PaymentExpiredError | None = None
    if _credential_expiry.is_expired(
        expires_dt, datetime.now(UTC), _credential_expiry.grace_of(intent, credential)
    ):
        expired = PaymentExpiredError(echo.expires)
        # Unless this same Credential already paid for this request (such as when its
        # response was lost): then it is recovered after the payment check.
        if await _recover_settled(intent, credential, take=False) is None:
            return await fail(expired, credential)

    # Every route-binding check passed: from here on, failures concern the
    # settlement, so events report the request it settles against. A composed
    # Tempo charge with a stable binding settles against the whole echoed
    # request. Other methods, such as a reusable Tempo session, still charge the
    # route's current request, so their events report it.
    event_request = (
        echo_request
        if stable_binding is not None
        and method_name == "tempo"
        and intent.name == "charge"
        and getattr(intent, "_settles_echo", False)
        else settle_request
    )
    submitted_challenge = _challenge_from_echo(echo, echo_request, echo_opaque)
    # Set when the request recovers a payment that already settled: no new payment happened.
    recovered = False
    try:
        if expired is not None:
            recovered_receipt = await _recover_expired(intent, credential, settle_request)
            if recovered_receipt is None:
                return await fail(expired, credential)
            receipt, recovered = recovered_receipt, True
        else:
            try:
                receipt = await _settle(intent, credential, settle_request)
            except VerificationError as error:
                # A duplicate of a Credential whose payment already settled for this request
                # gets that payment's Receipt once instead, also when its Challenge expired
                # while it was being verified (a method may report that expiry as a plain
                # verification error).
                if not isinstance(error, CredentialReplayedError) and not (
                    _credential_expiry.is_expired(
                        expires_dt,
                        datetime.now(UTC),
                        _credential_expiry.grace_of(intent, credential),
                    )
                ):
                    raise
                settled = await _recover_settled(intent, credential, take=True)
                if settled is None:
                    raise
                receipt, recovered = settled, True
            except PaymentExpiredError:
                settled = await _recover_settled(intent, credential, take=True)
                if settled is None:
                    raise
                receipt, recovered = settled, True
    except (InternalPaymentError, PaymentOutcomeUnknownError) as error:
        # The payment may have landed; a retryable 402 would invite a second one.
        await emit_failure(error, submitted_challenge, credential)
        raise
    except PaymentError as error:
        # 403 means the payment was valid but cannot pay for this request, so a
        # fresh challenge would only invite the client to pay again.
        if error.status != 403:
            retry_request = getattr(error, "retry_request", None)
            retry_challenge: Challenge = submitted_challenge
            # A spent challenge cannot be paid again.
            if isinstance(
                error, (InvalidPayloadError, PaymentExpiredError, CredentialReplayedError)
            ) or getattr(error, "_refresh_challenge", False):
                try:
                    # Errors signaling refreshed route hints (such as sponsorship exhaustion)
                    # offer a fresh challenge with the hints they change.
                    retry_challenge = await new_challenge(
                        cast("dict[str, Any]", retry_request(request))
                        if callable(retry_request)
                        else None
                    )
                except ValueError:
                    # The route's expiry leaves too little time to issue a payable one (a
                    # sponsored charge needs 15 seconds): the failure keeps its own response.
                    pass
            error.retry_challenge = retry_challenge
        await emit_failure(error, submitted_challenge, credential)
        raise
    except Exception as error:
        await emit_failure(error, submitted_challenge, credential)
        raise

    if events is not None and not recovered and not _settles_later(intent):
        await events.emit(
            PAYMENT_SUCCESS,
            {
                "challenge": submitted_challenge,
                "credential": credential,
                "intent": intent.name,
                "method": method_name,
                "receipt": receipt,
                "request": event_request,
            },
        )

    return (credential, receipt)


def _with_echoed_memo(request: dict[str, Any], echoed: dict[str, Any]) -> dict[str, Any]:
    """Return the request with the echoed request's primary memo."""
    echoed_details: Any = echoed.get("methodDetails")
    details: Any = request.get("methodDetails")
    echoed_map = cast(dict[str, Any], echoed_details) if isinstance(echoed_details, dict) else {}
    merged = dict(cast(dict[str, Any], details)) if isinstance(details, dict) else {}
    if "memo" not in echoed_map and "memo" not in merged:
        return request
    if "memo" in echoed_map:
        merged["memo"] = echoed_map["memo"]
    else:
        del merged["memo"]
    return {**request, "methodDetails": merged}


def _requests_match(
    echoed: dict[str, Any],
    expected: dict[str, Any],
    stable_binding: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None,
) -> bool:
    """Whether an echoed wire request pays for the route's current one."""
    if stable_binding is None:
        return _with_normalized_addresses(echoed) == _with_normalized_addresses(expected)
    if echoed.get("_mppx_scope") != expected.get("_mppx_scope"):
        return False
    try:
        return _with_normalized_addresses(stable_binding(echoed)) == _with_normalized_addresses(
            stable_binding(expected)
        )
    except Exception:
        return False


_EVM_ADDRESS_RE = re.compile(r"0x[0-9a-fA-F]{40}")


def _normalize_address(value: Any) -> Any:
    """Lowercase an EVM address (0x and 40 hex digits); any other value compares as given."""
    if isinstance(value, str) and _EVM_ADDRESS_RE.fullmatch(value):
        return value.lower()
    return value


def _with_normalized_addresses(request: Mapping[str, Any]) -> dict[str, Any]:
    """A request whose hex ``currency`` and ``recipient`` (top level and in ``methodDetails``)
    are lowercased, so a Challenge issued with a checksummed address still binds to a request
    that carries it in lowercase, as mppx does. The Challenge ID still covers the request as sent.
    """
    normalized = dict(request)
    for key in ("currency", "recipient"):
        if key in normalized:
            normalized[key] = _normalize_address(normalized[key])
    details: Any = normalized.get("methodDetails")
    if isinstance(details, dict):
        details_map = dict(cast(dict[str, Any], details))
        for key in ("currency", "recipient"):
            if key in details_map:
                details_map[key] = _normalize_address(details_map[key])
        normalized["methodDetails"] = details_map
    return normalized


def _secret_keys(secret_key: str | Sequence[str]) -> tuple[str, ...]:
    """The challenge-binding secrets, current first.

    Refuses an empty sequence, a mapping, and any key that is blank or can't be encoded as
    UTF-8: a blank key would let anyone mint challenge IDs the server accepts.
    """
    if isinstance(secret_key, str):
        keys: tuple[object, ...] = (secret_key,)
    elif isinstance(secret_key, Sequence) and not isinstance(secret_key, (bytes, bytearray)):
        keys = tuple(cast("Sequence[object]", secret_key))
    else:
        keys = ()
    if not keys or any(not isinstance(key, str) or not key.strip() for key in keys):
        raise ValueError("secret_key must be a non-empty string or sequence of non-empty strings")
    for key in keys:
        try:
            cast("str", key).encode("utf-8")
        except UnicodeEncodeError as error:
            raise ValueError("secret_key must be encodable as UTF-8") from error
    return cast("tuple[str, ...]", keys)


def _authenticate_echo(
    credential: Credential,
    *,
    secret_key: str | Sequence[str],
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Authenticate a credential's echoed challenge against the server secret.

    Decodes the echoed request/opaque, recomputes the HMAC-bound challenge ID,
    and compares it in constant time.

    Returns:
        The decoded (request, opaque) echoed by the credential.

    Raises:
        MalformedCredentialError: If the echoed parameters cannot be decoded.
        InvalidChallengeError: If the challenge ID was not issued by this server.
    """
    echo = credential.challenge
    try:
        echo_request = _b64_decode(echo.request) if echo.request else {}
        echo_opaque = _b64_decode(echo.opaque) if echo.opaque else None
        if echo_opaque is not None and not isinstance(echo_opaque, dict):
            raise MalformedCredentialError("Challenge opaque must be an object")
    except ParseError as error:
        raise MalformedCredentialError(str(error)) from error

    try:
        hmac_input = _challenge_input(
            realm=echo.realm,
            method=echo.method,
            intent=echo.intent,
            request=echo_request,
            expires=echo.expires,
            digest=echo.digest,
            opaque_b64=canonical_b64url(echo_opaque) if echo_opaque is not None else "",
            header=echo.header,
        )
    except (rfc8785.CanonicalizationError, RecursionError) as error:
        # json.loads accepts deeper nesting than rfc8785.dumps can recurse into.
        raise MalformedCredentialError("Challenge contains non-canonical JSON") from error

    matched = False
    # Every key is tried, so the comparison time doesn't reveal which one matched.
    for key in _secret_keys(secret_key):
        expected_id = _challenge_mac(key.encode("utf-8"), hmac_input)
        matched = _constant_time_equal(echo.id, expected_id) or matched
    if not matched:
        raise InvalidChallengeError(echo.id, "challenge was not issued by this server")
    return echo_request, echo_opaque


@dataclass(frozen=True, slots=True)
class _BoundCredential:
    """A Credential whose echoed Challenge this server issued and this route accepts.

    Attributes:
        echo_request: The request the Credential echoes, decoded.
        echo_opaque: The opaque metadata it echoes, decoded.
        request: The request a method hook settles against: the route's own, except that a Tempo
            charge with a stable binding keeps the memo the authenticated Challenge issued.
        expires_at: The echoed expiry. Whether it has elapsed is left to the caller, which may
            still recover a payment the Credential already made.
    """

    echo_request: dict[str, Any]
    echo_opaque: dict[str, Any] | None
    request: dict[str, Any]
    expires_at: datetime


def _check_route_terms(
    echo: ChallengeEcho,
    echo_opaque: dict[str, Any] | None,
    *,
    meta: dict[str, str] | None,
    body: str | bytes | dict[str, Any] | None,
    http_body: bytes | None,
) -> None:
    """Require an authenticated echo's opaque metadata and body digest to be the route's.

    Raises:
        InvalidChallengeError: If the application metadata differs, or the digest does not bind
            the route's body (see _body_digest_error).
    """
    if _application_meta(echo_opaque) != _application_meta(meta):
        raise InvalidChallengeError(echo.id, "credential opaque does not match this route")
    if digest_error := _body_digest_error(echo.digest, body, http_body):
        raise InvalidChallengeError(echo.id, digest_error)


def _bind_credential(
    credential: Credential,
    *,
    realm: str,
    method: str,
    intent: str,
    request: dict[str, Any],
    secret_key: str | Sequence[str],
    meta: dict[str, str] | None = None,
    body: str | bytes | dict[str, Any] | None = None,
    http_body: bytes | None = None,
    stable_binding: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
    settles_echo: bool = False,
) -> _BoundCredential:
    """Bind a Credential to this route: the one place its echoed Challenge is checked.

    Routes call it before any method hook runs. It authenticates the echo against the server
    secret (the Challenge ID is an HMAC over the realm, method, intent, request, expiry, body
    digest and opaque metadata, so those are the issued ones), then requires each to be the
    route's: realm, method and intent; the request (amount, currency, recipient, externalId,
    memo and the rest, or only the fields stable_binding keeps, plus the route scope); the
    application metadata; the body digest; and a well-formed expiry. A method hook then
    receives _BoundCredential.request, the route's own request, and does not compare the echo
    again.

    Raises:
        MalformedCredentialError: If the echoed parameters cannot be decoded.
        InvalidChallengeError: If the Challenge was not issued by this server or does not
            match this route.
    """
    echo = credential.challenge
    echo_request, echo_opaque = _authenticate_echo(credential, secret_key=secret_key)

    # Reject credentials minted for a different realm, method, or intent.
    if echo.realm != realm or echo.method != method or echo.intent != intent:
        raise InvalidChallengeError(echo.id, "credential does not match this route's requirements")

    # Assert echoed request matches server's current request.
    # expires is a challenge-level auth-param, not in the request body.
    if not _requests_match(echo_request, request, stable_binding):
        raise InvalidChallengeError(echo.id, "credential request does not match this route")
    # The binding may leave the memo out. Settle a Tempo charge against the memo this
    # authenticated Challenge issued, as the compose path does. New Challenges keep the route's
    # own request. The substituted request must still match the binding that was checked. A
    # composed offer's intent already settles against the whole echoed request, which passed
    # that check, so it needs neither the substitution nor the second check.
    settle_request = request
    if stable_binding is not None and method == "tempo" and intent == "charge" and not settles_echo:
        settle_request = _with_echoed_memo(request, echo_request)
        if settle_request is not request and not _requests_match(
            settle_request, request, stable_binding
        ):
            raise InvalidChallengeError(echo.id, "credential request does not match this route")

    _check_route_terms(echo, echo_opaque, meta=meta, body=body, http_body=http_body)

    # Fail closed: a credential without an expires field, or with an unparseable one, is
    # rejected outright.
    if not echo.expires:
        raise InvalidChallengeError(echo.id, "missing expires")
    try:
        expires_at = datetime.fromisoformat(echo.expires.replace("Z", "+00:00"))
    except ValueError:
        raise InvalidChallengeError(echo.id, "invalid expires") from None
    if expires_at.tzinfo is None:
        # A timestamp without an offset does not name an instant, and comparing it to an aware
        # "now" raises TypeError. Reject it like any other unparseable value.
        raise InvalidChallengeError(echo.id, "invalid expires")
    return _BoundCredential(
        echo_request=echo_request,
        echo_opaque=echo_opaque,
        request=settle_request,
        expires_at=expires_at,
    )


def _create_challenge(
    method: str,
    intent_name: str,
    request: dict[str, Any],
    realm: str,
    secret_key: str,
    description: str | None = None,
    meta: dict[str, str] | None = None,
    expires: str | None = None,
    body: str | bytes | dict[str, Any] | None = None,
    header: str | None = None,
    unique_challenges: bool = True,
) -> Challenge:
    """Create a new payment challenge with HMAC-bound ID.

    ``expires`` is a challenge-level auth-param (not part of the request body).
    If not provided, defaults to 5 minutes from now.
    """
    # Runtime guard: untyped callers may pass a non-string expires value.
    # Fall back to a generated default instead of raising during HMAC input join.
    if expires is not None and not isinstance(expires, str):
        expires = None

    if expires is None:
        expires_dt = datetime.now(UTC) + timedelta(minutes=DEFAULT_EXPIRES_MINUTES)
        expires = expires_dt.isoformat().replace("+00:00", "Z")

    if method == "tempo" and intent_name == "charge":
        from mpp.methods.tempo.schemas import reject_fixed_attribution_memos

        reject_fixed_attribution_memos(request)
        _assert_sponsored_challenge_lifetime(request, expires)

    # Issued in the RFC 9530 byte-sequence form, as mppx does; verify accepts both forms.
    digest = _body_digest.compute(body) if body is not None else None
    if method == "tempo" and intent_name == "charge":
        _refuse_unpayable_server_memo(request, digest)
    if meta is not None and "_mpp_nonce" in meta:
        raise ValueError("_mpp_nonce is reserved for challenge issuance")
    issued_meta = (
        {**(meta or {}), "_mpp_nonce": _new_challenge_nonce()} if unique_challenges else meta
    )

    return Challenge.create(
        secret_key=secret_key,
        realm=realm,
        method=method,
        intent=intent_name,
        request=request,
        expires=expires,
        digest=digest,
        description=description,
        meta=issued_meta,
        header=header,
    )


def _offer_pull_for_server_memo(request: Mapping[str, Any]) -> Mapping[str, Any]:
    """Return a charge request that offers no push when it sets ``methodDetails.memo``.

    Every payer of the route shares a server memo, so it can't bind a pushed
    transfer to the client that claims it: the charge spec has servers leave push
    out of ``supportedModes`` for such a request and reject hash credentials.
    Absent modes become ``["pull"]``. Zero amounts (paid with a proof) and
    requests without a memo are returned unchanged.

    Raises:
        ValueError: If the request sets a memo and offers no pull mode.
    """
    details = request.get("methodDetails")
    if not is_dict(details) or details.get("memo") is None:
        return request
    try:
        if int(request.get("amount", 0)) <= 0:
            return request
    except (TypeError, ValueError):
        return request
    modes = details.get("supportedModes")
    if modes is None:
        offered: list[Any] = ["pull"]
    elif is_list(modes):
        offered = [mode for mode in modes if mode != "push"]
    else:
        return request
    if "pull" not in offered:
        raise ValueError(
            "A Tempo charge with a memo can't be paid by push: include pull in supportedModes"
        )
    if offered == modes:
        return request
    return {**request, "methodDetails": {**details, "supportedModes": offered}}


_SERVER_MEMO_HEX = re.compile(r"(?:0x|0X)?[0-9a-fA-F]{64}")


def _refuse_unpayable_server_memo(request: Mapping[str, Any], digest: str | None) -> None:
    """Refuse to issue a non-zero charge with ``methodDetails.memo`` clients can't pay.

    Clients (mppx's and this SDK's) pay a server memo on the primary transfer in
    place of the Challenge's attribution memo. Verification follows the mppx
    server, which needs that attribution memo on every pull transaction except
    one the server co-signs for a Challenge without a body digest, so any other
    server-memo charge would refuse every Credential a stock client sends. The
    memo must also be 32 bytes of hex outside the MPP attribution format. (The
    mppx server issues no server memos.)

    Raises:
        ValueError: If the request sets a memo the client's payment would not verify with.
    """
    from mpp.methods.tempo._attribution import is_mpp_memo

    details = request.get("methodDetails")
    if not is_dict(details) or details.get("memo") is None:
        return
    try:
        if int(request.get("amount", 0)) <= 0:
            return
    except (TypeError, ValueError):
        return
    memo = details.get("memo")
    if not isinstance(memo, str) or not _SERVER_MEMO_HEX.fullmatch(memo):
        raise ValueError("methodDetails.memo must be 32 bytes of hex")
    if is_mpp_memo("0x" + memo[-64:].lower()):
        raise ValueError("methodDetails.memo cannot use the MPP attribution memo format")
    if details.get("feePayer") is not True:
        raise ValueError(
            "A Tempo charge with methodDetails.memo must set methodDetails.feePayer: true: "
            "clients pay the memo in place of the Challenge's attribution memo, which an "
            "unsponsored transaction needs"
        )
    if digest is not None:
        raise ValueError(
            "A Tempo charge with methodDetails.memo cannot be bound to a request body: "
            "clients pay the memo in place of the Challenge's attribution memo, which a "
            "body-bound transaction needs"
        )


def _assert_sponsored_challenge_lifetime(request: dict[str, Any], expires: str) -> None:
    """Refuse to issue a sponsored Tempo charge that expires too soon to cosign.

    Clients cap the transaction's ``valid_before`` at the challenge expiry and
    the sponsoring server needs ``MIN_REMAINING_VALIDITY_SECONDS`` of remaining
    validity, so a shorter-lived sponsored challenge could never be paid.
    """
    from mpp.methods.tempo.fee_payer_policy import MIN_REMAINING_VALIDITY_SECONDS

    details = request.get("methodDetails")
    if not is_dict(details) or not details.get("feePayer"):
        return
    # As mppx: zero-amount proofs and push-only routes never use the fee payer.
    modes = details.get("supportedModes")
    if is_list(modes) and "pull" not in modes:
        return
    try:
        if int(request.get("amount", 0)) <= 0:
            return
    except (TypeError, ValueError):
        pass
    try:
        expires_dt = datetime.fromisoformat(expires.replace("Z", "+00:00"))
    except ValueError:
        return
    if expires_dt.tzinfo is None:
        return
    if expires_dt - datetime.now(UTC) < timedelta(seconds=MIN_REMAINING_VALIDITY_SECONDS):
        raise ValueError(
            "Sponsored (feePayer) charge challenges must expire at least "
            f"{MIN_REMAINING_VALIDITY_SECONDS} seconds after issuance; "
            "increase expires or expires_in"
        )


def _new_challenge_nonce() -> str:
    """16 random bytes, base64url without padding: the per-issuance nonce (mppx)."""
    return base64.urlsafe_b64encode(secrets.token_bytes(16)).rstrip(b"=").decode("ascii")


def _body_digest_error(
    digest: str | None,
    body: str | bytes | dict[str, Any] | None,
    http_body: bytes | None = None,
) -> str | None:
    """Why a credential's echoed digest doesn't bind the route's body, or None when it does.

    A route that binds no ``body`` still checks a digest the credential carries against the
    HTTP request's own body (``http_body``), as mppx does; without one it can't, so it rejects.
    """
    if body is None:
        if digest is None:
            return None
        if http_body is None:
            return "body digest present but request body was not provided"
        if not _body_digest.verify(digest, http_body):
            return "request body does not match the challenge digest"
        return None
    if not digest:
        return "missing body digest"
    if not _body_digest.verify(digest, body):
        return "body digest mismatch"
    return None


def _challenge_from_echo(
    echo: Any,
    request: dict[str, Any],
    opaque: dict[str, str] | None,
) -> Challenge:
    # Keep the echoed spelling: this challenge can be re-issued for a retry, and its ID
    # binds the header exactly as echoed.
    challenge = Challenge(
        id=echo.id,
        realm=echo.realm,
        method=echo.method,
        intent=echo.intent,
        request=request,
        request_b64=echo.request,
        expires=echo.expires,
        digest=echo.digest,
        opaque=opaque,
        header=echo.header,
        description=echo.description,
    )
    return with_received_credential_header(challenge, echo.header)


_PAYMENT_SCHEME_RE = re.compile(r"(?:^|,)[ \t]*payment ", re.IGNORECASE)


def _extract_payment_scheme(header: str) -> str | None:
    """Extract the Payment scheme from an Authorization header.

    Supports comma-separated multiple schemes per RFC 9110.
    Returns the first full ``Payment ...`` string, or None if not found.
    Headers longer than 64 KiB are rejected before splitting.
    """
    if len(header) > MAX_AUTHORIZATION_SIZE:
        return None
    if not _has_payment_name(header):
        return None
    if '"' not in header:
        # No quoted strings, so every comma separates members: find the first Payment member
        # with plain splits and keep the quote-aware regex for values that need it.
        for member in header.split(","):
            if _PAYMENT_MEMBER_START_RE.match(member):
                return member.strip()
        return None
    match = _FIRST_PAYMENT_MEMBER_RE.match(header)
    return match.group(1).strip() if match else None


# The scheme name, case-insensitively. Spelled out rather than with re.IGNORECASE, which makes
# every other character class in the pattern case-fold each character it reads.
_PAYMENT = "".join(f"[{c.upper()}{c}]" for c in "payment")


# Characters of a field value lowercased at a time while looking for the scheme name.
_NAME_SCAN_CHUNK = 4096


def _has_payment_name(value: str) -> bool:
    """Whether the scheme name appears anywhere in a field value, case-insensitively.

    Lowercases and searches the value a chunk at a time, each one linear C-level pass, and
    stops at the first chunk holding the name, so a long suffix after it is never
    case-converted. An unanchored case-insensitive regex search costs several times more on
    long values that repeat the name's first letters without it (such as
    ``Bearer paymenXpaymenX...``). Chunks overlap by one character less than the name, so a
    name across a chunk boundary is still found.
    """
    step = _NAME_SCAN_CHUNK - (len("payment") - 1)
    for start in range(0, max(len(value) - len("payment") + 1, 1), step):
        if "payment" in value[start : start + _NAME_SCAN_CHUNK].lower():
            return True
    return False


# A complete quoted string; a backslash escapes the next character.
_QUOTED = r'"[^"\\]*+(?>(?:\\[\s\S][^"\\]*+)*)"'
# The first ``Payment <token>`` member (group 1) of a comma-joined credential field value, read
# member by member from the start, as mppx's ``Credential.paymentSchemes`` reads them: commas
# inside quoted strings (another scheme's auth-params) don't separate members, an auth-param
# named Payment (``Payment = x``) is not one, and a member an unterminated quoted string
# leaves open is unfinished, so neither it nor anything after it is read. Every repeat is
# possessive, so the engine reads each character a bounded number of times, in one C-level
# pass with no Python work per quoted string, and it stops at the first Payment member.
# The start of a ``Payment <token>`` member, as the regex below reads it.
_PAYMENT_MEMBER_START_RE = re.compile(rf"\s*+{_PAYMENT}\s++[^\s=,]")
_FIRST_PAYMENT_MEMBER_RE = re.compile(
    rf'(?>(?:(?!\s*+{_PAYMENT}\s++[^\s=,])(?>(?:[^",]++|{_QUOTED})*),)*)'
    rf'\s*+({_PAYMENT}\s++(?=[^\s=,])(?>(?:[^",]++|{_QUOTED})*))(?=,|\Z)'
)


def _payment_credential_count(headers: Any) -> int:  # pyright: ignore[reportUnusedFunction]
    """Count the Payment credentials across ``Authorization`` and ``Payment-Authorization``.

    Commas inside quoted strings (another scheme's auth-params) don't separate credentials,
    an auth-param named ``Payment`` is not a credential, and an oversized field is not
    counted, as in mppx.
    """
    values = [
        value
        for name in ("Authorization", "Payment-Authorization")
        if isinstance(value := headers.get(name), str) and len(value) <= MAX_AUTHORIZATION_SIZE
    ]
    # Most requests carry no Payment scheme at all: skip the split.
    if not any(_has_payment_name(value) for value in values):
        return 0
    return sum(count_payment_credentials(value) for value in values)


def _application_meta(meta: dict[str, str] | None) -> dict[str, str] | None:
    """Remove the HMAC-authenticated issuance nonce and expiry grace marker for route
    comparison."""
    if not isinstance(meta, dict):
        return None
    reserved = ("_mpp_nonce", _credential_expiry.EXPIRY_GRACE_KEY)
    return {key: value for key, value in meta.items() if key not in reserved} or None
