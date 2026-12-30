"""Payment-aware HTTP transport and client.

Implements automatic 402 Payment Required handling by:
1. Sending the initial request
2. If 402, parsing the WWW-Authenticate challenges and any x402
   PAYMENT-REQUIRED offers
3. Finding a matching method to create credentials, preferring native
   challenges over x402 offers
4. Retrying with the credential header selected by the challenge, or
   PAYMENT-SIGNATURE for an x402 offer
"""

from __future__ import annotations

import asyncio
import copy
import functools
import inspect
import json
import re
import warnings
import zlib
from contextlib import suppress
from contextvars import ContextVar
from dataclasses import dataclass
from dataclasses import replace as _replace_dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Final, Literal, NoReturn, cast

import anyio
import httpx

from mpp import (
    AUTHORIZATION_HEADER,
    PAYMENT_AUTHORIZATION_HEADER,
    Challenge,
    ChallengeEcho,
    Credential,
    _body_digest,
    _https,
    _x402,
)
from mpp import _payment_lifecycle as _lifecycle
from mpp import runtime as _runtime
from mpp._challenge_identity import payment_key, same_challenge
from mpp._defaults import DEFAULT_PAID_RETRY_TIMEOUT
from mpp._parsing import (
    MAX_AUTHORIZATION_SIZE,
    ParseError,
    _b64_decode,
    count_payment_credentials,
    split_payment_challenges,
)
from mpp._pending_settlement import resume as resume_pending_settlement
from mpp._proxy import EnvironmentProxyTransport, async_transport
from mpp._spend_fee import limit_fee
from mpp._typing import is_dict
from mpp._x402 import (
    CREDENTIAL_HEADERS as X402_CREDENTIAL_HEADERS,
)
from mpp._x402 import (
    LEGACY_PAYMENT_SIGNATURE_HEADER,
    PAYMENT_REQUIRED_HEADER,
    PAYMENT_SIGNATURE_HEADER,
    X402FormatError,
    is_x402_challenge,
)
from mpp.amount import Amount
from mpp.client import spend
from mpp.client._identity import IdentityClient
from mpp.client.spend import AssetLimit, Authorize
from mpp.errors import (
    InvalidChallengeError,
    NoMethodFoundError,
    PaymentError,
    PaymentExpiredError,
    PaymentLimitExceededError,
    PaymentOutcomeUnknownError,
)
from mpp.events import (
    PAYMENT_FAILED,
    PAYMENT_RESPONSE,
    ClientPaymentFailedPayload,
    EventDispatcher,
    EventHandler,
    Unsubscribe,
)
from mpp.runtime import (
    AttemptOutcome,
    ChallengeCandidate,
    ClientMethod,
    OnChallenge,
    OrderChallenges,
    PaymentAttempt,
    PaymentRuntime,
)

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Mapping, Sequence

    from mpp.identity import HeaderPairs, Prover
    from mpp.x402._types import PaymentPayload


ANY_ORIGIN: Final = "*"
"""Pass as ``allowed_origins`` to pay a Challenge from whichever origin a request goes to.

Without ``allowed_origins`` a client pays no origin. Use this only when every URL the client
requests is trusted, as a URL chosen by someone else can then spend from your account."""

_DEFAULT_MAX_PAYMENT_RETRIES = 3
# Problems that don't say whether a payment settled, so only its credential may be sent again.
_RESEND_PROBLEMS = (PaymentExpiredError.type, PaymentOutcomeUnknownError.type)
_ORIGINAL_ORIGIN_EXTENSION = "mpp.original_origin"
_PAYMENT_ATTEMPTED_EXTENSION = "mpp.payment_attempted"
_CREDENTIAL_HEADERS = (AUTHORIZATION_HEADER, PAYMENT_AUTHORIZATION_HEADER)
_MAX_BUFFERED_ERROR_BODY = 64 * 1024
_ERROR_BODY_TIMEOUT = 2.0
_BODY_TRUNCATED_EXTENSION = "mpp.body_truncated"


class _PaidRetryTimeoutUnset:
    def __repr__(self) -> str:
        return f"<inherited, read >= {DEFAULT_PAID_RETRY_TIMEOUT:g}s>"


_PAID_RETRY_TIMEOUT_UNSET: Any = _PaidRetryTimeoutUnset()


def _paid_retry_extensions(
    extensions: dict[str, Any], paid_retry_timeout: float | None
) -> dict[str, Any]:
    """Return request extensions for a paid retry.

    An explicit ``paid_retry_timeout`` replaces the request's timeout and
    ``None`` keeps it. When unset, the inherited read timeout is raised to at
    least ``DEFAULT_PAID_RETRY_TIMEOUT``, since the read is where the server's
    confirmation wait shows up; connect, write and pool timeouts are kept.
    """
    timeout = extensions.get("timeout")
    if paid_retry_timeout is _PAID_RETRY_TIMEOUT_UNSET:
        if not is_dict(timeout) or timeout.get("read") is None:
            return extensions
        read = max(timeout["read"], DEFAULT_PAID_RETRY_TIMEOUT)
        return {**extensions, "timeout": {**timeout, "read": read}}
    if paid_retry_timeout is None:
        return extensions
    return {**extensions, "timeout": httpx.Timeout(paid_retry_timeout).as_dict()}


def _set_payment_credential(headers: httpx.Headers, header: str, value: str) -> None:
    """Attach a Payment or x402 credential, preserving ordinary Authorization values."""
    for stale in (*_CREDENTIAL_HEADERS, *X402_CREDENTIAL_HEADERS):
        existing = headers.get(stale)
        if (
            existing is not None
            and stale.lower() == AUTHORIZATION_HEADER.lower()
            and not existing.startswith("Payment ")
        ):
            continue
        if existing is not None:
            del headers[stale]
    headers[header] = value


def _origin(url: httpx.URL) -> tuple[str, str, int | None]:
    port = url.port if url.port is not None else {"http": 80, "https": 443}.get(url.scheme)
    return (url.scheme, url.raw_host.decode("ascii"), port)


def _is_zero_amount(value: object) -> bool:
    """Whether a wire amount is zero as either parser reads it: ``Amount.parse`` (which signers
    use, and which takes a zero-padded value of any length) or ``int()`` (which also reads
    forms ``Amount.parse`` refuses, so a guard on it errs towards refusing)."""
    try:
        return Amount.parse(value).is_zero  # pyright: ignore[reportArgumentType]
    except ValueError:
        pass
    try:
        return int(value) == 0  # pyright: ignore[reportArgumentType]
    except (TypeError, ValueError, OverflowError):
        return False


def _is_zero_tempo_charge(challenge: Challenge) -> bool:
    if challenge.method != "tempo" or challenge.intent != "charge":
        return False
    try:
        return _is_zero_amount(challenge.request["amount"])
    except (KeyError, TypeError):
        return False


def _is_realm_bound_tempo(challenge: Challenge) -> bool:
    """Whether paying ``challenge`` signs for its realm: a zero-amount ``tempo/charge`` proof or
    any ``tempo/session`` payment (mppx ``ProofRealm``). A foreign host could otherwise relay
    another server's challenge and use the signed credential or channel there."""
    return _is_zero_tempo_charge(challenge) or (
        challenge.method == "tempo" and challenge.intent == "session"
    )


def _realm_refused(challenge: Challenge, url: httpx.URL, trusted_realm: str | None) -> bool:
    """Whether a request to ``url`` refuses to pay ``challenge``: a realm-bound Tempo offer whose
    realm is neither the request host nor the realm trusted for its origin."""
    return (
        _is_realm_bound_tempo(challenge)
        and challenge.realm.lower() != url.host.lower()
        and challenge.realm.lower() != url.raw_host.decode("ascii").lower()
        and challenge.realm != trusted_realm
    )


def _realm_refused_prefix(
    candidates: Sequence[ChallengeCandidate], url: httpx.URL, trusted_realm: str | None
) -> int:
    """How many offers at the front the realm check refuses, leaving at least one."""
    skip = 0
    while skip < len(candidates) - 1 and _realm_refused(
        candidates[skip].challenge, url, trusted_realm
    ):
        skip += 1
    return skip


def _payment_origins(
    origins: Sequence[str] | Literal["*"] | None,
    *,
    parameter: str = "allowed_origins",
) -> frozenset[tuple[str, str, int | None]] | None:
    """Parse an origin allowlist into a set; the result ``None`` stands for any origin.

    ``ANY_ORIGIN`` gives that; an unset option or an empty sequence gives an empty set."""
    if origins == ANY_ORIGIN:
        return None
    if origins is None:
        return frozenset()
    if isinstance(origins, str):
        raise ValueError(
            f"{parameter} must be a sequence of HTTP(S) origins or ANY_ORIGIN, not {origins!r}"
        )
    result: set[tuple[str, str, int | None]] = set()
    for value in origins:
        url = httpx.URL(value)
        if (
            url.scheme not in {"http", "https"}
            or not url.host
            or url.userinfo
            or url.path not in {"", "/"}
            or url.query
            or url.fragment
        ):
            raise ValueError(
                f"{parameter} entries must be HTTP(S) origins without credentials or paths"
            )
        result.add(_origin(url))
    return frozenset(result)


def _accept_payment(methods: Sequence[ClientMethod]) -> str:
    return ", ".join(dict.fromkeys(method.key for method in methods))


async def _buffer_error_body(response: httpx.Response) -> None:
    """Buffer a paid-retry error body within a size and time bound, then release it.

    The body is diagnostic only. One larger than 64 KiB, or still arriving after
    2 seconds, is cut to what arrived (or dropped if compressed, since a partial
    encoding cannot be decoded reliably) and flagged with
    ``response.extensions["mpp.body_truncated"] = True``. One already in memory holds no
    connection and is kept whole.
    """
    stream = response.stream
    if isinstance(stream, httpx.ByteStream) or not isinstance(stream, httpx.AsyncByteStream):
        return
    body = bytearray()
    truncated = True
    try:
        # anyio, so the bound holds under trio too.
        with anyio.fail_after(_ERROR_BODY_TIMEOUT):
            async for chunk in stream:
                body += chunk
                if len(body) > _MAX_BUFFERED_ERROR_BODY:
                    break
            else:
                truncated = False
    except TimeoutError:
        pass
    finally:
        with suppress(Exception):
            await stream.aclose()
    if truncated:
        if response.headers.pop("content-encoding", "identity").lower() != "identity":
            body.clear()
        response.headers.pop("content-length", None)
        response.extensions = {**response.extensions, _BODY_TRUNCATED_EXTENSION: True}
    response.stream = httpx.ByteStream(bytes(body[:_MAX_BUFFERED_ERROR_BODY]))


def _has_payment_credential(headers: httpx.Headers) -> bool:
    """Whether the request already carries a payment credential, alone or beside other
    authorization schemes such as ``Bearer t, Payment <credential>`` (mppx Fetch)."""
    if PAYMENT_SIGNATURE_HEADER in headers or headers.get(PAYMENT_AUTHORIZATION_HEADER):
        return True
    # Quote-aware, as the server counts them: a quoted auth-param mentioning Payment is not one.
    return count_payment_credentials(headers.get(AUTHORIZATION_HEADER, "")) > 0


class _PrefixedStream(httpx.AsyncByteStream):
    """A response stream whose first bytes were already read: replays them, then the rest."""

    def __init__(
        self,
        prefix: bytes,
        rest: AsyncIterator[bytes],
        original: httpx.AsyncByteStream,
        error: Exception | None = None,
    ) -> None:
        self._prefix = prefix
        self._rest = rest
        self._original = original
        self._error = error

    async def __aiter__(self) -> AsyncIterator[bytes]:
        if self._prefix:
            yield self._prefix
        if self._error is not None:
            # The read failed while peeking: the caller sees the same failure.
            raise self._error
        async for chunk in self._rest:
            yield chunk

    async def aclose(self) -> None:
        await self._original.aclose()

    @property
    def prefix(self) -> bytes:
        """The bytes read before the rest of the stream."""
        return self._prefix


async def _peek_problem_body(response: httpx.Response) -> bytes | None:
    """Read a 402's raw body up to 64 KiB without consuming it for the caller.

    Returns the raw (still encoded) body when it is complete within the bound, else
    ``None``. A larger body stays whole for the caller, and a read error reaches the caller
    after the bytes read before it; one still arriving after 2 seconds is cut as
    ``_buffer_error_body`` cuts it. The bound uses anyio, so it holds under trio too.
    """
    stream = response.stream
    if not isinstance(stream, httpx.AsyncByteStream):
        return None
    chunks = stream.__aiter__()
    body = bytearray()
    try:
        with anyio.fail_after(_ERROR_BODY_TIMEOUT):
            while len(body) <= _MAX_BUFFERED_ERROR_BODY:
                try:
                    body += await chunks.__anext__()
                except StopAsyncIteration:
                    response.stream = httpx.ByteStream(bytes(body))
                    with suppress(Exception):
                        await stream.aclose()
                    return bytes(body)
    except TimeoutError:
        with suppress(Exception):
            await stream.aclose()
        if response.headers.pop("content-encoding", "identity").lower() != "identity":
            body.clear()
        response.headers.pop("content-length", None)
        response.extensions = {**response.extensions, _BODY_TRUNCATED_EXTENSION: True}
        response.stream = httpx.ByteStream(bytes(body))
        return None
    except Exception as error:
        response.stream = _PrefixedStream(bytes(body), chunks, stream, error)
        return None
    response.stream = _PrefixedStream(bytes(body), chunks, stream)
    return None


_DECODABLE_ENCODINGS = frozenset({"gzip", "x-gzip", "deflate", "identity"})
"""Content codings ``_decode_problem_body`` decodes within its bound."""


def _limit_accept_encoding(headers: httpx.Headers) -> None:
    """Advertise on a paid retry only the codings a 402's problem body can be decoded from
    within its bound, so a compressed refusal can still be classified.

    The caller's exclusions (``q=0``) are kept, and the header is left as it is when it accepts
    none of those codings, so the retry never asks for a representation the caller refused.
    """
    value = headers.get("accept-encoding")
    if value is None:
        return
    kept: list[str] = []
    excluded: list[str] = []
    for entry in (part.strip() for part in value.split(",")):
        coding, *params = (piece.strip() for piece in entry.split(";"))
        quality = 1.0
        for param in params:
            name, _, raw = param.partition("=")
            if name.strip().lower() == "q":
                try:
                    quality = float(raw)
                except ValueError:
                    quality = 0.0
        if quality <= 0:
            excluded.append(entry)
        elif coding.lower() in _DECODABLE_ENCODINGS:
            kept.append(entry)
    if kept:
        headers["accept-encoding"] = ", ".join(kept + excluded)


def _decode_problem_body(raw: bytes, encoding: str) -> bytes | None:
    """Decode a problem body to at most 64 KiB, or ``None`` when it is larger or its
    encoding is not identity, gzip or deflate."""
    encoding = encoding.strip().lower()
    if encoding in ("", "identity"):
        return raw
    if encoding in ("gzip", "x-gzip"):
        wbits = [16 + zlib.MAX_WBITS]
    elif encoding == "deflate":
        wbits = [zlib.MAX_WBITS, -zlib.MAX_WBITS]
    else:
        return None
    for bits in wbits:
        decoder = zlib.decompressobj(bits)
        try:
            decoded = decoder.decompress(raw, _MAX_BUFFERED_ERROR_BODY + 1)
        except zlib.error:
            continue
        if len(decoded) > _MAX_BUFFERED_ERROR_BODY or decoder.unconsumed_tail:
            return None
        return decoded
    return None


async def _sent_problem(
    response: httpx.Response, method: str, sent: _SentCredential | None
) -> str | None:
    """The problem type of a 402 answering a sent credential, or ``None`` when it has none.
    Its body stays readable for the caller.

    A 402 to a HEAD request has no body, and a problem body that can't be read within
    64 KiB can't rule a replay out: both count as ``invalid-challenge``, so a credential that
    may have settled is never paid again. A zero-amount Tempo proof settles nothing, so a HEAD
    402 answering one is paid as the next round.
    """
    if sent is None:
        return None
    if method.upper() == "HEAD":
        return None if _is_zero_tempo_charge(sent.challenge) else InvalidChallengeError.type
    content_type = response.headers.get("content-type", "").lower()
    if "application/problem+json" not in content_type:
        return None
    try:
        raw = await _peek_problem_body(response)
        if raw is None:
            return InvalidChallengeError.type
        decoded = _decode_problem_body(raw, response.headers.get("content-encoding", ""))
        if decoded is None:
            return InvalidChallengeError.type
        problem = json.loads(decoded)
    except Exception:
        return InvalidChallengeError.type
    # A problem that is not an object can't rule a replay out either.
    problem_type = problem.get("type") if is_dict(problem) else InvalidChallengeError.type
    return problem_type if isinstance(problem_type, str) else None


def _without_offer(
    candidates: Sequence[ChallengeCandidate], challenge: Challenge
) -> list[ChallengeCandidate]:
    """``candidates`` without the offer of ``challenge``."""
    return [c for c in candidates if c.challenge is not challenge]


def _is_zero_proof(sent: _SentCredential | None) -> bool:
    """Whether the sent credential is a zero-amount Tempo proof, which settles nothing."""
    return sent is not None and _is_zero_tempo_charge(sent.challenge)


async def _problem_type(response: httpx.Response) -> str | None:
    """The problem type of a response's problem body read within 64 KiB and 2 seconds, or
    ``None`` when it has none or it can't be read. Its body stays readable for the caller."""
    if "application/problem+json" not in response.headers.get("content-type", "").lower():
        return None
    try:
        raw = await _peek_problem_body(response)
        if raw is None:
            return None
        decoded = _decode_problem_body(raw, response.headers.get("content-encoding", ""))
        problem = None if decoded is None else json.loads(decoded)
    except Exception:
        return None
    problem_type = problem.get("type") if is_dict(problem) else None
    return problem_type if isinstance(problem_type, str) else None


def _attached_charge(headers: httpx.Headers) -> Credential | None:
    """The charge credential the caller attached to a request, when one can be read (mppx
    ``initialCharge``)."""
    for field in (PAYMENT_AUTHORIZATION_HEADER, AUTHORIZATION_HEADER):
        for value in _payment_challenges(headers.get(field, "")):
            try:
                credential = Credential.from_authorization(value.strip())
            except Exception:
                continue
            if credential.challenge.intent == "charge":
                return credential
    return None


def _is_zero_echo(echo: ChallengeEcho) -> bool:
    """Whether a credential's echoed Challenge is a zero-amount Tempo charge, which settles
    nothing."""
    if echo.method != "tempo" or echo.intent != "charge":
        return False
    try:
        return _is_zero_amount(_b64_decode(echo.request)["amount"])
    except Exception:
        return False


_COLONLESS_DIGEST = re.compile(r"sha-256=([A-Za-z0-9+/]+)=*")


def _normalize_digest(digest: str) -> str:
    """Spell a body digest the way :func:`mpp._body_digest.canonical` spells a computed one.

    Accepts the RFC 9530 byte-sequence form, padded or not, and the colonless form earlier
    releases issued; other text is returned unchanged (mppx ``normalize``).
    """
    canonical = _body_digest.canonical(digest)
    match = _COLONLESS_DIGEST.fullmatch(canonical)
    if match is None:
        return canonical
    encoded = match.group(1)
    return f"sha-256={encoded}{'=' * (-len(encoded) % 4)}"


class _RequestDigest:
    """The digest of a buffered request body, computed when an offer first binds one."""

    def __init__(self, request: httpx.Request) -> None:
        self._request = request
        self._digest: str | None = None
        # The digests of the JSON object the body encodes, empty when it encodes none.
        self._object_digests: frozenset[str] | None = None

    def matches(self, digest: str) -> bool:
        """Whether ``digest`` binds the body sent: its bytes, or the JSON object they encode.

        A server given the parsed body digests its compact serialization, which differs from
        the bytes of a client that writes the same JSON with spaces.
        """
        digest = _normalize_digest(digest)
        if self._digest is None:
            self._digest = _body_digest.canonical(_body_digest.compute(self._request.content))
        if digest == self._digest:
            return True
        if self._object_digests is None:
            self._object_digests = self._compute_object_digests()
        return digest in self._object_digests

    def _compute_object_digests(self) -> frozenset[str]:
        """The digests :func:`mpp._body_digest.verify` accepts for the JSON object sent."""
        try:
            parsed = json.loads(self._request.content)
            if not isinstance(parsed, dict):
                return frozenset()
            body = cast("dict[str, Any]", parsed)
            return frozenset(
                (
                    _body_digest.canonical(_body_digest.compute(body)),
                    _body_digest._compute_legacy(body),  # pyright: ignore[reportPrivateUsage]
                )
            )
        except (ValueError, RecursionError):
            return frozenset()


def _binding_request_body(
    candidates: Sequence[ChallengeCandidate], sent: _SentCredential | None, digest: _RequestDigest
) -> list[ChallengeCandidate]:
    """The offers that bind no digest, or the digest of the body a paid retry sends.

    The Challenge of the credential sent last is kept, so that credential can be sent again.
    """
    return [
        candidate
        for candidate in candidates
        if not candidate.challenge.digest
        or (
            sent is not None
            and sent.method is candidate.method
            and same_challenge(candidate.challenge, sent.challenge)
        )
        or digest.matches(candidate.challenge.digest)
    ]


def _ordering_bound_offers(
    order: OrderChallenges | None, sent: _SentCredential | None, digest: _RequestDigest | None
) -> OrderChallenges | None:
    """``order`` given only the offers that bind the body sent, so a hook that keeps one offer
    keeps a payable one. It is not called when no offer does: they are refused afterwards.

    ``digest`` is ``None`` for a streamed body, whose offers are not checked.
    """
    if order is None or digest is None:
        return order

    def ordered(
        candidates: Sequence[ChallengeCandidate],
    ) -> Sequence[ChallengeCandidate] | Awaitable[Sequence[ChallengeCandidate]]:
        bound = _binding_request_body(candidates, sent, digest)
        return order(bound) if bound else candidates

    return ordered


async def _resume_credential(
    create: Callable[[bool], Awaitable[Credential]],
    attempts: int,
    challenge: Challenge,
    fee: int | None,
    fee_check: Callable[[int], Awaitable[None]] | None,
) -> Credential:
    """Create a credential, resuming a Zone withdrawal still settling for the same Challenge
    rather than paying it again under a new one (mppx), within the fee the spending options
    counted."""
    if fee is None or fee_check is None:
        return await resume_pending_settlement(create, attempts)
    with limit_fee(challenge, fee, fee_check):
        return await resume_pending_settlement(create, attempts)


def _offered_challenges(
    response: httpx.Response,
) -> tuple[list[Challenge], ParseError | X402FormatError | None]:
    """The Challenges a 402 offers, and the last error that kept one from being read."""
    # Handle multiple WWW-Authenticate headers (per RFC 9110)
    challenges: list[Challenge] = []
    parse_error: ParseError | X402FormatError | None = None
    for header in response.headers.get_list("www-authenticate"):
        for field in _payment_challenges(header):
            try:
                parsed = Challenge.from_www_authenticate(field)
            except ParseError as error:
                parse_error = error
                continue
            challenges.append(parsed)
    # x402 offers from PAYMENT-REQUIRED; native challenges are preferred.
    payment_required = response.headers.get(PAYMENT_REQUIRED_HEADER)
    if payment_required is not None:
        try:
            challenges.extend(_x402.client.x402_challenges(payment_required))
        except X402FormatError as error:
            parse_error = parse_error or error
    return challenges, parse_error


def _stays_spendable(sent: _SentCredential | None) -> bool:
    """Whether the credential sent stays spendable after a 402: an x402 or ``evm/charge``
    authorization (EIP-3009) could be redeemed as well as a new payment."""
    return sent is not None and (
        is_x402_challenge(sent.challenge)
        or (sent.challenge.method == "evm" and sent.challenge.intent == "charge")
    )


def _send_event(sent: _SentCredential | None, *, resent: bool) -> _lifecycle.Send:
    """The lifecycle event for sending the credential ``sent``: the last one again when
    ``resent``, for the Challenge it pays, unless it pays no offer this client can send it for,
    in which case it counts as new."""
    key = _send_key(sent)
    return _lifecycle.Send(resent=True) if resent and key is not None else _lifecycle.Send(key=key)


def _send_key(sent: _SentCredential | None) -> object | None:
    """The lifecycle key of the offer the sent credential pays, or ``None`` when it pays none
    this client can send it again for.

    A credential that echoes another Challenge than the one selected for it (a handler's, or a
    payment a method resumed) is never sent again (mppx Fetch).
    """
    if sent is None:
        return None
    echo = getattr(sent.credential, "challenge", None)
    if isinstance(echo, ChallengeEcho) and echo.id != sent.challenge.id:
        return None
    return payment_key(sent.method, sent.challenge)


def _echoes(echo: ChallengeEcho, challenge: Challenge) -> bool:
    """Whether ``echo`` echoes ``challenge``: its id and every term the id binds."""
    offered = challenge.to_echo()
    return (
        (echo.id, echo.realm, echo.method, echo.intent, echo.expires, echo.digest)
        == (
            offered.id,
            offered.realm,
            offered.method,
            offered.intent,
            offered.expires,
            offered.digest,
        )
        and _decoded(echo.request) == challenge.request
        and _decoded(echo.opaque) == challenge.opaque
    )


def _decoded(value: str | None) -> object:
    """A base64url JSON echo parameter, decoded; ``None`` when absent or unreadable."""
    if value is None:
        return None
    try:
        return _b64_decode(value)
    except (ParseError, ValueError, TypeError):
        return None


def _is_pushed(credential: Credential) -> bool:
    """Whether the credential reports a payment the client already broadcast."""
    payload = credential.payload
    return is_dict(payload) and payload.get("type") in ("hash", "zone")


def _sent_push(sent: _SentCredential | None) -> bool:
    """Whether the credential sent reports a payment the client already broadcast."""
    return sent is not None and _is_pushed(sent.credential)


def _pushed_hash(method: ClientMethod, credential: Credential) -> str | None:
    """Return the hash of the payment the client broadcast for a pushed credential."""
    derived = _transaction_hash(method, credential)
    if derived is not None:
        return derived
    payload = credential.payload
    hash_ = payload.get("hash") if is_dict(payload) else None
    return hash_ if isinstance(hash_, str) else None


def _transaction_hash(method: ClientMethod, credential: Credential) -> str | None:
    """Return the credential's on-chain hash if the method can derive it."""
    try:
        derive = method.transaction_hash
        return None if derive is None else derive(credential)
    except Exception:
        # Reconciliation metadata must never mask the payment outcome itself.
        return None


def _client_payment_failed_payload(
    *,
    challenge: Challenge | None,
    challenges: list[Challenge],
    credential: Credential | None,
    error: Exception,
    method: ClientMethod | None,
    request: httpx.Request,
    response: httpx.Response,
) -> ClientPaymentFailedPayload:
    return {
        "challenge": challenge,
        "challenges": challenges,
        "credential": credential,
        "error": error,
        "method": method,
        "request": request,
        "response": response,
    }


_NESTED_TRANSPORT_MESSAGE = "A PaymentTransport cannot send through another PaymentTransport"


class _Enclosing:
    """A PaymentTransport's request to its inner transport, active until that call returns."""

    __slots__ = ("active",)

    def __init__(self) -> None:
        self.active = True


# Set while a PaymentTransport's inner transport handles its request. What runs there with this
# context while that request is in flight is part of it, so no PaymentTransport there may pay: it
# would pay with its own methods, limits and hooks before the enclosing one saw the 402. Hooks and
# methods run outside the inner transport, so they never see it. A task started there keeps the
# context after the request returns, so the mark is cleared rather than only reset.
_ENCLOSING_TRANSPORT: ContextVar[_Enclosing | None] = ContextVar(
    "mpp_enclosing_transport", default=None
)


class _UnmarkedStream(httpx.AsyncByteStream):
    """A request body whose producer runs without the mark of the transport sending it: the
    caller's code that streams the body is not part of the request it sends. It keeps the mark
    that was in place when that transport was called, so it pays no more than its caller could."""

    def __init__(self, stream: httpx.AsyncByteStream, outer: _Enclosing | None) -> None:
        self._stream = stream
        self._outer = outer

    async def __aiter__(self) -> AsyncIterator[bytes]:
        chunks = self._stream.__aiter__()
        while True:
            token = _ENCLOSING_TRANSPORT.set(self._outer)
            try:
                chunk = await chunks.__anext__()
            except StopAsyncIteration:
                return
            finally:
                _ENCLOSING_TRANSPORT.reset(token)
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


class _UnmarkedSyncStream(_UnmarkedStream, httpx.SyncByteStream):
    """An _UnmarkedStream over a body httpx can also read synchronously (bytes, multipart), which
    keeps that side so the request still counts as replayable."""

    def __init__(self, stream: httpx.SyncByteStream, outer: _Enclosing | None) -> None:
        assert isinstance(stream, httpx.AsyncByteStream)
        super().__init__(stream, outer)
        self._sync = stream

    def __iter__(self) -> Iterator[bytes]:
        yield from self._sync

    def close(self) -> None:
        self._sync.close()


class PaymentTransport(httpx.AsyncBaseTransport):
    """httpx transport that handles 402 Payment Required responses.

    Wraps an inner transport and automatically:
    1. Detects 402 responses with WWW-Authenticate: Payment or x402
       PAYMENT-REQUIRED headers
    2. Parses the challenge and finds a matching payment method
    3. Creates credentials and retries the request
    4. Returns the final response (success or failure)

    A ``402`` to the unpaid request without a challenge a configured method
    pays raises :class:`~mpp.errors.NoMethodFoundError`; one answering a paid
    retry is the server's final answer and is returned, as in mppx.

    The paid retry may legitimately wait up to the server's confirmation
    window (30s by default in pympp and mppx) while the payment settles. By
    default it inherits the request's timeout with the read timeout raised to
    at least 35s; an explicit ``paid_retry_timeout`` should be at least as long
    as the server's window. Every other request uses the client's timeout.

    Without ``inner``, requests go direct, as with any transport given to
    ``httpx.AsyncClient``. With ``trust_env=True`` they use the proxies the environment
    names (``HTTP_PROXY``, ``HTTPS_PROXY``, ``ALL_PROXY``, ``NO_PROXY``), and requests to
    loopback hosts still go direct. ``PaymentClient``, ``Client`` and ``SessionManager`` use the
    environment's proxies by default.

    Example:
        transport = PaymentTransport(
            methods=[tempo.charge(account=account)],
            inner=httpx.AsyncHTTPTransport(),
            allowed_origins=["https://api.example.com"],
        )

        async with httpx.AsyncClient(transport=transport) as client:
            response = await client.get("https://api.example.com/resource")
    """

    def __init__(
        self,
        methods: Sequence[ClientMethod | Any] | None = None,
        inner: httpx.AsyncBaseTransport | None = None,
        events: EventDispatcher | None = None,
        *,
        runtime: PaymentRuntime | None = None,
        allowed_origins: Sequence[str] | Literal["*"] | None = None,
        trusted_tempo_realms: Mapping[str, str] | None = None,
        max_payment_retries: int = _DEFAULT_MAX_PAYMENT_RETRIES,
        paid_retry_timeout: float | None = _PAID_RETRY_TIMEOUT_UNSET,
        order_challenges: OrderChallenges | None = None,
        identity: Sequence[Prover] | None = None,
        require_https: bool | None = None,
        max_payment: Sequence[AssetLimit] | None = None,
        authorize: Authorize | None = None,
        on_challenge: OnChallenge | None = None,
        trust_env: bool = False,
    ) -> None:
        """Initialize the transport.

        Args:
            inner: The transport that sends requests. By default a new
                ``httpx.AsyncHTTPTransport``, or one that honors the environment's proxy
                settings when ``trust_env`` is true. A Challenge's ``digest`` is checked
                against the request body this transport receives, so a transport that
                re-encodes request bodies (such as compressing them) belongs in front of
                this one, not inside it. It must not be another ``PaymentTransport``, which
                raises ``ValueError``. A ``PaymentTransport`` behind another transport, or any
                one that ``inner`` reaches with its context while the request is in flight, raises
                :class:`~mpp.errors.PaymentError` before it sends a request it could pay. A request
                that carries a Credential, or that it never pays, is sent as before. Code there
                that pays a separate request, such as a handler called in process that pays an
                upstream API, sends it from a task started with a new
                ``contextvars.Context()``.
            allowed_origins: Exact HTTP(S) origins authorized for automatic payments.
                Includes scheme and port. Without it (``None``, the default) or with an empty
                sequence, no payment is made: the ``402`` raises a
                :class:`~mpp.errors.PaymentError`.
                Pass :data:`ANY_ORIGIN` (``"*"``) to pay any origin, only when every URL
                you request is trusted. Configure method amount and recipient limits
                separately. Challenge realms are not authenticated origins and are not
                compared with this allowlist.
            trusted_tempo_realms: Explicit origin-to-realm pins for zero-amount
                Tempo charges and Tempo session payments when a server uses a realm
                other than its hostname.
            max_payment_retries: Credentials sent per request at most. A ``402``
                answering a credential with a payable challenge, such as the real charge
                after a zero-amount proof, is paid as a new round (mppx Fetch); one with
                no payable challenge is returned as the server's answer.
            paid_retry_timeout: Timeout in seconds for the paid retry request,
                used exactly when set. ``None`` inherits the request's timeout
                unchanged. When unset, the inherited read timeout is raised to
                at least 35s (``DEFAULT_PAID_RETRY_TIMEOUT``).
            order_challenges: Filters and sorts the payable challenges of a ``402``
                before credential creation (mppx ``orderChallenges``); the first
                returned candidate is paid. An empty result pays nothing.
            identity: Identity provers (:class:`mpp.identity.Prover`) applied, in order,
                to every request to their scope. They prepare proofs from a ``402``
                before the paid retry, and may resend a rejected unpaid request once.
            require_https: HTTPS-only mode, like mppx's ``requireHttps``: refuse, before any
                credential is created, to pay a challenge from an ``http:`` URL on a host other
                than loopback. Defaults to the ``MPP_REQUIRE_HTTPS`` environment variable.
            max_payment: Most a single payment may cost, per network and asset
                (:class:`~mpp.client.spend.AssetLimit`), checked for any payment method
                before a credential is created (mppx ``maxPayment``). A payment in an asset no
                limit names is refused, and so are intents other than ``charge``. A fee the
                method pays on top of the amount (such as a Zone withdrawal fee) counts too.
                The selected offer is checked: when it is refused, the payment fails with
                :class:`~mpp.errors.PaymentLimitExceededError` rather than paying a later
                offer, as mppx does.
            authorize: Approves each payment after ``max_payment`` and before its credential
                is created, given a :class:`~mpp.client.spend.Plan` and
                :class:`~mpp.client.spend.Context`; raise to refuse it (mppx ``authorize``).
                When the fee the method pays turns out larger than the one approved (a Zone
                withdrawal fee that rose before it is sent), it is called again for the same
                Challenge with the larger total, which replaces the first: the payment spends
                only that one.
                Neither option reads a challenge's description.
            on_challenge: Decides whether to pay the selected challenge, before its credential
                is created (mppx ``onChallenge``): a sync or async function given the
                :class:`~mpp.Challenge`. Return ``False`` to decline: nothing is paid, no other
                offer is tried and the ``402`` is returned with its body, which is cut past
                64 KiB or 2 seconds and then flagged with
                ``response.extensions["mpp.body_truncated"]``. ``True`` or ``None`` pays. What it
                raises propagates, and nothing is paid. It runs after ``max_payment`` picks the
                offer and before ``authorize``, each time a new credential would be created, so
                not when the last credential is sent again.
            trust_env: Whether the default ``inner`` transport reads proxy settings from the
                environment, like httpx's ``trust_env``. Off by default, so an enclosing
                client's ``trust_env=False`` keeps requests direct. Ignored when ``inner``
                is given.
        """
        if (methods is None) == (runtime is None):
            raise TypeError("Provide exactly one of methods or runtime")
        if runtime is not None and events is not None:
            raise TypeError("events belongs to the provided runtime")
        self._runtime = (
            runtime if runtime is not None else PaymentRuntime(methods or (), events=events)
        )
        self._allowed_origins = _payment_origins(allowed_origins)
        self._trusted_tempo_realms: dict[tuple[str, str, int | None], str] = {}
        for origin, realm in (trusted_tempo_realms or {}).items():
            _payment_origins([origin], parameter="trusted_tempo_realms")
            self._trusted_tempo_realms[_origin(httpx.URL(origin))] = realm
        if isinstance(inner, PaymentTransport):
            raise ValueError(_NESTED_TRANSPORT_MESSAGE)
        if inner is None:
            inner = async_transport() if trust_env else httpx.AsyncHTTPTransport()
        self._inner = inner
        self._events = self._runtime.events
        self._max_payment_retries = max_payment_retries
        self._paid_retry_timeout = paid_retry_timeout
        self._order_challenges = order_challenges
        self._credential_keywords = _accepted_keywords(
            self._runtime.create_credential, ("request", "fetch", "attempt", "check_expiry")
        )
        self._order_request = _runtime._binds_request(  # pyright: ignore[reportPrivateUsage]
            self._runtime.order_challenges, 2
        )
        self._candidates_request = _runtime._binds_request(  # pyright: ignore[reportPrivateUsage]
            self._runtime.challenge_candidates, 1
        )
        self._identity = IdentityClient(identity) if identity else None
        self._require_https = _https.required() if require_https is None else require_https
        self._max_payment = tuple(max_payment) if max_payment is not None else None
        self._authorize = authorize
        self._on_challenge = on_challenge

    def _direct(self) -> PaymentTransport:
        """This transport, or a copy sharing its settings and runtime that sends requests
        directly when this one routes them by the environment's proxy settings."""
        if not isinstance(self._inner, EnvironmentProxyTransport):
            return self
        direct = copy.copy(self)
        direct._inner = httpx.AsyncHTTPTransport()
        return direct

    async def _send(
        self,
        request: httpx.Request,
        *,
        challenge: Challenge | None = None,
        carried: HeaderPairs = (),
        replayable: bool = True,
    ) -> tuple[httpx.Response, HeaderPairs]:
        """Send one attempt through the inner transport, proved by the identity provers."""
        if self._identity is None:
            return await self._send_inner(request), carried
        return await self._identity.send(
            self._send_inner,
            request,
            challenge=challenge,
            carried=carried,
            replayable=replayable,
        )

    async def _send_inner(self, request: httpx.Request) -> httpx.Response:
        """Send a request through the inner transport, marked as enclosed by this one."""
        stream = request.stream
        wrapper: _UnmarkedStream | None = None
        if isinstance(stream, httpx.SyncByteStream) and isinstance(stream, httpx.AsyncByteStream):
            if not isinstance(stream, httpx.ByteStream):
                wrapper = _UnmarkedSyncStream(stream, _ENCLOSING_TRANSPORT.get())
        elif isinstance(stream, httpx.AsyncByteStream):
            wrapper = _UnmarkedStream(stream, _ENCLOSING_TRANSPORT.get())
        if wrapper is not None:
            request.stream = wrapper
        enclosing = _Enclosing()
        token = _ENCLOSING_TRANSPORT.set(enclosing)
        try:
            return await self._inner.handle_async_request(request)
        finally:
            enclosing.active = False
            _ENCLOSING_TRANSPORT.reset(token)
            # A stream the inner transport replaced, such as the buffered body request.aread()
            # installs, is kept.
            if wrapper is not None and request.stream is wrapper:
                request.stream = stream

    async def _buffer_resendable(self, request: httpx.Request) -> bool:
        """Read a request's body into memory only if identity may resend it, and say whether it
        can be resent; one that is never resent keeps streaming."""
        if self._identity is None or not self._identity.may_resend(request):
            return False
        return await _buffer_replayable(request)

    def on(self, name: str, handler: EventHandler) -> Unsubscribe:
        """Register a client payment event handler."""
        return self._events.on(name, handler)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """Handle request, automatically retrying on 402 with credentials."""
        current_origin = _origin(request.url)
        original_origin = request.extensions.setdefault(_ORIGINAL_ORIGIN_EXTENSION, current_origin)
        if self._identity is not None and current_origin != original_origin:
            # Bearer identity proofs never follow a cross-origin redirect.
            self._identity.strip_sensitive(request)
        legacy_payment = LEGACY_PAYMENT_SIGNATURE_HEADER in request.headers
        supplied_payment = _has_payment_credential(request.headers) or (
            # A 402 to HEAD has no body to say a replay was refused (invalid-challenge), so a
            # legacy x402 credential the caller attached counts too (mppx Fetch).
            request.method.upper() == "HEAD" and legacy_payment
        )
        # httpx keeps custom headers on a cross-origin redirect, so a legacy x402 credential
        # never follows one, whatever the method.
        if (supplied_payment or legacy_payment) and current_origin != original_origin:
            raise PaymentError("Refusing to send payment credential across redirect")
        if supplied_payment:
            request.extensions[_PAYMENT_ATTEMPTED_EXTENSION] = True
        if supplied_payment or request.extensions.get(_PAYMENT_ATTEMPTED_EXTENSION):
            # A request already carrying a credential is a paid attempt: identity resends it
            # only after a 401, with the same credential (mpp-specs §4.4.3).
            response, _ = await self._send(
                request, replayable=await self._buffer_resendable(request)
            )
            if supplied_payment and response.status_code == 402:
                await self._report_attached(request, response)
            return response

        # A request this transport could pay, below another PaymentTransport's inner transport.
        # One that carries a credential or is marked as never paid (above) passes, as it pays
        # nothing here.
        enclosing = _ENCLOSING_TRANSPORT.get()
        if enclosing is not None and enclosing.active:
            raise PaymentError(_NESTED_TRANSPORT_MESSAGE)

        accept_payment = _accept_payment(self._runtime.methods)
        if accept_payment and "accept-payment" not in request.headers:
            request.headers["Accept-Payment"] = accept_payment

        replayable = await _buffer_replayable(request)
        # The digest of the body a paid retry sends, computed once for the offers that bind one.
        request_digest = _RequestDigest(request)

        response: httpx.Response
        carried: HeaderPairs
        response, carried = await self._send(request, replayable=replayable)
        # The last credential sent, until the method settles its outcome (mppx Fetch).
        sent: _SentCredential | None = None
        # Declared so pyright doesn't infer them circularly through the loop below.
        refused: _SentCredential | None
        previous: _SentCredential | None
        finished: _SentCredential | None
        # Decides which Challenge may be paid and when a credential may be created or sent again.
        # Once payment-expired or payment-outcome-unknown answers a sent credential, only it may
        # be sent again, for the same Challenge (mppx Fetch).
        lifecycle = _lifecycle.create(max_rounds=self._max_payment_retries)
        # The credential payment-outcome-unknown answered (the lifecycle's ``unknown``): its
        # payment may still settle, so a request that stops without a settled payment reports it
        # (mppx Fetch).
        unknown: _SentCredential | None = None
        # Offers of this 402 refused when paid, because the fee their method quoted then took
        # them over max_payment: the 402 is answered again, and the refusal raised.
        fee_refused: list[tuple[ClientMethod, Challenge, PaymentLimitExceededError]] = []
        # Offers paid again after a refusal under another request's max_payment, which this
        # request joined: each method's offer of a Challenge is paid again once.
        rejoined: set[tuple[int, str]] = set()
        # Marks the refusals this request's own fee check raises.
        fee_owner = object()

        try:
            while True:
                if response.status_code != 402:
                    lifecycle.dispatch(_lifecycle.Answer())
                    return response
                # The credentials sent so far, which the 402's problem and a refusal after a paid
                # retry (a 402 answering a credential) are read for.
                retry = lifecycle.state.rounds
                # The answer to the last round is final whatever it says: it is not read for
                # more than the lifecycle's exhausted answer (mppx Fetch).
                last_round = not retry < lifecycle.state.max_rounds
                if not last_round:
                    # EIP-3009 authorizations remain spendable even after a 402 response.
                    if _stays_spendable(sent):
                        return response
                    if original_origin != current_origin:
                        await self._refuse_redirect(request, response)

                answer = None if last_round else await _sent_problem(response, request.method, sent)
                # payment-expired and payment-outcome-unknown answering a zero-amount Tempo proof
                # (which settles nothing) don't restrict the request to sending it again: a
                # fresh one may still be signed.
                problem = None if _is_zero_proof(sent) and answer in _RESEND_PROBLEMS else answer
                state = lifecycle.dispatch(
                    _lifecycle.ChallengeReceived(problem=problem, broadcast=_sent_push(sent))
                )
                # A 402 after the last paid retry is the server's final answer.
                if state.reason == "exhausted":
                    break

                challenges, parse_error = _offered_challenges(response)

                if state.reason == "invalid-challenge" and sent is not None:
                    # invalid-challenge answering a sent credential can mean it was already
                    # settled (a replay): paying a fresh Challenge could pay twice, so the
                    # 402 is final (mppx Fetch). A 402 to a paid HEAD has no body to say why,
                    # so its payment may still settle, as after payment-outcome-unknown.
                    refused, sent = sent, None
                    await _settle_attempt(
                        refused.attempt,
                        AttemptOutcome(
                            status="rejected", response=response, challenges=tuple(challenges)
                        ),
                    )
                    head = request.method.upper() == "HEAD"
                    await self._report_unknown(
                        unknown or (refused if head else None), request, response, challenges
                    )
                    return response
                # payment-expired answering a sent credential doesn't say whether it settled:
                # a paid request sent again after its Challenge expired gets the same answer.
                # payment-outcome-unknown offers no Challenge, and the payment may still settle.
                # Either way the lifecycle allows only that credential to be sent again, for the
                # rest of the request.
                # After payment-outcome-unknown the credential sent goes again as it is, for the
                # offer it pays, without asking any hook (mppx Fetch). A push payment is not: like
                # any 402 answering one, this one raises below with its transaction hash.
                resend: _SentCredential | None = None
                if (
                    state.status == "challenged"
                    and state.resend_only
                    and problem == PaymentOutcomeUnknownError.type
                ):
                    resend = unknown = sent

                selection = await self._select(
                    challenges,
                    request,
                    sent,
                    request_digest if replayable else None,
                    retry=retry,
                    resend=resend,
                )
                candidates: list[ChallengeCandidate] = list(selection[0])
                legacy = selection[1]
                if (
                    sent is not None
                    and state.reason == "broadcast"
                    and (candidates or answer == PaymentOutcomeUnknownError.type)
                ):
                    # A push payment moved funds before the server answered: paying the new
                    # Challenge would pay twice, so hand back its transaction hash to
                    # reconcile instead. payment-outcome-unknown offers no Challenge, but
                    # ends the request the same way (mppx Fetch).
                    raise await self._pushed_failure(
                        sent, request, response, challenges, new_challenge=bool(candidates)
                    )
                if not candidates:
                    # A 402 after a paid retry without a payable challenge (such as a
                    # rejected credential) is the server's final answer (mppx Fetch).
                    if retry > 0:
                        await self._report_unknown(unknown, request, response, challenges)
                        return response
                    error = legacy or NoMethodFoundError(challenges, self._runtime.methods)
                    await self._events.emit(
                        PAYMENT_FAILED,
                        _client_payment_failed_payload(
                            challenge=None,
                            challenges=challenges,
                            credential=None,
                            error=error,
                            method=None,
                            request=request,
                            response=response,
                        ),
                    )
                    raise error from parse_error
                # A Challenge that binds another body's digest was issued for another request:
                # skip it before any hook or credential, so a later offer that matches is paid.
                # The Challenge of the credential sent last is not checked again, so that
                # credential can be sent again (mppx Fetch).
                if replayable:
                    candidates[:] = _binding_request_body(candidates, sent, request_digest)
                if not candidates:
                    # Every offer binds another body's digest.
                    if sent is not None:
                        # Cleared first, so the rejection is reported once.
                        refused_attempt, sent = sent.attempt, None
                        await _settle_attempt(
                            refused_attempt,
                            AttemptOutcome(
                                status="rejected", response=response, challenges=tuple(challenges)
                            ),
                        )
                    # After a paid request, the 402 is the server's final answer, as above.
                    if retry > 0:
                        await self._report_unknown(unknown, request, response, challenges)
                        return response
                    error = PaymentError(
                        "Refusing to pay a Challenge whose digest does not match the request body."
                    )
                    await self._events.emit(
                        PAYMENT_FAILED,
                        _client_payment_failed_payload(
                            challenge=None,
                            challenges=challenges,
                            credential=None,
                            error=error,
                            method=None,
                            request=request,
                            response=response,
                        ),
                    )
                    raise error
                # The fee the selected offer's method quoted while it was selected.
                quoted: tuple[Challenge, int] | None = None
                if self._max_payment is not None or self._authorize is not None:
                    # The realm check below moves past realm-bound offers this host may not
                    # pay; move past them first, so the offer checked is the one paid.
                    trusted_realm = self._trusted_tempo_realms.get(current_origin)
                    allowed: list[ChallengeCandidate] = list(candidates)
                    del allowed[: _realm_refused_prefix(allowed, request.url, trusted_realm)]
                    # The offer selected, which a refusal names.
                    selected_challenge: Challenge | None = None
                    selected_method: ClientMethod | None = None
                    refusal: PaymentLimitExceededError | None = None
                    if fee_refused:
                        # This 402 is answered again because the fee quoted when the selected
                        # offer was paid took it over max_payment: that refusal is final, even
                        # when the offers are now ordered differently.
                        selected_method, selected_challenge, refusal = fee_refused[0]
                        allowed.clear()
                    elif allowed:
                        # The selected offer is checked and, when refused, the payment fails
                        # rather than paying a later offer, as mppx does. The check reads the
                        # request and expiry, never the description.
                        selected_challenge = allowed[0].challenge
                        selected_method = allowed[0].method
                        try:
                            spend.limit(
                                selected_challenge,
                                max_payment=self._max_payment,
                                authorize=self._authorize,
                            )
                        except PaymentLimitExceededError as error:
                            refusal = error
                            allowed.clear()
                    # A request the checks below refuse to pay is never quoted a fee.
                    payable_request = (
                        replayable
                        and not (self._require_https and not _https.is_secure_url(str(request.url)))
                        and (
                            self._allowed_origins is None or current_origin in self._allowed_origins
                        )
                    )
                    if self._max_payment is not None and payable_request:
                        # A fee paid on top of the amount (a Zone withdrawal's) counts too:
                        # the selected offer it takes over max_payment is refused.
                        released = False
                        while allowed:
                            first = allowed[0]
                            offer_quote = first.method.spending_fee
                            if offer_quote is None or (
                                sent is not None
                                and first.method is sent.method
                                and same_challenge(first.challenge, sent.challenge)
                            ):
                                # No fee, or the credential already sent is resent.
                                break
                            if not released:
                                # The quote may use the same connection pool: free the 402's
                                # connection first, keeping its body readable if returned.
                                with suppress(Exception):
                                    await _buffer_error_body(response)
                                released = True
                            try:
                                offer_fee = await offer_quote(first.challenge, request)
                            except Exception:
                                # Quoted again, and its failure reported, when it is paid.
                                break
                            try:
                                base = spend.limit(
                                    first.challenge,
                                    max_payment=self._max_payment,
                                    authorize=self._authorize,
                                )
                                assert base is not None
                                spend.with_fee(base, offer_fee, max_payment=self._max_payment)
                            except PaymentLimitExceededError as error:
                                refusal = refusal or error
                                allowed.clear()
                                break
                            except Exception:
                                # Such as a negative fee: quoted again, and its failure
                                # reported, when it is paid.
                                break
                            quoted = (first.challenge, offer_fee)
                            break
                    if refusal is not None and not allowed:
                        # After a paid retry, this 402 is the server's final answer.
                        if retry > 0:
                            await self._report_unknown(unknown, request, response, challenges)
                            refused_on_payment = fee_refused or rejoined
                            return _discarded_body(response) if refused_on_payment else response
                        await self._events.emit(
                            PAYMENT_FAILED,
                            _client_payment_failed_payload(
                                challenge=selected_challenge,
                                challenges=challenges,
                                credential=None,
                                error=refusal,
                                method=selected_method,
                                request=request,
                                response=response,
                            ),
                        )
                        raise refusal
                    candidates = allowed
                challenge: Challenge
                matched_method: ClientMethod
                challenge, matched_method = candidates[0].challenge, candidates[0].method

                if self._require_https and not _https.is_secure_url(str(request.url)):
                    origin = f"{request.url.scheme}://{request.url.netloc.decode('ascii')}"
                    error = PaymentError(
                        f"Refusing to send a payment credential to {origin}: HTTPS is required."
                    )
                    await self._events.emit(
                        PAYMENT_FAILED,
                        _client_payment_failed_payload(
                            challenge=challenge,
                            challenges=challenges,
                            credential=None,
                            error=error,
                            method=matched_method,
                            request=request,
                            response=response,
                        ),
                    )
                    raise error

                if (
                    self._allowed_origins is not None
                    and current_origin not in self._allowed_origins
                ):
                    error = PaymentError(
                        "Payment origin is not allowed; add it to allowed_origins "
                        "(or pass ANY_ORIGIN to pay any origin)"
                    )
                    await self._events.emit(
                        PAYMENT_FAILED,
                        _client_payment_failed_payload(
                            challenge=challenge,
                            challenges=challenges,
                            credential=None,
                            error=error,
                            method=matched_method,
                            request=request,
                            response=response,
                        ),
                    )
                    raise error

                # A zero-amount Tempo proof or a Tempo session payment signs for the
                # challenge realm. Do not let a different host obtain a credential that
                # it can relay to the server named by that realm.
                challenge, matched_method = await self._trusted_offer(
                    candidates,
                    challenge,
                    matched_method,
                    request,
                    response,
                    challenges,
                    current_origin,
                )

                # After payment-expired or payment-outcome-unknown, only the Challenge the sent
                # credential pays may be selected, and its credential goes again as it is.
                selected = lifecycle.dispatch(
                    _lifecycle.Select(key=payment_key(matched_method, challenge))
                )
                if selected.status == "done":
                    # Paying another Challenge could pay twice: the 402 is final (mppx Fetch).
                    if sent is not None:
                        # Cleared first, so the rejection is reported once.
                        refused_attempt, sent = sent.attempt, None
                        await _settle_attempt(
                            refused_attempt,
                            AttemptOutcome(
                                status="rejected", response=response, challenges=tuple(challenges)
                            ),
                        )
                    await self._report_unknown(unknown, request, response, challenges)
                    return response

                if not replayable:
                    raise PaymentError(
                        "Streaming request bodies cannot be replayed after a payment challenge. "
                        "Use a buffered body for paid requests."
                    )

                # Release the pool connection before callbacks can make auxiliary requests.
                await self._release(response, lifecycle, sent, matched_method, challenge)

                if self._identity is not None:
                    # Provers prepare proofs for the selected Challenge before it is paid, from
                    # the 402's headers: its connection is free for any request they make.
                    await self._identity.prepare(response, challenge, request.url)

                reused: Credential | None = None
                if sent is not None:
                    previous, sent = sent, None
                    # The same Challenge resends the credential unless the method settled
                    # it; a method without a settle hook keeps no state, so its credential
                    # stays unsettled (mppx canReusePrevious).
                    same = previous.method is matched_method and same_challenge(
                        challenge, previous.challenge
                    )
                    # After payment-expired or payment-outcome-unknown, the same credential goes
                    # again as it is, without signing it again or checking spending options a
                    # second time: its attempt stays unsettled, so the resend's outcome still
                    # reaches the method (mppx Fetch). Only the same Challenge gets this far then.
                    try:
                        settled = (
                            False
                            if lifecycle.state.resend_only
                            else await _settle_attempt(
                                previous.attempt,
                                AttemptOutcome(
                                    status="pending" if same else "rejected",
                                    response=response,
                                    challenges=tuple(challenges),
                                    # Another Challenge is paid next in place of this one.
                                    replaced=not same,
                                ),
                            )
                        )
                    except Exception as error:
                        # The method refuses to pay another Challenge (such as a session open
                        # the server may still submit): report it with the sent credential.
                        try:
                            await self._events.emit(
                                PAYMENT_FAILED,
                                _client_payment_failed_payload(
                                    challenge=previous.challenge,
                                    challenges=challenges,
                                    credential=previous.credential,
                                    error=error,
                                    method=previous.method,
                                    request=request,
                                    response=response,
                                ),
                            )
                        except asyncio.CancelledError as cancelled:
                            # Like a cancelled paid request, surface the credential.
                            raise error from cancelled
                        raise
                    if same and not settled:
                        # The method still holds this credential's state: resend it.
                        reused, sent = previous.credential, previous

                if await self._stays_unpaid(
                    lifecycle,
                    challenge,
                    challenges,
                    matched_method,
                    request,
                    response,
                    reused=reused,
                ):
                    return response

                # Set while the authorize hook runs: what it raises propagates as raised, never
                # as the 402 an expired or invalid challenge returns.
                authorizing = False
                # What the spending options count for this payment before any fee.
                fee_base: spend.Requirement | None = None
                try:
                    if reused is not None:
                        credential = reused
                    else:
                        # The fee the spending options counted, which the method may exceed
                        # only once they allow the larger one.
                        counted_fee: int | None = None
                        fee_check: Callable[[int], Awaitable[None]] | None = None
                        if self._max_payment is not None or self._authorize is not None:
                            # Only for a credential about to be created, after the 402's
                            # connection is released so the hook can make requests.
                            needed = spend.payable(
                                challenge, max_payment=self._max_payment, authorize=self._authorize
                            )
                            if needed is not None:
                                # A fee paid on top of the amount (a Zone withdrawal's) is
                                # spent too, so the options check both (mppx).
                                quote = matched_method.spending_fee
                                if quoted is not None and same_challenge(quoted[0], challenge):
                                    counted_fee = quoted[1]
                                else:
                                    counted_fee = (
                                        0 if quote is None else await quote(challenge, request)
                                    )
                                amount_only = fee_base = needed
                                needed = _check_fee(
                                    challenge,
                                    amount_only,
                                    counted_fee,
                                    self._max_payment,
                                    fee_owner,
                                )

                                async def check_fee(
                                    fee: int,
                                    amount_only: spend.Requirement = amount_only,
                                    challenge: Challenge = challenge,
                                    owner: object = fee_owner,
                                ) -> None:
                                    # The options check the amount plus a larger fee the
                                    # method pays, such as for a Zone withdrawal made afresh.
                                    nonlocal authorizing
                                    larger = _check_fee(
                                        challenge, amount_only, fee, self._max_payment, owner
                                    )
                                    if self._authorize is not None:
                                        authorizing = True
                                        await spend.approve(self._authorize, larger, challenge)
                                        authorizing = False

                                fee_check = check_fee
                            if self._authorize is not None and needed is not None:
                                authorizing = True
                                await spend.approve(self._authorize, needed, challenge)
                                authorizing = False
                        attempt = PaymentAttempt()
                        arguments: dict[str, Any] = {
                            "request": request,
                            "fetch": self._send_auxiliary,
                            "attempt": attempt,
                        }
                        keywords = {
                            key: value
                            for key, value in arguments.items()
                            if key in self._credential_keywords
                        }
                        # Runtimes overriding ``create_credential`` without ``check_expiry``
                        # check expiry on every attempt, as before.
                        expiry_keyword = "check_expiry" in self._credential_keywords
                        event_payload: dict[str, Any] = {
                            "challenges": challenges,
                            "request": request,
                            "response": response,
                        }
                        base = cast(
                            "Callable[..., Awaitable[Credential]]",
                            functools.partial(
                                self._runtime.create_credential,
                                challenge,
                                matched_method,
                                event_payload=event_payload,
                                **keywords,
                            ),
                        )

                        def create(
                            check_expiry: bool,
                            base: Callable[..., Awaitable[Credential]] = base,
                            expiry_keyword: bool = expiry_keyword,
                        ) -> Awaitable[Credential]:
                            if expiry_keyword:
                                return base(check_expiry=check_expiry)
                            return base()

                        # The runtime sees the request even through an override that drops it.
                        with _Selecting(self._runtime, (challenge,), request):
                            try:
                                # The lifecycle allows one credential per Challenge round, and
                                # none after payment-expired or payment-outcome-unknown.
                                credential = await _lifecycle.create_credential(
                                    lifecycle,
                                    selected,
                                    functools.partial(
                                        _resume_credential,
                                        create,
                                        self._max_payment_retries,
                                        challenge,
                                        counted_fee,
                                        fee_check,
                                    ),
                                )
                            except BaseException:
                                # A credential that never reaches the server is rejected, so the
                                # method releases its state, even when an event handler fails or
                                # the request is cancelled after signing (mppx Fetch).
                                await _settle_attempt(
                                    attempt,
                                    AttemptOutcome(
                                        status="rejected",
                                        response=response,
                                        challenges=tuple(challenges),
                                    ),
                                )
                                raise
                        sent = self._sent_credential(
                            challenges, request, challenge, matched_method, credential, attempt
                        )
                    if is_x402_challenge(challenge):
                        credential_header = PAYMENT_SIGNATURE_HEADER
                        credential_value = _x402.header.encode_payment_signature(
                            cast("PaymentPayload", credential.payload)
                        )
                    else:
                        credential_header = challenge.credential_header
                        credential_value = credential.to_authorization()
                except Exception as error:
                    # A refusal a method or the authorize hook raises for its own reasons is
                    # reported as raised.
                    if not authorizing and _answer_fee_refusal(
                        error,
                        challenge,
                        matched_method,
                        owner=fee_owner,
                        needed=fee_base,
                        max_payment=self._max_payment,
                        rejoined=rejoined,
                        fee_refused=fee_refused,
                    ):
                        # Nothing was signed or sent: the same 402 is answered again, from the
                        # state it arrived in.
                        lifecycle.rewind()
                        continue
                    # The round ends here, so nothing more is created for it.
                    if lifecycle.state.status in ("selected", "paying"):
                        lifecycle.dispatch(_lifecycle.Failed())
                    await self._events.emit(
                        PAYMENT_FAILED,
                        _client_payment_failed_payload(
                            challenge=challenge,
                            challenges=challenges,
                            credential=None,
                            error=error,
                            method=matched_method,
                            request=request,
                            response=response,
                        ),
                    )
                    # The unpaid request's expired or invalid challenge raises, as in mppx;
                    # a later round's 402 is the server's answer to a credential it took.
                    if (
                        retry > 0
                        and not authorizing
                        and isinstance(error, (InvalidChallengeError, PaymentExpiredError))
                    ):
                        return _discarded_body(response)
                    raise

                headers = httpx.Headers(request.headers)
                _set_payment_credential(headers, credential_header, credential_value)
                _limit_accept_encoding(headers)
                retry_request = httpx.Request(
                    method=request.method,
                    url=request.url,
                    headers=headers,
                    content=request.content,
                    extensions=_paid_retry_extensions(request.extensions, self._paid_retry_timeout),
                )

                # HTTPX redirects from the original request, not the inner retry.
                request.extensions[_PAYMENT_ATTEMPTED_EXTENSION] = True
                retry_request.extensions[_PAYMENT_ATTEMPTED_EXTENSION] = True
                # A credential reused goes again as it is, for the Challenge it pays; unless it
                # pays no offer this client can send it for, in which case it counts as new.
                lifecycle.dispatch(_send_event(sent, resent=reused is not None))
                try:
                    # Identity proofs bind to the Challenge the credential pays, which is
                    # an earlier one when a Zone withdrawal was resumed (mppx).
                    # Retry headers a paid attempt was resent with replace the carried
                    # ones, so a later paid attempt carries them too (mppx).
                    payment_response, carried = await self._send(
                        retry_request,
                        challenge=_credential_challenge(credential, challenge),
                        carried=carried,
                    )
                    response = payment_response
                    # The server may have settled before failing, and so may a payment whose
                    # outcome went unknown, whatever error ends the request.
                    failed = payment_response.is_server_error or (
                        unknown is not None
                        and payment_response.is_error
                        and payment_response.status_code != 402
                    )
                    if failed:
                        # Release the connection before failure hooks can make auxiliary
                        # requests; the buffered body stays readable for the caller.
                        await _buffer_error_body(payment_response)
                except (Exception, asyncio.CancelledError) as cause:
                    lifecycle.dispatch(_lifecycle.Failed())
                    error = PaymentOutcomeUnknownError(
                        challenge,
                        cause,
                        credential=credential,
                        request=request,
                        transaction_hash=_transaction_hash(matched_method, credential),
                    )
                    await self._events.emit(
                        PAYMENT_FAILED,
                        _client_payment_failed_payload(
                            challenge=challenge,
                            challenges=challenges,
                            credential=credential,
                            error=error,
                            method=matched_method,
                            request=request,
                            response=response,
                        ),
                    )
                    raise error from cause

                if sent is not None and payment_response.status_code != 402:
                    # A redirect leaves the outcome unknown; settle it as rejected
                    # rather than holding the method's state.
                    finished, sent = sent, None
                    status = (
                        "pending"
                        if payment_response.is_redirect
                        else "accepted"
                        if payment_response.is_success
                        else "rejected"
                    )
                    if not await _settle_attempt(
                        finished.attempt, AttemptOutcome(status=status, response=payment_response)
                    ):
                        await _settle_attempt(
                            finished.attempt,
                            AttemptOutcome(status="rejected", response=payment_response),
                        )

                if payment_response.is_success:
                    await self._events.emit(
                        PAYMENT_RESPONSE,
                        {
                            "challenge": challenge,
                            "credential": credential,
                            "method": matched_method,
                            "request": request,
                            "response": payment_response,
                        },
                    )
                elif failed:
                    # The server may have settled before failing. Report the
                    # credential for reconciliation, return the response, and
                    # never retry: a second attempt could pay twice.
                    error = PaymentOutcomeUnknownError(
                        challenge,
                        httpx.HTTPStatusError(
                            f"Paid retry returned HTTP {payment_response.status_code}",
                            request=request,
                            response=payment_response,
                        ),
                        credential=credential,
                        request=request,
                        transaction_hash=_transaction_hash(matched_method, credential),
                    )
                    try:
                        await self._events.emit(
                            PAYMENT_FAILED,
                            _client_payment_failed_payload(
                                challenge=challenge,
                                challenges=challenges,
                                credential=credential,
                                error=error,
                                method=matched_method,
                                request=request,
                                response=payment_response,
                            ),
                        )
                    except asyncio.CancelledError as cancelled:
                        # Like a cancelled paid request, surface the credential.
                        raise error from cancelled
                fee_refused.clear()

            # A push payment moved funds: hand back its transaction hash, as for an earlier
            # round (mppx Fetch).
            if (
                response.status_code == 402
                and sent is not None
                and _is_pushed(sent.credential)
                and await _sent_problem(response, request.method, sent)
                == PaymentOutcomeUnknownError.type
            ):
                raise await self._pushed_failure(
                    sent, request, response, list(_response_challenges(response))
                )
            # The last round's 402 is final: its payment may still settle once
            # payment-outcome-unknown answered the credential, or when it answers this round.
            await self._report_last(response, request, sent, unknown)
            return response
        except BaseException:
            # No response escapes to the caller on errors, including cancelled observers.
            with suppress(BaseException):
                await response.aclose()
            raise
        finally:
            if sent is not None:
                await _settle_attempt(
                    sent.attempt,
                    AttemptOutcome(
                        status="rejected",
                        response=response,
                        challenges=_response_challenges(response),
                    ),
                )

    async def _select(
        self,
        challenges: list[Challenge],
        request: httpx.Request,
        sent: _SentCredential | None,
        digest: _RequestDigest | None,
        *,
        retry: int,
        resend: _SentCredential | None,
    ) -> tuple[list[ChallengeCandidate], PaymentError | None]:
        """The offers of a 402 to pay, in order, and the error for a first 402 none of whose
        offers is payable when a legacy one is.

        ``resend`` is the credential payment-outcome-unknown answered: it goes again for the
        offer it pays, without asking any hook (mppx Fetch). ``digest`` is ``None`` for a
        streamed body.
        """
        if resend is not None:
            offer = ChallengeCandidate(challenge=resend.challenge, method=resend.method, index=0)
            return [offer], None
        order = _ordering_bound_offers(self._order_challenges, sent, digest)
        order_options = {"request": request} if self._order_request else {}
        # Selection sees the request even through an override that does not pass it on.
        with _Selecting(self._runtime, tuple(challenges), request):
            # Copied: offers are dropped later, never from the runtime's own list.
            candidates = list(
                await self._runtime.order_challenges(challenges, order, **order_options)
            )
            legacy = (
                None
                if candidates or retry > 0
                else self._runtime._legacy_error(  # pyright: ignore[reportPrivateUsage]
                    challenges
                )
            )
        return candidates, legacy

    async def _release(
        self,
        response: httpx.Response,
        lifecycle: _lifecycle.Lifecycle,
        sent: _SentCredential | None,
        method: ClientMethod,
        challenge: Challenge,
    ) -> None:
        """Free a 402's connection. Its body stays readable when ``on_challenge`` may decline
        ``challenge``, which returns it: not when the credential ``sent`` last is certain to go
        again."""
        resends = lifecycle.state.resend_only or (
            sent is not None
            and sent.attempt.settle is None
            and sent.method is method
            and same_challenge(challenge, sent.challenge)
        )
        with suppress(Exception):
            if self._on_challenge is None or resends:
                await response.aclose()
            else:
                await _buffer_error_body(response)

    async def _stays_unpaid(
        self,
        lifecycle: _lifecycle.Lifecycle,
        challenge: Challenge,
        challenges: list[Challenge],
        method: ClientMethod,
        request: httpx.Request,
        response: httpx.Response,
        *,
        reused: Credential | None,
    ) -> bool:
        """Whether a 402 is returned unpaid: ``on_challenge`` declined ``challenge``, or it is a
        later round's expired one.

        Asked before the runtime emits ``challenge.received``, whose handlers may supply a
        credential, and only for a new credential, not when ``reused`` is sent again. An expired
        challenge can't be paid, so the hook isn't asked about it (mppx); the first round's
        raises. That, and what the hook raises, is reported as ``payment.failed``.
        """
        on_challenge = self._on_challenge
        if on_challenge is None or reused is not None:
            return False
        asked = False
        try:
            if challenge.expires is not None:
                _lifecycle.assert_unexpired(challenge.expires, challenge.id, datetime.now(UTC))
            asked = True
            if await _lifecycle.allows_payment(on_challenge, challenge):
                return False
        except Exception as error:
            lifecycle.dispatch(_lifecycle.Failed())
            await self._events.emit(
                PAYMENT_FAILED,
                _client_payment_failed_payload(
                    challenge=challenge,
                    challenges=challenges,
                    credential=None,
                    error=error,
                    method=method,
                    request=request,
                    response=response,
                ),
            )
            if not asked and lifecycle.state.rounds > 0:
                return True
            raise
        lifecycle.dispatch(_lifecycle.Decline())
        return True

    def _sent_credential(
        self,
        challenges: list[Challenge],
        request: httpx.Request,
        challenge: Challenge,
        method: ClientMethod,
        credential: Credential,
        attempt: PaymentAttempt,
    ) -> _SentCredential:
        """The credential sent, keyed by the offer it pays: a ``challenge.received`` handler
        may return one for another offer of the 402 than ``challenge``, the one selected.
        payment-outcome-unknown sends it again for that offer (mppx Fetch)."""
        echo = getattr(credential, "challenge", None)
        if isinstance(echo, ChallengeEcho) and echo.id != challenge.id:
            # Called as order_challenges calls it, so an older override without ``request``
            # still works and still selects for the request.
            options: dict[str, httpx.Request] = (
                {"request": request} if self._candidates_request else {}
            )
            with _Selecting(self._runtime, tuple(challenges), request):
                candidates = self._runtime.challenge_candidates(challenges, **options)
            # The whole offer, not only its id: another offer under the same id (such as a
            # zero-amount one) must not stand in for the one the credential pays.
            for candidate in candidates:
                if _echoes(echo, candidate.challenge):
                    challenge, method = candidate.challenge, candidate.method
                    break
        return _SentCredential(
            challenge=challenge, method=method, credential=credential, attempt=attempt
        )

    async def _pushed_failure(
        self,
        sent: _SentCredential,
        request: httpx.Request,
        response: httpx.Response,
        challenges: list[Challenge],
        *,
        new_challenge: bool = False,
    ) -> PaymentOutcomeUnknownError:
        """The :class:`PaymentOutcomeUnknownError` to raise with the transaction hash of the
        push payment a 402 answered, reported as ``payment.failed`` (mppx Fetch)."""
        with suppress(Exception):
            await _buffer_error_body(response)
        paid = _credential_challenge(sent.credential, sent.challenge)
        error = PaymentOutcomeUnknownError(
            paid,
            httpx.HTTPStatusError(
                "Paid retry returned HTTP 402 with a new challenge"
                if new_challenge
                else "Paid retry returned HTTP 402",
                request=request,
                response=response,
            ),
            credential=sent.credential,
            request=request,
            transaction_hash=_pushed_hash(sent.method, sent.credential),
        )
        try:
            await self._events.emit(
                PAYMENT_FAILED,
                _client_payment_failed_payload(
                    challenge=paid,
                    challenges=challenges,
                    credential=sent.credential,
                    error=error,
                    method=sent.method,
                    request=request,
                    response=response,
                ),
            )
        except asyncio.CancelledError as cancelled:
            # Like a cancelled paid request, surface the credential and its hash.
            raise error from cancelled
        return error

    async def _report_unknown(
        self,
        paid: _SentCredential | None,
        request: httpx.Request,
        response: httpx.Response,
        challenges: list[Challenge],
    ) -> None:
        """Report ``paid``, a credential whose payment may still settle, as ``payment.failed``
        with a :class:`PaymentOutcomeUnknownError`, for reconciliation; the caller gets the 402
        (mppx Fetch). Reports nothing without one, and reads nothing without observers."""
        if paid is None or not self._events._observes(PAYMENT_FAILED):  # pyright: ignore[reportPrivateUsage]
            return
        # Release the connection before observers can make requests through it.
        with suppress(Exception):
            await _buffer_error_body(response)
        challenge = _credential_challenge(paid.credential, paid.challenge)
        error = PaymentOutcomeUnknownError(
            challenge,
            httpx.HTTPStatusError(
                f"Paid retry returned HTTP {response.status_code}",
                request=request,
                response=response,
            ),
            credential=paid.credential,
            request=request,
            transaction_hash=_transaction_hash(paid.method, paid.credential),
        )
        try:
            await self._events.emit(
                PAYMENT_FAILED,
                _client_payment_failed_payload(
                    challenge=challenge,
                    challenges=challenges,
                    credential=paid.credential,
                    error=error,
                    method=paid.method,
                    request=request,
                    response=response,
                ),
            )
        except asyncio.CancelledError as cancelled:
            # Like a cancelled paid request, surface the credential.
            raise error from cancelled

    async def _report_last(
        self,
        response: httpx.Response,
        request: httpx.Request,
        sent: _SentCredential | None,
        unknown: _SentCredential | None,
    ) -> None:
        """Report the credential the last round's 402 answered when its payment may still
        settle: once payment-outcome-unknown answered it, when a paid HEAD's 402 has no body to
        say why, or when this 402 is payment-outcome-unknown. That answer is read, within a
        size and time bound, only for observers to reconcile (mppx Fetch)."""
        if response.status_code != 402 or sent is None or _is_zero_proof(sent):
            return
        if not (
            unknown is not None
            or request.method.upper() == "HEAD"
            or (
                self._events._observes(PAYMENT_FAILED)  # pyright: ignore[reportPrivateUsage]
                and await _sent_problem(response, request.method, sent)
                == PaymentOutcomeUnknownError.type
            )
        ):
            return
        challenges = list(_response_challenges(response))
        await self._report_unknown(unknown or sent, request, response, challenges)

    async def _trusted_offer(
        self,
        candidates: list[ChallengeCandidate],
        challenge: Challenge,
        method: ClientMethod,
        request: httpx.Request,
        response: httpx.Response,
        challenges: list[Challenge],
        origin: tuple[str, str, int | None],
    ) -> tuple[Challenge, ClientMethod]:
        """The first of ``candidates``, starting from the selected one (``challenge`` and
        ``method``), that this request's host may be paid for.

        Raises:
            PaymentError: After reporting it, if none is.
        """
        trusted_realm = self._trusted_tempo_realms.get(origin)
        while _realm_refused(challenge, request.url, trusted_realm):
            kind = "Session" if challenge.intent == "session" else "Zero-amount"
            error = PaymentError(
                f"{kind} Tempo realm {challenge.realm!r} differs from "
                f"request host {request.url.host!r}; configure trusted_tempo_realms "
                "for a known server origin"
            )
            candidates = _without_offer(candidates, challenge)
            if not candidates:
                await self._events.emit(
                    PAYMENT_FAILED,
                    _client_payment_failed_payload(
                        challenge=challenge,
                        challenges=challenges,
                        credential=None,
                        error=error,
                        method=method,
                        request=request,
                        response=response,
                    ),
                )
                raise error from None
            challenge, method = candidates[0].challenge, candidates[0].method
        return challenge, method

    async def _refuse_redirect(self, request: httpx.Request, response: httpx.Response) -> NoReturn:
        """Report and raise the refusal to send a payment credential across a redirect."""
        error = PaymentError("Refusing to send payment credential across redirect")
        await self._events.emit(
            PAYMENT_FAILED,
            _client_payment_failed_payload(
                challenge=None,
                challenges=[],
                credential=None,
                error=error,
                method=None,
                request=request,
                response=response,
            ),
        )
        raise error

    async def _report_attached(self, request: httpx.Request, response: httpx.Response) -> None:
        """Report a charge credential the caller attached whose payment may still settle: one
        payment-outcome-unknown answered, or one a paid HEAD's bodiless 402 answered. This
        client never sends it again (mppx Fetch)."""
        if not self._events._observes(PAYMENT_FAILED):  # pyright: ignore[reportPrivateUsage]
            return
        credential = _attached_charge(request.headers)
        if credential is None:
            return
        echo = credential.challenge
        head = request.method.upper() == "HEAD"
        # The credential the caller attached is never sent again: the lifecycle says whether
        # its payment may still settle.
        lifecycle = _lifecycle.create(max_rounds=self._max_payment_retries, attached=True)
        state = lifecycle.dispatch(
            _lifecycle.ChallengeReceived(problem=None if head else await _problem_type(response))
        )
        if head:
            if _is_zero_echo(echo):
                return
        elif not state.unknown:
            return
        method = next(
            (m for m in self._runtime.methods if m.name == echo.method and m.intent == echo.intent),
            None,
        )
        with suppress(Exception):
            await _buffer_error_body(response)
        error = PaymentOutcomeUnknownError(
            echo,
            httpx.HTTPStatusError(
                f"Paid request returned HTTP {response.status_code}",
                request=request,
                response=response,
            ),
            credential=credential,
            request=request,
            transaction_hash=None if method is None else _transaction_hash(method, credential),
        )
        try:
            await self._events.emit(
                PAYMENT_FAILED,
                _client_payment_failed_payload(
                    challenge=None,
                    challenges=list(_response_challenges(response)),
                    credential=credential,
                    error=error,
                    method=method,
                    request=request,
                    response=response,
                ),
            )
        except asyncio.CancelledError as cancelled:
            raise error from cancelled

    async def _send_auxiliary(self, request: httpx.Request) -> httpx.Response:
        """Send a request a payment method needs, without payment handling, and read it.

        Identity provers still prove it, so a session's top-up carries the caller's identity.
        A streaming body is sent once: it is never resent after a rejection.
        """
        response, _ = await self._send(request, replayable=await self._buffer_resendable(request))
        try:
            await response.aread()
        finally:
            await response.aclose()
        return response

    async def aclose(self) -> None:
        """Close the inner transport."""
        await self._inner.aclose()


class _FeeRefusedError(PaymentLimitExceededError):
    """``max_payment`` refused the fee a method pays on top of a Challenge's amount, before
    anything was sent: raised by a transport's own fee check, so it is told from a refusal a
    method raises for its own reasons."""

    challenge_id: str = ""
    """ID of the Challenge whose payment was refused."""
    fee: int = 0
    """The atomic fee refused on top of the amount."""
    owner: object = None
    """Marks the request whose fee check refused it."""


def _check_fee(
    challenge: Challenge,
    needed: spend.Requirement,
    fee: int,
    max_payment: Sequence[AssetLimit] | None,
    owner: object,
) -> spend.Requirement:
    """Count ``fee`` on top of ``needed`` under ``max_payment``, raising
    :class:`_FeeRefusedError` marked with ``owner`` when it doesn't allow both."""
    try:
        return spend.with_fee(needed, fee, max_payment=max_payment)
    except PaymentLimitExceededError as error:
        refused = _FeeRefusedError(error.reason, limit=error.limit)
        refused.challenge_id = challenge.id
        refused.fee = fee
        refused.owner = owner
        raise refused from None


def _answer_fee_refusal(
    error: Exception,
    challenge: Challenge,
    method: ClientMethod,
    *,
    owner: object,
    needed: spend.Requirement | None,
    max_payment: Sequence[AssetLimit] | None,
    rejoined: set[tuple[int, str]],
    fee_refused: list[tuple[ClientMethod, Challenge, PaymentLimitExceededError]],
) -> bool:
    """Whether the 402 is answered again after ``error``, a transport's fee refusal of
    ``method``'s payment of ``challenge``: ``owner`` marks this request's own."""
    if not isinstance(error, _FeeRefusedError) or error.challenge_id != challenge.id:
        return False
    offer = (id(method), challenge.id)
    if (
        error.owner is not owner
        and offer not in rejoined
        and (max_payment is None or needed is None or _allows_fee(needed, error.fee, max_payment))
    ):
        # Refused under the max_payment of a request this one joined paying the same
        # Challenge, while this one's options allow that fee: paid again, once, with the fee
        # quoted and checked afresh.
        rejoined.add(offer)
        return True
    if max_payment is None:
        return False
    # The selected offer was allowed by amount, so this is the fee the method quoted when paid:
    # the 402 is answered again and the offer refused, as when the fee is quoted while offers
    # are selected.
    fee_refused.append((method, challenge, error))
    return True


def _allows_fee(
    needed: spend.Requirement, fee: int, max_payment: Sequence[AssetLimit] | None
) -> bool:
    """Whether ``max_payment`` allows ``fee`` on top of ``needed``."""
    try:
        spend.with_fee(needed, fee, max_payment=max_payment)
    except (PaymentLimitExceededError, ValueError):
        return False
    return True


def _discarded_body(response: httpx.Response) -> httpx.Response:
    """A 402 whose body was discarded before credential work, as a readable empty response
    rather than a closed network stream."""
    if response.is_stream_consumed:
        return response
    headers = httpx.Headers(response.headers)
    headers.pop("content-length", None)
    headers.pop("content-encoding", None)
    return httpx.Response(
        response.status_code, headers=headers, content=b"", extensions=response.extensions
    )


class _Selecting:
    """Binds the runtime, offered challenges and request for selection while entered."""

    __slots__ = ("_token", "_value")

    def __init__(
        self, runtime: PaymentRuntime, challenges: tuple[Challenge, ...], request: httpx.Request
    ) -> None:
        self._value = (runtime, challenges, request)
        self._token: Any = None

    def __enter__(self) -> None:
        self._token = _runtime._SELECTION.set(self._value)  # pyright: ignore[reportPrivateUsage]

    def __exit__(self, *_: object) -> None:
        _runtime._SELECTION.reset(self._token)  # pyright: ignore[reportPrivateUsage]


@dataclass(slots=True, kw_only=True)
class _SentCredential:
    """A credential sent on a paid retry, with the attempt its method may settle."""

    challenge: Challenge
    method: ClientMethod
    credential: Credential
    attempt: PaymentAttempt


async def _buffer_replayable(request: httpx.Request) -> bool:
    """Read a request's body into memory unless it streams, and say whether it can be resent."""
    replayable = not (
        isinstance(request.stream, httpx.AsyncByteStream)
        and not isinstance(request.stream, httpx.SyncByteStream)
    )
    if replayable:
        await request.aread()
    return replayable


def _credential_challenge(credential: Credential, selected: Challenge) -> Challenge:
    """The Challenge ``credential`` pays: ``selected``, or the earlier Challenge a method
    resumed a payment for, keeping ``selected``'s credential header (mppx)."""
    echo = getattr(credential, "challenge", None)
    if not isinstance(echo, ChallengeEcho) or echo.id == selected.id:
        return selected
    try:
        request = _b64_decode(echo.request)
        opaque = _b64_decode(echo.opaque) if echo.opaque else None
    except (ParseError, ValueError, TypeError):
        return selected
    if not isinstance(request, dict) or (opaque is not None and not isinstance(opaque, dict)):
        return selected
    return _replace_dataclass(
        selected,
        id=echo.id,
        realm=echo.realm,
        request=request,
        expires=echo.expires,
        digest=echo.digest,
        opaque=cast("dict[str, str] | None", opaque),
    )


async def _settle_attempt(attempt: PaymentAttempt, outcome: AttemptOutcome) -> bool:
    """Report ``outcome`` to the method; whether it is settled (mppx ``settleAttempt``)."""
    settle = attempt.settle
    if settle is None:
        return outcome.status != "pending"
    attempt.settle = None
    settled = await settle(outcome)
    if not settled:
        attempt.settle = settle
    return settled


def _response_challenges(response: httpx.Response) -> tuple[Challenge, ...]:
    """The parseable payment challenges of a ``402`` response."""
    if response.status_code != 402:
        return ()
    challenges: list[Challenge] = []
    for header in response.headers.get_list("www-authenticate"):
        for field in _payment_challenges(header):
            with suppress(ParseError):
                challenges.append(Challenge.from_www_authenticate(field))
    return tuple(challenges)


def _accepted_keywords(function: Any, names: tuple[str, ...]) -> frozenset[str]:
    """The keyword arguments among ``names`` that ``function`` accepts.

    Runtimes overriding ``create_credential`` with an older signature keep working.
    """
    try:
        parameters = inspect.signature(function).parameters.values()
    except (TypeError, ValueError):
        return frozenset(names)
    if any(parameter.kind is inspect.Parameter.VAR_KEYWORD for parameter in parameters):
        return frozenset(names)
    accepted = {
        parameter.name
        for parameter in parameters
        if parameter.kind
        in (inspect.Parameter.KEYWORD_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    }
    return frozenset(name for name in names if name in accepted)


class PaymentClient:
    """Client payment engine: pays 402 challenges automatically over httpx.

    :attr:`payment_transport` is an httpx transport to plug into your own
    ``httpx.AsyncClient(transport=...)``; :meth:`fetch` sends one request through a
    client this engine owns. Nothing is patched globally.

    The paid retry may wait up to the server's confirmation window, so unless
    ``paid_retry_timeout`` is set its read timeout is at least 35s; see
    ``PaymentTransport``. Requests use the environment's proxy settings unless
    ``trust_env`` is false.

    Example:
        async with PaymentClient(
            methods=[tempo.charge(account=account)],
            allowed_origins=["https://api.example.com"],
        ) as mpp:
            response = await mpp.fetch("https://api.example.com/resource")

    Without ``allowed_origins`` (or :data:`ANY_ORIGIN`) it pays no origin; see
    ``PaymentTransport``.
    """

    def __init__(
        self,
        methods: Sequence[ClientMethod | Any] | None = None,
        *,
        runtime: PaymentRuntime | None = None,
        allowed_origins: Sequence[str] | Literal["*"] | None = None,
        trusted_tempo_realms: Mapping[str, str] | None = None,
        max_payment_retries: int = _DEFAULT_MAX_PAYMENT_RETRIES,
        paid_retry_timeout: float | None = _PAID_RETRY_TIMEOUT_UNSET,
        order_challenges: OrderChallenges | None = None,
        identity: Sequence[Prover] | None = None,
        require_https: bool | None = None,
        max_payment: Sequence[AssetLimit] | None = None,
        authorize: Authorize | None = None,
        on_challenge: OnChallenge | None = None,
        trust_env: bool = True,
    ) -> None:
        self.payment_transport = PaymentTransport(
            methods,
            runtime=runtime,
            allowed_origins=allowed_origins,
            trusted_tempo_realms=trusted_tempo_realms,
            max_payment_retries=max_payment_retries,
            paid_retry_timeout=paid_retry_timeout,
            order_challenges=order_challenges,
            identity=identity,
            require_https=require_https,
            max_payment=max_payment,
            authorize=authorize,
            on_challenge=on_challenge,
            trust_env=trust_env,
        )
        self._client: httpx.AsyncClient | None = None

    @property
    def methods(self) -> tuple[ClientMethod, ...]:
        """The configured client methods."""
        return self.payment_transport._runtime.methods

    def client(self, **kwargs: Any) -> httpx.AsyncClient:
        """Create an ``httpx.AsyncClient`` that pays through this engine.

        The caller owns the returned client and closes it. With ``trust_env=False`` its
        requests go direct, ignoring the environment's proxy settings.
        """
        transport = self.payment_transport
        if not kwargs.get("trust_env", True):
            transport = transport._direct()  # pyright: ignore[reportPrivateUsage]
        return httpx.AsyncClient(transport=transport, **kwargs)

    async def fetch(
        self, url: str | httpx.URL, *, method: str = "GET", **kwargs: Any
    ) -> httpx.Response:
        """Send a request, paying a 402 challenge with a configured method."""
        if self._client is None:
            self._client = httpx.AsyncClient(transport=self.payment_transport)
        return await self._client.request(method, url, **kwargs)

    async def aclose(self) -> None:
        """Close the client used by :meth:`fetch` and the transport."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        else:
            await self.payment_transport.aclose()

    def on(self, name: str, handler: EventHandler) -> Unsubscribe:
        """Register a client payment event handler."""
        return self.payment_transport.on(name, handler)

    async def __aenter__(self) -> PaymentClient:
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.aclose()


if TYPE_CHECKING:
    Mpp = PaymentClient

# Deprecated name -> replacement, served by `__getattr__`; the public API snapshot reads it.
_DEPRECATED_ALIASES = {"Mpp": "PaymentClient"}


def __getattr__(name: str) -> Any:
    if name == "Mpp":
        warnings.warn(
            "mpp.client.transport.Mpp is deprecated; use mpp.client.PaymentClient",
            DeprecationWarning,
            stacklevel=2,
        )
        return PaymentClient
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _payment_challenges(value: str) -> list[str]:
    """Return Payment challenges, preserving quoted commas and escapes."""
    if len(value) > MAX_AUTHORIZATION_SIZE:
        return []
    return split_payment_challenges(value)
