"""Identity provers on the client: applies every in-scope prover to each HTTP attempt."""

from __future__ import annotations

import importlib
import io
import re
import time
import zlib
from collections.abc import Awaitable, Callable, Sequence
from contextlib import suppress
from datetime import datetime
from typing import Any, Literal

import anyio
import httpx

from mpp import AUTHORIZATION_HEADER, PAYMENT_AUTHORIZATION_HEADER, Challenge, ChallengeEcho
from mpp._auth_params import is_payment_member
from mpp._parsing import (
    MAX_AUTHORIZATION_SIZE,
    parse_authorization,
    parse_received_authorization,
)
from mpp.identity import (
    REQUEST_HEADERS,
    HeaderPairs,
    PrepareContext,
    ProveContext,
    Prover,
    RetryContext,
)
from mpp.identity import _requirements as requirements

Send = Callable[[httpx.Request], Awaitable[httpx.Response]]

_X402_HEADERS: frozenset[str] = frozenset(("payment-signature", "x-payment"))
"""x402 credential headers (v2 and v1), lowercased: a request carrying one is a paid attempt."""

CREDENTIAL_HEADERS = frozenset(
    (AUTHORIZATION_HEADER.lower(), PAYMENT_AUTHORIZATION_HEADER.lower(), *_X402_HEADERS)
)
"""Payment credential headers that a prover's retry headers never set, lowercased."""

_PAYMENT_SCHEME_RE = re.compile(r"(?:^|,)\s*payment\s+\S", re.IGNORECASE)

_SETTLEMENT_HEADERS = ("payment-receipt", "payment-response", "x-payment-response")
"""Response headers that report a settled payment (MPP receipt, x402 settlement response)."""

_MAX_FALLBACK_BYTES = 64 * 1024
"""Largest part of a rejected paid response's body kept to return when it is not resent."""

_FALLBACK_TIMEOUT = 2.0
"""Longest wait, in seconds, for a rejected paid response's body."""


_ORIGIN_EXTENSIONS = ("mpp.original_origin", "mpp.siwx.original_origin")
"""Request extensions recording the first origin a transport sent to. Provers that sign read
them to refuse a cross-origin redirect, so no prover may drop or change them."""


def holds_payment(value: str) -> bool:
    """Whether a header value carries a Payment credential."""
    return _PAYMENT_SCHEME_RE.search(value) is not None


def _holds_credential(name: str, value: str) -> bool:
    """Whether header ``name`` carries a Payment credential.

    In ``Authorization`` or ``Payment-Authorization``, any ``Payment`` scheme part does. In
    another header, such as one a Challenge names, the part's token must decode as a credential
    (or be too large to decode), so a value that only starts with the word, such as a
    ``User-Agent`` of ``Payment Bot/1.0``, carries none.
    """
    if not holds_payment(value):
        return False
    if name.lower() in (AUTHORIZATION_HEADER.lower(), PAYMENT_AUTHORIZATION_HEADER.lower()):
        return True
    for part in value.split(","):
        if not is_payment_member(part):
            continue
        if len(part) > MAX_AUTHORIZATION_SIZE:
            return True
        try:
            parse_received_authorization(part)
        except Exception:  # noqa: BLE001 - a token that does not decode is not a credential
            continue
        return True
    return False


def is_paid(request: httpx.Request) -> bool:
    """Whether a request carries a Payment or x402 credential, which may already have settled.

    An empty ``Payment-Authorization`` carries none, as the payment transport and mppx Fetch
    read it, so it does not stop an unpaid identity refresh.
    """
    return any(
        name.lower() in _X402_HEADERS
        or (name.lower() == PAYMENT_AUTHORIZATION_HEADER.lower() and value.strip() != "")
        for name, value in request.headers.items()
    ) or any(_holds_credential(name, value) for name, value in request.headers.multi_items())


class IdentityClient:
    """Sends HTTP attempts with every in-scope prover applied (mppx `Identity.Client`).

    Provers run in order on every attempt, sharing one :class:`~mpp.identity.ProveContext`; list
    request signers last so their signatures cover headers added by earlier provers. A rejected
    (non-402) response to an unpaid attempt may be resent once if a prover's ``retry`` asks. A
    paid attempt is resent only after a 401 with no receipt, with the same Payment credential and
    while its Challenge has not expired: servers check other authentication before verifying a
    Payment credential, so a 401 means nothing settled.
    """

    def __init__(self, provers: Sequence[Prover]) -> None:
        if not provers:
            raise ValueError("client identity needs at least one prover")
        if any(not isinstance(prover, Prover) for prover in provers):
            raise TypeError("client identity accepts only identity.Prover values")
        self.provers = tuple(provers)
        self.sensitive_headers = frozenset(
            (*REQUEST_HEADERS, *(name for prover in self.provers for name in prover.headers))
        )
        """Headers the client never sends across origins on a redirect, lowercased."""

    def in_scope(self, url: httpx.URL) -> tuple[Prover, ...]:
        """The provers that run for a request to ``url``."""
        return tuple(prover for prover in self.provers if prover.covers(url))

    def strip_sensitive(self, request: httpx.Request) -> None:
        """Remove sensitive identity headers from a cross-origin redirect's request."""
        for name in list(request.headers):
            if name.lower() in self.sensitive_headers:
                del request.headers[name]

    def may_resend(self, request: httpx.Request, challenge: Challenge | None = None) -> bool:
        """Whether :meth:`send` could resend ``request`` after a rejection.

        Only then must its body stay readable for a second send: a prover in scope has a
        ``retry`` hook and, for a paid attempt, its Payment credential answers a Challenge that
        has not expired, or the attempt is unpaid and a prover in scope has a
        ``payment_required`` hook (mppx ``keepReadable``).
        """
        scoped = self.in_scope(request.url)
        unpaid = challenge is None and not is_paid(request)
        if unpaid and any(prover.payment_required for prover in scoped):
            return True
        if not any(prover.retry for prover in scoped):
            return False
        if unpaid:
            return True
        expires = _resendable_expiry(request, challenge)
        return expires is not None and _unexpired(expires)

    async def send(
        self,
        send: Send,
        request: httpx.Request,
        *,
        challenge: Challenge | None = None,
        carried: HeaderPairs = (),
        replayable: bool = True,
    ) -> tuple[httpx.Response, HeaderPairs]:
        """Prove and send one request, resending a rejection once if a prover asks.

        An unpaid attempt may be resent after any non-402 rejection. A paid attempt is resent,
        with the same Payment credential, only after a 401 that carries no receipt and while
        the Challenge its credential answers has not expired; if a retry hook or re-proving
        fails, or the Challenge expires first, that 401 is returned without resending.

        A 402 to an unpaid, replayable attempt is resent once, still unpaid, when a prover's
        ``payment_required`` hook returns headers; that also holds for a 402 to the resend after a
        rejection. Those headers answer that one 402 and are not returned to carry on.

        Returns the response and the retry headers the last attempt carried, to pass on to the
        paid attempt. The caller's request is never changed: provers work on a copy.
        """
        paid = challenge is not None or is_paid(request)
        scoped = self.in_scope(request.url)
        retriers = tuple(p for p in scoped if p.retry)
        # Provers that may answer a 402 to an unpaid attempt with proof instead of payment. A
        # body that streams is never held for such a resend.
        unlockers = (
            tuple(p for p in scoped if p.payment_required) if not paid and replayable else ()
        )
        # A paid attempt may be resent only with the Payment credential for its Challenge.
        expires = _resendable_expiry(request, challenge) if paid and retriers else None
        if paid and (expires is None or not _unexpired(expires)):
            retriers = ()
        sent, response = await self._send_once(send, request, challenge, carried)
        if unlockers and response.status_code == 402:
            return await self._unlock(send, request, unlockers, response, sent, carried), carried
        if not retriers or not replayable or not _can_resend(paid, response, expires):
            return response, carried
        copy: Callable[[], httpx.Response] | None = None
        if paid:
            # A paid attempt's 401 is copied, within a size and time bound, and released before
            # the retry hooks run, so a hook refreshing identity through the same connection
            # pool never waits on it. The copy is returned if the attempt is not resent, and
            # each hook reads its own copy so the returned one stays unread (mppx clones it).
            copy = await _detached(response)
            response = copy()
        try:
            resend = await _resend_headers(retriers, response, sent, copy=copy)
        except Exception:
            # The server's 401 to a paid attempt was received and nothing was resent, so a
            # failing retry hook returns that 401 rather than leaving the payment's outcome
            # unknown.
            if paid:
                return response, carried
            await response.aclose()
            raise
        except BaseException:
            await response.aclose()
            raise
        if resend is None:
            return response, carried
        if not paid:
            await response.aclose()
        headers = _merge(carried, resend)

        def proceed() -> bool:
            # The Challenge may expire while provers refresh identity: a paid attempt is
            # checked again right before the resend.
            return expires is None or _unexpired(expires)

        try:
            proved = await self._prove(request, challenge, headers, proceed=proceed)
        except Exception:
            # A prover failing before the paid resend was sent: the 401 stands.
            if paid:
                return response, carried
            raise
        if proved is None:
            return response, carried
        # Sent outside the guard above: once the paid resend went out, a transport failure
        # leaves the payment's outcome unknown and propagates to the caller.
        resent = await send(proved)
        if unlockers and resent.status_code == 402:
            # An unpaid resend after a retry may still get a 402 that a prover answers with
            # proof; the retry's headers carry on without it.
            return await self._unlock(send, request, unlockers, resent, proved, headers), headers
        return resent, headers

    async def _unlock(
        self,
        send: Send,
        request: httpx.Request,
        unlockers: Sequence[Prover],
        response: httpx.Response,
        sent: httpx.Request,
        carried: HeaderPairs,
    ) -> httpx.Response:
        """Ask ``payment_required`` hooks about a 402 to an unpaid attempt and resend it once,
        still unpaid, with the proof they return; the 402 itself when none returns any.

        Up to 64 KiB of the 402's body is read, for at most 2 seconds, and its connection released
        before the hooks run, so a hook that signs through the same connection pool does not wait
        on it. Each hook reads its own copy. When nothing is resent, that 402 is returned, whole
        unless its body was larger than 64 KiB or still arriving after 2 seconds.
        """
        try:
            copy = await _peeked(response)
            proof = await _resend_headers(
                unlockers, response, sent, copy=copy, hook="payment_required"
            )
        except BaseException:
            await response.aclose()
            raise
        if proof is None:
            return response
        await response.aclose()
        proved = await self._prove(request, None, _merge(carried, proof))
        assert proved is not None
        return await send(proved)

    async def prepare(self, response: httpx.Response, challenge: Challenge, url: httpx.URL) -> None:
        """Let provers in scope of ``url`` prepare proofs for its 402 before the paid retry."""
        context = PrepareContext(
            challenge=challenge,
            requirements=requirements.parse(response.headers.get(requirements.HEADER)),
        )
        for prover in self.in_scope(url):
            if prover.prepare is not None:
                await prover.prepare(response, context)

    async def _send_once(
        self,
        send: Send,
        request: httpx.Request,
        challenge: Challenge | None,
        carried: HeaderPairs,
    ) -> tuple[httpx.Request, httpx.Response]:
        """Prove and send one attempt, returning the request as sent and its response."""
        proved = await self._prove(request, challenge, carried)
        assert proved is not None
        return proved, await send(proved)

    async def _prove(
        self,
        request: httpx.Request,
        challenge: Challenge | None,
        carried: HeaderPairs,
        *,
        proceed: Callable[[], bool] | None = None,
    ) -> httpx.Request | None:
        """Apply every in-scope prover to a copy of the request.

        ``proceed`` runs after the provers; False means the attempt is not sent (None).
        """
        scoped = self.in_scope(request.url)
        if not scoped:
            if proceed is not None and not proceed():
                return None
            return request
        # Retry headers never replace a payment credential: the fixed credential headers, the
        # one the Challenge names, or any header already holding a Payment credential.
        protected = set(CREDENTIAL_HEADERS)
        if challenge is not None:
            protected.add(challenge.credential_header.lower())
        protected.update(
            name.lower() for name, value in request.headers.items() if holds_payment(value)
        )
        headers = httpx.Headers(request.headers)
        for name, value in carried:
            if name.lower() not in protected:
                headers[name] = value
        proved = httpx.Request(
            request.method,
            request.url,
            headers=headers,
            stream=request.stream,
            extensions=dict(request.extensions),
        )
        # A payment credential the request carries survives every prover: a prover that writes
        # the same header (such as Authorization) never replaces it.
        credentials = [
            (name, value)
            for name, value in request.headers.multi_items()
            if holds_payment(value)
            or name.lower() in _X402_HEADERS
            or (challenge is not None and name.lower() == challenge.credential_header.lower())
        ]
        context = ProveContext.new(challenge)
        for prover in scoped:
            proved = await prover.prove(proved, context)
            if not isinstance(proved, httpx.Request):
                raise TypeError("Prover.prove must return an httpx.Request")
        for name, value in credentials:
            proved.headers[name] = value
        origins = {
            key: request.extensions[key] for key in _ORIGIN_EXTENSIONS if key in request.extensions
        }
        if origins:
            proved.extensions = {**proved.extensions, **origins}
        if proceed is not None and not proceed():
            return None
        return proved


async def _resend_headers(
    provers: Sequence[Prover],
    response: httpx.Response,
    request: httpx.Request,
    *,
    copy: Callable[[], httpx.Response] | None = None,
    hook: Literal["retry", "payment_required"] = "retry",
) -> HeaderPairs | None:
    """Ask each prover's ``hook`` whether to resend a response.

    With ``copy``, each prover gets a fresh copy of the response instead of ``response``, so a hook
    that reads or iterates it leaves the response returned to the caller readable.
    Same-named headers from several provers are combined, comma-separated, in prover order;
    payment credential headers are dropped. None when no prover asks to resend.
    """
    context = RetryContext(request=request)
    resend = False
    combined: dict[str, tuple[str, list[str]]] = {}
    for prover in provers:
        decide = prover.retry if hook == "retry" else prover.payment_required
        assert decide is not None
        decision = await decide(copy() if copy is not None else response, context)
        if decision is None:
            continue
        resend = True
        for name, value in decision.items():
            if name.lower() in CREDENTIAL_HEADERS:
                continue
            combined.setdefault(name.lower(), (name, []))[1].append(value)
    if not resend:
        return None
    return tuple((name, ", ".join(values)) for name, values in combined.values())


def _can_resend(paid: bool, response: httpx.Response, expires: datetime | None) -> bool:
    """Whether a rejected response may be resent.

    An unpaid attempt after any non-402 rejection. A paid attempt only after a 401, which never
    follows settlement, that carries no receipt or other settlement header, while its Challenge
    has not expired. A 403 can follow a settled payment, so a paid one is never resent.
    """
    if not paid:
        return response.status_code >= 400 and response.status_code != 402
    if response.status_code != 401 or expires is None:
        return False
    if any(name in response.headers for name in _SETTLEMENT_HEADERS):
        return False
    return _unexpired(expires)


def _unexpired(expires: datetime) -> bool:
    """Whether ``expires`` is still in the future."""
    return expires.timestamp() > time.time()


def _parse_expires(expires: str | None) -> datetime | None:
    if not expires:
        return None
    try:
        return datetime.fromisoformat(expires.replace("Z", "+00:00"))
    except ValueError:
        return None


def _resendable_expiry(request: httpx.Request, challenge: Challenge | None) -> datetime | None:
    """The expiry of the Challenge a paid attempt may be resent for, if any.

    That is ``challenge`` (or, without one, the Challenge of the request's Payment credential),
    when a header holds a Payment credential for it. A request carrying an x402 credential
    header is never resent, nor one whose Payment credential answers another Challenge, nor
    one whose Challenge has no ``expires``.
    """
    if any(name.lower() in _X402_HEADERS for name in request.headers):
        return None
    echoes: list[ChallengeEcho] = []
    for value in request.headers.values():
        for part in value.split(","):
            if not is_payment_member(part):
                continue
            try:
                echoes.append(parse_authorization(part).challenge)
            except Exception:  # noqa: BLE001 - an unreadable credential is never resent
                continue
    if challenge is not None:
        if any(echo.id == challenge.id for echo in echoes):
            return _parse_expires(challenge.expires)
        return None
    return _parse_expires(echoes[0].expires) if echoes else None


async def _peeked(response: httpx.Response) -> Callable[[], httpx.Response]:
    """Read up to 64 KiB of an unpaid 402's body, for at most 2 seconds, release its connection,
    and return a function that makes a fresh, unread copy of the body on each call.

    A body that fits stays whole, still encoded, in the 402 itself. One larger than 64 KiB, or
    still arriving after 2 seconds, is cut to what arrived (or dropped if it is encoded) and
    marked with the ``mpp.body_truncated`` extension, as the payment transport cuts a slow one.
    Copies hold the body decoded once within 64 KiB, marked with an ``Mppx-Body-Truncated:
    true`` header when cut, so a hook reading one never inflates it without a bound.
    """
    # The payment transport imports this module, so its helpers are imported here.
    from mpp.client import transport

    truncated_extension = transport._BODY_TRUNCATED_EXTENSION  # pyright: ignore[reportPrivateUsage]
    await transport._peek_problem_body(response)  # pyright: ignore[reportPrivateUsage]
    stream = response.stream
    if not isinstance(stream, httpx.ByteStream):
        # Larger than 64 KiB: cut, so the 402 never holds its connection while hooks run.
        prefix = getattr(stream, "prefix", b"")
        body = prefix[:_MAX_FALLBACK_BYTES] if isinstance(prefix, bytes) else b""
        if isinstance(stream, httpx.AsyncByteStream):
            with suppress(Exception):
                await stream.aclose()
        if response.headers.pop("content-encoding", "identity").lower() != "identity":
            # A cut-off encoded body cannot be decoded reliably, so it is dropped.
            body = b""
        response.headers.pop("content-length", None)
        response.extensions = {**response.extensions, truncated_extension: True}
        response.stream = httpx.ByteStream(body)
    else:
        body = b"".join([chunk async for chunk in stream])
    headers = httpx.Headers(response.headers)
    if response.extensions.get(truncated_extension):
        headers["Mppx-Body-Truncated"] = "true"
    encoding = headers.get("content-encoding", "identity")
    if encoding.lower() != "identity":
        # A body in an encoding it cannot decode is dropped, never handed on still encoded.
        body, cut = _decode_bounded(body, encoding) or (b"", True)
        headers.pop("content-encoding", None)
        headers.pop("content-length", None)
        if cut:
            headers["Mppx-Body-Truncated"] = "true"
    try:
        request: httpx.Request | None = response.request
    except RuntimeError:  # the transport sets no request
        request = None

    def copy() -> httpx.Response:
        fresh = httpx.Response(
            response.status_code,
            headers=headers,
            stream=httpx.ByteStream(body),
            extensions=dict(response.extensions),
        )
        if request is not None:
            fresh.request = request
        return fresh

    return copy


async def _detached(response: httpx.Response) -> Callable[[], httpx.Response]:
    """Read a rejected response within a size and time bound, release it, and return a
    function that makes a fresh, unread copy of it on each call.

    A body larger than 64 KiB, or still arriving after 2 seconds, is cut off to what arrived (or
    dropped if it is encoded, since a partial encoding cannot be decoded reliably), marked with
    an ``Mppx-Body-Truncated: true`` header.
    """
    chunks: list[bytes] = []
    received = 0
    truncated = True
    decoded = False
    try:
        if response.is_stream_consumed:
            # The body was already read and decoded: the copy holds the decoded bytes.
            decoded = True
            chunks.append(response.content)
            received = len(response.content)
            truncated = received > _MAX_FALLBACK_BYTES
        else:
            with anyio.move_on_after(_FALLBACK_TIMEOUT):
                async for chunk in response.aiter_raw():
                    chunks.append(chunk)
                    received += len(chunk)
                    if received > _MAX_FALLBACK_BYTES:
                        break
                else:
                    truncated = False
    except Exception:  # noqa: BLE001 - a failed read keeps what arrived
        truncated = True
    finally:
        await response.aclose()
    headers = httpx.Headers(response.headers)
    if decoded:
        # The decoded body no longer matches the encoding or length the server sent.
        headers.pop("content-encoding", None)
        headers.pop("content-length", None)
    if truncated:
        if headers.pop("content-encoding", "identity").lower() != "identity":
            # A cut-off encoded body cannot be decoded reliably, so it is dropped.
            chunks.clear()
        headers.pop("content-length", None)
        headers["Mppx-Body-Truncated"] = "true"
    body = b"".join(chunks)[:_MAX_FALLBACK_BYTES]
    encoding = headers.get("content-encoding", "identity")
    if encoding.lower() != "identity":
        # Decode a complete encoded body once, within the same 64 KiB bound as a plain one, so
        # every copy shares the decoded bytes instead of inflating the body on each read.
        # A body in an encoding it cannot decode is dropped, never handed back still encoded,
        # since HTTPX would inflate it again, without the bound, on each copy's read.
        body, cut = _decode_bounded(body, encoding) or (b"", True)
        headers.pop("content-encoding", None)
        headers.pop("content-length", None)
        if cut:
            headers["Mppx-Body-Truncated"] = "true"
    try:
        request: httpx.Request | None = response.request
    except RuntimeError:  # the transport sets no request
        request = None

    def copy() -> httpx.Response:
        fresh = httpx.Response(
            response.status_code,
            headers=headers,
            stream=httpx.ByteStream(body),
            extensions=dict(response.extensions),
        )
        if request is not None:
            fresh.request = request
        return fresh

    return copy


def _decode_bounded(body: bytes, encoding: str) -> tuple[bytes, bool] | None:
    """Decode ``body`` by its ``Content-Encoding``, keeping at most 64 KiB of each layer.

    Returns the decoded bytes and whether they were cut off, or None when any coding is other
    than gzip, deflate, or a ``br`` or ``zstd`` coding whose decoder is installed, or the body
    does not decode.
    """
    data = body
    cut = False
    for coding in reversed([part.strip().lower() for part in encoding.split(",")]):
        if coding in ("", "identity"):
            continue
        if coding in ("gzip", "x-gzip"):
            options = (zlib.MAX_WBITS | 16,)
        elif coding == "deflate":
            # A zlib stream, or raw deflate as some servers send it.
            options = (zlib.MAX_WBITS, -zlib.MAX_WBITS)
        elif coding in ("br", "zstd"):
            # HTTPX decodes these when their optional decoder is installed, so they are decoded
            # here too, within the same bound, and dropped only where HTTPX could not either.
            decoded = _decode_optional(data, coding)
            if decoded is None:
                return None
            if len(decoded) > _MAX_FALLBACK_BYTES:
                cut = True
            data = decoded[:_MAX_FALLBACK_BYTES]
            continue
        else:
            return None
        for wbits in options:
            try:
                decoded = zlib.decompressobj(wbits).decompress(data, _MAX_FALLBACK_BYTES + 1)
            except zlib.error:
                continue
            break
        else:
            return None
        if len(decoded) > _MAX_FALLBACK_BYTES:
            cut = True
        data = decoded[:_MAX_FALLBACK_BYTES]
    return data, cut


def _decode_optional(data: bytes, coding: str) -> bytes | None:
    """Decode a ``br`` or ``zstd`` body to at most 64 KiB and one byte more, with the decoder
    HTTPX uses for it, or return None when that decoder is not installed or the body does not
    decode.
    """
    limit = _MAX_FALLBACK_BYTES + 1
    try:
        if coding == "br":
            brotli = _brotli()
            if brotli is None:
                return None
            decompressor = brotli.Decompressor()
            # Older Brotli releases take no output limit, so they could inflate without bound.
            decoded = bytes(decompressor.process(data, output_buffer_limit=limit))
            if len(decoded) < limit and not decompressor.is_finished():
                return None
            return decoded
        zstandard: Any = importlib.import_module("zstandard")
        with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data)) as reader:
            return bytes(reader.read(limit))
    except Exception:  # noqa: BLE001 - a missing, too old or failing decoder drops the body
        return None


def _brotli() -> Any:
    """Return the module HTTPX decodes ``br`` with: ``brotli``, else ``brotlicffi``, else None."""
    for name in ("brotli", "brotlicffi"):
        try:
            return importlib.import_module(name)
        except ImportError:
            continue
    return None


def _merge(previous: HeaderPairs, next: HeaderPairs) -> HeaderPairs:
    """Merge retry headers; ``next`` replaces same-named headers of ``previous``."""
    merged = {name.lower(): (name, value) for name, value in previous}
    merged.update({name.lower(): (name, value) for name, value in next})
    return tuple(merged.values())


__all__ = ["CREDENTIAL_HEADERS", "IdentityClient", "is_paid"]
