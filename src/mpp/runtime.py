"""Transport-neutral client payment handling."""

from __future__ import annotations

import asyncio
import functools
import inspect
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, cast

from mpp import Challenge, Credential
from mpp._keywords import accepted_keywords
from mpp._parsing import (
    is_legacy_unicode_escaped,
    is_valid_payment_method_id,
    validate_payment_method_id,
)
from mpp.errors import (
    InvalidChallengeError,
    LegacyUnicodeEscapedChallengeError,
    NoMethodFoundError,
    PaymentExpiredError,
    PaymentOutcomeUnknownError,
)
from mpp.events import CHALLENGE_RECEIVED, CREDENTIAL_CREATED, EventDispatcher
from mpp.methods import Method as MethodDefinition
from mpp.x402._client import is_x402_challenge, x402_credential


@dataclass(frozen=True, slots=True, kw_only=True)
class AttemptOutcome:
    """What became of a credential a transport sent (mppx ``MethodResponse.AttemptOutcome``).

    ``status`` is ``accepted`` (a successful response), ``rejected`` (a failed response,
    an error, or a replacement challenge) or ``pending`` (an identical challenge again, or
    a redirect). ``response`` is the response, when there is one; ``challenges`` are the
    challenges it carried.
    """

    status: Literal["accepted", "pending", "rejected"]
    response: Any = None
    challenges: Sequence[Challenge] = ()


@dataclass(slots=True, kw_only=True, eq=False)
class PaymentAttempt:
    """Response lifecycle of one credential a transport sends (mppx ``MethodResponse.Attempt``).

    A method sets :attr:`settle` to keep state for the credential until the transport
    reports its :class:`AttemptOutcome`. While ``settle`` returns ``False`` for a
    ``pending`` outcome, the transport resends the same credential for an identical
    challenge instead of creating another.
    """

    settle: Callable[[AttemptOutcome], Awaitable[bool]] | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class CredentialParams:
    """Arguments passed to :attr:`ClientMethod.create_credential`."""

    challenge: Challenge
    context: Any = None
    request: Any = None
    """The request that received the challenge (an ``httpx.Request`` over HTTP), when known."""
    fetch: Callable[[Any], Awaitable[Any]] | None = None
    """Sends an auxiliary request to the challenging server without payment handling.

    Over HTTP it takes an ``httpx.Request`` and returns the read ``httpx.Response``. Methods
    use it for management requests a credential depends on, such as a session top-up.
    """
    attempt: PaymentAttempt | None = None
    """The response lifecycle of this credential, when a transport sends it and reports back."""


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class ClientMethod:
    """A payment method configured for clients.

    Attributes:
        method: The method definition.
        create_credential: Returns the serialized credential (``"Payment ..."``) for a challenge,
            or the ``PAYMENT-SIGNATURE`` header value for an x402 challenge.
        can_handle_challenge: Optional predicate selecting the challenges this method pays,
            such as those in a configured currency.
        can_handle_request: Optional predicate like ``can_handle_challenge`` that also takes
            the request that received the challenge (an ``httpx.Request`` over HTTP), or
            ``None`` when unknown, so a method can select by the server's origin as its
            credential creation does. When set, the runtime calls it, and calls
            ``can_handle_challenge`` too unless that is
            ``functools.partial(can_handle_request, request=None)``.
        transaction_hash: Optional derivation of the on-chain hash a credential settles with,
            reported on :class:`~mpp.errors.PaymentOutcomeUnknownError`.
        prepare_selection: Optional hook awaited with the offered challenges before
            :meth:`PaymentRuntime.order_challenges` selects among them, so a method can read
            what ``can_handle_challenge`` needs but can't read without I/O, such as the chain
            of a pinned RPC. It must not raise.
    """

    method: MethodDefinition[Any, Any]
    create_credential: Callable[[CredentialParams], Awaitable[str]]
    can_handle_challenge: Callable[[Challenge], bool] | None = None
    can_handle_request: Callable[[Challenge, Any], bool] | None = None
    transaction_hash: Callable[[Credential], str | None] | None = None
    prepare_selection: Callable[[Sequence[Challenge]], Awaitable[None]] | None = None

    @property
    def name(self) -> str:
        return self.method.name

    @property
    def intent(self) -> str:
        return self.method.intent

    @property
    def key(self) -> str:
        """The ``name/intent`` key."""
        return self.method.key


@dataclass(frozen=True, slots=True, kw_only=True)
class ChallengeCandidate:
    """An offered challenge paired with a configured method that can pay it.

    mppx ``AcceptPayment.ChallengeCandidate``. ``index`` is the challenge's position
    among the offered challenges.
    """

    challenge: Challenge
    method: ClientMethod
    index: int


OrderChallenges = Callable[
    [Sequence[ChallengeCandidate]],
    Sequence[ChallengeCandidate] | Awaitable[Sequence[ChallengeCandidate]],
]
"""Filters and sorts supported challenges before credential creation (mppx ``orderChallenges``).

It receives the candidates in the default order and returns them in preference order; the
client pays the first one. Returning an empty sequence rejects every offered challenge.
"""


class PaymentRuntime:
    """Match challenges and create credentials on the caller's event loop."""

    def __init__(
        self,
        methods: Sequence[ClientMethod | Sequence[ClientMethod]] = (),
        *,
        events: EventDispatcher | None = None,
    ) -> None:
        self.methods = _flatten(methods)
        for method in self.methods:
            if not is_valid_payment_method_id(method.name):
                raise ValueError(
                    f"Invalid payment method name {method.name!r}: method names must be "
                    "lowercase letters (a-z)"
                )
        self._methods: dict[tuple[str, str], list[ClientMethod]] = {}
        for method in self.methods:
            self._methods.setdefault((method.name, method.intent), []).append(method)
        self.events = events if events is not None else EventDispatcher()

    def challenge_candidates(
        self, challenges: Sequence[Challenge], *, request: Any = None
    ) -> list[ChallengeCandidate]:
        """Return every offered challenge a configured method can pay, in default order.

        Challenges keep the server's order, except that native Payment challenges come
        before x402 offers, as in mppx: a client pays x402 only when no native challenge
        suits it. A challenge several methods can pay appears once per method, in
        configured order. A challenge whose method id the grammar rejects is unpayable
        and skipped, so no method starts a payment its credential could not carry, as is
        one that escaped a bound parameter as \\uXXXX (see :meth:`_legacy_error`).
        ``request``, the request that received the challenges when known, reaches each
        method's ``can_handle_request``.
        """
        return self._candidates(challenges, legacy=False, request=request)

    def _candidates(
        self, challenges: Sequence[Challenge], *, legacy: bool, request: Any = None
    ) -> list[ChallengeCandidate]:
        candidates: list[ChallengeCandidate] = []
        for x402 in (False, True):
            for index, challenge in enumerate(challenges):
                if is_x402_challenge(challenge) != x402:
                    continue
                if not is_valid_payment_method_id(challenge.method):
                    continue
                if is_legacy_unicode_escaped(challenge) != legacy:
                    continue
                for method in self._methods.get((challenge.method, challenge.intent), ()):
                    if _handles(method, challenge, request):
                        candidates.append(
                            ChallengeCandidate(challenge=challenge, method=method, index=index)
                        )
        return candidates

    def _legacy_error(
        self, challenges: Sequence[Challenge]
    ) -> LegacyUnicodeEscapedChallengeError | None:
        """The error for a 402 none of whose challenges is payable, when a legacy one is.

        A server before quoted-pair parsing escapes characters above U+00FF in bound
        parameters as \\uXXXX, which now parse differently from what the challenge ID
        binds. Such a challenge is skipped like an unusable offer; when a configured method
        could otherwise have paid one, this returns the error that names the cause rather
        than a missing method. ``None`` when no such challenge was offered.
        """
        if not self._candidates(challenges, legacy=True):
            return None
        return LegacyUnicodeEscapedChallengeError(challenges, self.methods)

    async def order_challenges(
        self,
        challenges: Sequence[Challenge],
        order: OrderChallenges | None = None,
        *,
        prepare: bool = True,
        request: Any = None,
    ) -> list[ChallengeCandidate]:
        """Return the payable candidates in preference order, applying an ``order`` hook.

        Methods offered a challenge first run their ``prepare_selection`` hook, unless
        ``prepare`` is ``False``: a caller that will not pay (such as for an origin it does
        not allow) selects without the hooks, which may make network calls. ``request`` is the
        request that received the challenges, when known (see :meth:`challenge_candidates`).
        """
        # Legacy \uXXXX-escaped challenges are never selected, so no hook reads for them.
        selectable = (
            [challenge for challenge in challenges if not is_legacy_unicode_escaped(challenge)]
            if prepare
            else []
        )
        offered = {(challenge.method, challenge.intent) for challenge in selectable}
        for method in self.methods:
            # One at a time rather than with asyncio.gather, so selection runs on any
            # event loop (trio too); the hooks are cheap and cache what they read.
            if method.prepare_selection is not None and (method.name, method.intent) in offered:
                await method.prepare_selection(selectable)
        # A subclass overriding challenge_candidates with its older signature keeps working.
        if "request" in accepted_keywords(self.challenge_candidates, ("request",)):
            candidates = self.challenge_candidates(challenges, request=request)
        else:
            candidates = self.challenge_candidates(challenges)
        if order is None:
            return candidates
        ordered = order(candidates)
        if inspect.isawaitable(ordered):
            ordered = await ordered
        return list(ordered)

    def match_challenge(
        self,
        challenges: Sequence[Challenge],
    ) -> tuple[Challenge, ClientMethod]:
        """Return the first challenge with a configured method and intent.

        Native Payment challenges come before x402 offers, as in mppx: a client
        pays x402 only when no native challenge suits it.

        Raises:
            NoMethodFoundError: If no configured method can pay any challenge.
        """
        candidates = self.challenge_candidates(challenges)
        if not candidates:
            raise self._legacy_error(challenges) or NoMethodFoundError(challenges, self.methods)
        return candidates[0].challenge, candidates[0].method

    async def create_credential(
        self,
        challenge: Challenge,
        method: ClientMethod,
        *,
        event_payload: dict[str, Any] | None = None,
        request: Any = None,
        fetch: Callable[[Any], Awaitable[Any]] | None = None,
        attempt: PaymentAttempt | None = None,
        check_expiry: bool = True,
    ) -> Credential:
        """Create a credential and emit its lifecycle events.

        ``request`` and ``fetch`` are passed to the method in :class:`CredentialParams`.
        ``check_expiry`` set to ``False`` skips the expired-challenge check, for a retry
        resuming a payment the method already started for this challenge: the method then
        decides whether it can still be redeemed, and starts no new payment once it expired.

        Raises:
            ParseError: If the challenge's method id is not ``1*LOWERALPHA``. It is checked
                before any event handler or method hook runs, so no payment starts for a
                credential that could not be serialized.
            LegacyUnicodeEscapedChallengeError: If the challenge escaped a bound parameter
                as \\uXXXX; checked at the same point, so nothing is signed for it.
        """
        if not any(candidate is method for candidate in self.methods):
            raise ValueError("Method is not installed in this PaymentRuntime")
        validate_payment_method_id(challenge.method)
        if is_legacy_unicode_escaped(challenge):
            raise LegacyUnicodeEscapedChallengeError([challenge], self.methods)
        if challenge.method != method.name or challenge.intent != method.intent:
            raise ValueError(
                f"Method {method.key!r} does not support {challenge.method}/{challenge.intent}"
            )
        if not _handles(method, challenge, request):
            raise ValueError(f"Method {method.key!r} does not accept this challenge")
        if check_expiry and challenge.expires is not None:
            try:
                expires = datetime.fromisoformat(challenge.expires)
            except (TypeError, ValueError) as error:
                raise InvalidChallengeError(challenge.id, "invalid expires") from error
            if expires.tzinfo is None:
                raise InvalidChallengeError(challenge.id, "invalid expires")
            if expires <= datetime.now(UTC):
                raise PaymentExpiredError(challenge.expires)

        payload = {
            **(event_payload or {}),
            "challenge": challenge,
            "method": method,
        }
        payload.setdefault("challenges", [challenge])
        supplied = await self.events.emit(
            CHALLENGE_RECEIVED,
            payload,
            first_result=True,
        )
        if isinstance(supplied, Credential):
            credential = supplied
        else:
            serialized = await method.create_credential(
                CredentialParams(challenge=challenge, request=request, fetch=fetch, attempt=attempt)
            )
            if is_x402_challenge(challenge):
                # x402 methods return the PAYMENT-SIGNATURE header value.
                credential = x402_credential(challenge, serialized)
            else:
                credential = Credential.from_authorization(serialized)
        try:
            await self.events.emit(
                CREDENTIAL_CREATED,
                {**payload, "credential": credential},
            )
        except asyncio.CancelledError as error:
            tx_hash = credential.payload.get("hash")
            # Hash and Zone credentials both report a payment already on chain.
            if credential.payload.get("type") in ("hash", "zone") and isinstance(tx_hash, str):
                raise PaymentOutcomeUnknownError(
                    challenge,
                    error,
                    credential=credential,
                    request=request,
                    transaction_hash=tx_hash,
                ) from error
            raise
        return credential


def _flatten(methods: Sequence[Any]) -> tuple[ClientMethod, ...]:
    """Flatten (nested) sequences of client methods."""
    flat: list[ClientMethod] = []
    for entry in methods:
        if isinstance(entry, ClientMethod):
            flat.append(entry)
        elif isinstance(entry, Sequence) and not isinstance(entry, str):
            flat.extend(_flatten(cast("Sequence[Any]", entry)))
        else:
            raise TypeError(f"not a client payment method: {entry!r}")
    return tuple(flat)


def _handles(method: ClientMethod, challenge: Challenge, request: Any) -> bool:
    """Whether ``method`` pays ``challenge``, received by ``request`` (``None`` when unknown)."""
    by_request, by_challenge = method.can_handle_request, method.can_handle_challenge
    if by_request is not None:
        if not by_request(challenge, request):
            return False
        # can_handle_request stands in only for the can_handle_challenge derived from it,
        # partial(can_handle_request, request=None); any other one, such as one set with
        # dataclasses.replace or a partial binding more arguments, still narrows selection.
        if _derived_from(by_challenge, by_request):
            return True
    return by_challenge is None or by_challenge(challenge)


def _derived_from(by_challenge: Any, by_request: Any) -> bool:
    """Whether ``by_challenge`` is exactly ``partial(by_request, request=None)``."""
    return (
        isinstance(by_challenge, functools.partial)
        and by_challenge.func is by_request
        and not by_challenge.args
        and by_challenge.keywords == {"request": None}
    )
