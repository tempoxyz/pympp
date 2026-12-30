"""Transport-neutral client payment handling."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable, Callable, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, cast

from mpp import Challenge, Credential, _x402
from mpp._parsing import (
    is_legacy_unicode_escaped,
    is_valid_payment_method_id,
    parse_received_authorization,
    validate_payment_method_id,
)
from mpp._payment_lifecycle import assert_unexpired
from mpp._x402 import is_x402_challenge
from mpp.errors import (
    LegacyUnicodeEscapedChallengeError,
    NoMethodFoundError,
    PaymentOutcomeUnknownError,
)
from mpp.events import CHALLENGE_RECEIVED, CREDENTIAL_CREATED, EventDispatcher
from mpp.methods import Method as MethodDefinition

# The runtime, offered challenges and request of the selection a transport is running, so a
# runtime override that does not forward ``request`` still selects for the real request.
_SELECTION: ContextVar[tuple[PaymentRuntime, tuple[Challenge, ...], Any] | None] = ContextVar(
    "mpp_selection", default=None
)


@dataclass(frozen=True, slots=True, kw_only=True)
class AttemptOutcome:
    """What became of a credential a transport sent (mppx ``MethodResponse.AttemptOutcome``).

    ``status`` is ``accepted`` (a successful response), ``rejected`` (a failed response,
    an error, or a replacement challenge) or ``pending`` (an identical challenge again, or
    a redirect). ``response`` is the response, when there is one; ``challenges`` are the
    challenges it carried. ``replaced`` is set when the transport sends another credential
    next in place of the one this attempt sent.
    """

    status: Literal["accepted", "pending", "rejected"]
    response: Any = None
    challenges: Sequence[Challenge] = ()
    replaced: bool = False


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
        can_handle_request: Optional predicate that also receives the request that received
            the challenge (an ``httpx.Request`` over HTTP, else ``None``), for a method
            whose choice depends on the server that asked. A challenge is selected only when
            both predicates that are set accept it.
        transaction_hash: Optional derivation of the on-chain hash a credential settles with,
            reported on :class:`~mpp.errors.PaymentOutcomeUnknownError`.
        spending_fee: Optional quote of what paying a challenge anew costs on top of its
            ``amount``, in atomic units of its currency (such as a Zone withdrawal fee), given
            the challenge and the request that received it. The client's spending options
            count it with the amount, and the method must then pay no more than it (mppx
            ``fee`` spending hook). It is called while an offer is selected, so an offer whose
            fee takes it over ``max_payment`` is skipped for the next one. A credential that
            only resumes a payment already made quotes 0.
        rejection_reason: Optional explanation of why this method does not pay a challenge,
            such as a currency outside the client's pins, or ``None`` when it would.
            :class:`~mpp.errors.NoMethodFoundError` lists these reasons in its message.
    """

    method: MethodDefinition[Any, Any]
    create_credential: Callable[[CredentialParams], Awaitable[str]]
    can_handle_challenge: Callable[[Challenge], bool] | None = None
    can_handle_request: Callable[[Challenge, Any], bool] | None = None
    transaction_hash: Callable[[Credential], str | None] | None = None
    spending_fee: Callable[[Challenge, Any], Awaitable[int]] | None = None
    rejection_reason: Callable[[Challenge], str | None] | None = None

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

OnChallenge = Callable[[Challenge], Awaitable[bool | None] | bool | None]
"""Decides whether to pay the selected challenge, before its credential is created (mppx
``onChallenge``). It may be async.

Return ``False`` to decline: nothing is paid and no other offer is tried. Return ``True`` or
``None`` to pay. What it raises propagates, and nothing is paid either. Unlike mppx's, it only
decides: it can't supply the credential, so any other value raises ``TypeError``.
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
        ``request`` is the request that received them, when known.
        """
        return self._candidates(challenges, legacy=False, request=request)

    def _candidates(
        self, challenges: Sequence[Challenge], *, legacy: bool, request: Any = None
    ) -> list[ChallengeCandidate]:
        if request is None:
            request = _selection_request(self, challenges)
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
        self, challenges: Sequence[Challenge], *, request: Any = None
    ) -> LegacyUnicodeEscapedChallengeError | None:
        """The error for a 402 none of whose challenges is payable, when a legacy one is.

        A server before quoted-pair parsing escapes characters above U+00FF in bound
        parameters as \\uXXXX, which now parse differently from what the challenge ID
        binds. Such a challenge is skipped like an unusable offer; when a configured method
        could otherwise have paid one, this returns the error that names the cause rather
        than a missing method. ``None`` when no such challenge was offered.
        """
        if not self._candidates(challenges, legacy=True, request=request):
            return None
        return LegacyUnicodeEscapedChallengeError(challenges, self.methods)

    async def order_challenges(
        self,
        challenges: Sequence[Challenge],
        order: OrderChallenges | None = None,
        *,
        request: Any = None,
    ) -> list[ChallengeCandidate]:
        """Return the payable candidates in preference order, applying an ``order`` hook.

        ``request`` is the request that received the challenges, when known.
        """
        if _binds_request(self.challenge_candidates, 1):
            candidates = self.challenge_candidates(challenges, request=request)
        elif request is None:
            candidates = self.challenge_candidates(challenges)
        else:
            # An override with the older signature still selects for the request when it
            # defers to this class.
            selecting = _SELECTION.set((self, tuple(challenges), request))
            try:
                candidates = self.challenge_candidates(challenges)
            finally:
                _SELECTION.reset(selecting)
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
        if request is None:
            # An override with the older signature drops the request; the transport's
            # selection context still names it for this challenge.
            request = _selection_request(self, (challenge,))
        if not _handles(method, challenge, request):
            raise ValueError(f"Method {method.key!r} does not accept this challenge")
        if check_expiry and challenge.expires is not None:
            assert_unexpired(challenge.expires, challenge.id, datetime.now(UTC))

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
                credential = _x402.client.x402_credential(challenge, serialized)
            else:
                # A custom method may already have paid before returning legacy padding.
                credential = parse_received_authorization(serialized)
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


def _selection_request(runtime: PaymentRuntime, challenges: Sequence[Challenge]) -> Any:
    """The request a transport is selecting these challenges for, when it is running.

    Only a selection on the same runtime among challenges that 402 offered gets it, so a
    request-less selection nested in an order hook (another runtime, or other challenges)
    is not taken for the outer exchange.
    """
    selection = _SELECTION.get()
    if selection is None or selection[0] is not runtime or not challenges:
        return None
    offered = {id(challenge) for challenge in selection[1]}
    if not all(id(challenge) in offered for challenge in challenges):
        return None
    return selection[2]


def _binds_request(function: Any, positional: int) -> bool:
    """Whether ``function`` takes ``request=`` beside ``positional`` positional arguments.

    Older ``order_challenges`` and ``challenge_candidates`` overrides keep working, including
    one that uses the name ``request`` for a positional parameter.
    """
    try:
        inspect.signature(function).bind(*(None,) * positional, request=None)
    except TypeError:
        return False
    except ValueError:
        return True
    return True


def _handles(method: ClientMethod, challenge: Challenge, request: Any) -> bool:
    """Whether a method's predicate selects a challenge received by ``request``."""
    if method.can_handle_challenge is not None and not method.can_handle_challenge(challenge):
        return False
    return method.can_handle_request is None or method.can_handle_request(challenge, request)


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
