"""The payment lifecycle of one client request (mppx ``PaymentLifecycle``).

One lifecycle covers one request: an HTTP request through
:class:`~mpp.client.PaymentTransport` or an MCP tool call. It keeps the money rules: the client
pays at most once per round, pays nothing more once a payment's outcome is unknown, after
payment-expired only sends the same Credential again, and sends at most ``max_rounds``
Credentials. After payment-outcome-unknown, which offers no Challenge, it also only sends the
same Credential again, and remembers the unknown outcome so a flow that stops without a settled
payment reports the Credential it sent.

:func:`transition` is pure (time arrives in events) and returns the next state or raises.
:func:`create_credential` is the one place in this SDK that starts creating a Credential, once
the ``create`` transition allows it.

  From              Event      Guard                                       To
  ----------------  ---------  ------------------------------------------  -----------------------
  waiting           challenge  rounds >= max_rounds                        done (exhausted)
  waiting           challenge  a Credential was sent; invalid-challenge    done (invalid-challenge)
  waiting           challenge  a Credential was sent; broadcast            done (broadcast)
  waiting           challenge  the caller's one; outcome unknown           done (outcome-unknown)
  waiting           challenge  the client sent it; payment-expired         challenged, resend-only
  waiting           challenge  the client sent it; outcome unknown         challenged, resend-only
  waiting           challenge  otherwise                                   challenged
  waiting           answer     receipt                                     done (receipt)
  waiting           answer     otherwise                                   done (answered)
  waiting           failed                                                 done (failed)
  challenged        select     resend-only; not the Challenge sent last    done (resend-only)
  challenged        select     not resend-only; expires passed or invalid  raises
  challenged        select     otherwise                                   selected
  selected          create     not resend-only                             paying
  selected          send       resent; the client sent it, for this key    waiting, rounds + 1
  selected, paying  send       not resent; not resend-only                 waiting, rounds + 1
  selected, paying  decline                                                done (declined)
  selected, paying  failed                                                 done (failed)

payment-outcome-unknown answering a Credential sets ``unknown`` for the rest of the request, on
the last round too. Every other event raises :class:`TransitionError`. ``done`` is terminal.

Unlike mppx, ``select`` checks a Challenge's ``expires`` only when the event carries it: this
SDK's runtime makes that check (with :func:`assert_unexpired`) when it creates the Credential, so
the transport and the MCP client leave it there. Keys are any values that compare equal for one
Challenge paid by one method.

:meth:`Lifecycle.rewind` is the one move outside the table: a round that fails before anything is
signed or sent (a fee the spending options refuse) answers the same 402 again.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import datetime
from typing import TYPE_CHECKING, Any, ClassVar, Literal, NoReturn, TypeVar, assert_never

from mpp.errors import InvalidChallengeError, PaymentExpiredError, PaymentOutcomeUnknownError

if TYPE_CHECKING:
    from mpp import Challenge
    from mpp.runtime import OnChallenge

INVALID_CHALLENGE = InvalidChallengeError.type
PAYMENT_EXPIRED = PaymentExpiredError.type
PAYMENT_OUTCOME_UNKNOWN = PaymentOutcomeUnknownError.type

Status = Literal["waiting", "challenged", "selected", "paying", "done"]
"""Where a request is in its payment."""

Reason = Literal[
    "answered",
    "declined",
    "exhausted",
    "invalid-challenge",
    "outcome-unknown",
    "resend-only",
    "broadcast",
    "receipt",
    "failed",
]
"""Why a lifecycle is done, by the row of the table that ended it."""


@dataclass(frozen=True, slots=True)
class Sent:
    """The Credential sent last."""

    attached: bool
    """``True`` for the caller's Credential, ``False`` for one the client sent."""
    key: object | None = None
    """The key of the Challenge it pays, or ``None`` when no offer can be sent it again."""


@dataclass(frozen=True, slots=True)
class State:
    """A lifecycle state."""

    status: Status
    max_rounds: int
    """Most Credentials the client sends for the request."""
    rounds: int = 0
    """How many it sent (not the caller's)."""
    resend_only: bool = False
    """Set once payment-expired or payment-outcome-unknown, which don't say whether it settled,
    answers a Credential the client sent."""
    unknown: bool = False
    """Set once payment-outcome-unknown answers a Credential: its payment may still settle, so a
    flow that stops without a settled payment reports the Credential it sent."""
    sent: Sent | None = None
    key: object | None = None
    """The flow's key for the Challenge ``selected`` (or ``paying``)."""
    reason: Reason | None = None
    """Why the lifecycle is ``done``."""


@dataclass(frozen=True, slots=True)
class ChallengeReceived:
    """A 402 asks for payment, with its ``problem`` type; ``broadcast`` when it answers a push
    payment."""

    type: ClassVar[str] = "challenge"
    problem: str | None = None
    broadcast: bool = False


@dataclass(frozen=True, slots=True)
class Answer:
    """The server answered without a 402, or with one carrying a ``receipt`` for a charge."""

    type: ClassVar[str] = "answer"
    receipt: bool = False


@dataclass(frozen=True, slots=True)
class Failed:
    """The request carrying a Credential failed without a response, or the round failed before
    sending one, so a helper kept from it creates nothing."""

    type: ClassVar[str] = "failed"


@dataclass(frozen=True, slots=True)
class Select:
    """The flow selected a Challenge, by ``key``; its ``expires`` is checked at ``now`` when both
    are given."""

    type: ClassVar[str] = "select"
    key: object | None = None
    now: datetime | None = None
    expires: str | None = None
    id: str | None = None


@dataclass(frozen=True, slots=True)
class Create:
    """The client starts creating its own Credential for the selected Challenge."""

    type: ClassVar[str] = "create"


@dataclass(frozen=True, slots=True)
class Send:
    """A new Credential goes out for the Challenge ``key`` names, or, ``resent``, the last one
    again."""

    type: ClassVar[str] = "send"
    key: object | None = None
    resent: bool = False


@dataclass(frozen=True, slots=True)
class Decline:
    """A hook declined to pay the selected Challenge."""

    type: ClassVar[str] = "decline"


Event = ChallengeReceived | Answer | Failed | Select | Create | Send | Decline
"""An event a flow feeds the lifecycle."""


class TransitionError(RuntimeError):
    """Raised for an event the lifecycle doesn't define in the current state."""

    def __init__(self, state: State, event: Event) -> None:
        super().__init__(
            f'Payment lifecycle: "{event.type}" is not allowed in state "{state.status}".'
        )


def assert_unexpired(expires: str, challenge_id: str | None, now: datetime) -> None:
    """Raise unless ``expires``, an RFC 3339 timestamp with an offset, is after ``now``.

    Raises:
        InvalidChallengeError: If ``expires`` can't be read.
        PaymentExpiredError: If it is ``now`` or earlier.
    """
    try:
        deadline = datetime.fromisoformat(expires)
    except (TypeError, ValueError) as error:
        raise InvalidChallengeError(challenge_id, "invalid expires") from error
    if deadline.tzinfo is None:
        raise InvalidChallengeError(challenge_id, "invalid expires")
    if deadline <= now:
        raise PaymentExpiredError(expires)


async def allows_payment(on_challenge: OnChallenge, challenge: Challenge) -> bool:
    """Ask the ``on_challenge`` hook whether to pay the selected ``challenge``.

    Raises:
        TypeError: For any decision but ``True``, ``False`` or ``None``, so nothing is paid.
    """
    decision: object = on_challenge(challenge)
    if inspect.isawaitable(decision):
        decision = await decision
    if decision is None or decision is True:
        return True
    if decision is False:
        return False
    raise TypeError(f"on_challenge must return a bool or None, not {type(decision).__name__}")


def transition(state: State, event: Event) -> State:
    """Return the state ``event`` leads to from ``state``.

    Raises:
        TransitionError: For an event ``state`` doesn't allow.
        InvalidChallengeError: For a selected Challenge whose ``expires`` can't be read.
        PaymentExpiredError: For a selected Challenge that has expired.
    """
    status, rounds, sent, resend_only = state.status, state.rounds, state.sent, state.resend_only

    def to(status: Status, **changes: Any) -> State:
        return replace(state, **{"key": None, "reason": None, "status": status, **changes})

    def fail() -> NoReturn:
        raise TransitionError(state, event)

    match event:
        case ChallengeReceived():
            if status != "waiting":
                fail()
            unknown = sent is not None and event.problem == PAYMENT_OUTCOME_UNKNOWN
            remembered: dict[str, Any] = {"unknown": True} if unknown else {}
            if not rounds < state.max_rounds:
                return to("done", reason="exhausted", **remembered)
            if sent is not None and event.problem == INVALID_CHALLENGE:
                return to("done", reason="invalid-challenge")
            if sent is not None and event.broadcast:
                return to("done", reason="broadcast")
            # The client doesn't send the caller's Credential again, and its payment may still
            # settle.
            if sent is not None and sent.attached and unknown:
                return to("done", reason="outcome-unknown", unknown=True)
            if (
                sent is not None
                and not sent.attached
                and (unknown or event.problem == PAYMENT_EXPIRED)
            ):
                return to("challenged", resend_only=True, **remembered)
            return to("challenged")
        case Answer():
            if status != "waiting":
                fail()
            return to("done", reason="receipt" if event.receipt else "answered")
        case Failed():
            if status not in ("waiting", "selected", "paying"):
                fail()
            return to("done", reason="failed")
        case Select():
            if status != "challenged":
                fail()
            if resend_only:
                if event.key is not None and sent is not None and event.key == sent.key:
                    return to("selected", key=event.key)
                return to("done", reason="resend-only")
            # A Credential sent again (above) goes as it is: whether its Challenge has since
            # expired is the server's to answer, since it may already have settled.
            if event.expires and event.now is not None:
                assert_unexpired(event.expires, event.id, event.now)
            return to("selected", key=event.key)
        case Create():
            if status != "selected" or resend_only:
                fail()
            return to("paying", key=state.key)
        case Send():
            if status not in ("selected", "paying"):
                fail()
            if not event.resent:
                if resend_only:
                    fail()
                return to("waiting", rounds=rounds + 1, sent=Sent(attached=False, key=event.key))
            # Only the Credential the client sent goes again, as it is, and only for the
            # Challenge it pays.
            bound = (
                sent is not None
                and not sent.attached
                and state.key is not None
                and state.key == sent.key
            )
            if status != "selected" or not bound:
                fail()
            return to("waiting", rounds=rounds + 1)
        case Decline():
            if status not in ("selected", "paying"):
                fail()
            return to("done", reason="declined")
        case _:
            assert_never(event)


class Lifecycle:
    """A lifecycle instance: the current :attr:`state`, and :meth:`dispatch` to apply an event."""

    __slots__ = ("_state", "_waiting")

    def __init__(self, state: State) -> None:
        self._state = state
        self._waiting = state

    @property
    def state(self) -> State:
        """The current state."""
        return self._state

    def dispatch(self, event: Event) -> State:
        """Apply ``event`` and return the new state; the state is unchanged when it raises."""
        self._state = transition(self._state, event)
        if self._state.status == "waiting":
            self._waiting = self._state
        return self._state

    def rewind(self) -> State:
        """Return to the ``waiting`` state the current round started from, to answer the same
        402 again after a round that failed before anything was signed or sent, and return it.

        Not a transition of the table: it undoes the ``challenge`` event and what followed.
        """
        self._state = self._waiting
        return self._state


def create(*, max_rounds: int, attached: bool = False) -> Lifecycle:
    """Start the lifecycle of one request, with the caller's Credential when it ``attached`` one."""
    return Lifecycle(
        State(
            status="waiting",
            max_rounds=max_rounds,
            sent=Sent(attached=True) if attached else None,
        )
    )


_T = TypeVar("_T")


async def create_credential(
    lifecycle: Lifecycle, selected: State, run: Callable[[], Awaitable[_T]]
) -> _T:
    """Create the client's own Credential for the Challenge the ``selected`` state (as ``select``
    returned it) selected, by the ``create`` transition: none once the lifecycle has left that
    state, so a round kept from an earlier request step creates nothing.

    ``run`` is the one function in this SDK that starts creating a Credential, to wrap in
    spending checks; it may create again to resume a Zone withdrawal still settling for the same
    Challenge.

    Raises:
        TransitionError: If the lifecycle is no longer in ``selected``, or doesn't allow ``create``.
    """
    if lifecycle.state is not selected:
        raise TransitionError(lifecycle.state, Create())
    lifecycle.dispatch(Create())
    return await run()
