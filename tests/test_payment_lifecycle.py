"""The payment lifecycle state machine and the one path that creates a Credential.

Ports mppx's ``PaymentLifecycle.test.ts`` and ``PaymentLifecycle.paths.test.ts`` (mppx #1644,
#1650): one case per row of the transition table, the events each state rejects, the requests that
paid twice before the rule that stops them, and a check that the HTTP transport and the MCP client
create their Credentials only through the lifecycle.
"""

from __future__ import annotations

import copy
import traceback
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from mpp import Challenge
from mpp import _payment_lifecycle as lifecycle
from mpp._payment_lifecycle import (
    Answer,
    ChallengeReceived,
    Create,
    Decline,
    Event,
    Failed,
    Select,
    Send,
    Sent,
    State,
    TransitionError,
)
from mpp.client import ANY_ORIGIN, PaymentTransport
from mpp.errors import InvalidChallengeError, PaymentExpiredError
from mpp.runtime import ClientMethod, CredentialParams
from tests.test_mcp_client import (
    _credential,  # pyright: ignore[reportPrivateUsage]
    _make_challenge_dict,  # pyright: ignore[reportPrivateUsage]
    _payment_required_error,  # pyright: ignore[reportPrivateUsage]
    fake_method,
)

INVALID_CHALLENGE = "https://paymentauth.org/problems/invalid-challenge"
PAYMENT_EXPIRED = "https://paymentauth.org/problems/payment-expired"
OUTCOME_UNKNOWN = "https://paymentauth.org/problems/payment-outcome-unknown"
NOW = datetime(2025, 1, 15, 12, 0, tzinfo=UTC)
PAST = "2025-01-15T11:55:00Z"

BASE = State(status="waiting", max_rounds=3)
# A Credential the client sent for Challenge "a".
SENT_A = Sent(attached=False, key="a")

# State fixtures, named by what they set up.
STATES: dict[str, State] = {
    "waiting": BASE,
    "waiting_attached": replace(BASE, sent=Sent(attached=True)),
    "waiting_sent": replace(BASE, rounds=1, sent=SENT_A),
    "waiting_last_round": replace(BASE, rounds=3, sent=SENT_A),
    "challenged": replace(BASE, status="challenged"),
    "challenged_resend_only": replace(
        BASE, status="challenged", resend_only=True, rounds=1, sent=SENT_A
    ),
    "selected": replace(BASE, status="selected", key="a"),
    "selected_sent": replace(BASE, status="selected", key="a", rounds=1, sent=SENT_A),
    "selected_resend_only": replace(
        BASE, status="selected", key="a", resend_only=True, rounds=1, sent=SENT_A
    ),
    "paying": replace(BASE, status="paying", key="a"),
    "done": replace(BASE, status="done", reason="declined"),
}

# One event of each type.
EVENTS: dict[str, Event] = {
    "challenge": ChallengeReceived(),
    "answer": Answer(),
    "failed": Failed(),
    "select": Select(key="a", now=NOW),
    "create": Create(),
    "send": Send(key="a"),
    "decline": Decline(),
}


def rule(name: str, from_: str | State, event: Event, **to: Any) -> Any:
    state = STATES[from_] if isinstance(from_, str) else from_
    return pytest.param(state, event, to, id=name)


# One case per row of the table in ``_payment_lifecycle.py``.
RULES = [
    rule(
        "a 402 after the last round is final",
        "waiting_last_round",
        ChallengeReceived(),
        reason="exhausted",
        status="done",
    ),
    rule(
        "invalid-challenge answering a Credential is final: it may have settled",
        "waiting_sent",
        ChallengeReceived(problem=INVALID_CHALLENGE),
        reason="invalid-challenge",
        status="done",
    ),
    rule(
        "a 402 answering a push payment leaves its outcome unknown",
        "waiting_sent",
        ChallengeReceived(broadcast=True),
        reason="broadcast",
        status="done",
    ),
    rule(
        "payment-expired answering a Credential the client sent allows only resending it",
        "waiting_sent",
        ChallengeReceived(problem=PAYMENT_EXPIRED),
        resend_only=True,
        status="challenged",
    ),
    rule(
        "payment-outcome-unknown answering the caller's Credential is final: it may still settle",
        "waiting_attached",
        ChallengeReceived(problem=OUTCOME_UNKNOWN),
        reason="outcome-unknown",
        status="done",
        unknown=True,
    ),
    rule(
        "payment-outcome-unknown answering a Credential the client sent allows only resending it",
        "waiting_sent",
        ChallengeReceived(problem=OUTCOME_UNKNOWN),
        resend_only=True,
        status="challenged",
        unknown=True,
    ),
    rule(
        "payment-outcome-unknown after the last round is final and remembered",
        "waiting_last_round",
        ChallengeReceived(problem=OUTCOME_UNKNOWN),
        reason="exhausted",
        status="done",
        unknown=True,
    ),
    rule(
        "a first 402 starts a round, whatever problem it carries",
        "waiting",
        ChallengeReceived(broadcast=True, problem=INVALID_CHALLENGE),
        resend_only=False,
        rounds=0,
        status="challenged",
    ),
    rule(
        "a Receipt on a 402 leaves the outcome unknown",
        "waiting_sent",
        Answer(receipt=True),
        reason="receipt",
        status="done",
    ),
    rule(
        "an answer without a 402 ends the request",
        "waiting_sent",
        Answer(),
        reason="answered",
        status="done",
    ),
    rule(
        "a paid request that fails without a response leaves the outcome unknown",
        "waiting_sent",
        Failed(),
        reason="failed",
        status="done",
    ),
    rule(
        "a round that fails before sending ends the request",
        "selected",
        Failed(),
        reason="failed",
        status="done",
    ),
    rule(
        "a round that fails while creating its Credential ends the request",
        "paying",
        Failed(),
        reason="failed",
        status="done",
    ),
    rule(
        "after payment-expired, another Challenge ends the request",
        "challenged_resend_only",
        Select(key="b", now=NOW),
        reason="resend-only",
        status="done",
    ),
    rule(
        "selects a Challenge",
        "challenged",
        Select(expires="2025-01-15T12:05:00Z", id="a", key="a", now=NOW),
        key="a",
        status="selected",
    ),
    rule(
        "selects a Challenge without checking an expiry the event doesn't carry",
        "challenged",
        Select(key="a"),
        key="a",
        status="selected",
    ),
    rule("creates the client's own Credential", "selected", Create(), key="a", status="paying"),
    rule(
        "sends the Credential the client sent last again, keeping its Challenge",
        "selected_sent",
        Send(resent=True),
        rounds=2,
        sent=SENT_A,
        status="waiting",
    ),
    rule(
        "sends a new Credential, the client's own or one a hook supplied",
        "paying",
        Send(key="b"),
        rounds=1,
        sent=Sent(attached=False, key="b"),
        status="waiting",
    ),
    rule("declines to pay", "selected", Decline(), reason="declined", status="done"),
    rule(
        "declines to pay after the client created its own Credential",
        "paying",
        Decline(),
        reason="declined",
        status="done",
    ),
]

# Events a state allows only under a guard, sent where the guard fails.
GUARDED = [
    pytest.param(STATES["selected_resend_only"], Create(), id="create after payment-expired"),
    pytest.param(STATES["paying"], Create(), id="a second create for the same Challenge"),
    pytest.param(
        STATES["selected_resend_only"], Send(key="a"), id="a new Credential after payment-expired"
    ),
    pytest.param(
        STATES["selected"], Send(resent=True), id="resending before the client sent a Credential"
    ),
    pytest.param(
        replace(STATES["selected"], sent=Sent(attached=True)),
        Send(resent=True),
        id="resending a caller-attached Credential",
    ),
    pytest.param(
        replace(STATES["selected_sent"], key="b"),
        Send(resent=True),
        id="resending for another Challenge than the one it pays",
    ),
    pytest.param(
        replace(STATES["selected_sent"], key=None, sent=Sent(attached=False)),
        Send(resent=True),
        id="resending for a Challenge without a key",
    ),
    pytest.param(
        replace(STATES["selected_sent"], status="paying"),
        Send(resent=True),
        id="resending after creating a new Credential",
    ),
]

# Event types each status allows under some guard; every other pair is undefined.
ALLOWS: dict[str, tuple[str, ...]] = {
    "waiting": ("challenge", "answer", "failed"),
    "challenged": ("select",),
    "selected": ("create", "send", "decline", "failed"),
    "paying": ("send", "decline", "failed"),
    "done": (),
}

# One fixture per status.
BY_STATUS: dict[str, State] = {
    "waiting": STATES["waiting_sent"],
    "challenged": STATES["challenged"],
    "selected": STATES["selected"],
    "paying": STATES["paying"],
    "done": STATES["done"],
}


class TestTransition:
    @pytest.mark.parametrize(("from_", "event", "to"), RULES)
    def test_rule(self, from_: State, event: Event, to: dict[str, Any]) -> None:
        result = lifecycle.transition(from_, event)
        for field, expected in to.items():
            assert getattr(result, field) == expected, field

    def test_covers_every_allowed_status_and_event_pair(self) -> None:
        covered = {(param.values[0].status, param.values[1].type) for param in RULES}
        for status, types in ALLOWS.items():
            for type_ in types:
                assert (status, type_) in covered, f"{status} + {type_}"

    def test_does_not_change_the_state_it_is_given(self) -> None:
        for param in RULES:
            from_, event, _ = param.values
            snapshot = copy.deepcopy(from_)
            lifecycle.transition(from_, event)
            assert from_ == snapshot

    @pytest.mark.parametrize(("from_", "event"), GUARDED)
    def test_rejects_an_event_whose_guard_fails(self, from_: State, event: Event) -> None:
        with pytest.raises(TransitionError):
            lifecycle.transition(from_, event)

    @pytest.mark.parametrize(
        ("status", "type_"),
        [
            (status, type_)
            for status in BY_STATUS
            for type_ in EVENTS
            if type_ not in ALLOWS[status]
        ],
    )
    def test_rejects_an_event_the_state_does_not_define(self, status: str, type_: str) -> None:
        state, event = BY_STATUS[status], EVENTS[type_]
        with pytest.raises(
            TransitionError,
            match=f'Payment lifecycle: "{type_}" is not allowed in state "{status}".',
        ):
            lifecycle.transition(state, event)

    def test_done_is_terminal(self) -> None:
        for event in EVENTS.values():
            with pytest.raises(TransitionError):
                lifecycle.transition(STATES["done"], event)


class TestSelectChecksExpires:
    @staticmethod
    def select(expires: str) -> State:
        return lifecycle.transition(STATES["challenged"], Select(expires=expires, id="a", now=NOW))

    def test_an_expired_challenge_is_not_paid(self) -> None:
        with pytest.raises(PaymentExpiredError):
            self.select(PAST)

    def test_a_challenge_expiring_now_has_expired(self) -> None:
        with pytest.raises(PaymentExpiredError):
            self.select("2025-01-15T12:00:00Z")

    def test_a_challenge_whose_expires_cannot_be_read_is_not_paid(self) -> None:
        with pytest.raises(InvalidChallengeError, match="invalid expires"):
            self.select("soon")

    def test_an_expires_without_an_offset_is_not_read(self) -> None:
        with pytest.raises(InvalidChallengeError, match="invalid expires"):
            self.select("2025-01-15T12:30:00")

    def test_a_credential_sent_again_after_payment_expired_skips_the_check(self) -> None:
        state = lifecycle.transition(
            STATES["challenged_resend_only"], Select(expires=PAST, key="a", now=NOW)
        )
        assert (state.status, state.key) == ("selected", "a")


# Requests that paid twice, or could have, before the rule that stops them.
class TestDoublePayRegressions:
    @staticmethod
    def paid() -> lifecycle.Lifecycle:
        flow = lifecycle.create(max_rounds=3)
        flow.dispatch(ChallengeReceived())
        flow.dispatch(Select(key="a", now=NOW))
        flow.dispatch(Create())
        flow.dispatch(Send(key="a"))
        return flow

    def test_after_payment_expired_only_the_same_credential_goes_again(self) -> None:
        flow = self.paid()
        flow.dispatch(ChallengeReceived(problem=PAYMENT_EXPIRED))
        flow.dispatch(Select(key="a", now=NOW))
        with pytest.raises(TransitionError):
            flow.dispatch(Create())
        with pytest.raises(TransitionError):
            flow.dispatch(Send(key="a"))
        flow.dispatch(Send(resent=True))
        # A later answer without the problem doesn't say the Credential failed either.
        flow.dispatch(ChallengeReceived())
        state = flow.dispatch(Select(key="b", now=NOW))
        assert (state.reason, state.status) == ("resend-only", "done")

    def test_after_payment_outcome_unknown_only_the_same_credential_goes_again(self) -> None:
        flow = self.paid()
        flow.dispatch(ChallengeReceived(problem=OUTCOME_UNKNOWN))
        flow.dispatch(Select(key="a", now=NOW))
        with pytest.raises(TransitionError):
            flow.dispatch(Create())
        flow.dispatch(Send(resent=True))
        # A later payment-expired, or a fresh Challenge, doesn't settle it.
        flow.dispatch(ChallengeReceived(problem=PAYMENT_EXPIRED))
        state = flow.dispatch(Select(key="b", now=NOW))
        assert (state.reason, state.status, state.unknown) == ("resend-only", "done", True)

    def test_a_credential_sent_again_keeps_the_challenge_it_pays(self) -> None:
        flow = self.paid()
        flow.dispatch(ChallengeReceived(problem=PAYMENT_EXPIRED))
        flow.dispatch(Select(key="a", now=NOW))
        assert flow.dispatch(Send(resent=True)).sent == SENT_A
        flow.dispatch(ChallengeReceived())
        assert flow.dispatch(Select(key="a", now=NOW)).status == "selected"

    def test_invalid_challenge_answering_a_caller_attached_credential_is_final(self) -> None:
        flow = lifecycle.create(attached=True, max_rounds=3)
        state = flow.dispatch(ChallengeReceived(problem=INVALID_CHALLENGE))
        assert (state.reason, state.status) == ("invalid-challenge", "done")

    def test_payment_expired_answering_a_caller_attached_credential_lets_the_client_pay(
        self,
    ) -> None:
        flow = lifecycle.create(attached=True, max_rounds=3)
        flow.dispatch(ChallengeReceived(problem=PAYMENT_EXPIRED))
        flow.dispatch(Select(key="a", now=NOW))
        assert flow.dispatch(Create()).status == "paying"

    def test_a_push_payment_a_402_answers_is_not_paid_again_even_with_payment_expired(
        self,
    ) -> None:
        state = self.paid().dispatch(ChallengeReceived(broadcast=True, problem=PAYMENT_EXPIRED))
        assert (state.reason, state.status) == ("broadcast", "done")

    def test_stops_after_max_rounds_credentials(self) -> None:
        state = lifecycle.create(max_rounds=0).dispatch(ChallengeReceived())
        assert (state.reason, state.status) == ("exhausted", "done")

    def test_a_failed_dispatch_leaves_the_state_unchanged(self) -> None:
        flow = self.paid()
        before = flow.state
        with pytest.raises(TransitionError):
            flow.dispatch(Create())
        assert flow.state is before

    def test_rewind_returns_to_the_waiting_state_the_round_started_from(self) -> None:
        flow = self.paid()
        waiting = flow.state
        flow.dispatch(ChallengeReceived())
        flow.dispatch(Select(key="b", now=NOW))
        assert flow.rewind() is waiting
        assert flow.state is waiting


class TestCreateCredential:
    @staticmethod
    def selected() -> tuple[lifecycle.Lifecycle, State]:
        flow = lifecycle.create(max_rounds=3)
        flow.dispatch(ChallengeReceived())
        return flow, flow.dispatch(Select(key="a", now=NOW))

    @pytest.mark.asyncio
    async def test_runs_once_the_lifecycle_allows_it(self) -> None:
        flow, state = self.selected()

        async def run() -> str:
            return "credential"

        assert await lifecycle.create_credential(flow, state, run) == "credential"
        assert flow.state.status == "paying"

    @pytest.mark.asyncio
    async def test_creates_nothing_a_second_time_for_the_same_challenge(self) -> None:
        flow, state = self.selected()

        async def first() -> str:
            return "credential"

        await lifecycle.create_credential(flow, state, first)
        ran = False

        async def second() -> str:
            nonlocal ran
            ran = True
            return "second"

        with pytest.raises(TransitionError):
            await lifecycle.create_credential(flow, state, second)
        assert not ran

    @pytest.mark.asyncio
    async def test_creates_nothing_from_a_helper_kept_from_an_earlier_round(self) -> None:
        flow, state = self.selected()
        flow.dispatch(Send(key="a"))
        flow.dispatch(ChallengeReceived())
        following = flow.dispatch(Select(key="b", now=NOW))

        async def stale() -> str:
            return "stale"

        async def fresh() -> str:
            return "credential"

        with pytest.raises(TransitionError):
            await lifecycle.create_credential(flow, state, stale)
        assert await lifecycle.create_credential(flow, following, fresh) == "credential"

    @pytest.mark.asyncio
    async def test_creates_nothing_after_payment_expired(self) -> None:
        flow = lifecycle.create(max_rounds=3)
        flow.dispatch(ChallengeReceived())
        flow.dispatch(Select(key="a", now=NOW))
        flow.dispatch(Send(key="a"))
        flow.dispatch(ChallengeReceived(problem=PAYMENT_EXPIRED))
        state = flow.dispatch(Select(key="a", now=NOW))

        async def run() -> str:
            return "credential"

        with pytest.raises(TransitionError):
            await lifecycle.create_credential(flow, state, run)


# The one path that creates a payment: every client Credential goes through
# ``_payment_lifecycle.create_credential``, which runs only when the lifecycle's ``create``
# transition allows it.
LIFECYCLE_FILE = lifecycle.__file__


def recording_method(stacks: list[list[str]]) -> ClientMethod:
    """A method that records the files of the call stack each time it creates a Credential."""

    async def create(params: CredentialParams) -> str:
        stacks.append([frame.filename for frame in traceback.extract_stack()])
        return _credential().to_authorization()

    return fake_method(create_credential=create)


def through_lifecycle(stack: list[str]) -> bool:
    return LIFECYCLE_FILE in stack


class TestOnePaymentPath:
    @pytest.mark.asyncio
    async def test_the_http_transport_creates_its_credential_through_the_lifecycle(self) -> None:
        stacks: list[list[str]] = []
        challenge = Challenge(**_make_challenge_dict())

        def handler(request: httpx.Request) -> httpx.Response:
            if "authorization" in request.headers:
                return httpx.Response(200, text="paid")
            return httpx.Response(
                402,
                headers={"www-authenticate": challenge.to_www_authenticate(challenge.realm)},
            )

        transport = PaymentTransport(
            methods=[recording_method(stacks)],
            inner=httpx.MockTransport(handler),
            allowed_origins=ANY_ORIGIN,
        )
        async with httpx.AsyncClient(transport=transport) as client:
            response = await client.get("https://api.example.com/resource")

        assert response.text == "paid"
        assert len(stacks) == 1
        assert all(through_lifecycle(stack) for stack in stacks)

    @pytest.mark.asyncio
    async def test_the_mcp_client_creates_its_credential_through_the_lifecycle(self) -> None:
        pytest.importorskip("mcp")
        from mpp.extensions.mcp import McpClient

        stacks: list[list[str]] = []
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[_payment_required_error(), AsyncMock(meta=None, isError=False)]
        )

        await McpClient(session, methods=[recording_method(stacks)]).call_tool("tool", {})

        assert len(stacks) == 1
        assert all(through_lifecycle(stack) for stack in stacks)

    @pytest.mark.asyncio
    async def test_the_mcp_client_sends_the_same_credential_again_after_payment_expired(
        self,
    ) -> None:
        pytest.importorskip("mcp")
        from mpp.extensions.mcp import McpClient

        stacks: list[list[str]] = []
        expired = _payment_required_error()
        expired.error.data["problem"] = {"type": PAYMENT_EXPIRED}  # type: ignore[attr-defined]
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[
                _payment_required_error(),
                expired,
                AsyncMock(meta=None, isError=False),
            ]
        )

        await McpClient(session, methods=[recording_method(stacks)]).call_tool("tool", {})

        assert len(stacks) == 1
        assert session.call_tool.await_count == 3
        first, resent = (call.kwargs["meta"] for call in session.call_tool.await_args_list[1:])
        assert first == resent

    @pytest.mark.asyncio
    async def test_the_mcp_client_signs_a_fresh_credential_after_a_zero_amount_proof_expired(
        self,
    ) -> None:
        pytest.importorskip("mcp")
        from mpp.extensions.mcp import McpClient

        stacks: list[list[str]] = []
        proof = _make_challenge_dict()
        proof["request"] = {**proof["request"], "amount": "0"}
        charge = {**_make_challenge_dict(), "id": "ch_charge"}
        expired = _payment_required_error(charge)
        expired.error.data["problem"] = {"type": PAYMENT_EXPIRED}  # type: ignore[attr-defined]
        session = AsyncMock()
        session.call_tool = AsyncMock(
            side_effect=[
                _payment_required_error(proof),
                expired,
                AsyncMock(meta=None, isError=False),
            ]
        )
        client = McpClient(
            session, methods=[recording_method(stacks)], trusted_tempo_realms=["api.example.com"]
        )

        await client.call_tool("tool", {})

        # A proof settles nothing, so expiry doesn't restrict the call to resending it.
        assert len(stacks) == 2
        assert all(through_lifecycle(stack) for stack in stacks)
