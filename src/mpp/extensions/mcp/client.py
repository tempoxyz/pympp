"""Payment-aware MCP client wrapper.

Wraps an MCP SDK ``ClientSession`` with automatic payment handling.
When a tool call returns a ``-32042`` payment required error, the wrapper
creates a Credential and retries the call—mirroring the TypeScript
``McpClient.wrap`` API.

Example:
    from mcp import ClientSession
    from mcp.client.sse import sse_client
    from mpp.extensions.mcp import McpClient
    from mpp.methods.tempo import TempoAccount
    from mpp.methods.tempo import client as tempo

    account = TempoAccount.from_key("0x...")
    method = tempo.charge(account=account)

    async with sse_client("http://localhost:8000/sse") as streams:
        async with ClientSession(streams[0], streams[1]) as session:
            await session.initialize()

            client = McpClient(session, methods=[method])
            result = await client.call_tool("premium_tool", {"query": "hello"})
            print(result.receipt)
"""

from __future__ import annotations

import functools
import logging
from collections.abc import Awaitable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from mpp import Challenge as CoreChallenge
from mpp import Credential as CoreCredential
from mpp import _payment_lifecycle as _lifecycle
from mpp._challenge_identity import payment_key
from mpp._parsing import is_payment_authorization_header
from mpp._pending_settlement import resume as resume_pending_settlement
from mpp._typing import is_dict, is_list
from mpp._x402 import is_x402_challenge
from mpp.client.transport import _is_zero_amount, _is_zero_tempo_charge
from mpp.errors import (
    InvalidChallengeError,
    NoMethodFoundError,
    PaymentDeclinedError,
    PaymentExpiredError,
    PaymentLimitExceededError,
    PaymentRequiredError,
    ZoneSettlementPendingError,
    ZoneWithdrawalBouncedError,
    _printable,  # pyright: ignore[reportPrivateUsage]
)
from mpp.errors import PaymentOutcomeUnknownError as PaymentOutcomeUnknownError
from mpp.extensions.mcp.constants import (
    CODE_PAYMENT_REQUIRED,
    CODE_PAYMENT_VERIFICATION_FAILED,
    HTTP_STATUS_PAYMENT_REQUIRED,
    META_CREDENTIAL,
    META_RECEIPT,
)
from mpp.extensions.mcp.types import MCPChallenge, MCPCredential, MCPReceipt
from mpp.runtime import (
    AttemptOutcome,
    ChallengeCandidate,
    ClientMethod,
    OnChallenge,
    OrderChallenges,
    PaymentAttempt,
    PaymentRuntime,
)

logger = logging.getLogger(__name__)

# Credential creations per paid call while a Zone withdrawal settles, as mppx's McpClient.
_MAX_PAYMENT_ATTEMPTS = 3

# Problems that don't say whether a payment settled, so only its credential may be sent again.
_RESEND_PROBLEMS = (PaymentExpiredError.type, PaymentOutcomeUnknownError.type)

# Errors a method raises to report funds it may already have moved (a broadcast payment, a
# Zone withdrawal on chain), with the Challenge to resume or reconcile it: raised as is.
_FUNDS_MOVED_ERRORS = (
    PaymentOutcomeUnknownError,
    ZoneSettlementPendingError,
    ZoneWithdrawalBouncedError,
)


def _error_code(error: Exception) -> int | None:
    code = getattr(error, "code", None)
    if code is not None:
        return code
    nested = getattr(error, "error", None)
    return getattr(nested, "code", None)


def _error_data(error: Exception) -> Any:
    data = getattr(error, "data", None)
    if data is not None:
        return data
    nested = getattr(error, "error", None)
    return getattr(nested, "data", None)


def _is_payment_required_error(error: Exception) -> bool:
    """Check whether an MCP error is a -32042 payment required error.

    Distinguishes payment errors from other uses of -32042 (such as
    URL elicitation) by checking for a ``challenges`` array in ``error.data``.
    """
    if _error_code(error) != CODE_PAYMENT_REQUIRED:
        return False
    data = _error_data(error)
    if not is_dict(data):
        return False
    challenges = data.get("challenges")
    return is_list(challenges) and any(isinstance(challenge, dict) for challenge in challenges)


def _parse_challenge(raw_challenge: Any) -> MCPChallenge | None:
    """Parse a server-provided challenge, skipping malformed entries."""
    if not is_dict(raw_challenge):
        logger.warning(
            "Ignoring malformed MCP challenge: expected dict, got %s",
            type(raw_challenge).__name__,
        )
        return None

    for field in ("id", "realm", "method", "intent"):
        value = raw_challenge.get(field)
        if not isinstance(value, str) or not value:
            logger.warning("Ignoring malformed MCP challenge: invalid %s", field)
            return None

    if not isinstance(raw_challenge.get("request"), dict):
        logger.warning("Ignoring malformed MCP challenge: invalid request")
        return None

    if _has_unsupported_credential_header(raw_challenge):
        logger.warning("Ignoring MCP challenge: unsupported credential header")
        return None

    try:
        return MCPChallenge.from_dict(raw_challenge)
    except (KeyError, TypeError, ValueError):
        logger.warning("Ignoring malformed MCP challenge payload", exc_info=True)
        return None


def _has_unsupported_credential_header(raw_challenge: object) -> bool:
    """Whether a raw challenge selects a credential header other than Payment-Authorization.

    Such a challenge is unrecognized and gets no credential (https://paymentauth.org).
    """
    if not is_dict(raw_challenge) or "header" not in raw_challenge:
        return False
    header = raw_challenge["header"]
    return not (isinstance(header, str) and is_payment_authorization_header(header))


def _only_unsupported_credential_headers(error: Exception) -> bool:
    """Whether every offered challenge was dropped for an unsupported credential header."""
    data = _error_data(error)
    raw_challenges = data.get("challenges") if is_dict(data) else None
    return (
        is_list(raw_challenges)
        and len(raw_challenges) > 0
        and all(_has_unsupported_credential_header(raw) for raw in raw_challenges)
    )


def _extract_challenges(error: Exception) -> list[MCPChallenge]:
    """Extract valid payment challenges from a payment required error."""
    data = _error_data(error)
    if not is_dict(data):
        return []

    raw_challenges = data.get("challenges")
    if not is_list(raw_challenges):
        return []

    challenges: list[MCPChallenge] = []
    for raw_challenge in raw_challenges:
        challenge = _parse_challenge(raw_challenge)
        if challenge is not None:
            challenges.append(challenge)
    return challenges


@dataclass(frozen=True, slots=True)
class McpToolResult:
    """Result of a payment-aware tool call.

    Wraps the raw MCP ``CallToolResult`` and surfaces the payment receipt.
    """

    result: Any
    receipt: MCPReceipt | None = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self.result, name)


def _checked_limit(name: str, value: int | None) -> int | None:
    """``value`` of the limit ``name``, which must be a non-negative integer when set."""
    if value is None:
        return None
    if type(value) is not int:
        raise TypeError(f"{name} must be a non-negative integer.")
    if value < 0:
        raise ValueError(f"{name} must be a non-negative integer.")
    return value


@dataclass(slots=True)
class _CallLimits:
    """One tool call's limits, and what it has counted against them."""

    max_payments: int | None
    max_resends: int | None
    payments: int = 0
    resends: int = 0

    @property
    def active(self) -> bool:
        return self.max_payments is not None or self.max_resends is not None

    def count(self, *, resend: bool) -> Literal["max_payments", "max_resends"] | None:
        """Count a new Credential, or one sent again, unless that goes over its limit, which is
        returned."""
        if resend:
            if self.max_resends is not None and self.resends >= self.max_resends:
                return "max_resends"
            self.resends += 1
            return None
        if self.max_payments is not None and self.payments >= self.max_payments:
            return "max_payments"
        self.payments += 1
        return None


@dataclass(frozen=True, slots=True, eq=False)
class _Sent:
    """A Credential the call sent, with what sending it again takes."""

    key: object
    challenge: MCPChallenge
    core_challenge: CoreChallenge
    method: ClientMethod
    credential: CoreCredential
    attempt: PaymentAttempt
    retry_kwargs: dict[str, Any]


class McpClient:
    """Payment-aware MCP client wrapper.

    Wraps an MCP SDK ``ClientSession`` and overrides ``call_tool`` with
    automatic payment handling. When a tool call returns ``-32042``, the
    wrapper matches the challenge to an installed payment method, creates
    a credential, and retries.

    Args:
        session: An initialized ``mcp.ClientSession``.
        methods: Client payment methods available for credential creation, in
            preference order (nested sequences are flattened).
        max_payments: Most new Credentials one tool call may create, zero-amount proofs included
            (mppx ``maxPayments``). ``0`` pays nothing. Without it, a call still sends at most
            three Credentials, resends included.
        max_resends: Most times one tool call may send a Credential again (mppx ``maxResends``).
            With either limit set, a Challenge asked for again with the same terms gets the
            Credential already sent. It is a new payment instead if the server says that
            Credential failed, or if its method no longer holds it (such as a Tempo session open
            the server acknowledged). Over a limit, the call raises
            :class:`~mpp.errors.PaymentLimitExceededError` before anything is created or sent.
        trusted_tempo_realms: Explicitly trusted realms for zero-amount Tempo
            charges and Tempo sessions; MCP has no authenticated HTTP host to compare.
        order_challenges: Filters and sorts the payable challenges before credential
            creation (mppx ``orderChallenges``); the first returned candidate is paid.
        on_challenge: Decides whether to pay the selected challenge, before its credential is
            created (mppx ``onChallenge``): a sync or async function given the
            :class:`~mpp.Challenge`. Return ``False`` to decline: nothing is paid, no other offer
            is tried and the call raises :class:`~mpp.errors.PaymentDeclinedError`. ``True`` or
            ``None`` pays. What it raises propagates, and nothing is paid. It runs each time a new
            credential would be created, so not when the last credential is sent again.
            Once the server refused a credential that may still settle, a decline or an error is
            the cause of the :class:`~mpp.errors.PaymentOutcomeUnknownError` the call raises.

    Example:
        client = McpClient(session, methods=[tempo.charge(account=account)])
        result = await client.call_tool("premium_tool", {"query": "hello"})
        print(result.receipt)
    """

    def __init__(
        self,
        session: Any,
        methods: Sequence[ClientMethod | Any],
        *,
        max_payments: int | None = None,
        max_resends: int | None = None,
        trusted_tempo_realms: Sequence[str] = (),
        order_challenges: OrderChallenges | None = None,
        on_challenge: OnChallenge | None = None,
    ) -> None:
        self._session = session
        self._max_payments = _checked_limit("max_payments", max_payments)
        self._max_resends = _checked_limit("max_resends", max_resends)
        self._runtime = PaymentRuntime(methods)
        self._trusted_tempo_realms = set(trusted_tempo_realms)
        self._order_challenges = order_challenges
        self._on_challenge = on_challenge

    def __getattr__(self, name: str) -> Any:
        return getattr(self._session, name)

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        meta: dict[str, Any] | None = None,
        max_payments: int | None = None,
        max_resends: int | None = None,
    ) -> McpToolResult:
        """Call an MCP tool with automatic payment handling.

        On a ``-32042`` error, matches the challenge to an installed method,
        creates a credential, and retries the call with the credential in
        ``params._meta``.

        Args:
            name: Tool name.
            arguments: Tool arguments.
            timeout: Per-call timeout override (passed as ``read_timeout_seconds``).
            meta: Additional ``_meta`` fields to include in the request.
            max_payments: Most new Credentials this call may create, instead of the client's.
            max_resends: Most times this call may send a Credential again, instead of the client's.

        Returns:
            An ``McpToolResult`` with the tool result and an optional receipt.

        Raises:
            McpError: If the error is not payment-related or no method matches.
            PaymentOutcomeUnknownError: If the paid retry fails after sending a credential.
            PaymentLimitExceededError: If the call reached ``max_payments`` or ``max_resends``.
            ZoneSettlementPendingError: If a Zone withdrawal paying a challenge has not
                settled yet: retry with its ``challenge`` to resume waiting.
            NoMethodFoundError: If no installed method matches the server's challenge.
            PaymentDeclinedError: If ``on_challenge`` declined to pay the selected challenge.
            ValueError: If the server's challenges are malformed.
        """
        from mcp.shared.exceptions import McpError

        max_payments = _checked_limit("max_payments", max_payments)
        max_resends = _checked_limit("max_resends", max_resends)
        limits = _CallLimits(
            max_payments=self._max_payments if max_payments is None else max_payments,
            max_resends=self._max_resends if max_resends is None else max_resends,
        )
        call_kwargs: dict[str, Any] = {}
        if timeout is not None:
            call_kwargs["read_timeout_seconds"] = timeout
        if meta is not None:
            call_kwargs["meta"] = meta

        try:
            result = await self._session.call_tool(name, arguments, **call_kwargs)
            receipt = self._extract_receipt(result)
            return McpToolResult(result=result, receipt=receipt)

        except McpError as e:
            if not _is_payment_required_error(e) or (meta and META_CREDENTIAL in meta):
                raise
            return await self._pay(name, arguments, e, meta=meta, timeout=timeout, limits=limits)

    async def _pay(
        self,
        name: str,
        arguments: dict[str, Any] | None,
        error: Exception,
        *,
        meta: dict[str, Any] | None,
        timeout: float | None,
        limits: _CallLimits,
    ) -> McpToolResult:
        """Pay the challenges of a ``-32042`` error and call the tool again with the credential.

        As mppx ``Fetch``: a ``-32042``, or a ``-32043`` with HTTP status 402, answering a
        credential starts a new round, selected with every check. A new Challenge (such as
        the real charge after a zero-amount proof) rejects the credential and pays it; the
        same Challenge (by id) resends the same credential unless its method reports the
        attempt settled. A call sends at most ``_MAX_PAYMENT_ATTEMPTS`` credentials.

        With ``limits`` set, an earlier Challenge asked for again resends its own Credential too,
        and one the server says failed is replaced, never sent again (mppx ``McpClient``).
        """
        from anyio import CancelScope, get_cancelled_exc_class

        challenge, method = await self._select_challenge(error)
        # Checked before a Credential is created.
        exceeded = limits.count(resend=False)
        if exceeded is not None:
            raise PaymentLimitExceededError("count", limit=exceeded) from error
        # The Credentials that may go again under the call's limits: sent, not refused, and not
        # released by a method that keeps state for them.
        resendable: list[_Sent] = []
        # Decides which Challenge may be paid and when a Credential may be created or sent again
        # (mppx's PaymentLifecycle): at most ``_MAX_PAYMENT_ATTEMPTS`` sends per call, and once
        # payment-expired or payment-outcome-unknown answers a sent Credential, only it may be
        # sent again, for the same Challenge (mppx McpClient).
        lifecycle = _lifecycle.create(max_rounds=_MAX_PAYMENT_ATTEMPTS)
        lifecycle.dispatch(_lifecycle.ChallengeReceived())
        selection = lifecycle.dispatch(
            _lifecycle.Select(key=payment_key(method, challenge.to_core()))
        )
        # The Credential last sent and the server's refusal of it, once a round has ended.
        refused: tuple[MCPChallenge, BaseException] | None = None
        # The same for the last one that may still settle, so not a zero-amount Tempo proof.
        unsettled: tuple[MCPChallenge, BaseException] | None = None
        while True:
            attempt = PaymentAttempt()
            # Set while the on_challenge hook decides: a decline or what it raises.
            deciding = False
            try:
                core_challenge = challenge.to_core()
                key = payment_key(method, core_challenge)
                if self._on_challenge is not None:
                    # Asked before the runtime emits challenge.received. An expired challenge
                    # can't be paid, so nothing is asked for one (mppx).
                    if core_challenge.expires is not None:
                        _lifecycle.assert_unexpired(
                            core_challenge.expires, core_challenge.id, datetime.now(UTC)
                        )
                    deciding = True
                    if not await _lifecycle.allows_payment(self._on_challenge, core_challenge):
                        lifecycle.dispatch(_lifecycle.Decline())
                        raise PaymentDeclinedError(core_challenge) from (
                            error if refused is None else refused[1]
                        )
                    deciding = False

                def create(
                    check_expiry: bool,
                    challenge: CoreChallenge = core_challenge,
                    method: ClientMethod = method,
                    attempt: PaymentAttempt = attempt,
                ) -> Awaitable[CoreCredential]:
                    return self._runtime.create_credential(
                        challenge, method, attempt=attempt, check_expiry=check_expiry
                    )

                # A Zone withdrawal still settling is resumed for this same Challenge
                # rather than paid again under a new one (mppx).
                core_credential = await _lifecycle.create_credential(
                    lifecycle,
                    selection,
                    functools.partial(resume_pending_settlement, create, _MAX_PAYMENT_ATTEMPTS),
                )
                mcp_credential = MCPCredential.from_core(core_credential, challenge)
                retry_meta = dict(meta) if meta else {}
                retry_meta.update(mcp_credential.to_meta())
            except BaseException as failure:
                # The round ends here, so nothing more is created for it.
                if lifecycle.state.status in ("selected", "paying"):
                    lifecycle.dispatch(_lifecycle.Failed())
                # A credential that never reaches the server is rejected, so the method
                # releases its state, even when an event handler fails or the call is
                # cancelled after signing (as over HTTP).
                with CancelScope(shield=True):
                    await _settle_attempt(attempt, AttemptOutcome(status="rejected"))
                if deciding and isinstance(failure, Exception):
                    # The hook's answer stands unless a Credential sent earlier may still settle.
                    # A payment the hook made itself is only the cause then.
                    if unsettled is None:
                        raise
                    raise PaymentOutcomeUnknownError(*unsettled) from failure
                if (
                    refused is None
                    or not isinstance(failure, Exception)
                    # The method's own report of funds it moved (a broadcast push payment's
                    # hash, a pending Zone withdrawal's Challenge): keep it, as over HTTP.
                    or isinstance(failure, _FUNDS_MOVED_ERRORS)
                ):
                    raise
                # A later round failed before sending (such as an expired replacement): the
                # Credential already sent is what the caller must reconcile.
                raise PaymentOutcomeUnknownError(*refused) from failure

            retry_kwargs: dict[str, Any] = {"meta": retry_meta}
            if timeout is not None:
                retry_kwargs["read_timeout_seconds"] = timeout

            lifecycle.dispatch(_lifecycle.Send(key=key))
            sent = _Sent(
                key, challenge, core_challenge, method, core_credential, attempt, retry_kwargs
            )
            resendable.append(sent)
            while True:
                # The method may keep state for this credential until it learns the outcome,
                # as over HTTP. The server verifies a credential before it runs the tool and
                # refuses it with a -32042 error, so a returned tool result counts as
                # accepted, even one reporting a tool error.
                try:
                    retry_result = await self._session.call_tool(name, arguments, **retry_kwargs)
                except (Exception, get_cancelled_exc_class()) as exc:
                    # A -32042 answer, or a -32043 one that starts a round, is a 402 over HTTP;
                    # anything else is the end of the call.
                    answered = isinstance(exc, Exception) and (
                        _starts_new_round(exc) or _is_outcome_unknown(exc)
                    )
                    problem = (
                        _answered_problem(exc) if answered and isinstance(exc, Exception) else None
                    )
                    # A zero-amount Tempo proof settles nothing, so a fresh one may be signed.
                    if problem in _RESEND_PROBLEMS and _is_zero_tempo_charge(core_challenge):
                        problem = None
                    state = (
                        lifecycle.dispatch(_lifecycle.ChallengeReceived(problem=problem))
                        if answered
                        else lifecycle.dispatch(_lifecycle.Failed())
                    )
                    # payment-outcome-unknown offers no Challenge, and the payment may still
                    # settle: the same Credential goes again as it is, without asking any hook,
                    # while the call has sends left. Its attempt stays unsettled, so the
                    # resend's outcome still reaches the method (mppx McpClient).
                    if state.status == "challenged" and problem == PaymentOutcomeUnknownError.type:
                        await _count_or_stop(limits, sent, exc, resend=True, reported=True)
                        selection = lifecycle.dispatch(_lifecycle.Select(key=key))
                        lifecycle.dispatch(_lifecycle.Send(resent=True))
                        continue
                    # A replacement challenge may still acknowledge what the credential opened.
                    replacements = _error_challenges(exc)
                    selected: tuple[MCPChallenge, ClientMethod] | None = None
                    next_key: object | None = None
                    if (
                        replacements
                        and isinstance(exc, Exception)
                        and _starts_new_round(exc)
                        # The lifecycle leaves a round to start only while sends are left and
                        # the answer isn't invalid-challenge, which can answer a replay of a
                        # credential that already paid: a new challenge could pay twice (mppx
                        # McpClient).
                        and state.status == "challenged"
                        # An x402 or evm/charge authorization stays spendable after a
                        # refusal: paying a new challenge could pay twice (as over HTTP). Under
                        # the call's limits, the same one may still go again, below.
                        and (limits.active or not _stays_spendable(core_challenge))
                    ):
                        try:
                            chosen = await self._select_challenge(exc)
                            # A hook may have edited the chosen request in place: one that no
                            # longer converts is no payable challenge.
                            next_key = payment_key(chosen[1], chosen[0].to_core())
                            selected = chosen
                        except (NoMethodFoundError, ValueError):
                            pass
                        except Exception as selection_error:
                            # A failing order hook ends the call like no payable challenge.
                            logger.warning(
                                "Selecting a new payment round failed (%s)",
                                type(selection_error).__name__,
                            )
                        except BaseException:
                            # Cancelled while selecting: release what the credential holds
                            # (such as a deferred open's scope lock), then propagate.
                            with CancelScope(shield=True):
                                await _settle_attempt(
                                    attempt,
                                    AttemptOutcome(status="rejected", challenges=replacements),
                                )
                            raise
                    # A push payment moved funds before the server answered, and a payment whose
                    # outcome went unknown may still settle: the Credential and its transaction
                    # hash are what the caller reconciles (mppx McpClient).
                    pushed = _is_pushed(core_credential)
                    reported = pushed or lifecycle.state.unknown
                    reported_credential = core_credential if reported else None
                    reported_hash = _pushed_hash(method, core_credential) if reported else None
                    if selected is None:
                        # No payable challenge: the server's final answer to this credential.
                        await _settle_attempt(
                            attempt, AttemptOutcome(status="rejected", challenges=replacements)
                        )
                        raise PaymentOutcomeUnknownError(
                            challenge,
                            exc,
                            credential=reported_credential,
                            transaction_hash=reported_hash,
                        ) from exc
                    # After payment-expired, only the Credential sent may go again, for the same
                    # Challenge: paying another could pay twice, for the rest of this call.
                    selection = lifecycle.dispatch(_lifecycle.Select(key=next_key))
                    if selection.status == "done":
                        await _settle_attempt(
                            attempt, AttemptOutcome(status="rejected", challenges=replacements)
                        )
                        raise PaymentOutcomeUnknownError(
                            challenge,
                            exc,
                            credential=reported_credential,
                            transaction_hash=reported_hash,
                        ) from exc
                    count = functools.partial(
                        _count_or_stop,
                        limits,
                        sent,
                        exc,
                        replacements=replacements,
                        reported=reported,
                    )
                    if selection.resend_only:
                        # After payment-expired, the same Credential goes again as it is. Its
                        # attempt stays unsettled, so the resend's outcome still reaches the
                        # method (mppx McpClient).
                        await count(resend=True)
                        lifecycle.dispatch(_lifecycle.Send(resent=True))
                        continue
                    same = next_key == key
                    again: _Sent | None = None
                    if limits.active:
                        if isinstance(exc, Exception) and _refuses_credential(exc):
                            resendable = [one for one in resendable if one is not sent]
                        again = next((one for one in resendable if one.key == next_key), None)
                        # A refused Credential is replaced, even for the same Challenge.
                        same = again is sent
                    # A method that keeps state for this Credential releases it below unless it goes
                    # again now, so it can't go again later: its Challenge is then a new payment.
                    stateful = attempt.settle is not None
                    settled = await _settle_reporting(
                        attempt,
                        AttemptOutcome(
                            status="pending" if same else "rejected",
                            challenges=replacements,
                            # Another Challenge is paid next in place of this one.
                            replaced=not same,
                        ),
                    )
                    if settled is None:
                        # The method failed to settle: its state is unknown, so neither
                        # resend nor pay again.
                        raise PaymentOutcomeUnknownError(challenge, exc) from exc
                    if same and not settled:
                        # The method still holds this credential (a session voucher or open):
                        # resend it rather than sign another (mppx ``canReusePrevious``).
                        await count(resend=True)
                        lifecycle.dispatch(_lifecycle.Send(resent=True))
                        continue
                    if pushed or _stays_spendable(core_challenge):
                        # A payment already on chain, or an authorization that could still be
                        # redeemed: paying again could pay twice.
                        raise PaymentOutcomeUnknownError(
                            challenge,
                            exc,
                            credential=reported_credential,
                            transaction_hash=reported_hash,
                        ) from exc
                    # Counted once the method reported a payment that may still settle, if any.
                    await count(resend=again is not None and not same)
                    if stateful:
                        resendable = [one for one in resendable if one is not sent]
                    if again is not None and not same:
                        # An earlier Challenge came back: its own Credential goes again.
                        sent = again
                        key, challenge, core_challenge = (
                            sent.key,
                            sent.challenge,
                            sent.core_challenge,
                        )
                        method, core_credential = sent.method, sent.credential
                        attempt, retry_kwargs = sent.attempt, sent.retry_kwargs
                        lifecycle.dispatch(_lifecycle.Send(key=key))
                        continue
                    refused = (challenge, exc)
                    if not _is_zero_tempo_charge(core_challenge):
                        unsettled = refused
                    challenge, method = selected
                    break

                lifecycle.dispatch(_lifecycle.Answer())
                receipt = self._extract_receipt(retry_result)
                if (
                    lifecycle.state.unknown
                    and receipt is None
                    and getattr(retry_result, "isError", False) is True
                ):
                    # A tool error without a Receipt settles nothing: after
                    # payment-outcome-unknown, the payment may still settle (mppx McpClient).
                    await _settle_attempt(attempt, AttemptOutcome(status="rejected"))
                    raise PaymentOutcomeUnknownError(
                        challenge,
                        RuntimeError("Paid tool call returned a tool error without a Receipt"),
                        credential=core_credential,
                        transaction_hash=_pushed_hash(method, core_credential),
                    )
                await _settle_attempt(attempt, AttemptOutcome(status="accepted"))
                return McpToolResult(result=retry_result, receipt=receipt)

    async def _select_challenge(self, error: Exception) -> tuple[MCPChallenge, ClientMethod]:
        """Return the challenge of a payment error to pay and the method that pays it.

        Raises:
            NoMethodFoundError: If no installed method matches a challenge.
            ValueError: If the server's challenges are malformed.
        """
        challenges = _extract_challenges(error)
        if not challenges and _only_unsupported_credential_headers(error):
            # Well-formed but unsupported challenges: nothing this client may pay.
            raise NoMethodFoundError(
                (),
                self._runtime.methods,
                message=(
                    "No supported payment challenge: every challenge selects an "
                    "unsupported credential header"
                ),
            ) from error
        if not challenges:
            raise ValueError("Server returned malformed payment challenges") from error

        # A challenge that can't be converted (such as a request that won't
        # canonicalize) is unpayable on its own; it doesn't block the others.
        usable: list[MCPChallenge] = []
        cores: list[CoreChallenge] = []
        for offered in challenges:
            try:
                cores.append(offered.to_core())
            except Exception:  # noqa: BLE001 - any conversion failure means unpayable
                continue
            usable.append(offered)
        candidates = await self._runtime.order_challenges(cores, self._order_challenges)
        return self._match_challenge(usable, candidates)

    def _match_challenge(
        self,
        challenges: Sequence[MCPChallenge],
        candidates: Sequence[ChallengeCandidate] | None = None,
    ) -> tuple[MCPChallenge, ClientMethod]:
        """Return the first payable challenge and the installed method that pays it.

        ``candidates`` come from :meth:`PaymentRuntime.order_challenges` over
        ``challenges``; by default challenges keep the server's order (mppx ``McpClient``).
        Untrusted zero-amount Tempo charges and Tempo sessions are skipped.
        """
        if candidates is None:
            candidates = self._runtime.challenge_candidates([c.to_core() for c in challenges])
        skipped_zero_tempo = False
        for candidate in candidates:
            challenge = challenges[candidate.index]
            if self._is_untrusted_tempo_realm(challenge):
                skipped_zero_tempo = True
                continue
            return challenge, candidate.method

        # Server-supplied values, made safe to print as NoMethodFoundError does.
        available = ", ".join(_printable(f"{c.method}.{c.intent}") for c in challenges)
        installed = ", ".join(f"{m.name}.{m.intent}" for m in self._runtime.methods)
        message = (
            f"No compatible payment method. Server offers: {available}. Client has: {installed}"
        )
        if skipped_zero_tempo:
            message += (
                ". Zero-amount Tempo charges and Tempo sessions require a pinned "
                "trusted_tempo_realms entry."
            )
        raise NoMethodFoundError(challenges, self._runtime.methods, message=message)

    def _is_untrusted_tempo_realm(self, challenge: MCPChallenge) -> bool:
        """Whether ``challenge`` signs for a realm MCP cannot authenticate: a zero-amount
        ``tempo/charge`` proof or a ``tempo/session`` payment not pinned in
        ``trusted_tempo_realms`` (mppx ``ProofRealm.assertWithoutOrigin``)."""
        if challenge.method == "tempo" and challenge.intent == "session":
            return challenge.realm not in self._trusted_tempo_realms
        if challenge.method != "tempo" or challenge.intent != "charge":
            return False
        try:
            zero = _is_zero_amount(challenge.request["amount"])
        except (KeyError, TypeError):
            return False
        return zero and challenge.realm not in self._trusted_tempo_realms

    @staticmethod
    def _extract_receipt(result: Any) -> MCPReceipt | None:
        """Extract a payment receipt from a tool result's _meta."""
        meta = getattr(result, "meta", None)
        if not meta or not is_dict(meta):
            return None
        receipt_data = meta.get(META_RECEIPT)
        if receipt_data is None:
            return None
        try:
            return MCPReceipt.from_dict(receipt_data)
        except (KeyError, TypeError):
            logger.warning("Failed to parse receipt from _meta")
            return None


async def _count_or_stop(
    limits: _CallLimits,
    sent: _Sent,
    answer: BaseException,
    *,
    resend: bool,
    reported: bool,
    replacements: Sequence[CoreChallenge] = (),
) -> None:
    """Count a new Credential, or ``resend`` of one, after ``answer`` to the ``sent`` one.

    Over a limit, it releases what the method keeps for ``sent`` and raises
    :class:`PaymentLimitExceededError` with that Credential, caused by the answer, or by the
    error to reconcile it when ``reported``: its payment is on chain or its outcome is unknown.
    """
    exceeded = limits.count(resend=resend)
    if exceeded is None:
        return
    await _settle_attempt(sent.attempt, AttemptOutcome(status="rejected", challenges=replacements))
    raise PaymentLimitExceededError("count", limit=exceeded, credential=sent.credential) from (
        _unknown_outcome(sent, answer) if reported else answer
    )


def _unknown_outcome(sent: _Sent, cause: BaseException) -> PaymentOutcomeUnknownError:
    """The error for a Credential whose payment may still settle after ``cause`` answered it."""
    return PaymentOutcomeUnknownError(
        sent.challenge,
        cause,
        credential=sent.credential,
        transaction_hash=_pushed_hash(sent.method, sent.credential),
    )


def _refuses_credential(error: Exception) -> bool:
    """Whether a payment-required answer says that the Credential sent failed, such as
    verification-failed, rather than only asking for payment (mppx ``refusesCredential``)."""
    data = _error_data(error)
    problem, failure = (data.get("problem"), data.get("failure")) if is_dict(data) else (None, None)
    problem_type = problem.get("type") if is_dict(problem) else None
    if isinstance(problem_type, str):
        return problem_type != PaymentRequiredError.type
    reason = failure.get("reason") if is_dict(failure) else None
    if isinstance(reason, str):
        return reason != PaymentRequiredError.type.rsplit("/", 1)[-1]
    return _error_code(error) == CODE_PAYMENT_VERIFICATION_FAILED


def _stays_spendable(challenge: CoreChallenge) -> bool:
    """Whether a credential for ``challenge`` stays spendable after a refusal: an x402 or
    ``evm/charge`` authorization could be redeemed as well as a new payment."""
    return is_x402_challenge(challenge) or (
        challenge.method == "evm" and challenge.intent == "charge"
    )


def _is_invalid_challenge(error: Exception) -> bool:
    """Whether a refusal carries an ``invalid-challenge`` problem: as ``problem.type`` (mppx)
    or as pympp's ``failure.reason``."""
    data = _error_data(error)
    if not is_dict(data):
        return False
    problem, failure = data.get("problem"), data.get("failure")
    return (is_dict(problem) and problem.get("type") == InvalidChallengeError.type) or (
        is_dict(failure) and failure.get("reason") == InvalidChallengeError.type.rsplit("/", 1)[-1]
    )


def _is_payment_expired(error: Exception) -> bool:
    """Whether a refusal carries a ``payment-expired`` problem, as ``problem.type`` or as the
    ``failure.reason`` slug."""
    return _has_problem(error, PaymentExpiredError.type)


def _is_outcome_unknown(error: Exception) -> bool:
    """Whether a ``-32042`` or ``-32043`` refusal carries a ``payment-outcome-unknown``
    problem, which answers a Credential whose payment may still settle with no Challenge, as
    ``problem.type`` (mppx) or as the ``failure.reason`` slug (pympp)."""
    return _error_code(error) in (
        CODE_PAYMENT_REQUIRED,
        CODE_PAYMENT_VERIFICATION_FAILED,
    ) and _has_problem(error, PaymentOutcomeUnknownError.type)


def _has_problem(error: Exception, problem_type: str) -> bool:
    """Whether a refusal carries ``problem_type``, as ``problem.type`` or as the
    ``failure.reason`` slug."""
    data = _error_data(error)
    problem, failure = (data.get("problem"), data.get("failure")) if is_dict(data) else (None, None)
    return (is_dict(problem) and problem.get("type") == problem_type) or (
        is_dict(failure) and failure.get("reason") == problem_type.rsplit("/", 1)[-1]
    )


def _answered_problem(error: Exception) -> str | None:
    """The problem type a payment-required answer carries that the payment lifecycle reads:
    payment-outcome-unknown, payment-expired or invalid-challenge, else ``None``."""
    if _is_outcome_unknown(error):
        return PaymentOutcomeUnknownError.type
    if _is_payment_expired(error):
        return PaymentExpiredError.type
    if _is_invalid_challenge(error):
        return InvalidChallengeError.type
    return None


def _is_pushed(credential: CoreCredential) -> bool:
    """Whether the credential reports a payment the client already broadcast."""
    payload = credential.payload
    return is_dict(payload) and payload.get("type") in ("hash", "zone")


def _pushed_hash(method: ClientMethod, credential: CoreCredential) -> str | None:
    """The hash of the payment the client broadcast for a pushed credential."""
    try:
        derive = method.transaction_hash
        derived = None if derive is None else derive(credential)
    except Exception:  # noqa: BLE001 - reconciliation data never masks the outcome
        derived = None
    if derived is not None:
        return derived
    hash_ = credential.payload.get("hash") if is_dict(credential.payload) else None
    return hash_ if isinstance(hash_, str) else None


def _core_challenges(challenges: Sequence[MCPChallenge]) -> tuple[CoreChallenge, ...]:
    """The challenges among ``challenges`` that convert to core challenges."""
    cores: list[CoreChallenge] = []
    for offered in challenges:
        try:
            cores.append(offered.to_core())
        except Exception:  # noqa: BLE001 - an unconvertible challenge acknowledges nothing
            continue
    return tuple(cores)


def _error_challenges(error: BaseException) -> tuple[CoreChallenge, ...]:
    """The challenges of a ``-32042`` payment required or ``-32043`` verification
    failed error, else none: the server sends fresh challenges with either."""
    if not isinstance(error, Exception):
        return ()
    if not _is_payment_required_error(error) and _error_code(error) != (
        CODE_PAYMENT_VERIFICATION_FAILED
    ):
        return ()
    return _core_challenges(_extract_challenges(error))


def _starts_new_round(error: Exception) -> bool:
    """Whether a refusal may start a new payment round: a ``-32042``, or a ``-32043``
    whose ``httpStatus`` is 402 or absent. As over HTTP, only a 402 starts one, so a
    channel that is gone (410) is final."""
    code = _error_code(error)
    if code == CODE_PAYMENT_REQUIRED:
        return True
    if code != CODE_PAYMENT_VERIFICATION_FAILED:
        return False
    data = _error_data(error)
    status = (
        data.get("httpStatus", HTTP_STATUS_PAYMENT_REQUIRED)
        if is_dict(data)
        else HTTP_STATUS_PAYMENT_REQUIRED
    )
    return (
        isinstance(status, int)
        and not isinstance(status, bool)
        and status == HTTP_STATUS_PAYMENT_REQUIRED
    )


async def _settle_reporting(attempt: PaymentAttempt, outcome: AttemptOutcome) -> bool | None:
    """Report ``outcome`` to the method; whether it settled the attempt (mppx
    ``settleAttempt``), or ``None`` when its settle hook failed.

    A method without a settle hook keeps no state, so only a pending outcome leaves its
    credential unsettled. A failing hook is logged, never raised: the tool call's own
    outcome wins. Only the method's report that the payment it sent may still settle (such
    as a session open the server can still submit) is raised, as over HTTP.
    """
    settle = attempt.settle
    if settle is None:
        return outcome.status != "pending"
    attempt.settle = None
    try:
        settled = await settle(outcome)
    except PaymentOutcomeUnknownError:
        raise
    except Exception as error:  # noqa: BLE001 - the tool call's own outcome wins
        logger.warning(
            "Payment method failed to settle a paid tool call (%s)", type(error).__name__
        )
        return None
    if not settled:
        attempt.settle = settle
    return settled


async def _settle_attempt(attempt: PaymentAttempt, outcome: AttemptOutcome) -> None:
    """Report a paid retry's outcome to the method that created its credential.

    A tool call has no redirect or resend, so an accepted outcome the method doesn't settle
    is settled as rejected, which releases whatever it kept for the credential. A failing
    settle hook is logged, never raised: the server has already answered the call.
    """
    settle = attempt.settle
    if settle is None:
        return
    attempt.settle = None
    try:
        if await settle(outcome) or outcome.status == "rejected":
            return
        await settle(AttemptOutcome(status="rejected", challenges=outcome.challenges))
    except Exception as error:  # noqa: BLE001 - the tool call's own outcome wins
        logger.warning(
            "Payment method failed to settle a paid tool call (%s)", type(error).__name__
        )
