"""Payment error types with RFC 9457 Problem Details support.

All payment errors can be converted to RFC 9457 Problem Details format
for structured error responses.
"""

from __future__ import annotations

import math
import re
from collections.abc import Sequence
from typing import Any, Literal, TypeVar

_BASE_URI = "https://paymentauth.org/problems"


class Hints:
    """Default hint messages for payment errors."""

    payment_required = (
        "Use a supported wallet to pay for this resource using one of the supported "
        "payment methods returned in the WWW-Authenticate header. "
        "See https://mpp.dev/tools/wallet.md"
    )
    malformed_credential = (
        "Use a supported wallet to construct valid credentials for one of the supported "
        "payment methods returned in the WWW-Authenticate header. "
        "See https://mpp.dev/tools/wallet.md"
    )
    method_unsupported = payment_required


def _to_slug(name: str) -> str:
    """CamelCaseError → kebab-case slug (e.g. InvalidPayloadError → invalid-payload)."""
    name = name.removesuffix("Error")
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", name).lower()


def _to_title(name: str) -> str:
    """CamelCaseError → human-readable title (e.g. InvalidPayloadError → Invalid Payload)."""
    name = name.removesuffix("Error")
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name)


_PROBLEM_PREFIX = f"{_BASE_URI}/"


def _code_from_type(type_uri: str) -> str:
    """Derive a problem's code from its type URI.

    ``.../problems/session/channel-not-found`` becomes ``session.channel_not_found``. A type
    outside the core problems uses its last path segment
    (``https://example.com/problems/quota-exceeded`` becomes ``quota_exceeded``).
    """
    if type_uri.startswith(_PROBLEM_PREFIX):
        slug = type_uri[len(_PROBLEM_PREFIX) :]
    else:
        slug = type_uri[type_uri.rfind("/") + 1 :]
    return slug.replace("/", ".").replace("-", "_")


class MppError(Exception):
    """Base class for errors that carry a stable, machine-readable ``code``.

    Match on ``code``, with :func:`find` or :func:`code`, never on the message: messages are
    for people and may change in any release. Codes are lowercase snake case, namespaced with
    ``.``: core payment problems take their RFC 9457 problem type (``verification_failed``,
    ``session.insufficient_balance``), and errors specific to a payment method start with the
    method's name (``tempo.…``, ``stripe.…``). Matches mppx's ``MppxError``.
    """

    @property
    def code(self) -> str:
        """Stable, machine-readable error code."""
        raise NotImplementedError


_MAX_CAUSE_DEPTH = 16


def _next_cause(error: BaseException) -> object:
    if error.__cause__ is not None:
        return error.__cause__
    cause = getattr(error, "cause", None)
    return cause if isinstance(cause, BaseException) else None


_E = TypeVar("_E", bound=BaseException)


def find(error: object, error_type: type[_E]) -> _E | None:
    """Return the first error in ``error``'s cause chain that is an instance of ``error_type``.

    The chain starts with ``error`` itself and follows ``__cause__`` (set by ``raise ... from``),
    or a ``cause`` attribute when ``__cause__`` is unset. Its depth is bounded, so a cycle stops.
    Matches mppx's ``Errors.find``.
    """
    current = error
    for _ in range(_MAX_CAUSE_DEPTH):
        if not isinstance(current, BaseException):
            return None
        if isinstance(current, error_type):
            return current
        current = _next_cause(current)
    return None


def code(error: object) -> str | None:
    """Return the ``code`` of the first :class:`MppError` in ``error``'s cause chain.

    Errors that are not MPP errors, such as connection or RPC errors, are skipped. Returns
    ``None`` when the chain holds none, or when that error has no string ``code`` (a bare
    :class:`MppError` or a subclass that defines none). Matches mppx's ``Errors.code``.
    """
    found = find(error, MppError)
    if found is None:
        return None
    try:
        value: object = found.code
    except NotImplementedError:
        return None
    return value if isinstance(value, str) else None


class PaymentError(MppError):
    """Base class for all payment-related errors.

    Servers answer with its RFC 9457 Problem Details (:meth:`to_problem_details`), which carry
    its ``code``.
    """

    status: int = 402
    title: str = "Payment Error"
    hint: str | None = None
    details: dict[str, Any] | None = None
    """Machine-readable details safe to expose in problem details output."""
    retry_challenge: Any | None = None
    """Fresh :class:`~mpp.Challenge` attached by the server verification flow
    when payment fails, so transports can return a retryable 402 response.
    Errors that must not invite another payment, such as 403 and 500
    errors, carry none."""

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if "type" not in cls.__dict__:
            cls.type = f"{_BASE_URI}/{_to_slug(cls.__name__)}"
        if "title" not in cls.__dict__:
            cls.title = _to_title(cls.__name__)

    type: str = f"{_BASE_URI}/payment-error"

    _retry_after: int | None = None
    _code: str | None = None

    @property
    def code(self) -> str:
        """Stable, machine-readable code, derived from the problem type unless a subclass
        narrows it: ``verification_failed``, ``session.insufficient_balance``. Sent as the
        Problem Details ``code`` extension member. Assigning it sets this instance's code.
        """
        return self._code if self._code is not None else self._default_code()

    @code.setter
    def code(self, value: str) -> None:
        self._code = value

    def _default_code(self) -> str:
        """The code this problem reports unless an instance sets its own: derived from ``type``."""
        return _code_from_type(self.type)

    def _problem_code(self) -> str:
        """The code its Problem Details carry: ``code``, unless a subclass keeps its parent's.

        A ``code`` that is not a string, such as a subclass's own ``code`` attribute from before
        codes existed, is never sent: the type-derived code is.
        """
        value: object = self.code
        return value if isinstance(value, str) else self._default_code()

    @property
    def retry_after(self) -> int | None:
        """Seconds after which the client may retry, sent as the HTTP ``Retry-After`` header
        on the response that carries this error, as mppx's ``retryAfter`` is. ``None`` sends
        no header. It is never a problem details member.

        Setting it rounds up to whole, non-negative seconds (RFC 9110); ``None``, NaN or
        infinity clear it.
        """
        return self._retry_after

    @retry_after.setter
    def retry_after(self, value: float | None) -> None:
        self._retry_after = (
            max(0, math.ceil(value)) if value is not None and math.isfinite(value) else None
        )

    def to_problem_details(self, challenge_id: str | None = None) -> dict[str, Any]:
        """Convert to RFC 9457 Problem Details format."""
        details: dict[str, Any] = {
            "type": self.type,
            "title": self.title,
            "status": self.status,
            "code": self._problem_code(),
            "detail": str(self),
        }
        if challenge_id is not None:
            details["challengeId"] = challenge_id
        if self.hint is not None:
            details["hint"] = self.hint
        if self.details is not None:
            details["details"] = self.details
        return details


class PaymentOutcomeUnknownError(PaymentError, RuntimeError):
    """A credential was sent, but the payment result could not be confirmed.

    ``transaction_hash`` is the on-chain hash the payment will have if it
    settles, when the method can derive it from the credential alone.
    """

    def __init__(
        self,
        challenge: Any,
        cause: BaseException,
        *,
        credential: Any = None,
        request: Any = None,
        transaction_hash: str | None = None,
    ) -> None:
        self.challenge = challenge
        self.cause = cause
        self.credential = credential
        self.request = request
        self.transaction_hash = transaction_hash
        super().__init__(
            "Payment outcome is unknown after sending a credential "
            f"for challenge {challenge.id}. Do not blindly retry."
        )


class ZoneSettlementPendingError(PaymentError, RuntimeError):
    """A client withdrew from a Zone to pay a challenge, but the withdrawal did not
    settle on Tempo before the client stopped waiting.

    The withdrawal cannot be undone and may still settle. Retry with
    ``challenge``: passing it to the same Tempo charge client method's
    ``create_credential`` resumes waiting without withdrawing again. A newly
    issued challenge for the same payment never starts a second withdrawal: from
    the origin that issued ``challenge_id`` it resumes this withdrawal and returns a
    credential for that challenge; otherwise it raises this error again.
    The settlement can also be found by ``sender_tag`` (or one of ``sender_tags``) on
    the Zone's portal. The error that ended the wait is its ``__cause__``.

    With ``redeemed_late``, the withdrawal settled after (or without) its challenge being
    redeemed in time, so it may have paid without a server accepting its credential:
    reconcile it by ``sender_tag``. Within the redemption window only a retry with
    ``challenge`` gets that credential again, and a new challenge for the same payment
    raises this error. Past the window, a withdrawal whose outcome is unknown is looked up
    once more before a new challenge pays, whatever its origin: one that bounced (or whose
    transaction reverted, or has no receipt past its ``valid_before``) is forgotten and the
    new challenge pays afresh, one that settled raises this error once, with ``redeemable``
    false (no retry gets a credential), and one whose outcome still can't be read keeps
    raising this error. One whose send outcome was never read (its caller was cancelled,
    or it failed after being sent) is first read from its transaction's receipt. Only the
    origin that issued ``challenge_id`` is told its sender tag: a settlement another origin's
    lookup found is kept until that origin returns. That settled report is final: HTTP and
    MCP clients raise it without retrying, since retrying would pay again.
    """

    def __init__(
        self,
        *,
        challenge_id: str,
        sender_tag: str | None = None,
        zone_id: int,
        challenge: Any = None,
        redeemed_late: bool = False,
        sender_tags: Sequence[str] | None = None,
        redeemable: bool = True,
    ) -> None:
        self.challenge = challenge
        """The pending Challenge (``mpp.Challenge``): retry with it to resume the wait."""
        self.redeemed_late = redeemed_late
        """Whether the withdrawal settled after its challenge expired: its credential was
        returned late, or (without ``redeemable``) the challenge could no longer be
        redeemed."""
        self.redeemable = redeemable
        """Whether a retry with ``challenge`` can still get a credential. False for a
        withdrawal that settled after its challenge could no longer be redeemed: reconcile
        it by sender tag, and don't retry or pay again."""
        self.challenge_id = challenge_id
        """ID of the challenge the withdrawal pays."""
        # A bare string is one tag, not a sequence of characters.
        if isinstance(sender_tags, str):
            sender_tags = (sender_tags,)
        tags = (
            tuple(sender_tags) if sender_tags is not None else (sender_tag,) if sender_tag else ()
        )
        self.sender_tags: tuple[str, ...] = tags
        """Sender tags the withdrawal may carry: its tag alone when known, else every
        candidate when a Zone RPC hid it, or none when not yet read."""
        self.sender_tag = tags[0] if len(tags) == 1 else None
        """Sender tag of the withdrawal, as the portal's ``WithdrawalProcessed`` event has it,
        or ``None`` when not yet read or more than one candidate remains (see
        ``sender_tags``)."""
        self.zone_id = zone_id
        """ID of the Zone the withdrawal left."""
        if len(tags) == 1:
            withdrawal = f"{tags[0]} "
        elif tags:
            withdrawal = f"with sender tag {' or '.join(tags)} "
        else:
            withdrawal = ""
        if redeemed_late and not redeemable:
            message = (
                f"Zone {zone_id} withdrawal {withdrawal}for challenge {challenge_id!r} "
                "settled after the challenge could no longer be redeemed, so no credential "
                "pays it. Reconcile the payment by its sender tag instead of retrying or "
                "paying again."
            )
        elif redeemed_late:
            message = (
                f"Zone {zone_id} withdrawal {withdrawal}for challenge {challenge_id!r} "
                "settled, and its credential was returned after the challenge expired. "
                "Retry with this error's challenge to get that credential again instead "
                "of paying again."
            )
        else:
            message = (
                f"Zone {zone_id} withdrawal {withdrawal}for challenge {challenge_id!r} has "
                "not settled on Tempo yet. Retry with this error's challenge to resume "
                "waiting instead of paying again."
            )
        super().__init__(message)

    def _default_code(self) -> str:
        return "tempo.zone_settlement_pending"


class ZoneWithdrawalBouncedError(PaymentError, RuntimeError):
    """A client withdrew from a Zone to pay a challenge, but the withdrawal bounced.

    The portal processed the withdrawal on Tempo, but its callback failed, so it
    returned the amount to the payer's Zone balance instead of paying the
    recipient. The withdrawal fees are spent. Nothing was paid, so no credential
    was sent; paying the challenge again withdraws again.
    """

    def __init__(
        self, *, challenge_id: str, sender_tag: str, zone_id: int, challenge: Any = None
    ) -> None:
        self.challenge = challenge
        """The Challenge (``mpp.Challenge``) the withdrawal tried to pay."""
        self.challenge_id = challenge_id
        """ID of the challenge the withdrawal tried to pay."""
        self.sender_tag = sender_tag
        """Sender tag of the withdrawal, as the portal's ``WithdrawalProcessed`` event has it."""
        self.zone_id = zone_id
        """ID of the Zone the withdrawal left."""
        super().__init__(
            f"Zone {zone_id} withdrawal {sender_tag} for challenge {challenge_id!r} bounced: "
            "the amount returned to the payer's Zone balance and nothing was paid. "
            "Paying again withdraws again."
        )


class NoMethodFoundError(PaymentError, ValueError):
    """No configured client method can pay any offered challenge.

    Raised by clients for a ``402`` they cannot pay. ``challenges`` are the
    offered challenges and ``methods`` the configured client methods. ``reasons``
    says why each offered challenge with a configured method and intent was rejected, such as
    a currency outside the client's pins, and the default message lists them.
    """

    def __init__(
        self,
        challenges: Sequence[Any] = (),
        methods: Sequence[Any] = (),
        *,
        message: str | None = None,
    ) -> None:
        self.challenges = tuple(challenges)
        self.methods = tuple(methods)
        self.reasons: tuple[str, ...] = _rejection_reasons(self.challenges, self.methods)
        if message is None:
            offered = ", ".join(_printable(f"{c.method}.{c.intent}") for c in self.challenges)
            available = ", ".join(f"{m.name}.{m.intent}" for m in self.methods)
            message = f"No method found for challenges: {offered}. Available: {available}"
            if self.reasons:
                message += ". Rejected: " + "; ".join(self.reasons)
        super().__init__(message)


_NON_PRINTABLE_RE = re.compile(r"[^\x20-\x7e]")


def _printable(value: object, max_length: int = 100) -> str:
    """Make a server-supplied value safe to show in an error message, as mppx does: replace
    control and non-ASCII characters with ``?`` and truncate it to ``max_length`` characters.

    Only the part that can be shown is scanned, so a long value costs no more than a short one.
    """
    text = _NON_PRINTABLE_RE.sub("?", str(value)[: max_length + 1])
    return f"{text[: max_length - 3]}..." if len(text) > max_length else text


def _rejection_reasons(challenges: Sequence[Any], methods: Sequence[Any]) -> tuple[str, ...]:
    """Why each challenge a configured method and intent could pay was not selected.

    Challenge values and reasons, which can quote server-supplied values, are limited to
    printable ASCII and truncated.
    """
    reasons: list[str] = []
    for challenge in challenges:
        key = _printable(f"{getattr(challenge, 'method', '?')}.{getattr(challenge, 'intent', '?')}")
        for method in methods:
            if (getattr(method, "name", None), getattr(method, "intent", None)) != (
                getattr(challenge, "method", None),
                getattr(challenge, "intent", None),
            ):
                continue
            explain = getattr(method, "rejection_reason", None)
            try:
                reason = explain(challenge) if callable(explain) else None
            except Exception:
                # Describing the failure must not replace it.
                reason = None
            reason = (
                _printable(str(reason).rstrip("."), 300)
                if reason
                else "the configured method declined it"
            )
            reasons.append(f"{key}: {reason}")
    return tuple(reasons)


class LegacyUnicodeEscapedChallengeError(NoMethodFoundError):
    """Every payable challenge escaped a bound parameter as \\uXXXX.

    Servers before quoted-pair parsing (RFC 9110) wrote characters above U+00FF that
    way. Such a value now reads as ``uXXXX``, which the challenge ID does not bind, so
    the server would reject the credential, possibly after a pushed payment moved funds.
    Clients refuse these challenges before creating a credential (mppx
    ``LegacyUnicodeEscapedChallengeError``).
    """

    def __init__(self, challenges: Sequence[Any] = (), methods: Sequence[Any] = ()) -> None:
        super().__init__(
            challenges,
            methods,
            message=(
                "Legacy unicode-escaped challenge: the server escaped a bound parameter "
                "as \\uXXXX; upgrade the server."
            ),
        )


class PaymentRequiredError(PaymentError):
    """No credential was provided but payment is required."""

    hint = Hints.payment_required

    def __init__(self, realm: str | None = None, description: str | None = None) -> None:
        parts = ["Payment is required"]
        if realm:
            parts.append(f'for "{realm}"')
        if description:
            parts.append(f"({description})")
        super().__init__(f"{' '.join(parts)}.")


class MalformedCredentialError(PaymentError):
    """Credential is malformed (invalid base64url, bad JSON structure)."""

    hint = Hints.malformed_credential

    def __init__(self, reason: str | None = None) -> None:
        # A reason that ends a sentence keeps one period, as mppx does.
        msg = (
            f"Credential is malformed: {reason.removesuffix('.')}."
            if reason
            else "Credential is malformed."
        )
        super().__init__(msg)


class InvalidChallengeError(PaymentError):
    """Challenge ID is unknown, expired, or already used."""

    def __init__(self, challenge_id: str | None = None, reason: str | None = None) -> None:
        id_part = f' "{challenge_id}"' if challenge_id else ""
        reason_part = f": {reason}" if reason else ""
        super().__init__(f"Challenge{id_part} is invalid{reason_part}.")


class VerificationFailedError(PaymentError):
    """Payment proof is invalid or verification failed."""

    def __init__(
        self,
        reason: str | None = None,
        *,
        details: dict[str, Any] | None = None,
        retry_after: float | None = None,
    ) -> None:
        """``retry_after`` is the seconds after which the client may retry when the failure is
        temporary (such as a settlement still in progress), sent as ``Retry-After``."""
        msg = (
            f"Payment verification failed: {reason}." if reason else "Payment verification failed."
        )
        super().__init__(msg)
        self.reason = reason
        """Why verification failed, as passed in, without the message's "Payment verification
        failed:" prefix. Server-side diagnostics; clients get it inside ``detail``."""
        self.details = details
        self.retry_after = retry_after


_STRIPE_CHARGE_REASONS: dict[str, str] = {
    "stripe.card_declined": "Stripe declined the payment method",
    "stripe.amount_too_small": "the amount is below the Stripe minimum for this payment method",
    "stripe.token_rejected": "Stripe rejected the shared payment token",
    "stripe.request_rejected": "Stripe rejected the payment request",
    "stripe.payment_failed": "the Stripe payment did not succeed",
    "stripe.outcome_unknown": "the Stripe payment outcome is unknown",
}
"""Fixed, payer-safe reason for each Stripe charge failure, shown in the problem's detail."""


class StripeChargeError(VerificationFailedError):
    """A Stripe charge's PaymentIntent was refused or did not succeed.

    ``code`` says why:

    - ``stripe.card_declined``: the card issuer or Stripe declined the payment method.
    - ``stripe.amount_too_small``: the amount is below Stripe's minimum for the payment method.
    - ``stripe.token_rejected``: Stripe refused the shared payment token.
    - ``stripe.request_rejected``: Stripe refused the request for another reason (invalid
      request, authentication, permissions, rate limit).
    - ``stripe.payment_failed``: the PaymentIntent ended without a charge
      (``requires_payment_method``, ``requires_confirmation``, ``canceled``).
    - ``stripe.outcome_unknown``: the request may have charged: no response, a status Stripe
      does not use to refuse a request, or a PaymentIntent in any other status, such as
      ``processing`` or ``requires_capture``.

    ``outcome`` says whether money may have moved: ``not_charged`` for every code except
    ``stripe.outcome_unknown``, which is ``unknown``. A ``not_charged`` error is answered as a
    402 ``verification-failed`` problem whose detail never includes Stripe's message or decline
    code. An ``unknown`` one is the cause of the :class:`PaymentOutcomeUnknownError` the
    server raises, so the client is not invited to pay again.

    ``stripe`` holds Stripe's own fields (``type``, ``code``, ``decline_code``, ``param``,
    ``status_code``, ``request_id``, ``payment_intent``, ``status``) for server-side logs and
    support. It is never serialized. The Stripe error, when there was one, is ``__cause__``.
    Matches mppx's ``Errors.StripeChargeError``.
    """

    type = VerificationFailedError.type
    title = VerificationFailedError.title

    outcome: Literal["not_charged", "unknown"]
    """Whether Stripe may have charged: ``not_charged`` is definitive, ``unknown`` needs
    reconciling."""
    stripe: dict[str, Any]
    """Stripe's own error and PaymentIntent fields. Server-side only; never serialized."""

    def __init__(self, code: str, *, stripe: dict[str, Any] | None = None) -> None:
        if code not in _STRIPE_CHARGE_REASONS:
            raise ValueError(f"Unknown Stripe charge error code: {code!r}")
        super().__init__(_STRIPE_CHARGE_REASONS[code])
        self._charge_code = code
        self.code = code
        self.outcome = "unknown" if code == "stripe.outcome_unknown" else "not_charged"
        self.stripe = dict(stripe) if stripe else {}

    def __reduce__(self) -> tuple[Any, ...]:
        # BaseException rebuilds from self.args alone, which holds the message, not the code.
        # The constructor's code rebuilds the message; __dict__ restores any later assignment.
        return (type(self), (self._charge_code,), self.__dict__)


class InternalPaymentError(PaymentError):
    """Payment processing failed because of an unexpected internal error.

    Used for infrastructure or configuration failures (for example an
    unreachable RPC node, or any failure after a transaction was broadcast)
    where the payment may already have landed. Servers must not answer this
    with a retryable 402 challenge, since that would invite the client to pay
    again.

    The message is always generic. Raise it ``from`` the original exception:
    the cause is kept on ``__cause__`` for server-side logging and hooks and
    never appears in problem details.
    """

    status = 500
    type = f"{_BASE_URI}/internal-payment-error"
    title = "Internal Payment Error"

    def __init__(self) -> None:
        super().__init__("An internal payment error occurred.")


class _BroadcastOutcomeUnknownError(InternalPaymentError):  # pyright: ignore[reportUnusedClass]
    """A server broadcast a payment transaction, the broadcast failed without saying whether
    the node accepted it, and no receipt appeared before settlement stopped polling: it may
    still be included (mppx ``BroadcastOutcomeUnknownError``).

    A server answers it as a :class:`PaymentOutcomeUnknownError` for the credential that
    carried the transaction, with no Challenge, so the client sends that credential again.
    """

    type = InternalPaymentError.type
    title = InternalPaymentError.title

    def __init__(self, transaction_hash: str) -> None:
        super().__init__()
        self.transaction_hash = transaction_hash
        """Hash of the broadcast transaction, as it will appear on chain if it is included."""


class PaymentExpiredError(PaymentError):
    """Payment has expired."""

    def __init__(self, expires: str | None = None) -> None:
        msg = f"Payment expired at {expires}." if expires else "Payment has expired."
        super().__init__(msg)


class InvalidPayloadError(PaymentError):
    """Credential payload does not match the expected schema."""

    def __init__(self, reason: str | None = None) -> None:
        msg = (
            f"Credential payload is invalid: {reason}."
            if reason
            else "Credential payload is invalid."
        )
        super().__init__(msg)


class BadRequestError(PaymentError):
    """Request is malformed or contains invalid parameters."""

    status = 400

    def __init__(self, reason: str | None = None) -> None:
        msg = f"Bad request: {reason}." if reason else "Bad request."
        super().__init__(msg)


class MultipleCredentialsError(BadRequestError):
    """A request carries more than one Payment credential.

    Servers answer with 400 and no challenge (draft-httpauth-payment), counting
    Payment credentials across ``Authorization`` and ``Payment-Authorization`` and
    within a comma-joined field, as mppx does.
    """

    type = BadRequestError.type
    title = BadRequestError.title

    def _default_code(self) -> str:
        # Narrows the ``bad_request`` problem it answers with.
        return "multiple_credentials"

    def __init__(self) -> None:
        super().__init__("request carries more than one Payment credential")


class PaymentInsufficientError(PaymentError):
    """Payment amount is insufficient (too low)."""

    def __init__(self, reason: str | None = None) -> None:
        msg = f"Payment insufficient: {reason}." if reason else "Payment amount is insufficient."
        super().__init__(msg)


class PaymentMethodUnsupportedError(PaymentError):
    """Payment method is not supported by the server."""

    status = 400
    type = f"{_BASE_URI}/method-unsupported"
    title = "Method Unsupported"
    hint = Hints.method_unsupported

    def __init__(self, method: str | None = None) -> None:
        msg = (
            f'Payment method "{method}" is not supported.'
            if method
            else "Payment method is not supported."
        )
        super().__init__(msg)


class PaymentActionRequiredError(PaymentError):
    """Payment requires additional action (e.g., 3DS authentication)."""

    def __init__(self, reason: str | None = None) -> None:
        msg = f"Payment requires action: {reason}." if reason else "Payment requires action."
        super().__init__(msg)


class VerificationError(VerificationFailedError):
    """Payment verification failed.

    Raised by payment intents when a credential is invalid. Unlike
    :class:`VerificationFailedError`, the message is used verbatim.
    """

    type = VerificationFailedError.type
    title = VerificationFailedError.title

    def __init__(
        self,
        message: str = "Payment verification failed.",
        *,
        details: dict[str, Any] | None = None,
        retry_after: float | None = None,
    ) -> None:
        """``retry_after`` is as for :class:`VerificationFailedError`."""
        PaymentError.__init__(self, message)
        self.reason = message
        self.details = details
        self.retry_after = retry_after


class PaymentSimulationError(VerificationError):
    """A sponsored transaction failed its pre-broadcast ``eth_call`` simulation.

    Raised by the Tempo fee payer preflight (mppx's ``preflightSponsorship``)
    when the node rejects a simulation, with the node's error as
    ``__cause__``. ``phase`` names the simulation that failed: ``"sender"``
    runs the sender's calls before sponsorship, ``"sponsored"`` the final
    envelope billed to ``fee_payer``. Callers can use these fields to tell a
    payer's insufficient balance from a sponsor's without matching node
    messages. Transport failures are not wrapped.

    It is a :class:`VerificationError` with the same message and problem type,
    so HTTP responses are unchanged.
    """

    type = VerificationFailedError.type
    title = VerificationFailedError.title

    def _default_code(self) -> str:
        return "tempo.simulation_failed"

    def _problem_code(self) -> str:
        # HTTP responses stay a ``verification_failed`` problem unless the instance sets a code.
        return self._code if isinstance(self._code, str) else _code_from_type(self.type)

    phase: Literal["sender", "sponsored"]
    """The simulation that failed."""
    sender: str | None
    """Sender of the simulated transaction."""
    fee_payer: str | None
    """Fee payer the sponsored simulation billed; set only in the ``sponsored`` phase."""
    payment_token: str | None
    """TIP-20 token of a single ``transfer`` or ``transferWithMemo`` call, when the
    transaction is one."""

    def __init__(
        self,
        message: str = "Payment verification failed.",
        *,
        phase: Literal["sender", "sponsored"],
        sender: str | None = None,
        fee_payer: str | None = None,
        payment_token: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, details=details)
        self.phase = phase
        self.sender = sender
        self.fee_payer = fee_payer
        self.payment_token = payment_token

    def __reduce__(self) -> tuple[Any, ...]:
        # BaseException rebuilds from self.args alone, which lacks the keyword-only phase.
        return (
            _rebuild_payment_simulation_error,
            (
                type(self),
                str(self),
                self.phase,
                self.sender,
                self.fee_payer,
                self.payment_token,
                self.details,
            ),
            self.__dict__,
        )


def _rebuild_payment_simulation_error(
    cls: type[PaymentSimulationError],
    message: str,
    phase: Literal["sender", "sponsored"],
    sender: str | None,
    fee_payer: str | None,
    payment_token: str | None,
    details: dict[str, Any] | None,
) -> PaymentSimulationError:
    """Rebuild a pickled or copied PaymentSimulationError."""
    return cls(
        message,
        phase=phase,
        sender=sender,
        fee_payer=fee_payer,
        payment_token=payment_token,
        details=details,
    )


class InsufficientBalanceError(PaymentError):
    """The payer's balance cannot cover the payment.

    Session servers raise it when a channel's available voucher balance cannot cover the
    requested amount. The Tempo charge client and session open and top-up raise it, with
    the failed simulation as ``__cause__``, when the gas estimate before signing reverts
    with the token's ``InsufficientBalance``, as mppx's ``Errors.InsufficientBalanceError``.
    """

    status = 402
    type = f"{_BASE_URI}/session/insufficient-balance"
    title = "Insufficient Balance"

    def __init__(self, reason: str | None = None) -> None:
        super().__init__(f"Insufficient balance: {reason}." if reason else "Insufficient balance.")


class OfferUnavailableError(MppError, ValueError):
    """A payment method can't offer a charge for this request.

    Raised, for example, for a Stripe stablecoin charge whose quoted amount is under 0.01,
    which Stripe can't record. A composed route drops only that offer and serves the
    others; a route with one method fails the request with this error. Matches mppx's
    ``OfferUnavailableError``.
    """

    @property
    def code(self) -> str:
        """``offer_unavailable``."""
        return "offer_unavailable"


class PaymentLimitExceededError(MppError):
    """The client's spending options refused a payment, so no credential was created, or an MCP
    tool call reached its limit of payments or resends.

    ``reason`` is ``amount`` (over ``max_payment``), ``asset`` (no limit names the payment's
    network and asset, or the challenge names no amount and currency) or ``intent`` (spending
    options accept only charges). An ``authorize`` hook raises its own error instead. Matches
    mppx's ``PaymentLimitExceededError``.

    ``reason`` is ``count`` when an MCP tool call reached its ``max_payments`` or ``max_resends``,
    which ``limit`` names. Its ``__cause__`` is then the server's answer, or a
    :class:`PaymentOutcomeUnknownError` when the server said it doesn't know the outcome of the
    payment sent, or that payment is already on chain. Reconcile ``credential`` before paying again.
    """

    reason: str
    """Why the payment was refused: ``amount``, ``asset``, ``intent`` or ``count``."""

    @property
    def code(self) -> str:
        """``payment_limit_exceeded``."""
        return "payment_limit_exceeded"

    limit: str
    """The option that refused it: ``max_payment``, ``authorize``, ``max_payments`` or
    ``max_resends``."""

    credential: Any
    """The Credential the tool call sent last, to reconcile its payment, when ``reason`` is
    ``count`` and it sent one."""

    def __init__(self, reason: str, *, limit: str = "max_payment", credential: Any = None) -> None:
        messages = {
            "amount": f"Payment exceeds {limit}, so no credential was created.",
            "intent": (
                f"Payment intent cannot be checked against {limit}: spending options accept "
                "only charges, so no credential was created."
            ),
            "count": (
                "Tool call reached max_resends, so the credential was not sent again."
                if limit == "max_resends"
                else "Tool call reached max_payments, so no new credential was created."
            ),
        }
        super().__init__(
            messages.get(
                reason,
                f"Payment asset cannot be checked against {limit}: no limit names it. "
                "No credential was created.",
            )
        )
        self.reason = reason
        self.limit = limit
        self.credential = credential

    def __reduce__(self) -> tuple[Any, ...]:
        # Rebuild with ``limit`` too, so the message keeps naming the option that refused.
        return (_payment_limit_exceeded, (type(self), self.reason, self.limit), self.__dict__)


class PaymentDeclinedError(MppError):
    """The client's ``on_challenge`` hook declined a payment, so no credential was created for it.

    :class:`~mpp.extensions.mcp.client.McpClient` raises it from the server's payment required
    error. The HTTP transport returns the unpaid ``402`` instead, as mppx does.
    """

    challenge: Any
    """The declined Challenge (``mpp.Challenge``)."""

    @property
    def code(self) -> str:
        """``payment_declined``."""
        return "payment_declined"

    def __init__(self, challenge: Any) -> None:
        super().__init__("Payment declined.")
        self.challenge = challenge


def _payment_limit_exceeded(
    cls: type[PaymentLimitExceededError], reason: str, limit: str
) -> PaymentLimitExceededError:
    return cls(reason, limit=limit)


class SpendingLimitExceededError(MppError):
    """The access key that signs a Tempo payment has less spending limit left than it needs.

    The client simulates a payment (estimates its gas as the signing key) before it signs.
    On chain the transaction would revert with the account keychain's
    ``SpendingLimitExceeded()`` error, and a fee payer would still pay for it, so the client
    did not sign it. Raise the key's limit, wait for its period to reset, or pay with another
    key. The simulation error is ``__cause__``. Matches mppx's
    ``Errors.SpendingLimitExceededError``.
    """

    account: str
    """Account that pays."""

    @property
    def code(self) -> str:
        """``tempo.spending_limit_exceeded``."""
        return "tempo.spending_limit_exceeded"

    access_key: str | None
    """Access key that signs the payment, when the account pays through an access key."""

    def __init__(self, account: str, access_key: str | None = None) -> None:
        key = f"key {access_key} of " if access_key else ""
        super().__init__(
            f"Access key spending limit exceeded: {key}account {account} cannot pay this "
            "amount, so the payment was not signed."
        )
        self.account = account
        self.access_key = access_key

    def __reduce__(self) -> tuple[Any, ...]:
        return (type(self), (self.account, self.access_key), self.__dict__)


class CredentialReplayedError(VerificationError):
    """The payment behind a credential is already used or bound elsewhere.

    Raised when a payment that already settled cannot pay for this request:
    the credential was consumed by an earlier request, is being settled by a
    concurrent one, or its transfer is bound to a different challenge.

    Like mppx, servers answer with a 402 ``invalid-challenge`` problem and a fresh
    challenge (draft-httpauth-payment, replay protection). Clients never pay a
    new challenge after a pushed payment, so it cannot be paid twice.
    """

    status = 402
    type = InvalidChallengeError.type
    title = InvalidChallengeError.title

    def _default_code(self) -> str:
        # Narrows the ``invalid_challenge`` problem it answers with.
        return "credential_replayed"

    def __init__(
        self,
        reason: str = "Credential has already been used",
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        VerificationFailedError.__init__(self, reason, details=details)
