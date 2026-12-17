"""Best-effort Stripe recording for completed on-chain payments."""

from __future__ import annotations

import asyncio
import contextvars
import inspect
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, TypeAlias

from mpp import Credential, Receipt
from mpp._typing import is_dict
from mpp.methods.stripe import _defaults
from mpp.methods.stripe.analytics import build_analytics
from mpp.methods.stripe.connect import ConnectSettlement
from mpp.methods.stripe.intents import _create_payment_intent

logger = logging.getLogger(__name__)

_NETWORK_DECIMALS = {"tempo": 6, "base": 6, "solana": 6}


@dataclass(frozen=True, slots=True)
class RecordErrorPayment:
    """A settled crypto payment that could not be recorded as a Stripe PaymentIntent.

    It carries what recording it again needs, such as from a queue (mppx ``RecordErrorPayment``).
    ``metadata``, ``idempotency_key`` and ``payment_intent_options`` describe the last
    PaymentIntent request that was attempted, so a retry sends the same request under the same
    Stripe idempotency key.

    Attributes:
        amount: Amount in the token's raw units (6 decimals), as a decimal string.
        network: Network the payment settled on, such as ``"tempo"`` or ``"base"``.
        reference: Transaction hash of the settled payment.
        metadata: PaymentIntent metadata of the last attempted recording.
        connect: Stripe Connect settings, when the payment belongs to a connected account.
        idempotency_key: Stripe idempotency key of the last attempted recording. It tells apart
            Zone withdrawals settled in one transaction (``<reference>:<sender tag>``) and ends
            in ``_fallback`` when the recording was retried without the optional fields.
        payment_intent_options: PaymentIntent fields other than metadata, such as ``customer``,
            sent with the last attempted recording; empty for the fallback recording.
    """

    amount: str
    network: str
    reference: str
    metadata: dict[str, str]
    connect: ConnectSettlement | None = None
    idempotency_key: str | None = None
    payment_intent_options: dict[str, Any] = field(default_factory=dict[str, Any])


OnRecordError: TypeAlias = Callable[[Exception, RecordErrorPayment], Awaitable[None] | None]
"""Called with the error and the payment when a settled crypto payment could not be recorded."""

_HOOK_WAIT = 2.0
"""Longest wait, in seconds, for ``on_record_error`` before the paid response carries on."""

# Strong references to running ``on_record_error`` tasks, which the event loop holds only weakly.
_hook_tasks: set[asyncio.Task[None]] = set()


def recorded_cents(network: str, request: dict[str, Any]) -> int:
    """USD cents of the PaymentIntent that records ``request``'s on-chain amount."""
    return int(request["amount"]) // 10 ** (_NETWORK_DECIMALS[network] - 2)


async def record_crypto_payment(
    *,
    client: Any,
    network: str,
    metadata: dict[str, str] | None,
    credential: Credential | None,
    request: dict[str, Any],
    receipt: Receipt,
    payment_intent_options: dict[str, Any] | None = None,
    resolved_metadata: dict[str, str] | None = None,
    connect: ConnectSettlement | None = None,
    on_record_error: OnRecordError | None = None,
) -> None:
    """Record a settled crypto transfer; failure cannot undo settlement.

    Errors are logged and passed to ``on_record_error``, but never raised. A recording
    interrupted before it finished, such as by a request deadline, reaches the hook as a
    ``RuntimeError`` before the interruption carries on. The hook runs in a background task, a
    synchronous one in a worker thread, and the paid response waits for it at most 2 seconds, so
    it never ends that response by raising or stalling.
    """
    reference = receipt.reference
    idempotency_key = _idempotency_key(reference, credential)
    options = payment_intent_options or {}
    attempt_key = idempotency_key
    attempt_metadata: dict[str, str] = {}
    attempt_options: dict[str, Any] = {}

    def failed() -> RecordErrorPayment:
        return RecordErrorPayment(
            amount=str(request.get("amount", "")),
            network=network,
            reference=reference,
            metadata=dict(attempt_metadata),
            connect=connect,
            idempotency_key=attempt_key,
            payment_intent_options=attempt_options,
        )

    try:
        cents = recorded_cents(network, request)
        if cents < 1:
            logger.warning(
                "[stripe] skipping PaymentIntent recording: %s raw units on %s floors to %d cents"
                " (below Stripe minimum)",
                request.get("amount"),
                network,
                cents,
            )
            return
        analytics = build_analytics(credential) if credential else {"machine_payment": "true"}
        required = {
            "amount": cents,
            "currency": "usd",
            "confirm": True,
            "metadata": analytics,
            "payment_method_data": {"type": "crypto"},
            "payment_method_types": ["crypto"],
            "payment_method_options": {
                "crypto": {
                    "mode": "transaction_verification",
                    "transaction_verification_options": {
                        "network": network,
                        "transaction_hash": reference,
                    },
                },
            },
        }
        resolved_metadata = resolved_metadata or {
            **analytics,
            **(metadata or {}),
            "machine_payment": "true",
            **options.get("metadata", {}),
        }
        attempt_metadata = resolved_metadata
        attempt_options = {key: value for key, value in options.items() if key != "metadata"}
        params = {**required, **options, "metadata": resolved_metadata}
        try:
            await _create(client, params, idempotency_key, connect)
        except Exception as error:
            if not (metadata or options) or not _optional_rejection(error):
                raise
            logger.warning(
                "[stripe] optional PaymentIntent fields rejected for %r; retrying without them",
                reference,
            )
            attempt_key = f"{idempotency_key}_fallback"
            attempt_metadata = analytics
            attempt_options = {}
            await _create(client, required, attempt_key, connect)
    except Exception as error:
        logger.warning(
            "[stripe] failed to record crypto payment network=%r transaction_hash=%r: %s",
            network,
            reference,
            error,
        )
        if on_record_error is not None:
            await _notify(on_record_error, error, failed())
    except BaseException:
        # Interrupted while Stripe was recording, such as by a request deadline: the payment
        # settled and may or may not be recorded, so the hook still hears of it, from a
        # background task, before the interruption carries on.
        logger.warning(
            "[stripe] recording of crypto payment network=%r transaction_hash=%r was interrupted",
            network,
            reference,
        )
        if on_record_error is not None:
            interrupted = RuntimeError("Stripe PaymentIntent recording was interrupted")
            try:
                _dispatch(on_record_error, interrupted, failed())
            except Exception as dispatch_error:  # noqa: BLE001 - the interruption carries on
                logger.error(
                    "[stripe] could not start on_record_error: %s", type(dispatch_error).__name__
                )
        raise


async def _notify(
    on_record_error: OnRecordError, error: Exception, payment: RecordErrorPayment
) -> None:
    """Run ``on_record_error`` in a background task and wait for it, for at most 2 seconds.

    The wait lets a quick hook finish before a server that runs each request on its own event
    loop ends it; the bound keeps a slow hook from holding the paid response, and the task keeps
    what the hook raises away from it. Only without an asyncio or trio loop to hand it to does
    the hook run inline, and an error it raises is still only logged.
    """
    wait = _dispatch(on_record_error, error, payment)
    if wait is None:
        await _run_hook(on_record_error, error, payment, cancelled=None, offload=None)
        return
    await wait()


def _dispatch(
    on_record_error: OnRecordError, error: Exception, payment: RecordErrorPayment
) -> Callable[[], Awaitable[None]] | None:
    """Start ``on_record_error`` in an asyncio task, or a trio system task under trio.

    Returns a function that waits, for at most 2 seconds, for the hook to finish, or ``None``
    when neither loop is running, so nothing was started.
    """
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return _spawn_trio_task(on_record_error, error, payment)
    task = loop.create_task(
        _run_hook(
            on_record_error,
            error,
            payment,
            cancelled=(asyncio.CancelledError,),
            offload=asyncio.to_thread,
        )
    )
    _hook_tasks.add(task)
    task.add_done_callback(_hook_done)

    async def wait() -> None:
        # asyncio.wait never cancels the task, which keeps running after the bound.
        await asyncio.wait({task}, timeout=_HOOK_WAIT)

    return wait


def _spawn_trio_task(
    on_record_error: OnRecordError, error: Exception, payment: RecordErrorPayment
) -> Callable[[], Awaitable[None]] | None:
    """Start ``on_record_error`` as a trio system task; ``None`` when trio is not running."""
    try:
        import trio  # pyright: ignore[reportMissingImports]
    except ImportError:
        return None
    lowlevel: Any = trio.lowlevel  # pyright: ignore[reportUnknownMemberType]
    try:
        lowlevel.current_trio_token()
    except RuntimeError:
        return None
    trio_any: Any = trio
    finished = trio_any.Event()

    async def run() -> None:
        try:
            await _run_hook(
                on_record_error,
                error,
                payment,
                cancelled=(trio_any.Cancelled,),
                offload=trio_any.to_thread.run_sync,
            )
        finally:
            finished.set()

    # A system task outlives the request; trio cancels it only when the run ends. It keeps the
    # request's context variables, as an asyncio task does.
    lowlevel.spawn_system_task(run, context=contextvars.copy_context())

    async def wait() -> None:
        with trio_any.move_on_after(_HOOK_WAIT):
            await finished.wait()

    return wait


async def _run_hook(
    on_record_error: OnRecordError,
    error: Exception,
    payment: RecordErrorPayment,
    *,
    cancelled: tuple[type[BaseException], ...] | None,
    offload: Callable[..., Awaitable[Any]] | None,
) -> None:
    """Run ``on_record_error``, logging what it raises instead of raising it.

    In a background task, a synchronous hook runs in a worker thread (``offload``), so it never
    blocks the event loop, and anything other than the loop's own cancellation (``cancelled``)
    is logged, since escaping the task could stop the loop or end a trio run. Inline
    (``cancelled=None``), only an ``Exception`` is.
    """
    try:
        if offload is not None and not _is_async(on_record_error):
            result = await offload(on_record_error, error, payment)
        else:
            result = on_record_error(error, payment)
        if inspect.isawaitable(result):
            await result
    except Exception as hook_error:  # noqa: BLE001 - the recording never raises
        # Only the error's type: the hook may forward an upstream error carrying credentials.
        logger.error("[stripe] on_record_error raised: %s", type(hook_error).__name__)
    except BaseException as hook_error:
        if cancelled is None or isinstance(hook_error, cancelled):
            raise
        logger.error("[stripe] on_record_error raised: %s", type(hook_error).__name__)


def _is_async(fn: object) -> bool:
    """Whether calling ``fn`` returns a coroutine, as for an ``async def`` function or method."""
    return inspect.iscoroutinefunction(fn) or inspect.iscoroutinefunction(type(fn).__call__)


def _hook_done(task: asyncio.Task[None]) -> None:
    _hook_tasks.discard(task)
    if task.cancelled():
        logger.error("[stripe] on_record_error was cancelled")


def _idempotency_key(reference: str, credential: Credential | None) -> str:
    """Key a recording by the payment, not just its transaction.

    One Tempo transaction settles a batch of Zone withdrawals, so a Zone payment's
    reference is shared; its sender tag names the one withdrawal.
    """
    payload = credential.payload if credential is not None else None
    if is_dict(payload) and payload.get("type") == "zone":
        sender_tag = payload.get("senderTag")
        if isinstance(sender_tag, str):
            return f"{reference}:{sender_tag.lower()}"
    return reference


async def _create(
    client: Any, params: dict[str, Any], idempotency_key: str, connect: ConnectSettlement | None
) -> None:
    options: dict[str, Any] = {
        "headers": {"X-Request-Source": _defaults.STRIPE_REQUEST_SOURCE},
        "idempotency_key": idempotency_key,
        "stripe_version": _defaults.MACHINE_PAYMENTS_API_VERSION,
        "max_network_retries": 0,
    }
    if connect and connect.stripe_account is not None:
        options["stripe_account"] = connect.stripe_account
    await _create_payment_intent(
        client, {**params, **(connect.params() if connect else {})}, options
    )


def _optional_rejection(error: Exception) -> bool:
    import stripe

    if not isinstance(error, stripe.InvalidRequestError):
        return False
    # stripe leaves InvalidRequestError.param unannotated.
    param: object = error.param  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
    return isinstance(param, str) and any(
        param == name or param.startswith((name + "[", name + "."))
        for name in ("customer", "receipt_email", "metadata", "hooks")
    )
