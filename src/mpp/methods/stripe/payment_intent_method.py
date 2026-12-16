"""Decorate a crypto rail with private, request-scoped Stripe input."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import replace
from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, Field, create_model

from mpp import Credential, Receipt
from mpp.errors import OfferUnavailableError
from mpp.methods import Method
from mpp.methods.stripe.analytics import merge_metadata
from mpp.methods.stripe.payment_intent_options import prepare_options, resolve_options
from mpp.server.method import RequestContext, ServerMethod, VerifyContext

RecordPayment = Callable[
    [Credential, dict[str, Any], Receipt, dict[str, Any], dict[str, str]], Awaitable[None]
]


def with_payment_intent_input(
    method: ServerMethod,
    record_payment: RecordPayment,
    configured_metadata: Mapping[str, str] | None = None,
) -> ServerMethod:
    """Accept ``payment_intent_options`` route input on ``method`` and record its payments.

    The options never enter the challenge. They are resolved immediately before
    the terminal payment operation (after ``validate`` when the method has one),
    so a resolver error prevents settlement, and passed to ``record_payment``
    with the receipt.

    Each request's resolved amount must be zero or at least 0.01, which Stripe can record:
    otherwise resolving it raises :class:`~mpp.errors.OfferUnavailableError`, so a
    route with this method alone refuses the charge instead of taking a payment it can't
    record (``can_offer`` doesn't run there), and a composed route drops only this offer.
    """
    definition = method.method
    request_model = create_model(
        f"{definition.request_model.__name__}WithPaymentIntentOptions",
        __base__=definition.request_model,
        payment_intent_options=(
            Annotated[Any, AfterValidator(prepare_options)],
            Field(default=None, exclude=True),
        ),
    )

    async def settle(context: VerifyContext, terminal: Any) -> Receipt:
        credential = _native(context.credential)
        request = context.challenge.request
        options = await resolve_options(
            context.request.get("payment_intent_options"), credential, request
        )
        metadata = merge_metadata(credential, configured_metadata, options)
        receipt = await terminal(context)
        await record_payment(credential, request, receipt, options, metadata)
        return receipt

    async def verify(context: VerifyContext) -> Receipt:
        return await settle(context, method.verify)

    async def broadcast(context: VerifyContext) -> Receipt:
        return await settle(context, method.broadcast)

    return replace(
        method,
        method=replace(definition, request_model=request_model),
        resolve_request=_without_options(method.resolve_request, definition),
        verify=verify if method.verify is not None else None,
        broadcast=broadcast if method.broadcast is not None else None,
        credential_options=(*method.credential_options, "payment_intent_options"),
    )


_RAW_UNITS_PER_CENT = 10_000
"""Raw units of a 6-decimal stablecoin in 0.01, the smallest stablecoin charge Stripe records."""


def _assert_recordable_amount(definition: Method[Any, Any], request: dict[str, Any]) -> None:
    """Refuse a stablecoin charge Stripe can't record.

    ``can_offer`` drops such offers from a composed route, but a route with one method
    doesn't run it, so without this check a sub-cent charge is offered, paid and never
    recorded. A zero-amount proof moves no funds and is allowed. Invalid input is left to
    the method's own validation.
    """
    try:
        amount = definition.normalize_request(request).get("amount")
    except Exception:
        return
    if not isinstance(amount, str) or not (amount.isascii() and amount.isdigit()):
        return
    if 0 < int(amount) < _RAW_UNITS_PER_CENT:
        raise OfferUnavailableError(
            f"Stripe can't record a stablecoin charge under 0.01 (got {amount} raw units). "
            "Charge at least 0.01."
        )


def _without_options(
    resolve: Callable[[RequestContext], dict[str, Any] | Awaitable[dict[str, Any]]] | None,
    definition: Method[Any, Any],
) -> Callable[[RequestContext], dict[str, Any] | Awaitable[dict[str, Any]]]:
    """Hide ``payment_intent_options`` from the rail's own request resolution and refuse
    amounts Stripe can't record."""
    key = "payment_intent_options"

    def split(context: RequestContext) -> tuple[RequestContext, dict[str, Any]]:
        request = dict(context.request)
        extra = {key: request.pop(key)} if key in request else {}
        return replace(context, request=request), extra

    def checked(resolved: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
        _assert_recordable_amount(definition, resolved)
        return {**resolved, **extra}

    if inspect.iscoroutinefunction(resolve):
        # Stay a coroutine function, so route-input probes skip it rather than start it.
        async def resolve_async(context: RequestContext) -> dict[str, Any]:
            inner, extra = split(context)
            return checked(await resolve(inner), extra)

        return resolve_async

    def resolve_request(context: RequestContext) -> dict[str, Any] | Awaitable[dict[str, Any]]:
        inner, extra = split(context)
        if resolve is None:
            return checked(dict(inner.request), extra)
        resolved = resolve(inner)
        if not inspect.isawaitable(resolved):
            return checked(resolved, extra)

        async def merge(pending: Awaitable[dict[str, Any]]) -> dict[str, Any]:
            return checked(await pending, extra)

        return merge(resolved)

    return resolve_request


def _native(credential: Credential) -> Credential:
    payload = credential.payload
    if isinstance(payload, BaseModel):
        return replace(credential, payload=payload.model_dump(mode="json", by_alias=True))
    return credential
