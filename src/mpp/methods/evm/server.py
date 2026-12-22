"""EVM charge for servers.

Usage::

    from mpp.methods.evm import BASE_USDC
    from mpp.methods.evm import server as evm
    from mpp.server import Mpp

    mpp = Mpp(
        methods=evm.charge(
            currency=BASE_USDC,
            recipient="0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            facilitator="https://facilitator.example.com",
        )
    )
    result = await mpp.charge(amount="0.01")(request)
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel

from mpp.methods.evm.client import AuthorizationConfig, _config
from mpp.methods.evm.intents import ChargeIntent, SettleFn
from mpp.methods.evm.intents import charge as definition
from mpp.server.method import ServerMethod, ValidateContext, VerifyContext
from mpp.x402.facilitator import Facilitator, pay_to, resolve_facilitator

if TYPE_CHECKING:
    from mpp import Credential, Receipt
    from mpp._validation import Validation
    from mpp.methods import CanOfferFn, PaymentSuccessHandler
    from mpp.methods.evm.assets import EvmAsset
    from mpp.store import Store
    from mpp.x402._server import RouteBinding
    from mpp.x402.siwx import SiwxOptions

__all__ = ["charge", "facilitator_pay_to"]


async def facilitator_pay_to(
    facilitator: str | Facilitator, *, network: str, scheme: str = "exact"
) -> str:
    """Read the ``payTo`` an x402 facilitator publishes in ``GET /supported``.

    For facilitators that settle into an address of their own
    (``kinds[].extra.payTo``). Call it once at startup and pass the result as
    :func:`charge`'s ``recipient``::

        recipient = await facilitator_pay_to(FACILITATOR_URL, network="eip155:8453")
        method = charge(
            currency=BASE_USDC,
            recipient=recipient,
            facilitator=FACILITATOR_URL,
            x402_extra={"tempoSettlement": "0x...", "tempoSettlementBinding": "nonce-v1"},
        )

    Raises:
        FacilitatorError: If the facilitator has no ``supported()``, publishes no
            valid ``payTo`` for the scheme and network, or is a URL that is not
            ``https://`` (loopback hosts excepted).
    """
    return await pay_to(facilitator, network=network, scheme=scheme)


def charge(
    *,
    currency: EvmAsset | str,
    recipient: str,
    chain_id: int | None = None,
    decimals: int | None = None,
    authorization: AuthorizationConfig | None = None,
    facilitator: str | Facilitator | None = None,
    settle: SettleFn | None = None,
    max_timeout_seconds: int = 300,
    route_binding: RouteBinding = "required",
    max_validity_seconds: int = 3600,
    store: Store | None = None,
    siwx: SiwxOptions | None = None,
    x402_extra: Mapping[str, Any] | None = None,
    x402_extensions: Mapping[str, Any] | None = None,
    can_offer: CanOfferFn | None = None,
    on_payment_success: PaymentSuccessHandler | None = None,
) -> ServerMethod:
    """Create a server ``evm/charge`` method paid with EIP-3009 authorizations.

    It serves both native MPP clients and x402 ``exact`` clients from the same
    endpoint, and settles through an x402 facilitator or a custom ``settle`` hook.

    Args:
        currency: A known :class:`~mpp.methods.evm.EvmAsset`, or a token address
            together with ``chain_id``, ``decimals`` and ``authorization``.
        recipient: Address that receives payments.
        chain_id: EVM chain ID. Inferred from a known asset.
        decimals: Token decimals. Inferred from a known asset.
        authorization: EIP-712 domain (``name``, ``version``) the token signs
            EIP-3009 authorizations with. Inferred from a known asset.
        facilitator: x402 facilitator URL or client that verifies and settles payments.
        settle: Custom settlement hook used instead of a facilitator. It
            receives the verified authorization and returns its reference, or a
            ``Settlement`` that also carries settlement ``extensions`` for the receipt.
        max_timeout_seconds: x402 ``maxTimeoutSeconds`` offered to clients.
        route_binding: How x402 payments bind to routes, which are scoped to their
            HTTP method, path and query. ``"required"`` (the default) accepts only
            clients that sign the ``extensions.mppx`` route binding; set
            ``"resource"`` to accept standard x402 clients, which bind by the echoed
            terms and resource URL.
        max_validity_seconds: Longest an authorization may stay valid from now
            (default one hour).
        store: Store that claims each authorization before settlement, shared
            by every worker and replica. Without one (or ``Mpp(store=...)``), claims
            are kept in this process only, which raises in production or on a
            multi-instance platform; pass ``MemoryStore()`` to accept that there.
        siwx: Optional x402 ``sign-in-with-x`` (SIWX) options
            (:class:`~mpp.x402.siwx.SiwxOptions`). The x402 402 then offers the
            ``sign-in-with-x`` extension, and a request with a valid ``SIGN-IN-WITH-X``
            proof from a wallet ``grant`` approves succeeds without payment, with a
            ``did:pkh:eip155:<chain>:<address>`` receipt reference.
        x402_extra: Extra fields added to every x402 payment requirement's
            ``extra``, for facilitators that read their own keys there. They can't
            override ``assetTransferMethod``, ``name`` or ``version``.
        x402_extensions: x402 extensions to declare in every ``PAYMENT-REQUIRED``, such
            as a Bazaar discovery declaration (``bazaar``). Clients echo them in the
            payment payload, which reaches the facilitator. They can't override the
            ``mppx`` route binding or ``sign-in-with-x``.
        can_offer: Optional callback deciding whether to offer a request.
        on_payment_success: Optional callback for this method's payments.
    """
    config = _config(
        currency=currency,
        chain_id=chain_id,
        decimals=decimals,
        authorization=authorization,
        recipient=recipient,
    )
    intent = ChargeIntent(
        name=config.domain_name,
        version=config.domain_version,
        facilitator=resolve_facilitator(facilitator) if facilitator is not None else None,
        settle=settle,
        max_timeout_seconds=max_timeout_seconds,
        route_binding=route_binding,
        store=store,
        max_validity_seconds=max_validity_seconds,
        siwx=siwx,
        x402_extra=x402_extra,
        x402_extensions=x402_extensions,
    )

    def use_store(store: Store) -> None:
        if intent._store is None:
            intent._store = store

    async def validate(context: ValidateContext) -> Validation:
        return await intent.validate(_native(context.credential), context.challenge.request)

    async def broadcast(context: VerifyContext) -> Receipt:
        return await intent.broadcast(_native(context.credential), context.challenge.request)

    return ServerMethod(
        method=definition,
        validate=validate,
        broadcast=broadcast,
        resolve_request=config.resolve_request,
        can_offer=can_offer,
        defaults={"currency": config.currency},
        on_payment_success=on_payment_success,
        x402=intent,
        use_store=use_store,
        _has_store=lambda: intent._store is not None,
        # A custom settle hook has no facilitator /verify to check the payer can pay.
        _verifies_before_settle=settle is None and facilitator is not None,
        _max_timeout_seconds=max_timeout_seconds,
    )


def _native(credential: Credential) -> Credential:
    """The credential with its parsed payload as the wire object the intent checks."""
    payload: Any = credential.payload
    if isinstance(payload, BaseModel):
        payload = payload.model_dump(mode="json", by_alias=True, exclude_none=True)
    return replace(credential, payload=payload)
