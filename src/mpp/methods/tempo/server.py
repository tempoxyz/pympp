"""Tempo charge for servers.

Usage::

    from mpp.methods.tempo import server as tempo
    from mpp.server import Mpp

    mpp = Mpp(methods=tempo.charge(recipient="0x..."))
    result = await mpp.charge(amount="0.50")(request)

Sessions (pay-as-you-go over a TIP-1034 channel) use :func:`session`::

    mpp = Mpp(methods=[tempo.session(account=payee, store=RedisStore(...))])
    handler = mpp.session(amount="0.0001", unit_type="request")
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Literal

from pydantic import ValidationError

from mpp._defaults import DEFAULT_CONFIRMATION_TIMEOUT, DEFAULT_TIMEOUT
from mpp._units import normalize_amount
from mpp.methods.tempo import _settled
from mpp.methods.tempo._fee_payer import resolve_fee_payer
from mpp.methods.tempo.client import _CHAIN_ID_UNSET, _tempo_method
from mpp.methods.tempo.intents import ChargeIntent, PrepareBroadcast, ValidateSender
from mpp.methods.tempo.schemas import charge as definition
from mpp.methods.tempo.session.server._session import session
from mpp.server import _payment_replay
from mpp.server.method import RequestContext, ServerMethod, ValidateContext, VerifyContext

if TYPE_CHECKING:
    import httpx

    from mpp import Credential, Receipt
    from mpp._validation import Validation
    from mpp.methods import CanOfferFn, PaymentSuccessHandler
    from mpp.methods.tempo.account import TempoAccount
    from mpp.methods.tempo.relay import Relay
    from mpp.methods.tempo.remote_fee_payer import RemoteFeePayer
    from mpp.methods.tempo.schemas import ChargeMode
    from mpp.methods.tempo.sponsor_budget import SponsorBudget
    from mpp.server.http import Request
    from mpp.store import Store

__all__ = ["charge", "session"]


def charge(
    *,
    recipient: str | None = None,
    chain_id: int | None | object = _CHAIN_ID_UNSET,
    rpc_url: str | None = None,
    currency: str | None = None,
    currencies: Sequence[str] | None = None,
    decimals: int = 6,
    fee_payer: TempoAccount | RemoteFeePayer | Mapping[str, Any] | str | None = None,
    fee_token: str | None = None,
    allowed_fee_tokens: Sequence[str] | None = None,
    sponsor_budget: SponsorBudget | Literal[False] | None = None,
    store: Store | None = None,
    validate_sender: ValidateSender | None = None,
    http_client: httpx.AsyncClient | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    confirmation_timeout: float = DEFAULT_CONFIRMATION_TIMEOUT,
    relay: Relay | None = None,
    can_offer: CanOfferFn | None = None,
    on_payment_success: PaymentSuccessHandler | None = None,
    supported_modes: Sequence[ChargeMode] | None = None,
    machine_token_enabled: bool = False,
    zones: Sequence[int] | Literal[True] | None = None,
    zone_credential_grace_ms: float | None = None,
    credential_grace_ms: float | None = None,
    prepare_broadcast: PrepareBroadcast | None = None,
) -> list[ServerMethod]:
    """Create Tempo charge server methods, one per accepted currency in offer order.

    Routes take ``amount`` (decimal string), and optionally ``currency``,
    ``recipient``, ``chain_id``, ``fee_payer`` (``False`` stops sponsoring the
    client's fees), ``splits`` (base units), ``external_id``, ``supported_modes``
    and ``zones``.
    A route naming a ``currency`` offers only that one.

    Args:
        recipient: Default payment recipient.
        chain_id: Tempo chain ID (default: 4217, mainnet; 42431 for Moderato).
        rpc_url: RPC endpoint; overrides the URL resolved from ``chain_id``.
        currency: Deprecated; use ``currencies=[currency]``.
        currencies: Ordered currency addresses to accept. Defaults to OUSD then
            USDC.e on mainnet, OUSD then pathUSD on Moderato.
        decimals: Token decimals used to convert route amounts (default: 6).
        fee_payer: Sponsors the client's fees: an account that co-signs
            sponsored transactions, or a hosted fee-payer service that does,
            given as a :class:`~mpp.methods.tempo.remote_fee_payer.RemoteFeePayer`,
            its URL, or a ``{"url": ..., "headers": ...}`` mapping (``headers``
            may be a callable returning them per request). The server
            simulates and broadcasts either way. Hosted sponsorship is on by default;
            local sponsorship requires route-level ``fee_payer=True`` so access-key
            clients retain an unsponsored payment path.
        fee_token: Token a local ``fee_payer`` pays gas in. Requires a local
            ``fee_payer``.
        allowed_fee_tokens: Tokens a sponsored charge may pay gas in.
        sponsor_budget: Caps the fees ``fee_payer`` has in flight across every
            process sharing it (default: ``SponsorBudget()`` on ``store``).
            Pass ``False`` only when it is enforced elsewhere.
        store: Replay store for transaction hashes. Use a shared store across
            replicas; defaults to the ``Mpp(store=...)`` store, or else a per-process
            in-memory store, which raises in production or on a multi-instance platform.
            Pass ``MemoryStore()`` to accept instance-local replay protection there.
        validate_sender: Authorizes a hash-credential sender that differs from
            the credential source.
        http_client: HTTP client for RPC calls, owned by the caller.
        timeout: RPC request timeout in seconds.
        confirmation_timeout: Seconds to wait for a broadcast transaction's receipt.
        relay: Serve validation and settlement through the Tempo API relay.
        can_offer: Decides whether to advertise an offer for a wire request.
        on_payment_success: Called with each successful Tempo charge event.
        supported_modes: Settlement modes routes advertise in
            ``methodDetails.supportedModes`` (``"pull"``: the server broadcasts a
            signed transaction; ``"push"``: the client broadcasts and sends its
            hash). Credentials for other modes are rejected. ``None`` advertises
            nothing and accepts both.
        machine_token_enabled: Advertise ``methodDetails.machineTokenEnabled``, so clients
            holding MACH pay through the canonical first-party swapper, which settles the
            charge currency to the recipient in the same transaction. Routes may override it
            with ``machine_token_enabled``.
        zones: Zones whose withdrawals may pay a charge, advertised in
            ``methodDetails.zones``: Zone IDs, or ``True`` for any Zone on the
            charge's chain. A payer withdraws from its Zone to the recipient with a
            challenge-bound memo and sends a ``zone`` credential naming the Tempo
            transaction that settled it. Zone payments are push payments without
            splits. ``None`` accepts none.
        zone_credential_grace_ms: Deprecated; use ``credential_grace_ms``, which this
            sets when ``credential_grace_ms`` is not given.
        credential_grace_ms: Milliseconds after its challenge expires that a ``hash``
            or ``zone`` credential is still accepted, when its transaction or withdrawal
            settled on Tempo before the expiry (default: 0, at most 300000). A client
            whose payment settled late in the challenge's lifetime can then still redeem
            it instead of paying again. No other credential gets a grace.
        prepare_broadcast: Async callback that receives a ``transaction`` credential's
            exact final bytes before they are broadcast, beside the final pre-broadcast
            simulation; it must not broadcast, and if it raises, nothing is broadcast. See
            :class:`~mpp.methods.tempo.intents.ChargeIntent`.

    Raises:
        ValueError: If ``credential_grace_ms`` is not a finite number from 0 to
            300000, or it or ``prepare_broadcast`` is set together with ``relay``.
    """
    from mpp.methods.tempo._zone import REDEMPTION_GRACE

    if credential_grace_ms is None:
        credential_grace_ms = 0 if zone_credential_grace_ms is None else zone_credential_grace_ms
    if (
        isinstance(credential_grace_ms, bool)
        or not isinstance(credential_grace_ms, (int, float))
        or not math.isfinite(credential_grace_ms)
        or not 0 <= credential_grace_ms <= REDEMPTION_GRACE * 1000
    ):
        raise ValueError(
            "credential_grace_ms must be a finite number of milliseconds "
            f"from 0 to {REDEMPTION_GRACE * 1000:g}."
        )
    if relay is not None and credential_grace_ms > 0:
        # The relay verifies credentials itself, without the local check that a late
        # credential settled before its challenge expired, so it can't honor the grace (mppx).
        raise ValueError("credential_grace_ms is not supported with relay.")
    if relay is not None and prepare_broadcast is not None:
        # A relay broadcasts credentials itself, so the local broadcast that runs it never does.
        raise ValueError("prepare_broadcast is not supported with relay.")
    if supported_modes is not None:
        if isinstance(supported_modes, str) or not supported_modes:
            raise ValueError("supported_modes must be a non-empty sequence of modes")
        for mode in supported_modes:
            if mode not in ("push", "pull"):
                raise ValueError(f"Invalid Tempo charge mode: {mode!r}")
    if zones is not None and zones is not True:
        from mpp.methods.tempo._zone import is_id

        if isinstance(zones, (str, bytes, bool)) or not zones:
            raise ValueError("zones must be True or a non-empty sequence of Zone IDs")
        for zone_id in zones:
            if not is_id(zone_id):
                raise ValueError(f"Invalid Zone ID: {zone_id!r}")
    local_fee_payer, _ = resolve_fee_payer(fee_payer)
    config = _tempo_method(
        fee_payer=local_fee_payer,
        chain_id=chain_id,
        rpc_url=rpc_url,
        currency=currency,
        currencies=currencies,
        recipient=recipient,
        decimals=decimals,
        fee_token=fee_token,
        allowed_fee_tokens=allowed_fee_tokens,
    )
    intent = ChargeIntent(
        rpc_url=config.rpc_url,
        http_client=http_client,
        timeout=timeout,
        store=store,
        validate_sender=validate_sender,
        confirmation_timeout=confirmation_timeout,
        fee_payer=fee_payer,
        fee_token=config.fee_token,
        allowed_fee_tokens=config.allowed_fee_tokens,
        sponsor_budget=sponsor_budget,
        credential_grace=credential_grace_ms / 1000,
        prepare_broadcast=prepare_broadcast,
    )
    verifier: Any = intent if relay is None else relay.configure(intent)

    def use_store(store: Store) -> None:
        if intent._store is None:
            intent._store = store

    def resolve_request(context: RequestContext) -> dict[str, Any]:
        input = {
            key: value
            for key, value in normalize_amount(context.request).items()
            if value is not None
        }
        input.setdefault("recipient", config.recipient)
        input.setdefault("chain_id", config.chain_id)
        input.setdefault("decimals", config.decimals)
        if supported_modes is not None:
            input.setdefault("supported_modes", list(supported_modes))
        if machine_token_enabled:
            input.setdefault("machine_token_enabled", True)
        if zones is not None:
            input.setdefault("zones", True if zones is True else list(zones))
        # Local simulation cannot authorize access keys: keep sponsorship opt-in.
        if fee_payer is None:
            input.pop("fee_payer", None)
        elif local_fee_payer is None:
            input.setdefault("fee_payer", True)
        return input

    def credential(context: VerifyContext) -> Credential:
        payload: Any = context.credential.payload
        return replace(context.credential, payload=payload.model_dump())

    async def validate(context: ValidateContext) -> Validation:
        return await verifier.validate(credential(context), context.challenge.request)

    async def broadcast(context: VerifyContext) -> Receipt:
        return await verifier.broadcast(credential(context), context.challenge.request)

    async def on_settled(context: VerifyContext, receipt: Receipt) -> None:
        # Kept so the same Credential sent again for the same request (such as after a lost
        # response) recovers this Receipt once, with the payer its validation named. Proofs
        # stay single use; the relay settles itself.
        payload: Any = context.credential.payload
        if not isinstance(payload, dict):
            payload = payload.model_dump()
        settling = replace(context.credential, payload=payload)
        if (
            context.input is not None
            and settling.payload.get("type") != "proof"
            and _payment_replay.applies(context.input, settling.challenge)
        ):
            await _settled.save(intent._store, context.input, settling, receipt)

    async def recover(request: Request, value: Credential, take: bool) -> Receipt | None:
        try:
            payload = definition.parse_payload(value.payload)
        except ValidationError:
            return None
        settled = replace(value, payload=payload.model_dump())
        return await _settled.take(intent._store, request, settled, take=take)

    return [
        ServerMethod(
            method=definition,
            validate=validate,
            broadcast=broadcast,
            resolve_request=resolve_request,
            can_offer=can_offer,
            on_payment_success=on_payment_success,
            defaults={"currency": accepted},
            use_store=use_store,
            # The relay consumes credentials itself, so it needs no local replay store.
            _has_store=lambda: relay is not None or intent._store is not None,
            _credential_grace=intent._credential_grace,
            _issue_expiry_grace=intent._issue_expiry_grace,
            _recover=recover if relay is None else None,
            _on_settled=on_settled if relay is None else None,
        )
        for accepted in config.currencies
    ]
