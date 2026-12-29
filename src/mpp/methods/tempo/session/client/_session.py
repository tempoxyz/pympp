"""The TIP-1034 session client method (mppx session/client/Session.ts).

:func:`session` returns the :class:`~mpp.runtime.ClientMethod` that pays
``tempo/session`` challenges: it opens a channel on the first challenge, then
signs incremental cumulative vouchers on the same deposit, topping the deposit
up first when it cannot cover the next voucher.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import TYPE_CHECKING, Any

import httpx

from mpp import AUTHORIZATION_HEADER, Challenge, Credential
from mpp._deprecation import warn_deprecated
from mpp._parsing import (
    ParseError,
    assert_not_legacy_unicode_escaped,
    is_legacy_unicode_escaped,
)
from mpp._typing import is_dict
from mpp._units import parse_units
from mpp.address import Address
from mpp.amount import Amount
from mpp.errors import PaymentError, PaymentOutcomeUnknownError
from mpp.methods.tempo._client_policy import (
    MAX_AMOUNT_DECIMALS_DEPRECATED,
    _parse_max_atomic_amount,  # pyright: ignore[reportPrivateUsage]
    _resolve_max_amount,  # pyright: ignore[reportPrivateUsage]
)
from mpp.methods.tempo.session import _chain as chain
from mpp.methods.tempo.session._protocol import (
    OpenPayload,
    SessionReceipt,
    definition,
    deserialize_session_receipt,
)
from mpp.methods.tempo.session.client._ops import serialize_credential
from mpp.methods.tempo.session.client._state import (
    ChallengeContext,
    ChannelSink,
    CredentialPlan,
    SessionContext,
    assert_voucher_within_local_limit,
    can_sign_descriptor,
    execute_credential_plan,
    is_tip1034_session_challenge,
    plan_credential,
    read_session_snapshot,
    resolve_auto_swap,
    resolve_automatic_top_up,
    resolve_challenge_context,
    resolve_confirmed_deposit,
)
from mpp.methods.tempo.session.client._store import (
    ChannelEntry,
    ChannelStore,
    UncertainFundingError,
    create_channel_store,
    entry_key,
    maybe_await,
    persist_channel,
    persist_opening,
    run_opening_hook,
    store_get,
    store_lock,
    with_funding_lock,
)

if TYPE_CHECKING:
    from mpp.methods.tempo.account import TempoAccount
    from mpp.methods.tempo.client import AutoSwap
    from mpp.methods.tempo.session._configurable import ConfigurableAccount
    from mpp.runtime import AttemptOutcome, ClientMethod, CredentialParams

Send = Callable[[httpx.Request], Awaitable[httpx.Response]]
"""Sends a management request without payment handling and returns the read response."""

MANAGEMENT_TIMEOUT = 30.0
"""Seconds a management request may take before its outcome is treated as unknown."""


@dataclass(frozen=True, slots=True)
class ChannelOpening:
    """A channel open whose credential is signed but not yet sent (mppx ``ChannelOpening``)."""

    entry: ChannelEntry
    """The channel entry the open commits: channel ID, descriptor, deposit, escrow and chain."""
    transaction: str
    """The signed open transaction carried by the credential."""


def http_origin(url: str | httpx.URL) -> str | None:
    """The ASCII serialization of an http(s) URL's origin (lowercase host, default port dropped),
    or ``None`` for any other scheme."""
    from mpp.client.transport import _origin  # pyright: ignore[reportPrivateUsage]

    scheme, host, port = _origin(httpx.URL(url))
    if scheme not in ("http", "https") or not host:
        return None
    if ":" in host:
        host = f"[{host}]"
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{host}" if port == default else f"{scheme}://{host}:{port}"


def _require_http_origin(url: str | httpx.URL) -> str:
    origin = http_origin(url)
    if origin is None:
        raise ValueError("Session payments require an HTTP or HTTPS origin")
    return origin


def management_url(url: str | httpx.URL) -> httpx.URL:
    """The URL a management request posts to: the request URL without its fragment."""
    return httpx.URL(url).copy_with(fragment=None)


def management_headers(
    challenge: Challenge, credential: str, authorization: str | None = None
) -> httpx.Headers:
    """Headers for a management POST: the credential, plus a non-Payment Authorization
    when the challenge selects another credential header."""
    header = challenge.credential_header
    headers = httpx.Headers()
    if (
        header.lower() != AUTHORIZATION_HEADER.lower()
        and authorization
        and not authorization.startswith("Payment ")
    ):
        headers[AUTHORIZATION_HEADER] = authorization
    headers[header] = credential
    return headers


def session_challenges(response: httpx.Response) -> list[Challenge]:
    """The TIP-1034 session challenges in a 402 response."""
    from mpp.client.transport import (
        _payment_challenges,  # pyright: ignore[reportPrivateUsage]
    )

    found: list[Challenge] = []
    for header in response.headers.get_list("www-authenticate"):
        for field in _payment_challenges(header):
            try:
                challenge = Challenge.from_www_authenticate(field)
            except ParseError:
                continue
            # A legacy \uXXXX-escaped challenge would be rejected after signing: skip it.
            if is_tip1034_session_challenge(challenge) and not is_legacy_unicode_escaped(challenge):
                found.append(challenge)
    return found


def select_session_challenge(
    challenges: Sequence[Challenge], accepts: Callable[[Challenge], bool] | None = None
) -> Challenge | None:
    """The first TIP-1034 session challenge ``accepts`` returns true for (mppx
    ``selectSessionChallenge``), or the first one when ``accepts`` is omitted."""
    for challenge in challenges:
        if is_tip1034_session_challenge(challenge) and (accepts is None or accepts(challenge)):
            return challenge
    return None


def in_currency(token: str) -> Callable[[Challenge], bool]:
    """Accepts a challenge whose currency is ``token``, compared case-insensitively (mppx
    ``inCurrency``)."""
    expected = token.lower()

    def accepts(challenge: Challenge) -> bool:
        currency = challenge.request.get("currency")
        return isinstance(currency, str) and currency.lower() == expected

    return accepts


def read_receipt(response: httpx.Response) -> SessionReceipt | None:
    """The response's session ``Payment-Receipt``, or ``None`` when absent or invalid."""
    header = response.headers.get("payment-receipt")
    if not header:
        return None
    try:
        return deserialize_session_receipt(header)
    except ValueError:
        return None


CreateSessionCredential = Callable[[Challenge, SessionContext], Awaitable[str]]


async def post_management_credential(
    *,
    challenge: Challenge,
    context: SessionContext,
    create_session_credential: CreateSessionCredential,
    send: Send,
    url: str | httpx.URL,
    authorization: str | None = None,
    on_challenge: Callable[[Challenge], None] | None = None,
    on_cancelled_top_up: Callable[[], Awaitable[None]] | None = None,
    currency: str | None = None,
) -> httpx.Response:
    """POST a management credential (top-up or close), retrying once on a fresh challenge.

    With ``currency`` (the channel's token), the retry takes the fresh session challenge in that
    currency, so a server offering one session challenge per currency never gets a credential
    for the channel against another currency's challenge; without one, the 402 is returned.

    A top-up whose request fails is reported as :class:`UncertainFundingError`,
    since the server may have broadcast its transaction. A top-up cancelled while
    its request is in flight calls ``on_cancelled_top_up`` before the cancellation
    propagates.
    """
    target = management_url(url)

    async def post(current: Challenge) -> httpx.Response:
        credential = await create_session_credential(current, context)
        request = httpx.Request(
            "POST", target, headers=management_headers(current, credential, authorization)
        )
        try:
            return await asyncio.wait_for(send(request), MANAGEMENT_TIMEOUT)
        except asyncio.CancelledError:
            # Like mppx's aborted request: the server may still broadcast the deposit.
            if context.action == "topUp" and on_cancelled_top_up is not None:
                await on_cancelled_top_up()
            raise
        except Exception as error:
            if context.action == "topUp":
                raise UncertainFundingError(
                    "Session top-up request failed; its payment outcome is unknown."
                ) from error
            raise

    response = await post(challenge)
    if response.status_code != 402:
        return response
    selected = select_session_challenge(
        session_challenges(response), in_currency(currency) if currency is not None else None
    )
    if selected is None:
        return response
    if on_challenge is not None:
        on_challenge(selected)
    return await post(selected)


@dataclass(frozen=True, slots=True)
class _SpendingPolicy:
    """The client's session spending options, validated and parsed once (mppx ``SpendingPolicy``).

    Addresses are lowercased; ``None`` disables a check.
    """

    currencies: frozenset[str] | None
    expected_recipients: frozenset[str] | None
    max_atomic_amount: int | None
    max_amount: int | None

    @classmethod
    def resolve(
        cls,
        *,
        currencies: Sequence[str] | None,
        expected_recipients: Sequence[str] | None,
        max_atomic_amount: int | str | None,
        max_amount: str | Decimal | Amount | None,
        max_amount_decimals: int | None,
    ) -> _SpendingPolicy:
        # Caps are denominated in the challenge currency, so they require a currency pin.
        if (max_atomic_amount is not None or max_amount is not None) and currencies is None:
            raise ValueError("Tempo session max_amount and max_atomic_amount require currencies.")
        return cls(
            currencies=_address_set(currencies, "currency"),
            expected_recipients=_address_set(expected_recipients, "recipient"),
            max_atomic_amount=(
                None if max_atomic_amount is None else _parse_max_atomic_amount(max_atomic_amount)
            ),
            max_amount=(
                None
                if max_amount is None
                else _resolve_max_amount(max_amount, max_amount_decimals, intent="session").atomic
            ),
        )

    def check(self, request: dict[str, Any]) -> None:
        """Reject a session request whose currency, recipient or per-unit amount violates the
        policy. Runs during challenge selection, before automatic top-ups and before signing."""
        currency = request.get("currency")
        if self.currencies is not None and (
            not isinstance(currency, str) or currency.lower() not in self.currencies
        ):
            raise ValueError(f"Tempo session currency is not allowed: {currency}.")
        # The recipient is the channel payee, so it must be one the client expects, as for charge.
        recipient = request.get("recipient")
        if self.expected_recipients is not None and (
            not isinstance(recipient, str) or recipient.lower() not in self.expected_recipients
        ):
            raise ValueError(f"Unexpected session recipient: {recipient}")
        if self.max_atomic_amount is None and self.max_amount is None:
            return
        # Accept only base-unit digits, as resolve_challenge_context does: a JSON float such as
        # Infinity would otherwise raise OverflowError instead of skipping the offer.
        raw = request.get("amount")
        if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
            amount = raw
        elif isinstance(raw, str) and re.fullmatch(r"[0-9]+", raw):
            amount = int(raw)
        else:
            raise ValueError("Challenge amount must be an integer in base units")
        if self.max_atomic_amount is not None and amount > self.max_atomic_amount:
            raise ValueError("Tempo session amount exceeds max_atomic_amount.")
        if self.max_amount is not None and amount > self.max_amount:
            raise ValueError("Tempo session amount exceeds max_amount.")

    def swap_currencies(self, auto_swap: AutoSwap | None) -> tuple[str, ...] | None:
        """The only tokens auto-swap may buy, as for charge: with ``expected_recipients``, a
        pinned or fallback currency, since a recipient allowlist does not protect funds swapped
        into a token the challenge names. ``None`` allows any."""
        if self.expected_recipients is None or auto_swap is None:
            return None
        return (*(self.currencies or ()), *auto_swap.currencies())

    def allows(self, request: dict[str, Any]) -> bool:
        """Whether a session request satisfies the policy."""
        try:
            self.check(request)
        except ValueError:
            return False
        return True


def _address_set(addresses: Sequence[str] | None, kind: str) -> frozenset[str] | None:
    """Validate an address allowlist and lowercase it; an empty one rejects everything."""
    if addresses is None:
        return None
    if isinstance(addresses, str):
        raise ValueError(f"Tempo session {kind} allowlist must be a sequence of addresses")
    # Read the input once, so a one-shot iterable is not exhausted by validation.
    addresses = tuple(addresses)
    for address in addresses:
        if not isinstance(address, str) or not Address.is_valid(address):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ValueError(f"Invalid Tempo {kind} address: {address!r}")
    return frozenset(address.lower() for address in addresses)


class SessionMethod:
    """The configured session client method behind :func:`session` and the session manager."""

    def __init__(
        self,
        *,
        account: TempoAccount,
        max_deposit: str | None = None,
        top_up_amount: str | None = None,
        decimals: int = 6,
        escrow: str | None = None,
        allow_custom_escrow: bool = False,
        allowed_chain_ids: Sequence[int] | None = None,
        auto_swap: bool | AutoSwap = False,
        channel_store: ChannelStore | None = None,
        on_channel_update: Callable[[ChannelEntry], None] | None = None,
        rpc_url: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        currencies: Sequence[str] | None = None,
        expected_recipients: Sequence[str] | None = None,
        max_atomic_amount: int | str | None = None,
        max_amount: str | Decimal | Amount | None = None,
        max_amount_decimals: int | None = None,
        origin: str | None = None,
        voucher_signer: ConfigurableAccount | None = None,
        on_channel_opening: Callable[[ChannelOpening], Awaitable[None] | None] | None = None,
    ) -> None:
        self.origin = None if origin is None else _configured_origin(origin)
        if max_amount_decimals is not None:
            warn_deprecated(MAX_AMOUNT_DECIMALS_DEPRECATED)
        self._policy = _SpendingPolicy.resolve(
            currencies=currencies,
            expected_recipients=expected_recipients,
            max_atomic_amount=max_atomic_amount,
            max_amount=max_amount,
            max_amount_decimals=max_amount_decimals,
        )
        if allowed_chain_ids is not None:
            if isinstance(allowed_chain_ids, (str, bytes)):
                raise ValueError("allowed_chain_ids must be a sequence of chain IDs")
            allowed_chain_ids = tuple(allowed_chain_ids)
        self.account = account
        self.voucher_signer = voucher_signer
        self.decimals = decimals
        self.max_deposit = parse_units(max_deposit, decimals) if max_deposit is not None else None
        self.top_up_amount = (
            parse_units(top_up_amount, decimals) if top_up_amount is not None else None
        )
        self.escrow = escrow
        self.allow_custom_escrow = allow_custom_escrow
        self.allowed_chain_ids: tuple[int, ...] | None = allowed_chain_ids
        self.auto_swap = resolve_auto_swap(auto_swap)
        self.store: ChannelStore = (
            channel_store if channel_store is not None else create_channel_store()
        )
        self.on_channel_update = on_channel_update
        self.on_channel_opening = on_channel_opening
        self.rpc_url = rpc_url
        self.http_client = http_client
        self.sink = ChannelSink(store=self.store, notify_update=self._notify)
        # SessionManager keeps its own transaction boundary and turns this off.
        self._defer_opens = True
        self._rpc_chain_id: int | None = None

    def _notify(self, entry: ChannelEntry) -> None:
        if self.on_channel_update is not None:
            self.on_channel_update(entry)

    async def _resolve_rpc(self, requested: int | None) -> tuple[str, int]:
        from mpp.methods.tempo._defaults import CHAIN_ID, rpc_url_for_chain

        if self.rpc_url is not None:
            if self._rpc_chain_id is None:
                from mpp.methods.tempo._rpc import _rpc_call  # pyright: ignore[reportPrivateUsage]

                result = await _rpc_call(self.rpc_url, "eth_chainId", [], client=self.http_client)
                self._rpc_chain_id = int(result, 16)
            return self.rpc_url, self._rpc_chain_id
        chain_id = requested if requested is not None else CHAIN_ID
        return rpc_url_for_chain(chain_id), chain_id

    async def resolve(self, challenge: Challenge) -> ChallengeContext:
        """Resolve a challenge against this method's escrow and chain policy."""
        return await resolve_challenge_context(
            challenge,
            resolve_rpc=self._resolve_rpc,
            allow_custom_escrow=self.allow_custom_escrow,
            escrow_override=self.escrow,
            allowed_chain_ids=self.allowed_chain_ids,
        )

    def can_handle_challenge(self, challenge: Challenge) -> bool:
        """Whether this method pays ``challenge``: a TIP-1034 session offer within the spending
        policy, so an acceptable offer can be chosen instead. Explicit closes do not go through
        selection (they call :meth:`create_session_credential`), so they stay available."""
        return is_tip1034_session_challenge(challenge) and self._policy.allows(challenge.request)

    async def create_session_credential(
        self,
        challenge: Challenge,
        context: SessionContext | None = None,
        *,
        origin: str | None = None,
    ) -> str:
        """Create a credential for ``challenge``, with an optional low-level context.

        ``origin`` is the HTTP origin the credential is for (the configured ``origin`` when
        omitted): a stored channel is used only when it is bound to exactly that origin.
        Channels opened through an HTTP request are bound to that request's origin, so closing
        or topping one up here needs ``origin=`` (or a configured ``origin``); without it the
        call raises "Session channel origin mismatch", as mppx's ``createCredential`` does.
        """
        from mpp.runtime import CredentialParams

        params = CredentialParams(challenge=challenge, context=context)
        return await self._create(params, self._authorized_origin(origin))

    def _authorized_origin(self, origin: str | None) -> str | None:
        """The origin a credential is created for: ``origin`` (an HTTP origin, which must match
        a configured one) or the configured origin (mppx Session.ts)."""
        if origin is None:
            return self.origin
        origin = _require_http_origin(origin)
        if self.origin is not None and origin != self.origin:
            raise ValueError("Session channel origin mismatch")
        return origin

    async def create_credential(self, params: CredentialParams) -> str:
        """Create the next open, voucher or manual credential for a challenge.

        Automatic credentials are serialized per channel scope, so concurrent
        requests sign strictly increasing cumulative vouchers. When the request
        and an auxiliary sender are known, a deposit that cannot cover the next
        voucher is topped up first.

        When a transport reports the credential's outcome (``params.attempt``), a
        new channel is stored only once the server accepts or acknowledges its
        open, and the scope stays locked until then (mppx Session.ts).

        Over HTTP the credential is for the request's origin: a stored channel bound to
        another origin, or to none, raises before anything is signed, and channels this
        credential opens or recovers are stored bound to it.
        """
        request = params.request
        origin = (
            self._authorized_origin(_require_http_origin(request.url))
            if isinstance(request, httpx.Request)
            else self.origin
        )
        return await self._create(params, origin)

    async def _create(self, params: CredentialParams, origin: str | None) -> str:
        challenge = params.challenge
        # Every public entry (create_credential, create_session_credential, top-ups) lands
        # here: refuse a legacy escaped Challenge before any policy, signing or state change.
        assert_not_legacy_unicode_escaped(challenge)
        context = params.context
        if context is not None and not isinstance(context, SessionContext):
            raise TypeError("tempo session context must be a SessionContext")
        # Closing settles what the channel already spent, so it stays available for any offer.
        if context is None or context.action != "close":
            self._policy.check(challenge.request)
        resolved = await self.resolve(challenge)
        automatic = context is None or (context.action is None and context.descriptor is None)
        scope = f"channel:{resolved.key}"
        # Fetched only right before acquiring it, so every lock in the map is released
        # (and pruned) again; a manual non-open credential never takes one.
        lock: asyncio.Lock | None = None
        held = False
        try:
            if automatic:
                lock = store_lock(self.store, scope)
                await lock.acquire()
                held = True
                await self._top_up_before_voucher(resolved, params, origin)
            entry = await store_get(self.store, resolved.key)
            _check_entry_origin(entry, origin)
            plan = self._plan(resolved, context, entry)
            self._check_snapshot_recovery(plan, context, origin)
            if not automatic and plan.type == "open":
                lock = store_lock(self.store, scope)
                await lock.acquire()
                held = True
                next_entry = await store_get(self.store, resolved.key)
                _check_entry_origin(next_entry, origin)
                if next_entry is not entry:
                    plan = self._plan(resolved, context, next_entry)
                    self._check_snapshot_recovery(plan, context, origin)
            attempt = params.attempt
            defer = attempt is not None and self._defer_opens
            pending: list[ChannelEntry] = []
            sink = ChannelSink(store=self.store, notify_update=self._notify, origin=origin)
            # Defer opens when the transport owns the response lifecycle, or until
            # ``on_channel_opening`` accepts them, so an aborted open is never stored or reported.
            if (defer or self.on_channel_opening is not None) and plan.type == "open":
                sink = ChannelSink(
                    store=_PendingOpenStore(self.store, pending),
                    notify_update=_ignore,
                    origin=origin,
                )
            auto_swap = (
                resolve_auto_swap(context.auto_swap)
                if context is not None and context.auto_swap is not None
                else self.auto_swap
            )
            payload = await execute_credential_plan(
                plan,
                sink,
                client=self.http_client,
                auto_swap=auto_swap,
                trusted_currencies=self._policy.swap_currencies(auto_swap),
            )
            credential = serialize_credential(challenge, payload, resolved.chain_id, plan.account)
            if (
                self.on_channel_opening is not None
                and pending
                and isinstance(payload, OpenPayload)
                and payload.channel_id.lower() == pending[0].channel_id.lower()
            ):
                await self._accept_opening(resolved.key, pending[0], payload.transaction)
            if not defer and pending and await persist_opening(self.store, pending[0]):
                # Without a deferring transport, the accepted open is stored once it is returned,
                # unless the channel is already stored as opened.
                self._notify(pending[0])
            if attempt is not None:
                if defer and pending:
                    # Only open plans defer, and they always hold the scope lock.
                    assert lock is not None
                    attempt.settle = self._settle_open(
                        challenge, resolved.key, pending[0], lock, credential
                    )
                    held = False
                else:
                    attempt.settle = _settle_stateless
            return credential
        finally:
            if held and lock is not None:
                lock.release()

    async def _accept_opening(self, key: str, opening: ChannelEntry, transaction: str) -> None:
        """Run ``on_channel_opening`` for a signed open; if it raises, undo an entry it stored
        for the open in the channel store and re-raise, so the credential is never sent."""
        hook = self.on_channel_opening
        assert hook is not None

        async def run() -> None:
            # The hook gets its own copy, so it cannot change the entry the session stores.
            await maybe_await(hook(ChannelOpening(entry=opening.copy(), transaction=transaction)))

        await run_opening_hook(self.store, key, opening.channel_id, run)

    def _settle_open(
        self,
        challenge: Challenge,
        key: str,
        opened: ChannelEntry,
        lock: asyncio.Lock,
        credential: str,
    ) -> Callable[[AttemptOutcome], Awaitable[bool]]:
        """Store a deferred open once the server accepts or acknowledges it.

        An open the server neither accepted nor acknowledged, replaced by another credential,
        raises :class:`~mpp.errors.PaymentOutcomeUnknownError`: the server can still submit
        it, so a second open is not signed (mppx Session.ts).
        """

        async def settle(outcome: AttemptOutcome) -> bool:
            try:
                accepted = outcome.status == "accepted" or _acknowledges_open(
                    outcome, challenge, opened
                )
            except BaseException:
                lock.release()
                raise
            if not accepted and outcome.status == "pending":
                return False
            try:
                if not accepted and outcome.replaced:
                    # The signed open already reached the server, which can still submit it.
                    # Paying the replacement Challenge would sign a second open, so stop for
                    # the caller to reconcile.
                    raise PaymentOutcomeUnknownError(
                        challenge,
                        PaymentError("The server did not acknowledge the session open"),
                        credential=Credential.from_authorization(credential),
                    )
                if accepted:
                    current = await store_get(self.store, key)
                    if (
                        current is None
                        or not current.opened
                        or current.channel_id.lower() != opened.channel_id.lower()
                    ):
                        await persist_channel(self.store, opened)
                        self._notify(opened)
                return True
            finally:
                lock.release()

        return settle

    def _check_snapshot_recovery(
        self, plan: CredentialPlan, context: SessionContext | None, origin: str | None
    ) -> None:
        """Refuse to recover an unknown channel from a server snapshot on a request origin alone.

        The request origin does not prove the server owns the channel its snapshot names, so
        recovery needs the configured ``origin`` pin or a caller-supplied descriptor (mppx).
        """
        if (
            plan.type == "recover"
            and origin is not None
            and self.origin is None
            and (context is None or context.descriptor is None)
        ):
            raise ValueError(
                "Session snapshot recovery requires an explicitly configured origin or descriptor"
            )

    def _plan(
        self,
        resolved: ChallengeContext,
        context: SessionContext | None,
        entry: ChannelEntry | None,
    ) -> CredentialPlan:
        return plan_credential(
            account=self.account,
            entry=entry,
            resolved=resolved,
            context=context,
            decimals=self.decimals,
            max_deposit=self.max_deposit,
            voucher_signer=self.voucher_signer,
        )

    async def _top_up_before_voucher(
        self, resolved: ChallengeContext, params: CredentialParams, origin: str | None
    ) -> None:
        """Top up a channel whose deposit cannot cover the next voucher (mppx challenge hook)."""
        channel = await store_get(self.store, resolved.key)
        if channel is None or not channel.opened:
            return
        _check_entry_origin(channel, origin)
        snapshot = resolved.snapshot
        if snapshot is not None and snapshot.channel_id.lower() != channel.channel_id.lower():
            snapshot = None
        # Plan from local state: the snapshot's ``required_cumulative`` is not a signed voucher, and
        # a higher deposit it reports is confirmed on chain only when the local deposit cannot fund
        # the next voucher.
        required = channel.cumulative_amount + resolved.amount
        if required <= channel.deposit:
            return
        deposit = snapshot.deposit if snapshot else channel.deposit
        if not can_sign_descriptor(self.account, channel.descriptor, self.voucher_signer):
            return
        assert_voucher_within_local_limit(required, self.max_deposit)
        request = params.request
        fetch = params.fetch
        if not isinstance(request, httpx.Request) or fetch is None:
            # Without a request there is no top-up: the voucher signs only against a deposit
            # the chain confirms, whatever the server reports.
            await self._confirm_deposit_without_top_up(channel, resolved.amount)
            return
        authorization = request.headers.get(AUTHORIZATION_HEADER)
        send: Send = fetch
        await self.top_up_channel_if_needed(
            challenge=resolved.challenge,
            channel=channel,
            deposit=deposit,
            required_cumulative=required,
            url=request.url,
            send=send,
            authorization=authorization,
            auto_swap=params.context.auto_swap
            if isinstance(params.context, SessionContext)
            else None,
        )

    async def _confirm_deposit_without_top_up(self, channel: ChannelEntry, amount: int) -> None:
        """Adopt the channel's on-chain deposit when it funds the next voucher, or raise."""

        async def latest_entry() -> ChannelEntry:
            current = await store_get(self.store, entry_key(channel))
            if current is not None and current.channel_id.lower() == channel.channel_id.lower():
                return current
            return channel

        async def run() -> None:
            latest = await latest_entry()
            if latest.cumulative_amount + amount <= latest.deposit:
                return
            rpc_url, _ = await self._resolve_rpc(latest.chain_id)
            state = await chain.get_channel_state(
                rpc_url, latest.channel_id, escrow=latest.escrow, client=self.http_client
            )
            if state.close_requested_at != 0:
                raise ValueError(
                    f"Channel {latest.channel_id} has a pending close request; no voucher is "
                    "signed."
                )
            # Re-read after the RPC and check the voucher the entry will now sign: a voucher saved
            # meanwhile keeps its higher cumulative and must still be funded, and a channel closed
            # or replaced meanwhile is not written back.
            current = await store_get(self.store, entry_key(channel))
            if (
                current is None
                or current.channel_id.lower() != channel.channel_id.lower()
                or not current.opened
            ):
                raise ValueError(
                    f"Channel {channel.channel_id} changed while its deposit was being confirmed; "
                    "no voucher is signed."
                )
            latest = current
            required = latest.cumulative_amount + amount
            assert_voucher_within_local_limit(required, self.max_deposit)
            if max(latest.deposit, state.deposit) < required:
                raise ValueError(
                    "Session deposit cannot cover the next voucher and no request is available "
                    "to top it up."
                )
            if state.deposit <= latest.deposit:
                return
            updated = latest.copy(deposit=state.deposit)
            await persist_channel(self.store, updated)
            self._notify(updated)

        await with_funding_lock(self.store, entry_key(channel), run)

    async def top_up_channel_if_needed(
        self,
        *,
        challenge: Challenge,
        channel: ChannelEntry,
        deposit: int,
        required_cumulative: int,
        url: str | httpx.URL,
        send: Send,
        authorization: str | None = None,
        auto_swap: bool | AutoSwap | None = None,
    ) -> SessionReceipt | None:
        """POST an automatic top-up when ``required_cumulative`` exceeds the deposit."""
        self._policy.check(challenge.request)

        async def run() -> SessionReceipt | None:
            nonlocal channel
            funding = await store_get(self.store, entry_key(channel))
            if funding is not None and funding.channel_id == channel.channel_id:
                channel = funding
            if channel.uncertain_top_up:
                raise UncertainFundingError(
                    "Session funding outcome is unknown; reconcile the pending payment before "
                    "another top-up."
                )
            known = channel.deposit
            if deposit > channel.deposit and required_cumulative > channel.deposit:
                rpc_url, _ = await self._resolve_rpc(channel.chain_id)
                known = await resolve_confirmed_deposit(
                    channel=channel,
                    reported=deposit,
                    required=required_cumulative,
                    rpc_url=rpc_url,
                    client=self.http_client,
                )
            suggested = challenge.request.get("suggestedDeposit")
            additional = resolve_automatic_top_up(
                deposit=known,
                required_cumulative=required_cumulative,
                max_deposit=self.max_deposit,
                suggested_deposit=int(suggested) if isinstance(suggested, str) else None,
                top_up_amount=self.top_up_amount,
            )
            receipt = None
            if additional > 0:
                receipt = await self.post_top_up(
                    challenge=challenge,
                    channel=channel,
                    additional_deposit=additional,
                    url=url,
                    send=send,
                    authorization=authorization,
                    auto_swap=auto_swap,
                )
            next_deposit = known + additional
            if next_deposit == channel.deposit:
                return receipt
            current = await store_get(self.store, entry_key(channel))
            latest = (
                current
                if current is not None and current.channel_id.lower() == channel.channel_id.lower()
                else channel
            )
            updated = latest.copy(deposit=max(latest.deposit, next_deposit))
            await persist_channel(self.store, updated)
            self._notify(updated)
            return receipt

        return await with_funding_lock(self.store, entry_key(channel), run)

    async def post_top_up(
        self,
        *,
        challenge: Challenge,
        channel: ChannelEntry,
        additional_deposit: int,
        url: str | httpx.URL,
        send: Send,
        authorization: str | None = None,
        on_challenge: Callable[[Challenge], None] | None = None,
        auto_swap: bool | AutoSwap | None = None,
    ) -> SessionReceipt | None:
        """POST a top-up credential for ``channel`` and return the receipt, when present."""
        if channel.uncertain_top_up:
            raise UncertainFundingError(
                "Session funding outcome is unknown; reconcile the pending payment before "
                "another top-up."
            )

        async def mark_uncertain() -> None:
            current = await store_get(self.store, entry_key(channel))
            base = (
                current
                if current is not None and current.channel_id == channel.channel_id
                else channel
            )
            unresolved = base.copy(uncertain_top_up=True)
            await persist_channel(self.store, unresolved)
            self._notify(unresolved)

        try:
            response = await post_management_credential(
                challenge=challenge,
                context=SessionContext(
                    action="topUp",
                    channel_id=channel.channel_id,
                    descriptor=channel.descriptor,
                    additional_deposit_raw=str(additional_deposit),
                    auto_swap=auto_swap,
                ),
                create_session_credential=lambda current, context: self.create_session_credential(
                    current, context, origin=_require_http_origin(url)
                ),
                send=send,
                url=url,
                authorization=authorization,
                on_challenge=on_challenge,
                on_cancelled_top_up=mark_uncertain,
                currency=channel.descriptor.token,
            )
        except UncertainFundingError:
            await mark_uncertain()
            raise
        if not response.is_success:
            raise RuntimeError(f"Top-up POST failed with status {response.status_code}")
        return read_receipt(response)

    def client_method(self) -> ClientMethod:
        """This method as a :class:`~mpp.runtime.ClientMethod`."""
        from mpp.runtime import ClientMethod

        return ClientMethod(
            method=definition,
            create_credential=self.create_credential,
            can_handle_challenge=self.can_handle_challenge,
        )


def _configured_origin(origin: str) -> str:
    """Validate a configured origin (``scheme://host[:port]``) and serialize it."""
    url = httpx.URL(origin)
    if url.scheme not in ("http", "https"):
        raise ValueError("Session origins require HTTP or HTTPS")
    return _require_http_origin(url)


def _check_entry_origin(entry: ChannelEntry | None, origin: str | None) -> None:
    """Reject a stored channel bound to another origin, or to none when one is expected.

    A legacy channel without an origin is never adopted by an origin-bound request, so a
    server cannot take over a channel some other server opened (mppx Session.ts).
    """
    if entry is not None and entry.origin != origin:
        raise ValueError("Session channel origin mismatch")


def _ignore(_: ChannelEntry) -> None:
    """Drop update notifications for an open that is not stored yet."""


async def _settle_stateless(outcome: AttemptOutcome) -> bool:
    """Settle a credential that keeps no state (mppx ``settleAttempt`` without ``settle``)."""
    return outcome.status != "pending"


class _PendingOpenStore:
    """A store view that holds back the open it is asked to persist."""

    def __init__(self, store: ChannelStore, pending: list[ChannelEntry]) -> None:
        self._store = store
        self._pending = pending

    async def get(self, key: str) -> ChannelEntry | None:
        return await store_get(self._store, key)

    def set(self, entry: ChannelEntry) -> None:
        self._pending.append(entry)

    async def delete(self, key: str) -> None:
        await maybe_await(self._store.delete(key))


def _matches_open(opened: ChannelEntry, channel_id: str, accepted_cumulative: str | int) -> bool:
    try:
        accepted = int(accepted_cumulative)
    except ValueError:
        return False
    return channel_id.lower() == opened.channel_id.lower() and accepted == opened.cumulative_amount


def _acknowledges_open(outcome: AttemptOutcome, challenge: Challenge, opened: ChannelEntry) -> bool:
    """Whether the server acknowledged an open (mppx ``acknowledgesOpen``).

    A receipt must match the open's challenge, channel and cumulative amount; a
    replacement challenge may acknowledge the same channel and amount in its
    session snapshot.
    """
    response = outcome.response
    try:
        receipt = read_receipt(response) if isinstance(response, httpx.Response) else None
    except Exception:
        # Malformed acknowledgements are ignored, whatever fails parsing them (mppx).
        receipt = None
    if (
        receipt is not None
        and receipt.challenge_id == challenge.id
        and _matches_open(opened, receipt.channel_id, receipt.accepted_cumulative)
    ):
        return True
    for candidate in outcome.challenges:
        if not is_tip1034_session_challenge(candidate):
            continue
        details = candidate.request.get("methodDetails")
        snapshot = read_session_snapshot(details) if is_dict(details) else None
        if snapshot is not None and _matches_open(
            opened, snapshot.channel_id, snapshot.accepted_cumulative
        ):
            return True
    return False


def session(
    *,
    account: TempoAccount,
    max_deposit: str | None = None,
    top_up_amount: str | None = None,
    decimals: int = 6,
    escrow: str | None = None,
    allow_custom_escrow: bool = False,
    allowed_chain_ids: Sequence[int] | None = None,
    auto_swap: bool | AutoSwap = False,
    channel_store: ChannelStore | None = None,
    on_channel_update: Callable[[ChannelEntry], None] | None = None,
    rpc_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
    currencies: Sequence[str] | None = None,
    expected_recipients: Sequence[str] | None = None,
    max_atomic_amount: int | str | None = None,
    max_amount: str | Decimal | Amount | None = None,
    max_amount_decimals: int | None = None,
    origin: str | None = None,
    voucher_signer: ConfigurableAccount | None = None,
    on_channel_opening: Callable[[ChannelOpening], Awaitable[None] | None] | None = None,
) -> ClientMethod:
    """Create the client method that pays Tempo session (TIP-1034) challenges.

    The first challenge opens a channel whose deposit is the server's
    ``suggestedDeposit`` (or one request's amount), capped at ``max_deposit``.
    Later challenges for the same payee, token, escrow and chain sign the next
    cumulative voucher on that channel. When the deposit cannot cover it, the
    method first POSTs a top-up of ``top_up_amount``, else the server's
    ``suggestedDeposit``, else the exact shortfall, never past ``max_deposit``.

    Args:
        account: The payer; it signs the channel transactions and vouchers.
        max_deposit: Maximum channel deposit and cumulative authorization, in
            token units (such as ``"10"``). Uncapped when omitted.
        top_up_amount: Preferred automatic top-up size in token units.
        decimals: Token decimals for the amounts above.
        escrow: Exact escrow address to trust instead of the canonical precompile.
        allow_custom_escrow: Accept a non-canonical escrow the server advertises
            (ignored when ``escrow`` pins one).
        allowed_chain_ids: Chains credentials may be signed for; ``None`` allows
            any and an empty sequence rejects all.
        auto_swap: When the payer lacks the session currency for an open or
            top-up, buy it on the stablecoin DEX from a fallback stablecoin in
            the same transaction. ``True`` uses the defaults; pass an
            :class:`~mpp.methods.tempo.client.AutoSwap` to prepend currencies,
            restrict them to ``token_in`` (``fallback=False``) or change the
            slippage. A credential's ``SessionContext.auto_swap``
            overrides it.
        channel_store: Persistence for reusable channels (in memory by default).
        on_channel_update: Called with the channel entry whenever it changes.
        rpc_url: Tempo RPC for open/top-up transactions; the challenge chain's
            default RPC when omitted.
        http_client: httpx client for RPC calls.
        currencies: Allowlist of TIP-20 currency addresses the client pays sessions in,
            compared case-insensitively. Offers in other currencies are skipped during
            challenge selection and rejected before signing or topping up; an empty
            sequence rejects all. Required with ``max_amount`` or ``max_atomic_amount``.
        expected_recipients: Allowlist of session recipients (the channel payee), compared
            case-insensitively. Offers to other recipients, or without one, are skipped and
            rejected the same way.
        max_atomic_amount: Maximum per-unit amount (the challenge ``amount``) in base units of
            the challenge currency, as an int or a string of digits. Larger offers are skipped
            and rejected. Requires ``currencies``.
        max_amount: Maximum per-unit amount as an :class:`~mpp.amount.Amount` (such as
            ``Amount.from_units("1.5", decimals=6)``), checked like ``max_atomic_amount``.
            Requires ``currencies``. A decimal string or ``Decimal`` in token units is still
            accepted with ``max_amount_decimals``; a value with more fractional digits than
            the decimals allow is rejected, not rounded.
        max_amount_decimals: Deprecated: pass ``max_amount`` as an ``Amount`` instead. The
            token decimals that convert a string or ``Decimal`` ``max_amount`` to base units.
            Passing it emits a ``DeprecationWarning``.
        origin: HTTP origin (``scheme://host[:port]``) authorized for credential creation and
            server-snapshot recovery. Requests supply their own origin, which must match it;
            recovering an unknown channel from a server snapshot requires this pin or a
            caller-supplied descriptor. Stored channels are reused only for the exact origin
            they are bound to, so use a separate ``channel_store`` per origin.
        voucher_signer: A TIP-1166
            :class:`~mpp.methods.tempo.session.client.ConfigurableAccount` that signs the
            channel's vouchers in place of ``account``. New channels name it as their
            authorized signer and use its config commitment as their salt (T15 requires it).
            Opening needs a server that advertises ``methodDetails.configurableVouchers``; against
            any other server the client raises
            :class:`~mpp.methods.tempo.session.client.ConfigurableVouchersUnsupportedError` before
            signing. A top-up after the account's configuration changed raises
            :class:`~mpp.methods.tempo.session.client.SignerConfigChangedError`: close the
            channel and open a new one.
        on_channel_opening: Called (sync or async) with a new channel's
            :class:`ChannelOpening` (entry and signed open transaction) after the open credential
            is signed and before it is returned to be sent. Persist the entry here, in a recovery
            record of your own rather than ``channel_store`` (whose entries the session treats
            as opened), to recover the channel if the response is lost: the open may still land
            on chain until its ``valid_before`` (bound it with ``SessionContext.valid_before``).
            Raising aborts the credential, so it is never sent, and undoes an entry the hook
            stored for it in ``channel_store``.
            The session's writes to the channel wait while it runs, so it must not pay the
            same channel.

    The spending options never block an explicit close (``SessionContext(action="close")``,
    :meth:`SessionManager.close`), which settles what the channel already spent.

    Example:
        from mpp.client import PaymentClient
        from mpp.methods.tempo import TempoAccount
        from mpp.methods.tempo import client as tempo

        account = TempoAccount.from_key("0x...")
        async with PaymentClient(
            methods=[tempo.session(account=account, max_deposit="5")],
            allowed_origins=["https://api.example.com"],
        ) as mpp:
            response = await mpp.fetch("https://api.example.com/resource")
    """
    return SessionMethod(
        account=account,
        max_deposit=max_deposit,
        top_up_amount=top_up_amount,
        decimals=decimals,
        escrow=escrow,
        allow_custom_escrow=allow_custom_escrow,
        allowed_chain_ids=allowed_chain_ids,
        auto_swap=auto_swap,
        channel_store=channel_store,
        on_channel_update=on_channel_update,
        rpc_url=rpc_url,
        http_client=http_client,
        currencies=currencies,
        expected_recipients=expected_recipients,
        max_atomic_amount=max_atomic_amount,
        max_amount=max_amount,
        max_amount_decimals=max_amount_decimals,
        origin=origin,
        voucher_signer=voucher_signer,
        on_channel_opening=on_channel_opening,
    ).client_method()
