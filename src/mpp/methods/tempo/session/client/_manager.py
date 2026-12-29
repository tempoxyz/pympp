"""The TIP-1034 session manager (mppx session/client/SessionManager.ts, HTTP parts).

:class:`SessionManager` drives one payer channel over HTTP: :meth:`~SessionManager.fetch`
pays each request with the session method (open, then incremental vouchers,
topping up when needed), :meth:`~SessionManager.top_up` adds deposit and
:meth:`~SessionManager.close` cooperatively closes the channel.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

import httpx

from mpp import AUTHORIZATION_HEADER, Challenge, Credential, _https
from mpp._parsing import ParseError, is_legacy_unicode_escaped
from mpp._proxy import async_transport
from mpp._typing import is_dict
from mpp._units import parse_units
from mpp.events import CHALLENGE_RECEIVED
from mpp.methods.tempo.session._channel import compute_channel_id
from mpp.methods.tempo.session._proof import proof_source, sign_proof
from mpp.methods.tempo.session._protocol import SessionReceipt, parse_uint96_amount
from mpp.methods.tempo.session._snapshot import (
    PAYMENT_SESSION_SNAPSHOT_HEADER,
    deserialize_snapshot,
    hydrate_session_snapshot,
)
from mpp.methods.tempo.session.client._session import (
    SessionMethod,
    http_origin,
    post_management_credential,
    read_receipt,
)
from mpp.methods.tempo.session.client._state import (
    SessionContext,
    assert_allowed_chain_id,
    assert_voucher_within_local_limit,
    is_tip1034_session_challenge,
    read_session_snapshot,
)
from mpp.methods.tempo.session.client._store import (
    ChannelEntry,
    ChannelStore,
    UncertainFundingError,
    create_channel_store,
    delete_channel,
    entry_key,
    persist_channel,
    register_funding_store,
    store_delete,
    store_get,
    store_set,
    with_funding_lock,
)

if TYPE_CHECKING:
    from mpp.methods.tempo.account import TempoAccount
    from mpp.methods.tempo.client import AutoSwap
    from mpp.methods.tempo.session._configurable import ConfigurableAccount

PAYMENT_SESSION_HEADER = "Payment-Session"

_PROBE_OPTIONS = ("cookies", "extensions", "params", "timeout")
"""Request options a bootstrap HEAD probe keeps from the paid request (mppx forwards its init)."""


def _zero_amount_charge(response: httpx.Response) -> Challenge | None:
    """A bootstrap response's zero-amount ``tempo/charge`` challenge (mppx's first charge one)."""
    from mpp.client.transport import (
        _is_zero_tempo_charge,  # pyright: ignore[reportPrivateUsage]
        _payment_challenges,  # pyright: ignore[reportPrivateUsage]
    )

    for header in response.headers.get_list("www-authenticate"):
        for value in _payment_challenges(header):
            try:
                challenge = Challenge.from_www_authenticate(value)
            except ParseError:
                continue
            if is_legacy_unicode_escaped(challenge):
                # Its proof would sign a realm the challenge ID doesn't bind.
                continue
            if challenge.method == "tempo" and challenge.intent == "charge":
                return challenge if _is_zero_tempo_charge(challenge) else None
    return None


def _http_origin(url: httpx.URL) -> str:
    """The ASCII serialization of an http(s) URL's origin (lowercase host, default port dropped)."""
    origin = http_origin(url)
    if origin is None:
        raise ValueError("SessionManager: session payments require an HTTP origin")
    return origin


class _OriginBoundStore:
    """The manager's view of its channel store (mppx SessionManager's ``store``).

    Reusing an open channel bound to another origin, or to none (a legacy entry), raises
    before any credential is signed, and writes bind entries to the manager's origin.
    """

    def __init__(self, backing: ChannelStore, manager: SessionManager) -> None:
        self._backing = backing
        self._manager = manager

    async def get(self, key: str) -> ChannelEntry | None:
        entry = await store_get(self._backing, key)
        if (
            entry is not None and entry.opened and entry.origin != self._manager._origin  # pyright: ignore[reportPrivateUsage]
        ):
            raise ValueError("SessionManager: stored channel origin mismatch")
        return entry

    # Callers reach set and delete through persist_channel and delete_channel, which hold the
    # write lock this view shares with its backing store, so they write the backing store
    # directly instead of locking again.
    async def set(self, entry: ChannelEntry) -> None:
        self._manager._bind_entry(entry)  # pyright: ignore[reportPrivateUsage]
        await store_set(self._backing, entry)

    async def delete(self, key: str) -> None:
        await store_delete(self._backing, key)


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class PaymentResponse:
    """An HTTP response with the session payment metadata (mppx ``PaymentResponse``).

    Other attributes (``status_code``, ``headers``, ``json()``, ...) come from
    :attr:`response`.
    """

    response: httpx.Response
    receipt: SessionReceipt | None
    """The parsed ``Payment-Receipt``, when the response carried one."""
    challenge: Challenge | None
    """The last session challenge the manager saw."""
    channel_id: str | None
    """The active channel ID, when there is one."""
    cumulative: int
    """The local cumulative voucher authorization in raw token units."""

    @property
    def status_code(self) -> int:
        return self.response.status_code

    @property
    def headers(self) -> httpx.Headers:
        return self.response.headers

    def __getattr__(self, name: str) -> Any:
        return getattr(self.response, name)


@dataclass(slots=True, kw_only=True)
class _FetchUse:
    """One fetch's channel bookkeeping, for rolling it back (mppx ``ChannelUse``)."""

    previous: ChannelEntry | None
    previous_spent: int
    committed: tuple[ChannelEntry | None, int] | None = None
    """The state once a server snapshot referenced a channel this fetch opened."""
    challenges_received: int = 0
    created: list[ChannelEntry] = field(default_factory=list[ChannelEntry])


def _is_hash(value: str | None) -> bool:
    if not value or not value.startswith("0x") or len(value) != 66:
        return False
    try:
        int(value[2:], 16)
    except ValueError:
        return False
    return True


def is_expected_close_receipt(
    receipt: SessionReceipt,
    *,
    challenge_id: str,
    channel_id: str,
    expected_close_amount: str,
    minimum_spent: int = 0,
) -> bool:
    """Whether a close receipt matches the close the client signed."""
    expected = parse_uint96_amount(expected_close_amount)
    spent = parse_uint96_amount(receipt.spent)
    if expected is None or spent is None:
        return False
    return (
        bool(receipt.tx_hash)
        and receipt.challenge_id == challenge_id
        and receipt.channel_id == channel_id
        and receipt.accepted_cumulative == expected_close_amount
        and minimum_spent <= spent <= expected
    )


class SessionManager:
    """Client manager for one TIP-1034 session over HTTP (mppx ``tempo.session.manager``).

    Requests are single-flight: one manager drives one channel, so overlapping
    :meth:`fetch` calls raise. Close it with :meth:`aclose` or ``async with``.

    Each manager is pinned to the HTTP origin of its first request; use a separate manager
    per origin. Session requests never follow redirects.

    The manager pays only the origins in ``allowed_origins`` (HTTP(S) origins with scheme and
    port): without it a ``402`` raises a :class:`~mpp.errors.PaymentError`. Pass
    ``mpp.client.ANY_ORIGIN`` (``"*"``) to pay the origin of whichever URL you request.
    """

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
        rpc_url: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        bootstrap: bool = False,
        trusted_tempo_realms: Mapping[str, str] | None = None,
        voucher_signer: ConfigurableAccount | None = None,
        require_https: bool | None = None,
        trust_env: bool = True,
        currencies: Sequence[str] | None = None,
        allowed_origins: Sequence[str] | Literal["*"] | None = None,
    ) -> None:
        from mpp.client.transport import PaymentTransport

        self._store: ChannelStore = (
            channel_store if channel_store is not None else create_channel_store()
        )
        self._origin: str | None = None
        view = _OriginBoundStore(self._store, self)
        register_funding_store(view, self._store)
        self._method = SessionMethod(
            account=account,
            max_deposit=max_deposit,
            top_up_amount=top_up_amount,
            decimals=decimals,
            escrow=escrow,
            allow_custom_escrow=allow_custom_escrow,
            allowed_chain_ids=allowed_chain_ids,
            auto_swap=auto_swap,
            channel_store=view,
            on_channel_update=self._on_channel_update,
            rpc_url=rpc_url,
            http_client=http_client,
            voucher_signer=voucher_signer,
            currencies=currencies,
        )
        # The manager keeps its own transaction boundary (mppx unregisters the
        # response hook): opens are stored at once and rolled back on failure.
        self._method._defer_opens = False  # pyright: ignore[reportPrivateUsage]
        self._decimals = decimals
        self._max_voucher_cumulative = self._method.max_deposit
        if transport is None:
            transport = async_transport() if trust_env else httpx.AsyncHTTPTransport()
        self._inner = transport
        self._payment_transport = PaymentTransport(
            methods=[self._method.client_method()],
            inner=self._inner,
            allowed_origins=allowed_origins,
            trusted_tempo_realms=trusted_tempo_realms,
            require_https=require_https,
        )
        self._payment_transport.on(CHALLENGE_RECEIVED, self._on_challenge_received)
        self._client = httpx.AsyncClient(transport=self._payment_transport)
        self._channel: ChannelEntry | None = None
        self._spent = 0
        self._last_challenge: Challenge | None = None
        self._last_url: httpx.URL | None = None
        self._last_authorization: str | None = None
        self._use: _FetchUse | None = None
        self._uncertain_funding: Exception | None = None
        self._account = account
        self._allowed_chain_ids = self._method.allowed_chain_ids
        self._bootstrap = bootstrap
        self._require_https = _https.required() if require_https is None else require_https
        from mpp.client.transport import (
            _origin,  # pyright: ignore[reportPrivateUsage]
            _payment_origins,  # pyright: ignore[reportPrivateUsage]
        )

        _payment_origins(list(trusted_tempo_realms or ()), parameter="trusted_tempo_realms")
        self._trusted_tempo_realms = {
            _origin(httpx.URL(origin)): realm
            for origin, realm in (trusted_tempo_realms or {}).items()
        }

    # ── state ──────────────────────────────────────────────────────

    @property
    def channel_id(self) -> str | None:
        """The active channel ID, when a channel was opened or recovered."""
        return self._channel.channel_id if self._channel else None

    @property
    def cumulative(self) -> int:
        """The local cumulative voucher authorization in raw token units."""
        return self._channel.cumulative_amount if self._channel else 0

    @property
    def deposit(self) -> int:
        """The channel deposit the manager knows, in raw token units."""
        return self._channel.deposit if self._channel else 0

    @property
    def spent(self) -> int:
        """The spend the server confirmed in receipts, in raw token units."""
        return self._spent

    @property
    def opened(self) -> bool:
        """Whether the manager has an open local channel."""
        return bool(self._channel and self._channel.opened)

    @property
    def channel(self) -> ChannelEntry | None:
        """The active channel entry."""
        return self._channel

    @property
    def last_challenge(self) -> Challenge | None:
        """The last session challenge the manager saw."""
        return self._last_challenge

    def _bind_origin(self, url: httpx.URL) -> str:
        """Pin the manager to ``url``'s origin, rejecting any other origin afterwards."""
        origin = _http_origin(url)
        if self._origin is not None and self._origin != origin:
            raise ValueError("SessionManager: session payment origin mismatch")
        self._origin = origin
        return origin

    def _bind_entry(self, entry: ChannelEntry) -> None:
        """Bind ``entry`` to the manager's origin, rejecting one bound to another."""
        if entry.origin is not None and entry.origin != self._origin:
            raise ValueError("SessionManager: stored channel origin mismatch")
        entry.origin = self._origin

    async def _persist(self, entry: ChannelEntry) -> None:
        """Store ``entry`` bound to the manager's origin."""
        self._bind_entry(entry)
        await persist_channel(self._store, entry)

    def _on_channel_update(self, entry: ChannelEntry) -> None:
        if self._channel is None or entry.channel_id != self._channel.channel_id:
            self._spent = 0
            if self._use is not None and entry.opened:
                self._use.created.append(entry)
        self._channel = entry

    def _commit_referenced_channel(self, challenge: Challenge) -> bool:
        """Keep a channel this fetch opened once a server snapshot references it."""
        use, channel = self._use, self._channel
        details = challenge.request.get("methodDetails")
        snapshot = details.get("sessionSnapshot") if is_dict(details) else None
        channel_id = snapshot.get("channelId") if is_dict(snapshot) else None
        if not isinstance(channel_id, str) or use is None or not use.created or channel is None:
            return False
        for entry in use.created:
            if entry.channel_id.lower() == channel_id.lower() == channel.channel_id.lower():
                use.created.remove(entry)
                use.committed = (channel.copy(), self._spent)
                return True
        return False

    async def _on_challenge_received(self, payload: Any) -> None:
        challenge: object = payload.get("challenge") if is_dict(payload) else None
        if not isinstance(challenge, Challenge) or not is_tip1034_session_challenge(challenge):
            return
        use, last = self._use, self._last_challenge
        if use is not None:
            # A replacement challenge on a paid retry: undo what the rejected credential
            # changed before signing again (mppx SessionManager onChallenge).
            retry = use.challenges_received > 0
            use.challenges_received += 1
            repeated = retry and last is not None and challenge.id == last.id
            if repeated and challenge == last:
                return
            if retry and not self._commit_referenced_channel(challenge):
                if use.created or repeated:
                    await self._rollback()
        self._last_challenge = challenge

    def _apply_receipt(self, receipt: SessionReceipt | None) -> None:
        channel = self._channel
        if receipt is None or channel is None or receipt.channel_id != channel.channel_id:
            return
        accepted = int(receipt.accepted_cumulative)
        spent = int(receipt.spent)
        if spent > accepted:
            raise ValueError("session receipt spent exceeds accepted cumulative amount")
        # A receipt may not raise the local signing boundary (mppx assertReceiptWithinLocalState).
        if accepted > channel.cumulative_amount:
            raise ValueError("receipt accepted cumulative exceeds local voucher state")
        assert_voucher_within_local_limit(accepted, self._max_voucher_cumulative)
        assert_voucher_within_local_limit(spent, self._max_voucher_cumulative)
        self._spent = max(self._spent, spent)

    async def _send(self, request: httpx.Request) -> httpx.Response:
        response = await self._inner.handle_async_request(request)
        try:
            await response.aread()
        finally:
            await response.aclose()
        return response

    def _response(self, response: httpx.Response) -> PaymentResponse:
        receipt = read_receipt(response)
        self._apply_receipt(receipt)
        return PaymentResponse(
            response=response,
            receipt=receipt,
            challenge=self._last_challenge,
            channel_id=self.channel_id,
            cumulative=self.cumulative,
        )

    async def _store_snapshot_header(
        self, response: httpx.Response, challenge: Challenge, chain_id: int
    ) -> ChannelEntry | None:
        """Check and cache the channel a bootstrap response's snapshot names.

        The snapshot must pay the proven challenge's recipient in its currency on its chain,
        and never replaces a channel the store already holds for that payee and token.
        """
        header = response.headers.get(PAYMENT_SESSION_SNAPSHOT_HEADER)
        if not header:
            return None
        snapshot = deserialize_snapshot(header)
        recipient = challenge.request.get("recipient")
        currency = challenge.request.get("currency")
        if (
            not isinstance(recipient, str)
            or not isinstance(currency, str)
            or snapshot.descriptor.payee.lower() != recipient.lower()
            or snapshot.descriptor.token.lower() != currency.lower()
            or snapshot.chain_id != chain_id
        ):
            raise ValueError("bootstrap snapshot does not match the proven challenge")
        assert_allowed_chain_id(self._allowed_chain_ids, snapshot.chain_id)
        rpc_url, chain_id = await self._method._resolve_rpc(  # pyright: ignore[reportPrivateUsage]
            snapshot.chain_id
        )
        if chain_id != snapshot.chain_id:
            raise ValueError(f"Chain ID mismatch: expected {snapshot.chain_id}, got {chain_id}.")
        entry, spent = await hydrate_session_snapshot(
            self._account,
            snapshot,
            rpc_url=rpc_url,
            client=self._method.http_client,
            voucher_signer=self._method.voucher_signer,
        )
        assert_voucher_within_local_limit(entry.cumulative_amount, self._max_voucher_cumulative)
        if await store_get(self._store, entry_key(entry)) is not None:
            # The store already holds this payee's channel: keep it rather than the server's.
            return None
        await self._persist(entry)
        self._channel = entry
        self._spent = spent
        return entry

    async def _bootstrap_session(
        self, url: httpx.URL, headers: httpx.Headers, options: Mapping[str, Any] | None = None
    ) -> ChannelEntry | None:
        """Recover a server-held channel with a same-route ``HEAD`` (mppx ``bootstrapSession``).

        Sends the request's headers (such as application auth) without its body, answers the
        zero-amount ``tempo/charge`` challenge with a proof when its realm belongs to the request
        origin (or ``trusted_tempo_realms`` pins it), and caches the validated snapshot the
        server returns. Any failure leaves the manager to open a channel as usual.
        """
        if not self._bootstrap or self.opened:
            return None
        if self._require_https and not _https.is_secure_url(str(url)):
            # HTTPS-only mode: the proof is a Credential, so it never crosses plain HTTP.
            return None
        head = httpx.Headers(headers)
        head["Accept-Payment"] = "tempo/charge"
        probe = {key: value for key, value in (options or {}).items() if key in _PROBE_OPTIONS}
        try:
            response = await self._send(
                self._client.build_request("HEAD", url, headers=head, **probe)
            )
            if response.status_code != 402:
                # Only a snapshot answering a proof the origin asked for is trusted.
                return None
            challenge = _zero_amount_charge(response)
            if challenge is None or not self._owns_realm(url, challenge.realm):
                return None
            details = challenge.request.get("methodDetails")
            chain_id = details.get("chainId") if is_dict(details) else None
            if not isinstance(chain_id, int) or isinstance(chain_id, bool):
                _, chain_id = await self._method._resolve_rpc(None)  # pyright: ignore[reportPrivateUsage]
            assert_allowed_chain_id(self._allowed_chain_ids, chain_id)
            signature = sign_proof(
                self._account, chain_id=chain_id, challenge_id=challenge.id, realm=challenge.realm
            )
            credential = Credential(
                challenge=challenge.to_echo(),
                payload={"signature": signature, "type": "proof"},
                source=proof_source(self._account.address, chain_id),
            ).to_authorization()
            head[challenge.credential_header] = credential
            response = await self._send(
                self._client.build_request("HEAD", url, headers=head, **probe)
            )
            if response.is_success:
                return await self._store_snapshot_header(response, challenge, chain_id)
            return None
        except Exception:
            return None

    def _owns_realm(self, url: httpx.URL, realm: str) -> bool:
        """Whether the request origin may ask for a proof at ``realm`` (mppx ``ProofRealm``)."""
        from mpp.client.transport import _origin  # pyright: ignore[reportPrivateUsage]

        if realm.lower() in (url.host.lower(), url.raw_host.decode("ascii").lower()):
            return True
        return self._trusted_tempo_realms.get(_origin(url)) == realm

    async def _rollback(self) -> None:
        """Undo a failed request: drop channels it created, restore the voucher boundary."""
        use = self._use
        if use is None:
            return
        previous, previous_spent = (
            use.committed if use.committed is not None else (use.previous, use.previous_spent)
        )
        created = use.created
        if created:
            for entry in created:
                if entry.uncertain_top_up:
                    raise UncertainFundingError(
                        "Session funding outcome is unknown; reconcile the pending payment "
                        "before discarding the channel."
                    )
                await delete_channel(self._store, entry_key(entry))
            created.clear()
            self._channel = previous
            self._spent = previous_spent
            return
        current = self._channel
        if (
            previous is not None
            and current is not None
            and current.channel_id == previous.channel_id
            and current.cumulative_amount != previous.cumulative_amount
        ):
            restored = current.copy(cumulative_amount=previous.cumulative_amount)
            await self._persist(restored)
            self._channel = restored

    # ── requests ───────────────────────────────────────────────────

    async def fetch(
        self, url: str | httpx.URL, *, method: str = "GET", **kwargs: Any
    ) -> PaymentResponse:
        """Send a request, paying its 402 challenge with the session channel.

        Keyword arguments go to ``httpx.AsyncClient.request``. Adds a
        ``Payment-Session`` header naming the open channel, as mppx does. The first request
        pins the manager to its HTTP origin; a request to another origin raises, and a
        redirect response is returned rather than followed.
        """
        if self._use is not None:
            raise RuntimeError(
                "SessionManager: a request is already in flight; concurrent requests on one "
                "manager are not supported"
            )
        if self._uncertain_funding is not None:
            raise self._uncertain_funding
        origin = self._bind_origin(httpx.URL(url))
        self._use = _FetchUse(
            previous=self._channel.copy() if self._channel else None, previous_spent=self._spent
        )
        try:
            headers = httpx.Headers(kwargs.pop("headers", None))
            self._last_url = httpx.URL(url)
            self._last_authorization = headers.get(AUTHORIZATION_HEADER)
            recovered = await self._bootstrap_session(
                self._last_url,
                headers,
                # Like mppx, the probe carries the request's options except its body and method.
                {
                    key: value
                    for key, value in kwargs.items()
                    if key not in ("content", "data", "files", "json")
                },
            )
            if recovered is not None:
                # The recovered channel is this request's baseline to roll back to.
                self._use = _FetchUse(previous=recovered.copy(), previous_spent=self._spent)
            if self._channel is not None and self._channel.opened:
                headers.setdefault(PAYMENT_SESSION_HEADER, self._channel.channel_id)
            # A redirect must not carry the session's hint or credentials to another resource.
            kwargs["follow_redirects"] = False
            try:
                response = await self._client.request(method, url, headers=headers, **kwargs)
                if _http_origin(response.url) != origin:
                    raise ValueError("SessionManager: session response origin mismatch")
            except UncertainFundingError as error:
                self._uncertain_funding = error
                raise
            except asyncio.CancelledError:
                await self._note_cancelled_funding()
                raise
            except Exception:
                await self._rollback()
                raise
            result = self._response(response)
            if not response.is_success and result.receipt is None:
                await self._rollback()
                result = PaymentResponse(
                    response=response,
                    receipt=None,
                    challenge=self._last_challenge,
                    channel_id=self.channel_id,
                    cumulative=self.cumulative,
                )
            return result
        finally:
            self._use = None

    async def _note_cancelled_funding(self) -> None:
        """Block funding when a cancelled top-up left its outcome unknown."""
        channel = self._channel
        if channel is None or self._uncertain_funding is not None:
            return
        stored = await store_get(self._store, entry_key(channel))
        if stored is not None and stored.uncertain_top_up:
            self._uncertain_funding = UncertainFundingError(
                "Session top-up was cancelled; its payment outcome is unknown."
            )

    async def top_up(self, amount: str | int) -> SessionReceipt | None:
        """Add deposit to the open channel.

        A string is in token units (parsed with the manager's decimals), an
        int in raw units. Posts a top-up credential to the last requested URL.
        """
        channel = self._channel
        if channel is None or not channel.opened:
            raise ValueError("Cannot top up session: no open channel.")
        challenge = self._last_challenge
        if challenge is None:
            raise ValueError("Cannot top up session: no challenge available. Make a request first.")
        url = self._last_url
        if url is None:
            raise ValueError("Cannot top up session: no URL available. Call fetch() first.")
        if self._uncertain_funding is not None:
            raise self._uncertain_funding
        additional = parse_units(amount, self._decimals) if isinstance(amount, str) else amount
        if additional <= 0:
            raise ValueError("Top-up amount must be greater than zero.")
        assert_voucher_within_local_limit(
            channel.cumulative_amount + additional, self._max_voucher_cumulative
        )

        def set_challenge(fresh: Challenge) -> None:
            self._last_challenge = fresh

        async def run() -> SessionReceipt | None:
            current = await store_get(self._store, entry_key(channel))
            target = (
                current
                if current is not None and current.channel_id == channel.channel_id
                else channel
            )
            try:
                receipt = await self._method.post_top_up(
                    challenge=challenge,
                    channel=target,
                    additional_deposit=additional,
                    url=url,
                    send=self._send,
                    authorization=self._last_authorization,
                    on_challenge=set_challenge,
                )
            except UncertainFundingError as error:
                self._uncertain_funding = error
                raise
            except asyncio.CancelledError:
                await self._note_cancelled_funding()
                raise
            self._apply_receipt(receipt)
            latest = self._channel if self._channel is not None else target
            if latest.channel_id != target.channel_id:
                # The manager moved to another channel meanwhile: still record the deposit
                # on the funded channel when it is the one stored for its scope.
                stored = await store_get(self._store, entry_key(target))
                if stored is not None and stored.channel_id == target.channel_id:
                    funded = max(stored.deposit, target.deposit) + additional
                    await self._persist(stored.copy(deposit=funded))
                return receipt
            updated = latest.copy(deposit=max(latest.deposit, target.deposit) + additional)
            await self._persist(updated)
            self._channel = updated
            return receipt

        return await with_funding_lock(self._store, entry_key(channel), run)

    def _close_amount(self, channel: ChannelEntry, challenge: Challenge, apply: bool) -> int:
        """The cumulative amount to close at: the server snapshot's accepted amount, else ours."""
        details = challenge.request.get("methodDetails")
        snapshot = read_session_snapshot(details) if is_dict(details) else None
        amount = channel.cumulative_amount
        if snapshot is not None:
            computed = compute_channel_id(
                snapshot.descriptor, chain_id=channel.chain_id, escrow=channel.escrow
            )
            if computed.lower() != snapshot.channel_id.lower():
                raise ValueError("close snapshot descriptor does not match its channel ID")
            if snapshot.channel_id.lower() != channel.channel_id.lower():
                raise ValueError("close snapshot channel ID does not match local session")
            if snapshot.spent > snapshot.accepted_cumulative:
                raise ValueError("close snapshot spent exceeds accepted cumulative amount")
            if snapshot.accepted_cumulative > channel.cumulative_amount:
                raise ValueError("close snapshot accepted cumulative exceeds local voucher state")
            if apply:
                if self._spent > snapshot.accepted_cumulative:
                    raise ValueError(
                        "close snapshot accepted cumulative is below locally confirmed spend"
                    )
                self._spent = max(self._spent, snapshot.spent)
            amount = snapshot.accepted_cumulative
        assert_voucher_within_local_limit(amount, self._max_voucher_cumulative)
        return amount

    async def close(self) -> SessionReceipt | None:
        """Cooperatively close the open channel at the locally authorized amount.

        POSTs a close credential to the last requested URL; the server settles
        and closes on chain and answers 204 with a receipt carrying the close
        transaction hash.
        """
        channel = self._channel
        if channel is None or not channel.opened:
            raise ValueError("Cannot close session: no open channel.")
        challenge = self._last_challenge
        if challenge is None:
            raise ValueError("Cannot close session: no challenge available. Make a request first.")
        url = self._last_url
        if url is None:
            raise ValueError(
                "Cannot close session: no URL available. Call fetch() on this manager first."
            )
        state = {"challenge": challenge, "amount": self._close_amount(channel, challenge, False)}

        async def create(current: Challenge, _: SessionContext) -> str:
            if current is not challenge:
                state["challenge"] = current
                state["amount"] = self._close_amount(channel, current, True)
                self._last_challenge = current
            return await self._method.create_session_credential(
                current,
                SessionContext(
                    action="close",
                    channel_id=channel.channel_id,
                    descriptor=channel.descriptor,
                    cumulative_amount_raw=str(state["amount"]),
                ),
                origin=self._origin,
            )

        response = await post_management_credential(
            challenge=challenge,
            context=SessionContext(action="close"),
            create_session_credential=create,
            send=self._send,
            url=url,
            authorization=self._last_authorization,
            currency=channel.descriptor.token,
        )
        if not response.is_success:
            detail = response.text[:500] if response.content else ""
            www = response.headers.get("www-authenticate", "")
            message = f"Close request failed with status {response.status_code}"
            if detail:
                message += f": {detail}"
            if www:
                message += f" [WWW-Authenticate: {www}]"
            raise RuntimeError(message)
        receipt = read_receipt(response)
        if receipt is None:
            return None
        close_challenge = state["challenge"]
        assert isinstance(close_challenge, Challenge)
        if not _is_hash(receipt.tx_hash) or not is_expected_close_receipt(
            receipt,
            challenge_id=close_challenge.id,
            channel_id=channel.channel_id,
            expected_close_amount=str(state["amount"]),
            # HTTP credits can lower spend acknowledged earlier. The receipt stays bound to this
            # exact close credential, and a lower final charge benefits the payer.
            minimum_spent=0,
        ):
            raise ValueError("Session close response included a mismatched payment receipt.")
        # The close receipt is the final charge, which credits may have lowered.
        self._spent = int(receipt.spent)
        return receipt

    async def aclose(self) -> None:
        """Close the HTTP client and transport."""
        await self._client.aclose()

    async def __aenter__(self) -> SessionManager:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()


def session_manager(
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
    rpc_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    bootstrap: bool = False,
    trusted_tempo_realms: Mapping[str, str] | None = None,
    voucher_signer: ConfigurableAccount | None = None,
    require_https: bool | None = None,
    trust_env: bool = True,
    currencies: Sequence[str] | None = None,
    allowed_origins: Sequence[str] | Literal["*"] | None = None,
) -> SessionManager:
    """Create a :class:`SessionManager` (mppx ``tempo.session.manager``).

    Options are those of :func:`~mpp.methods.tempo.session.client._session`, plus
    ``transport``, the httpx transport requests go through (mppx ``fetch``), and:

    - ``bootstrap``: before opening a channel, recover the server's snapshot of this payer's
      channel with a same-route ``HEAD`` (answering its zero-amount proof challenge), so a
      client without local channel state resumes the channel instead of opening another.
    - ``trusted_tempo_realms``: server origins allowed to request bootstrap proofs or session
      payments for a realm other than their hostname, mapped to that realm, such as
      ``{"https://api.example.com": "MPP Payment"}``.
    - ``require_https``: HTTPS-only mode, like mppx's ``requireHttps``: send no bootstrap proof
      or payment Credential to an ``http:`` URL on a host other than loopback. Defaults to
      the ``MPP_REQUIRE_HTTPS`` environment variable.
    - ``trust_env``: whether the default transport, used without ``transport``, sends requests
      through the proxies the environment names (``HTTP_PROXY``, ``HTTPS_PROXY``, ``ALL_PROXY``,
      ``NO_PROXY``), like httpx's ``trust_env``. Requests to loopback hosts always go direct.
    - ``allowed_origins``: the HTTP(S) origins the manager pays. Without it a ``402`` raises a
      :class:`~mpp.errors.PaymentError`; ``mpp.client.ANY_ORIGIN`` (``"*"``) pays any origin.
    - ``currencies``: allowlist of TIP-20 currency addresses the manager pays sessions in,
      compared case-insensitively; offers in other currencies are skipped, so a server offering
      one session challenge per currency is paid in an allowed one.

    Example:
        from mpp.methods.tempo import TempoAccount
        from mpp.methods.tempo import client as tempo

        async with tempo.session_manager(
            account=account,
            max_deposit="5",
            allowed_origins=["https://api.example.com"],
        ) as manager:
            response = await manager.fetch("https://api.example.com/resource")
            await manager.top_up("1")
            receipt = await manager.close()
    """
    return SessionManager(
        account=account,
        max_deposit=max_deposit,
        top_up_amount=top_up_amount,
        decimals=decimals,
        escrow=escrow,
        allow_custom_escrow=allow_custom_escrow,
        allowed_chain_ids=allowed_chain_ids,
        auto_swap=auto_swap,
        channel_store=channel_store,
        rpc_url=rpc_url,
        http_client=http_client,
        transport=transport,
        bootstrap=bootstrap,
        trusted_tempo_realms=trusted_tempo_realms,
        voucher_signer=voucher_signer,
        require_https=require_https,
        trust_env=trust_env,
        currencies=currencies,
        allowed_origins=allowed_origins,
    )
