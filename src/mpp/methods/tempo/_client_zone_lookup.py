"""Sent Zone withdrawals for the Tempo client: reconciling, resuming and looking them
up again when an attempt fails, expires or arrives under another Challenge.

:mod:`mpp.methods.tempo.client` imports this module and binds the functions that
take ``self`` as ``TempoMethod`` methods.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from mpp import Challenge, Credential
from mpp._typing import is_dict
from mpp.errors import (
    PaymentOutcomeUnknownError,
    ZoneSettlementPendingError,
    ZoneWithdrawalBouncedError,
)
from mpp.methods.tempo import _zone as _zones

if TYPE_CHECKING:
    from mpp.methods.tempo.client import TempoMethod

__all__ = [
    "_find_zone_withdrawal",
    "_late_zone_withdrawal",
    "_look_up_unredeemable_zone_withdrawal",
    "_look_up_zone_withdrawal",
    "_other_terms_zone_withdrawal",
    "_reconcile_zone_withdrawals",
    "_resolve_unredeemable_zone_withdrawal",
]


async def _reconcile_zone_withdrawals(
    self: TempoMethod,
    challenge: Challenge,
    *,
    origin: str | None,
    wanted: Callable[[], bool],
    on_submission: Callable[[str], None] | None,
) -> None:
    """Settle any sent Zone withdrawal that may already pay ``challenge`` before it is
    paid on Tempo.

    A retry's newly issued Challenge may change its offer so the Zone no longer pays it
    (it names no Zone, or refuses push) while still asking for the same payment. As
    mppx, which looks for an outstanding withdrawal before any payment, the lookup of
    :meth:`_find_zone_withdrawal` applies to it as to a Zone offer: one whose Challenge
    can still be redeemed fails closed, and one whose Challenge can no longer be
    redeemed is looked up first. If it bounced or moved nothing, ``challenge`` is paid
    on Tempo; if it settled, it is reported instead.

    Raises:
        ZoneSettlementPendingError: If such a withdrawal may have paid, or settled.
        PaymentOutcomeUnknownError: If its receipt can't be read.
    """
    zone = self.zone
    if zone is None or not any(state.sent for _, state in self._zone_withdrawals.values()):
        return
    # A sent withdrawal resolved the Zone's chain ID, so this reads no RPC.
    zone_chain_id = await self._get_zone_chain_id(zone)
    zone_id = zone.zone_id if zone.zone_id is not None else _zones.id_from_chain_id(zone_chain_id)
    resolved: set[tuple[str, int]] = set()
    while (key := self._find_zone_withdrawal(challenge, zone_id, origin=origin)) is not None:
        task, state = self._zone_withdrawals[key]
        earlier = state.challenge
        assert earlier is not None
        # One still redeemable is resumed only by a Zone payment, and one already looked
        # up for this call is still unresolved: neither may be paid again on Tempo.
        if (
            key == _zone_withdrawal_key(challenge)
            or not _client._zone_past_redemption(earlier.expires)
            or (key, id(task)) in resolved
        ):
            raise ZoneSettlementPendingError(
                challenge_id=earlier.id, zone_id=zone_id, challenge=earlier
            )
        resolved.add((key, id(task)))
        trusted = origin is not None and origin == state.origin
        await self._resolve_unredeemable_zone_withdrawal(
            challenge,
            zone_id,
            key,
            task,
            state,
            trusted=trusted,
            bystander=not trusted,
            origin=origin,
            wanted=wanted,
            on_submission=on_submission,
            pay_from_zone=False,
        )


def _find_zone_withdrawal(
    self: TempoMethod,
    challenge: Challenge,
    zone_id: int,
    *,
    origin: str | None = None,
    other_terms: bool = True,
    any_origin: bool = False,
    start_hold: bool = True,
) -> str | None:
    """Return the key of the withdrawal that pays a challenge, if one was started.

    That is the withdrawal for this very Challenge, else one for a Challenge with the
    same terms (:func:`_zone_terms`) that nobody waits on now: retrying a request gets
    a newly issued Challenge, and paying that one would withdraw a second time for one
    payment intent. One that another caller still waits on belongs to that caller's
    request, so a concurrent request with the same terms pays its own (mppx). An entry
    stays until a caller takes its credential, so a late retry fails closed instead of
    paying again. Once its own Challenge can no longer be redeemed, one whose outcome
    is known (it was never sent, or it settled and returned its credential) is
    dropped (mppx). A sent one whose outcome is unknown is returned instead, so
    :meth:`_create_zone_credential` looks up whether it settled or bounced before
    anything is withdrawn again: expiry alone doesn't prove it paid nothing. One whose
    settlement a caller of another origin found is returned only to the origin that
    issued its Challenge, which learns its sender tag, and skipped for any other.
    Either is held for :data:`_zones.REDEMPTION_GRACE` after it was first found so,
    then dropped, so a withdrawal that never lands stops blocking its terms (mpp-rs).
    One a caller with other terms found settled (``settled_found``) is kept for
    that origin with no time limit.
    Failing those, and unless ``other_terms`` is false, a sent withdrawal for other
    terms to the same recipient and route holds this Challenge back
    (:meth:`_other_terms_zone_withdrawal`). With ``any_origin``, a settlement kept for its
    issuing origin is returned whatever ``origin`` is. Without ``start_hold``, as for a
    fee quote, finding one for other terms doesn't start its hold.

    Raises:
        ZoneSettlementPendingError: If a withdrawal for these terms returned its
            credential after its Challenge expired and that Challenge can still be
            redeemed: the server may have accepted or refused it, so neither sending it
            again nor withdrawing again is safe. The error names the Challenge the
            withdrawal paid, whose retry gets its credential.
    """
    key = _zone_withdrawal_key(challenge)
    if key in self._zone_withdrawals:
        return key
    terms = _zone_terms(challenge, zone_id)
    if terms is None:
        if not other_terms:
            return None
        return self._other_terms_zone_withdrawal(challenge, zone_id, terms, origin)
    same_terms = [
        (earlier_key, task, state)
        for earlier_key, (task, state) in self._zone_withdrawals.items()
        if state.terms == terms
    ]
    # A Challenge that resumed a withdrawal before retries it again: its own attempt
    # counts as a waiter, so ``wanted`` can't tell it apart, and another withdrawal
    # with these terms doesn't stand in its way.
    for earlier_key, _, state in same_terms:
        if challenge.id in state.resumed_by:
            # Known settled, it waits for its issuing origin however long it takes.
            if _zone_hold_over(state) and not state.settled_found:
                del self._zone_withdrawals[earlier_key]
                continue
            # Settled and kept for the issuing origin, which alone learns its sender
            # tag: any other caller is told it settled, and pays nothing again for this
            # Challenge, which it resumed.
            if (
                (state.settled_late or state.settled_found)
                and not any_origin
                and (origin is None or origin != state.origin)
            ):
                earlier = state.challenge
                assert earlier is not None
                raise ZoneSettlementPendingError(
                    challenge_id=earlier.id,
                    zone_id=zone_id,
                    challenge=earlier,
                    redeemed_late=True,
                    redeemable=False,
                )
            return earlier_key
    for earlier_key, task, state in same_terms:
        # The loop above may have forgotten it already.
        if earlier_key not in self._zone_withdrawals:
            continue
        earlier = state.challenge
        assert earlier is not None
        if _client._zone_past_redemption(earlier.expires):
            # Held for the grace with its outcome still unresolved: forgotten, so these
            # terms pay again. One known settled waits for its issuing origin.
            if _zone_hold_over(state) and not state.settled_found:
                del self._zone_withdrawals[earlier_key]
                continue
            # Settled, found by a caller of another origin or with other terms: kept for
            # the issuing origin.
            if state.settled_late or state.settled_found:
                if any_origin or (origin is not None and origin == state.origin):
                    return earlier_key
                continue
            # Sent with its outcome unknown: it may have paid, so it is resolved
            # before anything is withdrawn again.
            if state.sent and not state.redeemed_late:
                return earlier_key
            # Never sent (its transaction is no longer valid), or settled with its
            # credential returned: no server accepts its credential any more, so it
            # can't pay this Challenge.
            del self._zone_withdrawals[earlier_key]
            continue
        if state.redeemed_late:
            raise ZoneSettlementPendingError(
                challenge_id=earlier.id,
                sender_tags=_zone_sender_tags(task, state),
                zone_id=zone_id,
                challenge=earlier,
                redeemed_late=True,
            )
        # ``wanted`` is true while any caller still awaits the withdrawal: it is
        # another payment in flight, not one this Challenge retries.
        if not state.wanted():
            return earlier_key
    if not other_terms:
        return None
    return self._other_terms_zone_withdrawal(
        challenge, zone_id, terms, origin, start_hold=start_hold
    )


def _other_terms_zone_withdrawal(
    self: TempoMethod,
    challenge: Challenge,
    zone_id: int,
    terms: str | None,
    origin: str | None,
    *,
    start_hold: bool = True,
) -> str | None:
    """Return the key of a sent withdrawal for other terms to the same recipient and
    route whose Challenge can no longer be redeemed and whose outcome is unknown, if
    any.

    A retry whose Challenge changed terms (amount, metadata, digest) is still the same
    payment to the same recipient, so it never withdraws while an earlier withdrawal
    to that recipient may have paid (mpp-rs). One that another caller still waits on
    is another payment in flight, and one to another recipient, for another route
    (``_mppx_scope``, such as another resource or invoice), or issued by another
    known origin, is another payment. One never sent moved nothing. One whose late
    settlement is kept for the origin that issued its Challenge is returned to a
    caller of that origin, which learns its sender tag once, and skipped for any
    other. One whose late credential was returned holds this Challenge back until its
    redemption window ends. The key returned is looked up by
    :meth:`_create_zone_credential`, which never resumes it for this Challenge: it
    reports its settlement, or pays afresh once it bounced; a caller that can't resume
    it is only told its outcome, which stays for the issuing origin. One found settled
    so (``settled_found``) is returned to a caller of that origin with no time limit,
    and skipped for any other. Once its Challenge can no
    longer be redeemed, it holds other terms back for :data:`_zones.REDEMPTION_GRACE`
    from the first time other terms find it (``other_terms_since``), its own timer:
    the withdrawal is kept, so its own terms keep failing closed until its outcome is
    known, and one whose receipt can't be read is still held only for its bounded
    hold.

    Raises:
        ZoneSettlementPendingError: If such a withdrawal's Challenge can still be
            redeemed: retrying with that Challenge gets its credential, or its late
            credential (``redeemed_late``) may still be accepted or refused.
    """
    recipient = challenge.request.get("recipient")
    if not isinstance(recipient, str):
        return None
    route = _zone_route(challenge)
    for earlier_key, (task, state) in list(self._zone_withdrawals.items()):
        earlier = state.challenge
        if earlier is None or (terms is not None and state.terms == terms):
            continue
        earlier_recipient = earlier.request.get("recipient")
        if not isinstance(earlier_recipient, str) or earlier_recipient.lower() != (
            recipient.lower()
        ):
            continue
        # Another server (realm) or route is another payment, even when the origin is
        # unknown, as for MCP tool calls.
        if earlier.realm != challenge.realm or _zone_route(earlier) != route:
            continue
        if origin is not None and state.origin is not None and origin != state.origin:
            continue
        trusted = origin is not None and origin == state.origin
        if state.settled_late:
            # Its settlement report reached no caller of the issuing origin, so it is
            # kept for one: a caller of that origin gets it once, as for its own terms.
            if trusted and not _zone_hold_over(state):
                return earlier_key
            continue
        if state.settled_found:
            # Known to have paid, so the issuing origin is told so however long it
            # takes to return; another caller was already told and pays afresh.
            if trusted:
                return earlier_key
            continue
        if state.redeemed_late:
            # Its credential was returned after its Challenge expired, and its server
            # may still accept or refuse it, so these terms fail closed until its
            # redemption window ends, as its own terms do (mppx).
            if _client._zone_past_redemption(earlier.expires):
                continue
            raise ZoneSettlementPendingError(
                challenge_id=earlier.id,
                sender_tags=_zone_sender_tags(task, state) if trusted else None,
                zone_id=zone_id,
                challenge=earlier,
                redeemed_late=True,
            )
        if not state.sent:
            continue
        # A caller still waiting on it, even past its redemption window, makes it
        # another payment in flight: its lookup and report are that caller's.
        if state.wanted():
            continue
        if _client._zone_past_redemption(earlier.expires):
            if _zone_hold_over(state):
                continue
            # Bounded by its own timer, which its own terms never read, so they keep
            # failing closed while other terms pay again once it ends.
            now = _client.time.time()
            if state.other_terms_since is None:
                # A fee quote only looks: the hold starts when a payment finds it.
                if start_hold:
                    state.other_terms_since = now
            elif now >= state.other_terms_since + _zones.REDEMPTION_GRACE:
                continue
            return earlier_key
        raise ZoneSettlementPendingError(
            challenge_id=earlier.id,
            sender_tags=_zone_sender_tags(task, state) if trusted else None,
            zone_id=zone_id,
            challenge=earlier,
        )
    return None


def _late_zone_withdrawal(self: TempoMethod, credential: Credential) -> str | None:
    """Return the key of the kept withdrawal whose credential is ``credential`` and
    was returned after its Challenge expired, if any."""
    payload = credential.payload
    if not isinstance(payload, dict) or payload.get("type") != "zone":
        return None
    sender_tag = payload.get("senderTag")
    for key, (_, state) in self._zone_withdrawals.items():
        if (
            state.redeemed_late
            and state.challenge is not None
            and state.challenge.id == credential.challenge.id
            and state.sender_tag == sender_tag
        ):
            return key
    return None


async def _resolve_unredeemable_zone_withdrawal(
    self: TempoMethod,
    challenge: Challenge,
    zone_id: int,
    key: str,
    task: asyncio.Task[_ZoneWithdrawal],
    state: _ZoneSend,
    *,
    trusted: bool,
    bystander: bool = False,
    origin: str | None,
    wanted: Callable[[], bool],
    on_submission: Callable[[str], None] | None,
    pay_from_zone: bool = True,
) -> Credential | None:
    """Settle the outcome of a kept withdrawal whose Challenge can no longer be
    redeemed, before ``challenge`` pays anything.

    Expiry doesn't prove the withdrawal paid nothing, so it is looked up once. If it
    bounced, or its transaction reverted, it paid nothing and is forgotten, so
    ``challenge`` pays afresh when it still can. If it settled, it paid the merchant:
    it is reported once, to the caller whose lookup found it, so the payment can be
    reconciled instead of paid twice, and other callers pay afresh when they can.
    Found by a caller of the issuing origin, it is forgotten; found by one of another
    origin, it is kept until the issuing origin returns and learns its sender tag.
    Otherwise (its receipt is missing or can't be read, or its settlement can't be
    read) its outcome stays unknown and every retry fails closed. A missing or
    unreadable receipt holds it for :data:`_zones.REDEMPTION_GRACE` from the first
    such lookup, as a late settlement found by another origin does; after that it is
    forgotten and the terms pay again (mpp-rs).

    ``trusted`` is whether the caller's origin may resume the withdrawal (the server
    that issued its Challenge). Any other caller learns no sender tag: an outcome that
    can't be read reaches it as a bare :class:`~mpp.errors.ZoneSettlementPendingError`.
    ``bystander`` is such a caller with other terms: it is told the outcome, but
    changes nothing kept for the issuing origin, so it starts no hold and a settlement
    it finds is still reported, with its sender tag, to that origin
    (``settled_found``).

    Without ``pay_from_zone``, the Zone doesn't pay ``challenge``: where it would be paid
    afresh from the Zone, ``None`` is returned instead, so the caller pays it on Tempo.

    Raises:
        ZoneSettlementPendingError: If the withdrawal settled (``redeemed_late``), or
            its outcome can't be read.
        PaymentOutcomeUnknownError: If a trusted caller's withdrawal was sent but its
            receipt can't be read.
        ZoneWithdrawalBouncedError: If it bounced and ``challenge`` can't be paid
            afresh (it is the bounced withdrawal's own, or can't settle in time).
    """
    assert self.zone is not None
    zone = self.zone
    earlier = state.challenge
    assert earlier is not None

    def can_pay_afresh() -> bool:
        return earlier.id != challenge.id and (
            not pay_from_zone
            or _client._zone_settles_before_expiry(challenge.expires, zone.settlement_timeout)
        )

    async def pay_afresh() -> Credential | None:
        if not pay_from_zone:
            return None
        return await self._create_zone_credential(
            challenge, zone_id, origin=origin, wanted=wanted, on_submission=on_submission
        )

    def report(sender_tag: str | None) -> ZoneSettlementPendingError:
        return ZoneSettlementPendingError(
            challenge_id=earlier.id,
            sender_tag=sender_tag,
            zone_id=zone_id,
            challenge=earlier,
            redeemed_late=True,
            redeemable=False,
        )

    if state.settled_late or state.settled_found:
        # Found settled and reported to a caller of another origin, or one with other
        # terms. The issuing origin learns its kept sender tag once, with no new lookup;
        # any other caller pays afresh when it can.
        entry = self._zone_withdrawals.get(key)
        if trusted and entry is not None and entry[1] is state:
            # With every caller gone, it stays for the next one.
            if not wanted():
                raise report(None)
            del self._zone_withdrawals[key]
            raise report(state.sender_tag)
        if can_pay_afresh():
            return await pay_afresh()
        raise report(None)
    try:
        task, settled = await self._look_up_unredeemable_zone_withdrawal(
            earlier, zone_id, key, task, state
        )
    except ZoneWithdrawalBouncedError:
        if not can_pay_afresh():
            if trusted:
                raise
            raise ZoneSettlementPendingError(
                challenge_id=earlier.id, zone_id=zone_id, challenge=earlier
            ) from None
        return await pay_afresh()
    except (ZoneSettlementPendingError, PaymentOutcomeUnknownError) as error:
        # A receipt that can't be read proves nothing either way, so the terms stay
        # blocked only for a bounded hold, not for the life of the method.
        if isinstance(error, PaymentOutcomeUnknownError) and not bystander:
            _hold_zone_withdrawal(state)
        if trusted:
            raise
        raise ZoneSettlementPendingError(
            challenge_id=earlier.id, zone_id=zone_id, challenge=earlier
        ) from None
    if settled is None:
        # Its transaction reverted, or can no longer be included: it moved nothing
        # and is forgotten.
        return await pay_afresh()
    # Concurrent callers share the lookup, so only the one whose lookup still holds the
    # entry reports the settlement, in the same step the lookup returns in with no await
    # between. A caller of the issuing origin forgets it; one of another origin keeps it,
    # untagged, for the issuing origin. Every other caller pays afresh when it can, as it
    # would after the report.
    sender_tag = settled.payload["senderTag"]
    entry = self._zone_withdrawals.get(key)
    current = entry is not None and entry[0] is task
    if current and trusted and wanted():
        del self._zone_withdrawals[key]
        raise report(sender_tag)
    # Left for the issuing origin, whose retry finds it settled, with its sender tag.
    # One issued with no known origin has no caller to learn it, so it is kept only
    # for the bounded hold below.
    if current and bystander and state.origin is not None:
        # Recorded only once a caller is told: with every caller gone, the next one
        # looks it up again.
        if wanted():
            state.settled_found = True
            state.sender_tag = sender_tag
            # Its outcome is known now, so a hold an unreadable receipt started earlier
            # no longer forgets it.
            state.held_since = None
        raise report(None)
    # Its report reaches no caller of the issuing origin now (every one was cancelled,
    # or the caller is of another origin), so it is kept, untagged, until one returns.
    if current and not state.settled_late:
        state.settled_late = True
        _hold_zone_withdrawal(state)
        state.sender_tag = sender_tag
        raise report(None)
    if can_pay_afresh():
        return await pay_afresh()
    raise report(sender_tag if trusted else None)


async def _look_up_unredeemable_zone_withdrawal(
    self: TempoMethod,
    challenge: Challenge,
    zone_id: int,
    key: str,
    task: asyncio.Task[_ZoneWithdrawal],
    state: _ZoneSend,
) -> tuple[asyncio.Task[_ZoneWithdrawal], Credential | None]:
    """Look up whether a kept withdrawal for the unredeemable ``challenge`` settled.

    A withdrawal whose send outcome was never read (its task was cancelled, or failed,
    after the transaction was sent), or is still not read after a short wait, is first
    read from its transaction's receipt on the Zone and kept as read, so its settlement
    is looked up like any other. Returns the task kept for it with the settled
    credential, or ``None`` when its transaction moved nothing, in which case it is
    forgotten.

    Raises:
        PaymentOutcomeUnknownError: If its receipt can't be read, or its send is still
            waiting and its transaction hash is unknown.
        ZoneSettlementPendingError: If its settlement can't be read.
        ZoneWithdrawalBouncedError: If it bounced.
    """
    # A send still waiting on the Zone's response holds no deadline once the Challenge
    # can no longer be redeemed, so it is waited on only briefly. Its transaction's
    # receipt is then read by hash instead, as for a send whose outcome was never read.
    if not task.done():
        await asyncio.wait({task}, timeout=_client._ZONE_LATE_TAG_LOOKUP)
    running = not task.done()
    if running and (state.tx_hash is None or state.sender is None):
        raise PaymentOutcomeUnknownError(
            challenge,
            _client.TransactionError(
                "Zone withdrawal is still being sent, so its outcome is unknown."
            ),
            transaction_hash=state.tx_hash,
        )
    if running or task.cancelled() or task.exception() is not None:
        withdrawal = await self._look_up_zone_withdrawal(challenge, state)
        entry = self._zone_withdrawals.get(key)
        if withdrawal is None:
            if entry is not None and entry[0] is task:
                del self._zone_withdrawals[key]
            return task, None
        found = asyncio.ensure_future(_zone_withdrawal_read(withdrawal))
        if entry is not None and entry[0] is task:
            self._zone_withdrawals[key] = (found, state)
        task = found
    settled = await self._settle_zone_withdrawal(
        challenge, zone_id, key, task, state, lambda: False
    )
    return task, settled


async def _look_up_zone_withdrawal(
    self: TempoMethod, challenge: Challenge, state: _ZoneSend
) -> _ZoneWithdrawal | None:
    """Read a sent withdrawal from its transaction's receipt on the Zone, or return
    ``None`` when the transaction reverted, and so moved nothing.

    A missing receipt never proves the transaction moved nothing: the node answering
    may not have seen the block that included it yet.

    Raises:
        PaymentOutcomeUnknownError: If the receipt can't be read or is missing, or names
            neither the outbox's event nor a block to derive the sender tag from.
    """
    assert self.zone is not None
    zone = self.zone
    tx_hash = state.tx_hash
    sender = state.sender
    rpc: dict[str, Any] = {} if zone.http_client is None else {"client": zone.http_client}
    receipt: object = None
    cause: Exception | None = None
    if tx_hash is not None and sender is not None:
        try:
            receipt = await asyncio.wait_for(
                _client._rpc_call(zone.rpc_url, "eth_getTransactionReceipt", [tx_hash], **rpc),
                _client._ZONE_LATE_TAG_LOOKUP,
            )
        except Exception as error:
            cause = error
    if sender is None or not is_dict(receipt):
        raise PaymentOutcomeUnknownError(
            challenge,
            _client.TransactionError(
                f"Zone withdrawal transaction {tx_hash} was sent, but its receipt "
                "could not be read from the Zone."
            ),
            transaction_hash=tx_hash,
        ) from cause
    receipt_hash = receipt.get("transactionHash")
    receipt_hash = receipt_hash if isinstance(receipt_hash, str) else tx_hash
    assert receipt_hash is not None
    if receipt.get("status") == "0x0":
        return None
    withdrawal = _zone_withdrawal_from_receipt(receipt, sender, receipt_hash)
    if withdrawal is None:
        raise PaymentOutcomeUnknownError(
            challenge,
            _client.TransactionError(
                "Zone withdrawal request did not emit WithdrawalRequested, and its receipt "
                "names no block to derive its sender tag from."
            ),
            transaction_hash=receipt_hash,
        )
    return withdrawal


# Imported last: mpp.methods.tempo.client imports this module while it loads, so
# these resolve whichever module Python loads first.
from mpp.methods.tempo import client as _client  # noqa: E402
from mpp.methods.tempo._client_zone import (  # noqa: E402
    _hold_zone_withdrawal,
    _zone_hold_over,
    _zone_route,
    _zone_sender_tags,
    _zone_terms,
    _zone_withdrawal_from_receipt,
    _zone_withdrawal_key,
    _zone_withdrawal_read,
    _ZoneSend,
    _ZoneWithdrawal,
)
