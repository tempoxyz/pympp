"""Aggregate in-flight fee exposure for locally sponsored Tempo charges.

A sponsor's reservations live in one JSON document per ``(chain, sponsor)`` in a
:class:`~mpp.store.AtomicStore` shared by every process using the sponsor::

    {"reservations": {<id>: {"expiresAt", "fee", "leaseUntil", "owner", "phase",
                             "transactionHash"}}, "version": 1}

Times are Unix milliseconds and ``fee`` is a decimal string.
"""

from __future__ import annotations

import asyncio
import json
import uuid
import weakref
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from typing import Any, Final, Literal, TypeVar

from mpp._time import now_ms as _now_ms
from mpp._typing import is_dict
from mpp.errors import InternalPaymentError, VerificationError
from mpp.methods.tempo.fee_payer_policy import (
    _max_policy_total_fee,  # pyright: ignore[reportPrivateUsage]
)
from mpp.store import AtomicStore, Change, MemoryStore, UpdateConflictError

_INITIAL_POLL_INTERVAL_MS: Final = 10
_MAX_POLL_INTERVAL_MS: Final = 250
_PREPARED_LEASE_MS: Final = 30_000
# Waiters share receipt lookups: each pending transaction has at most one lookup
# in flight per process, and is looked up again only an interval after the last
# one finished, with a bounded number of lookups at a time.
_RECEIPT_CHECK_INTERVAL_MS: Final = 1_000
_MAX_CONCURRENT_RECEIPT_CHECKS: Final = 8

_receipt_checked_at: dict[tuple[str, str], int] = {}
_receipt_checks_in_flight: set[tuple[str, str]] = set()
# A contended semaphore references its loop, so the semaphore is held weakly: it
# lives only while waiters use it, and a closed loop is never kept alive by it.
_receipt_lookups: weakref.WeakValueDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakValueDictionary()
)
_process_store: MemoryStore | None = None


def _receipt_lookup_slots() -> asyncio.Semaphore:
    """Return the receipt lookup limit shared by every waiter on this event loop."""
    loop = asyncio.get_running_loop()
    slots = _receipt_lookups.get(loop)
    if slots is None:
        slots = _receipt_lookups[loop] = asyncio.Semaphore(_MAX_CONCURRENT_RECEIPT_CHECKS)
    return slots


def process_store() -> MemoryStore:
    """Return the in-process store shared by every charge without a shared one."""
    global _process_store
    if _process_store is None:
        _process_store = MemoryStore()
    return _process_store


@dataclass(frozen=True, slots=True, kw_only=True)
class SponsorBudget:
    """Caps the fees a local fee payer has in flight across every charge using it.

    A sponsored charge reserves its declared fee (gas limit times max fee per
    gas) before broadcast and waits, until its challenge or transaction
    expires, while the sponsor is at capacity. A broadcast whose outcome is
    unknown stays reserved until a receipt is observed or it expires.
    """

    max_in_flight_reservations: int = 100
    """Maximum number of sponsored transactions awaiting a terminal receipt."""
    max_in_flight_total_fee: int = _max_policy_total_fee() * 10
    """Maximum aggregate declared fee, in attodollars, of those transactions (default: 10
    times the largest per-transaction fee budget the sponsor policy allows)."""
    store: AtomicStore | None = None
    """Store shared by every process using the sponsor (default: the charge store)."""

    def __post_init__(self) -> None:
        reservations = self.max_in_flight_reservations
        if isinstance(reservations, bool) or not isinstance(reservations, int) or reservations < 1:
            raise ValueError("max_in_flight_reservations must be a positive integer")
        total_fee = self.max_in_flight_total_fee
        if isinstance(total_fee, bool) or not isinstance(total_fee, int) or total_fee < 1:
            raise ValueError("max_in_flight_total_fee must be a positive integer")
        if self.store is not None and not isinstance(self.store, AtomicStore):
            raise TypeError("SponsorBudget.store must be an AtomicStore (with update)")


@dataclass(frozen=True, slots=True)
class Reservation:
    """A reservation's location; ``owner`` fences stale workers.

    ``waited`` is true when admission had to wait for capacity, so chain
    state may have changed since the caller last checked the transaction.
    """

    key: str
    id: str
    owner: str
    waited: bool = False


IsSettled = Callable[[str], Awaitable[bool]]
_R = TypeVar("_R")


def _key(chain_id: int, sponsor: str) -> str:
    # Exposure belongs to the sponsor, so the key is never tenant-specific.
    return f"mpp:charge:sponsor-budget:{chain_id}:{sponsor.lower()}"


def _decode(raw: Any) -> dict[str, Any] | None:
    """Return the stored reservations, empty when absent, or ``None`` when incompatible."""
    if raw is None:
        return {}
    try:
        state = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if not is_dict(state) or state.get("version") != 1:
        return None
    reservations = state.get("reservations")
    return reservations if is_dict(reservations) else None


async def _update(
    store: AtomicStore,
    key: str,
    change: Callable[[dict[str, Any] | None], tuple[_R, dict[str, Any] | None]],
) -> _R:
    """Apply ``change`` atomically; it returns a result and the new reservations, if any."""

    def apply(raw: Any | None) -> Change[_R]:
        result, reservations = change(_decode(raw.decode() if isinstance(raw, bytes) else raw))
        if reservations is None:
            return Change.noop(result)
        if not reservations:
            return Change.delete(result)
        return Change.set(
            json.dumps({"reservations": reservations, "version": 1}, sort_keys=True), result
        )

    try:
        return await store.update(key, apply)
    except UpdateConflictError as error:
        raise InternalPaymentError() from error


async def _mutate_owned(
    store: AtomicStore,
    reservation: Reservation,
    mutate: Callable[[dict[str, Any]], dict[str, Any] | None],
    unless: Callable[[dict[str, Any]], bool] | None = None,
) -> bool:
    def change(current: dict[str, Any] | None) -> tuple[bool, dict[str, Any] | None]:
        entry = (current or {}).get(reservation.id)
        if not is_dict(entry) or entry.get("owner") != reservation.owner:
            return False, None
        if unless is not None and unless(entry):
            return False, None
        assert current is not None
        reservations = dict(current)
        updated = mutate(entry)
        if updated is None:
            del reservations[reservation.id]
        else:
            reservations[reservation.id] = updated
        return True, reservations

    return await _update(store, reservation.key, change)


async def transition(
    store: AtomicStore,
    reservation: Reservation,
    phase: Literal["broadcasting", "pending"],
) -> bool:
    """Advance a reservation; return ``False`` when the caller no longer owns it."""
    return await _mutate_owned(store, reservation, lambda entry: {**entry, "phase": phase})


async def release(store: AtomicStore, reservation: Reservation) -> bool:
    """Release a reservation only while the caller still owns it."""
    return await _mutate_owned(store, reservation, lambda _: None)


async def _resume(  # pyright: ignore[reportUnusedFunction]
    store: AtomicStore, *, chain_id: int, sponsor: str, transaction_hash: str
) -> Reservation | None:
    """Take over the pending reservation an earlier broadcast of ``transaction_hash`` left,
    whose outcome is unknown, for a new owner; ``None`` when there is none (mppx
    ``SponsorBudget.reserve`` with ``resume``)."""
    reservation = Reservation(_key(chain_id, sponsor), transaction_hash.lower(), str(uuid.uuid4()))

    def change(current: dict[str, Any] | None) -> tuple[bool, dict[str, Any] | None]:
        entry = (current or {}).get(reservation.id)
        if not is_dict(entry) or entry.get("phase") != "pending":
            return False, None
        assert current is not None
        return True, {**current, reservation.id: {**entry, "owner": reservation.owner}}

    return reservation if await _update(store, reservation.key, change) else None


def _is_stale(entry: dict[str, Any], now: int) -> bool:
    return entry["expiresAt"] <= now or (
        entry["phase"] == "prepared" and entry["leaseUntil"] <= now
    )


async def _reconcile(store: AtomicStore, key: str, is_settled: IsSettled) -> None:
    """Release expired reservations, stale prepared leases and settled broadcasts."""
    raw = await store.get(key)
    current = _decode(raw.decode() if isinstance(raw, bytes) else raw)
    if not current:
        return
    now = _now_ms()
    for checked, at in list(_receipt_checked_at.items()):
        if at + _RECEIPT_CHECK_INTERVAL_MS <= now:
            del _receipt_checked_at[checked]
    lookups = _receipt_lookup_slots()

    async def reconcile_one(id: str, entry: dict[str, Any]) -> None:
        reservation = Reservation(key, id, entry["owner"])
        if _is_stale(entry, now):
            # The snapshot may be old: release only while the entry is still
            # stale, never one its owner has since moved on to broadcasting.
            await _mutate_owned(
                store, reservation, lambda _: None, unless=lambda e: not _is_stale(e, now)
            )
            return
        # A broadcasting owner normally publishes its outcome itself, so its
        # transaction is looked up only once the owner outlived its lease (it
        # may have crashed before moving it to pending). A receipt means the
        # transaction settled, so releasing it is safe in either phase.
        if entry["phase"] == "broadcasting" and entry["leaseUntil"] > now:
            return
        if entry["phase"] not in ("broadcasting", "pending"):
            return
        checked = (key, id)
        if checked in _receipt_checks_in_flight or checked in _receipt_checked_at:
            return
        _receipt_checks_in_flight.add(checked)
        try:
            async with lookups:
                settled = await is_settled(entry["transactionHash"])
            _receipt_checked_at[checked] = _now_ms()
        except Exception:
            _receipt_checked_at[checked] = _now_ms()
            return
        finally:
            _receipt_checks_in_flight.discard(checked)
        if settled:
            await _mutate_owned(
                store,
                reservation,
                lambda _: None,
                unless=lambda e: e["phase"] not in ("broadcasting", "pending"),
            )

    await asyncio.gather(*(reconcile_one(id, entry) for id, entry in current.items()))


async def reserve(
    store: AtomicStore,
    budget: SponsorBudget,
    *,
    chain_id: int,
    sponsor: str,
    transaction_hash: str,
    fee: int,
    expires_at: int,
    wait_until: int,
    is_settled: IsSettled,
) -> Reservation:
    """Reserve ``fee`` against the sponsor's budget, waiting (without writing) for room.

    Raises:
        VerificationError: When the fee can never fit or no room frees up
            before ``wait_until``.
        InternalPaymentError: When the store holds incompatible state, or the
            transaction already has a reservation (an earlier attempt may
            have broadcast it, so the client must not be asked to pay again).
    """
    if fee > budget.max_in_flight_total_fee:
        raise VerificationError("Sponsored transaction fee exceeds the aggregate sponsor budget")
    key = _key(chain_id, sponsor)
    reservation = Reservation(key, transaction_hash.lower(), str(uuid.uuid4()))
    poll_interval = _INITIAL_POLL_INTERVAL_MS
    waited = False
    # Reconciliation runs alongside admission: a slow receipt lookup must not
    # hold back a waiter after another one already freed its capacity.
    reconciling: asyncio.Future[None] | None = None
    try:
        while True:
            now = _now_ms()
            if now >= wait_until:
                raise VerificationError(
                    "Sponsored transaction expired while waiting for sponsor budget"
                )

            def change(current: dict[str, Any] | None) -> tuple[str, dict[str, Any] | None]:
                if current is None:
                    return "invalid", None
                existing = current.get(reservation.id)
                if existing is not None:
                    if not _is_stale(existing, _now_ms()):
                        return "duplicate", None
                    # An earlier attempt left this entry behind (its release
                    # failed): drop it in this same write so it never blocks a
                    # retry of the same transaction.
                    current = {k: v for k, v in current.items() if k != reservation.id}
                total = sum(int(entry["fee"]) for entry in current.values())
                if (
                    len(current) >= budget.max_in_flight_reservations
                    or total + fee > budget.max_in_flight_total_fee
                ):
                    return "wait", None
                return "reserved", {
                    **current,
                    reservation.id: {
                        "expiresAt": expires_at,
                        "fee": str(fee),
                        # Reconciliation can be slow: start the lease from the
                        # time of the write, not of the loop's first check.
                        "leaseUntil": min(expires_at, _now_ms() + _PREPARED_LEASE_MS),
                        "owner": reservation.owner,
                        "phase": "prepared",
                        "transactionHash": transaction_hash,
                    },
                }

            match await _update(store, key, change):
                case "reserved":
                    return replace(reservation, waited=waited)
                case "invalid":
                    raise InternalPaymentError() from RuntimeError(
                        "Sponsor budget store contains incompatible state"
                    )
                case "duplicate":
                    raise InternalPaymentError() from RuntimeError(
                        "Sponsored transaction already has a budget reservation"
                    )
                case _:
                    pass
            # At capacity: release what has settled or expired in the background,
            # and retry admission on every poll rather than after the whole batch.
            if reconciling is not None and reconciling.done():
                finished, reconciling = reconciling, None
                if not finished.cancelled() and (error := finished.exception()) is not None:
                    raise error
            if reconciling is None:
                reconciling = asyncio.ensure_future(_reconcile(store, key, is_settled))
            waited = True
            await asyncio.sleep(max(0, min(poll_interval, wait_until - _now_ms())) / 1000)
            poll_interval = min(poll_interval * 2, _MAX_POLL_INTERVAL_MS)
    finally:
        if reconciling is not None:
            if reconciling.done():
                if not reconciling.cancelled():
                    reconciling.exception()
            else:
                reconciling.cancel()
