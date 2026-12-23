"""Tests for the aggregate in-flight sponsor budget of Tempo charges."""

from __future__ import annotations

import asyncio
import gc
import json
import time
import weakref
from dataclasses import replace

import pytest

from mpp.errors import InternalPaymentError, VerificationError
from mpp.methods.tempo import SponsorBudget, fee_payer_policy
from mpp.methods.tempo import sponsor_budget as budget_module
from mpp.store import AtomicStore, Change, MemoryStore

SPONSOR = "0x00000000000000000000000000000000000000Aa"
CHAIN_ID = 42431
KEY = f"mpp:charge:sponsor-budget:{CHAIN_ID}:{SPONSOR.lower()}"


@pytest.fixture(autouse=True)
def _clear_receipt_checks() -> None:
    clear_receipt_checks()


def clear_receipt_checks() -> None:
    budget_module._receipt_checked_at.clear()
    budget_module._receipt_checks_in_flight.clear()


async def never_settled(_tx_hash: str) -> bool:
    return False


async def reserve(
    store: AtomicStore,
    budget: SponsorBudget,
    tx_hash: str,
    *,
    fee: int = 1,
    expires_in_ms: int = 60_000,
    wait_ms: int = 60_000,
    is_settled: budget_module.IsSettled = never_settled,
) -> budget_module.Reservation:
    now = int(time.time() * 1000)
    return await budget_module.reserve(
        store,
        budget,
        chain_id=CHAIN_ID,
        sponsor=SPONSOR,
        transaction_hash=tx_hash,
        fee=fee,
        expires_at=now + expires_in_ms,
        wait_until=now + wait_ms,
        is_settled=is_settled,
    )


async def reservations(store: MemoryStore) -> dict:
    raw = await store.get(KEY)
    return {} if raw is None else json.loads(raw)["reservations"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_in_flight_reservations": 0},
        {"max_in_flight_reservations": True},
        {"max_in_flight_total_fee": 0},
        {"max_in_flight_total_fee": float("nan")},
        {"max_in_flight_total_fee": 1.5},
        {"max_in_flight_total_fee": True},
    ],
)
def test_rejects_invalid_config(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        SponsorBudget(**kwargs)


def test_rejects_a_store_without_update() -> None:
    class PlainStore:
        async def get(self, key):
            return None

        async def put(self, key, value, *, ttl_ms=None):
            pass

        async def delete(self, key):
            pass

    with pytest.raises(TypeError, match="AtomicStore"):
        SponsorBudget(store=PlainStore())  # type: ignore[arg-type]


def test_defaults_to_ten_times_the_policy_fee_cap() -> None:
    # Ten key authorization transactions at the largest fee budget the policy allows.
    budget = SponsorBudget()
    assert budget.max_in_flight_reservations == 100
    assert budget.max_in_flight_total_fee == 3_750_000_000_000_000_000


async def _swap_through_update(store: AtomicStore) -> None:
    def swap(expected: object, value: str | None):
        def apply(current: object) -> Change[bool]:
            if isinstance(current, bytes):
                current = current.decode()
            if current != expected:
                return Change.noop(False)
            return Change.delete(True) if value is None else Change.set(value, True)

        return apply

    assert await store.update("k", swap(None, "a"))
    assert not await store.update("k", swap(None, "b"))
    assert not await store.update("k", swap("b", "c"))
    assert await store.update("k", swap("a", "c"))
    assert await store.update("k", swap("c", None))
    assert await store.get("k") is None


def test_default_covers_a_chain_without_a_policy_when_chain_zero_has_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    small = replace(fee_payer_policy.DEFAULT_POLICY, max_total_fee=1)
    monkeypatch.setattr(
        fee_payer_policy, "POLICY_BY_CHAIN_ID", {0: small, fee_payer_policy.CHAIN_ID: small}
    )
    unregistered = fee_payer_policy.get_policy(7, has_key_authorization=True)
    assert fee_payer_policy._max_policy_total_fee() == unregistered.max_total_fee


@pytest.mark.asyncio
async def test_memory_store_update() -> None:
    store = MemoryStore()
    assert isinstance(store, AtomicStore)
    await _swap_through_update(store)


@pytest.mark.asyncio
async def test_sqlite_store_update() -> None:
    pytest.importorskip("aiosqlite")
    from mpp.stores.sqlite import SQLiteStore

    async with await SQLiteStore.create(":memory:") as store:
        assert isinstance(store, AtomicStore)
        await _swap_through_update(store)


@pytest.mark.asyncio
async def test_fee_above_the_budget_is_refused() -> None:
    with pytest.raises(VerificationError, match="exceeds the aggregate sponsor budget"):
        await reserve(MemoryStore(), SponsorBudget(max_in_flight_total_fee=10), "0x01", fee=11)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "budget",
    [SponsorBudget(max_in_flight_reservations=1), SponsorBudget(max_in_flight_total_fee=15)],
)
async def test_waits_for_capacity_until_deadline(budget: SponsorBudget) -> None:
    store = MemoryStore()
    await reserve(store, budget, "0x01", fee=10)
    with pytest.raises(VerificationError, match="expired while waiting for sponsor budget"):
        await reserve(store, budget, "0x02", fee=10, wait_ms=50)
    assert list(await reservations(store)) == ["0x01"]


@pytest.mark.asyncio
async def test_released_capacity_admits_a_waiter() -> None:
    store = MemoryStore()
    budget = SponsorBudget(max_in_flight_reservations=1)
    first = await reserve(store, budget, "0x01")
    waiter = asyncio.create_task(reserve(store, budget, "0x02"))
    await asyncio.sleep(0.05)
    assert not waiter.done()
    assert await budget_module.release(store, first)
    second = await asyncio.wait_for(waiter, 1)
    assert list(await reservations(store)) == [second.id]
    # A sub-second wait still counts: the caller must re-simulate.
    assert (first.waited, second.waited) == (False, True)


@pytest.mark.asyncio
async def test_pending_broadcast_is_released_once_settled() -> None:
    store = MemoryStore()
    budget = SponsorBudget(max_in_flight_reservations=1)
    first = await reserve(store, budget, "0x01")
    assert await budget_module.transition(store, first, "broadcasting")
    settled = {"0x01"}

    async def is_settled(tx_hash: str) -> bool:
        return tx_hash in settled

    # A broadcasting owner has not published its outcome, so it is not reconciled.
    with pytest.raises(VerificationError, match="expired while waiting"):
        await reserve(store, budget, "0x02", wait_ms=50, is_settled=is_settled)
    assert await budget_module.transition(store, first, "pending")
    await reserve(store, budget, "0x02", is_settled=is_settled)
    assert list(await reservations(store)) == ["0x02"]


@pytest.mark.asyncio
async def test_expired_and_stale_prepared_reservations_are_released() -> None:
    store = MemoryStore()
    budget = SponsorBudget(max_in_flight_reservations=1)
    await reserve(store, budget, "0x01", expires_in_ms=0)
    await reserve(store, budget, "0x02")
    raw = await store.get(KEY)
    assert raw is not None
    state = json.loads(raw)
    state["reservations"]["0x02"]["leaseUntil"] = 0
    await store.put(KEY, json.dumps(state))
    await reserve(store, budget, "0x03")
    assert list(await reservations(store)) == ["0x03"]


@pytest.mark.asyncio
async def test_duplicate_and_foreign_owner_are_refused() -> None:
    store = MemoryStore()
    budget = SponsorBudget()
    reservation = await reserve(store, budget, "0x01")
    # An earlier attempt may have broadcast it: never a retryable 402.
    with pytest.raises(InternalPaymentError) as raised:
        await reserve(store, budget, "0x01")
    assert "already has a budget reservation" in str(raised.value.__cause__)
    stale = budget_module.Reservation(reservation.key, reservation.id, "someone-else")
    assert not await budget_module.transition(store, stale, "pending")
    assert not await budget_module.release(store, stale)
    assert await budget_module.release(store, reservation)
    assert await store.get(KEY) is None


@pytest.mark.asyncio
async def test_stale_entry_of_the_same_transaction_does_not_block_a_retry() -> None:
    store = MemoryStore()
    budget = SponsorBudget()
    # An earlier attempt whose release failed left its prepared entry behind.
    earlier = await reserve(store, budget, "0x01")
    raw = await store.get(KEY)
    assert raw is not None
    state = json.loads(raw)
    state["reservations"]["0x01"]["leaseUntil"] = 0
    await store.put(KEY, json.dumps(state))
    # The budget has room, so no reconciliation runs: the retry replaces it.
    retry = await reserve(store, budget, "0x01")
    assert retry.owner != earlier.owner
    assert (await reservations(store))["0x01"]["owner"] == retry.owner
    assert not await budget_module.release(store, earlier)
    assert await budget_module.release(store, retry)


@pytest.mark.asyncio
async def test_incompatible_state_is_refused() -> None:
    store = MemoryStore()
    await store.put(KEY, json.dumps({"version": 2}))
    with pytest.raises(InternalPaymentError) as raised:
        await reserve(store, SponsorBudget(), "0x01")
    assert "incompatible state" in str(raised.value.__cause__)


class BytesStore:
    """A conforming atomic store that returns bytes."""

    def __init__(self) -> None:
        self.data: dict[str, bytes] = {}

    async def get(self, key: str) -> bytes | None:
        await asyncio.sleep(0)
        return self.data.get(key)

    async def put(self, key: str, value: str | bytes, *, ttl_ms: float | None = None) -> None:
        self.data[key] = value.encode() if isinstance(value, str) else value

    async def delete(self, key: str) -> None:
        self.data.pop(key, None)

    async def update(self, key, fn):
        await asyncio.sleep(0)
        change = fn(self.data.get(key))
        if change.op == "set":
            await self.put(key, change.value)
        elif change.op == "delete":
            await self.delete(key)
        return change.result


@pytest.mark.asyncio
async def test_byte_returning_store_updates_existing_state() -> None:
    store = BytesStore()
    budget = SponsorBudget()
    first = await asyncio.wait_for(reserve(store, budget, "0x01"), 1)
    second = await asyncio.wait_for(reserve(store, budget, "0x02"), 1)
    assert await asyncio.wait_for(budget_module.release(store, first), 1)
    assert await asyncio.wait_for(budget_module.release(store, second), 1)
    assert store.data == {}


@pytest.mark.asyncio
async def test_sqlite_update_deleting_a_missing_key_leaves_no_transaction() -> None:
    pytest.importorskip("aiosqlite")
    from mpp.stores.sqlite import SQLiteStore

    async with await SQLiteStore.create(":memory:") as store:
        await store._db.execute(
            "INSERT INTO kv (key, value, expires_at) VALUES ('old', 'x', ?)", (time.time() - 1,)
        )
        await store._db.commit()
        assert await store.update("k", lambda _: Change.delete(True))
        assert not store._db.in_transaction


@pytest.mark.asyncio
async def test_reconcile_keeps_a_reservation_that_moved_on_since_its_snapshot() -> None:
    store = MemoryStore()
    budget = SponsorBudget()
    reservation = await reserve(store, budget, "0x01")
    raw = await store.get(KEY)
    assert raw is not None
    stale = json.loads(raw)
    stale["reservations"]["0x01"]["leaseUntil"] = 0
    # The owner moves to broadcasting after the reconciler read its snapshot.
    assert await budget_module.transition(store, reservation, "broadcasting")
    real_get = store.get

    async def snapshot_get(key: str) -> object:
        store.get = real_get  # type: ignore[method-assign]
        return json.dumps(stale)

    store.get = snapshot_get  # type: ignore[method-assign]
    await budget_module._reconcile(store, KEY, never_settled)
    assert (await reservations(store))["0x01"]["phase"] == "broadcasting"


@pytest.mark.asyncio
async def test_waiters_share_bounded_receipt_lookups() -> None:
    store = MemoryStore()
    pending = 20
    budget = SponsorBudget(max_in_flight_reservations=pending)
    for i in range(pending):
        reservation = await reserve(store, budget, f"0x{i:02x}")
        assert await budget_module.transition(store, reservation, "pending")
    clear_receipt_checks()
    calls = 0
    active = 0
    peak = 0

    async def slow_unsettled(_tx_hash: str) -> bool:
        nonlocal active, calls, peak
        calls += 1
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.01)
        active -= 1
        return False

    waiters = [
        reserve(store, budget, f"0xff{i}", wait_ms=300, is_settled=slow_unsettled) for i in range(5)
    ]
    results = await asyncio.gather(*waiters, return_exceptions=True)
    assert all(isinstance(result, VerificationError) for result in results)
    # Each pending transaction is looked up once per interval, whatever the waiters.
    assert calls == pending
    assert peak <= 8


def test_contended_receipt_lookups_do_not_retain_closed_loops() -> None:
    loops = []

    async def contend() -> None:
        loops.append(asyncio.get_running_loop())
        store = MemoryStore()
        pending = 12
        budget = SponsorBudget(max_in_flight_reservations=pending)
        for i in range(pending):
            reservation = await reserve(store, budget, f"0x{i:02x}")
            assert await budget_module.transition(store, reservation, "pending")
        clear_receipt_checks()

        async def slow_unsettled(_tx_hash: str) -> bool:
            await asyncio.sleep(0.01)
            return False

        with pytest.raises(VerificationError):
            await reserve(store, budget, "0xff", wait_ms=100, is_settled=slow_unsettled)

    for _ in range(3):
        asyncio.run(contend())
    refs = [weakref.ref(loop) for loop in loops]
    loops.clear()
    gc.collect()
    assert all(ref() is None for ref in refs)
    assert len(budget_module._receipt_lookups) == 0


async def never_answers(_tx_hash: str) -> bool:
    await asyncio.Event().wait()
    return False


@pytest.mark.asyncio
async def test_reservation_with_room_skips_receipt_lookups() -> None:
    store = MemoryStore()
    budget = SponsorBudget()
    for i in range(20):
        reservation = await reserve(store, budget, f"0x{i:02x}")
        assert await budget_module.transition(store, reservation, "pending")
    clear_receipt_checks()
    await asyncio.wait_for(reserve(store, budget, "0xff", is_settled=never_answers), 1)
    assert "0xff" in await reservations(store)


@pytest.mark.asyncio
async def test_receipt_lookups_never_outlast_the_wait_deadline() -> None:
    store = MemoryStore()
    budget = SponsorBudget(max_in_flight_reservations=1)
    reservation = await reserve(store, budget, "0x01")
    assert await budget_module.transition(store, reservation, "pending")
    with pytest.raises(VerificationError, match="expired while waiting"):
        await asyncio.wait_for(
            reserve(store, budget, "0x02", wait_ms=100, is_settled=never_answers), 2
        )


@pytest.mark.asyncio
async def test_redis_transient_errors_are_not_reported_as_unsupported() -> None:
    pytest.importorskip("redis")
    from unittest.mock import AsyncMock

    from redis.exceptions import OutOfMemoryError, ReadOnlyError, ResponseError

    from mpp.stores.redis import RedisStore

    client = AsyncMock()
    client.get.return_value = None
    for error in (
        ReadOnlyError("You can't write against a read only replica."),
        OutOfMemoryError("command not allowed when used memory > 'maxmemory'."),
        ResponseError("LOADING Redis is loading the dataset in memory"),
    ):
        client.eval.side_effect = error
        with pytest.raises(type(error)):
            await RedisStore(client).update("k", lambda _: Change.set("v"))
    client.eval.side_effect = ResponseError("unknown command 'eval', with args beginning with: ")
    with pytest.raises(NotImplementedError):
        await RedisStore(client).update("k", lambda _: Change.set("v"))


@pytest.mark.asyncio
async def test_redis_without_eval_reports_update_unsupported() -> None:
    pytest.importorskip("redis")
    from unittest.mock import AsyncMock

    from redis.exceptions import NoPermissionError

    from mpp.stores.redis import RedisStore

    client = AsyncMock()
    client.get.return_value = None
    client.eval.side_effect = NoPermissionError("no permissions to run the 'eval' command")
    with pytest.raises(NotImplementedError):
        await RedisStore(client).update("k", lambda _: Change.set("v"))


@pytest.mark.asyncio
async def test_prepared_lease_starts_after_slow_reconciliation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = MemoryStore()
    budget = SponsorBudget(max_in_flight_reservations=1)
    pending = await reserve(store, budget, "0x01")
    assert await budget_module.transition(store, pending, "pending")
    clock = [int(time.time() * 1000)]
    monkeypatch.setattr(budget_module, "_now_ms", lambda: clock[0])

    async def slow_lookup(_tx_hash: str) -> bool:
        clock[0] += 31_000
        return True

    await reserve(store, budget, "0x02", expires_in_ms=600_000, is_settled=slow_lookup)
    # The lease runs from when the reservation was written, so it is still live.
    assert (await reservations(store))["0x02"]["leaseUntil"] > clock[0]


async def _fill_with_pending(store: MemoryStore, budget: SponsorBudget, count: int) -> None:
    for i in range(count):
        reservation = await reserve(store, budget, f"0x{i:02x}")
        assert await budget_module.transition(store, reservation, "pending")
    clear_receipt_checks()


@pytest.mark.asyncio
async def test_overlapping_waiters_never_exceed_the_lookup_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Lookups outlast the interval: a later waiter must neither duplicate a
    # running lookup nor start more than the shared bound.
    monkeypatch.setattr(budget_module, "_RECEIPT_CHECK_INTERVAL_MS", 10)
    store = MemoryStore()
    pending = 10
    budget = SponsorBudget(max_in_flight_reservations=pending)
    await _fill_with_pending(store, budget, pending)
    active: dict[str, int] = {}
    peak = 0
    peak_per_hash = 0

    async def slow_unsettled(tx_hash: str) -> bool:
        nonlocal peak, peak_per_hash
        active[tx_hash] = active.get(tx_hash, 0) + 1
        peak = max(peak, sum(active.values()))
        peak_per_hash = max(peak_per_hash, active[tx_hash])
        try:
            await asyncio.sleep(0.3)
        finally:
            active[tx_hash] -= 1
        return False

    async def later_waiter() -> None:
        await asyncio.sleep(0.05)
        await reserve(store, budget, "0xfe", wait_ms=150, is_settled=slow_unsettled)

    results = await asyncio.gather(
        reserve(store, budget, "0xff", wait_ms=200, is_settled=slow_unsettled),
        later_waiter(),
        return_exceptions=True,
    )
    assert all(isinstance(result, VerificationError) for result in results)
    assert peak <= 8
    assert peak_per_hash == 1


@pytest.mark.asyncio
async def test_freed_capacity_admits_a_waiter_despite_a_slow_lookup() -> None:
    store = MemoryStore()
    budget = SponsorBudget(max_in_flight_reservations=2)
    await _fill_with_pending(store, budget, 2)

    async def first_settles(tx_hash: str) -> bool:
        if tx_hash == "0x00":
            return True
        await asyncio.Event().wait()
        return False

    await asyncio.wait_for(
        reserve(store, budget, "0xff", wait_ms=5_000, is_settled=first_settles), 1
    )
    assert set(await reservations(store)) == {"0x01", "0xff"}


@pytest.mark.asyncio
async def test_settled_broadcast_is_released_once_its_owner_outlived_the_lease() -> None:
    store = MemoryStore()
    budget = SponsorBudget(max_in_flight_reservations=1)
    reservation = await reserve(store, budget, "0x01")
    assert await budget_module.transition(store, reservation, "broadcasting")
    looked_up: list[str] = []

    async def settled(tx_hash: str) -> bool:
        looked_up.append(tx_hash)
        return True

    # Its owner may still publish the outcome itself while its lease runs.
    await budget_module._reconcile(store, KEY, settled)
    assert looked_up == []
    assert "0x01" in await reservations(store)
    # The owner never moved it to pending (it crashed): a receipt frees it.
    raw = await store.get(KEY)
    assert raw is not None
    state = json.loads(raw)
    state["reservations"]["0x01"]["leaseUntil"] = int(time.time() * 1000) - 1
    await store.put(KEY, json.dumps(state))
    await reserve(store, budget, "0x02", wait_ms=1_000, is_settled=settled)
    assert looked_up == ["0x01"]
    assert set(await reservations(store)) == {"0x02"}


@pytest.mark.asyncio
async def test_update_conflict_raises_internal_payment_error() -> None:
    from unittest.mock import AsyncMock

    from mpp.store import UpdateConflictError

    store = MemoryStore()
    store.update = AsyncMock(side_effect=UpdateConflictError("conflicted 32 times."))
    with pytest.raises(InternalPaymentError):
        await budget_module._update(store, KEY, lambda _: (None, None))
