"""Client channel store for TIP-1034 sessions (mppx session/client/ChannelStore.ts).

Payer channels are cached per payment scope (payee, token, escrow, chain), so a
client reuses one channel and its deposit across requests. The default store is
in memory; :func:`create_json_channel_store` persists entries in any string
key-value backend.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import weakref
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from typing import Any, Literal, Protocol, TypeVar, cast

from mpp.methods.tempo.session._protocol import ChannelDescriptor

T = TypeVar("T")

logger = logging.getLogger(__name__)

_CHANNEL_PREFIX = "chan:"


@dataclass(slots=True, kw_only=True)
class ChannelEntry:
    """Client-side cached channel metadata used for automatic voucher management.

    Attributes:
        channel_id: TIP-1034 channel ID derived from descriptor, escrow and chain ID.
        cumulative_amount: Highest cumulative amount this client has authorized, in raw units.
        deposit: Latest channel deposit the client knows, in raw units.
        descriptor: Descriptor required for vouchers, top-ups and close credentials.
        escrow: Escrow address used to derive ``channel_id``.
        chain_id: Chain ID used for channel ID and voucher domain separation.
        opened: Whether the client considers the channel reusable for new vouchers.
        uncertain_top_up: Blocks new deposits until an uncertain top-up is reconciled.
        origin: HTTP origin the channel is bound to: the origin of the request that opened
            it, or the session manager's origin. None only for legacy entries or channels a
            low-level call opened without an origin. A ``ChannelStore`` must persist it: an
            entry read back without its origin is not reused ("origin mismatch").
    """

    channel_id: str
    cumulative_amount: int
    deposit: int
    descriptor: ChannelDescriptor
    escrow: str
    chain_id: int
    opened: bool
    uncertain_top_up: bool = False
    origin: str | None = None

    def copy(self, **changes: Any) -> ChannelEntry:
        """A copy with ``changes`` applied."""
        return replace(self, **changes)


class ChannelStore(Protocol):
    """Store of reusable payer session channels keyed by payment scope.

    Methods may be sync or async. Callers sharing a backend across processes
    must coordinate funding and writes externally. ``get`` must return every field
    ``set`` stored, including ``ChannelEntry.origin``: clients reuse a channel only for
    the origin it is bound to.
    """

    def get(self, key: str) -> ChannelEntry | None | Awaitable[ChannelEntry | None]:
        """Return the channel cached for ``key``, when present."""
        ...

    def set(self, entry: ChannelEntry) -> None | Awaitable[None]:
        """Insert or replace a channel entry."""
        ...

    def delete(self, key: str) -> None | Awaitable[None]:
        """Remove the channel cached for ``key``."""
        ...


class JsonChannelKv(Protocol):
    """Plain string key-value backend a :func:`create_json_channel_store` persists into."""

    def get(self, key: str) -> str | None | Awaitable[str | None]: ...

    def set(self, key: str, value: str) -> None | Awaitable[None]: ...

    def delete(self, key: str) -> None | Awaitable[None]: ...


async def maybe_await(value: T | Awaitable[T]) -> T:
    """Await ``value`` when it is awaitable."""
    if inspect.isawaitable(value):
        return await cast("Awaitable[T]", value)
    return value


def channel_key(*, payee: str, token: str, escrow: str, chain_id: int) -> str:
    """The scope key for a reusable payer session channel."""
    return f"{payee.lower()}:{token.lower()}:{escrow.lower()}:{chain_id}"


def entry_key(entry: ChannelEntry) -> str:
    """The scope key for a stored channel entry."""
    return channel_key(
        payee=entry.descriptor.payee,
        token=entry.descriptor.token,
        escrow=entry.escrow,
        chain_id=entry.chain_id,
    )


class MemoryChannelStore:
    """The default in-memory :class:`ChannelStore`."""

    def __init__(self) -> None:
        self._channels: dict[str, ChannelEntry] = {}

    def get(self, key: str) -> ChannelEntry | None:
        return self._channels.get(key)

    def set(self, entry: ChannelEntry) -> None:
        self._channels[entry_key(entry)] = entry

    def delete(self, key: str) -> None:
        self._channels.pop(key, None)


def create_channel_store() -> MemoryChannelStore:
    """Create the default in-memory :class:`ChannelStore`."""
    return MemoryChannelStore()


def serialize_entry(entry: ChannelEntry) -> dict[str, Any]:
    """The JSON-safe form of an entry, amounts as decimal strings (mppx ``StoredChannel``)."""
    stored: dict[str, Any] = {
        "channelId": entry.channel_id,
        "cumulativeAmount": str(entry.cumulative_amount),
        "deposit": str(entry.deposit),
        "descriptor": entry.descriptor.to_wire(),
        "escrow": entry.escrow,
        "chainId": entry.chain_id,
        "opened": entry.opened,
    }
    if entry.uncertain_top_up:
        stored["uncertainTopUp"] = True
    if entry.origin is not None:
        stored["origin"] = entry.origin
    return stored


def deserialize_entry(stored: dict[str, Any]) -> ChannelEntry:
    """Restore a channel entry from :func:`serialize_entry`'s form."""
    return ChannelEntry(
        channel_id=str(stored["channelId"]),
        cumulative_amount=int(stored["cumulativeAmount"]),
        deposit=int(stored["deposit"]),
        descriptor=ChannelDescriptor.from_wire(stored["descriptor"]),
        escrow=str(stored["escrow"]),
        chain_id=int(stored["chainId"]),
        opened=bool(stored["opened"]),
        uncertain_top_up=bool(stored.get("uncertainTopUp", False)),
        origin=str(stored["origin"]) if stored.get("origin") is not None else None,
    )


class JsonChannelStore:
    """A bigint-safe :class:`ChannelStore` over a string key-value backend."""

    def __init__(self, kv: JsonChannelKv) -> None:
        self._kv = kv

    async def get(self, key: str) -> ChannelEntry | None:
        value = await maybe_await(self._kv.get(_CHANNEL_PREFIX + key))
        if value is None:
            return None
        return deserialize_entry(json.loads(value))

    async def set(self, entry: ChannelEntry) -> None:
        value = json.dumps(serialize_entry(entry), separators=(",", ":"))
        await maybe_await(self._kv.set(_CHANNEL_PREFIX + entry_key(entry), value))

    async def delete(self, key: str) -> None:
        await maybe_await(self._kv.delete(_CHANNEL_PREFIX + key))


def create_json_channel_store(kv: JsonChannelKv) -> JsonChannelStore:
    """Wrap a string key-value backend as a channel store."""
    return JsonChannelStore(kv)


async def store_get(store: ChannelStore, key: str) -> ChannelEntry | None:
    """Read ``key`` from a sync or async store."""
    return await maybe_await(store.get(key))


async def store_set(store: ChannelStore, entry: ChannelEntry) -> None:
    """Write ``entry`` to a sync or async store."""
    await maybe_await(store.set(entry))


async def store_delete(store: ChannelStore, key: str) -> None:
    """Delete ``key`` from a sync or async store."""
    await maybe_await(store.delete(key))


# ──────────────────────────────────────────────────────────────────
# In-process coordination
# ──────────────────────────────────────────────────────────────────


class _StoreMap:
    """Values per store object, by identity (mppx's ``WeakMap<ChannelStore, ...>``).

    Stores need not be hashable or weak-referenceable; such stores are held strongly.
    """

    def __init__(self) -> None:
        self._items: dict[int, tuple[Callable[[], object], Any]] = {}

    def get(self, store: object) -> Any:
        item = self._items.get(id(store))
        return item[1] if item is not None and item[0]() is store else None

    def set(self, store: object, value: Any) -> None:
        key = id(store)

        def forget(ref: object) -> None:
            item = self._items.get(key)
            if item is not None and item[0] is ref:
                del self._items[key]

        try:
            ref: Callable[[], object] = weakref.ref(store, forget)
        except TypeError:

            def ref() -> object:
                return store

        self._items[key] = (ref, value)


_locks = _StoreMap()
_funding_stores = _StoreMap()


def register_funding_store(view: ChannelStore, backing: ChannelStore) -> None:
    """Share lock coordination between a store view and its backing store.

    Views of one backing store (one per origin-bound session manager) then serialize channel
    opens, writes and funding decisions together.
    """
    shared = _funding_stores.get(backing)
    _funding_stores.set(view, backing if shared is None else shared)


class _ScopeLock(asyncio.Lock):
    """A per-key lock that drops its map entry once nobody holds or awaits it.

    mppx deletes a key's pending operation when it settles (ChannelStore.ts:exclusive), so
    server-chosen scopes do not accumulate.
    """

    def __init__(self, owner: dict[str, _ScopeLock], key: str) -> None:
        super().__init__()
        self._owner = owner
        self._key = key
        self._users = 0
        self._holder: asyncio.Task[Any] | None = None

    async def acquire(self) -> Literal[True]:
        task = _current_task()
        if self.locked() and task is not None and self._holder is task:
            # The task holding the lock (such as across a deferred open, until its outcome
            # settles) would wait on itself forever: a request it makes before releasing it,
            # such as from an identity prover's retry hook, fails instead.
            raise RuntimeError(
                "Session channel lock is already held by this task; a request made before "
                "the pending session payment settles cannot pay the same channel."
            )
        self._users += 1
        try:
            await super().acquire()
        except BaseException:
            self._users -= 1
            self._prune()
            raise
        self._holder = task
        return True

    def release(self) -> None:
        self._holder = None
        super().release()
        self._users -= 1
        self._prune()

    def _prune(self) -> None:
        if self._users == 0 and self._owner.get(self._key) is self:
            del self._owner[self._key]


def _current_task() -> asyncio.Task[Any] | None:
    """The running asyncio task, or None under another event loop (such as Trio).

    asyncio.current_task raises without a running asyncio loop, while an uncontended
    asyncio.Lock acquires without one.
    """
    try:
        return asyncio.current_task()
    except RuntimeError:
        return None


def store_lock(store: ChannelStore, key: str) -> asyncio.Lock:
    """The in-process lock for ``key`` on ``store``, created on first use.

    Acquire it without awaiting anything else first: its entry is dropped when its last
    holder releases it.
    """
    shared = _funding_stores.get(store)
    if shared is not None:
        store = shared
    locks: dict[str, _ScopeLock] | None = _locks.get(store)
    if locks is None:
        locks = {}
        _locks.set(store, locks)
    lock = locks.get(key)
    if lock is None:
        lock = _ScopeLock(locks, key)
        locks[key] = lock
    return lock


async def with_funding_lock(
    store: ChannelStore, key: str, operation: Callable[[], Awaitable[T]]
) -> T:
    """Serialize funding decisions for callers sharing ``store`` in this process."""
    async with store_lock(store, f"funding:{key}"):
        return await operation()


class UncertainFundingError(Exception):
    """A top-up's outcome is unknown: its request failed after the transaction was sent."""


async def persist_channel(store: ChannelStore, entry: ChannelEntry) -> None:
    """Write ``entry``, preserving an unresolved top-up flag across stale copies.

    A stored origin is kept; an entry naming another origin is rejected.
    """
    key = entry_key(entry)
    async with store_lock(store, f"write:{key}"):
        await _persist_locked(store, entry, await store_get(store, key))


async def persist_opening(store: ChannelStore, entry: ChannelEntry) -> bool:
    """Store an accepted open unless its key already holds that channel as opened.

    The check and the write share the key's write lock, so an entry already stored for the
    channel (and any voucher signed from it) is kept rather than rewound to the open's
    initial state. Returns whether ``entry`` was written.
    """
    key = entry_key(entry)
    async with store_lock(store, f"write:{key}"):
        current = await store_get(store, key)
        if (
            current is not None
            and current.opened
            and current.channel_id.lower() == entry.channel_id.lower()
        ):
            return False
        await _persist_locked(store, entry, current)
        return True


async def _persist_locked(
    store: ChannelStore, entry: ChannelEntry, current: ChannelEntry | None
) -> None:
    """Write ``entry`` over ``current``; the caller holds the key's write lock."""
    if current is not None and current.origin is not None:
        if entry.origin is not None and entry.origin != current.origin:
            raise ValueError("SessionManager: stored channel origin mismatch")
        entry.origin = current.origin
    if current is not None and current.uncertain_top_up:
        if current.channel_id != entry.channel_id:
            raise UncertainFundingError(
                "Session funding outcome is unknown; reconcile the pending payment before "
                "replacing the channel."
            )
        entry.uncertain_top_up = True
    await store_set(store, entry)


async def delete_channel(store: ChannelStore, key: str) -> None:
    """Delete ``key``, keeping entries whose top-up outcome is unknown."""
    async with store_lock(store, f"write:{key}"):
        current = await store_get(store, key)
        if current is not None and current.uncertain_top_up:
            return
        await store_delete(store, key)


async def undo_unsent_open(
    store: ChannelStore, key: str, channel_id: str, prior: ChannelEntry | None
) -> None:
    """Undo an entry stored for an open that is never sent.

    Under the key's write lock, and only while ``key`` still holds ``channel_id``, put
    ``prior`` back exactly as it was read, or delete the key when there was no other entry.
    An entry another writer stored for the key in the meantime is left alone.
    """
    async with store_lock(store, f"write:{key}"):
        await _undo_unsent_open_locked(store, key, channel_id, prior)


async def _undo_unsent_open_locked(
    store: ChannelStore, key: str, channel_id: str, prior: ChannelEntry | None
) -> None:
    """:func:`undo_unsent_open` for a caller that holds the key's write lock."""
    current = await store_get(store, key)
    if current is None or current.channel_id.lower() != channel_id.lower():
        return
    if prior is not None and prior.channel_id.lower() != channel_id.lower():
        await store_set(store, prior)
    else:
        await store_delete(store, key)


async def run_opening_hook(
    store: ChannelStore, key: str, channel_id: str, hook: Callable[[], Awaitable[None]]
) -> None:
    """Run ``hook`` for an unsent open while holding ``key``'s write lock.

    No session write to the key lands while the hook runs, so the entry read before it is
    still current when an aborted open is undone: if ``hook`` raises, an entry it stored for
    ``channel_id`` is undone with :func:`undo_unsent_open`'s rules and the hook's exception
    propagates, even when undoing fails.
    """
    async with store_lock(store, f"write:{key}"):
        prior = await store_get(store, key)
        try:
            await hook()
        except BaseException:
            try:
                await _undo_unsent_open_locked(store, key, channel_id, prior)
            except Exception:
                logger.exception("Undoing an unsent channel open failed")
            raise
