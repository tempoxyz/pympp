"""Pluggable key-value store for replay protection and shared server state.

Modeled after Cloudflare KV's API (get/put/delete) and mppx's ``Store`` module:

- :class:`Store`: ``get``, ``put`` (with an optional ``ttl_ms``, mppx's ``ttlMs``) and
  ``delete``.
- :class:`AtomicStore`: adds :meth:`AtomicStore.update`, an atomic read-modify-write whose
  callback returns a :class:`Change`, and optional ``try_claim``/``release_claim`` fast paths.
- :func:`try_claim` and :func:`release_claim`: replay claims, as mppx's ``tryClaim`` and
  ``releaseClaim``: the store's fast path when it has one, otherwise ``update``.

Every built-in store (``MemoryStore``, ``RedisStore``, ``SQLiteStore`` and ``SQLStore``)
implements both protocols.
"""

from __future__ import annotations

import asyncio
import heapq
import inspect
import json
import math
import random
import re
import time
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Generic, Literal, Protocol, TypeVar, overload, runtime_checkable

_T = TypeVar("_T")
_R = TypeVar("_R")

_MAX_UPDATE_ATTEMPTS = 32
"""Compare-and-swap attempts before :meth:`AtomicStore.update` gives up, as in mppx."""

_REPLAY_MARKER_TYPE = "mppx:replay"

_OWNED_CLAIMS_UNSUPPORTED = (
    "Owned replay claims require a custom store with atomic release_claim support. "
    "Migrate the store before use."
)
"""mppx's error for an owned claim on a store whose ``try_claim`` has no ``release_claim``."""


class Store(Protocol):
    """Async key-value store interface, as mppx's ``Store``."""

    async def get(self, key: str) -> Any | None:
        """Return the value at *key*, or ``None`` when it is missing or expired."""
        ...

    async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
        """Write *value* at *key*, replacing any value and its expiry, as mppx's ``put``.

        With *ttl_ms* (milliseconds, positive and finite, as mppx's ``PutOptions.ttlMs``),
        reads return ``None`` once the value expires, and :meth:`AtomicStore.update` and
        :func:`try_claim` see the key as absent. A later ``put`` or ``update`` replaces the
        value and its expiry. Without it, the value gets the store's default expiry: none,
        unless the store was built with a store-wide TTL. A replay marker (see
        :func:`try_claim`) also expires at its own deadline, whichever comes first.

        Raises:
            ValueError: If *ttl_ms* is not a positive finite number.
        """
        ...

    async def delete(self, key: str) -> None:
        """Remove *key*; deleting a missing key does nothing."""
        ...


@dataclass(frozen=True, slots=True)
class Change(Generic[_R]):
    """The outcome of an :meth:`AtomicStore.update` callback, as mppx's ``Change``.

    Build one with :meth:`noop` (leave the value unchanged), :meth:`set` (write a value)
    or :meth:`delete` (remove the key). Every variant carries a *result* that ``update``
    returns to its caller.
    """

    op: Literal["noop", "set", "delete"]
    """Which write to perform."""
    result: _R
    """What ``update`` returns to its caller."""
    value: Any = None
    """The value to write, for ``set``."""

    def __post_init__(self) -> None:
        if self.op not in ("noop", "set", "delete"):
            raise ValueError(f"Change.op must be 'noop', 'set' or 'delete', got {self.op!r}.")

    @overload
    @staticmethod
    def noop() -> Change[None]: ...
    @overload
    @staticmethod
    def noop(result: _T) -> Change[_T]: ...
    @staticmethod
    def noop(result: Any = None) -> Change[Any]:
        """Leave the stored value unchanged and return *result*."""
        return Change("noop", result)

    @overload
    @staticmethod
    def set(value: Any) -> Change[None]: ...
    @overload
    @staticmethod
    def set(value: Any, result: _T) -> Change[_T]: ...
    @staticmethod
    def set(value: Any, result: Any = None) -> Change[Any]:
        """Write *value*, replacing any expiry, and return *result*.

        Stores read ``None`` as missing, as mppx reads ``null``, so ``Change.set(None)``
        leaves the key reading as missing: the built-in stores remove it.
        """
        return Change("set", result, value)

    @overload
    @staticmethod
    def delete() -> Change[None]: ...
    @overload
    @staticmethod
    def delete(result: _T) -> Change[_T]: ...
    @staticmethod
    def delete(result: Any = None) -> Change[Any]:
        """Remove the key and return *result*."""
        return Change("delete", result)


class UpdateConflictError(RuntimeError):
    """Raised when :meth:`AtomicStore.update` loses every compare-and-swap attempt.

    Other writers changed the key between the update's read and its write ``max_attempts``
    times in a row (32 by default, as in mppx). The message is mppx's:
    ``<store> update of "<key>" conflicted <n> times.``
    """


class _ClaimExpiredError(UpdateConflictError):
    """Raised by a store's compare-and-swap when the replay marker it wrote is
    :data:`_CLAIM_MARKER` and expired at once by the store's own clock, which may run ahead of
    this host's: :func:`try_claim` reports the claim as failed."""


_CLAIM_MARKER: ContextVar[str | None] = ContextVar("_CLAIM_MARKER", default=None)
"""The marker :func:`try_claim` is writing through :meth:`AtomicStore.update`, if any."""


@runtime_checkable
class AtomicStore(Store, Protocol):
    """A :class:`Store` with atomic read-modify-write, as mppx's ``AtomicStore``.

    Require it where atomicity matters, such as replay claims and shared counters.

    Like mppx's ``AtomicActions``, a store may also define two optional methods, which
    :func:`try_claim` and :func:`release_claim` use instead of ``update``:

    - ``try_claim(key, expires, owner=None) -> bool`` (sync or async): a single-operation
      claim with :func:`try_claim`'s semantics; it must reject a passed *expires* inside the
      atomic operation. It is called without *owner* for an unowned claim.
    - ``async release_claim(key, owner) -> None``: atomically deletes only a claim held by
      *owner*. Defining it opts ``try_claim`` into owned claims.
    """

    async def update(self, key: str, fn: Callable[[Any | None], Change[_T]]) -> _T:
        """Atomically apply *fn* to the value at *key* and return its result.

        *fn* receives the current value (``None`` when missing or expired) and returns a
        :class:`Change`. Stores that use compare-and-swap call *fn* again after a conflict,
        so it must be synchronous and free of side effects. A ``set`` replaces the value
        and clears its expiry, as mppx's ``update`` does: a store-wide TTL applies only to
        ``put``. A store must keep a replay marker
        written by :func:`try_claim` at least until the marker's own ``expires``, even when it
        gives other writes a shorter default TTL; the built-in stores expire it at exactly
        that deadline.

        Raises:
            UpdateConflictError: When the write conflicted on every attempt.
        """
        ...


async def try_claim(store: AtomicStore, key: str, expires: float, owner: str | None = None) -> bool:
    """Atomically record first use of a replay *key* until *expires*, as mppx's ``tryClaim``.

    Uses the store's own ``try_claim`` when it has one (see :class:`AtomicStore`);
    otherwise writes a replay marker (``{"expires":…,"owner":…,"type":"mppx:replay"}`` as
    JSON text, the shape mppx stores) through :meth:`AtomicStore.update`. An expired marker
    counts as absent; any other value at *key* blocks the claim. The claim lasts only as long
    as the store keeps the marker, so a custom store must not expire it before *expires*
    (see :meth:`AtomicStore.update`).

    Args:
        store: The store holding the claim.
        key: The replay key.
        expires: When the claim lapses, in Unix milliseconds.
        owner: Identifies the attempt that may release the claim with :func:`release_claim`.
            Omitted (``None``), the marker has no ``owner``; any string, including the
            empty string, is recorded as given.

    Returns:
        ``True`` when this call recorded the claim, ``False`` when the key was already
        claimed and unexpired, or *expires* has passed.

    Raises:
        ValueError: When *owner* contains surrogate code points, which would not read back.
        RuntimeError: For an owned claim on a store with ``try_claim`` but no
            ``release_claim``, as mppx.
    """
    if owner is not None:
        _check_owner(owner)
    fast: Any = getattr(store, "try_claim", None)
    if owner is not None and callable(fast) and not callable(getattr(store, "release_claim", None)):
        raise RuntimeError(_OWNED_CLAIMS_UNSUPPORTED)
    if not _future_ms(expires):
        return False
    if callable(fast):
        result: Any = fast(key, expires) if owner is None else fast(key, expires, owner)
        if inspect.isawaitable(result):
            result = await result
        # The claim's own expiry may have passed while the write ran.
        return bool(result) and _future_ms(expires)
    marker = _encode_marker(expires, owner)

    def claim(current: Any | None) -> Change[bool]:
        if not _future_ms(expires):
            return Change.noop(False)
        if _is_claimed(current):
            return Change.noop(False)
        return Change.set(marker, True)

    token = _CLAIM_MARKER.set(marker)
    try:
        claimed = await store.update(key, claim)
    except _ClaimExpiredError:
        return False
    finally:
        _CLAIM_MARKER.reset(token)
    # The claim's own expiry may have passed while the write ran.
    return claimed and _future_ms(expires)


async def release_claim(store: AtomicStore, key: str, owner: str) -> None:
    """Release *key*'s replay claim only while it belongs to *owner*, as mppx's ``releaseClaim``.

    Leaves any other value, an unowned claim and another owner's claim in place. Uses the
    store's own ``release_claim`` when it has one (see :class:`AtomicStore`).

    Raises:
        TypeError: When *owner* is not a string.
        ValueError: When *owner* contains surrogate code points.
        RuntimeError: When the store has ``try_claim`` but no ``release_claim``, as mppx.
    """
    if not isinstance(owner, str):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError(f"release_claim: owner must be a string, got {type(owner).__name__}.")
    _check_owner(owner)
    fast: Any = getattr(store, "release_claim", None)
    if callable(fast):
        released: Any = fast(key, owner)
        await released
        return
    if callable(getattr(store, "try_claim", None)):
        raise RuntimeError(_OWNED_CLAIMS_UNSUPPORTED)

    def release(current: Any | None) -> Change[None]:
        if _claim_owned_by(current, owner):
            return Change.delete()
        return Change.noop()

    await store.update(key, release)


def _now_ms() -> float:
    return time.time() * 1000


def _finite(value: float) -> bool:
    """Whether *value* is finite as a JavaScript number: an ``int`` too large for a float is
    not, as it would be ``Infinity`` in mppx."""
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _future_ms(expires: float) -> bool:
    return isinstance(expires, int | float) and _finite(expires) and expires > _now_ms()


_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _check_owner(owner: str) -> None:
    """Refuse an owner with surrogate code points: JSON encodes a surrogate pair and the
    character it stands for alike, so the owner would not read back as written."""
    if _SURROGATE_RE.search(owner):
        raise ValueError("Replay claim owner must not contain surrogate code points.")


def _encode_marker(expires: float, owner: str | None) -> str:
    # Keys in mppx's order (expires, owner, type), so either SDK reads the other's markers.
    if owner is not None:
        _check_owner(owner)
    when: float = int(expires) if float(expires).is_integer() else expires
    marker: dict[str, Any] = {"expires": when}
    if owner is not None:
        marker["owner"] = owner
    marker["type"] = _REPLAY_MARKER_TYPE
    return json.dumps(marker, separators=(",", ":"))


def _decode_marker(value: Any) -> dict[str, Any] | None:
    """The replay marker *value* holds (JSON text, bytes or a dict), or ``None``.

    A marker's ``expires`` must be a finite number; anything else is not a marker, so it
    blocks a claim like any other value.
    """
    if isinstance(value, bytes | bytearray):
        if b"mppx:replay" not in value:
            return None
        try:
            value = bytes(value).decode()
        except UnicodeDecodeError:
            return None
    if isinstance(value, str):
        if not value.startswith("{") or _REPLAY_MARKER_TYPE not in value:
            return None
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return None
    if not isinstance(value, dict):
        return None
    marker: dict[str, Any] = value  # pyright: ignore[reportUnknownVariableType]
    expires = marker.get("expires")
    if marker.get("type") != _REPLAY_MARKER_TYPE or isinstance(expires, bool):
        return None
    if not isinstance(expires, int | float) or not _finite(expires):
        return None
    return marker


def _is_claim_marker(value: Any) -> bool:  # pyright: ignore[reportUnusedFunction]  # stores/
    """Whether *value* is the replay marker :func:`try_claim` is writing (see
    :data:`_CLAIM_MARKER`), in any representation (text, bytes or a dict)."""
    claim = _CLAIM_MARKER.get()
    if claim is None or value is None:
        return False
    marker = _decode_marker(value)
    return marker is not None and marker == _decode_marker(claim)


def _replay_marker_expires(value: Any) -> float | None:
    """When the replay marker *value* holds expires, in Unix milliseconds, or ``None``."""
    marker = _decode_marker(value)
    return None if marker is None else float(marker["expires"])


def _is_claimed(value: Any | None) -> bool:
    """Whether *value*, stored at a replay key, blocks a claim, as :func:`try_claim` decides.

    Any value but an expired replay marker does, as mppx's ``tryClaim`` and ``isHashUsed``
    read it: a value an earlier release wrote at a replay key (such as a transaction hash its
    ``put_if_absent`` stored) stays claimed for as long as the store keeps it.
    """
    if value is None:
        return False
    expires = _replay_marker_expires(value)
    return expires is None or expires > _now_ms()


def _require_atomic(  # pyright: ignore[reportUnusedFunction]  # used by the SDK
    store: Store, what: str
) -> AtomicStore:
    """*store* as an :class:`AtomicStore`, or ``TypeError`` naming *what* needs it."""
    if not isinstance(store, AtomicStore):
        raise TypeError(f"{what} requires an atomic store (mpp.store.AtomicStore) with update()")
    return store


def _replay_marker_owner(value: Any) -> str | None:
    marker = _decode_marker(value)
    owner = None if marker is None else marker.get("owner")
    return owner if isinstance(owner, str) else None


def _claim_owned_by(value: Any | None, owner: Any) -> bool:
    """Whether *value* is a replay marker whose owner is the string *owner*."""
    if value is None or not isinstance(owner, str) or _SURROGATE_RE.search(owner):
        return False
    return _replay_marker_owner(value) == owner


def _validate_ttl_ms(ttl_ms: float) -> None:
    valid = not isinstance(ttl_ms, bool) and isinstance(ttl_ms, int | float)
    if not valid or not _finite(ttl_ms) or ttl_ms <= 0:
        # mppx's message, with Python's name.
        raise ValueError(f"Store.put: `ttl_ms` must be a positive finite number, got {ttl_ms!r}.")


def _put_expires_ms(value: Any, ttl_ms: float | None) -> float | None:
    """When a write of *value* expires, in Unix milliseconds, or ``None`` for the default.

    *ttl_ms* from now, or a replay marker's own deadline, whichever comes first, as mppx's
    memory store does. Validates *ttl_ms*.
    """
    deadline: float | None = None
    if ttl_ms is not None:
        _validate_ttl_ms(ttl_ms)
        deadline = _now_ms() + ttl_ms
    marker = _replay_marker_expires(value)
    if marker is not None and math.isfinite(marker):
        deadline = marker if deadline is None else min(deadline, marker)
    return deadline


_EXPIRING_TYPE = "mppx:expiring"

_NEVER_EXPIRES_MS = 8_640_000_000_000_000
"""``expires`` of a record that only escapes a value put without an expiry: mppx's ``never``,
the largest valid JavaScript ``Date``."""


def _dumps(value: Any) -> str:
    """JSON text as JavaScript's ``JSON.stringify`` writes it: compact, non-ASCII as is."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _loads(text: str) -> Any:
    """Parse JSON text as JavaScript's ``JSON.parse`` does: ``NaN`` and ``Infinity`` are errors."""
    return json.loads(text, parse_constant=_reject_constant)


def _json_number(value: float) -> float:
    """*value* as an ``int`` when it is whole, so it serializes as JavaScript writes it."""
    return int(value) if float(value).is_integer() else value


def _stored_text(value: Any) -> str | None:
    """*value* as text (a ``str``, or UTF-8 ``bytes``), or ``None`` for anything else."""
    if isinstance(value, str):
        return value
    if isinstance(value, bytes | bytearray):
        try:
            return bytes(value).decode()
        except UnicodeDecodeError:
            return None
    return None


def _is_expiring(value: Any) -> bool:
    """Whether *value* is an mppx expiring record (mppx's ``isExpiring``)."""
    if not isinstance(value, dict):
        return False
    record: dict[str, Any] = value  # pyright: ignore[reportUnknownVariableType]
    expires = record.get("expires")
    return (
        record.get("type") == _EXPIRING_TYPE
        and isinstance(expires, int | float)
        and not isinstance(expires, bool)
        and "value" in record
    )


def _to_json_value(text: str) -> Any:
    """The JSON value an expiring record holds for the stored text *text*.

    pympp stores text, and mppx reads stored text as JSON: text that is JSON for an object,
    array, number or boolean, written as mppx writes it, is held as that value, so mppx reads
    the same value with or without an expiry. Any other text is held as a string, so pympp
    reads it back exactly.
    """
    if text[:1] in ("{", "[", "-", "t", "f") or text[:1].isdigit():
        try:
            parsed = _loads(text)
            if parsed is not None and not isinstance(parsed, str) and _dumps(parsed) == text:
                return parsed
        except (ValueError, RecursionError):
            pass
    return text


def _expiring_record(value: Any, expires_ms: float) -> str:
    # Keys in mppx's order (expires, type, value), as its toStored writes them.
    return _dumps({"expires": _json_number(expires_ms), "type": _EXPIRING_TYPE, "value": value})


def _text_record(text: str, expires_ms: float) -> str:
    """The expiring record for the stored text *text*: its JSON value when it has one (see
    :func:`_to_json_value`), or the text itself when that value is nested too deeply to fit
    inside a record."""
    try:
        return _expiring_record(_to_json_value(text), expires_ms)
    except RecursionError:
        return _expiring_record(text, expires_ms)


def _encode_stored(value: Any, expires_ms: float | None = None) -> Any:
    """What a store keeps for *value*, as mppx's ``toStored`` and ``escape``.

    With *expires_ms* (Unix milliseconds), mppx's expiring record:
    ``{"expires":…,"type":"mppx:expiring","value":…}`` JSON text. Without it, *value* as
    given, or, when it is JSON text for an expiring record, a record around it that never
    expires, so it reads back as written. A record is ``bytes`` when *value* is, so it
    reads back as the type written. A value that is not text is kept as given.
    """
    text = _stored_text(value)
    if text is None:
        return value
    if expires_ms is not None:
        record = _text_record(text, expires_ms)
    else:
        if not text.startswith("{") or _EXPIRING_TYPE not in text:
            return value
        try:
            parsed = _loads(text)
        except (ValueError, RecursionError):
            return value
        if not _is_expiring(parsed):
            return value
        record = _text_record(text, _NEVER_EXPIRES_MS)
    return record.encode() if isinstance(value, bytes | bytearray) else record


def _parse_expiring(raw: Any) -> dict[str, Any] | None:
    """The expiring record stored as *raw*, parsed, or ``None`` when *raw* is not one."""
    if isinstance(raw, bytes | bytearray):
        if _EXPIRING_TYPE.encode() not in raw:
            return None
    elif not isinstance(raw, str) or _EXPIRING_TYPE not in raw:
        return None
    text = _stored_text(raw)
    if text is None or not text.startswith("{"):
        return None
    try:
        record = _loads(text)
    except (ValueError, RecursionError):
        return None
    if not _is_expiring(record):
        return None
    return record  # pyright: ignore[reportReturnType]


def _decode_stored(raw: Any) -> Any | None:  # pyright: ignore[reportUnusedFunction]  # stores/
    """The value callers see for the stored *raw*, as mppx's ``unwrap``.

    An expiring record's value as text (``bytes`` when *raw* is), or ``None`` once it
    expired; anything else, including values written before expiring records, as stored.
    A record whose value has no JSON text (a number too large for a float, read as
    infinity) is returned as stored.
    """
    record = _parse_expiring(raw)
    if record is None:
        return raw
    if record["expires"] <= _now_ms():
        return None
    inner = record["value"]
    if inner is None:
        return None
    if isinstance(inner, str):
        out = inner
    else:
        try:
            out = _dumps(inner)
        except (ValueError, RecursionError):
            return raw
    return out.encode() if isinstance(raw, bytes | bytearray) else out


def _put_stored(  # pyright: ignore[reportUnusedFunction]  # used by stores/
    value: Any, ttl_ms: float | None
) -> tuple[Any, float | None]:
    """What ``put`` writes for *value* and when the backend expires it (Unix ms, or ``None``).

    With *ttl_ms*, mppx's expiring record until *ttl_ms* from now, which is also when the
    backend expires it, as in mppx, or at a replay marker's own deadline if sooner (see
    :func:`_put_expires_ms`). Validates *ttl_ms*.
    """
    if ttl_ms is None:
        return _encode_stored(value), _put_expires_ms(value, None)
    _validate_ttl_ms(ttl_ms)
    # Whole milliseconds now, as JavaScript's Date.now() that mppx adds ttlMs to.
    expires = math.floor(_now_ms()) + ttl_ms
    marker = _replay_marker_expires(value)
    backend = expires if marker is None or not math.isfinite(marker) else min(expires, marker)
    return _encode_stored(value, expires), backend


async def _backoff(attempt: int) -> None:
    """Jittered backoff before compare-and-swap attempt *attempt* + 1, as mppx's."""
    await asyncio.sleep(random.random() * min(2 ** (attempt + 1), 200) / 1000)


async def _compare_and_swap(  # pyright: ignore[reportUnusedFunction]  # used by stores/
    *,
    key: str,
    fn: Callable[[Any | None], Change[_T]],
    read: Callable[[], Awaitable[Any | None]],
    swap: Callable[[Any | None, Any | None], Awaitable[bool]],
    label: str,
    max_attempts: int = _MAX_UPDATE_ATTEMPTS,
    decode: Callable[[Any], Any | None] | None = None,
    encode: Callable[[Any], Any] | None = None,
) -> _T:
    """Run *fn* on the stored value and commit its change with *swap*, a compare-and-swap.

    *swap(expected, value)* writes *value* (or deletes, for ``None``) only while the key
    holds *expected* (``None`` for absent) and returns whether it did. When another writer
    won, retries from a fresh read after a jittered backoff. Stored values cross *read* and
    *swap* as stored; *fn* sees them through *decode* and its writes go through *encode*, as
    in mppx.
    """
    raw = await read()
    for attempt in range(max_attempts):
        change = fn(raw if decode is None or raw is None else decode(raw))
        if change.op == "noop":
            return change.result
        value = change.value if change.op == "set" else None
        if value is not None and encode is not None:
            value = encode(value)
        if await swap(raw, value):
            return change.result
        if attempt + 1 == max_attempts:
            break
        await _backoff(attempt)
        raw = await read()
    raise UpdateConflictError(f'{label} update of "{key}" conflicted {max_attempts} times.')


class MemoryStore:
    """In-memory store for development/testing.

    Implements :class:`AtomicStore` with mppx's memory store's ``try_claim`` and
    ``release_claim`` fast paths: ``update`` runs its callback and write without yielding
    to the event loop, so it never conflicts. Values put with ``ttl_ms`` and replay markers
    are dropped at their expiry.

    ``max_entries`` caps retained keys without evicting replay protection.
    New writes fail at capacity; existing keys can still be read or updated.
    Use persistent storage for long-running or multi-replica deployments.
    """

    def __init__(self, *, max_entries: int | None = None) -> None:
        if max_entries is not None and max_entries < 1:
            raise ValueError("max_entries must be positive")
        self._max_entries = max_entries
        self._data: dict[str, Any] = {}
        self._expiry_deadlines: dict[str, float] = {}
        # Earliest deadline first, so pruning costs only the keys that expired.
        # Entries for keys deleted or overwritten since are skipped when popped.
        self._expiry_heap: list[tuple[float, str]] = []

    def _prune_expired(self) -> None:
        now = time.time()
        heap = self._expiry_heap
        while heap and heap[0][0] <= now:
            expires_at, key = heapq.heappop(heap)
            if self._expiry_deadlines.get(key) == expires_at:
                self._data.pop(key, None)
                del self._expiry_deadlines[key]

    def _check_capacity(self, key: str) -> None:
        self._prune_expired()
        if (
            key not in self._data
            and self._max_entries is not None
            and len(self._data) >= self._max_entries
        ):
            raise RuntimeError("Replay store capacity reached; configure a persistent store")

    async def get(self, key: str) -> Any | None:
        self._prune_expired()
        return self._data.get(key)

    async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
        """Write *value* at *key*; with *ttl_ms*, until it expires (see :meth:`Store.put`)."""
        self._write(key, value, _put_expires_ms(value, ttl_ms))

    def _write(self, key: str, value: Any, expires_ms: float | None) -> None:
        if value is None:
            self._remove(key)
            return
        self._check_capacity(key)
        self._data[key] = value
        self._expiry_deadlines.pop(key, None)
        if expires_ms is not None:
            self._set_deadline(key, expires_ms / 1000)

    def _remove(self, key: str) -> None:
        self._data.pop(key, None)
        self._expiry_deadlines.pop(key, None)

    async def delete(self, key: str) -> None:
        self._remove(key)

    async def update(self, key: str, fn: Callable[[Any | None], Change[_T]]) -> _T:
        """Apply *fn* to the value at *key* atomically (see :meth:`AtomicStore.update`).

        A replay marker set through it is dropped at its own expiry.
        """
        self._prune_expired()
        change = fn(self._data.get(key))
        if change.op == "set":
            self._write(key, change.value, _put_expires_ms(change.value, None))
        elif change.op == "delete":
            self._remove(key)
        return change.result

    def try_claim(self, key: str, expires: float, owner: str | None = None) -> bool:
        """Claim *key* until *expires* in one step, as mppx's memory ``tryClaim``.

        Prefer :func:`~mpp.store.try_claim`, which calls this.
        """
        if not _future_ms(expires):
            return False
        self._prune_expired()
        if _is_claimed(self._data.get(key)):
            return False
        self._write(key, _encode_marker(expires, owner), expires)
        return True

    async def release_claim(self, key: str, owner: str) -> None:
        """Delete *key*'s claim only while *owner* holds it, as mppx's memory ``releaseClaim``.

        Prefer :func:`~mpp.store.release_claim`, which calls this.
        """
        self._prune_expired()
        if _claim_owned_by(self._data.get(key), owner):
            self._remove(key)

    def _set_deadline(self, key: str, expires_at: float) -> None:
        self._expiry_deadlines[key] = expires_at
        heapq.heappush(self._expiry_heap, (expires_at, key))
        if len(self._expiry_heap) > 2 * len(self._expiry_deadlines) + 1024:
            self._expiry_heap = [(when, name) for name, when in self._expiry_deadlines.items()]
            heapq.heapify(self._expiry_heap)
