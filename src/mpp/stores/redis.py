"""Redis-backed store for multi-instance deployments.

Uses ``redis-py`` (``redis.asyncio``) as the async driver. Install with::

    pip install pympp[redis]

Example::

    from redis.asyncio import from_url
    from mpp.stores import RedisStore

    store = RedisStore(await from_url("redis://localhost:6379"))
"""

from __future__ import annotations

import math
from collections.abc import Callable
from typing import Any, TypeVar

from mpp.store import (
    _MAX_UPDATE_ATTEMPTS,
    Change,
    _compare_and_swap,
    _decode_stored,
    _encode_stored,
    _put_expires_ms,
    _put_stored,
    _rewrap_stored,
    _ttl_ms_until,
    _validate_expiry,
)

_T = TypeVar("_T")

# KEYS[1]; ARGV: has_expected, expected, has_value, value.
_COMPARE_AND_SET = """
local current = redis.call('GET', KEYS[1])
if ARGV[1] == '0' then
  if current then return 0 end
elseif current ~= ARGV[2] then
  return 0
end
if ARGV[3] == '0' then
  redis.call('DEL', KEYS[1])
else
  redis.call('SET', KEYS[1], ARGV[4], 'KEEPTTL')
end
return 1
"""

# KEYS[1]; ARGV: has_expected, expected, has_value, value, pxat ('' for none), ex ('' for none).
# Unlike _COMPARE_AND_SET, a write replaces the key's expiry, as put does.
_SWAP = """
local current = redis.call('GET', KEYS[1])
if ARGV[1] == '0' then
  if current then return 0 end
elseif current ~= ARGV[2] then
  return 0
end
if ARGV[3] == '0' then
  redis.call('DEL', KEYS[1])
elseif ARGV[5] ~= '' then
  redis.call('SET', KEYS[1], ARGV[4], 'PXAT', ARGV[5])
elseif ARGV[6] ~= '' then
  redis.call('SET', KEYS[1], ARGV[4], 'EX', ARGV[6])
else
  redis.call('SET', KEYS[1], ARGV[4])
end
return 1
"""


def _matches(current: Any | None, expected: Any | None) -> bool:
    """Whether the value read back, *current*, is *expected*, as Redis compares them: a client
    that returns ``bytes`` still matches the ``str`` or number it was written as."""
    if current == expected:
        return True
    if current is None or expected is None:
        return False
    if isinstance(current, bytes | bytearray) and isinstance(expected, str | int | float):
        if isinstance(expected, bool):
            return False
        text = expected if isinstance(expected, str) else repr(expected)
        return bytes(current) == text.encode()
    if isinstance(expected, bytes | bytearray) and isinstance(current, str):
        return current.encode() == bytes(expected)
    return False


def _scripting_unavailable(error: Exception) -> bool:
    """Whether ``error`` means this server can never run the script.

    Transient replies, such as READONLY during a failover or OOM, do not.
    """
    from redis.exceptions import NoPermissionError, ResponseError

    if isinstance(error, NoPermissionError):
        return True
    if type(error) is not ResponseError:
        return False
    message = str(error).lower()
    # EVAL missing or denied, or KEEPTTL unsupported (Redis < 6.0).
    return any(reason in message for reason in ("unknown command", "noperm", "syntax error"))


class RedisStore:
    """Async key-value store backed by Redis.

    Each key is prefixed with ``key_prefix`` (default ``"mpp:"``).
    Implements :class:`~mpp.store.AtomicStore`. Keys written by ``put`` and ``update`` do
    not expire by default; set ``ttl_seconds`` to opt into expiry for those writes, or pass
    ``put(..., ttl_ms=...)`` for one write. A replay marker expires at its own deadline
    (``SET PXAT``).

    As mppx's Redis store, a value put with ``ttl_ms`` is stored as mppx's expiring record,
    ``{"expires":…,"type":"mppx:expiring","value":…}`` JSON text, with the key's own expiry
    (``SET PX``), so pympp and mppx read each other's expiring values on one Redis. A value
    put without one is stored as given, unless it has that record's shape: then it is stored
    inside a record that never expires, so it reads back as written. Expiring values written
    as is by earlier versions still read back.

    ``update`` gives up after ``max_attempts`` conflicting compare-and-swaps (32, as mppx).

    ``put_if_absent`` always creates persistent replay claims using
    ``SET key value NX``, regardless of ``ttl_seconds``. Existing keys
    retain their previous expiry.
    """

    def __init__(
        self,
        client: Any,
        *,
        key_prefix: str = "mpp:",
        ttl_seconds: int | None = None,
        max_attempts: int = _MAX_UPDATE_ATTEMPTS,
    ) -> None:
        self._redis = client
        self._prefix = key_prefix
        self._ttl = ttl_seconds
        self._max_attempts = max_attempts

    def _key(self, key: str) -> str:
        return f"{self._prefix}{key}"

    async def get(self, key: str) -> Any | None:
        return _decode_stored(await self._read(key))

    async def _read(self, key: str) -> Any | None:
        return await self._redis.get(self._key(key))

    async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
        """Write *value*; *ttl_ms* overrides the default TTL (``SET PXAT``).

        With *ttl_ms*, the value is stored as mppx's expiring record (see :class:`RedisStore`).
        Writing ``None`` removes the key.
        """
        stored, expires_ms = _put_stored(value, ttl_ms)
        if value is None:
            await self.delete(key)
            return
        if expires_ms is not None:
            # The record's own deadline, so get and SET NX see the key expire at once.
            await self._redis.set(self._key(key), stored, pxat=max(1, math.ceil(expires_ms)))
            return
        if self._ttl is None:
            await self._redis.set(self._key(key), stored)
            return
        await self._redis.set(self._key(key), stored, ex=self._ttl)

    async def update(self, key: str, fn: Callable[[Any | None], Change[_T]]) -> _T:
        """Atomic read-modify-write: compare-and-swap in a Lua script, retried on conflict.

        A write replaces the key's expiry with the default TTL, as ``put`` does; a replay
        marker from :func:`~mpp.store.try_claim` expires at its own deadline (``SET PXAT``).
        Requires Redis server >= 6.2 and EVAL.

        Raises:
            NotImplementedError: When the server refuses the script.
            UpdateConflictError: When the write conflicted on every attempt.
        """
        return await _compare_and_swap(
            key=key,
            fn=fn,
            read=lambda: self._read(key),
            swap=lambda expected, value: self._swap(key, expected, value),
            label="Redis store",
            max_attempts=self._max_attempts,
            decode=_decode_stored,
            encode=_encode_stored,
        )

    async def _swap(self, key: str, expected: Any | None, value: Any | None) -> bool:
        pxat = ""
        ex = ""
        if value is not None:
            expires_ms = _put_expires_ms(value, None)
            if expires_ms is not None:
                pxat = str(max(1, math.ceil(expires_ms)))
            elif self._ttl is not None:
                ex = str(self._ttl)
        return await self._eval(
            _SWAP,
            key,
            "0" if expected is None else "1",
            "" if expected is None else expected,
            "0" if value is None else "1",
            "" if value is None else value,
            pxat,
            ex,
        )

    async def _eval(self, script: str, key: str, *args: Any) -> bool:
        try:
            result = await self._redis.eval(script, 1, self._key(key), *args)
        except Exception as error:
            if _scripting_unavailable(error):
                raise NotImplementedError("Redis server refused EVAL") from error
            raise
        return bool(result)

    async def put_until(self, key: str, value: Any, expires_at: float) -> None:
        """Write with an absolute expiry, overriding the default TTL, using ``SET PXAT``.

        Requires Redis server >= 6.2.

        .. deprecated::
            Use ``put(key, value, ttl_ms=...)``; this is a thin wrapper around it.
        """
        _validate_expiry(expires_at)
        await self.put(key, value, ttl_ms=_ttl_ms_until(expires_at))

    async def delete(self, key: str) -> None:
        await self._redis.delete(self._key(key))

    async def put_if_absent(self, key: str, value: Any) -> bool:
        """Atomic ``SETNX`` without expiry, preserving replay protection.

        Returns ``True`` when the key was new and the write succeeded,
        ``False`` when the key already existed (duplicate).

        .. deprecated::
            Use :func:`~mpp.store.try_claim` or :meth:`update`.
        """
        result = await self._redis.set(self._key(key), _encode_stored(value), nx=True)
        return result is not None

    async def put_if_absent_until(self, key: str, value: Any, expires_at: float) -> bool:
        """Atomically insert with absolute expiry; requires Redis server >= 6.2.

        Overrides the default TTL using ``SET NX PXAT``.

        .. deprecated::
            Use :func:`~mpp.store.try_claim` or :meth:`update`.
        """
        _validate_expiry(expires_at)
        result = await self._redis.set(
            self._key(key), _encode_stored(value), nx=True, pxat=math.ceil(expires_at * 1000)
        )
        return result is not None

    async def compare_and_set(self, key: str, expected: Any | None, value: Any | None) -> bool:
        """Atomic conditional write in a Lua script; requires Redis server >= 6.0 and EVAL.

        *expected* is compared with the value ``get`` returns, so a value put with
        ``ttl_ms`` matches; a write keeps its expiry.

        Raises:
            NotImplementedError: When the server refuses the script, for example
                because ACLs deny scripting or a proxy lacks EVAL.

        .. deprecated::
            Use :meth:`update`.
        """
        raw = await self._read(key)
        current = None if raw is None else _decode_stored(raw)
        if not _matches(current, expected):
            return False
        if current is None:
            if value is None:
                return True
            if raw is not None:
                # An expiring record that has expired: replace it without an expiry.
                return await self._eval(_SWAP, key, "1", raw, "1", _encode_stored(value), "", "")
            return await self._eval(_COMPARE_AND_SET, key, "0", "", "1", _encode_stored(value))
        return await self._eval(
            _COMPARE_AND_SET,
            key,
            "1",
            raw,
            "0" if value is None else "1",
            "" if value is None else _rewrap_stored(raw, value),
        )
