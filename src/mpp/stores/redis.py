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
    _CLAIM_MARKER,
    _MAX_UPDATE_ATTEMPTS,
    Change,
    _ClaimExpiredError,
    _compare_and_swap,
    _decode_stored,
    _encode_stored,
    _put_expires_ms,
    _put_stored,
)

_T = TypeVar("_T")

# KEYS[1]; ARGV: has_expected, expected, has_value, value, pxat ('' for none).
# A write replaces the key's expiry: a replay marker's deadline, else none.
# Returns 1 when written, 0 when the key no longer holds the expected value, and 2 when Redis
# dropped the replay marker as soon as it was written: its deadline had already passed by
# Redis's clock, which may run ahead of the caller's.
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
  if not redis.call('GET', KEYS[1]) then return 2 end
else
  redis.call('SET', KEYS[1], ARGV[4])
end
return 1
"""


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
    not expire by default; set ``ttl_seconds`` to opt into expiry for ``put`` writes (an
    ``update`` write never takes it, as mppx's ``update`` writes no expiry), or pass
    ``put(..., ttl_ms=...)`` for one write. A replay marker expires at its own deadline
    (``SET PXAT``).

    As mppx's Redis store, a value put with ``ttl_ms`` is stored as mppx's expiring record,
    ``{"expires":…,"type":"mppx:expiring","value":…}`` JSON text, with the key's own expiry
    at the record's deadline (``SET PXAT``), so pympp and mppx read each other's expiring
    values on one Redis. A value put without one is stored as given, unless it has that
    record's shape: then it is stored inside a record that never expires, so it reads back as
    written. Expiring values written as is by earlier versions still read back.

    ``update`` gives up after ``max_attempts`` conflicting compare-and-swaps (32, as mppx).

    Like mppx's Redis store, it has no claim fast path: :func:`~mpp.store.try_claim` writes
    through ``update``, which needs EVAL.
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
            # The record's own deadline, so get and update see the key expire at once.
            await self._redis.set(self._key(key), stored, pxat=max(1, math.ceil(expires_ms)))
            return
        if self._ttl is None:
            await self._redis.set(self._key(key), stored)
            return
        await self._redis.set(self._key(key), stored, ex=self._ttl)

    async def update(self, key: str, fn: Callable[[Any | None], Change[_T]]) -> _T:
        """Atomic read-modify-write: compare-and-swap in a Lua script, retried on conflict.

        A write clears the key's expiry, as mppx's ``update`` (the store-wide TTL applies only
        to ``put``); a replay marker from :func:`~mpp.store.try_claim` expires at its own
        deadline (``SET PXAT``).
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
        if value is not None:
            expires_ms = _put_expires_ms(value, None)
            if expires_ms is not None:
                pxat = str(max(1, math.ceil(expires_ms)))
        result = await self._eval(
            _SWAP,
            key,
            "0" if expected is None else "1",
            "" if expected is None else expected,
            "0" if value is None else "1",
            "" if value is None else value,
            pxat,
        )
        if result == 2 and value is not None and value == _CLAIM_MARKER.get():
            # Only the claim's own marker fails here: for other writes the write landed and
            # expired, as in the other stores.
            raise _ClaimExpiredError(f'Redis store claim of "{key}" expired as it was written.')
        return bool(result)

    async def _eval(self, script: str, key: str, *args: Any) -> int:
        try:
            result = await self._redis.eval(script, 1, self._key(key), *args)
        except Exception as error:
            if _scripting_unavailable(error):
                raise NotImplementedError("Redis server refused EVAL") from error
            raise
        return int(result)

    async def delete(self, key: str) -> None:
        await self._redis.delete(self._key(key))
