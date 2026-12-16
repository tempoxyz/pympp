"""SQLite-backed store for single-instance production deployments.

Uses ``aiosqlite`` for async access to Python's built-in ``sqlite3``.
Install with::

    pip install pympp[sqlite]

Example::

    from mpp.stores import SQLiteStore

    store = await SQLiteStore.create("mpp.db")
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any, TypeVar

from mpp.store import (
    _MAX_UPDATE_ATTEMPTS,
    Change,
    _claim_owned_by,
    _compare_and_swap,
    _decode_stored,
    _encode_marker,
    _encode_stored,
    _future_ms,
    _put_expires_ms,
    _put_stored,
    _rewrap_stored,
    _ttl_ms_until,
    _validate_expiry,
)

_T = TypeVar("_T")

NO_TTL_EXPIRES_AT = 253402300799.0


class SQLiteStore:
    """Async key-value store backed by a local SQLite file.

    Implements :class:`~mpp.store.AtomicStore`, with ``try_claim`` and ``release_claim`` fast
    paths as mppx's SQL store; ``update`` gives up after ``max_attempts`` conflicting
    compare-and-swaps (32, as mppx). Keys are stored in a ``kv`` table with
    ``expires_at`` in Unix seconds. Optional TTL applies to ``put`` and ``update``, and
    replay markers expire at their own deadline; expired rows are pruned globally on writes.
    New ``put_if_absent`` claims do not expire, preserving replay protection independently of TTL.
    Existing rows retain their stored expiry when upgrading.

    A value put with ``ttl_ms`` is stored as mppx stores it, in its expiring record
    (``{"expires":…,"type":"mppx:expiring","value":…}`` JSON text), as well as with
    ``expires_at``; a value put without one that has that record's shape is stored inside
    a record that never expires, so it reads back as written. Expiring values written as is
    by earlier versions still read back.

    ``put_if_absent`` uses ``INSERT OR IGNORE``, a single atomic SQL
    statement with no TOCTOU race.
    """

    def __init__(
        self,
        db: Any,
        *,
        ttl_seconds: int | None = None,
        max_attempts: int = _MAX_UPDATE_ATTEMPTS,
    ) -> None:
        self._db = db
        self._ttl = ttl_seconds
        self._max_attempts = max_attempts

    @classmethod
    async def create(
        cls,
        path: str = "mpp.db",
        *,
        ttl_seconds: int | None = None,
        max_attempts: int = _MAX_UPDATE_ATTEMPTS,
    ) -> SQLiteStore:
        """Open (or create) a SQLite database and initialize the schema.

        Args:
            path: Filesystem path for the database file.
                Use ``":memory:"`` for an ephemeral in-memory database.
            ttl_seconds: Optional TTL in seconds for ``put`` writes.
                Defaults to no expiry; ``put_if_absent`` claims never expire.
            max_attempts: Compare-and-swap attempts before ``update`` raises
                :class:`~mpp.store.UpdateConflictError`.
        """
        import aiosqlite

        db = await aiosqlite.connect(path)
        await db.execute(
            "CREATE TABLE IF NOT EXISTS kv ("
            "  key TEXT PRIMARY KEY,"
            "  value TEXT NOT NULL,"
            "  expires_at REAL NOT NULL"
            ")"
        )
        await db.execute("CREATE INDEX IF NOT EXISTS idx_kv_expires_at ON kv(expires_at)")
        await db.commit()
        return cls(db, ttl_seconds=ttl_seconds, max_attempts=max_attempts)

    async def close(self) -> None:
        """Close the underlying database connection."""
        await self._db.close()

    async def __aenter__(self) -> SQLiteStore:
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.close()

    def _expires_at(self) -> float:
        if self._ttl is None:
            return NO_TTL_EXPIRES_AT
        return time.time() + self._ttl

    async def _prune_expired(self, now: float) -> None:
        await self._db.execute("DELETE FROM kv WHERE expires_at <= ?", (now,))

    async def get(self, key: str) -> Any | None:
        return _decode_stored(await self._read(key))

    async def _read(self, key: str) -> Any | None:
        now = time.time()
        cursor = await self._db.execute(
            "SELECT value FROM kv WHERE key = ? AND expires_at > ?",
            (key, now),
        )
        row = await cursor.fetchone()
        return row[0] if row else None

    async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
        """Write *value*; *ttl_ms* overrides the default TTL for this write.

        With *ttl_ms*, the value is stored as mppx's expiring record (see :class:`SQLiteStore`).
        """
        stored, expires_ms = _put_stored(value, ttl_ms)
        if value is None:
            await self.delete(key)
            return
        expires_at = self._expires_at() if expires_ms is None else expires_ms / 1000
        await self._prune_expired(time.time())
        await self._db.execute(
            "INSERT INTO kv (key, value, expires_at) VALUES (?, ?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value,"
            " expires_at = excluded.expires_at",
            (key, stored, expires_at),
        )
        await self._db.commit()

    async def update(self, key: str, fn: Callable[[Any | None], Change[_T]]) -> _T:
        """Atomic read-modify-write: a conditional SQL statement, retried on conflict.

        A write replaces the row's expiry with the default TTL, as ``put`` does; a replay
        marker from :func:`~mpp.store.try_claim` expires at its own deadline.

        Raises:
            UpdateConflictError: When the write conflicted on every attempt.
        """
        return await _compare_and_swap(
            key=key,
            fn=fn,
            read=lambda: self._read(key),
            swap=lambda expected, value: self._swap(key, expected, value),
            label="SQLite store",
            max_attempts=self._max_attempts,
            decode=_decode_stored,
            encode=_encode_stored,
        )

    async def try_claim(self, key: str, expires: float, owner: str | None = None) -> bool:
        """Claim *key* until *expires* in one statement, as mppx's SQL ``tryClaim``.

        Prefer :func:`~mpp.store.try_claim`, which calls this.
        """
        if not _future_ms(expires):
            return False
        claimed = await self._put_if_absent(key, _encode_marker(expires, owner), expires / 1000)
        # The claim's own expiry may have passed while the statement ran.
        return claimed and _future_ms(expires)

    async def release_claim(self, key: str, owner: str) -> None:
        """Delete *key*'s claim only while *owner* holds it, as mppx's SQL ``releaseClaim``.

        Prefer :func:`~mpp.store.release_claim`, which calls this.
        """
        current = await self._read(key)
        if current is not None and _claim_owned_by(_decode_stored(current), owner):
            await self._db.execute("DELETE FROM kv WHERE key = ? AND value = ?", (key, current))
            await self._db.commit()

    async def _swap(self, key: str, expected: Any | None, value: Any | None) -> bool:
        if expected is None:
            if value is None:
                return await self.get(key) is None
            return await self._put_if_absent(key, value, self._update_expires_at(value))
        now = time.time()
        if value is None:
            cursor = await self._db.execute(
                "DELETE FROM kv WHERE key = ? AND value = ? AND expires_at > ?",
                (key, expected, now),
            )
        else:
            cursor = await self._db.execute(
                "UPDATE kv SET value = ?, expires_at = ? WHERE key = ? AND value = ?"
                " AND expires_at > ?",
                (value, self._update_expires_at(value), key, expected, now),
            )
        await self._db.commit()
        return cursor.rowcount > 0

    def _update_expires_at(self, value: Any, ttl_ms: float | None = None) -> float:
        expires_ms = _put_expires_ms(value, ttl_ms)
        return self._expires_at() if expires_ms is None else expires_ms / 1000

    async def put_until(self, key: str, value: Any, expires_at: float) -> None:
        """Write with an absolute expiry, overriding the default TTL.

        .. deprecated::
            Use ``put(key, value, ttl_ms=...)``; this is a thin wrapper around it.
        """
        _validate_expiry(expires_at)
        await self.put(key, value, ttl_ms=_ttl_ms_until(expires_at))

    async def delete(self, key: str) -> None:
        await self._db.execute("DELETE FROM kv WHERE key = ?", (key,))
        await self._db.commit()

    async def put_if_absent(self, key: str, value: Any) -> bool:
        """Atomic conditional insert.

        Prunes expired rows first, then uses ``INSERT OR IGNORE`` so the
        write only succeeds when the key does not already exist. New claims
        do not expire, regardless of ``ttl_seconds``.

        Returns ``True`` if the key was new, ``False`` if it existed.

        .. deprecated::
            Use :func:`~mpp.store.try_claim` or :meth:`update`.
        """
        return await self._put_if_absent(key, _encode_stored(value), NO_TTL_EXPIRES_AT)

    async def put_if_absent_until(self, key: str, value: Any, expires_at: float) -> bool:
        """Atomically insert with an absolute expiry, overriding the default TTL.

        .. deprecated::
            Use :func:`~mpp.store.try_claim` or :meth:`update`.
        """
        _validate_expiry(expires_at)
        return await self._put_if_absent(key, _encode_stored(value), expires_at)

    async def compare_and_set(self, key: str, expected: Any | None, value: Any | None) -> bool:
        """Atomic conditional write: one SQL statement keyed on the current stored value.

        *expected* is compared with the value ``get`` returns, so a value put with
        ``ttl_ms`` matches; a write keeps its expiry.

        .. deprecated::
            Use :meth:`update`.
        """
        await self._prune_expired(time.time())
        raw = await self._read(key)
        current = None if raw is None else _decode_stored(raw)
        if current != expected:
            await self._db.commit()
            return False
        if current is None:
            # Absent, or an expiring record that has expired: write without an expiry.
            if value is None:
                await self._db.commit()
                return True
            if raw is None:
                cursor = await self._db.execute(
                    "INSERT OR IGNORE INTO kv (key, value, expires_at) VALUES (?, ?, ?)",
                    (key, _encode_stored(value), NO_TTL_EXPIRES_AT),
                )
            else:
                cursor = await self._db.execute(
                    "UPDATE kv SET value = ?, expires_at = ? WHERE key = ? AND value = ?",
                    (_encode_stored(value), NO_TTL_EXPIRES_AT, key, raw),
                )
        elif value is None:
            cursor = await self._db.execute(
                "DELETE FROM kv WHERE key = ? AND value = ?", (key, raw)
            )
        else:
            cursor = await self._db.execute(
                "UPDATE kv SET value = ? WHERE key = ? AND value = ?",
                (_rewrap_stored(raw, value), key, raw),
            )
        await self._db.commit()
        return cursor.rowcount > 0

    async def _put_if_absent(self, key: str, value: Any, expires_at: float) -> bool:
        now = time.time()
        await self._prune_expired(now)
        cursor = await self._db.execute(
            "INSERT OR IGNORE INTO kv (key, value, expires_at) VALUES (?, ?, ?)",
            (key, value, expires_at),
        )
        await self._db.commit()
        return cursor.rowcount > 0
