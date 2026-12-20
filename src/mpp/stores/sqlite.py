"""SQLite-backed store for single-instance production deployments.

Uses ``aiosqlite`` for async access to Python's built-in ``sqlite3``.
Install with::

    pip install pympp[sqlite]

Example::

    from mpp.stores import SQLiteStore

    store = await SQLiteStore.create("mpp.db")
"""

from __future__ import annotations

import asyncio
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
)

_T = TypeVar("_T")

NO_TTL_EXPIRES_AT = 253402300799.0


class SQLiteStore:
    """Async key-value store backed by a local SQLite file.

    Implements :class:`~mpp.store.AtomicStore`, with ``try_claim`` and ``release_claim`` fast
    paths as mppx's SQL store; ``update`` gives up after ``max_attempts`` conflicting
    compare-and-swaps (32, as mppx). Keys are stored in a ``kv`` table with
    ``expires_at`` in Unix seconds. Optional TTL applies to ``put`` only (an ``update`` write
    never expires, as in mppx), and replay markers expire at their own deadline; expired rows
    are pruned globally on writes.
    Rows written by earlier releases keep their stored expiry.

    A value put with ``ttl_ms`` is stored as mppx stores it, in its expiring record
    (``{"expires":…,"type":"mppx:expiring","value":…}`` JSON text), as well as with
    ``expires_at``; a value put without one that has that record's shape is stored inside
    a record that never expires, so it reads back as written. Expiring values written as is
    by earlier versions still read back.
    """

    def __init__(
        self,
        db: Any,
        *,
        ttl_seconds: int | None = None,
        max_attempts: int = _MAX_UPDATE_ATTEMPTS,
    ) -> None:
        self._db = db
        # One statement or write transaction at a time on this connection: one left open while
        # another coroutine runs a write holds a lock that can deadlock with another
        # connection's write.
        self._lock = asyncio.Lock()
        # Write transactions in flight, kept referenced until they finish (see ``_write``).
        self._writes: set[asyncio.Future[int]] = set()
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
            ttl_seconds: Optional TTL in seconds for ``put`` writes (not ``update``).
                Defaults to no expiry; replay markers expire at their own deadline.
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

    async def _write(self, sql: str, params: tuple[Any, ...], *, prune: bool = False) -> int:
        """Run one write statement in its own transaction; return the rows it changed.

        The transaction runs in its own task, shielded from the caller's cancellation:
        aiosqlite still runs a statement queued before the caller was cancelled, so a
        cancelled ``BEGIN`` would otherwise leave the transaction open, and on an
        ``autocommit=True`` connection nothing would end it.
        """
        task = asyncio.ensure_future(self._write_transaction(sql, params, prune=prune))
        self._writes.add(task)
        task.add_done_callback(self._write_done)
        return await asyncio.shield(task)

    def _write_done(self, task: asyncio.Future[int]) -> None:
        self._writes.discard(task)
        # Retrieve the outcome so a write whose caller was cancelled logs no warning.
        if not task.cancelled():
            task.exception()

    async def _write_transaction(
        self, sql: str, params: tuple[Any, ...], *, prune: bool = False
    ) -> int:
        async with self._lock:
            began = not self._db.in_transaction
            if began:
                # Take the write lock up front, waiting for it: a deferred transaction that
                # reads first fails at once when another connection is writing.
                await self._db.execute("BEGIN IMMEDIATE")
            try:
                if prune:
                    await self._prune_expired(time.time())
                cursor = await self._db.execute(sql, params)
                # End the transaction this opened with SQL: ``commit()`` and ``rollback()``
                # do nothing on a connection opened with ``autocommit=True``.
                if began:
                    await self._db.execute("COMMIT")
                else:
                    await self._db.commit()
            except BaseException:
                if began:
                    if self._db.in_transaction:
                        await self._db.execute("ROLLBACK")
                else:
                    await self._db.rollback()
                raise
            return cursor.rowcount

    async def get(self, key: str) -> Any | None:
        return _decode_stored(await self._read(key))

    async def _read(self, key: str) -> Any | None:
        now = time.time()
        # Finish the SELECT before another statement runs on this connection: while it is
        # open it holds a read lock, and a write started under it fails at once.
        async with self._lock:
            async with self._db.execute(
                "SELECT value FROM kv WHERE key = ? AND expires_at > ?",
                (key, now),
            ) as cursor:
                rows = await cursor.fetchall()
        return rows[0][0] if rows else None

    async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
        """Write *value*; *ttl_ms* overrides the default TTL for this write.

        With *ttl_ms*, the value is stored as mppx's expiring record (see :class:`SQLiteStore`).
        """
        stored, expires_ms = _put_stored(value, ttl_ms)
        if value is None:
            await self.delete(key)
            return
        expires_at = self._expires_at() if expires_ms is None else expires_ms / 1000
        await self._write(
            "INSERT INTO kv (key, value, expires_at) VALUES (?, ?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value,"
            " expires_at = excluded.expires_at",
            (key, stored, expires_at),
            prune=True,
        )

    async def update(self, key: str, fn: Callable[[Any | None], Change[_T]]) -> _T:
        """Atomic read-modify-write: a conditional SQL statement, retried on conflict.

        A write replaces the row's expiry: none, as mppx's ``update`` (the store-wide TTL
        applies only to ``put``), or a replay marker's own deadline.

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
        claimed = await self._insert(key, _encode_marker(expires, owner), expires / 1000)
        # The claim's own expiry may have passed while the statement ran.
        return claimed and _future_ms(expires)

    async def release_claim(self, key: str, owner: str) -> None:
        """Delete *key*'s claim only while *owner* holds it, as mppx's SQL ``releaseClaim``.

        Prefer :func:`~mpp.store.release_claim`, which calls this.
        """
        current = await self._read(key)
        if current is not None and _claim_owned_by(_decode_stored(current), owner):
            await self._write("DELETE FROM kv WHERE key = ? AND value = ?", (key, current))

    async def _swap(self, key: str, expected: Any | None, value: Any | None) -> bool:
        if expected is None:
            if value is None:
                return await self.get(key) is None
            return await self._insert(key, value, self._update_expires_at(value))
        now = time.time()
        if value is None:
            changed = await self._write(
                "DELETE FROM kv WHERE key = ? AND value = ? AND expires_at > ?",
                (key, expected, now),
            )
        else:
            changed = await self._write(
                "UPDATE kv SET value = ?, expires_at = ? WHERE key = ? AND value = ?"
                " AND expires_at > ?",
                (value, self._update_expires_at(value), key, expected, now),
            )
        return changed > 0

    def _update_expires_at(self, value: Any) -> float:
        expires_ms = _put_expires_ms(value, None)
        return NO_TTL_EXPIRES_AT if expires_ms is None else expires_ms / 1000

    async def delete(self, key: str) -> None:
        await self._write("DELETE FROM kv WHERE key = ?", (key,))

    async def _insert(self, key: str, value: Any, expires_at: float) -> bool:
        changed = await self._write(
            "INSERT OR IGNORE INTO kv (key, value, expires_at) VALUES (?, ?, ?)",
            (key, value, expires_at),
            prune=True,
        )
        return changed > 0
