"""Atomic SQL-backed store for Postgres and SQLite.

Values live as text in one table (``mppx_store`` by default, created on first use) with
an ``expires`` column for temporary claims. Every write is a single statement, so it
needs no interactive transactions, only ``ON CONFLICT`` and ``RETURNING`` (Postgres,
SQLite 3.35+). The table has the layout of mppx's ``Store.sql()``, with ``expires`` in
milliseconds since the Unix epoch. Values put with ``ttl_ms`` are stored as mppx stores
them, in its expiring record (``{"expires":…,"type":"mppx:expiring","value":…}`` JSON text)
with the ``expires`` column set, so pympp and mppx read each other's expiring values and
replay markers. Other values are stored as given rather than as mppx's JSON, so give a pympp
server its own table unless its values are JSON text.

Use :meth:`SQLStore.postgres` with an ``asyncpg`` pool (``pip install pympp[postgres]``),
:meth:`SQLStore.sqlite` with an ``aiosqlite`` connection (``pip install pympp[sqlite]``),
or pass any :class:`SQLDriver`.

Example::

    import asyncpg
    from mpp.stores import SQLStore

    store = SQLStore.postgres(await asyncpg.create_pool(DATABASE_URL))
"""

from __future__ import annotations

import asyncio
import re
import time
import weakref
from collections.abc import Callable, Sequence
from typing import Any, Literal, Protocol, TypeVar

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

SQLDialect = Literal["postgres", "sqlite"]
"""Placeholder style: Postgres numbers them (``$1``), SQLite uses ``?``."""

_TABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?")

_PURGE_INTERVAL_SECONDS = 60.0
"""Least time between the automatic purges of expired rows that expiring claims trigger."""


def _quote_table(table: str) -> str:
    """Quote each part of a validated table name, so reserved words such as select work."""
    return ".".join(f'"{part}"' for part in table.split("."))


class SQLDriver(Protocol):
    """Runs one statement with positional parameters and returns its rows."""

    @property
    def dialect(self) -> SQLDialect:
        """Placeholder style of :meth:`query`'s statements."""
        ...

    async def query(self, sql: str, params: Sequence[Any]) -> Sequence[Sequence[Any]]:
        """Run *sql* (with ``?`` or ``$N`` placeholders, per :attr:`dialect`) and return rows."""
        ...


class _PostgresDriver:
    dialect: SQLDialect = "postgres"

    def __init__(self, client: Any) -> None:
        self._client = client

    async def query(self, sql: str, params: Sequence[Any]) -> Sequence[Sequence[Any]]:
        return await self._client.fetch(sql, *params)


# One lock per aiosqlite connection, shared by every store on it: a statement started
# between a write's cursor close and its commit makes that commit fail with "SQL statements
# in progress" although the write already happened.
_SQLITE_LOCKS: weakref.WeakKeyDictionary[Any, asyncio.Lock] = weakref.WeakKeyDictionary()


class _SQLiteDriver:
    dialect: SQLDialect = "sqlite"

    def __init__(self, db: Any) -> None:
        self._db = db
        try:
            self._lock = _SQLITE_LOCKS.setdefault(db, asyncio.Lock())
        except TypeError:  # not weak-referenceable: lock this driver's own statements
            self._lock = asyncio.Lock()

    async def query(self, sql: str, params: Sequence[Any]) -> Sequence[Sequence[Any]]:
        async with self._lock:
            # The store commits and rolls back the whole connection, so it must not run
            # inside a transaction the application opened on it.
            if self._db.in_transaction:
                raise RuntimeError(
                    "SQLStore.sqlite needs a dedicated connection: it has an open transaction."
                )
            try:
                async with self._db.execute(sql, tuple(params)) as cursor:
                    rows = await cursor.fetchall()
                await self._db.commit()
            except BaseException:
                # sqlite3 opened a transaction before a write: never leave it holding locks.
                await self._db.rollback()
                raise
            return rows


class SQLStore:
    """Atomic key-value store on a SQL database, shared by every process using the table.

    Implements :class:`~mpp.store.AtomicStore` with mppx's SQL store's ``try_claim`` and
    ``release_claim`` fast paths, and the older
    :class:`~mpp.store.ExpiringStore`, :class:`~mpp.store.ExpiringPutStore` and
    :class:`~mpp.store.CompareAndSetStore`.
    Keys written by ``put``, ``update``, ``put_if_absent`` and ``compare_and_set`` never
    expire; ``put(..., ttl_ms=...)`` values, replay markers (from :func:`~mpp.store.try_claim`
    or written directly) and ``put_if_absent_until`` claims expire at their deadline, after
    which ``get`` reports them missing and the next claim replaces them in the same statement.
    Expiring writes also purge expired rows, at most once a minute per store, so the table
    stays bounded although replay keys are rarely written twice; :meth:`purge_expired` purges
    on demand.

    Args:
        driver: Runs the statements; see :meth:`postgres` and :meth:`sqlite`.
        table: Table holding the values, optionally schema-qualified.
        create_table: Create the table on first use (``CREATE TABLE IF NOT EXISTS``).
            Set ``False`` when migrations create it.
        max_attempts: Compare-and-swap attempts before ``update`` raises
            :class:`~mpp.store.UpdateConflictError`, as mppx's ``maxAttempts``.

    Raises:
        ValueError: If *table* is not a plain or schema-qualified SQL identifier.
    """

    def __init__(
        self,
        driver: SQLDriver,
        *,
        table: str = "mppx_store",
        create_table: bool = True,
        max_attempts: int = _MAX_UPDATE_ATTEMPTS,
    ) -> None:
        if not _TABLE_NAME.fullmatch(table):
            raise ValueError(f'Invalid SQL store table name: "{table}".')
        self._driver = driver
        self._table = table
        self._quoted = _quote_table(table)
        self._ready = not create_table
        self._lock = asyncio.Lock()
        self._purged_at: float | None = None
        self._max_attempts = max_attempts

    @classmethod
    def postgres(
        cls,
        client: Any,
        *,
        table: str = "mppx_store",
        create_table: bool = True,
        max_attempts: int = _MAX_UPDATE_ATTEMPTS,
    ) -> SQLStore:
        """Store on an ``asyncpg`` pool or connection (anything with ``fetch(sql, *args)``).

        Use a pool when requests run concurrently: one connection runs one query at a time.
        """
        return cls(
            _PostgresDriver(client),
            table=table,
            create_table=create_table,
            max_attempts=max_attempts,
        )

    @classmethod
    def sqlite(
        cls,
        db: Any,
        *,
        table: str = "mppx_store",
        create_table: bool = True,
        max_attempts: int = _MAX_UPDATE_ATTEMPTS,
    ) -> SQLStore:
        """Store on a dedicated ``aiosqlite`` connection; each statement commits on its own.

        Don't share the connection with other application work: the store commits and
        rolls back the connection's transaction, and refuses to run while one is open.
        """
        return cls(
            _SQLiteDriver(db), table=table, create_table=create_table, max_attempts=max_attempts
        )

    async def _ensure_table(self) -> None:
        if self._ready:
            return
        async with self._lock:
            if self._ready:
                return
            try:
                await self._driver.query(
                    f"CREATE TABLE IF NOT EXISTS {self._quoted} "
                    "(key TEXT PRIMARY KEY, value TEXT NOT NULL, expires DOUBLE PRECISION)",
                    [],
                )
            except Exception:
                # Concurrent CREATE TABLE IF NOT EXISTS from other processes can fail on
                # Postgres (duplicate catalog row) although the table now exists: probe it.
                try:
                    await self._driver.query(f"SELECT 1 FROM {self._quoted} WHERE 1 = 0", [])
                except Exception:
                    pass
                else:
                    self._ready = True
                    return
                raise
            self._ready = True

    async def _query(self, sql: str, params: Sequence[Any]) -> Sequence[Sequence[Any]]:
        await self._ensure_table()
        if self._driver.dialect == "postgres":
            counter = iter(range(1, len(params) + 1))
            sql = re.sub(r"\?", lambda _: f"${next(counter)}", sql)
        return await self._driver.query(sql, params)

    async def purge_expired(self) -> int:
        """Delete rows whose expiry has passed and return how many were removed.

        Replay keys are rarely written twice, so expired claims are not replaced in place;
        call this periodically (for example from a background task) to bound the table.
        Rows without an expiry and live claims are never touched.
        """
        rows = await self._query(
            f"DELETE FROM {self._quoted} WHERE expires IS NOT NULL AND expires <= ? RETURNING key",
            [_now_ms()],
        )
        return len(rows)

    async def get(self, key: str) -> Any | None:
        return _decode_stored(await self._read(key))

    async def _read(self, key: str) -> Any | None:
        rows = await self._query(
            f"SELECT value FROM {self._quoted} WHERE key = ? AND (expires IS NULL OR expires > ?)",
            [key, _now_ms()],
        )
        return rows[0][0] if rows else None

    async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
        """Write *value*, replacing any value and expiry; with *ttl_ms*, until it expires.

        A replay marker expires at its own deadline, as mppx's SQL store writes it. With
        *ttl_ms*, the value is stored as mppx's expiring record (see the module docs); a value
        without one that has that record's shape is stored inside a record that never expires,
        so it reads back as written.
        """
        if value is None:
            await self.delete(key)
            return
        stored, expires = _put_stored(value, ttl_ms)
        await self._upsert(key, stored, expires)
        if expires is not None:
            await self._purge_periodically()

    async def update(self, key: str, fn: Callable[[Any | None], Change[_T]]) -> _T:
        """Atomic read-modify-write: one conditional statement per attempt, retried on conflict.

        A write replaces the row's expiry: none, or a replay marker's own deadline.

        Raises:
            UpdateConflictError: When the write conflicted on every attempt.
        """
        return await _compare_and_swap(
            key=key,
            fn=fn,
            read=lambda: self._read(key),
            swap=lambda expected, value: self._swap(key, expected, value),
            label="SQL store",
            max_attempts=self._max_attempts,
            decode=_decode_stored,
            encode=_encode_stored,
        )

    async def try_claim(self, key: str, expires: float, owner: str | None = None) -> bool:
        """Claim *key* until *expires* in one statement, as mppx's SQL ``tryClaim``.

        Inserts the replay marker, or replaces a row whose expiry has passed. Prefer
        :func:`~mpp.store.try_claim`, which calls this.
        """
        if not _future_ms(expires):
            return False
        claimed = await self._claim(key, _encode_marker(expires, owner), expires)
        await self._purge_periodically()
        # The claim's own expiry may have passed while the statement ran.
        return claimed and _future_ms(expires)

    async def release_claim(self, key: str, owner: str) -> None:
        """Delete *key*'s claim only while *owner* holds it, as mppx's SQL ``releaseClaim``.

        Prefer :func:`~mpp.store.release_claim`, which calls this.
        """
        current = await self._read(key)
        if current is not None and _claim_owned_by(_decode_stored(current), owner):
            await self._query(
                f"DELETE FROM {self._quoted} WHERE key = ? AND value = ?", [key, current]
            )

    async def _swap(self, key: str, expected: Any | None, value: Any | None) -> bool:
        expires = None if value is None else _put_expires_ms(value, None)
        if expected is None:
            if value is None:
                return await self.get(key) is None
            claimed = await self._claim(key, value, expires)
        elif value is None:
            rows = await self._query(
                f"DELETE FROM {self._quoted} WHERE key = ? AND value = ? "
                "AND (expires IS NULL OR expires > ?) RETURNING key",
                [key, expected, _now_ms()],
            )
            return len(rows) > 0
        else:
            rows = await self._query(
                f"UPDATE {self._quoted} SET value = ?, expires = ? WHERE key = ? AND value = ? "
                "AND (expires IS NULL OR expires > ?) RETURNING key",
                [value, expires, key, expected, _now_ms()],
            )
            claimed = len(rows) > 0
        if expires is not None:
            await self._purge_periodically()
        return claimed

    async def put_until(self, key: str, value: Any, expires_at: float) -> None:
        """Write expiring at *expires_at*, replacing any value and expiry, in one statement.

        .. deprecated::
            Use ``put(key, value, ttl_ms=...)``; this is a thin wrapper around it.
        """
        _validate_expiry(expires_at)
        await self.put(key, value, ttl_ms=_ttl_ms_until(expires_at))

    async def _upsert(self, key: str, value: Any, expires: float | None) -> None:
        await self._query(
            f"INSERT INTO {self._quoted} (key, value, expires) VALUES (?, ?, ?) "
            "ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires = excluded.expires",
            [key, value, expires],
        )

    async def delete(self, key: str) -> None:
        await self._query(f"DELETE FROM {self._quoted} WHERE key = ?", [key])

    async def put_if_absent(self, key: str, value: Any) -> bool:
        """Atomic insert of a claim that never expires, replacing only an expired row.

        .. deprecated::
            Use :func:`~mpp.store.try_claim` or :meth:`update`.
        """
        return await self._claim(key, _encode_stored(value), None)

    async def put_if_absent_until(self, key: str, value: Any, expires_at: float) -> bool:
        """Atomic insert expiring at *expires_at*, replacing only an expired row.

        .. deprecated::
            Use :func:`~mpp.store.try_claim` or :meth:`update`.
        """
        _validate_expiry(expires_at)
        # The claim's own deadline may have passed while the statement ran.
        claimed = await self._claim(key, _encode_stored(value), expires_at * 1000)
        await self._purge_periodically()
        return claimed and expires_at > time.time()

    async def _purge_periodically(self) -> None:
        # Replay keys (one per challenge or transaction) are never claimed again, so
        # without this their expired rows would stay forever.
        now = time.monotonic()
        if self._purged_at is not None and now - self._purged_at < _PURGE_INTERVAL_SECONDS:
            return
        self._purged_at = now
        try:
            await self.purge_expired()
        except Exception:
            # The claim already succeeded or failed on its own; a purge error must not
            # change its result, and the next interval retries.
            pass

    async def compare_and_set(self, key: str, expected: Any | None, value: Any | None) -> bool:
        """Atomic conditional write: one statement keyed on the current stored value.

        *expected* is compared with the value ``get`` returns, so a value put with
        ``ttl_ms`` matches; a write keeps its expiry.

        .. deprecated::
            Use :meth:`update`.
        """
        raw = await self._read(key)
        current = None if raw is None else _decode_stored(raw)
        if current != expected:
            return False
        if current is None:
            # Absent, or an expiring record that has expired: write without an expiry.
            if value is None:
                return True
            if raw is None:
                return await self._claim(key, _encode_stored(value), None)
            rows = await self._query(
                f"UPDATE {self._quoted} SET value = ?, expires = NULL WHERE key = ? AND value = ? "
                "RETURNING key",
                [_encode_stored(value), key, raw],
            )
        elif value is None:
            rows = await self._query(
                f"DELETE FROM {self._quoted} WHERE key = ? AND value = ? "
                "AND (expires IS NULL OR expires > ?) RETURNING key",
                [key, raw, _now_ms()],
            )
        else:
            rows = await self._query(
                f"UPDATE {self._quoted} SET value = ? WHERE key = ? AND value = ? "
                "AND (expires IS NULL OR expires > ?) RETURNING key",
                [_rewrap_stored(raw, value), key, raw, _now_ms()],
            )
        return len(rows) > 0

    async def _claim(self, key: str, value: Any, expires_at: float | None) -> bool:
        # One statement: insert the row, or replace one whose expiry has passed.
        rows = await self._query(
            f"INSERT INTO {self._quoted} AS existing (key, value, expires) VALUES (?, ?, ?) "
            "ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires = excluded.expires "
            "WHERE existing.expires IS NOT NULL AND existing.expires <= ? RETURNING key",
            [key, value, expires_at, _now_ms()],
        )
        return len(rows) > 0


def _now_ms() -> float:
    """The current time in milliseconds since the Unix epoch, the unit of ``expires``."""
    return time.time() * 1000
