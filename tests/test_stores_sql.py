"""Tests for SQLStore on SQLite, and on Postgres when POSTGRES_URL is set.

Mirrors mppx src/Store.test.ts (Store.sql) and src/Store.postgres.test.ts. Run Postgres with:
    POSTGRES_URL=postgres://postgres:postgres@localhost:5432/postgres uv run pytest -m postgres
"""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import time
import uuid
from collections.abc import Callable, Sequence
from typing import Any

import pytest

from mpp.store import AtomicStore, Change, _encode_marker, try_claim
from mpp.stores.sql import SQLDialect, SQLStore

POSTGRES_URL = os.environ.get("POSTGRES_URL")


class Clock:
    """Shifts time.time, which the store passes to SQL as the current time."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.offset = 0.0
        real = time.time
        monkeypatch.setattr(time, "time", lambda: real() + self.offset)

    def advance(self, seconds: float) -> None:
        self.offset += seconds


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return Clock(monkeypatch)


@pytest.fixture(
    params=[
        "sqlite",
        pytest.param(
            "postgres",
            marks=[
                pytest.mark.postgres,
                pytest.mark.skipif(
                    not POSTGRES_URL, reason="POSTGRES_URL not set (no Postgres instance)"
                ),
            ],
        ),
    ]
)
async def database(request: pytest.FixtureRequest, tmp_path):
    """Yields (make_store, run_sql) over a fresh table name per test."""
    table = f"mppx_store_{uuid.uuid4().hex[:8]}"
    if request.param == "sqlite":
        import aiosqlite

        db = await aiosqlite.connect(str(tmp_path / "sql.db"))

        def make(**kwargs: Any) -> SQLStore:
            return SQLStore.sqlite(db, **{"table": table, **kwargs})

        async def run(sql: str) -> None:
            await db.execute(sql)
            await db.commit()

        yield make, run
        await db.close()
    else:
        import asyncpg

        pool = await asyncpg.create_pool(POSTGRES_URL, min_size=1, max_size=10)

        def make(**kwargs: Any) -> SQLStore:
            return SQLStore.postgres(pool, **{"table": table, **kwargs})

        async def run(sql: str) -> None:
            await pool.execute(sql)

        yield make, run
        for name in (table, f"public.{table}_custom", f"{table}_premade"):
            await pool.execute(f"DROP TABLE IF EXISTS {name}")
        await pool.close()


@pytest.fixture
def store(database) -> SQLStore:
    return database[0]()


class TestKeyValue:
    async def test_implements_atomic_store(self, store: SQLStore) -> None:
        assert isinstance(store, AtomicStore)

    async def test_get_put_delete(self, store: SQLStore) -> None:
        assert await store.get("k") is None
        await store.put("k", '{"n":1}')
        assert await store.get("k") == '{"n":1}'
        await store.put("k", '{"n":2}')
        assert await store.get("k") == '{"n":2}'
        await store.delete("k")
        assert await store.get("k") is None

    async def test_instances_share_the_table(self, database) -> None:
        make, _ = database
        first, second = make(), make()
        expires = _in_ms(60)
        assert await try_claim(first, "k", expires, "first")
        assert await second.get("k") == _encode_marker(expires, "first")
        assert await try_claim(second, "k", expires, "second") is False


def _in_ms(seconds: float) -> int:
    """Unix milliseconds *seconds* from now, as a claim's ``expires``."""
    return int((time.time() + seconds) * 1000)


class TestSwap:
    """The conditional statement ``update`` commits each attempt with."""

    async def test_swaps_matching_value(self, store: SQLStore) -> None:
        await store.put("k", "a")
        assert await store._swap("k", "a", "b") is True
        assert await store.get("k") == "b"

    async def test_refuses_on_conflict(self, store: SQLStore) -> None:
        await store.put("k", "a")
        assert await store._swap("k", "stale", "b") is False
        assert await store.get("k") == "a"

    async def test_inserts_absent_key(self, store: SQLStore) -> None:
        assert await store._swap("k", None, "a") is True
        assert await store._swap("k", None, "b") is False
        assert await store.get("k") == "a"

    async def test_refuses_when_expected_key_is_absent(self, store: SQLStore) -> None:
        assert await store._swap("k", "a", "b") is False
        assert await store.get("k") is None

    async def test_deletes_matching_value(self, store: SQLStore) -> None:
        await store.put("k", "a")
        assert await store._swap("k", "stale", None) is False
        assert await store.get("k") == "a"
        assert await store._swap("k", "a", None) is True
        assert await store.get("k") is None

    async def test_absent_to_absent_reports_absence(self, store: SQLStore) -> None:
        assert await store._swap("k", None, None) is True
        await store.put("k", "a")
        assert await store._swap("k", None, None) is False

    async def test_replaces_expiry_and_ignores_expired_rows(
        self, store: SQLStore, clock: Clock
    ) -> None:
        # Rows with an expiry, as earlier releases' put_if_absent_until wrote them.
        await store._upsert("live", "a", _in_ms(10))
        await store._upsert("k", "a", _in_ms(10))
        # A write replaces the expiry, as mppx's update does.
        assert await store._swap("live", "a", "b") is True
        clock.advance(11)
        assert await store.get("live") == "b"
        assert await store.get("k") is None
        assert await store._swap("k", "a", "c") is False
        assert await store._swap("k", "a", None) is False
        assert await store._swap("k", None, None) is True
        assert await store._swap("k", None, "fresh") is True
        clock.advance(3600)
        assert await store.get("k") == "fresh"

    async def test_concurrent_swaps_have_one_winner(self, store: SQLStore) -> None:
        await store.put("k", "start")
        results = await asyncio.gather(*(store._swap("k", "start", str(i)) for i in range(20)))
        assert results.count(True) == 1
        assert await store.get("k") == str(results.index(True))

    async def test_concurrent_writes_from_stores_sharing_a_connection(self, database) -> None:
        make, _ = database
        first, second = make(), make()
        await first.get("warm")

        def write(value: str) -> Callable[[Any], Change[bool]]:
            return lambda current: Change.set(value, current is None)

        results = await asyncio.gather(
            *((first if i % 2 else second).update(f"k{i}", write(str(i))) for i in range(50)),
            *((first if i % 2 else second).put(f"p{i}", str(i)) for i in range(50)),
        )
        assert all(r in (True, None) for r in results)
        assert [await first.get(f"k{i}") for i in range(50)] == [str(i) for i in range(50)]
        assert [await second.get(f"p{i}") for i in range(50)] == [str(i) for i in range(50)]


class TestExpiringPut:
    async def test_expires_and_a_later_put_replaces_the_expiry(
        self, store: SQLStore, clock: Clock
    ) -> None:
        await store.put("k", "value", ttl_ms=10_000)
        await store.put("replaced", "first", ttl_ms=10_000)
        await store.put("replaced", "second")
        assert await store.get("k") == "value"
        assert await try_claim(store, "k", _in_ms(60)) is False
        clock.advance(11)
        assert await store.get("k") is None
        assert await store.get("replaced") == "second"
        assert await try_claim(store, "k", _in_ms(60), "o") is True
        assert json.loads(await store.get("k") or "")["owner"] == "o"


class TestExpiringClaim:
    async def test_refused_before_expiry_reused_after(self, store: SQLStore, clock: Clock) -> None:
        first = _in_ms(10)
        assert await try_claim(store, "claim", first, "first") is True
        assert await try_claim(store, "claim", _in_ms(10), "second") is False
        assert await try_claim(store, "claim", _in_ms(3600)) is False
        assert await store.get("claim") == _encode_marker(first, "first")
        clock.advance(11)
        assert await store.get("claim") is None
        second = _in_ms(10)
        assert await try_claim(store, "claim", second, "second") is True
        assert await store.get("claim") == _encode_marker(second, "second")

    async def test_never_replaces_a_persistent_key(self, store: SQLStore, clock: Clock) -> None:
        await store.put("k", "persistent")
        assert await try_claim(store, "k", _in_ms(10)) is False
        clock.advance(3600)
        assert await try_claim(store, "k", _in_ms(10)) is False
        assert await store.get("k") == "persistent"

    async def test_concurrent_claims_have_one_winner(self, store: SQLStore) -> None:
        expires = _in_ms(60)
        results = await asyncio.gather(
            *(try_claim(store, "claim", expires, str(i)) for i in range(20))
        )
        assert results.count(True) == 1
        assert await store.get("claim") == _encode_marker(expires, str(results.index(True)))

    async def test_concurrent_claims_of_an_expired_row_have_one_winner(
        self, store: SQLStore, clock: Clock
    ) -> None:
        assert await try_claim(store, "claim", _in_ms(10), "old")
        clock.advance(11)
        expires = _in_ms(60)
        results = await asyncio.gather(
            *(try_claim(store, "claim", expires, str(i)) for i in range(20))
        )
        assert results.count(True) == 1
        assert await store.get("claim") == _encode_marker(expires, str(results.index(True)))


class TestPurgeExpired:
    async def test_deletes_only_expired_claims(self, store: SQLStore, clock: Clock) -> None:
        await store.put("permanent", "1")
        await store.update("forever", lambda _: Change.set("2"))
        assert await try_claim(store, "short", _in_ms(10))
        live = _in_ms(100)
        assert await try_claim(store, "live", live)
        assert await store.purge_expired() == 0
        clock.advance(11)
        assert await store.purge_expired() == 1
        assert await store.get("permanent") == "1"
        assert await store.get("forever") == "2"
        assert await store.get("live") == _encode_marker(live, None)
        assert await store.purge_expired() == 0

    async def test_expiring_claims_purge_expired_rows_periodically(
        self, store: SQLStore, clock: Clock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import mpp.stores.sql as sql

        monotonic = [1000.0]
        monkeypatch.setattr(sql.time, "monotonic", lambda: monotonic[0])
        assert await try_claim(store, "old", _in_ms(10))
        clock.advance(11)
        # Within the interval of the first claim's purge: the expired row stays.
        assert await try_claim(store, "new", _in_ms(100))
        assert await store.purge_expired() == 1
        assert await try_claim(store, "old2", _in_ms(10))
        clock.advance(11)
        monotonic[0] += sql._PURGE_INTERVAL_SECONDS  # pyright: ignore[reportPrivateUsage]
        assert await try_claim(store, "newer", _in_ms(100))
        assert await store.purge_expired() == 0
        assert await store.get("new") is not None
        assert await store.get("newer") is not None

    async def test_purge_errors_do_not_change_the_claim(self) -> None:
        class FailingPurge(FakeDriver):
            async def query(self, sql: str, params: Sequence[Any]) -> Sequence[Sequence[Any]]:
                await super().query(sql, params)
                if sql.startswith("DELETE"):
                    raise RuntimeError("purge failed")
                return [("k",)]

        store = SQLStore(FailingPurge(), create_table=False)
        assert await try_claim(store, "k", _in_ms(60)) is True

    async def test_stores_expiry_in_milliseconds(self, database) -> None:
        make, _ = database
        store = make()
        expires = _in_ms(60)
        assert await try_claim(store, "claim", expires)
        rows = await store._query(  # pyright: ignore[reportPrivateUsage]
            f"SELECT expires FROM {store._table} WHERE key = ?",  # pyright: ignore[reportPrivateUsage]
            ["claim"],
        )
        assert rows[0][0] == pytest.approx(expires)


class TestTable:
    @pytest.mark.parametrize(
        "table", ["", "1abc", "store; DROP TABLE x", "a.b.c", "a-b", "a.", "my table"]
    )
    def test_rejects_invalid_table_names(self, table: str) -> None:
        with pytest.raises(ValueError, match="Invalid SQL store table name"):
            SQLStore.sqlite(object(), table=table)

    async def test_reserved_word_table_names_work(self, tmp_path) -> None:
        import aiosqlite

        async with aiosqlite.connect(str(tmp_path / "reserved.db")) as db:
            store = SQLStore.sqlite(db, table="select")
            assert await store.update("k", lambda _: Change.set("v", True))
            assert await store.get("k") == "v"
            assert await store.purge_expired() == 0

    async def test_custom_schema_qualified_table(self, database) -> None:
        make, _ = database
        table = make()._table + "_custom"
        schema = "public" if make()._driver.dialect == "postgres" else "main"
        custom = make(table=f"{schema}.{table}")
        default = make()
        await custom.put("k", "custom")
        assert await custom.get("k") == "custom"
        assert await default.get("k") is None

    async def test_create_table_false_uses_an_existing_table(self, database) -> None:
        make, run = database
        table = make()._table + "_premade"
        missing = make(table=table, create_table=False)
        with pytest.raises(Exception):  # noqa: B017 - the driver's own error
            await missing.get("k")
        await run(
            f"CREATE TABLE {table} "
            "(key TEXT PRIMARY KEY, value TEXT NOT NULL, expires DOUBLE PRECISION)"
        )
        assert await missing.update("k", lambda _: Change.set("v", True))
        assert await missing.get("k") == "v"


class FakeDriver:
    """Records statements; optionally fails CREATE TABLE and the probe."""

    def __init__(
        self, dialect: SQLDialect = "sqlite", *, fail_create: bool = False, probe_ok: bool = True
    ) -> None:
        self.dialect: SQLDialect = dialect
        self.fail_create = fail_create
        self.probe_ok = probe_ok
        self.statements: list[tuple[str, Sequence[Any]]] = []

    async def query(self, sql: str, params: Sequence[Any]) -> Sequence[Sequence[Any]]:
        self.statements.append((sql, params))
        if sql.startswith("CREATE") and self.fail_create:
            raise RuntimeError("duplicate key value violates unique constraint")
        if sql.startswith("SELECT 1") and not self.probe_ok:
            raise RuntimeError("relation does not exist")
        return []


class TestDriver:
    async def test_creates_the_table_once(self) -> None:
        driver = FakeDriver()
        store = SQLStore(driver)
        await asyncio.gather(store.get("a"), store.get("b"), store.put("c", "v"))
        creates = [sql for sql, _ in driver.statements if sql.startswith("CREATE")]
        assert creates == [
            'CREATE TABLE IF NOT EXISTS "mppx_store" '
            "(key TEXT PRIMARY KEY, value TEXT NOT NULL, expires DOUBLE PRECISION)"
        ]

    async def test_tolerates_a_concurrent_create_when_the_table_exists(self) -> None:
        driver = FakeDriver(fail_create=True)
        store = SQLStore(driver)
        assert await store.get("k") is None
        assert await store.get("k") is None
        assert sum(sql.startswith("CREATE") for sql, _ in driver.statements) == 1

    async def test_raises_and_retries_when_create_fails(self) -> None:
        driver = FakeDriver(fail_create=True, probe_ok=False)
        store = SQLStore(driver)
        with pytest.raises(RuntimeError, match="duplicate key"):
            await store.get("k")
        driver.fail_create = False
        assert await store.get("k") is None

    async def test_postgres_numbers_placeholders(self) -> None:
        driver = FakeDriver("postgres")
        store = SQLStore(driver, create_table=False)
        await store._swap("k", "a", "b")
        sql, params = driver.statements[-1]
        assert "?" not in sql
        assert "value = $1, expires = $2 WHERE key = $3 AND value = $4" in sql
        assert "expires > $5" in sql
        assert params[:4] == ["b", None, "k", "a"]

    async def test_postgres_adapter_calls_fetch(self) -> None:
        calls: list[tuple[Any, ...]] = []

        class Client:
            async def fetch(self, sql: str, *args: Any) -> list[tuple[Any, ...]]:
                calls.append((sql, *args))
                return [("k",)]

        store = SQLStore.postgres(Client(), table="s.t", create_table=False)
        expires = _in_ms(60)
        assert await try_claim(store, "k", expires) is True
        sql, *args = calls[0]
        assert sql.startswith(
            'INSERT INTO "s"."t" AS existing (key, value, expires) VALUES ($1, $2, $3)'
        )
        assert args[:3] == ["k", _encode_marker(expires, None), expires]

    async def test_sqlite_rolls_back_a_failed_statement(self) -> None:
        import aiosqlite

        async with aiosqlite.connect(":memory:") as db:
            store = SQLStore.sqlite(db)
            await store.put("k", "v")
            with pytest.raises(sqlite3.IntegrityError):
                await store._driver.query(  # pyright: ignore[reportPrivateUsage]
                    "INSERT INTO mppx_store (key, value) VALUES (?, NULL)", ["x"]
                )
            assert not db.in_transaction
            assert await store.get("k") == "v"

    def test_lazy_export(self) -> None:
        import mpp.stores

        assert mpp.stores.SQLStore is SQLStore


class TestSQLiteConnection:
    async def test_refuses_a_connection_with_an_open_transaction(self, tmp_path) -> None:
        import aiosqlite

        async with aiosqlite.connect(str(tmp_path / "shared.db")) as db:
            store = SQLStore.sqlite(db)
            await store.put("k", "v")
            await db.execute("CREATE TABLE app (id INTEGER)")
            await db.execute("INSERT INTO app VALUES (1)")
            with pytest.raises(RuntimeError, match="dedicated connection"):
                await store.get("k")
            # The application's pending write is neither committed nor rolled back.
            assert db.in_transaction
            await db.rollback()
            assert await store.get("k") == "v"
