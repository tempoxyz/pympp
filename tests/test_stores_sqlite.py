"""Tests for SQLiteStore."""

from __future__ import annotations

import asyncio
import sys
import time
from unittest.mock import patch

import pytest

from mpp.store import Change, _encode_marker, try_claim
from mpp.stores.sqlite import SQLiteStore


@pytest.mark.asyncio
@pytest.mark.skipif(sys.version_info < (3, 12), reason="sqlite3 autocommit needs Python 3.12")
async def test_writes_commit_on_an_autocommit_connection(tmp_path) -> None:
    import aiosqlite

    path = str(tmp_path / "autocommit.db")
    async with await SQLiteStore.create(path):
        pass
    db = await aiosqlite.connect(path, autocommit=True)
    try:
        store = SQLiteStore(db)
        await store.put("k", "v")
        assert await store.update("n", lambda current: Change.set("1", current)) is None
        assert await try_claim(store, "c", (time.time() + 60) * 1000, "o") is True
        assert not db.in_transaction
        async with await SQLiteStore.create(path) as other:
            assert await other.get("k") == "v"
            assert await other.get("n") == "1"
            await other.put("w", "x")
    finally:
        await db.close()


@pytest.mark.asyncio
@pytest.mark.skipif(sys.version_info < (3, 12), reason="sqlite3 autocommit needs Python 3.12")
async def test_cancelled_write_still_commits_on_an_autocommit_connection(tmp_path) -> None:
    import aiosqlite

    path = str(tmp_path / "cancel.db")
    async with await SQLiteStore.create(path):
        pass
    holder = await aiosqlite.connect(path, autocommit=True)
    db = await aiosqlite.connect(path, autocommit=True)
    try:
        store = SQLiteStore(db)
        # Hold the write lock so the store's BEGIN IMMEDIATE waits, then cancel the caller.
        await holder.execute("BEGIN IMMEDIATE")
        write = asyncio.ensure_future(store.put("k", "v"))
        await asyncio.sleep(0.1)
        write.cancel()
        with pytest.raises(asyncio.CancelledError):
            await write
        await holder.execute("COMMIT")

        await store.put("k2", "v2")
        assert not db.in_transaction
        async with await SQLiteStore.create(path) as other:
            assert await other.get("k") == "v"
            assert await other.get("k2") == "v2"
    finally:
        await db.close()
        await holder.close()


@pytest.mark.asyncio
async def test_concurrent_updates_across_connections_never_lose_writes(tmp_path) -> None:
    path = str(tmp_path / "shared.db")
    stores = [await SQLiteStore.create(path) for _ in range(4)]
    try:

        async def increment(store: SQLiteStore) -> None:
            for _ in range(10):
                await store.update("n", lambda current: Change.set(str(int(current or 0) + 1)))

        # Several coroutines per connection and several connections, as server workers do.
        await asyncio.gather(*(increment(stores[i % 4]) for i in range(12)))
        assert await stores[0].get("n") == "120"
    finally:
        for store in stores:
            await store.close()


@pytest.fixture
async def store():
    s = await SQLiteStore.create(":memory:")
    yield s
    await s.close()


class TestSQLiteStore:
    @pytest.mark.asyncio
    async def test_put_and_get(self, store) -> None:
        await store.put("key1", "value1")
        result = await store.get("key1")
        assert result == "value1"

    @pytest.mark.asyncio
    async def test_get_returns_none_when_missing(self, store) -> None:
        result = await store.get("nonexistent")
        assert result is None

    @pytest.mark.asyncio
    async def test_delete(self, store) -> None:
        await store.put("key1", "value1")
        await store.delete("key1")
        result = await store.get("key1")
        assert result is None

    @pytest.mark.asyncio
    async def test_put_overwrites(self, store) -> None:
        await store.put("key1", "old")
        await store.put("key1", "new")
        result = await store.get("key1")
        assert result == "new"

    @pytest.mark.asyncio
    async def test_expired_key_returns_none(self, store) -> None:
        """Keys past their TTL should not be returned by get()."""
        far_past = time.time() - 1000
        await store._db.execute(
            "INSERT INTO kv (key, value, expires_at) VALUES (?, ?, ?)",
            ("expired", "old", far_past),
        )
        await store._db.commit()
        assert await store.get("expired") is None

    @pytest.mark.asyncio
    async def test_try_claim_reclaims_expired_key(self, store) -> None:
        """An expired key should be cleaned up, allowing a new insert."""
        far_past = time.time() - 1000
        await store._db.execute(
            "INSERT INTO kv (key, value, expires_at) VALUES (?, ?, ?)",
            ("reclaim", "old", far_past),
        )
        await store._db.commit()

        expires = int((time.time() + 60) * 1000)
        result = await try_claim(store, "reclaim", expires, "new")
        assert result is True
        assert await store.get("reclaim") == _encode_marker(expires, "new")

    @pytest.mark.asyncio
    async def test_try_claim_prunes_expired_rows_globally(self, store) -> None:
        far_past = time.time() - 1000
        await store._db.executemany(
            "INSERT INTO kv (key, value, expires_at) VALUES (?, ?, ?)",
            [("expired-a", "old", far_past), ("expired-b", "old", far_past)],
        )
        await store._db.commit()

        result = await try_claim(store, "fresh", (time.time() + 60) * 1000)
        assert result is True

        cursor = await store._db.execute("SELECT key FROM kv ORDER BY key")
        rows = await cursor.fetchall()
        assert rows == [("fresh",)]

    @pytest.mark.asyncio
    async def test_context_manager(self) -> None:
        async with await SQLiteStore.create(":memory:") as store:
            await store.put("ctx", "val")
            assert await store.get("ctx") == "val"

    @pytest.mark.asyncio
    async def test_custom_ttl(self) -> None:
        store = await SQLiteStore.create(":memory:", ttl_seconds=1)
        await store.put("short", "val")
        assert await store.get("short") == "val"

        with patch("mpp.stores.sqlite.time") as mock_time:
            mock_time.time.return_value = time.time() + 2
            assert await store.get("short") is None

        await store.close()

    @pytest.mark.asyncio
    async def test_replay_claim_survives_ttl_and_reopen(self, tmp_path) -> None:
        path = str(tmp_path / "replay.db")
        with patch("mpp.stores.sqlite.time.time", return_value=1000):
            async with await SQLiteStore.create(path, ttl_seconds=1) as store:
                assert await try_claim(store, "replay", 4_600_000, "original") is True

        with patch("mpp.stores.sqlite.time.time", return_value=1002):
            async with await SQLiteStore.create(path, ttl_seconds=1) as store:
                assert await try_claim(store, "replay", 4_600_000, "duplicate") is False
                assert await store.get("replay") == _encode_marker(4_600_000, "original")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("write_method", ["put", "try_claim"])
    async def test_global_cleanup_preserves_replay_claim(self, write_method) -> None:
        async with await SQLiteStore.create(":memory:", ttl_seconds=1) as store:
            with patch("mpp.stores.sqlite.time.time", return_value=1000):
                await store.put("temporary", "value")
                assert await try_claim(store, "replay", 4_600_000, "original") is True

            with patch("mpp.stores.sqlite.time.time", return_value=1002):
                if write_method == "put":
                    await store.put("fresh", "value")
                else:
                    assert await try_claim(store, "fresh", 4_600_000)
                cursor = await store._db.execute("SELECT key FROM kv ORDER BY key")
                assert await cursor.fetchall() == [("fresh",), ("replay",)]
                assert await try_claim(store, "replay", 4_600_000, "duplicate") is False
                assert await store.get("replay") == _encode_marker(4_600_000, "original")

    @pytest.mark.asyncio
    async def test_default_store_entries_do_not_expire(self) -> None:
        store = await SQLiteStore.create(":memory:")
        await store.put("persist", "val")

        with patch("mpp.stores.sqlite.time") as mock_time:
            mock_time.time.return_value = time.time() + 3600
            assert await store.get("persist") == "val"

        await store.close()

    @pytest.mark.asyncio
    async def test_delete_nonexistent_key_is_noop(self, store) -> None:
        await store.delete("nope")  # should not raise

    @pytest.mark.asyncio
    async def test_multiple_keys(self, store) -> None:
        await store.put("a", "1")
        await store.put("b", "2")
        await store.put("c", "3")
        assert await store.get("a") == "1"
        assert await store.get("b") == "2"
        assert await store.get("c") == "3"


async def test_existing_database_gets_expiry_index_without_losing_rows(tmp_path) -> None:
    import aiosqlite

    path = str(tmp_path / "existing.db")
    async with aiosqlite.connect(path) as db:
        await db.execute(
            "CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT NOT NULL, expires_at REAL NOT NULL)"
        )
        await db.execute("INSERT INTO kv VALUES (?, ?, ?)", ("live", "value", time.time() + 3600))
        await db.execute("INSERT INTO kv VALUES (?, ?, ?)", ("expired", "old", 1))
        await db.commit()
    async with await SQLiteStore.create(path) as store:
        assert await store.get("live") == "value"
        plan = await store._db.execute(
            "EXPLAIN QUERY PLAN DELETE FROM kv WHERE expires_at <= ?", (time.time(),)
        )
        assert "idx_kv_expires_at" in str(await plan.fetchall())
        await store.put("new", "value")
        rows = await store._db.execute("SELECT key FROM kv ORDER BY key")
        assert await rows.fetchall() == [("live",), ("new",)]
