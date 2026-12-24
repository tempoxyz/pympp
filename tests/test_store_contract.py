"""Shared behaviour contract for every replay store backend.

Modeled on mppx src/Store.test.ts (describe.each over backends). Backend-specific
details, such as SQLite schema upgrades or Redis TTL commands, live in each
backend's own test file; this file pins what every backend must agree on.

Redis runs only when REDIS_URL is set (see tests/test_stores_redis_integration.py), and
SQLStore on Postgres only when POSTGRES_URL is set (see tests/test_stores_sql.py).
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, TypeVar

import pytest

import mpp.store
from mpp.store import (
    AtomicStore,
    Change,
    MemoryStore,
    Store,
    UpdateConflictError,
    _encode_marker,
    release_claim,
    try_claim,
)
from mpp.stores.sql import SQLStore
from mpp.stores.sqlite import NO_TTL_EXPIRES_AT, SQLiteStore

_T = TypeVar("_T")

REDIS_URL = os.environ.get("REDIS_URL")
POSTGRES_URL = os.environ.get("POSTGRES_URL")

# Expiry windows are wall-clock time on Redis: keep them wide enough that a slow
# round trip or scheduler pause can't expire a key before the "still live" checks.
TTL_SECONDS = 2
LIVE_SECONDS = 2.0
EXPIRE_AFTER = LIVE_SECONDS + 0.5


@dataclass
class Backend:
    """A store factory plus a clock the backend honours."""

    name: str
    make: Callable[..., Awaitable[Any]]
    now: Callable[[], float]
    advance: Callable[[float], Awaitable[None]]
    supports_ttl: bool
    cleanups: list[Callable[[], Awaitable[None]]] = field(default_factory=list)


class FakeClock:
    """Shifts time.time for backends that read the local clock."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.offset = 0.0
        real = time.time
        monkeypatch.setattr(time, "time", lambda: real() + self.offset)

    def now(self) -> float:
        return time.time()

    async def advance(self, seconds: float) -> None:
        self.offset += seconds


@pytest.fixture(
    params=[
        "memory",
        "sqlite",
        pytest.param(
            "redis",
            marks=[
                pytest.mark.redis,
                pytest.mark.skipif(not REDIS_URL, reason="REDIS_URL not set (no Redis instance)"),
            ],
        ),
        "sql-sqlite",
        pytest.param(
            "sql-postgres",
            marks=[
                pytest.mark.postgres,
                pytest.mark.skipif(
                    not POSTGRES_URL, reason="POSTGRES_URL not set (no Postgres instance)"
                ),
            ],
        ),
    ]
)
async def backend(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, tmp_path):
    name: str = request.param
    if name == "redis":
        from redis.asyncio import from_url

        from mpp.stores.redis import RedisStore

        assert REDIS_URL is not None
        client = from_url(REDIS_URL, decode_responses=True)
        prefix = f"contract:{uuid.uuid4().hex[:8]}:"

        async def make_redis(ttl_seconds: int | None = None, key_prefix: str = prefix) -> Any:
            return RedisStore(client, key_prefix=key_prefix, ttl_seconds=ttl_seconds)

        async def delete_keys() -> None:
            async for key in client.scan_iter(match=f"{prefix}*"):
                await client.delete(key)

        result = Backend(name, make_redis, time.time, asyncio.sleep, supports_ttl=True)
        result.cleanups.append(client.aclose)
        result.cleanups.append(delete_keys)
    elif name.startswith("sql-"):
        # SQLStore reads the current time from time.time, so the fake clock applies.
        clock = FakeClock(monkeypatch)
        table = f"contract_{uuid.uuid4().hex[:8]}"
        if name == "sql-sqlite":
            import aiosqlite

            db = await aiosqlite.connect(str(tmp_path / "contract-sql.db"))

            async def make_sql(ttl_seconds: int | None = None) -> Any:
                assert ttl_seconds is None, "SQLStore has no TTL"
                return SQLStore.sqlite(db, table=table)

            result = Backend(name, make_sql, clock.now, clock.advance, supports_ttl=False)
            result.cleanups.append(db.close)
        else:
            import asyncpg

            pool = await asyncpg.create_pool(POSTGRES_URL, min_size=1, max_size=10)

            async def make_pg(ttl_seconds: int | None = None) -> Any:
                assert ttl_seconds is None, "SQLStore has no TTL"
                return SQLStore.postgres(pool, table=table)

            async def drop_table() -> None:
                await pool.execute(f"DROP TABLE IF EXISTS {table}")

            result = Backend(name, make_pg, clock.now, clock.advance, supports_ttl=False)
            result.cleanups.append(pool.close)
            result.cleanups.append(drop_table)
    else:
        clock = FakeClock(monkeypatch)
        if name == "memory":

            async def make_memory(ttl_seconds: int | None = None) -> Any:
                assert ttl_seconds is None, "MemoryStore has no TTL"
                return MemoryStore()

            result = Backend(name, make_memory, clock.now, clock.advance, supports_ttl=False)
        else:
            path = str(tmp_path / "contract.db")

            async def make_sqlite(ttl_seconds: int | None = None) -> Any:
                store = await SQLiteStore.create(path, ttl_seconds=ttl_seconds)
                result.cleanups.append(store.close)
                return store

            result = Backend(name, make_sqlite, clock.now, clock.advance, supports_ttl=True)
    yield result
    for cleanup in reversed(result.cleanups):
        await cleanup()


@pytest.fixture
async def store(backend: Backend) -> AsyncIterator[Any]:
    yield await backend.make()


@pytest.fixture
def ttl_backend(backend: Backend) -> Backend:
    if not backend.supports_ttl:
        pytest.skip(f"{backend.name} has no store-wide TTL")
    return backend


_REMOVED_METHODS = ("put_if_absent", "put_if_absent_until", "put_until", "compare_and_set")


class TestProtocol:
    async def test_implements_store_only_as_mppx(self, store: Any) -> None:
        typed: Store = store
        for method in ("get", "put", "delete", "update"):
            assert callable(getattr(typed, method))
        # Only mppx's Store API: the pre-mppx conditional writes are gone.
        for method in _REMOVED_METHODS:
            assert not hasattr(typed, method)

    async def test_implements_atomic_store(self, store: Any) -> None:
        typed: AtomicStore = store
        assert isinstance(typed, AtomicStore)


def _increment(current: Any | None) -> Change[int]:
    count = int(current or 0) + 1
    return Change.set(str(count), count)


class TestUpdate:
    async def test_set_on_missing_key_returns_result(self, store: Any) -> None:
        seen: list[Any] = []

        def write(current: Any | None) -> Change[str]:
            seen.append(current)
            return Change.set("v", "written")

        assert await store.update("k", write) == "written"
        assert seen[-1] is None
        assert await store.get("k") == "v"

    async def test_receives_current_value(self, store: Any) -> None:
        await store.put("k", "1")
        assert await store.update("k", _increment) == 2
        assert await store.get("k") == "2"

    async def test_noop_leaves_value_and_returns_result(self, store: Any) -> None:
        await store.put("k", "kept")
        assert await store.update("k", lambda current: Change.noop(current)) == "kept"
        assert await store.get("k") == "kept"
        assert await store.update("missing", lambda _: Change.noop()) is None
        assert await store.get("missing") is None

    async def test_delete_removes_key_and_returns_result(self, store: Any) -> None:
        await store.put("k", "gone")
        assert await store.update("k", lambda _: Change.delete(True)) is True
        assert await store.get("k") is None
        assert await store.update("k", lambda _: Change.delete(False)) is False

    async def test_concurrent_updates_lose_no_writes(self, store: Any) -> None:
        results = await asyncio.gather(*(store.update("counter", _increment) for _ in range(25)))

        assert sorted(results) == list(range(1, 26))
        assert await store.get("counter") == "25"

    async def test_concurrent_updates_on_distinct_keys(self, store: Any) -> None:
        keys = [f"k{index}" for index in range(10)]

        results = await asyncio.gather(*(store.update(key, _increment) for key in keys))

        assert results == [1] * len(keys)
        assert [await store.get(key) for key in keys] == ["1"] * len(keys)

    async def test_retries_from_a_fresh_read_after_a_conflict(
        self, backend: Backend, store: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if backend.name == "memory":
            pytest.skip("MemoryStore.update never conflicts")
        swap = store._swap
        raced = False

        async def race_once(key: str, expected: Any, value: Any) -> bool:
            nonlocal raced
            if not raced:
                raced = True
                await store.put(key, "10")
            return await swap(key, expected, value)

        monkeypatch.setattr(store, "_swap", race_once)
        assert await store.update("k", _increment) == 11
        assert await store.get("k") == "11"

    async def test_exhausted_conflicts_raise(
        self, backend: Backend, store: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if backend.name == "memory":
            pytest.skip("MemoryStore.update never conflicts")
        swaps = 0
        calls = 0

        async def lose(key: str, expected: Any, value: Any) -> bool:
            nonlocal swaps
            swaps += 1
            return False

        async def no_backoff(attempt: int) -> None:
            pass

        def write(current: Any | None) -> Change[bool]:
            nonlocal calls
            calls += 1
            return Change.set("v", True)

        monkeypatch.setattr(store, "_swap", lose)
        monkeypatch.setattr(mpp.store, "_backoff", no_backoff)
        with pytest.raises(UpdateConflictError, match='update of "k" conflicted 32 times'):
            await store.update("k", write)
        assert (swaps, calls) == (32, 32)
        assert await store.get("k") is None

    async def test_set_none_reads_as_missing(self, store: Any) -> None:
        await store.put("k", "v")
        assert await store.update("k", lambda _: Change.set(None, "cleared")) == "cleared"
        assert await store.get("k") is None
        assert await store.update("missing", lambda _: Change.set(None, 1)) == 1
        assert await store.get("missing") is None


class TestPutTtl:
    async def test_value_expires_after_ttl(self, backend: Backend, store: Any) -> None:
        await store.put("k", "v", ttl_ms=LIVE_SECONDS * 1000)
        assert await store.get("k") == "v"
        await backend.advance(EXPIRE_AFTER)
        assert await store.get("k") is None

    async def test_later_put_replaces_value_and_expiry(self, backend: Backend, store: Any) -> None:
        await store.put("k", "temp", ttl_ms=LIVE_SECONDS * 1000)
        await store.put("k", "kept")
        await store.put("t", "persistent")
        await store.put("t", "temp", ttl_ms=LIVE_SECONDS * 1000)
        await backend.advance(EXPIRE_AFTER)
        assert await store.get("k") == "kept"
        assert await store.get("t") is None

    async def test_update_replaces_expiry(self, backend: Backend, store: Any) -> None:
        await store.put("k", "1", ttl_ms=LIVE_SECONDS * 1000)
        assert await store.update("k", _increment) == 2
        await backend.advance(EXPIRE_AFTER)
        assert await store.get("k") == "2"

    async def test_update_sees_expired_value_as_missing(self, backend: Backend, store: Any) -> None:
        await store.put("k", "41", ttl_ms=LIVE_SECONDS * 1000)
        await backend.advance(EXPIRE_AFTER)
        assert await store.update("k", _increment) == 1
        assert await store.get("k") == "1"

    async def test_put_marker_expires_at_its_own_deadline(
        self, backend: Backend, store: Any
    ) -> None:
        marker = _encode_marker(int((backend.now() + LIVE_SECONDS) * 1000), "a")
        await store.put("k", marker)
        await store.put("t", marker, ttl_ms=600_000)
        assert await store.get("k") == marker
        await backend.advance(EXPIRE_AFTER)
        assert await store.get("k") is None
        assert await store.get("t") is None

    @pytest.mark.parametrize("ttl_ms", [0, -1, float("nan"), float("inf"), 10**400])
    async def test_rejects_invalid_ttl(self, store: Any, ttl_ms: float) -> None:
        with pytest.raises(ValueError, match=r"Store\.put: `ttl_ms` must be a positive finite"):
            await store.put("k", "v", ttl_ms=ttl_ms)
        assert await store.get("k") is None


class TestStoredForm:
    """Values read back as written, whatever form the backend stores them in."""

    async def test_update_reads_a_value_put_with_ttl(self, store: Any) -> None:
        await store.put("k", "v", ttl_ms=60_000)
        assert await store.update("k", lambda current: Change.set("w", current)) == "v"
        assert await store.get("k") == "w"

    async def test_update_deletes_a_value_put_with_ttl(self, store: Any) -> None:
        await store.put("k", "v", ttl_ms=60_000)
        assert await store.update("k", lambda current: Change.delete(current)) == "v"
        assert await store.get("k") is None

    async def test_reads_back_record_shaped_text_exactly(self, store: Any) -> None:
        # Spaced, so it differs from the record's own JSON: the escape keeps the text.
        shaped = '{"expires": 1, "type": "mppx:expiring", "value": "x"}'
        await store.put("p", shaped)
        await store.put("t", shaped, ttl_ms=60_000)
        assert await store.update("u", lambda _: Change.set(shaped, True)) is True
        for key in ("p", "t", "u"):
            assert await store.get(key) == shaped
        assert await store.update("u", lambda current: Change.set("next", current)) == shaped
        assert await store.get("u") == "next"

    async def test_put_none_removes_the_key(self, store: Any) -> None:
        await store.put("k", "v")
        await store.put("k", None)
        assert await store.get("k") is None

    async def test_bytes_read_back_as_bytes(self, backend: Backend, store: Any) -> None:
        if backend.name in ("redis", "sql-postgres"):
            pytest.skip(f"{backend.name} returns one type for every value")
        await store.put("k", b"blob", ttl_ms=60_000)
        await store.put("t", b'{"expires":1,"type":"mppx:expiring","value":2}')
        assert await store.get("k") == b"blob"
        assert await store.get("t") == b'{"expires":1,"type":"mppx:expiring","value":2}'


class TestReplayClaims:
    async def test_first_claim_wins(self, backend: Backend, store: Any) -> None:
        expires = (backend.now() + LIVE_SECONDS) * 1000
        assert await try_claim(store, "k", expires) is True
        assert await try_claim(store, "k", expires) is False
        assert await try_claim(store, "k", expires + 60_000, "other") is False

    async def test_concurrent_first_claims_have_exactly_one_winner(
        self, backend: Backend, store: Any
    ) -> None:
        expires = (backend.now() + 60) * 1000
        owners = [f"owner-{index}" for index in range(25)]

        results = await asyncio.gather(*(try_claim(store, "k", expires, o) for o in owners))

        assert sum(results) == 1

    async def test_claim_that_never_expires_stays_held(self, backend: Backend, store: Any) -> None:
        # mppx's never-expiring claim, as a Tempo charge takes for a shared server memo.
        assert await try_claim(store, "k", _MPPX_NEVER, "owner") is True
        await backend.advance(EXPIRE_AFTER)
        assert await try_claim(store, "k", (backend.now() + LIVE_SECONDS) * 1000) is False
        assert json.loads(await store.get("k"))["expires"] == _MPPX_NEVER

    async def test_expired_claim_can_be_claimed_again(self, backend: Backend, store: Any) -> None:
        assert await try_claim(store, "k", (backend.now() + LIVE_SECONDS) * 1000)
        await backend.advance(EXPIRE_AFTER)
        assert await try_claim(store, "k", (backend.now() + LIVE_SECONDS) * 1000) is True

    async def test_refused_claim_keeps_value_and_deadline(
        self, backend: Backend, store: Any
    ) -> None:
        first = int((backend.now() + LIVE_SECONDS) * 1000)
        assert await try_claim(store, "k", first, "a")
        marker = await store.get("k")
        assert await try_claim(store, "k", (backend.now() + 3600) * 1000, "b") is False
        assert await try_claim(_UpdateOnly(store), "k", (backend.now() + 3600) * 1000) is False
        assert await store.get("k") == marker
        await backend.advance(EXPIRE_AFTER)
        assert await store.get("k") is None

    async def test_claims_again_after_delete(self, backend: Backend, store: Any) -> None:
        expires = (backend.now() + 60) * 1000
        assert await try_claim(store, "k", expires, "first")
        await store.delete("k")
        assert await try_claim(store, "k", expires, "second") is True
        assert json.loads(await store.get("k"))["owner"] == "second"

    async def test_concurrent_claims_on_distinct_keys_all_win(
        self, backend: Backend, store: Any
    ) -> None:
        expires = (backend.now() + 60) * 1000
        keys = [f"k{index}" for index in range(10)]

        results = await asyncio.gather(*(try_claim(store, key, expires, key) for key in keys))

        assert results == [True] * len(keys)
        assert [json.loads(await store.get(key))["owner"] for key in keys] == keys

    async def test_rejects_passed_or_invalid_expiry(self, backend: Backend, store: Any) -> None:
        now_ms = backend.now() * 1000
        for expires in (now_ms - 1, now_ms - 60_000, float("nan"), float("inf"), 10**400):
            assert await try_claim(store, "k", expires) is False
            assert await try_claim(_UpdateOnly(store), "k", expires) is False
        assert await store.get("k") is None

    async def test_other_values_block_the_claim(self, backend: Backend, store: Any) -> None:
        await store.put("k", "receipt")
        assert await try_claim(store, "k", (backend.now() + 60) * 1000) is False
        assert await store.get("k") == "receipt"

    async def test_reads_an_expired_mppx_marker_as_absent(
        self, backend: Backend, store: Any
    ) -> None:
        past = int((backend.now() - 60) * 1000)
        await store.put("k", f'{{"expires":{past},"type":"mppx:replay"}}')
        assert await try_claim(store, "k", (backend.now() + 60) * 1000) is True

    async def test_release_only_by_its_owner(self, backend: Backend, store: Any) -> None:
        expires = (backend.now() + 60) * 1000
        assert await try_claim(store, "owned", expires, "a")
        await release_claim(store, "owned", "b")
        assert await try_claim(store, "owned", expires, "b") is False
        await release_claim(store, "owned", "a")
        assert await try_claim(store, "owned", expires, "b") is True

        assert await try_claim(store, "unowned", expires)
        await release_claim(store, "unowned", "a")
        assert await try_claim(store, "unowned", expires) is False

        await store.put("value", "receipt")
        await release_claim(store, "value", "a")
        assert await store.get("value") == "receipt"

    async def test_owner_is_absent_or_any_string(self, backend: Backend, store: Any) -> None:
        expires = int((backend.now() + 60) * 1000)
        assert await try_claim(store, "unowned", expires)
        assert json.loads(await store.get("unowned")) == {"expires": expires, "type": "mppx:replay"}

        assert await try_claim(store, "empty", expires, "")
        assert json.loads(await store.get("empty")) == {
            "expires": expires,
            "owner": "",
            "type": "mppx:replay",
        }
        await release_claim(store, "empty", "other")
        assert await store.get("empty") is not None
        await release_claim(store, "empty", "")
        assert await store.get("empty") is None

    async def test_fast_path_writes_what_update_writes(self, backend: Backend, store: Any) -> None:
        expires = int((backend.now() + 60) * 1000)
        assert await try_claim(store, "store", expires, "o")
        assert await try_claim(_UpdateOnly(store), "update", expires, "o")
        assert await store.get("store") == await store.get("update")
        await release_claim(_UpdateOnly(store), "store", "o")
        await release_claim(store, "update", "o")
        assert await store.get("store") is None
        assert await store.get("update") is None


class _UpdateOnly:
    """A view of a store without its claim fast paths, so claims go through ``update``."""

    def __init__(self, store: Any) -> None:
        self._store = store

    async def get(self, key: str) -> Any | None:
        return await self._store.get(key)

    async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
        await self._store.put(key, value, ttl_ms=ttl_ms)

    async def delete(self, key: str) -> None:
        await self._store.delete(key)

    async def update(self, key: str, fn: Callable[[Any | None], Change[_T]]) -> _T:
        return await self._store.update(key, fn)


# What mppx's Redis and SQL stores keep for a value put with `ttlMs`, written here as mppx's
# toStored and escape write it (src/Store.ts, src/internal/expiring.ts): JSON.stringify of
# {expires, type, value}, in that key order.
def _mppx_record(value: Any, expires_ms: float) -> str:
    return json.dumps(
        {"expires": expires_ms, "type": "mppx:expiring", "value": value},
        separators=(",", ":"),
        ensure_ascii=False,
    )


_MPPX_NEVER = 8_640_000_000_000_000


class _Raw:
    """Reads and writes a backend's stored text and expiry directly, as mppx would."""

    def __init__(self, backend: Backend, store: Any) -> None:
        self.backend = backend
        self.store = store

    async def read(self, key: str) -> tuple[Any, float | None]:
        """The stored text and the backend's expiry in Unix ms (`None` for none)."""
        store = self.store
        if self.backend.name == "redis":
            name = store._key(key)
            raw = await store._redis.get(name)
            ttl = await store._redis.pttl(name)
            return raw, None if ttl < 0 else time.time() * 1000 + ttl
        if self.backend.name == "sqlite":
            cursor = await store._db.execute(
                "SELECT value, expires_at FROM kv WHERE key = ?", (key,)
            )
            row = await cursor.fetchone()
            if row is None:
                return None, None
            return row[0], None if row[1] >= NO_TTL_EXPIRES_AT else row[1] * 1000
        rows = await store._query(
            f"SELECT value, expires FROM {store._quoted} WHERE key = ?", [key]
        )
        return (rows[0][0], rows[0][1]) if rows else (None, None)

    async def write(self, key: str, raw: str, expires_ms: float | None = None) -> None:
        """Store *raw* as mppx's stores do: Redis `PSETEX` or `SET`, SQL's `expires` column."""
        store = self.store
        if self.backend.name == "redis":
            name = store._key(key)
            if expires_ms is None:
                await store._redis.set(name, raw)
            else:
                await store._redis.set(name, raw, pxat=math.ceil(expires_ms))
        elif self.backend.name == "sqlite":
            await store._db.execute(
                "INSERT OR REPLACE INTO kv (key, value, expires_at) VALUES (?, ?, ?)",
                (key, raw, NO_TTL_EXPIRES_AT if expires_ms is None else expires_ms / 1000),
            )
            await store._db.commit()
        else:
            await store._upsert(key, raw, expires_ms)


@pytest.fixture
def raw(backend: Backend, store: Any) -> _Raw:
    if backend.name == "memory":
        pytest.skip("MemoryStore keeps no stored form to share with mppx")
    return _Raw(backend, store)


class TestMppxExpiringRecords:
    """Values put with ``ttl_ms`` interoperate with mppx's stores on one backend."""

    @pytest.mark.parametrize(
        ("value", "held"),
        [
            ("v", "v"),
            ("", ""),
            ("ünïcødé ✓", "ünïcødé ✓"),
            ("1", 1),
            ("-2.5", -2.5),
            ("true", True),
            ('{"a":[1,2]}', {"a": [1, 2]}),
            # Not JSON as mppx writes it: held as text, so it reads back exactly.
            ('{"json": [1, 2]}', '{"json": [1, 2]}'),
            ('"quoted"', '"quoted"'),
            ("null", "null"),
        ],
    )
    async def test_put_with_ttl_writes_mppx_record(
        self, backend: Backend, store: Any, raw: _Raw, value: str, held: Any
    ) -> None:
        before = math.floor(backend.now() * 1000)
        await store.put("k", value, ttl_ms=60_000)
        after = math.floor(backend.now() * 1000)
        text, expires = await raw.read("k")
        record = json.loads(text)
        assert list(record) == ["expires", "type", "value"]
        assert record["type"] == "mppx:expiring"
        assert record["value"] == held
        assert type(record["value"]) is type(held)
        assert isinstance(record["expires"], int)
        assert before + 60_000 <= record["expires"] <= after + 60_000
        assert text == _mppx_record(held, record["expires"])
        # The backend's own expiry too, as mppx's PSETEX and expires column.
        assert expires is not None
        assert abs(expires - record["expires"]) < 1_000
        assert await store.get("k") == value

    async def test_reads_records_as_mppx_writes_them(
        self, backend: Backend, store: Any, raw: _Raw
    ) -> None:
        expires = math.floor(backend.now() * 1000) + 60_000
        await raw.write("obj", _mppx_record({"a": [1, "x"]}, expires), expires)
        await raw.write("num", _mppx_record(42, expires), expires)
        await raw.write("str", _mppx_record("abc", expires), expires)
        await raw.write("frac", _mppx_record(7, expires + 0.5), expires + 0.5)
        await raw.write("nul", _mppx_record(None, expires), expires)
        assert await store.get("obj") == '{"a":[1,"x"]}'
        assert await store.get("num") == "42"
        assert await store.get("str") == "abc"
        assert await store.get("frac") == "7"
        # mppx reads a stored null as missing.
        assert await store.get("nul") is None

    async def test_mppx_record_expires_at_its_deadline(
        self, backend: Backend, store: Any, raw: _Raw
    ) -> None:
        expires = math.floor(backend.now() * 1000) + int(LIVE_SECONDS * 1000)
        await raw.write("k", _mppx_record("1", expires), expires)
        # Without the backend's expiry (mppx's Redis store without psetex): the record's own.
        await raw.write("own", _mppx_record("1", expires))
        assert await store.get("k") == "1"
        assert await store.get("own") == "1"
        await backend.advance(EXPIRE_AFTER)
        assert await store.get("k") is None
        assert await store.get("own") is None
        assert await store.update("own", _increment) == 1
        assert await store.get("own") == "1"
        assert await try_claim(store, "k", int((backend.now() + 60) * 1000))

    async def test_update_replaces_a_live_mppx_record(
        self, backend: Backend, store: Any, raw: _Raw
    ) -> None:
        expires = math.floor(backend.now() * 1000) + int(LIVE_SECONDS * 1000)
        await raw.write("k", _mppx_record(1, expires), expires)
        assert await store.update("k", _increment) == 2
        # Written as mppx's update writes it: the plain value, without an expiry.
        assert await raw.read("k") == ("2", None)
        await backend.advance(EXPIRE_AFTER)
        assert await store.get("k") == "2"

    async def test_mppx_record_blocks_a_claim_until_it_expires(
        self, backend: Backend, store: Any, raw: _Raw
    ) -> None:
        expires = math.floor(backend.now() * 1000) + 60_000
        await raw.write("k", _mppx_record("v", expires), expires)
        assert not await try_claim(store, "k", expires)
        assert not await try_claim(_UpdateOnly(store), "k", expires)

    async def test_marker_put_with_ttl_is_a_claim_both_sdks_read(
        self, backend: Backend, store: Any, raw: _Raw
    ) -> None:
        marker = _encode_marker(int((backend.now() + 600) * 1000), "o")
        await store.put("k", marker, ttl_ms=60_000)
        text, _ = await raw.read("k")
        assert json.loads(text)["value"] == json.loads(marker)
        assert await store.get("k") == marker
        await release_claim(store, "k", "other")
        assert await store.get("k") == marker
        await release_claim(store, "k", "o")
        assert await store.get("k") is None

    async def test_escapes_values_shaped_like_a_record(
        self, backend: Backend, store: Any, raw: _Raw
    ) -> None:
        shaped = _mppx_record("inner", 1)
        await store.put("put", shaped)
        await store.update("update", lambda _: Change.set(shaped))
        for key in ("put", "update"):
            # mppx's escape: a record that never expires around the value.
            text, expires = await raw.read(key)
            assert text == _mppx_record(json.loads(shaped), _MPPX_NEVER)
            assert expires is None
            assert await store.get(key) == shaped
        # And reads mppx's own escaped records the same way.
        await raw.write("mppx", _mppx_record(json.loads(shaped), _MPPX_NEVER))
        assert await store.get("mppx") == shaped
        # A value put with ttl_ms that has the record's shape is held as written, too.
        await store.put("ttl", shaped, ttl_ms=60_000)
        assert await store.get("ttl") == shaped

    async def test_reads_expiring_values_written_before_records(
        self, backend: Backend, store: Any, raw: _Raw
    ) -> None:
        # Earlier versions stored the value as given with only the backend's expiry.
        expires = math.floor(backend.now() * 1000) + int(LIVE_SECONDS * 1000)
        await raw.write("k", "41", expires)
        assert await store.get("k") == "41"
        assert await store.update("k", _increment) == 42
        await raw.write("old", "v", expires)
        await backend.advance(EXPIRE_AFTER)
        assert await store.get("old") is None


# Values released versions wrote at replay keys, before replay markers: `put_if_absent` stored
# the value as given (a transaction hash, or "1") with no expiry, whatever the store's TTL;
# `put_if_absent_until` stored it with the backend's own expiry (Redis PXAT, SQLite's
# `kv.expires_at` in seconds, SQLStore's `expires` in ms, MemoryStore's deadline); SIWX
# stored `json.dumps({"expires": ms, "type": "mppx:replay"})` that way.
_LEGACY_VALUES = ["0x" + "ab" * 32, "1"]


async def _write_legacy(
    backend: Backend, store: Any, key: str, value: str, expires_ms: float | None = None
) -> None:
    """Store *value* at *key* as a released version's conditional writes left it."""
    if backend.name == "memory":
        if expires_ms is None:
            store._data[key] = value
            store._expiry_deadlines.pop(key, None)
        else:
            store._write(key, value, expires_ms)
        return
    await _Raw(backend, store).write(key, value, expires_ms)


def _views(store: Any) -> list[Any]:
    """The store with its claim fast paths, and through `update` only."""
    return [store, _UpdateOnly(store)]


async def _assert_blocks(backend: Backend, store: Any, key: str, value: str) -> None:
    expires = (backend.now() + 3600) * 1000
    for view in _views(store):
        assert await try_claim(view, key, expires) is False
        assert await try_claim(view, key, expires, "attacker") is False
        for owner in ("attacker", "", "o"):
            await release_claim(view, key, owner)
    assert await store.get(key) == value


class TestReleasedReplayData:
    """Replay keys written by released versions still block replays."""

    @pytest.mark.parametrize("value", _LEGACY_VALUES)
    async def test_plain_value_blocks_forever(
        self, backend: Backend, store: Any, value: str
    ) -> None:
        await _write_legacy(backend, store, "raw", value)
        await store.put("put", value)
        for key in ("raw", "put"):
            await _assert_blocks(backend, store, key, value)
        await backend.advance(0.05 if backend.name == "redis" else 10 * 365 * 86400)
        for key in ("raw", "put"):
            await _assert_blocks(backend, store, key, value)

    @pytest.mark.parametrize("value", _LEGACY_VALUES)
    async def test_plain_value_outlives_the_store_ttl(
        self, ttl_backend: Backend, value: str
    ) -> None:
        store = await ttl_backend.make(ttl_seconds=TTL_SECONDS)
        await _write_legacy(ttl_backend, store, "k", value)
        await ttl_backend.advance(TTL_SECONDS + 0.5)
        await _assert_blocks(ttl_backend, store, "k", value)

    @pytest.mark.parametrize("via", ["fast", "update"])
    @pytest.mark.parametrize("value", _LEGACY_VALUES)
    async def test_plain_value_with_expiry_blocks_until_it_expires(
        self, backend: Backend, store: Any, value: str, via: str
    ) -> None:
        deadline = math.floor(backend.now() * 1000) + int(LIVE_SECONDS * 1000)
        await _write_legacy(backend, store, "k", value, deadline)
        await _assert_blocks(backend, store, "k", value)
        await backend.advance(EXPIRE_AFTER)
        assert await store.get("k") is None
        view = store if via == "fast" else _UpdateOnly(store)
        assert await try_claim(view, "k", (backend.now() + 60) * 1000, "new") is True
        assert json.loads(await store.get("k"))["owner"] == "new"

    @pytest.mark.parametrize("via", ["fast", "update"])
    async def test_siwx_marker_blocks_until_its_expires(
        self, backend: Backend, store: Any, via: str
    ) -> None:
        expires = math.floor(backend.now() * 1000) + int(LIVE_SECONDS * 1000)
        marker = json.dumps({"expires": expires, "type": "mppx:replay"})
        assert marker == f'{{"expires": {expires}, "type": "mppx:replay"}}'
        await _write_legacy(backend, store, "k", marker, expires)
        await _assert_blocks(backend, store, "k", marker)
        await backend.advance(EXPIRE_AFTER)
        view = store if via == "fast" else _UpdateOnly(store)
        assert await try_claim(view, "k", (backend.now() + 60) * 1000, "new") is True
        assert json.loads(await store.get("k"))["owner"] == "new"

    async def test_siwx_marker_without_backend_expiry_blocks_until_its_expires(
        self, backend: Backend, store: Any
    ) -> None:
        # As SIWX's put_if_absent fallback wrote it on a custom store without expiry: the
        # marker's own expires only. Such stores claim through update; the SQL stores' claim
        # fast paths replace only rows whose own expiry passed, so they keep refusing it.
        expires = math.floor(backend.now() * 1000) + int(LIVE_SECONDS * 1000)
        marker = json.dumps({"expires": expires, "type": "mppx:replay"})
        await _write_legacy(backend, store, "k", marker)
        await _assert_blocks(backend, store, "k", marker)
        await backend.advance(EXPIRE_AFTER)
        claim = (backend.now() + 60) * 1000
        assert await try_claim(_UpdateOnly(store), "k", claim, "new") is True
        assert json.loads(await store.get("k"))["owner"] == "new"


class TestKeyValue:
    async def test_missing_key_reads_none(self, store: Any) -> None:
        assert await store.get("missing") is None

    @pytest.mark.parametrize("value", ["value", "", "ünïcødé ✓", '{"json": [1, 2]}'])
    async def test_put_then_get_roundtrips(self, store: Any, value: str) -> None:
        await store.put("k", value)
        assert await store.get("k") == value

    async def test_put_overwrites(self, store: Any) -> None:
        await store.put("k", "first")
        await store.put("k", "second")
        assert await store.get("k") == "second"

    async def test_delete_removes_only_its_key(self, store: Any) -> None:
        await store.put("a", "1")
        await store.put("b", "2")
        await store.delete("a")
        assert await store.get("a") is None
        assert await store.get("b") == "2"

    async def test_delete_missing_key_is_a_noop(self, store: Any) -> None:
        await store.delete("missing")
        assert await store.get("missing") is None

    async def test_keys_are_case_sensitive_and_opaque(self, store: Any) -> None:
        await store.put("Key", "upper")
        await store.put("key", "lower")
        await store.put("a:b/c d", "punctuated")
        assert await store.get("Key") == "upper"
        assert await store.get("key") == "lower"
        assert await store.get("a:b/c d") == "punctuated"

    async def test_values_persist_without_ttl(self, backend: Backend, store: Any) -> None:
        await store.put("k", "v")
        await store.update("claim", lambda _: Change.set("v"))
        await backend.advance(0.05 if backend.name == "redis" else 10 * 365 * 86400)
        assert await store.get("k") == "v"
        assert await store.get("claim") == "v"


class TestTtl:
    async def test_put_expires_after_ttl(self, ttl_backend: Backend) -> None:
        store = await ttl_backend.make(ttl_seconds=TTL_SECONDS)
        await store.put("k", "v")
        assert await store.get("k") == "v"
        await ttl_backend.advance(TTL_SECONDS + 0.5)
        assert await store.get("k") is None

    async def test_expired_put_can_be_claimed(self, ttl_backend: Backend) -> None:
        store = await ttl_backend.make(ttl_seconds=TTL_SECONDS)
        await store.put("k", "stale")
        assert await try_claim(store, "k", (ttl_backend.now() + 60) * 1000) is False
        await ttl_backend.advance(TTL_SECONDS + 0.5)
        assert await try_claim(store, "k", (ttl_backend.now() + 60) * 1000, "o") is True
        assert json.loads(await store.get("k"))["owner"] == "o"

    async def test_update_writes_outlive_the_store_ttl(self, ttl_backend: Backend) -> None:
        store = await ttl_backend.make(ttl_seconds=TTL_SECONDS)
        assert await store.update("k", _increment) == 1
        await ttl_backend.advance(TTL_SECONDS + 0.5)
        assert await store.get("k") == "1"
        await store.put("p", "v")
        await store.update("p", lambda _: Change.set("w"))
        await ttl_backend.advance(TTL_SECONDS + 0.5)
        assert await store.get("p") == "w"

    async def test_claims_keep_their_own_deadline(self, ttl_backend: Backend) -> None:
        store = await ttl_backend.make(ttl_seconds=TTL_SECONDS)
        expires = (ttl_backend.now() + TTL_SECONDS + 3) * 1000
        assert await try_claim(store, "k", expires)
        await ttl_backend.advance(TTL_SECONDS + 0.5)
        assert await try_claim(store, "k", expires) is False

    async def test_update_claims_keep_their_own_deadline(self, ttl_backend: Backend) -> None:
        store = await ttl_backend.make(ttl_seconds=TTL_SECONDS)
        expires = (ttl_backend.now() + TTL_SECONDS + 3) * 1000
        assert await try_claim(_UpdateOnly(store), "k", expires)
        await ttl_backend.advance(TTL_SECONDS + 0.5)
        assert await try_claim(_UpdateOnly(store), "k", expires) is False
        assert await try_claim(store, "k", expires) is False


class TestScoping:
    async def test_instances_on_one_backend_share_state(self, backend: Backend) -> None:
        if backend.name == "memory":
            pytest.skip("each MemoryStore owns its data")
        first, second = await backend.make(), await backend.make()
        expires = int((backend.now() + 60) * 1000)
        assert await try_claim(first, "k", expires, "first")
        assert await try_claim(second, "k", expires, "second") is False
        await release_claim(second, "k", "second")
        assert json.loads(await second.get("k"))["owner"] == "first"
        await first.put("v", "1")
        assert await second.update("v", _increment) == 2
        assert await first.get("v") == "2"

    async def test_memory_instances_are_isolated(self, backend: Backend) -> None:
        if backend.name != "memory":
            pytest.skip("only MemoryStore keeps per-instance data")
        first, second = await backend.make(), await backend.make()
        await first.put("k", "v")
        assert await second.get("k") is None

    async def test_key_prefix_scopes_every_operation(self, backend: Backend) -> None:
        if backend.name != "redis":
            pytest.skip("only RedisStore takes a key_prefix")
        tenant = f"tenant:{uuid.uuid4().hex[:8]}:"
        other = f"other:{uuid.uuid4().hex[:8]}:"
        a = await backend.make(key_prefix=tenant)
        b = await backend.make(key_prefix=other)
        raw = await backend.make(key_prefix="")

        expires = int((backend.now() + 60) * 1000)
        await a.put("k", "a")
        assert await try_claim(a, "claim", expires)
        assert await b.get("k") is None
        assert await try_claim(b, "claim", expires) is True
        assert await b.update("k", lambda current: Change.noop(current)) is None
        assert await raw.get(f"{tenant}k") == "a"
        assert await raw.get("k") is None

        await b.delete("k")
        assert await a.get("k") == "a"
        await a.delete("k")
        assert await raw.get(f"{tenant}k") is None
        for prefix in (tenant, other):
            await raw.delete(f"{prefix}claim")
