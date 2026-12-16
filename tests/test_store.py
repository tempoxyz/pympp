"""Tests for the in-memory replay protection store."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any, TypeVar

import pytest

import mpp.store
from mpp.store import (
    AtomicStore,
    Change,
    MemoryStore,
    Store,
    UpdateConflictError,
    _compare_and_swap,
    _encode_marker,
    release_claim,
    try_claim,
)

_T = TypeVar("_T")


class DictStore:
    """A minimal custom store: Store's methods, with no update."""

    def __init__(self) -> None:
        self.data: dict[str, Any] = {}

    async def get(self, key: str) -> Any | None:
        return self.data.get(key)

    async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
        self.data[key] = value

    async def delete(self, key: str) -> None:
        self.data.pop(key, None)

    async def put_if_absent(self, key: str, value: Any) -> bool:
        return self.data.setdefault(key, value) is value


class AtomicDictStore(DictStore):
    """A custom store that adds update on top of compare-and-swap."""

    async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
        self.data[key] = value

    async def update(self, key: str, fn: Callable[[Any | None], Change[_T]]) -> _T:
        async def swap(expected: Any | None, value: Any | None) -> bool:
            if self.data.get(key) != expected:
                return False
            if value is None:
                self.data.pop(key, None)
            else:
                self.data[key] = value
            return True

        return await _compare_and_swap(
            key=key, fn=fn, read=lambda: self.get(key), swap=swap, label="Dict store"
        )


class TestInterfaces:
    def test_store_without_update_is_not_atomic(self) -> None:
        store: Store = DictStore()
        assert not isinstance(store, AtomicStore)

    async def test_put_takes_ttl_ms(self) -> None:
        store: Store = MemoryStore()
        await store.put("k", "v", ttl_ms=60_000)
        assert await store.get("k") == "v"

    async def test_custom_atomic_store_supports_claims(self) -> None:
        store: AtomicStore = AtomicDictStore()
        assert isinstance(store, AtomicStore)
        expires = time_ms() + 60_000
        assert await try_claim(store, "k", expires, "a") is True
        assert await try_claim(store, "k", expires, "b") is False
        await release_claim(store, "k", "a")
        assert await store.get("k") is None


def time_ms() -> float:
    import time

    return time.time() * 1000


class TestChange:
    def test_rejects_unknown_ops(self) -> None:
        with pytest.raises(ValueError, match="Change.op"):
            Change("put", None)  # pyright: ignore[reportArgumentType]

    def test_variants_carry_results(self) -> None:
        assert Change.noop() == Change("noop", None)
        assert Change.noop(1) == Change("noop", 1)
        assert Change.set("v") == Change("set", None, "v")
        assert Change.set("v", True) == Change("set", True, "v")
        assert Change.delete("r") == Change("delete", "r")

    def test_set_accepts_none_as_mppx_accepts_null(self) -> None:
        assert Change.set(None, 1) == Change("set", 1, None)

    async def test_memory_put_none_removes_the_key(self) -> None:
        store = MemoryStore(max_entries=1)
        await store.put("k", "v")
        await store.put("k", None)
        assert await store.get("k") is None
        await store.put("other", "v")


class ClaimingStore(AtomicDictStore):
    """A custom store with a sync try_claim fast path and no release_claim."""

    def __init__(self) -> None:
        super().__init__()
        self.claims: list[tuple[Any, ...]] = []

    def try_claim(self, key: str, expires: float) -> bool:
        self.claims.append((key, expires))
        return self.data.setdefault(key, "claimed") == "claimed" and len(self.claims) == 1


class OwnedClaimingStore(AtomicDictStore):
    """A custom store with async try_claim and release_claim fast paths."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[tuple[Any, ...]] = []

    async def try_claim(self, key: str, expires: float, owner: str | None = None) -> bool:
        self.calls.append(("try_claim", key, owner))
        return True

    async def release_claim(self, key: str, owner: str) -> None:
        self.calls.append(("release_claim", key, owner))


class TestClaimFastPaths:
    async def test_unowned_claim_calls_try_claim_without_owner(self) -> None:
        store = ClaimingStore()
        expires = time_ms() + 60_000
        assert await try_claim(store, "k", expires) is True
        assert await try_claim(store, "k", expires) is False
        assert store.claims == [("k", expires), ("k", expires)]

    async def test_owned_claim_needs_release_claim(self) -> None:
        store = ClaimingStore()
        with pytest.raises(RuntimeError, match="atomic release_claim support"):
            await try_claim(store, "k", time_ms() + 60_000, "a")
        with pytest.raises(RuntimeError, match="atomic release_claim support"):
            await release_claim(store, "k", "a")
        assert store.claims == []

    async def test_passed_expiry_skips_the_fast_path(self) -> None:
        store = ClaimingStore()
        assert await try_claim(store, "k", time_ms() - 1) is False
        assert store.claims == []

    async def test_owned_claims_use_both_fast_paths(self) -> None:
        store = OwnedClaimingStore()
        assert await try_claim(store, "k", time_ms() + 60_000, "") is True
        await release_claim(store, "k", "")
        assert store.calls == [("try_claim", "k", ""), ("release_claim", "k", "")]
        assert store.data == {}

    async def test_claim_lapsing_during_the_fast_path_fails(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = OwnedClaimingStore()
        expires = time_ms() + 60_000
        real = mpp.store._now_ms

        async def slow_claim(key: str, expires: float, owner: str | None = None) -> bool:
            monkeypatch.setattr(mpp.store, "_now_ms", lambda: real() + 120_000)
            return True

        monkeypatch.setattr(store, "try_claim", slow_claim)
        assert await try_claim(store, "k", expires, "a") is False


class TestMaxAttempts:
    @pytest.mark.parametrize("kind", ["sqlite", "sql", "redis"])
    async def test_store_option_sets_the_attempts(
        self, kind: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
    ) -> None:
        import aiosqlite

        from mpp.stores.redis import RedisStore
        from mpp.stores.sql import SQLStore
        from mpp.stores.sqlite import SQLiteStore

        class NullRedis:
            async def get(self, key: str) -> None:
                return None

        db = await aiosqlite.connect(str(tmp_path / "attempts.db"))
        try:
            if kind == "sqlite":
                store: Any = await SQLiteStore.create(str(tmp_path / "kv.db"), max_attempts=2)
            elif kind == "sql":
                store = SQLStore.sqlite(db, max_attempts=2)
            else:
                store = RedisStore(NullRedis(), max_attempts=2)

            async def lose(key: str, expected: Any, value: Any) -> bool:
                return False

            async def no_backoff(attempt: int) -> None:
                pass

            monkeypatch.setattr(store, "_swap", lose)
            monkeypatch.setattr(mpp.store, "_backoff", no_backoff)
            with pytest.raises(UpdateConflictError, match='update of "k" conflicted 2 times.'):
                await store.update("k", lambda _: Change.set("v"))
            if kind == "sqlite":
                await store.close()
        finally:
            await db.close()


class TestReplayMarker:
    def test_matches_mppx_json(self) -> None:
        assert _encode_marker(1700000000000, None) == (
            '{"expires":1700000000000,"type":"mppx:replay"}'
        )
        assert _encode_marker(1700000000000.0, "a") == (
            '{"expires":1700000000000,"owner":"a","type":"mppx:replay"}'
        )
        assert json.loads(_encode_marker(1.5, None))["expires"] == 1.5

    @pytest.mark.parametrize(
        "value",
        [
            b'{"expires":1,"type":"mppx:replay"}',
            {"expires": 1, "type": "mppx:replay"},
        ],
    )
    async def test_reads_expired_markers_in_any_encoding(self, value: Any) -> None:
        store = MemoryStore()
        await store.put("k", value)
        assert await try_claim(store, "k", time_ms() + 60_000) is True

    @pytest.mark.parametrize(
        "value",
        [
            "{not json",
            "[1]",
            b"\xff",
            '{"expires":true,"type":"mppx:replay"}',
            '{"expires":"1","type":"mppx:replay"}',
            '{"expires":1,"type":"other"}',
            42,
            '{"expires":NaN,"type":"mppx:replay"}',
            '{"expires":-1e999,"type":"mppx:replay"}',
            '{"expires":' + "9" * 400 + ',"type":"mppx:replay"}',
            {"expires": 10**400, "type": "mppx:replay"},
            '{"a":' + "[" * 100_000 + "]" * 100_000 + ',"type":"mppx:replay"}',
        ],
    )
    async def test_other_values_are_not_markers(self, value: Any) -> None:
        store = MemoryStore()
        await store.put("k", value)
        assert await try_claim(store, "k", time_ms() + 60_000) is False
        await release_claim(store, "k", "a")
        assert await store.get("k") == value
        # The update path, as a custom store without the fast paths runs it.
        custom = AtomicDictStore()
        await custom.put("k", value)
        assert await try_claim(custom, "k", time_ms() + 60_000) is False
        assert await custom.update("k", lambda current: Change.set(value)) is None
        assert custom.data["k"] == value

    async def test_owners_with_surrogates_are_refused(self) -> None:
        pair = "\ud83d\ude00"
        for store in (MemoryStore(), AtomicDictStore()):
            with pytest.raises(ValueError, match="surrogate"):
                await try_claim(store, "k", time_ms() + 60_000, pair)
            assert await try_claim(store, "k", time_ms() + 60_000, "\U0001f600") is True
            with pytest.raises(ValueError, match="surrogate"):
                await release_claim(store, "k", pair)
            assert await store.get("k") is not None
        memory = MemoryStore()
        assert await try_claim(memory, "k", time_ms() + 60_000, "\U0001f600") is True
        await memory.release_claim("k", pair)
        assert await memory.get("k") is not None

    async def test_release_requires_a_string_owner(self) -> None:
        store = MemoryStore()
        assert await try_claim(store, "k", time_ms() + 60_000) is True
        with pytest.raises(TypeError, match="owner must be a string"):
            await release_claim(store, "k", None)  # pyright: ignore[reportArgumentType]
        await store.release_claim("k", None)  # pyright: ignore[reportArgumentType]
        await store.put("v", "receipt")
        await store.release_claim("v", None)  # pyright: ignore[reportArgumentType]
        assert await store.get("k") is not None
        assert await store.get("v") == "receipt"


class TestCompareAndSwap:
    async def test_gives_up_after_max_attempts(self, monkeypatch: pytest.MonkeyPatch) -> None:
        sleeps: list[int] = []

        async def record(attempt: int) -> None:
            sleeps.append(attempt)

        async def read() -> Any | None:
            return None

        async def lose(expected: Any | None, value: Any | None) -> bool:
            return False

        monkeypatch.setattr(mpp.store, "_backoff", record)
        with pytest.raises(UpdateConflictError, match='Test update of "k" conflicted 3 times'):
            await _compare_and_swap(
                key="k",
                fn=lambda _: Change.set("v"),
                read=read,
                swap=lose,
                label="Test",
                max_attempts=3,
            )
        assert sleeps == [0, 1]

    async def test_backoff_is_bounded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        delays: list[float] = []

        async def fake_sleep(seconds: float) -> None:
            delays.append(seconds)

        monkeypatch.setattr(mpp.store.random, "random", lambda: 0.999)
        monkeypatch.setattr(mpp.store.asyncio, "sleep", fake_sleep)
        for attempt in (0, 6, 31):
            await mpp.store._backoff(attempt)
        assert delays[0] < 0.002
        assert 0.1 < delays[1] < 0.128
        assert 0.19 < delays[2] < 0.2


class TestMemoryStore:
    @pytest.mark.asyncio
    async def test_put_get_delete_roundtrip(self) -> None:
        store = MemoryStore()

        await store.put("receipt:1", {"status": "ok"})
        assert await store.get("receipt:1") == {"status": "ok"}

        await store.delete("receipt:1")
        assert await store.get("receipt:1") is None

    @pytest.mark.asyncio
    async def test_put_if_absent_rejects_duplicates(self) -> None:
        store = MemoryStore()

        assert await store.put_if_absent("receipt:1", "first") is True
        assert await store.put_if_absent("receipt:1", "second") is False
        assert await store.get("receipt:1") == "first"

    @pytest.mark.parametrize("operation", ["put", "put_if_absent"])
    async def test_capacity_rejects_new_keys_without_eviction(self, operation: str) -> None:
        store = MemoryStore(max_entries=1)
        assert await store.put_if_absent("paid", "receipt")
        with pytest.raises(RuntimeError, match="configure a persistent store"):
            await getattr(store, operation)("new", "value")
        assert await store.get("paid") == "receipt"
        assert await store.get("new") is None
        assert not await store.put_if_absent("paid", "replay")
        await store.put("paid", "updated")
        assert await store.get("paid") == "updated"
        await store.delete("paid")
        assert await store.put_if_absent("new", "value")

    @pytest.mark.parametrize("max_entries", [0, -1])
    def test_invalid_capacity(self, max_entries: int) -> None:
        with pytest.raises(ValueError, match="max_entries must be positive"):
            MemoryStore(max_entries=max_entries)

    async def test_concurrent_reservations_respect_capacity(self) -> None:
        import asyncio

        store = MemoryStore(max_entries=1)
        results = await asyncio.gather(
            *(store.put_if_absent(str(i), i) for i in range(8)), return_exceptions=True
        )
        assert results.count(True) == 1
        assert sum(isinstance(result, RuntimeError) for result in results) == 7


class TestExpiringRecords:
    """mppx's expiring record encoding (toStored, escape and unwrap in mppx's Store.ts)."""

    def test_bytes_values_read_back_as_bytes(self) -> None:
        stored = mpp.store._encode_stored(b'{"a":1}', 9_000_000_000_000)
        assert stored == b'{"expires":9000000000000,"type":"mppx:expiring","value":{"a":1}}'
        assert mpp.store._decode_stored(stored) == b'{"a":1}'
        assert mpp.store._decode_stored(stored.decode()) == '{"a":1}'

    def test_escaped_bytes_stay_bytes(self) -> None:
        shaped = b'{"expires":1,"type":"mppx:expiring","value":2}'
        stored = mpp.store._encode_stored(shaped)
        assert isinstance(stored, bytes)
        assert mpp.store._decode_stored(stored) == shaped

    def test_values_that_are_not_text_are_kept_as_given(self) -> None:
        assert mpp.store._encode_stored(5, 9_000_000_000_000) == 5
        assert mpp.store._encode_stored(b"\xff", 9_000_000_000_000) == b"\xff"
        assert mpp.store._decode_stored(5) == 5
        assert mpp.store._decode_stored(b"\xffmppx:expiring") == b"\xffmppx:expiring"

    def test_fractional_expiry_is_kept(self) -> None:
        stored = mpp.store._encode_stored("v", 1.5)
        assert stored == '{"expires":1.5,"type":"mppx:expiring","value":"v"}'

    @pytest.mark.parametrize("text", ["NaN", "Infinity", "1e3", "01", "[1, 2]", "nope"])
    def test_text_mppx_would_not_write_is_held_as_text(self, text: str) -> None:
        record = json.loads(mpp.store._encode_stored(text, 9_000_000_000_000))
        assert record["value"] == text
        assert mpp.store._decode_stored(json.dumps(record)) == text

    @pytest.mark.parametrize(
        "raw",
        [
            "plain",
            "{not json mppx:expiring",
            '{"type":"mppx:expiring","value":1}',
            '{"expires":true,"type":"mppx:expiring","value":1}',
            '{"expires":9e15,"type":"mppx:expiring"}',
            '"mppx:expiring"',
            '{"expires":9e15,"type":"mppx:expiring","value":NaN}',
        ],
    )
    def test_reads_anything_but_a_record_as_stored(self, raw: str) -> None:
        assert mpp.store._decode_stored(raw) == raw
        assert mpp.store._encode_stored(raw) == raw

    def test_only_objects_are_records(self) -> None:
        assert not mpp.store._is_expiring(["mppx:expiring"])
        assert not mpp.store._is_expiring(None)
        assert mpp.store._is_expiring({"expires": 1.5, "type": "mppx:expiring", "value": None})

    def test_escape_never_expires(self) -> None:
        shaped = '{"expires":1,"type":"mppx:expiring","value":2}'
        stored = mpp.store._encode_stored(shaped)
        assert stored == (
            '{"expires":8640000000000000,"type":"mppx:expiring",'
            '"value":{"expires":1,"type":"mppx:expiring","value":2}}'
        )
        assert mpp.store._decode_stored(stored) == shaped

    def test_escape_keeps_text_exactly(self) -> None:
        shaped = '{"expires": 1, "type": "mppx:expiring", "value": 2}'
        stored = mpp.store._encode_stored(shaped)
        assert json.loads(stored)["value"] == shaped
        assert mpp.store._decode_stored(stored) == shaped

    def test_deeply_nested_record_never_raises(self) -> None:
        # Python versions differ in whether they parse JSON this deep: either way, reading it
        # must not raise, and writing it reads back as written.
        inner = "[" * 100_000 + "]" * 100_000
        nested = '{"expires":9e15,"type":"mppx:expiring","value":' + inner + "}"
        assert mpp.store._decode_stored(nested) in (nested, inner)
        assert mpp.store._decode_stored(mpp.store._encode_stored(nested)) == nested

    def test_value_too_deep_for_a_record_is_held_as_text(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real = mpp.store._expiring_record

        def shallow(value: Any, expires_ms: float) -> str:
            if not isinstance(value, str):
                raise RecursionError("maximum recursion depth exceeded")
            return real(value, expires_ms)

        monkeypatch.setattr(mpp.store, "_expiring_record", shallow)
        stored = mpp.store._encode_stored("[[1]]", 9_000_000_000_000)
        assert json.loads(stored)["value"] == "[[1]]"
        assert mpp.store._decode_stored(stored) == "[[1]]"
        shaped = '{"expires":1,"type":"mppx:expiring","value":2}'
        assert mpp.store._decode_stored(mpp.store._encode_stored(shaped)) == shaped

    def test_value_without_json_text_reads_as_stored(self) -> None:
        raw = '{"expires":9e15,"type":"mppx:expiring","value":1e999}'
        assert mpp.store._decode_stored(raw) == raw

    def test_record_with_infinite_expiry_is_live(self) -> None:
        raw = '{"expires":1e999,"type":"mppx:expiring","value":"v"}'
        assert mpp.store._decode_stored(raw) == "v"
        assert mpp.store._rewrap_stored(raw, "w") == "w"

    def test_rewrap_keeps_a_live_records_expiry(self) -> None:
        raw = mpp.store._encode_stored("v", 9_000_000_000_000)
        assert mpp.store._rewrap_stored(raw, "w") == mpp.store._encode_stored(
            "w", 9_000_000_000_000
        )
        assert mpp.store._rewrap_stored("plain", "w") == "w"
        expired = mpp.store._encode_stored("v", 1)
        assert mpp.store._rewrap_stored(expired, "w") == "w"
