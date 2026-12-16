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
    """A minimal custom store: the old four-method Store, with no update."""

    def __init__(self) -> None:
        self.data: dict[str, Any] = {}

    async def get(self, key: str) -> Any | None:
        return self.data.get(key)

    async def put(self, key: str, value: Any) -> None:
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
    def test_old_custom_store_still_satisfies_store(self) -> None:
        store: Store = DictStore()
        assert not isinstance(store, AtomicStore)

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
    def test_variants_carry_results(self) -> None:
        assert Change.noop() == Change("noop", None)
        assert Change.noop(1) == Change("noop", 1)
        assert Change.set("v") == Change("set", None, "v")
        assert Change.set("v", True) == Change("set", True, "v")
        assert Change.delete("r") == Change("delete", "r")

    def test_set_rejects_none(self) -> None:
        with pytest.raises(ValueError, match=r"use Change\.delete"):
            Change.set(None)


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
        ],
    )
    async def test_other_values_are_not_markers(self, value: Any) -> None:
        store = MemoryStore()
        await store.put("k", value)
        assert await try_claim(store, "k", time_ms() + 60_000) is False
        await release_claim(store, "k", "a")
        assert await store.get("k") == value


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
