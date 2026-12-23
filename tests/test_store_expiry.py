"""Absolute claim and put deadlines must not shorten or refresh on duplicate writes."""

import json
from unittest.mock import AsyncMock, patch

import pytest

from mpp.store import AtomicStore, Change, MemoryStore, _encode_marker, try_claim
from mpp.stores.redis import RedisStore
from mpp.stores.sqlite import SQLiteStore


@pytest.fixture(params=["memory", "sqlite", "sqlite_ttl"])
async def expiring_store(request):
    if request.param == "memory":
        yield MemoryStore(max_entries=2)
    else:
        store = await SQLiteStore.create(
            ":memory:", ttl_seconds=1 if request.param == "sqlite_ttl" else None
        )
        try:
            yield store
        finally:
            await store.close()


async def test_absolute_expiry_without_retry_or_refresh(expiring_store):
    store = expiring_store
    assert isinstance(store, AtomicStore)
    with patch("time.time", return_value=1000):
        assert await try_claim(store, "abandoned", 1_100_000, "a")
    with patch("time.time", return_value=1099):
        assert await store.get("abandoned") == _encode_marker(1_100_000, "a")
        assert not await try_claim(store, "abandoned", 1_200_000, "b")
        assert await store.get("abandoned") == _encode_marker(1_100_000, "a")
    with patch("time.time", return_value=1100):
        # A new write reclaims abandoned records without retrying their keys.
        assert await try_claim(store, "new", 1_200_000)
        assert await store.get("abandoned") is None
        assert await store.get("new") == _encode_marker(1_200_000, None)
    if isinstance(store, SQLiteStore):
        cursor = await store._db.execute("SELECT count(*) FROM kv")
        assert (await cursor.fetchone())[0] == 1


async def test_expiry_reclaims_capacity_without_evicting_replay_keys():
    store = MemoryStore(max_entries=2)
    with patch("time.time", return_value=1000):
        await store.put("paid", "receipt")
        assert await try_claim(store, "abandoned", 1_100_000)
        with pytest.raises(RuntimeError, match="capacity"):
            await store.put("new", "value")
    with patch("time.time", return_value=1100):
        await store.put("new", "value")
        assert await store.get("paid") == "receipt"
        assert not await try_claim(store, "paid", 1_200_000)


@pytest.mark.parametrize("existing, claimed", [(None, True), ("raw", False)])
async def test_redis_claim_uses_atomic_absolute_deadline_over_default_ttl(existing, claimed):
    client = AsyncMock()
    client.get.return_value = existing
    client.eval.return_value = 1
    store = RedisStore(client, ttl_seconds=1)
    assert isinstance(store, AtomicStore)
    with patch("time.time", return_value=1000):
        assert await try_claim(store, "recovery", 1_100_000.1) is claimed
    if not claimed:
        # Any value at the key blocks the claim without a write.
        client.eval.assert_not_awaited()
        return
    client.eval.assert_awaited_once()
    args = client.eval.await_args.args
    # One compare-and-swap: only while absent, the marker, expiring PXAT its own deadline
    # rather than the store's default TTL.
    assert args[1:] == (
        1,
        "mpp:recovery",
        "0",
        "",
        "1",
        _encode_marker(1_100_000.1, None),
        "1100001",
    )


async def test_settled_evm_claim_keeps_its_own_expiry():
    from mpp.methods.evm.intents import _ClaimCache

    cache = _ClaimCache(max_entries=1)
    with patch("time.time", return_value=1000):
        assert await try_claim(cache, "claim", 1_160_000, "attempt")
    with patch("time.time", return_value=1159):
        assert await cache.get("claim") == _encode_marker(1_160_000, "attempt")
        assert not await try_claim(cache, "claim", 1_220_000, "replay")
    with patch("time.time", return_value=1160):
        assert await try_claim(cache, "new", 1_220_000, "next")
        assert await cache.get("claim") is None


async def test_memory_store_prunes_only_expired_keys():
    store = MemoryStore()
    with patch("time.time", return_value=1000):
        for i in range(100):
            assert await try_claim(store, f"live-{i}", 2_000_000)
        assert await try_claim(store, "expiring", 1_100_000)
        await store.put("deleted", "v", ttl_ms=100_000)
        await store.delete("deleted")
        await store.put("deleted", "again", ttl_ms=500_000)
        assert await try_claim(store, "made-permanent", 1_100_000)
        await store.put("made-permanent", "receipt")
    with patch("time.time", return_value=1100):
        assert await store.get("expiring") is None
        # Stale heap entries don't evict a key written again or made permanent.
        assert await store.get("deleted") == "again"
        assert await store.get("made-permanent") == "receipt"
        assert len(store._expiry_heap) == 101
    with patch("time.time", return_value=2000):
        assert await store.get("live-0") is None
        assert await store.get("made-permanent") == "receipt"
        assert store._expiry_heap == []


async def test_put_ttl_expires_and_a_later_put_replaces_the_expiry(expiring_store):
    store = expiring_store
    with patch("time.time", return_value=1000):
        await store.put("k", "value", ttl_ms=100_000)
        await store.put("replaced", "first", ttl_ms=100_000)
        await store.put("replaced", "second")
    with patch("time.time", return_value=1099):
        assert await store.get("k") == "value"
        assert not await try_claim(store, "k", 1_200_000)
    with patch("time.time", return_value=1100):
        assert await store.get("k") is None
        assert await try_claim(store, "k", 1_200_000, "o")
        assert json.loads(await store.get("k"))["owner"] == "o"
    if not isinstance(store, SQLiteStore) or store._ttl is None:
        with patch("time.time", return_value=5000):
            assert await store.get("replaced") == "second"


async def test_put_ttl_replaces_a_live_value_and_its_expiry(expiring_store):
    store = expiring_store
    with patch("time.time", return_value=1000):
        await store.put("k", "first", ttl_ms=100_000)
        await store.put("k", "second", ttl_ms=200_000)
    with patch("time.time", return_value=1150):
        assert await store.get("k") == "second"
    with patch("time.time", return_value=1200):
        assert await store.get("k") is None


async def test_redis_put_ttl_sets_its_own_expiry_over_default_ttl():
    client = AsyncMock()
    store = RedisStore(client, ttl_seconds=1)
    with patch("time.time", return_value=1000):
        await store.put("recovery", "raw", ttl_ms=100_000.1)
    # The record's own deadline as SET PXAT, and the value in mppx's expiring record.
    client.set.assert_awaited_once()
    (key, raw), kwargs = client.set.await_args
    assert (key, kwargs) == ("mpp:recovery", {"pxat": 1100001})
    record = json.loads(raw)
    assert list(record) == ["expires", "type", "value"]
    assert record["type"] == "mppx:expiring"
    assert record["value"] == "raw"
    assert record["expires"] == pytest.approx(1_100_000.1)


async def test_redis_update_compares_bytes_read_back_on_the_server():
    from mpp.stores.redis import _SWAP

    client = AsyncMock()
    client.get.return_value = b"a"
    client.eval.return_value = 1
    # The value read back is the script's expected value as is, so Redis compares the bytes.
    assert await RedisStore(client).update("k", lambda current: Change.set("b", current)) == b"a"
    client.eval.assert_awaited_once_with(_SWAP, 1, "mpp:k", "1", b"a", "1", "b", "")


async def test_redis_update_ignores_the_store_ttl():
    from mpp.stores.redis import _SWAP

    client = AsyncMock()
    client.get.return_value = None
    client.eval.return_value = 1
    # As mppx's update, the write has no expiry: ttl_seconds applies only to put.
    await RedisStore(client, ttl_seconds=1).update("k", lambda _: Change.set("v"))
    client.eval.assert_awaited_once_with(_SWAP, 1, "mpp:k", "0", "", "1", "v", "")


async def test_redis_claim_fails_when_redis_clock_passed_its_expiry():
    from mpp.stores.redis import _SWAP

    client = AsyncMock()
    client.get.return_value = None
    # Redis dropped the marker as soon as it was written: its deadline had passed by Redis's clock.
    client.eval.return_value = 2
    store = RedisStore(client)
    with patch("time.time", return_value=1000):
        assert not await try_claim(store, "k", 1_000_100, "a")
        marker = _encode_marker(1_000_100, "a")
        client.eval.assert_awaited_once_with(_SWAP, 1, "mpp:k", "0", "", "1", marker, "1000100")
        # Outside a claim, the write landed and expired, as in the other stores.
        assert await store.update("k", lambda _: Change.set(marker, "done")) == "done"


async def test_redis_claim_ignores_other_writes_while_it_runs():
    client = AsyncMock()
    client.get.return_value = None
    # The claim's marker is written; another write in the same call expires at once.
    client.eval.side_effect = [1, 2]
    redis = RedisStore(client)
    other = _encode_marker(1_000_050, None)

    class Wrapper:
        """A store that writes another key on Redis while it records the claim."""

        async def get(self, key):
            return await redis.get(key)

        async def put(self, key, value, *, ttl_ms=None):
            await redis.put(key, value, ttl_ms=ttl_ms)

        async def delete(self, key):
            await redis.delete(key)

        async def update(self, key, fn):
            result = await redis.update(key, fn)
            assert await redis.update("other", lambda _: Change.set(other, "done")) == "done"
            return result

    with patch("time.time", return_value=1000):
        assert await try_claim(Wrapper(), "k", 1_000_100, "a")
    assert client.eval.await_count == 2


async def test_redis_claim_fails_when_a_wrapper_writes_its_marker_as_bytes():
    client = AsyncMock()
    client.get.return_value = None
    client.eval.return_value = 2
    redis = RedisStore(client)

    class BytesWrapper:
        """A store that hands Redis each written value as UTF-8 bytes."""

        async def get(self, key):
            return await redis.get(key)

        async def put(self, key, value, *, ttl_ms=None):
            await redis.put(key, value, ttl_ms=ttl_ms)

        async def delete(self, key):
            await redis.delete(key)

        async def update(self, key, fn):
            def encoded(current):
                change = fn(current)
                if change.op != "set":
                    return change
                return Change.set(change.value.encode(), change.result)

            return await redis.update(key, encoded)

    with patch("time.time", return_value=1000):
        assert not await try_claim(BytesWrapper(), "k", 1_000_100, "a")
    client.eval.assert_awaited_once()


async def test_redis_update_replaces_an_expired_record():
    from mpp.store import _encode_stored
    from mpp.stores.redis import _SWAP

    expired = _encode_stored("old", 1)
    client = AsyncMock()
    client.get.return_value = expired
    client.eval.return_value = 1
    assert await RedisStore(client).update("k", lambda current: Change.set("v", current)) is None
    client.eval.assert_awaited_once_with(_SWAP, 1, "mpp:k", "1", expired, "1", "v", "")
