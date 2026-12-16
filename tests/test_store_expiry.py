"""Absolute recovery deadlines must not shorten or refresh on duplicate writes."""

import json
from unittest.mock import AsyncMock, patch

import pytest

from mpp.store import ExpiringPutStore, ExpiringStore, MemoryStore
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
    assert isinstance(store, ExpiringStore)
    with patch("time.time", return_value=1000):
        assert await store.put_if_absent_until("abandoned", "original", 1100)
    with patch("time.time", return_value=1099):
        assert await store.get("abandoned") == "original"
        assert not await store.put_if_absent_until("abandoned", "replacement", 1200)
    with patch("time.time", return_value=1100):
        # A new write reclaims abandoned records without retrying their keys.
        assert await store.put_if_absent("new", "value")
        assert await store.get("abandoned") is None
        assert await store.get("new") == "value"
    if isinstance(store, SQLiteStore):
        cursor = await store._db.execute("SELECT count(*) FROM kv")
        assert (await cursor.fetchone())[0] == 1


@pytest.mark.parametrize("deadline", [1000, 999, float("nan"), float("inf")])
async def test_invalid_expiry_leaves_no_record(expiring_store, deadline):
    with patch("time.time", return_value=1000):
        with pytest.raises(ValueError, match="finite future"):
            await expiring_store.put_if_absent_until("invalid", "value", deadline)
        assert await expiring_store.get("invalid") is None


async def test_expiry_reclaims_capacity_without_evicting_replay_keys():
    store = MemoryStore(max_entries=2)
    with patch("time.time", return_value=1000):
        await store.put("paid", "receipt")
        await store.put_if_absent_until("abandoned", "raw", 1100)
        with pytest.raises(RuntimeError, match="capacity"):
            await store.put("new", "value")
    with patch("time.time", return_value=1100):
        await store.put("new", "value")
        assert await store.get("paid") == "receipt"
        assert not await store.put_if_absent("paid", "replay")


@pytest.mark.parametrize("result, inserted", [(True, True), (None, False)])
async def test_redis_uses_atomic_absolute_deadline_over_default_ttl(result, inserted):
    client = AsyncMock()
    client.set.return_value = result
    store = RedisStore(client, ttl_seconds=1)
    assert isinstance(store, ExpiringStore)
    with patch("time.time", return_value=1000):
        assert await store.put_if_absent_until("recovery", "raw", 1100.0001) is inserted
    client.set.assert_awaited_once_with("mpp:recovery", "raw", nx=True, pxat=1100001)


async def test_settled_evm_claim_keeps_its_own_expiry():
    from mpp.methods.evm.intents import _ClaimCache

    cache = _ClaimCache(max_entries=1)
    with patch("time.time", return_value=1000):
        assert await cache.put_if_absent("claim", "pending")
        cache.claim_until("claim", 1100)
        await cache.put("claim", "settled")
    with patch("time.time", return_value=1159):
        assert await cache.get("claim") == "settled"
        assert not await cache.put_if_absent("claim", "pending")
    with patch("time.time", return_value=1160):
        assert await cache.put_if_absent("new", "pending")
        assert await cache.get("claim") is None


async def test_memory_store_prunes_only_expired_keys():
    store = MemoryStore()
    with patch("time.time", return_value=1000):
        for i in range(100):
            await store.put_if_absent_until(f"live-{i}", "v", 2000)
        await store.put_if_absent_until("expiring", "v", 1100)
        await store.put_if_absent_until("deleted", "v", 1100)
        await store.delete("deleted")
        await store.put_if_absent_until("deleted", "again", 1500)
        await store.put_if_absent_until("made-permanent", "v", 1100)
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


async def test_put_until_expires_and_a_later_put_replaces_the_expiry(expiring_store):
    store = expiring_store
    assert isinstance(store, ExpiringPutStore)
    with patch("time.time", return_value=1000):
        await store.put_until("k", "value", 1100)
        await store.put_until("replaced", "first", 1100)
        await store.put("replaced", "second")
    with patch("time.time", return_value=1099):
        assert await store.get("k") == "value"
        assert not await store.put_if_absent("k", "other")
    with patch("time.time", return_value=1100):
        assert await store.get("k") is None
        assert await store.put_if_absent("k", "other")
        assert await store.get("k") == "other"
    if not isinstance(store, SQLiteStore) or store._ttl is None:
        with patch("time.time", return_value=5000):
            assert await store.get("replaced") == "second"


async def test_put_until_replaces_a_live_value_and_its_expiry(expiring_store):
    store = expiring_store
    with patch("time.time", return_value=1000):
        await store.put_until("k", "first", 1100)
        await store.put_until("k", "second", 1200)
    with patch("time.time", return_value=1150):
        assert await store.get("k") == "second"
    with patch("time.time", return_value=1200):
        assert await store.get("k") is None


@pytest.mark.parametrize("deadline", [1000, 999, float("nan"), float("inf")])
async def test_put_until_rejects_invalid_expiry(expiring_store, deadline):
    with patch("time.time", return_value=1000):
        with pytest.raises(ValueError, match="finite future"):
            await expiring_store.put_until("invalid", "value", deadline)
        assert await expiring_store.get("invalid") is None


async def test_redis_put_until_sets_an_absolute_deadline_over_default_ttl():
    client = AsyncMock()
    store = RedisStore(client, ttl_seconds=1)
    assert isinstance(store, ExpiringPutStore)
    with patch("time.time", return_value=1000):
        await store.put_until("recovery", "raw", 1100.0001)
    # A thin wrapper around put(ttl_ms=...): the record's deadline as SET PXAT, and the
    # value in mppx's expiring record.
    client.set.assert_awaited_once()
    (key, raw), kwargs = client.set.await_args
    assert (key, kwargs) == ("mpp:recovery", {"pxat": 1100001})
    record = json.loads(raw)
    assert list(record) == ["expires", "type", "value"]
    assert record["type"] == "mppx:expiring"
    assert record["value"] == "raw"
    assert record["expires"] == pytest.approx(1_100_000.1)


def _client_with_encoder(encoding: str = "utf-8") -> AsyncMock:
    from unittest.mock import MagicMock

    from redis._parsers.encoders import Encoder

    client = AsyncMock()
    client.get_encoder = MagicMock(return_value=Encoder(encoding, "strict", False))
    return client


async def test_redis_compare_and_set_matches_bytes_read_back():
    from mpp.stores.redis import _COMPARE_AND_SET

    client = _client_with_encoder()
    client.get.return_value = b"a"
    client.eval.return_value = 1
    store = RedisStore(client)
    assert await store.compare_and_set("k", "a", "b") is True
    client.eval.assert_awaited_once_with(_COMPARE_AND_SET, 1, "mpp:k", "1", b"a", "1", "b")
    assert await store.compare_and_set("k", b"a", "b") is True
    client.get.return_value = b"1"
    assert await store.compare_and_set("k", 1, "2") is True
    assert await store.compare_and_set("k", True, "2") is False
    assert await store.compare_and_set("k", "2", "3") is False


async def test_redis_compare_and_set_uses_the_clients_encoding():
    client = _client_with_encoder("latin-1")
    client.get.return_value = b"\xe9"
    client.eval.return_value = 1
    store = RedisStore(client)
    assert await store.compare_and_set("k", "\u00e9", "b") is True
    assert await store.compare_and_set("k", "\u00e9".encode(), "b") is False
    client.get.return_value = "\u00e9"
    assert await store.compare_and_set("k", b"\xe9", "b") is True


async def test_redis_compare_and_set_inserts_with_the_keepttl_script():
    from mpp.stores.redis import _COMPARE_AND_SET

    client = AsyncMock()
    client.get.return_value = None
    client.eval.return_value = 1
    assert await RedisStore(client).compare_and_set("k", None, "v") is True
    client.eval.assert_awaited_once_with(_COMPARE_AND_SET, 1, "mpp:k", "0", "", "1", "v")


async def test_redis_compare_and_set_replaces_an_expired_record():
    from mpp.store import _encode_stored
    from mpp.stores.redis import _SWAP

    expired = _encode_stored("old", 1)
    client = AsyncMock()
    client.get.return_value = expired
    client.eval.return_value = 1
    assert await RedisStore(client).compare_and_set("k", None, "v") is True
    client.eval.assert_awaited_once_with(_SWAP, 1, "mpp:k", "1", expired, "1", "v", "", "")
