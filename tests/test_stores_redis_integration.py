"""Integration tests for RedisStore against a real Redis instance.

Run with:
    docker compose up -d redis
    REDIS_URL=redis://localhost:6379 uv run pytest -m redis -v
"""

from __future__ import annotations

import os
import time
import uuid

import pytest

from mpp.store import _encode_marker, release_claim, try_claim

REDIS_URL = os.environ.get("REDIS_URL")

pytestmark = [
    pytest.mark.redis,
    pytest.mark.skipif(not REDIS_URL, reason="REDIS_URL not set (no Redis instance)"),
]


@pytest.fixture
async def redis_client():
    from redis.asyncio import from_url

    assert REDIS_URL is not None
    client = from_url(REDIS_URL)
    yield client
    await client.aclose()


@pytest.fixture
def store_prefix():
    """Unique prefix per test to avoid key collisions across parallel runs."""
    return f"test:{uuid.uuid4().hex[:8]}:"


@pytest.fixture
async def store(redis_client, store_prefix):
    from mpp.stores.redis import RedisStore

    return RedisStore(redis_client, key_prefix=store_prefix, ttl_seconds=10)


class TestRedisStoreIntegration:
    @pytest.mark.asyncio
    async def test_put_and_get(self, store) -> None:
        await store.put("key1", "value1")
        result = await store.get("key1")
        assert result == b"value1"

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
        assert result == b"new"

    @pytest.mark.asyncio
    async def test_try_claim_returns_true_when_absent(self, store) -> None:
        expires = _in_ms(60)
        result = await try_claim(store, "new-key", expires, "o")
        assert result is True
        assert await store.get("new-key") == _encode_marker(expires, "o").encode()

    @pytest.mark.asyncio
    async def test_try_claim_returns_false_when_exists(self, store) -> None:
        await store.put("existing", "original")
        result = await try_claim(store, "existing", _in_ms(60), "o")
        assert result is False
        await release_claim(store, "existing", "o")
        assert await store.get("existing") == b"original"

    @pytest.mark.asyncio
    async def test_ttl_is_set(self, redis_client, store_prefix) -> None:
        """Verify that keys have a TTL set in Redis."""
        from mpp.stores.redis import RedisStore

        store = RedisStore(redis_client, key_prefix=store_prefix, ttl_seconds=60)
        await store.put("ttl-key", "val")

        ttl = await redis_client.ttl(f"{store_prefix}ttl-key")
        assert 0 < ttl <= 60

    @pytest.mark.asyncio
    async def test_replay_claim_survives_configured_ttl(self, redis_client, store_prefix) -> None:
        import asyncio

        from mpp.stores.redis import RedisStore

        store = RedisStore(redis_client, key_prefix=store_prefix, ttl_seconds=1)
        try:
            await store.put("ordinary", "temporary")
            expires = _in_ms(60)
            assert await try_claim(store, "paid", expires, "a")
            # As an earlier release's put_if_absent wrote a claim: no expiry.
            await redis_client.set(f"{store_prefix}legacy", "receipt")
            await asyncio.sleep(1.1)

            assert await store.get("ordinary") is None
            assert not await try_claim(store, "paid", expires, "b")
            assert await store.get("paid") == _encode_marker(expires, "a").encode()
            # The claim keeps its own deadline (PXAT), not the store's TTL.
            assert 50_000 < await redis_client.pttl(f"{store_prefix}paid") <= 60_000
            assert not await try_claim(store, "legacy", expires, "b")
            await release_claim(store, "legacy", "b")
            assert await store.get("legacy") == b"receipt"
            assert await redis_client.ttl(f"{store_prefix}legacy") == -1
        finally:
            for key in ("ordinary", "paid", "legacy"):
                await store.delete(key)

    @pytest.mark.asyncio
    async def test_default_store_has_no_ttl(self, redis_client, store_prefix) -> None:
        from mpp.stores.redis import RedisStore

        store = RedisStore(redis_client, key_prefix=store_prefix)
        await store.put("persist-key", "val")

        ttl = await redis_client.ttl(f"{store_prefix}persist-key")
        assert ttl == -1

        await store.delete("persist-key")

    @pytest.mark.asyncio
    async def test_try_claim_is_atomic(self, store) -> None:
        """Two concurrent try_claim calls — exactly one wins."""
        import asyncio

        key = "race-key"
        expires = _in_ms(60)
        results = await asyncio.gather(
            try_claim(store, key, expires, "a"),
            try_claim(store, key, expires, "b"),
        )
        assert sorted(results) == [False, True]

    @pytest.mark.asyncio
    async def test_try_claim_fails_once_redis_clock_passed_expires(
        self, store, redis_client, store_prefix, monkeypatch
    ) -> None:
        """A claim whose deadline Redis's clock has passed fails, even while this host's
        clock, running behind, still sees it as unexpired."""
        import mpp.store
        from mpp.store import Change

        seconds, micros = await redis_client.time()
        redis_now = seconds * 1000 + micros // 1000
        # This host's clock, frozen 5 s behind Redis's.
        monkeypatch.setattr(mpp.store, "_now_ms", lambda: redis_now - 5000)
        expires = redis_now - 1000
        assert mpp.store._future_ms(expires)

        assert not await try_claim(store, "skewed", expires, "a")
        assert not await try_claim(store, "skewed", expires, "b")
        assert await redis_client.get(f"{store_prefix}skewed") is None
        # A plain update that writes such a marker still lands, and expires, as in other stores.
        marker = _encode_marker(expires, None)
        assert await store.update("skewed", lambda _: Change.set(marker, "done")) == "done"
        assert await redis_client.get(f"{store_prefix}skewed") is None

    @pytest.mark.asyncio
    async def test_multiple_keys(self, store) -> None:
        await store.put("a", "1")
        await store.put("b", "2")
        await store.put("c", "3")
        assert await store.get("a") == b"1"
        assert await store.get("b") == b"2"
        assert await store.get("c") == b"3"

    @pytest.mark.asyncio
    async def test_key_isolation(self, redis_client) -> None:
        """Two stores with different prefixes don't see each other's keys."""
        from mpp.stores.redis import RedisStore

        store_a = RedisStore(redis_client, key_prefix="ns-a:", ttl_seconds=10)
        store_b = RedisStore(redis_client, key_prefix="ns-b:", ttl_seconds=10)

        await store_a.put("shared-name", "from-a")
        await store_b.put("shared-name", "from-b")

        assert await store_a.get("shared-name") == b"from-a"
        assert await store_b.get("shared-name") == b"from-b"

        await store_a.delete("shared-name")
        await store_b.delete("shared-name")


def _in_ms(seconds: float) -> int:
    """Unix milliseconds *seconds* from now, as a claim's ``expires``."""
    return int((time.time() + seconds) * 1000)
