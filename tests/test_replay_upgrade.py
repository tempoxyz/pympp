"""Replay keys written by earlier releases still block Credentials after an upgrade.

Earlier releases claimed replay keys with ``put_if_absent`` (a plain value that never
expires) or ``put_if_absent_until`` (a plain value with the backend's own expiry). The server
now claims them with :func:`~mpp.store.try_claim`, which must read both as claimed: forever,
or until that expiry. Each backend is seeded the way the old code wrote it.
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from mpp.errors import CredentialReplayedError
from mpp.methods.tempo import ChargeIntent
from mpp.methods.tempo._proof import PROOF_CLAIM_PREFIX
from mpp.methods.tempo.schemas import ZoneCredentialPayload
from mpp.methods.tempo.session.server._bootstrap import _claim_proof as claim_bootstrap_proof
from mpp.replay import TEMPO_CHARGE, TEMPO_CHARGE_ZONE
from mpp.store import AtomicStore, MemoryStore, release_claim, try_claim
from tests import MockRequest
from tests.test_tempo_replay import TX_HASH, Route, _response_parts

pytest.importorskip("aiosqlite")

ZONE_ID = 7
SENDER_TAG = "0x" + "cd" * 32

# Writes a plain value the way an earlier release's put_if_absent or put_if_absent_until did:
# (store, key, value, expires_at in Unix seconds or None).
Seed = Callable[[Any, str, str, "float | None"], Awaitable[None]]


async def _seed_memory(store: MemoryStore, key: str, value: str, expires_at: float | None) -> None:
    store._data[key] = value  # pyright: ignore[reportPrivateUsage]
    if expires_at is not None:
        store._set_deadline(key, expires_at)  # pyright: ignore[reportPrivateUsage]


async def _seed_sqlite(store: Any, key: str, value: str, expires_at: float | None) -> None:
    from mpp.stores.sqlite import NO_TTL_EXPIRES_AT

    await store._db.execute(
        "INSERT INTO kv (key, value, expires_at) VALUES (?, ?, ?)",
        (key, value, NO_TTL_EXPIRES_AT if expires_at is None else expires_at),
    )
    await store._db.commit()


async def _seed_sql(store: Any, key: str, value: str, expires_at: float | None) -> None:
    await store._query(
        f"INSERT INTO {store._quoted} (key, value, expires) VALUES (?, ?, ?)",
        [key, value, None if expires_at is None else expires_at * 1000],
    )


@pytest.fixture(params=["memory", "sqlite", "sql"])
async def backend(request: pytest.FixtureRequest) -> AsyncIterator[tuple[AtomicStore, Seed]]:
    if request.param == "memory":
        yield MemoryStore(), _seed_memory
        return
    import aiosqlite

    from mpp.stores import SQLiteStore, SQLStore

    if request.param == "sqlite":
        store = await SQLiteStore.create(":memory:")
        try:
            yield store, _seed_sqlite
        finally:
            await store.close()
        return
    db = await aiosqlite.connect(":memory:")
    try:
        yield SQLStore.sqlite(db), _seed_sql
    finally:
        await db.close()


def _in(seconds: float) -> str:
    return (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat()


def _intent(store: AtomicStore) -> ChargeIntent:
    return ChargeIntent(rpc_url="https://rpc.test", store=store)


def _zone_payload() -> ZoneCredentialPayload:
    return ZoneCredentialPayload.model_validate(
        {"hash": TX_HASH, "senderTag": SENDER_TAG, "type": "zone", "zoneId": ZONE_ID}
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("old_value", [TX_HASH, "1", "pending", "true"])
async def test_a_permanent_old_claim_blocks_forever(
    backend: tuple[AtomicStore, Seed], old_value: str
) -> None:
    store, seed = backend
    await seed(store, "replay", old_value, None)
    far = (time.time() + 10 * 365 * 86_400) * 1000
    assert not await try_claim(store, "replay", far)
    assert not await try_claim(store, "replay", far, "owner")
    # No owner releases it: it was never this release's claim.
    await release_claim(store, "replay", "owner")
    await release_claim(store, "replay", "")
    assert await store.get("replay") == old_value
    assert not await try_claim(store, "replay", far)


@pytest.mark.asyncio
async def test_an_expiring_old_claim_blocks_until_its_expiry(
    backend: tuple[AtomicStore, Seed],
) -> None:
    store, seed = backend
    now = time.time()
    await seed(store, "live", TX_HASH, now + 60)
    await seed(store, "lapsed", TX_HASH, now - 1)
    until = (now + 3600) * 1000
    assert not await try_claim(store, "live", until)
    assert await try_claim(store, "lapsed", until)


@pytest.mark.asyncio
async def test_an_old_hash_claim_blocks_a_hash_credential(
    backend: tuple[AtomicStore, Seed],
) -> None:
    store, seed = backend
    intent = _intent(store)
    key = intent._hash_store_key(TX_HASH)  # pyright: ignore[reportPrivateUsage]
    await seed(store, key, TX_HASH, None)
    with pytest.raises(CredentialReplayedError):
        await intent._ensure_hash_unused(TX_HASH)  # pyright: ignore[reportPrivateUsage]
    with pytest.raises(CredentialReplayedError):
        await intent._claim_replay(  # pyright: ignore[reportPrivateUsage]
            TEMPO_CHARGE,
            TX_HASH.lower(),
            (time.time() + 3600) * 1000,
            replayed="Transaction hash already used",
        )


@pytest.mark.asyncio
async def test_an_old_zone_claim_blocks_a_zone_credential(
    backend: tuple[AtomicStore, Seed],
) -> None:
    store, seed = backend
    intent = _intent(store)
    payload = _zone_payload()
    key = intent._zone_withdrawal_store_key(payload)  # pyright: ignore[reportPrivateUsage]
    await seed(store, key, TX_HASH, None)
    with pytest.raises(CredentialReplayedError):
        await intent._ensure_zone_withdrawal_unused(payload)  # pyright: ignore[reportPrivateUsage]
    with pytest.raises(CredentialReplayedError):
        await intent._claim_replay(  # pyright: ignore[reportPrivateUsage]
            TEMPO_CHARGE_ZONE,
            intent._zone_withdrawal_key(payload),  # pyright: ignore[reportPrivateUsage]
            (time.time() + 3600) * 1000,
            replayed="Zone withdrawal has already been used",
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("expiring", [False, True])
async def test_an_old_proof_claim_blocks_a_proof_credential(
    backend: tuple[AtomicStore, Seed], expiring: bool
) -> None:
    store, seed = backend
    intent = _intent(store)
    challenge_id = "challenge-1"
    expires = _in(600)
    expires_at = datetime.fromisoformat(expires).timestamp() + 300 if expiring else None
    await seed(store, PROOF_CLAIM_PREFIX + challenge_id, challenge_id, expires_at)
    with pytest.raises(CredentialReplayedError):
        await intent._ensure_proof_unused(challenge_id)  # pyright: ignore[reportPrivateUsage]
    with pytest.raises(CredentialReplayedError):
        await intent._claim_proof(challenge_id, expires)  # pyright: ignore[reportPrivateUsage]


@pytest.mark.asyncio
async def test_an_old_bootstrap_proof_claim_still_counts(
    backend: tuple[AtomicStore, Seed],
) -> None:
    store, seed = backend
    await seed(store, PROOF_CLAIM_PREFIX + "challenge-2", "1", None)
    assert not await claim_bootstrap_proof(store, "challenge-2", _in(600))
    assert await claim_bootstrap_proof(store, "challenge-3", _in(600))


@pytest.mark.asyncio
async def test_an_old_hash_claim_refuses_the_paid_request() -> None:
    store = MemoryStore()
    route = Route("ok", store=store)
    credential = await route.credential()
    # An earlier release settled this transaction and stored its hash at the replay key.
    await _seed_memory(store, f"mpp:charge:{TX_HASH.lower()}", TX_HASH, None)
    status, _, body = _response_parts(
        await route.handler(MockRequest(authorization=credential.to_authorization()))
    )
    assert status == 402
    assert body["type"] == "https://paymentauth.org/problems/invalid-challenge"
    assert await store.get(f"mpp:charge:{TX_HASH.lower()}") == TX_HASH
