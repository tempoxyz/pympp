"""The replay ledger: claim ownership, expiry, release after failure, unknown-outcome retention."""

from __future__ import annotations

import json
import time
from collections.abc import AsyncIterator, Callable
from typing import Any

import pytest

from mpp.methods.tempo._proof import PROOF_CLAIM_PREFIX
from mpp.replay import (
    STRIPE_CHARGE,
    TEMPO_CHARGE,
    TEMPO_PROOF,
    ReplayLedger,
)
from mpp.store import AtomicStore, MemoryStore, Store, _encode_marker
from mpp.stores.sql import SQLStore
from mpp.stores.sqlite import SQLiteStore

NS = "test:ledger:"
KEY = "0xabc"


class Clock:
    """Shifts time.time, which every backend reads."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.offset = 0.0
        real = time.time
        monkeypatch.setattr(time, "time", lambda: real() + self.offset)

    def ms(self, seconds: float = 0) -> float:
        return float(int((time.time() + seconds) * 1000))


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return Clock(monkeypatch)


@pytest.fixture(params=["memory", "sqlite", "sql-sqlite"])
async def store(request: pytest.FixtureRequest, tmp_path: Any, clock: Clock) -> AsyncIterator[Any]:
    cleanups: list[Callable[[], Any]] = []
    if request.param == "memory":
        result: Store = MemoryStore()
    elif request.param == "sqlite":
        sqlite = await SQLiteStore.create(str(tmp_path / "ledger.db"))
        cleanups.append(sqlite.close)
        result = sqlite
    else:
        import aiosqlite

        db = await aiosqlite.connect(str(tmp_path / "ledger-sql.db"))
        cleanups.append(db.close)
        result = SQLStore.sqlite(db, table="ledger")
    yield result
    for cleanup in cleanups:
        await cleanup()


@pytest.fixture
def ledger(store: AtomicStore) -> ReplayLedger:
    return ReplayLedger(store)


async def _marker(store: AtomicStore, key: str = NS + KEY) -> dict[str, Any]:
    raw = await store.get(key)
    assert raw is not None
    return json.loads(raw) if isinstance(raw, str) else raw


class TestClaim:
    async def test_the_first_claim_wins_and_others_are_already_claimed(
        self, ledger: ReplayLedger, clock: Clock
    ) -> None:
        assert await ledger.claim(NS, KEY, "a", clock.ms(60)) == "claimed"
        assert await ledger.claim(NS, KEY, "b", clock.ms(60)) == "already"
        assert await ledger.claim(NS, KEY, "a", clock.ms(60)) == "already"
        assert await ledger.claim(NS, KEY, None, clock.ms(60)) == "already"
        assert await ledger.state(NS, KEY) == "claimed"

    async def test_namespaces_keep_the_same_key_apart(
        self, ledger: ReplayLedger, clock: Clock
    ) -> None:
        assert await ledger.claim("a:", KEY, "o", clock.ms(60)) == "claimed"
        assert await ledger.claim("b:", KEY, "o", clock.ms(60)) == "claimed"

    async def test_a_claim_is_mppxs_replay_marker_at_namespace_plus_key(
        self, ledger: ReplayLedger, store: AtomicStore, clock: Clock
    ) -> None:
        expires = clock.ms(60)
        await ledger.claim(NS, KEY, "owner-1", expires)
        assert await _marker(store) == json.loads(_encode_marker(expires, "owner-1"))

    async def test_an_unowned_claim_has_no_owner_and_no_one_can_release_it(
        self, ledger: ReplayLedger, store: AtomicStore, clock: Clock
    ) -> None:
        assert await ledger.claim(NS, KEY, None, clock.ms(60)) == "claimed"
        assert "owner" not in await _marker(store)
        assert await ledger.state(NS, KEY) == "committed"
        await ledger.release(NS, KEY, "anyone")
        assert await ledger.is_claimed(NS, KEY)

    async def test_a_claim_expires_and_can_be_taken_again(
        self, ledger: ReplayLedger, clock: Clock
    ) -> None:
        assert await ledger.claim(NS, KEY, "a", clock.ms(10)) == "claimed"
        clock.offset += 11
        assert await ledger.state(NS, KEY) is None
        assert not await ledger.is_claimed(NS, KEY)
        assert await ledger.claim(NS, KEY, "b", clock.ms(60)) == "claimed"

    async def test_a_claim_that_already_lapsed_is_not_taken(
        self, ledger: ReplayLedger, clock: Clock
    ) -> None:
        assert await ledger.claim(NS, KEY, "a", clock.ms(-1)) == "already"
        assert await ledger.state(NS, KEY) is None

    async def test_a_value_an_earlier_release_stored_still_blocks(
        self, ledger: ReplayLedger, store: AtomicStore
    ) -> None:
        await store.put(NS + KEY, "0xabc")
        assert await ledger.is_claimed(NS, KEY)
        assert await ledger.state(NS, KEY) == "committed"
        assert await ledger.claim(NS, KEY, "a", time.time() * 1000 + 60_000) == "already"

    async def test_the_store_must_be_atomic(self) -> None:
        class Plain:
            async def get(self, key: str) -> Any:
                return None

            async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
                return None

            async def delete(self, key: str) -> None:
                return None

        with pytest.raises(TypeError, match="atomic store"):
            ReplayLedger(Plain())


class TestRelease:
    async def test_the_owner_releases_after_a_failure_and_a_retry_claims_again(
        self, ledger: ReplayLedger, clock: Clock
    ) -> None:
        await ledger.claim(NS, KEY, "attempt-1", clock.ms(60))
        await ledger.release(NS, KEY, "attempt-1")
        assert await ledger.state(NS, KEY) is None
        assert await ledger.claim(NS, KEY, "attempt-2", clock.ms(60)) == "claimed"

    async def test_only_the_owner_can_release(self, ledger: ReplayLedger, clock: Clock) -> None:
        await ledger.claim(NS, KEY, "a", clock.ms(60))
        await ledger.release(NS, KEY, "b")
        assert await ledger.state(NS, KEY) == "claimed"

    async def test_a_released_claim_cannot_be_released_over_a_newer_owner(
        self, ledger: ReplayLedger, clock: Clock
    ) -> None:
        await ledger.claim(NS, KEY, "a", clock.ms(60))
        await ledger.release(NS, KEY, "a")
        await ledger.claim(NS, KEY, "b", clock.ms(60))
        await ledger.release(NS, KEY, "a")
        assert await ledger.state(NS, KEY) == "claimed"

    async def test_releasing_a_missing_claim_does_nothing(self, ledger: ReplayLedger) -> None:
        await ledger.release(NS, KEY, "a")
        assert await ledger.state(NS, KEY) is None


class TestCommit:
    async def test_a_commit_keeps_the_claim_but_drops_its_owner(
        self, ledger: ReplayLedger, store: AtomicStore, clock: Clock
    ) -> None:
        await ledger.claim(NS, KEY, "a", clock.ms(60))
        assert await ledger.commit(NS, KEY, "a")
        assert await ledger.state(NS, KEY) == "committed"
        assert "owner" not in await _marker(store)
        await ledger.release(NS, KEY, "a")
        assert await ledger.claim(NS, KEY, "b", clock.ms(60)) == "already"

    async def test_a_commit_can_extend_the_claim_but_never_shorten_it(
        self, ledger: ReplayLedger, store: AtomicStore, clock: Clock
    ) -> None:
        first = clock.ms(60)
        await ledger.claim(NS, KEY, "a", first)
        await ledger.commit(NS, KEY, "a", expires_at=clock.ms(10))
        assert (await _marker(store))["expires"] == first
        later = clock.ms(600)
        assert not await ledger.commit(NS, KEY, "a", expires_at=later)  # already committed
        await ledger.claim(NS, "other", "a", first)
        await ledger.commit(NS, "other", "a", expires_at=later)
        assert (await _marker(store, NS + "other"))["expires"] == later

    async def test_only_the_owner_can_commit_and_a_lost_claim_reports_false(
        self, ledger: ReplayLedger, clock: Clock
    ) -> None:
        await ledger.claim(NS, KEY, "a", clock.ms(60))
        assert not await ledger.commit(NS, KEY, "b")
        assert await ledger.state(NS, KEY) == "claimed"
        await ledger.release(NS, KEY, "a")
        assert not await ledger.commit(NS, KEY, "a")
        assert await ledger.state(NS, KEY) is None

    async def test_a_committed_claim_still_expires(
        self, ledger: ReplayLedger, clock: Clock
    ) -> None:
        await ledger.claim(NS, KEY, "a", clock.ms(10))
        await ledger.commit(NS, KEY, "a")
        clock.offset += 11
        assert await ledger.claim(NS, KEY, "b", clock.ms(60)) == "claimed"


class TestUnknownOutcome:
    async def test_an_unknown_claim_stays_when_release_is_called(
        self, ledger: ReplayLedger, store: AtomicStore, clock: Clock
    ) -> None:
        await ledger.claim(NS, KEY, "a", clock.ms(60))
        assert await ledger.mark_unknown(NS, KEY, "a")
        assert await ledger.state(NS, KEY) == "unknown"
        marker = await _marker(store)
        assert marker["state"] == "unknown"
        assert marker["owner"] == "a"
        assert marker["type"] == "mppx:replay"
        await ledger.release(NS, KEY, "a")
        assert await ledger.state(NS, KEY) == "unknown"
        assert await ledger.is_claimed(NS, KEY)

    async def test_other_claimants_stay_blocked_while_the_outcome_is_unknown(
        self, ledger: ReplayLedger, clock: Clock
    ) -> None:
        await ledger.claim(NS, KEY, "a", clock.ms(60))
        await ledger.mark_unknown(NS, KEY, "a")
        assert await ledger.claim(NS, KEY, "b", clock.ms(60)) == "already"
        assert await ledger.claim(NS, KEY, None, clock.ms(60)) == "already"
        assert await ledger.is_claimed(NS, KEY, owner="b")
        assert not await ledger.resolve(NS, KEY, "b", settled=False)
        assert await ledger.state(NS, KEY) == "unknown"

    async def test_the_owner_resumes_an_unknown_claim_by_claiming_it_again(
        self, ledger: ReplayLedger, clock: Clock
    ) -> None:
        await ledger.claim(NS, KEY, "a", clock.ms(30))
        await ledger.mark_unknown(NS, KEY, "a")
        assert not await ledger.is_claimed(NS, KEY, owner="a")
        assert await ledger.claim(NS, KEY, "a", clock.ms(90)) == "claimed"
        assert await ledger.state(NS, KEY) == "claimed"
        # Resumed, it is an ordinary claim again: the retry can release it after a failure.
        await ledger.release(NS, KEY, "a")
        assert await ledger.state(NS, KEY) is None

    async def test_resolving_as_settled_commits_and_as_not_settled_releases(
        self, ledger: ReplayLedger, clock: Clock
    ) -> None:
        await ledger.claim(NS, "settled", "a", clock.ms(60))
        await ledger.mark_unknown(NS, "settled", "a")
        assert await ledger.resolve(NS, "settled", "a", settled=True)
        assert await ledger.state(NS, "settled") == "committed"

        await ledger.claim(NS, "lost", "a", clock.ms(60))
        await ledger.mark_unknown(NS, "lost", "a")
        assert await ledger.resolve(NS, "lost", "a", settled=False)
        assert await ledger.state(NS, "lost") is None
        assert await ledger.claim(NS, "lost", "b", clock.ms(60)) == "claimed"

    async def test_resolve_needs_an_unknown_claim(self, ledger: ReplayLedger, clock: Clock) -> None:
        await ledger.claim(NS, KEY, "a", clock.ms(60))
        assert not await ledger.resolve(NS, KEY, "a", settled=False)
        assert await ledger.state(NS, KEY) == "claimed"

    async def test_an_unknown_claim_lasts_until_its_expiry_and_can_be_extended(
        self, ledger: ReplayLedger, clock: Clock
    ) -> None:
        await ledger.claim(NS, KEY, "a", clock.ms(10))
        await ledger.mark_unknown(NS, KEY, "a", expires_at=clock.ms(100))
        clock.offset += 50
        assert await ledger.state(NS, KEY) == "unknown"
        clock.offset += 60
        assert await ledger.state(NS, KEY) is None
        assert await ledger.claim(NS, KEY, "b", clock.ms(60)) == "claimed"

    async def test_marking_a_claim_you_do_not_hold_changes_nothing(
        self, ledger: ReplayLedger, clock: Clock
    ) -> None:
        assert not await ledger.mark_unknown(NS, KEY, "a")
        await ledger.claim(NS, KEY, "b", clock.ms(60))
        assert not await ledger.mark_unknown(NS, KEY, "a")
        assert await ledger.state(NS, KEY) == "claimed"
        await ledger.commit(NS, KEY, "b")
        assert not await ledger.mark_unknown(NS, KEY, "b")
        assert await ledger.state(NS, KEY) == "committed"


class TestNonFiniteAndLapsedExpiry:
    async def test_a_commit_or_mark_with_a_non_finite_expiry_is_refused(
        self, ledger: ReplayLedger, store: AtomicStore, clock: Clock
    ) -> None:
        await ledger.claim(NS, KEY, "a", clock.ms(60))
        for bad in (float("inf"), float("nan")):
            with pytest.raises(ValueError, match="finite"):
                await ledger.commit(NS, KEY, "a", expires_at=bad)
            with pytest.raises(ValueError, match="finite"):
                await ledger.mark_unknown(NS, KEY, "a", expires_at=bad)
        assert await ledger.state(NS, KEY) == "claimed"
        assert (await _marker(store))["owner"] == "a"

    async def test_resuming_with_a_non_finite_or_lapsed_expiry_stays_unknown(
        self, ledger: ReplayLedger, store: AtomicStore, clock: Clock
    ) -> None:
        await ledger.claim(NS, KEY, "a", clock.ms(60))
        await ledger.mark_unknown(NS, KEY, "a")
        for bad in (float("inf"), float("nan"), clock.ms(-1)):
            assert await ledger.claim(NS, KEY, "a", bad) == "already"
        assert await ledger.state(NS, KEY) == "unknown"
        assert (await _marker(store))["owner"] == "a"
        assert await ledger.claim(NS, KEY, "a", clock.ms(90)) == "claimed"


def test_namespaces_keep_the_key_prefixes_existing_data_uses() -> None:
    assert TEMPO_CHARGE == "mpp:charge:"
    assert TEMPO_PROOF == PROOF_CLAIM_PREFIX == "mppx:charge:proof:"
    assert STRIPE_CHARGE == "mppx:stripe:charge:"
