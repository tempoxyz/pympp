"""Tests for Tempo charge store wiring."""

from __future__ import annotations

import json
import time

import pytest

from mpp import Challenge, Credential
from mpp.errors import CredentialReplayedError
from mpp.methods.tempo import server as tempo_server
from mpp.server import Mpp
from mpp.store import AtomicStore, MemoryStore, try_claim
from tests import challenge, http_request


class TestMppStoreWiring:
    @pytest.mark.asyncio
    async def test_store_wired_into_charge_intent(self) -> None:
        """tempo_server.charge(store=...) should use the store for replay protection."""
        store = MemoryStore()
        tx_hash = "0x" + "ab" * 32
        await store.put(f"mpp:charge:{tx_hash}", tx_hash)

        srv = Mpp(
            methods=tempo_server.charge(
                currencies=["0x20c0000000000000000000000000000000000000"],
                recipient="0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                store=store,
            ),
            realm="test.com",
            secret_key="test-secret",
        )
        issued = challenge(await srv.charge(amount="0.50")(http_request()))
        credential = Credential(
            challenge=issued.to_echo(), payload={"type": "hash", "hash": tx_hash}
        )

        with pytest.raises(CredentialReplayedError):
            await srv.validate_credential(credential)

    @pytest.mark.asyncio
    async def test_charge_with_store_returns_challenge(self) -> None:
        """End-to-end: Mpp with store still returns challenges correctly."""
        store = MemoryStore()
        srv = Mpp(
            methods=tempo_server.charge(
                currencies=["0x20c0000000000000000000000000000000000000"],
                recipient="0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                store=store,
            ),
            realm="test.com",
            secret_key="test-secret",
        )
        result = await srv.charge(amount="0.50")(http_request())
        assert isinstance(challenge(result), Challenge)


class TestMppSharedStore:
    def _methods(self, **kwargs):
        return tempo_server.charge(
            currencies=["0x20c0000000000000000000000000000000000000"],
            recipient="0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            **kwargs,
        )

    @pytest.mark.asyncio
    async def test_mpp_store_used_by_methods_without_one(self) -> None:
        """Mpp(store=...) protects methods configured without their own store."""
        store = MemoryStore()
        tx_hash = "0x" + "cd" * 32
        await store.put(f"mpp:charge:{tx_hash}", tx_hash)
        srv = Mpp(methods=self._methods(), realm="test.com", secret_key="test-secret", store=store)
        issued = challenge(await srv.charge(amount="0.50")(http_request()))
        credential = Credential(
            challenge=issued.to_echo(), payload={"type": "hash", "hash": tx_hash}
        )
        with pytest.raises(CredentialReplayedError):
            await srv.validate_credential(credential)

    @pytest.mark.asyncio
    async def test_servers_sharing_a_store_share_replay_claims(self) -> None:
        """The suite's implicit MemoryStore only stands in for a missing store: charges handed
        to ``Mpp(store=...)`` adopt it, so a claim one server holds blocks the other's."""
        shared = MemoryStore()
        tx_hash = "0x" + "12" * 32
        await try_claim(shared, f"mpp:charge:{tx_hash}", (time.time() + 60) * 1000)
        for _ in range(2):
            srv = Mpp(
                methods=self._methods(), realm="test.com", secret_key="test-secret", store=shared
            )
            issued = challenge(await srv.charge(amount="0.50")(http_request()))
            credential = Credential(
                challenge=issued.to_echo(), payload={"type": "hash", "hash": tx_hash}
            )
            with pytest.raises(CredentialReplayedError):
                await srv.validate_credential(credential)

    def test_stripe_charge_adopts_the_mpp_store_over_the_suite_default(self) -> None:
        from mpp.methods.stripe import server as stripe_server
        from mpp.methods.stripe.intents import ChargeIntent as StripeChargeIntent

        shared = MemoryStore()
        srv = Mpp(
            methods=stripe_server.charge(network_id="internal", secret_key="sk_test_123"),
            realm="test.com",
            secret_key="test-secret",
            store=shared,
        )
        use_store = srv.methods[0].use_store
        assert use_store is not None
        closure = use_store.__closure__ or ()
        intents = [
            c.cell_contents for c in closure if isinstance(c.cell_contents, StripeChargeIntent)
        ]
        assert [intent._store for intent in intents] == [shared]

    @pytest.mark.asyncio
    async def test_method_store_takes_precedence(self) -> None:
        """A method's own store is not replaced by Mpp(store=...)."""
        own, shared = MemoryStore(), MemoryStore()
        tx_hash = "0x" + "ef" * 32
        await own.put(f"mpp:charge:{tx_hash}", tx_hash)
        srv = Mpp(
            methods=self._methods(store=own),
            realm="test.com",
            secret_key="test-secret",
            store=shared,
        )
        issued = challenge(await srv.charge(amount="0.50")(http_request()))
        credential = Credential(
            challenge=issued.to_echo(), payload={"type": "hash", "hash": tx_hash}
        )
        with pytest.raises(CredentialReplayedError):
            await srv.validate_credential(credential)


class TestStoreProtocolConformance:
    """Verify MemoryStore conforms to the Store protocol."""

    @pytest.mark.asyncio
    async def test_memory_store_get_put_delete(self) -> None:
        store = MemoryStore()
        assert await store.get("k") is None
        await store.put("k", "v")
        assert await store.get("k") == "v"
        await store.delete("k")
        assert await store.get("k") is None

    @pytest.mark.asyncio
    async def test_memory_store_is_atomic_and_claims_once(self) -> None:
        store = MemoryStore()
        assert isinstance(store, AtomicStore)
        expires = (time.time() + 60) * 1000
        assert await try_claim(store, "k", expires, "v1") is True
        assert await try_claim(store, "k", expires, "v2") is False
        assert json.loads(await store.get("k") or "")["owner"] == "v1"
