"""A late `hash` credential redeems within the server's grace when its transaction was mined
before its challenge expired, once (mppx `credentialGraceMs`)."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from mpp import Challenge, Credential
from mpp.errors import CredentialReplayedError, PaymentExpiredError
from mpp.methods.tempo import server as tempo_server
from mpp.methods.tempo._attribution import encode as encode_attribution
from mpp.methods.tempo.intents import TRANSFER_WITH_MEMO_TOPIC, ChargeIntent
from mpp.server import Mpp
from mpp.store import MemoryStore
from tests import challenge as challenge_of
from tests import http_request

REALM = "api.example.com"
SECRET = "test-secret-key-test-secret-key-32"
MERCHANT = "0x2222222222222222222222222222222222222222"
PAYER = "0x5555555555555555555555555555555555555555"
CURRENCY = "0x20c0000000000000000000000000000000000001"
MODERATO = 42_431
TX_HASH = "0x" + "cd" * 32
BLOCK = "0x20"
GRACE_KEY = "_mppx_expiry_grace"


def iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, UTC).isoformat().replace("+00:00", "Z")


def word(address: str) -> str:
    return "0x" + address.removeprefix("0x").lower().zfill(64)


class Chain:
    """A mocked Tempo RPC whose transaction `TX_HASH` pays the challenge `memo` binds."""

    def __init__(self, mined_at: float) -> None:
        self.mined_at = mined_at
        self.memo = ""
        self.calls: list[str] = []

    def client(self) -> httpx.AsyncClient:
        def respond(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            self.calls.append(body["method"])
            result = self.handle(body["method"], body["params"])
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

        return httpx.AsyncClient(transport=httpx.MockTransport(respond))

    def handle(self, method: str, params: list[Any]) -> Any:
        if method == "eth_chainId":
            return hex(MODERATO)
        if method == "eth_getBlockByNumber":
            assert params[0] == BLOCK
            return {"timestamp": hex(int(self.mined_at))}
        if method == "eth_getTransactionByHash":
            return None
        if method == "eth_getTransactionReceipt":
            return {
                "transactionHash": TX_HASH,
                "from": PAYER,
                "status": "0x1",
                "blockNumber": BLOCK,
                "logs": [
                    {
                        "address": CURRENCY,
                        "topics": [
                            TRANSFER_WITH_MEMO_TOPIC,
                            word(PAYER),
                            word(MERCHANT),
                            self.memo,
                        ],
                        "data": "0x" + f"{1_000_000:064x}",
                    }
                ],
            }
        raise AssertionError(f"unexpected {method}")


def setup(chain: Chain, **options: Any) -> Mpp:
    return Mpp(
        methods=tempo_server.charge(
            recipient=MERCHANT,
            currencies=[CURRENCY],
            chain_id=MODERATO,
            http_client=chain.client(),
            store=MemoryStore(),
            **options,
        ),
        realm=REALM,
        secret_key=SECRET,
    )


async def issue(server: Mpp, chain: Chain, expires: str) -> Challenge:
    issued = challenge_of(await server.charge(amount="1", expires=expires)(http_request()))
    chain.memo = encode_attribution(challenge_id=issued.id, server_id=issued.realm)
    return issued


def hash_credential(issued: Challenge) -> Credential:
    return Credential(challenge=issued.to_echo(), payload={"type": "hash", "hash": TX_HASH})


def remarked(issued: Challenge, chain: Chain, marker: str) -> Challenge:
    """The same challenge with another expiry grace marker, as an earlier release issued it."""
    assert issued.opaque is not None
    challenge = Challenge.create(
        secret_key=SECRET,
        realm=issued.realm,
        method=issued.method,
        intent=issued.intent,
        request=issued.request,
        expires=issued.expires,
        meta={**issued.opaque, GRACE_KEY: marker},
    )
    chain.memo = encode_attribution(challenge_id=challenge.id, server_id=challenge.realm)
    return challenge


class TestHashCredentialGrace:
    @pytest.mark.asyncio
    async def test_accepts_a_late_hash_credential_mined_before_the_expiry(self) -> None:
        now = time.time()
        chain = Chain(mined_at=now - 31)
        server = setup(chain, credential_grace_ms=60_000)
        issued = await issue(server, chain, iso(now - 1))

        receipt = await server.broadcast_credential(hash_credential(issued))

        assert receipt.reference == TX_HASH
        assert "eth_getBlockByNumber" in chain.calls

    @pytest.mark.asyncio
    async def test_refuses_a_replay_within_the_grace_before_reading_the_chain(self) -> None:
        now = time.time()
        chain = Chain(mined_at=now - 31)
        server = setup(chain, credential_grace_ms=60_000)
        issued = await issue(server, chain, iso(now - 1))
        await server.broadcast_credential(hash_credential(issued))
        chain.calls.clear()

        with pytest.raises(CredentialReplayedError, match="Transaction hash already used"):
            await server.broadcast_credential(hash_credential(issued))

        assert "eth_getTransactionReceipt" not in chain.calls

    @pytest.mark.asyncio
    async def test_rejects_a_hash_credential_mined_after_the_expiry(self) -> None:
        now = time.time()
        chain = Chain(mined_at=now)
        server = setup(chain, credential_grace_ms=60_000)
        issued = await issue(server, chain, iso(now - 5))

        with pytest.raises(PaymentExpiredError):
            await server.broadcast_credential(hash_credential(issued))

    @pytest.mark.asyncio
    async def test_releases_the_hash_of_a_credential_mined_after_the_expiry(self) -> None:
        now = time.time()
        chain = Chain(mined_at=now)
        server = setup(chain, credential_grace_ms=60_000)
        issued = await issue(server, chain, iso(now - 5))
        with pytest.raises(PaymentExpiredError):
            await server.broadcast_credential(hash_credential(issued))

        # The refused transaction still pays a challenge it was mined in time for.
        chain.mined_at = now - 1
        fresh = await issue(server, chain, iso(now + 60))
        receipt = await server.broadcast_credential(hash_credential(fresh))
        assert receipt.reference == TX_HASH

    @pytest.mark.asyncio
    async def test_gives_a_hash_credential_no_grace_by_default(self) -> None:
        now = time.time()
        chain = Chain(mined_at=now - 31)
        server = setup(chain)
        issued = await issue(server, chain, iso(now - 1))

        with pytest.raises(PaymentExpiredError):
            await server.broadcast_credential(hash_credential(issued))
        assert "eth_getTransactionReceipt" not in chain.calls

    @pytest.mark.asyncio
    async def test_gives_no_grace_for_a_challenge_marked_by_an_earlier_release(self) -> None:
        now = time.time()
        chain = Chain(mined_at=now - 31)
        server = setup(chain, credential_grace_ms=60_000)
        # Earlier releases issued this marker and claimed transaction hashes only until
        # the expiry.
        issued = remarked(await issue(server, chain, iso(now - 1)), chain, "1")

        with pytest.raises(PaymentExpiredError):
            await server.broadcast_credential(hash_credential(issued))
        assert "eth_getTransactionReceipt" not in chain.calls

    @pytest.mark.asyncio
    async def test_marks_challenges_with_this_release_marker(self) -> None:
        chain = Chain(mined_at=time.time())
        issued = await issue(setup(chain, credential_grace_ms=60_000), chain, iso(time.time() + 60))
        assert issued.opaque is not None
        assert issued.opaque.get(GRACE_KEY) == "2"


class TestCredentialGraceOption:
    @pytest.mark.asyncio
    async def test_the_deprecated_zone_option_still_sets_the_grace(self) -> None:
        now = time.time()
        chain = Chain(mined_at=now - 31)
        server = setup(chain, zone_credential_grace_ms=60_000)
        issued = await issue(server, chain, iso(now - 1))

        receipt = await server.broadcast_credential(hash_credential(issued))

        assert receipt.reference == TX_HASH

    @pytest.mark.asyncio
    async def test_the_new_option_wins_over_the_deprecated_one(self) -> None:
        now = time.time()
        chain = Chain(mined_at=now - 31)
        server = setup(chain, credential_grace_ms=0, zone_credential_grace_ms=60_000)
        issued = await issue(server, chain, iso(now - 1))

        assert GRACE_KEY not in (issued.opaque or {})
        with pytest.raises(PaymentExpiredError):
            await server.broadcast_credential(hash_credential(issued))

    @pytest.mark.parametrize("grace", [-1, float("nan"), float("inf"), 300_001, True])
    def test_refuses_an_invalid_grace(self, grace: Any) -> None:
        with pytest.raises(ValueError, match="credential_grace_ms must be"):
            tempo_server.charge(
                recipient=MERCHANT,
                currencies=[CURRENCY],
                chain_id=MODERATO,
                credential_grace_ms=grace,
            )

    def test_refuses_a_grace_with_a_relay(self) -> None:
        from mpp.methods.tempo.relay import Relay

        with pytest.raises(ValueError, match="credential_grace_ms is not supported with relay"):
            tempo_server.charge(
                recipient=MERCHANT,
                currencies=[CURRENCY],
                chain_id=MODERATO,
                relay=Relay(api_key="test"),
                credential_grace_ms=60_000,
            )

    @pytest.mark.parametrize(
        ("options", "grace"),
        [
            ({}, 0.0),
            ({"credential_grace": 30}, 30.0),
            ({"zone_credential_grace": 30}, 30.0),
            ({"credential_grace": 0, "zone_credential_grace": 30}, 0.0),
        ],
    )
    def test_intent_resolves_the_grace(self, options: dict[str, Any], grace: float) -> None:
        intent = ChargeIntent(chain_id=MODERATO, **options)
        assert intent._issue_expiry_grace is (grace > 0)  # pyright: ignore[reportPrivateUsage]

    def test_intent_refuses_an_invalid_grace(self) -> None:
        with pytest.raises(ValueError, match="credential_grace must be"):
            ChargeIntent(chain_id=MODERATO, credential_grace=301)
