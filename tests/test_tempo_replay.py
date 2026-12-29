"""Spent Tempo payments get a 402 invalid-challenge, and clients never pay it again."""

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest

from mpp import Challenge, Credential, PaymentOutcomeUnknownError
from mpp.client import ANY_ORIGIN, PaymentTransport
from mpp.errors import CredentialReplayedError
from mpp.methods.tempo import CHAIN_ID, ChargeIntent
from mpp.methods.tempo import server as tempo
from mpp.methods.tempo._attribution import encode as encode_attribution
from mpp.methods.tempo.intents import TRANSFER_WITH_MEMO_TOPIC
from mpp.methods.tempo.schemas import charge
from mpp.runtime import ClientMethod, CredentialParams
from mpp.server import Mpp, pay
from mpp.store import MemoryStore
from tests import MockRequest, challenge_from_402

pytest.importorskip("starlette")
from starlette.responses import Response  # noqa: E402

REALM = "api.example.com"
SECRET = "test-secret"
CURRENCY = "0x20c0000000000000000000000000000000000000"
RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
PAYER = "0x1234567890123456789012345678901234567890"
TX_HASH = "0x" + "ab" * 32


class Route:
    """A paid Tempo charge route backed by a mocked Tempo RPC.

    ``receipt_case`` shapes the receipt: ``ok`` pays this challenge, ``memo``
    binds the transfer to another challenge, ``amount`` underpays, and
    ``reverted`` fails on chain.
    """

    def __init__(self, receipt_case: str, store: MemoryStore | None = None) -> None:
        self.receipt_case = receipt_case
        self.challenge_id = ""
        self.lookups = 0
        self.hold_lookup: int | None = None
        self.lookup_held = asyncio.Event()
        self.release_lookup = asyncio.Event()
        self.store = MemoryStore() if store is None else store
        methods = tempo.charge(
            rpc_url="https://rpc.test",
            store=self.store,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(self._rpc)),
            currencies=[CURRENCY],
            recipient=RECIPIENT,
        )

        @pay(Mpp(methods=methods, realm=REALM, secret_key=SECRET).charge(amount="0.001"))
        async def handler(request: Any, credential: Credential, receipt: Any) -> dict:
            return {"reference": receipt.reference}

        self.handler = handler

    async def credential(self) -> Credential:
        challenge = challenge_from_402(await self.handler(MockRequest()))
        self.challenge_id = challenge.id
        return Credential(challenge=challenge.to_echo(), payload={"type": "hash", "hash": TX_HASH})

    async def _rpc(self, request: httpx.Request) -> httpx.Response:
        method = json.loads(request.content)["method"]
        if method == "eth_chainId":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": hex(CHAIN_ID)})
        self.lookups += 1
        if self.lookups == self.hold_lookup:
            self.lookup_held.set()
            await self.release_lookup.wait()
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": self._receipt()})

    def _receipt(self) -> dict:
        bound_to = "another-challenge" if self.receipt_case == "memo" else self.challenge_id
        amount = 999 if self.receipt_case == "amount" else 1000
        return {
            "status": "0x0" if self.receipt_case == "reverted" else "0x1",
            "transactionHash": TX_HASH,
            "logs": [
                {
                    "address": CURRENCY,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + PAYER[2:].lower().zfill(64),
                        "0x" + RECIPIENT[2:].lower().zfill(64),
                        encode_attribution(challenge_id=bound_to, server_id=REALM),
                    ],
                    "data": "0x" + hex(amount)[2:].zfill(64),
                }
            ],
        }


def _response_parts(result: Any) -> tuple[int, Any, dict]:
    if isinstance(result, Response):
        return result.status_code, result.headers, json.loads(bytes(result.body))
    return result["status"], result["headers"], json.loads(result["body"])


async def _once(route: Route, authorization: str) -> Any:
    return await route.handler(MockRequest(authorization=authorization))


async def _replayed(route: Route, authorization: str) -> Any:
    assert await _once(route, authorization) == {"reference": TX_HASH}
    return await _once(route, authorization)


async def _in_flight(route: Route, authorization: str) -> Any:
    # Hold the first request in its settlement lookup, after validation has run
    # and the transaction hash is claimed.
    route.hold_lookup = 2
    first = asyncio.create_task(_once(route, authorization))
    await route.lookup_held.wait()
    duplicate = await _once(route, authorization)
    route.release_lookup.set()
    assert await first == {"reference": TX_HASH}
    return duplicate


Scenario = Callable[[Route, str], Awaitable[Any]]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("receipt_case", "scenario", "status", "challenged"),
    [
        ("ok", _replayed, 402, True),
        ("ok", _in_flight, 402, True),
        ("memo", _once, 402, True),
        ("amount", _once, 402, True),
        ("reverted", _once, 402, True),
    ],
    ids=["replay", "in-flight", "memo", "amount", "reverted"],
)
async def test_hash_credential_failure_response(
    receipt_case: str, scenario: Scenario, status: int, challenged: bool
) -> None:
    route = Route(receipt_case)
    credential = await route.credential()

    result = await scenario(route, credential.to_authorization())

    actual, headers, body = _response_parts(result)
    assert actual == status
    assert body["status"] == status
    # A spent payment is an invalid challenge (mppx CredentialReplayedError); a payment
    # without this challenge's memo fails verification, as in mppx.
    assert body["type"] == (
        "https://paymentauth.org/problems/verification-failed"
        if receipt_case in ("memo", "amount", "reverted")
        else "https://paymentauth.org/problems/invalid-challenge"
    )
    assert headers["Cache-Control"] == "no-store"
    assert ("WWW-Authenticate" in headers) is challenged


class HashMethod:
    """Client method that answers every challenge with the same pushed transaction."""

    def __init__(self, route: Route) -> None:
        self.route = route
        self.challenges: list[Challenge] = []
        self.client = ClientMethod(method=charge, create_credential=self.create_credential)

    async def create_credential(self, params: CredentialParams) -> str:
        challenge = params.challenge
        self.challenges.append(challenge)
        self.route.challenge_id = challenge.id
        payload = {"type": "hash", "hash": TX_HASH}
        return Credential(challenge=challenge.to_echo(), payload=payload).to_authorization()


class RouteTransport(httpx.AsyncBaseTransport):
    def __init__(self, route: Route) -> None:
        self.route = route

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        result = await self.route.handler(
            MockRequest(authorization=request.headers.get("authorization"))
        )
        if isinstance(result, Response):
            return httpx.Response(
                result.status_code, headers=result.headers.raw, content=bytes(result.body)
            )
        return httpx.Response(200, json=result)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("receipt_case", "consumed", "status", "payments"),
    [
        ("ok", True, 402, 1),
        # A pushed payment is already on chain: the client never broadcasts again for
        # the same request. A misbound memo fails verification like a wrong amount.
        ("memo", False, None, 1),
        ("amount", False, None, 1),
    ],
    ids=["replay", "memo", "amount"],
)
async def test_client_does_not_pay_again_for_spent_payment(
    receipt_case: str, consumed: bool, status: int | None, payments: int
) -> None:
    route = Route(receipt_case)
    if consumed:
        await route.store.put(ChargeIntent._hash_store_key(TX_HASH), TX_HASH)
    method = HashMethod(route)
    transport = PaymentTransport(
        methods=[method.client], inner=RouteTransport(route), allowed_origins=ANY_ORIGIN
    )

    async with httpx.AsyncClient(transport=transport) as client:
        if status is None:
            # A new Challenge answering it raises with the hash to reconcile (mppx Fetch).
            with pytest.raises(PaymentOutcomeUnknownError) as raised:
                await client.get("https://api.example.com/paid")
            assert raised.value.transaction_hash == TX_HASH
        else:
            response = await client.get("https://api.example.com/paid")
            assert response.status_code == status

    assert len(method.challenges) == payments


@pytest.mark.asyncio
async def test_shared_store_rejects_a_replay_on_another_instance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Two instances of one service in production share their store.
    monkeypatch.setenv("K_SERVICE", "api")
    store = MemoryStore()
    first, second = Route("ok", store=store), Route("ok", store=store)
    authorization = (await first.credential()).to_authorization()
    second.challenge_id = first.challenge_id

    assert await _once(first, authorization) == {"reference": TX_HASH}
    status, _, body = _response_parts(await _once(second, authorization))
    assert status == 402
    assert body["type"] == "https://paymentauth.org/problems/invalid-challenge"


@pytest.mark.asyncio
async def test_a_settled_hash_payment_keeps_an_unowned_claim_a_failed_one_releases() -> None:
    settled = Route("ok")
    authorization = (await settled.credential()).to_authorization()
    assert await _once(settled, authorization) == {"reference": TX_HASH}
    raw = await settled.store.get(ChargeIntent._hash_store_key(TX_HASH))
    assert isinstance(raw, str)
    claim = json.loads(raw)
    assert claim["type"] == "mppx:replay"
    assert "owner" not in claim

    failed = Route("amount")
    authorization = (await failed.credential()).to_authorization()
    await _once(failed, authorization)
    assert await failed.store.get(ChargeIntent._hash_store_key(TX_HASH)) is None


@pytest.mark.asyncio
async def test_advisory_replay_reads_need_only_a_store_with_get() -> None:
    from mpp.store import MemoryStore

    class PlainStore:
        def __init__(self) -> None:
            self.data = MemoryStore()

        async def get(self, key: str) -> Any:
            return await self.data.get(key)

        async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
            await self.data.put(key, value, ttl_ms=ttl_ms)

        async def delete(self, key: str) -> None:
            await self.data.delete(key)

    intent = ChargeIntent(rpc_url="https://rpc.test", store=PlainStore())  # type: ignore[arg-type]
    tx_hash = "0x" + "ab" * 32
    await intent._ensure_hash_unused(tx_hash)  # pyright: ignore[reportPrivateUsage]
    await intent._store.put(f"mpp:charge:{tx_hash}", "0x1")  # type: ignore[union-attr]
    with pytest.raises(CredentialReplayedError):
        await intent._ensure_hash_unused(tx_hash)  # pyright: ignore[reportPrivateUsage]
