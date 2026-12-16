"""A Tempo charge whose response was lost is recovered once by the same Credential (mppx).

Mirrors mppx's ``src/tempo/server/Charge.recovery.test.ts`` with push (``hash``) payments
against a fake RPC.
"""

from __future__ import annotations

import json
import time
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from mpp import Challenge, ChallengeEcho, Credential, Receipt
from mpp._canonical import canonical_b64url
from mpp.identity import PaymentCheck, PaymentCheckInput, Valid, Verification, missing
from mpp.identity import Route as IdentityRoute
from mpp.methods.tempo import CHAIN_ID, _settled
from mpp.methods.tempo import server as tempo
from mpp.methods.tempo._attribution import encode as encode_attribution
from mpp.methods.tempo._settled import SETTLED_KEY_PREFIX
from mpp.methods.tempo.intents import TRANSFER_WITH_MEMO_TOPIC, ChargeIntent
from mpp.server import Mpp, PaymentRequired, PaymentVerified, Response, _payment_replay
from mpp.server import verify as verify_module
from mpp.store import MemoryStore
from tests import challenge as challenge_of
from tests import http_request

REALM = "api.example.com"
SECRET = "recovery-secret"
CURRENCY = "0x20c0000000000000000000000000000000000000"
RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
PAYER = "0x1234567890123456789012345678901234567890"
URL = "https://api.example.com/resource"
TX_HASH = "0x" + "07" * 32
EXPIRED = "https://paymentauth.org/problems/payment-expired"
REPLAYED = "https://paymentauth.org/problems/invalid-challenge"


class Route:
    """A Tempo charge route whose fake RPC mines a receipt paying the issued Challenge."""

    def __init__(
        self, *, digest: bool = False, unique_challenges: bool = True, identity: Any = None
    ) -> None:
        self.store = MemoryStore()
        self.successes: list[Any] = []
        self.receipt_lookups = 0
        self.challenge_id = ""
        self.methods = tempo.charge(
            rpc_url="https://rpc.test",
            store=self.store,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(self._rpc)),
            currencies=[CURRENCY],
            recipient=RECIPIENT,
            on_payment_success=self.successes.append,
        )
        server = Mpp(
            methods=self.methods,
            realm=REALM,
            secret_key=SECRET,
            unique_challenges=unique_challenges,
        )
        options: dict[str, Any] = {"digest": True} if digest else {}
        if identity is not None:
            options["identity"] = identity
        self.handler = server.charge(amount="0.001", **options)
        self.route_runs = 0

    async def issue(self, *, method: str = "GET", body: str | None = None) -> Challenge:
        issued = challenge_of(await self.handler(http_request(method=method, url=URL, body=body)))
        self.challenge_id = issued.id
        return issued

    async def credential(self, *, source: str | None = None, **request: Any) -> str:
        issued = await self.issue(**request)
        return self.authorization(issued, source=source)

    @staticmethod
    def authorization(issued: Challenge, *, source: str | None = None) -> str:
        payload = {"type": "hash", "hash": TX_HASH}
        return Credential(
            challenge=issued.to_echo(), payload=payload, source=source
        ).to_authorization()

    async def pay(
        self, authorization: str, *, url: str = URL, method: str = "GET", body: str | None = None
    ) -> Any:
        result = await self.handler(http_request(authorization, method=method, url=url, body=body))
        if isinstance(result, PaymentVerified):
            self.route_runs += 1
        return result

    def settled_keys(self) -> list[str]:
        return [key for key in self.store._data if key.startswith(SETTLED_KEY_PREFIX)]

    async def _rpc(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        method = body["method"]
        if method == "eth_chainId":
            result: Any = hex(CHAIN_ID)
        elif method == "eth_getTransactionReceipt":
            self.receipt_lookups += 1
            result = self._receipt()
        else:
            result = None
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    def _receipt(self) -> dict[str, Any]:
        memo = encode_attribution(challenge_id=self.challenge_id, server_id=REALM)
        return {
            "status": "0x1",
            "transactionHash": TX_HASH,
            "logs": [
                {
                    "address": CURRENCY,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + PAYER[2:].lower().zfill(64),
                        "0x" + RECIPIENT[2:].lower().zfill(64),
                        memo,
                    ],
                    "data": "0x" + hex(1000)[2:].zfill(64),
                }
            ],
        }


def receipt_header(result: Any) -> str:
    assert isinstance(result, PaymentVerified), result
    response = result.with_receipt(Response(status=200, body=b"ok"))
    header = response.headers.get("payment-receipt")
    assert header
    return header


def problem_type(result: Any) -> str:
    assert isinstance(result, PaymentRequired), result
    assert result.status == 402
    return json.loads(result.challenge.body or b"{}")["type"]


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch):
    """Moves the clock the expiry checks and stores read to a given Unix time."""

    def move_to(now: float) -> None:
        real_datetime = datetime

        class Frozen(real_datetime):
            @classmethod
            def now(cls, tz: Any = None) -> Any:  # noqa: ANN401
                return real_datetime.fromtimestamp(now, tz or UTC)

        monkeypatch.setattr(verify_module, "datetime", Frozen)
        monkeypatch.setattr(time, "time", lambda: now)

    return move_to


def expires_of(issued: Challenge) -> float:
    assert issued.expires is not None
    return datetime.fromisoformat(issued.expires.replace("Z", "+00:00")).timestamp()


@pytest.mark.asyncio
async def test_recovers_the_original_receipt_once_without_settling_again() -> None:
    route = Route()
    authorization = await route.credential()
    receipt = receipt_header(await route.pay(authorization))
    lookups = route.receipt_lookups
    [key] = route.settled_keys()

    # The response was lost: the same credential is sent again.
    assert receipt_header(await route.pay(authorization)) == receipt
    assert route.route_runs == 2
    # The one replay deletes the record.
    assert await route.store.get(key) is None

    assert problem_type(await route.pay(authorization)) == REPLAYED
    assert route.route_runs == 2
    assert route.receipt_lookups == lookups
    assert len(route.successes) == 1


@pytest.mark.asyncio
async def test_does_not_recover_it_for_another_request() -> None:
    route = Route()
    authorization = await route.credential()
    assert isinstance(await route.pay(authorization), PaymentVerified)
    other = await route.pay(authorization, url="https://api.example.com/resource?other=1")
    assert isinstance(other, PaymentRequired)
    # The one recovery is still there for the same request.
    assert isinstance(await route.pay(authorization), PaymentVerified)
    assert len(route.successes) == 1


@pytest.mark.asyncio
async def test_does_not_recover_a_post_without_a_body_digest_nor_record_it(clock: Any) -> None:
    route = Route()
    post = {"method": "POST", "body": '{"prompt":"a cat"}'}
    issued = await route.issue(**post)
    authorization = route.authorization(issued)
    assert isinstance(await route.pay(authorization, **post), PaymentVerified)
    assert problem_type(await route.pay(authorization, **post)) == REPLAYED
    clock(expires_of(issued) + 60)
    assert problem_type(await route.pay(authorization, **post)) == EXPIRED
    assert route.settled_keys() == []
    assert route.route_runs == 1
    assert len(route.successes) == 1


@pytest.mark.asyncio
async def test_recovers_a_post_whose_challenge_binds_its_body_digest() -> None:
    route = Route(digest=True)
    body = '{"prompt":"a cat"}'
    authorization = await route.credential(method="POST", body=body)
    paid = receipt_header(await route.pay(authorization, method="POST", body=body))
    # Another body does not match the digest, and leaves the recovery in place.
    other = await route.pay(authorization, method="POST", body='{"prompt":"a dog"}')
    assert problem_type(other) == REPLAYED
    retry = await route.pay(authorization, method="POST", body=body)
    assert receipt_header(retry) == paid
    assert len(route.successes) == 1


@pytest.mark.asyncio
async def test_does_not_recover_it_for_a_credential_with_another_source() -> None:
    route = Route()
    issued = await route.issue()
    authorization = route.authorization(issued)
    paid = receipt_header(await route.pay(authorization))
    other = route.authorization(issued, source=f"did:pkh:eip155:{CHAIN_ID}:0x{'33' * 20}")
    assert isinstance(await route.pay(other), PaymentRequired)
    assert len(route.settled_keys()) == 1
    assert receipt_header(await route.pay(authorization)) == paid


@pytest.mark.asyncio
async def test_recovers_after_expiry_within_the_window(clock: Any) -> None:
    route = Route()
    issued = await route.issue()
    authorization = route.authorization(issued)
    paid = receipt_header(await route.pay(authorization))
    clock(expires_of(issued) + 60)
    assert receipt_header(await route.pay(authorization)) == paid
    assert problem_type(await route.pay(authorization)) == EXPIRED
    assert len(route.successes) == 1


@pytest.mark.asyncio
async def test_recovers_after_expiry_after_a_failed_identity_check(clock: Any) -> None:
    allowed = [True]

    async def vet(_: PaymentCheckInput) -> Verification[str]:
        return Valid("ok") if allowed[0] else missing("no proof")

    route = Route(identity=IdentityRoute(payment=PaymentCheck(requires=(), verify=vet)))
    issued = await route.issue()
    authorization = route.authorization(issued)
    paid = receipt_header(await route.pay(authorization))
    clock(expires_of(issued) + 60)
    allowed[0] = False
    rejected = await route.pay(authorization)
    assert isinstance(rejected, PaymentRequired) and rejected.status == 401
    # The failed check leaves the one replay for a retry.
    allowed[0] = True
    assert receipt_header(await route.pay(authorization)) == paid
    assert len(route.successes) == 1


@pytest.mark.asyncio
async def test_past_the_window_is_expired_and_deletes_the_record(clock: Any) -> None:
    route = Route()
    issued = await route.issue()
    authorization = route.authorization(issued)
    assert isinstance(await route.pay(authorization), PaymentVerified)
    [key] = route.settled_keys()
    clock(expires_of(issued) + 301)
    assert problem_type(await route.pay(authorization)) == EXPIRED
    assert key not in route.store._data


@pytest.mark.asyncio
async def test_a_challenge_without_a_nonce_is_not_recoverable() -> None:
    # Without a nonce every requester of the route gets the same Challenge, so a hash
    # credential is refused outright (mppx#1273): nothing is recorded or replayed.
    route = Route(unique_challenges=False)
    authorization = await route.credential()
    assert problem_type(await route.pay(authorization)) == REPLAYED
    assert route.settled_keys() == []
    assert problem_type(await route.pay(authorization)) == REPLAYED
    assert route.route_runs == 0


class _PlainStore:
    """A store without compare_and_set, so a replay could not be used atomically."""

    def __init__(self) -> None:
        self.data: dict[str, Any] = {}

    async def get(self, key: str) -> Any:
        return self.data.get(key)

    async def put(self, key: str, value: Any, *, ttl_ms: float | None = None) -> None:
        self.data[key] = value

    async def delete(self, key: str) -> None:
        self.data.pop(key, None)

    async def put_if_absent(self, key: str, value: Any) -> bool:
        if key in self.data:
            return False
        self.data[key] = value
        return True


class _FailingStore(MemoryStore):
    async def get(self, key: str) -> Any:
        raise RuntimeError("store down")

    async def put_if_absent_until(self, key: str, value: Any, expires_at: float) -> bool:
        raise RuntimeError("store down")


def _settled_credential(expires: str | None = "2999-01-01T00:00:00Z") -> Credential:
    return Credential(
        challenge=ChallengeEcho(
            id="id", realm=REALM, method="tempo", intent="charge", request="e30", expires=expires
        ),
        payload={"type": "hash", "hash": TX_HASH},
    )


class TestSettledRecords:
    @pytest.mark.asyncio
    async def test_store_without_compare_and_set_keeps_no_record(self) -> None:
        store = _PlainStore()
        request = http_request(url=URL)
        credential = _settled_credential()
        await _settled.save(store, request, credential, Receipt.success(TX_HASH))
        assert store.data == {}
        assert await _settled.take(store, request, credential, take=True) is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("expires", [None, "not-a-date", "2999-01-01T00:00:00", "2000-01-01Z"])
    async def test_unusable_expiry_keeps_no_record(self, expires: str | None) -> None:
        store = MemoryStore()
        credential = _settled_credential(expires)
        await _settled.save(store, http_request(url=URL), credential, Receipt.success(TX_HASH))
        assert store._data == {}

    @pytest.mark.asyncio
    async def test_failed_write_does_not_fail_the_payment(self) -> None:
        credential = _settled_credential()
        request = http_request(url=URL)
        await _settled.save(_FailingStore(), request, credential, Receipt.success(TX_HASH))

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "value",
        [
            b"not json",
            "[]",
            json.dumps({"type": "other", "expires": 1}),
            json.dumps({"type": "mppx:settled", "expires": True}),
            json.dumps({"type": "mppx:settled", "expires": 4e9, "challengeId": "id"}),
            12,
        ],
    )
    async def test_unreadable_record_recovers_nothing(self, value: Any) -> None:
        store = MemoryStore()
        request = http_request(url=URL)
        credential = _settled_credential()
        await _settled.save(store, request, credential, Receipt.success(TX_HASH))
        [key] = store._data
        store._data[key] = value
        assert await _settled.take(store, request, credential, take=True) is None

    @pytest.mark.asyncio
    async def test_bytes_record_is_read(self) -> None:
        store = MemoryStore()
        request = http_request(url=URL)
        credential = _settled_credential()
        await _settled.save(store, request, credential, Receipt.success(TX_HASH))
        [key] = store._data
        store._data[key] = store._data[key].encode()
        receipt = await _settled.take(store, request, credential, take=False)
        assert receipt is not None and receipt.reference == TX_HASH


class TestApplies:
    def test_needs_an_http_request_with_a_nonce(self) -> None:
        nonce = canonical_b64url({"_mpp_nonce": "n"})
        legacy = canonical_b64url({"_mppx_nonce": "n"})
        get = http_request(url=URL)

        def echo(opaque: str | None, digest: str | None = None) -> ChallengeEcho:
            return ChallengeEcho(
                id="id",
                realm=REALM,
                method="tempo",
                intent="charge",
                request="e30",
                opaque=opaque,
                digest=digest,
            )

        assert _payment_replay.applies(get, echo(nonce))
        assert _payment_replay.applies(http_request(method="HEAD", url=URL), echo(legacy))
        assert not _payment_replay.applies(None, echo(nonce))
        assert not _payment_replay.applies(http_request(url="mcp:tool"), echo(nonce))
        assert not _payment_replay.applies(get, echo(None))
        assert not _payment_replay.applies(get, echo("!!"))
        assert not _payment_replay.applies(get, echo(canonical_b64url({"_mpp_nonce": 1})))
        assert not _payment_replay.applies(http_request(method="POST", url=URL), echo(nonce))
        post = http_request(method="POST", url=URL)
        assert _payment_replay.applies(post, echo(nonce, digest="sha-256=abc"))
        assert not _payment_replay.has_nonce(echo(canonical_b64url(["x"])))


@pytest.mark.asyncio
async def test_a_failing_store_recovers_nothing() -> None:
    route = Route()
    authorization = await route.credential()
    assert isinstance(await route.pay(authorization), PaymentVerified)

    read = route.store.get

    async def down(key: str) -> Any:
        if key.startswith(SETTLED_KEY_PREFIX):
            raise RuntimeError("store down")
        return await read(key)

    route.store.get = down  # type: ignore[method-assign]
    assert isinstance(await route.pay(authorization), PaymentRequired)


@pytest.mark.asyncio
async def test_an_invalid_payload_recovers_nothing() -> None:
    route = Route()
    issued = await route.issue()
    assert isinstance(await route.pay(route.authorization(issued)), PaymentVerified)
    [recover] = {method._recover for method in route.methods}
    assert recover is not None
    bad = Credential(challenge=issued.to_echo(), payload={"type": "nope"})
    assert await recover(http_request(url=URL), bad, True) is None


class _CasStore(_PlainStore):
    """A store with compare_and_set but no expiry of its own."""

    def __init__(self) -> None:
        super().__init__()
        self.swap_fails = False

    async def compare_and_set(self, key: str, expected: Any, value: Any) -> bool:
        if self.swap_fails or self.data.get(key) != expected:
            return False
        if value is None:
            self.data.pop(key, None)
        else:
            self.data[key] = value
        return True


class _ExpiringCasStore(_CasStore):
    """A store with compare_and_set whose records expire on their own."""

    async def put_if_absent_until(self, key: str, value: Any, expires_at: float) -> bool:
        return await self.put_if_absent(key, value)


class TestStoresThatKeepNoRecord:
    @pytest.mark.asyncio
    async def test_store_without_expiry_keeps_no_record(self) -> None:
        # A record that is never read again must not stay stored forever.
        store = _CasStore()
        request = http_request(url=URL)
        credential = _settled_credential()
        await _settled.save(store, request, credential, Receipt.success(TX_HASH))
        assert store.data == {}
        assert await _settled.take(store, request, credential, take=True) is None

    @pytest.mark.asyncio
    async def test_capped_memory_store_keeps_no_record(self) -> None:
        # Its slots are left to replay protection, which refuses new keys at capacity.
        store = MemoryStore(max_entries=2)
        await _settled.save(
            store, http_request(url=URL), _settled_credential(), Receipt.success(TX_HASH)
        )
        assert store._data == {}


class TestStoreReads:
    @pytest.mark.asyncio
    async def test_record_read_after_it_expired_is_deleted(self) -> None:
        store = _ExpiringCasStore()
        request = http_request(url=URL)
        credential = _settled_credential()
        await _settled.save(store, request, credential, Receipt.success(TX_HASH))
        [key] = store.data
        record = json.loads(store.data[key])
        store.data[key] = json.dumps({**record, "expires": time.time() - 1})
        assert await _settled.take(store, request, credential, take=False) is None
        assert store.data == {}

    @pytest.mark.asyncio
    async def test_record_without_a_receipt_recovers_nothing(self) -> None:
        store = _ExpiringCasStore()
        request = http_request(url=URL)
        credential = _settled_credential()
        await _settled.save(store, request, credential, Receipt.success(TX_HASH))
        [key] = store.data
        store.data[key] = json.dumps({**json.loads(store.data[key]), "receipt": None})
        assert await _settled.take(store, request, credential, take=True) is None

    @pytest.mark.asyncio
    async def test_a_replay_another_request_used_first_recovers_nothing(self) -> None:
        store = _ExpiringCasStore()
        request = http_request(url=URL)
        credential = _settled_credential()
        await _settled.save(store, request, credential, Receipt.success(TX_HASH))
        store.swap_fails = True
        assert await _settled.take(store, request, credential, take=True) is None
        store.swap_fails = False
        receipt = await _settled.take(store, request, credential, take=True)
        assert receipt is not None and receipt.reference == TX_HASH
        assert store.data == {}


@pytest.mark.asyncio
async def test_a_recovered_receipt_keeps_the_payer() -> None:
    route = Route()
    authorization = await route.credential()
    paid = await route.pay(authorization)
    assert isinstance(paid, PaymentVerified) and paid.receipt.payer is not None
    recovered = await route.pay(authorization)
    assert isinstance(recovered, PaymentVerified)
    assert recovered.receipt.payer == paid.receipt.payer


def _vetting_route(vetted: list[str]) -> Route:
    async def vet(_: PaymentCheckInput) -> Verification[str]:
        return Valid(vetted[0])

    check = PaymentCheck(requires=(), verify=vet, payer=lambda account: account)
    return Route(identity=IdentityRoute(payment=check))


@pytest.mark.asyncio
async def test_a_retry_vetting_another_payer_recovers_nothing() -> None:
    vetted = [PAYER]
    route = _vetting_route(vetted)
    authorization = await route.credential()
    paid = receipt_header(await route.pay(authorization))
    vetted[0] = "0x" + "33" * 20
    rejected = await route.pay(authorization)
    assert not isinstance(rejected, PaymentVerified)
    assert rejected.status == 403
    # The mismatch leaves the one replay for the payer it was vetted for.
    assert len(route.settled_keys()) == 1
    vetted[0] = PAYER
    assert receipt_header(await route.pay(authorization)) == paid
    assert len(route.successes) == 1


@pytest.mark.asyncio
async def test_recovers_for_the_vetted_payer_when_the_broadcast_names_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A pull `transaction` (or Zone) broadcast returns a Receipt without a payer; the payer
    # comes from its validation, and the record keeps that final payer.
    broadcast = ChargeIntent.broadcast

    async def without_payer(self: ChargeIntent, *args: Any, **kwargs: Any) -> Receipt:
        return replace(await broadcast(self, *args, **kwargs), payer=None)

    monkeypatch.setattr(ChargeIntent, "broadcast", without_payer)
    route = _vetting_route([PAYER])
    authorization = await route.credential()
    paid = await route.pay(authorization)
    assert isinstance(paid, PaymentVerified) and paid.receipt.payer == PAYER
    recovered = await route.pay(authorization)
    assert isinstance(recovered, PaymentVerified)
    assert recovered.receipt.payer == PAYER
    assert recovered.with_receipt(Response(status=200)).headers.get(
        "payment-receipt"
    ) == receipt_header(paid)
    assert len(route.successes) == 1


@pytest.mark.asyncio
async def test_an_expired_retry_vetting_another_payer_recovers_nothing(clock: Any) -> None:
    vetted = [PAYER]
    route = _vetting_route(vetted)
    issued = await route.issue()
    authorization = route.authorization(issued)
    paid = receipt_header(await route.pay(authorization))
    clock(expires_of(issued) + 60)
    vetted[0] = "0x" + "33" * 20
    rejected = await route.pay(authorization)
    assert not isinstance(rejected, PaymentVerified)
    assert rejected.status == 403
    assert len(route.settled_keys()) == 1
    vetted[0] = PAYER
    assert receipt_header(await route.pay(authorization)) == paid


@pytest.mark.asyncio
async def test_recovers_when_the_challenge_expires_during_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    route = Route()
    authorization = await route.credential()
    paid = receipt_header(await route.pay(authorization))
    # Live at the route's expiry check, expired by the time the charge checks it again.
    real = verify_module._credential_expiry.is_expired
    calls: list[bool] = []

    def is_expired(*args: Any) -> bool:
        calls.append(True)
        return len(calls) > 1 or real(*args)

    monkeypatch.setattr(verify_module._credential_expiry, "is_expired", is_expired)
    monkeypatch.setattr(ChargeIntent, "_challenge_expired", lambda *_: True)
    assert receipt_header(await route.pay(authorization)) == paid
    assert len(route.successes) == 1
