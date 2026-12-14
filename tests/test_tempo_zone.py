"""Zone payments for the Tempo charge method (mppx tempo zone tests)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, Literal

import httpx
import pytest
from eth_abi.abi import encode

from mpp import Challenge, Credential
from mpp.errors import (
    CredentialReplayedError,
    PaymentError,
    PaymentExpiredError,
    PaymentLimitExceededError,
    PaymentOutcomeUnknownError,
    VerificationError,
    ZoneSettlementPendingError,
    ZoneWithdrawalBouncedError,
)
from mpp.methods.tempo import TempoAccount
from mpp.methods.tempo import _zone as zone_lib
from mpp.methods.tempo import client as tempo_client
from mpp.methods.tempo import server as tempo_server
from mpp.methods.tempo._attribution import encode as encode_attribution
from mpp.methods.tempo._rpc import RpcError
from mpp.methods.tempo.client import Zone, _tempo_method
from mpp.methods.tempo.intents import TRANSFER_WITH_MEMO_TOPIC, ChargeIntent
from mpp.server import Mpp
from mpp.store import MemoryStore
from tests import challenge as challenge_of
from tests import http_request

REALM = "api.example.com"
SECRET = "test-secret-key-test-secret-key-32"
MERCHANT = "0x2222222222222222222222222222222222222222"
OTHER = "0x3333333333333333333333333333333333333333"
SEQUENCER = "0x4444444444444444444444444444444444444444"
CURRENCY = "0x20c0000000000000000000000000000000000001"
OTHER_CURRENCY = "0x20c0000000000000000000000000000000000002"
MODERATO = 42_431
ZONE_ID = 3
PORTAL = zone_lib.portal_address(ZONE_ID)
SETTLEMENT_HASH = "0x" + "ab" * 32
SETTLEMENT_BLOCK = "0x10"
ORIGIN = "https://api.example.com"
TAG_A = "0x" + "a1" * 32
TAG_B = "0x" + "b2" * 32
PAYER = TempoAccount.from_key("0x" + "00" * 31 + "01")
WITHDRAWAL_TUPLE = "(address,bytes32,address,uint128,bytes32,uint64,uint64,bytes,bytes)"


def word(value: str) -> str:
    return "0x" + value.removeprefix("0x").lower().zfill(64)


def rpc_client(handler: Callable[[str, list[Any]], Any], calls: list[str] | None = None):
    """An httpx client answering JSON-RPC with `handler(method, params)`."""

    def respond(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if calls is not None:
            calls.append(body["method"])
        result = handler(body["method"], body["params"])
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    return httpx.AsyncClient(transport=httpx.MockTransport(respond))


def process_withdrawals_data(withdrawals: list[tuple[Any, ...]]) -> str:
    data = encode([f"{WITHDRAWAL_TUPLE}[]", "bytes32"], [withdrawals, b"\x00" * 32])
    return "0x" + zone_lib.PROCESS_WITHDRAWALS_SELECTOR + data.hex()


def processed_log(
    *,
    sender_tag: str,
    to: str = MERCHANT,
    token: str = CURRENCY,
    amount: int = 1_000_000,
    callback_success: bool = True,
    address: str = PORTAL,
) -> dict[str, Any]:
    return {
        "address": address,
        "topics": [zone_lib.WITHDRAWAL_PROCESSED_TOPIC, word(to), sender_tag],
        "data": "0x"
        + encode(["address", "uint128", "bool"], [token, amount, callback_success]).hex(),
        "transactionHash": SETTLEMENT_HASH,
        "blockNumber": "0x10",
        "logIndex": "0x0",
    }


@dataclass
class Fixture:
    """A withdrawal a mocked Tempo settlement transaction pays."""

    sender_tag: str
    memo: str
    to: str = MERCHANT
    token: str = CURRENCY
    amount: int = 1_000_000
    gas_limit: int = 0
    callback_success: bool = True
    event_address: str = PORTAL
    in_calldata: bool = True


def tempo_rpc(
    withdrawals: Callable[[], list[Fixture]],
    status: str = "0x1",
    settled_at: Callable[[], float] | None = None,
):
    """Tempo JSON-RPC answers for a settlement transaction paying `withdrawals`.

    Its receipt also carries the portal's TIP-20 transfer of each withdrawal, and
    its block's timestamp is `settled_at()` (default: now).
    """

    def handle(method: str, params: list[Any]) -> Any:
        if method == "eth_chainId":
            return hex(MODERATO)
        if method == "eth_getBlockByNumber":
            assert params[0] == SETTLEMENT_BLOCK
            return {"timestamp": hex(int(settled_at() if settled_at else time.time()))}
        if method == "eth_getTransactionByHash":
            items = [
                (
                    w.token,
                    bytes.fromhex(w.sender_tag[2:]),
                    w.to,
                    w.amount,
                    bytes.fromhex(w.memo[2:]),
                )
                + (w.gas_limit, 1, b"", b"")
                for w in withdrawals()
                if w.in_calldata
            ]
            return {
                "hash": SETTLEMENT_HASH,
                "from": SEQUENCER,
                "type": "0x76",
                "calls": [{"to": PORTAL, "value": "0x0", "input": process_withdrawals_data(items)}],
            }
        if method == "eth_getTransactionReceipt":
            return {
                "transactionHash": SETTLEMENT_HASH,
                "from": SEQUENCER,
                "to": PORTAL,
                "status": status,
                "blockNumber": SETTLEMENT_BLOCK,
                "logs": [
                    processed_log(
                        sender_tag=w.sender_tag,
                        to=w.to,
                        token=w.token,
                        amount=w.amount,
                        callback_success=w.callback_success,
                        address=w.event_address,
                    )
                    for w in withdrawals()
                ]
                + [portal_transfer_log(w) for w in withdrawals()],
            }
        raise AssertionError(f"unexpected {method}")

    return handle


def portal_transfer_log(w: Fixture) -> dict[str, Any]:
    """The portal's TIP-20 `TransferWithMemo` that pays a withdrawal out on Tempo."""
    return {
        "address": w.token,
        "topics": [
            TRANSFER_WITH_MEMO_TOPIC,
            "0x" + "00" * 12 + w.event_address[2:].lower(),
            "0x" + "00" * 12 + w.to[2:].lower(),
            w.memo,
        ],
        "data": "0x" + f"{w.amount:064x}",
    }


def setup(
    withdrawals: Callable[[], list[Fixture]] = list,
    *,
    status: str = "0x1",
    zones: list[int] | None = None,
    rpc_methods: list[str] | None = None,
    settled_at: Callable[[], float] | None = None,
    **options: Any,
) -> Mpp:
    return Mpp(
        methods=tempo_server.charge(
            recipient=MERCHANT,
            currencies=[CURRENCY],
            chain_id=MODERATO,
            http_client=rpc_client(tempo_rpc(withdrawals, status, settled_at), rpc_methods),
            store=MemoryStore(),
            zones=zones or [ZONE_ID],
            **options,
        ),
        realm=REALM,
        secret_key=SECRET,
    )


def setup_any_zone(withdrawals: Callable[[], list[Fixture]] = list) -> Mpp:
    return Mpp(
        methods=tempo_server.charge(
            recipient=MERCHANT,
            currencies=[CURRENCY],
            chain_id=MODERATO,
            http_client=rpc_client(tempo_rpc(withdrawals)),
            store=MemoryStore(),
            zones=True,
        ),
        realm=REALM,
        secret_key=SECRET,
    )


async def issue(server: Mpp, **request: Any) -> tuple[Challenge, str]:
    issued = challenge_of(await server.charge(**{"amount": "1", **request})(http_request()))
    return issued, encode_attribution(challenge_id=issued.id, server_id=issued.realm)


def zone_credential(
    issued: Challenge, sender_tag: str, *, zone_id: Any = ZONE_ID, hash: str = SETTLEMENT_HASH
) -> Credential:
    payload = {"hash": hash, "senderTag": sender_tag, "type": "zone", "zoneId": zone_id}
    return Credential(challenge=issued.to_echo(), payload=payload)


class TestZoneHelpers:
    def test_id_from_chain_id(self) -> None:
        assert zone_lib.id_from_chain_id(421_700_003) == 3
        assert zone_lib.id_from_chain_id(1_424_310_003) == 3
        assert zone_lib.id_from_chain_id(1337 * 2**32 + 1) == 1
        with pytest.raises(ValueError, match="Cannot derive a Zone ID"):
            zone_lib.id_from_chain_id(42_431)

    def test_parent_chain_id_from_chain_id(self) -> None:
        assert zone_lib.parent_chain_id_from_chain_id(421_700_003) == 4_217
        assert zone_lib.parent_chain_id_from_chain_id(1_424_310_003) == 42_431
        assert zone_lib.parent_chain_id_from_chain_id(1337 * 2**32 + 1) == 1337
        assert zone_lib.parent_chain_id_from_chain_id(42_431) is None

    def test_portal_address(self) -> None:
        # Vectors from viem/tempo Addresses.zonePortal.
        assert zone_lib.portal_address(3) == "0x5ad0000000000000000000000000000000000003"
        assert zone_lib.portal_address(2**32 - 1) == "0x5ad00000000000000000000000000000ffffffff"
        assert zone_lib.portal_address(6) == "0x7069DeC4E64Fd07334A0933eDe836C17259c9B23"

    def test_portal_address_maps_only_the_literal_zone_id(self) -> None:
        # A Zone chain ID names no Zone here: its portal is not that Zone's.
        portal = zone_lib.portal_address(3)
        for chain_id in (421_700_003, 1_424_310_003, 4_217_000_003):
            assert zone_lib.portal_address(chain_id) != portal
            assert zone_lib.portal_address(chain_id) == "0x5ad000000000000000000000" + (
                f"{chain_id:016x}"
            )
        assert zone_lib.portal_address(zone_lib.id_from_chain_id(421_700_003)) == portal

    def test_sender_tag(self) -> None:
        # keccak256(encodePacked(['address', 'bytes32', 'uint64'], ...)) computed with viem.
        assert (
            zone_lib.sender_tag("0x1111111111111111111111111111111111111111", "0x" + "ab" * 32, 5)
            == "0x788fcff52bc1aca0be1c1ea444c37d65c3ace8da9b825356ab590beccac6a973"
        )

    @pytest.mark.parametrize(
        "zone_id", [0, -1, 1.5, 2**32, 421_700_000, 421_700_003, 1_424_310_003, True, "3"]
    )
    def test_is_id_rejects(self, zone_id: Any) -> None:
        assert not zone_lib.is_id(zone_id)
        assert not zone_lib.is_accepted(True, zone_id)

    def test_is_id_accepts_ids_below_the_zone_chain_ids(self) -> None:
        assert zone_lib.is_id(1)
        assert zone_lib.is_id(421_699_999)

    def test_is_accepted(self) -> None:
        assert zone_lib.is_accepted([3, 7], 7)
        assert not zone_lib.is_accepted([3, 7], 4)
        assert zone_lib.is_accepted(True, 4)
        assert not zone_lib.is_accepted(None, 3)


class TestServerZoneCredentials:
    @pytest.mark.asyncio
    async def test_advertises_accepted_zones(self) -> None:
        issued, _ = await issue(setup(zones=[3, 7]))
        assert issued.request["methodDetails"]["zones"] == [3, 7]

    @pytest.mark.asyncio
    async def test_accepts_a_settled_withdrawal_bound_to_the_challenge(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo)]
        receipt = await server.broadcast_credential(zone_credential(issued, TAG_A))
        assert receipt.status == "success"
        assert receipt.reference == SETTLEMENT_HASH
        assert receipt.method == "tempo"

    @pytest.mark.asyncio
    async def test_validates_without_claiming(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo)]
        validation = await server.validate_credential(zone_credential(issued, TAG_A))
        assert validation.details == {
            "mode": "push",
            "payer_verified": False,
            "transaction_hash": None,
        }
        await server.broadcast_credential(zone_credential(issued, TAG_A))
        with pytest.raises(CredentialReplayedError, match="Zone withdrawal has already been used"):
            await server.validate_credential(zone_credential(issued, TAG_A))

    @pytest.mark.asyncio
    async def test_rejects_a_credential_without_a_settlement_hash(self) -> None:
        rpc_methods: list[str] = []
        server = setup(rpc_methods=rpc_methods)
        issued, _ = await issue(server)
        hashless = Credential(
            challenge=issued.to_echo(),
            payload={"senderTag": TAG_A, "type": "zone", "zoneId": ZONE_ID},
        )
        with pytest.raises(PaymentError):
            await server.broadcast_credential(hashless)
        assert "eth_getTransactionReceipt" not in rpc_methods

    @pytest.mark.asyncio
    async def test_rejects_a_replayed_withdrawal(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo)]
        await server.broadcast_credential(zone_credential(issued, TAG_A))
        with pytest.raises(CredentialReplayedError, match="Zone withdrawal has already been used"):
            await server.broadcast_credential(zone_credential(issued, TAG_A))

    @pytest.mark.asyncio
    async def test_releases_the_claim_when_verification_fails(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo, amount=1)]
        with pytest.raises(VerificationError, match="Zone withdrawal not found"):
            await server.broadcast_credential(zone_credential(issued, TAG_A))
        fixture[:] = [Fixture(TAG_A, memo)]
        await server.broadcast_credential(zone_credential(issued, TAG_A))

    @pytest.mark.asyncio
    async def test_accepts_two_payments_settled_in_one_tempo_transaction(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        a, memo_a = await issue(server)
        b, memo_b = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo_a), Fixture(TAG_B, memo_b)]
        await server.broadcast_credential(zone_credential(a, TAG_A))
        await server.broadcast_credential(zone_credential(b, TAG_B))

    @pytest.mark.asyncio
    async def test_rejects_a_zone_settlement_presented_as_a_hash_credential(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo)]
        hash_credential = Credential(
            challenge=issued.to_echo(), payload={"type": "hash", "hash": SETTLEMENT_HASH}
        )
        with pytest.raises(VerificationError, match="Transfer log matching request parameters"):
            await server.broadcast_credential(hash_credential)
        # The withdrawal is still claimable once, as a zone credential.
        await server.broadcast_credential(zone_credential(issued, TAG_A))

    @pytest.mark.asyncio
    async def test_rejects_a_withdrawal_bound_to_another_challenge(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        _, memo_a = await issue(server)
        b, _ = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo_a)]
        with pytest.raises(VerificationError, match="memo is not bound to this challenge"):
            await server.broadcast_credential(zone_credential(b, TAG_A))

    @pytest.mark.asyncio
    async def test_rejects_a_withdrawal_without_an_mpp_memo(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        issued, _ = await issue(server)
        fixture[:] = [Fixture(TAG_A, "0x" + "00" * 32)]
        with pytest.raises(VerificationError, match="memo is not bound to this challenge"):
            await server.broadcast_credential(zone_credential(issued, TAG_A))

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("overrides", "error"),
        [
            ({"to": OTHER}, "Zone withdrawal not found"),
            ({"amount": 999_999}, "Zone withdrawal not found"),
            ({"token": OTHER_CURRENCY}, "Zone withdrawal not found"),
            ({"callback_success": False}, "Zone withdrawal bounced"),
            ({"event_address": zone_lib.portal_address(4)}, "not settled"),
            ({"in_calldata": False}, "Zone withdrawal not found"),
            ({"gas_limit": 100_000}, "Zone withdrawal not found"),
        ],
        ids=[
            "recipient",
            "amount",
            "currency",
            "bounced",
            "other-portal",
            "missing-calldata",
            "callback",
        ],
    )
    async def test_rejects_a_mismatched_withdrawal(
        self, overrides: dict[str, Any], error: str
    ) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo, **overrides)]
        with pytest.raises(VerificationError, match=error):
            await server.broadcast_credential(zone_credential(issued, TAG_A))

    @pytest.mark.asyncio
    async def test_rejects_a_reverted_settlement_transaction(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture, status="0x0")
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo)]
        with pytest.raises(PaymentError, match="settlement transaction reverted"):
            await server.broadcast_credential(zone_credential(issued, TAG_A))

    @pytest.mark.asyncio
    async def test_rejects_a_zone_the_challenge_does_not_accept(self) -> None:
        rpc_methods: list[str] = []
        server = setup(rpc_methods=rpc_methods)
        issued, _ = await issue(server)
        with pytest.raises(VerificationError, match="Zone is not accepted for this challenge"):
            await server.broadcast_credential(zone_credential(issued, TAG_A, zone_id=4))
        assert "eth_getTransactionReceipt" not in rpc_methods

    @pytest.mark.asyncio
    async def test_accepts_a_withdrawal_from_any_zone_when_zones_is_true(self) -> None:
        fixture: list[Fixture] = []
        server = setup_any_zone(lambda: fixture)
        issued, memo = await issue(server)
        assert issued.request["methodDetails"]["zones"] is True
        fixture[:] = [Fixture(TAG_A, memo)]
        receipt = await server.broadcast_credential(zone_credential(issued, TAG_A))
        assert receipt.status == "success"

    @pytest.mark.asyncio
    async def test_checks_the_portal_of_the_zone_the_credential_names(self) -> None:
        fixture: list[Fixture] = []
        server = setup_any_zone(lambda: fixture)
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo)]
        # The settlement came from Zone 3's portal, not Zone 4's.
        with pytest.raises(VerificationError, match="Zone withdrawal not settled"):
            await server.broadcast_credential(zone_credential(issued, TAG_A, zone_id=4))

    @pytest.mark.asyncio
    @pytest.mark.parametrize("zone_id", [0, -1, 1.5, 2**32, 421_700_003])
    async def test_rejects_invalid_zone_ids(self, zone_id: Any) -> None:
        rpc_methods: list[str] = []
        server = setup(zones=[ZONE_ID], rpc_methods=rpc_methods)
        issued, _ = await issue(server)
        with pytest.raises(PaymentError):
            await server.broadcast_credential(zone_credential(issued, TAG_A, zone_id=zone_id))
        assert "eth_getTransactionReceipt" not in rpc_methods

    @pytest.mark.asyncio
    @pytest.mark.parametrize("zone_id", [0, 2**32, 421_700_003])
    async def test_intent_verify_rejects_invalid_zone_ids_as_verification_errors(
        self, zone_id: Any
    ) -> None:
        server = setup_any_zone()
        issued, _ = await issue(server)
        credential = zone_credential(issued, TAG_A, zone_id=zone_id)
        with pytest.raises(VerificationError, match="Invalid zone credential payload"):
            await ChargeIntent(rpc_url="https://rpc.test").verify(credential, issued.request)

    @pytest.mark.asyncio
    async def test_rejects_zone_credentials_for_pull_only_challenges(self) -> None:
        rpc_methods: list[str] = []
        server = setup(rpc_methods=rpc_methods)
        issued, _ = await issue(server, supported_modes=["pull"])
        with pytest.raises(VerificationError, match="Zone credentials are not supported"):
            await server.broadcast_credential(zone_credential(issued, TAG_A))
        assert "eth_getTransactionReceipt" not in rpc_methods

    @pytest.mark.asyncio
    async def test_rejects_zone_credentials_for_split_payments(self) -> None:
        server = setup()
        issued, _ = await issue(server, splits=[{"amount": "100000", "recipient": OTHER}])
        with pytest.raises(VerificationError, match="do not support split payments"):
            await server.broadcast_credential(zone_credential(issued, TAG_A))

    @pytest.mark.parametrize("zones", [[], [0], [421_700_003], ["3"], "3", False])
    def test_rejects_invalid_zones_option(self, zones: Any) -> None:
        with pytest.raises(ValueError):
            tempo_server.charge(recipient=MERCHANT, currencies=[CURRENCY], zones=zones)


def failing_l1() -> httpx.AsyncClient:
    def handle(method: str, params: list[Any]) -> Any:
        if method == "eth_chainId":
            return hex(MODERATO)
        # Where a settlement search starts is read before a withdrawal is sent.
        if method == "eth_blockNumber":
            return "0x20"
        raise RuntimeError(f"l1: {method}")

    return rpc_client(handle)


def used_zone(chain_id: int = 1_424_310_003, calls: list[str] | None = None, **options: Any):
    """A Zone whose every RPC call fails loudly, to show whether the client used it."""

    async def respond(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(json.loads(request.content)["method"])
        await asyncio.sleep(0.01)
        raise RuntimeError("zone used")

    client = httpx.AsyncClient(transport=httpx.MockTransport(respond))
    return Zone(rpc_url="https://zone.test", chain_id=chain_id, http_client=client, **options)


def payer_method(zone: Zone, l1: httpx.AsyncClient | None = None, **options: Any):
    return _tempo_method(
        account=PAYER,
        chain_id=MODERATO,
        currency=CURRENCY,
        zone=zone,
        http_client=l1 or failing_l1(),
        **options,
    )


async def zone_challenge(zones: list[int] | Literal[True], **request: Any) -> Challenge:
    server = setup_any_zone() if zones is True else setup(zones=zones)
    issued, _ = await issue(server, **request)
    return issued


async def pay_over_http(
    method: Any, challenge: Challenge, origin: str = "https://api.example.com"
) -> Credential:
    """Pay through the client method, as the HTTP transport does for a request to origin."""
    from mpp.runtime import CredentialParams

    client_method = tempo_client._client_method(method)
    request = httpx.Request("GET", origin + "/resource")
    serialized = await client_method.create_credential(
        CredentialParams(challenge=challenge, request=request)
    )
    return Credential.from_authorization(serialized)


async def error_of(awaitable: Any) -> BaseException:
    try:
        await awaitable
    except BaseException as error:
        return error
    raise AssertionError("expected an error")


class TestClientZoneSelection:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("mode", [None, "push"])
    async def test_pays_a_sponsored_charge_from_a_zone(self, mode: str | None) -> None:
        # A Zone withdrawal is a zone credential, which a verifier accepts when sponsored.
        issued = await zone_challenge([3])
        request = dict(issued.request)
        request["methodDetails"] = {
            **request["methodDetails"],
            "feePayer": True,
            "supportedModes": ["push"],
        }
        sponsored = replace(issued, request=request)
        method = payer_method(used_zone(), mode=mode)
        assert method.can_handle_challenge(sponsored)
        with pytest.raises(RuntimeError, match="zone used"):
            await method.create_credential(sponsored)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "zone_chain_id",
        [1_424_310_004, 421_700_003],
        ids=["zone-not-accepted", "zone-on-another-parent-chain"],
    )
    async def test_skips_a_sponsored_charge_its_zone_cannot_pay(self, zone_chain_id: int) -> None:
        # Selection applies the allowlist and parent-chain checks that the Zone payment
        # does, so a payable sibling offer is chosen instead of failing at signing.
        issued = await zone_challenge([3])
        request = dict(issued.request)
        request["methodDetails"] = {
            **request["methodDetails"],
            "feePayer": True,
            "supportedModes": ["push"],
        }
        sponsored = replace(issued, request=request)
        method = payer_method(used_zone(zone_chain_id))
        assert not method.can_handle_challenge(sponsored)

    @pytest.mark.asyncio
    async def test_keeps_a_sponsored_charge_while_the_zone_chain_is_unknown(self) -> None:
        # Without its chain ID the Zone's ID and parent chain are unknown until signing.
        issued = await zone_challenge([3])
        request = dict(issued.request)
        request["methodDetails"] = {
            **request["methodDetails"],
            "feePayer": True,
            "supportedModes": ["push"],
        }
        sponsored = replace(issued, request=request)
        zone = Zone(rpc_url="https://zone.test", http_client=httpx.AsyncClient())
        assert payer_method(zone).can_handle_challenge(sponsored)

    @pytest.mark.asyncio
    async def test_pays_from_a_zone_on_the_challenge_chain(self) -> None:
        method = payer_method(used_zone())
        with pytest.raises(RuntimeError, match="zone used"):
            await method.create_credential(await zone_challenge([3]))

    @pytest.mark.asyncio
    async def test_pays_from_a_zone_when_the_challenge_accepts_any_zone(self) -> None:
        method = payer_method(used_zone())
        with pytest.raises(RuntimeError, match="zone used"):
            await method.create_credential(await zone_challenge(True))

    @pytest.mark.asyncio
    async def test_pays_on_tempo_when_the_challenge_does_not_accept_the_zone(self) -> None:
        method = payer_method(used_zone(1_424_310_004))
        error = await error_of(method.create_credential(await zone_challenge([3])))
        assert "zone used" not in str(error)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "zones",
        [[3, "x"], [3, 0], [3, 421_700_003], [3, True], [3, 3.0], [], False, "3"],
        ids=repr,
    )
    async def test_refuses_malformed_zones_before_withdrawing(self, zones: Any) -> None:
        # Servers reject the whole request, so a valid member doesn't make it payable.
        calls: list[str] = []
        method = payer_method(used_zone(calls=calls))
        issued = await zone_challenge([3])
        details = {**issued.request["methodDetails"], "zones": zones}
        malformed = replace(issued, request={**issued.request, "methodDetails": details})
        with pytest.raises(ValueError, match="Invalid methodDetails.zones"):
            await method.create_credential(malformed)
        assert calls == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("modes", [["push", "bogus"], [], "push", ["push", 1], None], ids=repr)
    async def test_refuses_malformed_supported_modes_before_withdrawing(self, modes: Any) -> None:
        # ChargeIntent permits only push and pull, so an unknown mode fails the whole
        # request there, even beside push: nothing is withdrawn for it.
        calls: list[str] = []
        method = payer_method(used_zone(calls=calls))
        issued = await zone_challenge([3])
        details = {**issued.request["methodDetails"], "supportedModes": modes}
        if modes is None:
            details["supportedModes"] = {"push": True}
        malformed = replace(issued, request={**issued.request, "methodDetails": details})
        with pytest.raises(ValueError, match="methodDetails.supportedModes is malformed"):
            await method.create_credential(malformed)
        assert calls == []

    @pytest.mark.asyncio
    async def test_refuses_a_malformed_charge_request_before_withdrawing(self) -> None:
        calls: list[str] = []
        method = payer_method(used_zone(calls=calls))
        issued = await zone_challenge([3])
        malformed = replace(issued, request={**issued.request, "externalId": 5})
        with pytest.raises(ValueError, match="externalId is malformed"):
            await method.create_credential(malformed)
        assert calls == []

    def test_parses_zones_as_servers_do(self) -> None:
        assert zone_lib.parse_accepted(True) is True
        assert zone_lib.parse_accepted([3, 7]) == [3, 7]
        with pytest.raises(ValueError, match="Invalid methodDetails.zones"):
            zone_lib.parse_accepted([3, -1])

    @pytest.mark.asyncio
    async def test_refuses_a_challenge_without_an_expiry_before_withdrawing(self) -> None:
        # Servers reject charge credentials without an expiry, so nothing is withdrawn.
        calls: list[str] = []
        method = payer_method(used_zone(calls=calls))
        issued = replace(await zone_challenge([3]), expires=None)
        with pytest.raises(ValueError, match="no expiry"):
            await method.create_credential(issued)
        assert calls == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("expires_in", [30, 65])
    async def test_pays_on_tempo_when_the_withdrawal_could_not_settle_before_expiry(
        self, expires_in: int
    ) -> None:
        # 65 s is more than the settlement timeout, but leaves no time to send the withdrawal.
        method = payer_method(used_zone(settlement_timeout=60))
        issued = await zone_challenge([3], expires_in=timedelta(seconds=expires_in))
        error = await error_of(method.create_credential(issued))
        assert "zone used" not in str(error)

    @pytest.mark.parametrize("timeout", [float("nan"), float("inf"), -1])
    def test_rejects_an_invalid_settlement_timeout(self, timeout: float) -> None:
        with pytest.raises(ValueError, match="settlement_timeout"):
            used_zone(settlement_timeout=timeout)

    def test_rejects_a_zone_id_that_does_not_match_the_zone_chain(self) -> None:
        with pytest.raises(ValueError, match="does not match Zone 3"):
            used_zone(zone_id=4)

    def test_rejects_a_parent_chain_id_that_contradicts_the_zone_chain(self) -> None:
        with pytest.raises(ValueError, match="does not match parent chain 42431"):
            used_zone(parent_chain_id=4_217)
        assert used_zone(parent_chain_id=MODERATO).parent_chain_id == MODERATO

    @pytest.mark.asyncio
    async def test_refuses_a_contradicting_parent_chain_id_read_from_the_zone(self) -> None:
        calls: list[str] = []
        zone = Zone(
            rpc_url="https://zone.test",
            parent_chain_id=MODERATO,
            http_client=rpc_client(lambda method, params: hex(421_700_003), calls),
        )
        method = payer_method(zone)
        # A mainnet Zone chain named as a Moderato Zone: refused, not withdrawn or paid on Tempo.
        with pytest.raises(ValueError, match="does not match parent chain 4217"):
            await method.create_credential(await zone_challenge([3]))
        assert calls == ["eth_chainId"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("zone_chain_id", "request_options", "method_options"),
        [
            (421_700_003, {}, {}),
            (1_424_310_003, {"supported_modes": ["pull"]}, {}),
            (1_424_310_003, {}, {"mode": "pull"}),
            (1_424_310_003, {"splits": [{"amount": "100000", "recipient": MERCHANT}]}, {}),
        ],
        ids=["other-parent-chain", "pull-only-challenge", "pull-client", "splits"],
    )
    async def test_pays_on_tempo(
        self, zone_chain_id: int, request_options: dict[str, Any], method_options: dict[str, Any]
    ) -> None:
        method = payer_method(used_zone(zone_chain_id), **method_options)
        error = await error_of(
            method.create_credential(await zone_challenge([3], **request_options))
        )
        assert "zone used" not in str(error)

    @pytest.mark.asyncio
    async def test_shares_one_withdrawal_between_concurrent_calls(self) -> None:
        calls: list[str] = []
        method = payer_method(used_zone(calls=calls))
        issued = await zone_challenge([3])
        results = await asyncio.gather(
            method.create_credential(issued),
            method.create_credential(issued),
            return_exceptions=True,
        )
        assert all(isinstance(result, RuntimeError) for result in results)
        assert len(calls) == 1

    @pytest.mark.asyncio
    async def test_reads_the_zone_chain_id_when_not_configured(self) -> None:
        calls: list[str] = []
        zone = Zone(
            rpc_url="https://zone.test",
            http_client=rpc_client(lambda method, params: hex(421_700_003), calls),
        )
        method = payer_method(zone)
        # A mainnet Zone does not settle on Moderato, so the client pays on Tempo.
        error = await error_of(method.create_credential(await zone_challenge([3])))
        assert calls == ["eth_chainId"]
        assert "l1:" in str(error)

    @pytest.mark.asyncio
    async def test_refuses_a_tempo_rpc_on_another_chain_before_withdrawing(self) -> None:
        zone_calls: list[str] = []
        l1_calls: list[str] = []
        l1 = rpc_client(
            lambda method, params: hex(4_217) if method == "eth_chainId" else None, l1_calls
        )
        method = payer_method(scripted_zone(zone_calls), l1, rpc_url="https://tempo.test")
        # chain_id pins Moderato, but the rpc_url serves mainnet: the Zone path
        # rejects the mismatch as the Tempo path does, before any withdrawal.
        with pytest.raises(tempo_client.TransactionError, match="Chain ID mismatch"):
            await method.create_credential(await zone_challenge([3]))
        assert l1_calls == ["eth_chainId"]
        assert "eth_sendRawTransactionSync" not in zone_calls
        assert "eth_sendRawTransaction" not in zone_calls


REVERTED_RECEIPT = {"status": "0x0", "transactionHash": "0x" + "22" * 32, "logs": []}


def failing_zone(calls: list[str], failing: str) -> Zone:
    """A Zone that prepares and signs withdrawals, then fails to send them or earlier."""
    sent = False

    def handle(method: str, params: list[Any]) -> Any:
        nonlocal sent
        if method == "eth_call":
            return "0x" + "00" * 32
        if failing == "prepare" or sent:
            raise RuntimeError("connection lost")
        if method == "eth_sendRawTransactionSync" and failing == "revert":
            return REVERTED_RECEIPT
        if method == "eth_sendRawTransactionSync":
            sent = True
            raise RuntimeError("connection lost")
        return "0x1"

    return Zone(
        rpc_url="https://zone.test", chain_id=1_424_310_003, http_client=rpc_client(handle, calls)
    )


class TestClientZoneWithdrawalFailures:
    @pytest.mark.asyncio
    async def test_does_not_withdraw_again_after_an_unknown_outcome(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(tempo_client, "_ZONE_RECEIPT_RECOVERY_TIMEOUT", 0.0)
        calls: list[str] = []
        method = payer_method(failing_zone(calls, "send"))
        issued = await zone_challenge([3])
        error = await error_of(method.create_credential(issued))
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert "Zone withdrawal outcome is unknown: transaction 0x" in str(error.cause)
        assert error.transaction_hash is not None
        assert "eth_sendRawTransactionSync" in calls
        assert "eth_getTransactionReceipt" in calls
        sent = len(calls)
        with pytest.raises(PaymentOutcomeUnknownError):
            await method.create_credential(issued)
        assert len(calls) == sent

    @pytest.mark.asyncio
    async def test_retries_a_withdrawal_that_reverted(self) -> None:
        calls: list[str] = []
        method = payer_method(failing_zone(calls, "revert"))
        issued = await zone_challenge([3])
        for _ in range(2):
            with pytest.raises(tempo_client.TransactionError, match="reverted"):
                await method.create_credential(issued)
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    async def test_retries_a_withdrawal_that_failed_before_it_was_sent(self) -> None:
        calls: list[str] = []
        method = payer_method(failing_zone(calls, "prepare"))
        issued = await zone_challenge([3])
        error = await error_of(method.create_credential(issued))
        assert "outcome is unknown" not in str(error)
        sent = len(calls)
        await error_of(method.create_credential(issued))
        assert len(calls) > sent
        assert "eth_sendRawTransactionSync" not in calls


def requested_log(sender: str, fallback_nonce: int, memo: str) -> dict[str, Any]:
    data = encode(
        list(zone_lib.REQUESTED_DATA_TYPES),
        [CURRENCY, MERCHANT, 1_000_000, 0, bytes.fromhex(memo[2:]), 0, fallback_nonce, b"", b""],
    )
    return {
        "address": zone_lib.ZONE_OUTBOX,
        "topics": [zone_lib.WITHDRAWAL_REQUESTED_TOPIC, word("0x01"), word(sender)],
        "data": "0x" + data.hex(),
    }


class TestClientZonePayment:
    """A Zone payment end to end against mocked Zone and Tempo RPCs."""

    @pytest.mark.asyncio
    async def test_pays_resumes_and_is_accepted(self) -> None:
        zone_tx = "0x" + "cd" * 32
        sent: list[str] = []
        withdrawal: dict[str, Any] = {}

        def zone_rpc(method: str, params: list[Any]) -> Any:
            if method == "eth_call":
                assert params[0]["to"] == zone_lib.ZONE_OUTBOX
                return "0x" + "00" * 31 + "0a"
            if method in ("eth_estimateGas", "eth_gasPrice"):
                return "0x1"
            if method == "eth_sendRawTransactionSync":
                from eth_abi.abi import decode
                from pytempo import TempoTransaction  # pyright: ignore[reportMissingTypeStubs]

                sent.append(params[0])
                tx = TempoTransaction.decode(bytes.fromhex(params[0][2:]))
                approve, request = tx.calls
                assert bytes(request.to).hex() == zone_lib.ZONE_OUTBOX[2:]
                assert int(approve.data.hex()[-64:], 16) == 1_000_000 + 10
                fields = decode(
                    [
                        "address",
                        "address",
                        "uint128",
                        "bytes32",
                        "uint64",
                        "address",
                        "bytes",
                        "bytes",
                    ],
                    request.data[4:],
                )
                withdrawal["memo"] = "0x" + fields[3].hex()
                assert fields[1].lower() == MERCHANT and fields[2] == 1_000_000 and fields[4] == 0
                return {
                    "status": "0x1",
                    "transactionHash": zone_tx,
                    "logs": [requested_log(PAYER.address, 9, withdrawal["memo"])],
                }
            raise AssertionError(method)

        expected_tag = zone_lib.sender_tag(PAYER.address, zone_tx, 9)
        settled = False

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_chainId":
                return hex(MODERATO)
            if method == "eth_blockNumber":
                return "0x20"
            if method == "eth_getLogs":
                (query,) = params
                assert query["address"] == PORTAL
                assert query["topics"] == [
                    zone_lib.WITHDRAWAL_PROCESSED_TOPIC,
                    word(MERCHANT),
                    expected_tag,
                ]
                return [processed_log(sender_tag=expected_tag)] if settled else []
            raise AssertionError(method)

        zone = Zone(
            rpc_url="https://zone.test",
            chain_id=1_424_310_003,
            # 0 still checks Tempo once per attempt.
            settlement_timeout=0,
            http_client=rpc_client(zone_rpc),
        )
        l1_calls: list[str] = []
        method = payer_method(zone, rpc_client(tempo_l1, l1_calls))
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        issued, _ = await issue(server)

        pending = await error_of(method.create_credential(issued))
        assert isinstance(pending, ZoneSettlementPendingError)
        assert (pending.challenge_id, pending.sender_tag, pending.zone_id) == (
            issued.id,
            expected_tag,
            ZONE_ID,
        )
        assert pending.sender_tags == (expected_tag,)
        assert isinstance(pending.__cause__, TimeoutError)
        assert pending.challenge is issued

        assert l1_calls.count("eth_getLogs") == 1

        # The retry finds the same withdrawal settled instead of paying again.
        settled = True
        credential = await method.create_credential(pending.challenge)
        assert len(sent) == 1
        assert credential.payload == {
            "hash": SETTLEMENT_HASH,
            "senderTag": expected_tag,
            "type": "zone",
            "zoneId": ZONE_ID,
        }
        assert method.transaction_hash(credential) == SETTLEMENT_HASH

        fixture[:] = [Fixture(expected_tag, withdrawal["memo"])]
        receipt = await server.broadcast_credential(credential)
        assert receipt.reference == SETTLEMENT_HASH

    def test_charge_accepts_a_zone(self) -> None:
        method = tempo_client.charge(account=PAYER, zone=used_zone())
        assert method is not None


def zone_rpc_client(handle: Callable[[str, list[Any]], Any]) -> httpx.AsyncClient:
    """An httpx client whose async `handle` returns a JSON-RPC response body or raises."""

    async def respond(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        reply = await handle(body["method"], body["params"])
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], **reply})

    return httpx.AsyncClient(transport=httpx.MockTransport(respond))


def preparing_zone(calls: list[str], send: Callable[[], Any]) -> Zone:
    """A Zone that prepares a withdrawal, then answers its send with `send()`."""

    async def handle(method: str, params: list[Any]) -> dict[str, Any]:
        calls.append(method)
        if method == "eth_call":
            return {"result": "0x" + "00" * 32}
        if method == "eth_sendRawTransactionSync":
            return await send()
        return {"result": "0x1"}

    return Zone(
        rpc_url="https://zone.test", chain_id=1_424_310_003, http_client=zone_rpc_client(handle)
    )


class TestClientZoneCancellation:
    @pytest.mark.asyncio
    async def test_does_not_withdraw_when_every_caller_cancelled_first(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        preparing = asyncio.Event()
        release = asyncio.Event()
        get_zone_chain_id = tempo_client.TempoMethod._get_zone_chain_id

        async def slow_chain_id(self: Any, zone: Zone) -> int:
            if not release.is_set():
                preparing.set()
                await release.wait()
            return await get_zone_chain_id(self, zone)

        monkeypatch.setattr(tempo_client.TempoMethod, "_get_zone_chain_id", slow_chain_id)

        async def send() -> dict[str, Any]:
            return {"error": {"code": -32000, "message": "insufficient funds"}}

        method = payer_method(preparing_zone(calls, send))
        issued = await zone_challenge([3])
        caller = asyncio.ensure_future(method.create_credential(issued))
        await preparing.wait()
        caller.cancel()
        with pytest.raises(asyncio.CancelledError):
            await caller
        release.set()
        for _ in range(20):
            await asyncio.sleep(0)
        assert "eth_sendRawTransactionSync" not in calls
        # The cancelled withdrawal sent nothing, so a later call may pay.
        with pytest.raises(tempo_client.TransactionError, match="submission failed"):
            await method.create_credential(issued)
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_reports_an_unknown_outcome_when_cancelled_after_submission(self) -> None:
        from eth_hash.auto import keccak

        calls: list[str] = []
        sending = asyncio.Event()
        sent: list[str] = []

        async def send() -> dict[str, Any]:
            sending.set()
            await asyncio.Event().wait()
            raise AssertionError("unreachable")

        zone = preparing_zone(calls, send)
        method = payer_method(zone)
        original = method._request_zone_withdrawal  # pyright: ignore[reportPrivateUsage]

        async def recording(challenge: Challenge, state: Any) -> Any:
            report = state.on_submission
            state.on_submission = lambda raw: (sent.append(raw), report(raw))
            return await original(challenge, state)

        method._request_zone_withdrawal = recording  # pyright: ignore[reportPrivateUsage]
        issued = await zone_challenge([3])
        caller = asyncio.ensure_future(method.create_credential(issued))
        await sending.wait()
        caller.cancel()
        error = await error_of(caller)
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert error.transaction_hash == "0x" + keccak(bytes.fromhex(sent[0][2:])).hex()


class TestClientZoneWithdrawalFee:
    """The amount plus the Zone's withdrawal fee counts against the client's caps (mppx)."""

    @staticmethod
    def zone_with_fee(calls: list[str], fee: int = 5) -> Zone:
        # The outbox charges @@fee@@ base units on top of the 1_000_000 the challenge asks.
        return replace(
            scripted_zone(
                calls, eth_call="0x" + f"{fee:064x}", eth_sendRawTransactionSync=sent_receipt()
            ),
            settlement_timeout=0,
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("options", "cap"),
        [
            ({"max_atomic_amount": 1_000_004}, "max_atomic_amount"),
            ({"max_amount": "1.000004", "max_amount_decimals": 6}, "max_amount"),
        ],
    )
    async def test_refuses_a_fee_that_takes_the_withdrawal_over_the_amount_cap(
        self, options: dict[str, Any], cap: str
    ) -> None:
        calls: list[str] = []
        method = payer_method(self.zone_with_fee(calls), stalling_l1(lambda: False), **options)
        issued = await zone_challenge([3])
        with pytest.raises(
            ValueError, match=f"Tempo charge amount plus Zone withdrawal fee exceeds {cap}\\."
        ):
            await method.create_credential(issued)
        assert "eth_estimateGas" not in calls
        assert "eth_sendRawTransactionSync" not in calls
        # Nothing was sent, so the same Challenge can be retried.
        assert method._zone_withdrawals == {}  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "options",
        [{"max_atomic_amount": 1_000_005}, {"max_amount": "1.000005", "max_amount_decimals": 6}],
    )
    async def test_sends_a_withdrawal_whose_amount_and_fee_equal_the_cap(
        self, options: dict[str, Any]
    ) -> None:
        calls: list[str] = []
        method = payer_method(self.zone_with_fee(calls), stalling_l1(lambda: False), **options)
        issued = await zone_challenge([3])
        assert isinstance(
            await error_of(method.create_credential(issued)), ZoneSettlementPendingError
        )
        assert calls.count("eth_sendRawTransactionSync") == 1

    @staticmethod
    async def pay_with_limits(
        method: Any, issued: Challenge, **options: Any
    ) -> list[httpx.Request]:
        """Request a resource that asks for ``issued``, paying under spending options."""
        from mpp.client.transport import PaymentTransport

        requests: list[httpx.Request] = []

        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if "Authorization" in request.headers:
                return httpx.Response(200)
            return httpx.Response(
                402, headers={"WWW-Authenticate": issued.to_www_authenticate(REALM)}
            )

        transport = PaymentTransport(
            [tempo_client._client_method(method)], inner=httpx.MockTransport(respond), **options
        )
        async with httpx.AsyncClient(transport=transport) as client:
            response = await client.get(f"https://{REALM}/paid")
            assert response.status_code == 200
        return requests

    @staticmethod
    def limit(amount: int) -> Any:
        from mpp.client.spend import AssetLimit

        return [AssetLimit(network=f"eip155:{MODERATO}", asset=CURRENCY, amount=amount)]

    @pytest.mark.asyncio
    async def test_quotes_the_withdrawal_fee_only_for_a_zone_payment(self) -> None:
        calls: list[str] = []
        method = payer_method(self.zone_with_fee(calls))
        issued = await zone_challenge([3])
        assert await method.spending_fee(issued) == 5
        details = {k: v for k, v in issued.request["methodDetails"].items() if k != "zones"}
        on_tempo = replace(issued, request={**issued.request, "methodDetails": details})
        assert await method.spending_fee(on_tempo) == 0
        assert await payer_method(None).spending_fee(issued) == 0  # pyright: ignore[reportArgumentType]

    @pytest.mark.asyncio
    async def test_max_payment_counts_the_withdrawal_fee(self) -> None:
        calls: list[str] = []
        method = payer_method(self.zone_with_fee(calls), settled_l1())
        issued = await zone_challenge([3])
        with pytest.raises(PaymentLimitExceededError) as refused:
            await self.pay_with_limits(method, issued, max_payment=self.limit(1_000_004))
        assert refused.value.reason == "amount"
        assert "eth_sendRawTransactionSync" not in calls

        requests = await self.pay_with_limits(method, issued, max_payment=self.limit(1_000_005))
        assert len(requests) == 2
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_authorize_sees_the_amount_plus_the_withdrawal_fee(self) -> None:
        from mpp.client.spend import Context, Plan

        calls: list[str] = []
        method = payer_method(self.zone_with_fee(calls), settled_l1())
        issued = await zone_challenge([3])
        amounts: list[int] = []

        def authorize(plan: Plan, context: Context) -> None:
            amounts.append(plan.requirement.amount)

        await self.pay_with_limits(method, issued, authorize=authorize)
        assert amounts == [1_000_005]

    @staticmethod
    def rising_fee(calls: list[str]) -> Zone:
        """A Zone whose withdrawal fee is 5 when first quoted and 6 after."""
        fees = iter([5, 6])
        return replace(
            scripted_zone(
                calls,
                eth_call=lambda: "0x" + f"{next(fees, 6):064x}",
                eth_sendRawTransactionSync=sent_receipt(),
            ),
            settlement_timeout=0,
        )

    @pytest.mark.asyncio
    async def test_refuses_a_withdrawal_fee_that_rose_over_max_payment(self) -> None:
        calls: list[str] = []
        method = payer_method(self.rising_fee(calls), settled_l1())
        issued = await zone_challenge([3])
        with pytest.raises(PaymentLimitExceededError) as refused:
            await self.pay_with_limits(method, issued, max_payment=self.limit(1_000_005))
        assert refused.value.limit == "max_payment"
        assert "eth_sendRawTransactionSync" not in calls
        # Nothing was sent, so the same Challenge can be paid once checked again.
        assert method._zone_withdrawals == {}  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    async def test_checks_a_withdrawal_fee_that_rose_after_it_was_counted_again(self) -> None:
        from mpp.client.spend import Context, Plan

        calls: list[str] = []
        method = payer_method(self.rising_fee(calls), settled_l1())
        issued = await zone_challenge([3])
        amounts: list[int] = []

        def authorize(plan: Plan, context: Context) -> None:
            amounts.append(plan.requirement.amount)

        requests = await self.pay_with_limits(
            method, issued, max_payment=self.limit(1_000_006), authorize=authorize
        )
        assert len(requests) == 2
        # Approved for the fee counted, then again for the one the withdrawal pays.
        assert amounts == [1_000_005, 1_000_006]
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("later_fee", ["0x" + f"{6:064x}", RuntimeError("fee unavailable")])
    async def test_resuming_a_sent_withdrawal_counts_no_new_fee(self, later_fee: Any) -> None:
        calls: list[str] = []
        fees: list[Any] = ["0x" + f"{5:064x}"]
        zone = replace(
            scripted_zone(
                calls, eth_call=lambda: fees[-1], eth_sendRawTransactionSync=sent_receipt()
            ),
            settlement_timeout=0,
        )
        settled = False
        method = payer_method(zone, stalling_l1(lambda: settled))
        issued = await zone_challenge([3])
        assert isinstance(
            await error_of(method.create_credential(issued)), ZoneSettlementPendingError
        )
        # The fee rose, or can't be read: resuming the withdrawal already sent pays nothing
        # new, so neither refuses it.
        fees.append(later_fee)
        settled = True
        assert await method.spending_fee(issued) == 0
        requests = await self.pay_with_limits(method, issued, max_payment=self.limit(1_000_005))
        assert len(requests) == 2
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_fee_limit_holds_only_the_payment_it_was_set_for(self) -> None:
        from mpp._spend_fee import limit_fee

        calls: list[str] = []
        method = payer_method(self.zone_with_fee(calls), settled_l1())
        issued = await zone_challenge([3])

        async def refuse(fee: int) -> None:
            raise PaymentLimitExceededError("amount")

        with limit_fee(issued, 4, refuse):
            with pytest.raises(PaymentLimitExceededError):
                await method.create_credential(issued)
        assert "eth_sendRawTransactionSync" not in calls
        # Another payment's limit, such as the one whose event handler pays this one, doesn't.
        other = await zone_challenge([3])
        with limit_fee(other, 0, refuse):
            credential = await method.create_credential(issued)
        assert credential.payload["type"] == "zone"
        assert calls.count("eth_sendRawTransactionSync") == 1


class TestClientZoneValidBefore:
    def test_leaves_time_to_settle_and_present_the_credential(self) -> None:
        import time
        from datetime import UTC, datetime

        expires = datetime.fromtimestamp(time.time() + 50, UTC).isoformat()
        valid_before = tempo_client._zone_valid_before(  # pyright: ignore[reportPrivateUsage]
            expires, 20
        )
        latest = datetime.fromisoformat(expires).timestamp() - 20 - 15
        assert latest - 1 <= valid_before <= latest
        # Without an expiry, the usual expiring-nonce window applies.
        assert tempo_client._zone_valid_before(  # pyright: ignore[reportPrivateUsage]
            None, 20
        ) == pytest.approx(time.time() + tempo_client.EXPIRING_NONCE_VALID_BEFORE_SECS, abs=2)

    @pytest.mark.asyncio
    async def test_refuses_a_withdrawal_that_could_no_longer_settle_in_time(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The challenge passed the expiry check, but preparing took too long.
        monkeypatch.setattr(tempo_client, "_zone_settles_before_expiry", lambda *_: True)
        calls: list[str] = []

        async def send() -> dict[str, Any]:
            raise AssertionError("unreachable")

        method = payer_method(preparing_zone(calls, send))
        issued = await zone_challenge([3], expires_in=timedelta(seconds=30))
        with pytest.raises(tempo_client.TransactionError, match="expires too soon"):
            await method.create_credential(issued)
        assert "eth_sendRawTransactionSync" not in calls


class TestClientZoneSubmissionFailures:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "failure",
        [
            httpx.ConnectError("refused"),
            httpx.PoolTimeout("pool"),
            {"error": {"code": -32000, "message": "insufficient funds for gas"}},
        ],
        ids=["connect", "pool", "rpc-insufficient-funds"],
    )
    async def test_retries_a_withdrawal_the_zone_never_took(self, failure: Any) -> None:
        calls: list[str] = []

        async def send() -> dict[str, Any]:
            if isinstance(failure, Exception):
                raise failure
            return failure

        method = payer_method(preparing_zone(calls, send))
        issued = await zone_challenge([3])
        for _ in range(2):
            with pytest.raises(tempo_client.TransactionError, match="submission failed"):
                await method.create_credential(issued)
        assert calls.count("eth_sendRawTransactionSync") == 2
        assert "eth_getTransactionReceipt" not in calls

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "failure",
        [
            httpx.ReadTimeout("slow"),
            {"error": {"code": 4, "message": "transaction pooled, not confirmed"}},
        ],
        ids=["read-timeout", "rpc-sync-timeout"],
    )
    async def test_does_not_withdraw_again_after_an_ambiguous_failure(
        self, failure: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(tempo_client, "_ZONE_RECEIPT_RECOVERY_TIMEOUT", 0.0)
        calls: list[str] = []

        async def send() -> dict[str, Any]:
            if isinstance(failure, Exception):
                raise failure
            return failure

        method = payer_method(preparing_zone(calls, send))
        issued = await zone_challenge([3])
        for _ in range(2):
            with pytest.raises(PaymentOutcomeUnknownError):
                await method.create_credential(issued)
        assert calls.count("eth_sendRawTransactionSync") == 1


class TestWaitForSettlement:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("slow", ["eth_blockNumber", "eth_getLogs"])
    @pytest.mark.parametrize("polls", [0, 1])
    async def test_bounds_slow_rpc_calls(
        self, slow: str, polls: int, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # With no timeout a stalled first search is bounded by FIRST_SCAN_TIMEOUT,
        # otherwise every search by the timeout.
        monkeypatch.setattr(zone_lib, "FIRST_SCAN_TIMEOUT", 0.1)
        monkeypatch.setattr(zone_lib, "POLLING_INTERVAL", 0.01)
        seen = {"eth_blockNumber": 0, "eth_getLogs": 0}

        async def handle(method: str, params: list[Any]) -> dict[str, Any]:
            seen[method] += 1
            if method == slow and seen[method] > polls:
                await asyncio.sleep(30)
            return {"result": "0x20" if method == "eth_blockNumber" else []}

        started = asyncio.get_running_loop().time()
        with pytest.raises(TimeoutError, match="did not settle"):
            await zone_lib.wait_for_settlement(
                "https://tempo.test",
                portal=PORTAL,
                sender_tag=TAG_A,
                timeout=0.1 * polls,
                client=zone_rpc_client(handle),
            )
        assert asyncio.get_running_loop().time() - started < 5

    @pytest.mark.asyncio
    @pytest.mark.parametrize("slow", ["eth_blockNumber", "eth_getLogs"])
    @pytest.mark.parametrize(
        ("timeout", "first_scan", "limit", "ends"),
        [
            (0.2, 0.6, None, 0.6),  # a short timeout still gets FIRST_SCAN_TIMEOUT
            (0.2, 0.6, 0.3, 0.3),  # but never past the Challenge's expiry
            (0.6, 0.1, None, 0.6),  # a longer timeout bounds the first search
        ],
    )
    async def test_a_slow_first_search_ends_at_its_bound(
        self,
        slow: str,
        timeout: float,
        first_scan: float,
        limit: float | None,
        ends: float,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # The first search ends at min(max(timeout, FIRST_SCAN_TIMEOUT), first_scan_limit).
        monkeypatch.setattr(zone_lib, "FIRST_SCAN_TIMEOUT", first_scan)

        async def handle(method: str, params: list[Any]) -> dict[str, Any]:
            if method == slow:
                await asyncio.sleep(30)
            return {"result": "0x20" if method == "eth_blockNumber" else []}

        started = asyncio.get_running_loop().time()
        with pytest.raises(TimeoutError, match="did not settle"):
            await zone_lib.wait_for_settlement(
                "https://tempo.test",
                portal=PORTAL,
                sender_tag=TAG_A,
                timeout=timeout,
                first_scan_limit=limit,
                client=zone_rpc_client(handle),
            )
        elapsed = asyncio.get_running_loop().time() - started
        assert ends - 0.05 <= elapsed < ends + 0.5

    @pytest.mark.asyncio
    async def test_a_short_timeout_finds_a_settlement_behind_a_slow_rpc(self) -> None:
        # Each request takes longer than the whole timeout, yet the first search
        # finds a withdrawal that already settled.
        async def handle(method: str, params: list[Any]) -> dict[str, Any]:
            await asyncio.sleep(1)
            if method == "eth_blockNumber":
                return {"result": "0x20"}
            return {"result": [processed_log(sender_tag=TAG_A)]}

        settlement = await zone_lib.wait_for_settlement(
            "https://tempo.test",
            portal=PORTAL,
            sender_tag=TAG_A,
            timeout=0.2,
            first_scan_limit=30,
            client=zone_rpc_client(handle),
        )
        assert settlement == zone_lib.Settlement(SETTLEMENT_HASH, callback_success=True)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("settled", [True, False])
    async def test_a_zero_timeout_checks_once(self, settled: bool) -> None:
        calls: list[str] = []

        def handle(method: str, params: list[Any]) -> Any:
            if method == "eth_blockNumber":
                return "0x20"
            return [processed_log(sender_tag=TAG_A)] if settled else []

        wait = zone_lib.wait_for_settlement(
            "https://tempo.test",
            portal=PORTAL,
            sender_tag=TAG_A,
            timeout=0,
            client=rpc_client(handle, calls),
        )
        if settled:
            assert await wait == zone_lib.Settlement(SETTLEMENT_HASH, callback_success=True)
        else:
            with pytest.raises(TimeoutError, match="did not settle"):
                await wait
        assert calls == ["eth_blockNumber", "eth_getLogs"]


class TestClientZoneResolution:
    @pytest.mark.asyncio
    async def test_pays_on_tempo_when_the_zone_rpc_is_unreachable(self) -> None:
        def unreachable(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("zone down")

        zone = Zone(
            rpc_url="https://zone.test",
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(unreachable)),
        )
        method = payer_method(zone)
        error = await error_of(method.create_credential(await zone_challenge([3])))
        assert "l1:" in str(error)


class TestClientZoneCancelledAfterSettlement:
    @pytest.mark.asyncio
    async def test_a_retry_resumes_a_settled_withdrawal_no_caller_received(self) -> None:
        calls: list[str] = []

        async def send() -> dict[str, Any]:
            return {
                "result": {
                    "status": "0x1",
                    "transactionHash": "0x" + "cd" * 32,
                    "logs": [requested_log(PAYER.address, 9, "0x" + "00" * 32)],
                }
            }

        settling = asyncio.Event()
        release = asyncio.Event()

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_chainId":
                return hex(MODERATO)
            if method == "eth_blockNumber":
                return "0x20"
            if method == "eth_getLogs":
                return [processed_log(sender_tag=params[0]["topics"][2])]
            raise AssertionError(method)

        l1 = rpc_client(tempo_l1)
        original_post = l1.post

        async def slow_post(*args: Any, **kwargs: Any) -> httpx.Response:
            if kwargs["json"]["method"] == "eth_getLogs":
                settling.set()
                await release.wait()
            return await original_post(*args, **kwargs)

        l1.post = slow_post  # type: ignore[method-assign]
        method = payer_method(preparing_zone(calls, send), l1)
        issued = await zone_challenge([3])
        caller = asyncio.ensure_future(method.create_credential(issued))
        await settling.wait()
        caller.cancel()
        assert isinstance(await error_of(caller), PaymentOutcomeUnknownError)
        release.set()
        for _ in range(50):
            await asyncio.sleep(0)
        credential = await method.create_credential(issued)
        assert credential.payload["type"] == "zone"
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("settled_first", [True, False])
    async def test_a_retry_under_a_new_challenge_resumes_an_abandoned_withdrawal(
        self, settled_first: bool
    ) -> None:
        calls: list[str] = []

        async def send() -> dict[str, Any]:
            return {
                "result": {
                    "status": "0x1",
                    "transactionHash": "0x" + "cd" * 32,
                    "logs": [requested_log(PAYER.address, 9, "0x" + "00" * 32)],
                }
            }

        settling = asyncio.Event()
        release = asyncio.Event()

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_chainId":
                return hex(MODERATO)
            if method == "eth_blockNumber":
                return "0x20"
            if method == "eth_getLogs":
                return [processed_log(sender_tag=params[0]["topics"][2])]
            raise AssertionError(method)

        l1 = rpc_client(tempo_l1)
        original_post = l1.post

        async def slow_post(*args: Any, **kwargs: Any) -> httpx.Response:
            if kwargs["json"]["method"] == "eth_getLogs":
                settling.set()
                await release.wait()
            return await original_post(*args, **kwargs)

        l1.post = slow_post  # type: ignore[method-assign]
        method = payer_method(preparing_zone(calls, send), l1)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        assert first.id != retried.id
        caller = asyncio.ensure_future(pay_over_http(method, first))
        await settling.wait()
        caller.cancel()
        assert isinstance(await error_of(caller), PaymentOutcomeUnknownError)
        if settled_first:
            release.set()
            for _ in range(50):
                await asyncio.sleep(0)
            credential = await pay_over_http(method, retried)
        else:
            retry = asyncio.ensure_future(pay_over_http(method, retried))
            for _ in range(20):
                await asyncio.sleep(0)
            release.set()
            credential = await retry
        assert credential.payload["type"] == "zone"
        # The earlier withdrawal pays: its credential names its own Challenge.
        assert credential.challenge.id == first.id
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("case", ["other_origin", "no_origin", "live_waiter"])
    async def test_a_new_challenge_never_withdraws_again_for_the_same_terms(
        self, case: str
    ) -> None:
        calls: list[str] = []

        async def send() -> dict[str, Any]:
            return {
                "result": {
                    "status": "0x1",
                    "transactionHash": "0x" + "cd" * 32,
                    "logs": [requested_log(PAYER.address, 9, "0x" + "00" * 32)],
                }
            }

        settling = asyncio.Event()
        release = asyncio.Event()

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_chainId":
                return hex(MODERATO)
            if method == "eth_blockNumber":
                return "0x20"
            if method == "eth_getLogs":
                return [processed_log(sender_tag=params[0]["topics"][2])]
            raise AssertionError(method)

        l1 = rpc_client(tempo_l1)
        original_post = l1.post

        async def slow_post(*args: Any, **kwargs: Any) -> httpx.Response:
            if kwargs["json"]["method"] == "eth_getLogs":
                settling.set()
                await release.wait()
            return await original_post(*args, **kwargs)

        l1.post = slow_post  # type: ignore[method-assign]
        method = payer_method(preparing_zone(calls, send), l1)
        server = setup(zones=[3])
        first, _ = await issue(server)
        second, _ = await issue(server)
        caller = asyncio.ensure_future(pay_over_http(method, first))
        await settling.wait()
        caller.cancel()
        assert isinstance(await error_of(caller), PaymentOutcomeUnknownError)
        waiting = None
        if case == "live_waiter":
            # The first Challenge's retry is waiting for its withdrawal again.
            waiting = asyncio.ensure_future(pay_over_http(method, first))
            for _ in range(20):
                await asyncio.sleep(0)
            other = asyncio.ensure_future(pay_over_http(method, second))
        elif case == "other_origin":
            other = asyncio.ensure_future(pay_over_http(method, second, "https://evil.example"))
        else:
            other = asyncio.ensure_future(method.create_credential(second))
        for _ in range(20):
            await asyncio.sleep(0)
        release.set()
        if case == "live_waiter":
            # A withdrawal another caller still waits on belongs to that request: a
            # concurrent request with the same terms pays its own (mppx).
            assert (await other).challenge.id == second.id
        else:
            # Another or an unknown origin can't redeem it: fail closed (mppx).
            error = await error_of(other)
            assert isinstance(error, ZoneSettlementPendingError)
            assert error.challenge_id == first.id
        assert calls.count("eth_sendRawTransactionSync") == (2 if case == "live_waiter" else 1)
        if waiting is not None:
            assert (await waiting).challenge.id == first.id

    @pytest.mark.asyncio
    async def test_a_new_challenge_does_not_share_a_withdrawal_its_retry_waits_on(
        self,
    ) -> None:
        calls: list[str] = []

        async def send() -> dict[str, Any]:
            return {
                "result": {
                    "status": "0x1",
                    "transactionHash": "0x" + "cd" * 32,
                    "logs": [requested_log(PAYER.address, 9, "0x" + "00" * 32)],
                }
            }

        settled = False
        release = asyncio.Event()

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_chainId":
                return hex(MODERATO)
            if method == "eth_blockNumber":
                return "0x20"
            if method == "eth_getLogs":
                return [processed_log(sender_tag=params[0]["topics"][2])] if settled else []
            raise AssertionError(method)

        l1 = rpc_client(tempo_l1)
        original_post = l1.post

        async def slow_post(*args: Any, **kwargs: Any) -> httpx.Response:
            if settled and kwargs["json"]["method"] == "eth_getLogs":
                await release.wait()
            return await original_post(*args, **kwargs)

        l1.post = slow_post  # type: ignore[method-assign]
        zone = preparing_zone(calls, send)
        method = payer_method(replace(zone, settlement_timeout=0), l1)
        server = setup(zones=[3])
        first, _ = await issue(server)
        second, _ = await issue(server)
        with pytest.raises(ZoneSettlementPendingError):
            await pay_over_http(method, first)
        # The app retries the first Challenge, as the error says, and waits longer.
        method.zone = zone
        settled = True
        waiting = asyncio.ensure_future(pay_over_http(method, first))
        for _ in range(50):
            await asyncio.sleep(0)
        other = asyncio.ensure_future(pay_over_http(method, second))
        for _ in range(50):
            await asyncio.sleep(0)
        release.set()
        assert (await waiting).challenge.id == first.id
        # The first Challenge's retry still waits on its withdrawal, so this concurrent
        # request pays its own instead of presenting one credential twice (mppx).
        assert (await other).challenge.id == second.id
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    async def test_a_retry_of_a_resuming_challenge_never_withdraws_again(self) -> None:
        calls: list[str] = []

        async def send() -> dict[str, Any]:
            return {
                "result": {
                    "status": "0x1",
                    "transactionHash": "0x" + "cd" * 32,
                    "logs": [requested_log(PAYER.address, 9, "0x" + "00" * 32)],
                }
            }

        settled = False

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_chainId":
                return hex(MODERATO)
            if method == "eth_blockNumber":
                return "0x20"
            if method == "eth_getLogs":
                return [processed_log(sender_tag=params[0]["topics"][2])] if settled else []
            raise AssertionError(method)

        zone = preparing_zone(calls, send)
        method = payer_method(replace(zone, settlement_timeout=0), rpc_client(tempo_l1))
        server = setup(zones=[3])
        first, _ = await issue(server)
        second, _ = await issue(server)
        with pytest.raises(ZoneSettlementPendingError):
            await pay_over_http(method, first)
        # A newly issued Challenge resumes the withdrawal, which still hasn't settled.
        with pytest.raises(ZoneSettlementPendingError):
            await pay_over_http(method, second)
        # Retrying that Challenge resumes it again rather than withdrawing again.
        method.zone = zone
        settled = True
        credential = await pay_over_http(method, second)
        assert credential.challenge.id == first.id
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_new_challenge_for_other_terms_never_withdraws_again(self) -> None:
        calls: list[str] = []

        async def send() -> dict[str, Any]:
            return {
                "result": {
                    "status": "0x1",
                    "transactionHash": "0x" + "cd" * 32,
                    "logs": [requested_log(PAYER.address, 9, "0x" + "00" * 32)],
                }
            }

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_chainId":
                return hex(MODERATO)
            if method == "eth_blockNumber":
                return "0x20"
            if method == "eth_getLogs":
                return []
            raise AssertionError(method)

        zone = replace(preparing_zone(calls, send), settlement_timeout=0)
        method = payer_method(zone, rpc_client(tempo_l1))
        server = setup(zones=[3])
        first, _ = await issue(server)
        other, _ = await issue(server, amount="2")
        with pytest.raises(ZoneSettlementPendingError):
            await method.create_credential(first)
        # Another amount to the same recipient, which the first withdrawal may have paid.
        with pytest.raises(ZoneSettlementPendingError) as pending:
            await method.create_credential(other)
        assert pending.value.challenge_id == first.id
        assert calls.count("eth_sendRawTransactionSync") == 1


class TestZoneCoverage:
    """Edge cases of the Zone helpers."""

    def test_find_processed_event_skips_malformed_logs(self) -> None:
        good = processed_log(sender_tag=TAG_A)
        logs = [
            "junk",
            {**good, "topics": good["topics"][:2]},
            {**good, "data": None},
            {**good, "data": "0x1234"},
        ]
        assert zone_lib.find_processed_event(logs, portal=PORTAL, sender_tag=TAG_A) is None
        event = zone_lib.find_processed_event([*logs, good], portal=PORTAL, sender_tag=TAG_A)
        assert event is not None and event.amount == 1_000_000

    def test_find_withdrawal_skips_other_and_undecodable_calls(self) -> None:
        selector = "0x" + zone_lib.PROCESS_WITHDRAWALS_SELECTOR
        calls = [(OTHER, selector), (PORTAL, selector + "00")]
        assert zone_lib.find_withdrawal(calls, portal=PORTAL, sender_tag=TAG_A) is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("timeout", [float("nan"), -1])
    async def test_wait_for_settlement_rejects_an_invalid_timeout(self, timeout: float) -> None:
        with pytest.raises(ValueError, match="finite, non-negative"):
            await zone_lib.wait_for_settlement(
                "https://tempo.test", portal=PORTAL, sender_tag=TAG_A, timeout=timeout
            )
        with pytest.raises(ValueError, match="finite, non-negative"):
            await zone_lib.wait_for_settlement(
                "https://tempo.test", portal=PORTAL, sender_tag=TAG_A, first_scan_limit=timeout
            )

    @pytest.mark.asyncio
    async def test_wait_for_settlement_skips_logs_without_a_hash(self) -> None:
        def handle(method: str, params: list[Any]) -> Any:
            return "0x20" if method == "eth_blockNumber" else ["junk", {"transactionHash": 1}]

        with pytest.raises(TimeoutError, match="did not settle"):
            await zone_lib.wait_for_settlement(
                "https://tempo.test",
                portal=PORTAL,
                sender_tag=TAG_A,
                timeout=0,
                client=rpc_client(handle),
            )

    @pytest.mark.asyncio
    async def test_wait_for_settlement_reports_a_bounced_withdrawal(self) -> None:
        def handle(method: str, params: list[Any]) -> Any:
            if method == "eth_blockNumber":
                return "0x20"
            return [processed_log(sender_tag=TAG_A, callback_success=False)]

        settlement = await zone_lib.wait_for_settlement(
            "https://tempo.test",
            portal=PORTAL,
            sender_tag=TAG_A,
            timeout=0,
            client=rpc_client(handle),
        )
        assert settlement == zone_lib.Settlement(SETTLEMENT_HASH, callback_success=False)

    @pytest.mark.asyncio
    async def test_wait_for_settlement_skips_logs_it_cannot_decode(self) -> None:
        def handle(method: str, params: list[Any]) -> Any:
            if method == "eth_blockNumber":
                return "0x20"
            log = processed_log(sender_tag=TAG_A)
            return [{**log, "data": "0x1234"}, {**log, "data": None}]

        with pytest.raises(TimeoutError, match="did not settle"):
            await zone_lib.wait_for_settlement(
                "https://tempo.test",
                portal=PORTAL,
                sender_tag=TAG_A,
                timeout=0,
                client=rpc_client(handle),
            )

    @pytest.mark.asyncio
    async def test_wait_for_settlement_stops_when_the_deadline_passed_during_a_poll(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The clock reads 0 through the first search and its poll check, then 5.
        readings = iter([0.0, 0.0, 0.0, 0.0])

        class Clock:
            @staticmethod
            def monotonic() -> float:
                return next(readings, 5.0)

        monkeypatch.setattr(zone_lib, "time", Clock)
        monkeypatch.setattr(zone_lib, "POLLING_INTERVAL", 0.0)
        calls: list[str] = []

        def handle(method: str, params: list[Any]) -> Any:
            return "0x20" if method == "eth_blockNumber" else []

        with pytest.raises(TimeoutError, match="did not settle"):
            await zone_lib.wait_for_settlement(
                "https://tempo.test",
                portal=PORTAL,
                sender_tag=TAG_A,
                timeout=1,
                client=rpc_client(handle, calls),
            )
        assert calls == ["eth_blockNumber", "eth_getLogs"]


def scripted_zone(calls: list[str], **answers: Any) -> Zone:
    """A Zone answering each JSON-RPC method from answers (a value, or a callable)."""
    defaults: dict[str, Any] = {
        "eth_call": "0x" + "00" * 32,
        "eth_estimateGas": "0x1",
        "eth_gasPrice": "0x1",
        "eth_getTransactionReceipt": None,
        "eth_chainId": hex(1_424_310_003),
    }

    async def handle(method: str, params: list[Any]) -> dict[str, Any]:
        calls.append(method)
        answer: Any = answers.get(method, defaults.get(method))
        if callable(answer):
            answer = answer()
        if isinstance(answer, BaseException):
            raise answer
        # A JSON-RPC error answers as it is; anything else is the result.
        if isinstance(answer, dict) and "error" in answer:
            return dict[str, Any](answer)
        return {"result": answer}

    return Zone(
        rpc_url="https://zone.test", chain_id=1_424_310_003, http_client=zone_rpc_client(handle)
    )


def settled_l1(callback_success: Callable[[], bool] = lambda: True) -> httpx.AsyncClient:
    def tempo_l1(method: str, params: list[Any]) -> Any:
        if method == "eth_chainId":
            return hex(MODERATO)
        if method == "eth_blockNumber":
            return "0x20"
        if method == "eth_getLogs":
            tag = params[0]["topics"][2]
            return [processed_log(sender_tag=tag, callback_success=callback_success())]
        raise AssertionError(method)

    return rpc_client(tempo_l1)


def sent_receipt(logs: list[Any] | None = None) -> dict[str, Any]:
    return {
        "status": "0x1",
        "transactionHash": "0x" + "cd" * 32,
        "logs": [requested_log(PAYER.address, 9, "0x" + "00" * 32)] if logs is None else logs,
    }


class TestClientZoneCoverage:
    """Edge cases of the client's Zone payment path."""

    def test_zone_options(self) -> None:
        with pytest.raises(ValueError, match="Invalid Zone ID"):
            Zone(rpc_url="https://zone.test", zone_id=0)
        zone = Zone(rpc_url="https://zone.test", zone_id=3, chain_id=1_424_310_003)
        assert zone.zone_id == 3

    def test_settlement_timing_without_an_expiry(self) -> None:
        assert not tempo_client._zone_settles_before_expiry(None, 60)  # pyright: ignore[reportPrivateUsage]
        timeout = tempo_client._zone_settlement_timeout  # pyright: ignore[reportPrivateUsage]
        assert timeout(None, None) == zone_lib.DEFAULT_SETTLEMENT_TIMEOUT
        assert timeout(None, 5) == 5

    @pytest.mark.asyncio
    async def test_reads_the_zone_chain_id_once(self) -> None:
        calls: list[str] = []

        zone = replace(scripted_zone(calls), chain_id=None)
        method = payer_method(zone)
        for _ in range(2):
            assert await method._get_zone_chain_id(zone) == 1_424_310_003  # pyright: ignore[reportPrivateUsage]
        assert calls == ["eth_chainId"]

    @pytest.mark.asyncio
    async def test_pays_on_tempo_when_the_challenge_names_no_zones(self) -> None:

        method = payer_method(used_zone())
        issued = await zone_challenge([3])
        details = {k: v for k, v in issued.request["methodDetails"].items() if k != "zones"}
        bare = replace(issued, request={**issued.request, "methodDetails": details})
        assert await method._zone_payment(bare, MODERATO) is None  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    async def test_pays_on_tempo_when_the_challenge_sets_a_memo(self) -> None:
        """A Zone withdrawal is a push payment, which a server memo rules out."""
        method = payer_method(used_zone())
        issued = await zone_challenge([3])
        details = {**issued.request["methodDetails"], "memo": "0x" + "ab" * 32}
        with_memo = replace(issued, request={**issued.request, "methodDetails": details})
        assert await method._zone_payment(with_memo, MODERATO) is None  # pyright: ignore[reportPrivateUsage]
        assert await method._zone_payment(issued, MODERATO) == 3  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    async def test_requires_an_account(self) -> None:
        method = payer_method(scripted_zone([]))
        method.account = None
        state = tempo_client._ZoneSend()  # pyright: ignore[reportPrivateUsage]
        with pytest.raises(ValueError, match="require an account"):
            await method._request_zone_withdrawal(await zone_challenge([3]), state)  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("policy", "error"),
        [
            ({"max_fee_per_gas": 0}, "gas-price quote exceeds payer fee policy"),
            ({"max_total_fee": 0}, "exceeds payer total-fee budget"),
        ],
    )
    async def test_refuses_gas_beyond_the_payer_fee_policy(
        self, policy: dict[str, int], error: str
    ) -> None:
        calls: list[str] = []
        method = payer_method(scripted_zone(calls), payer_fee_policy=policy)
        with pytest.raises(tempo_client.TransactionError, match=error):
            await method.create_credential(await zone_challenge([3]))
        assert "eth_sendRawTransactionSync" not in calls

    @pytest.mark.asyncio
    async def test_signs_as_an_access_key_of_the_root_account(self) -> None:
        calls: list[str] = []
        failure = {"error": {"code": -32000, "message": "insufficient funds"}}
        zone = scripted_zone(calls, eth_sendRawTransactionSync=failure)
        method = payer_method(zone, root_account=OTHER)
        with pytest.raises(tempo_client.TransactionError, match="submission failed"):
            await method.create_credential(await zone_challenge([3]))
        assert "eth_sendRawTransactionSync" in calls

    @pytest.mark.asyncio
    async def test_recovers_the_receipt_of_an_ambiguous_send(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(zone_lib, "POLLING_INTERVAL", 0.01)
        receipts = iter([None, sent_receipt()])
        calls: list[str] = []
        zone = scripted_zone(
            calls,
            eth_sendRawTransactionSync=httpx.ReadTimeout("slow"),
            eth_getTransactionReceipt=lambda: next(receipts),
        )
        method = payer_method(zone, settled_l1())
        credential = await method.create_credential(await zone_challenge([3]))
        assert credential.payload["hash"] == SETTLEMENT_HASH
        assert calls.count("eth_getTransactionReceipt") == 2

    @pytest.mark.asyncio
    async def test_fails_when_the_receipt_has_no_withdrawal_request(self) -> None:
        bad = {**requested_log(PAYER.address, 9, "0x" + "00" * 32), "data": "0x1234"}
        zone = scripted_zone([], eth_sendRawTransactionSync=sent_receipt(["junk", bad]))
        method = payer_method(zone)
        error = await error_of(method.create_credential(await zone_challenge([3])))
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert "did not emit" in str(error.cause)
        assert error.transaction_hash == "0x" + "cd" * 32

    @pytest.mark.asyncio
    async def test_fails_when_the_send_returns_no_receipt(self) -> None:
        zone = scripted_zone([], eth_sendRawTransactionSync=None)
        method = payer_method(zone)
        error = await error_of(method.create_credential(await zone_challenge([3])))
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert "returned no receipt" in str(error.cause)

    @pytest.mark.asyncio
    async def test_a_bounced_withdrawal_raises_and_paying_again_withdraws_again(self) -> None:
        # The server rejects a credential for a bounced withdrawal, so none is built;
        # the withdrawal is forgotten, and paying the challenge again withdraws again.
        calls: list[str] = []
        outcomes = iter([False, True])
        method = payer_method(
            scripted_zone(calls, eth_sendRawTransactionSync=sent_receipt()),
            settled_l1(lambda: next(outcomes)),
        )
        issued = await zone_challenge([3])
        bounced = await error_of(method.create_credential(issued))
        assert isinstance(bounced, ZoneWithdrawalBouncedError)
        assert isinstance(bounced, PaymentError)
        assert bounced.challenge is issued
        assert (bounced.challenge_id, bounced.zone_id) == (issued.id, 3)
        assert bounced.sender_tag == zone_lib.sender_tag(PAYER.address, "0x" + "cd" * 32, 9)
        assert "bounced" in str(bounced)
        assert not method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]
        assert calls.count("eth_sendRawTransactionSync") == 1

        credential = await method.create_credential(issued)
        assert credential.payload["hash"] == SETTLEMENT_HASH
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    async def test_the_transport_raises_a_bounced_withdrawal_without_paying_another_offer(
        self,
    ) -> None:
        from mpp.client.transport import PaymentTransport

        calls: list[str] = []
        method = payer_method(
            scripted_zone(calls, eth_sendRawTransactionSync=sent_receipt()),
            settled_l1(lambda: False),
        )
        zone_offer = await zone_challenge([3])
        tempo_offer = await zone_challenge([3])
        details = {k: v for k, v in tempo_offer.request["methodDetails"].items() if k != "zones"}
        tempo_offer = replace(
            tempo_offer, request={**tempo_offer.request, "methodDetails": details}
        )
        requests: list[httpx.Request] = []

        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            headers = [
                ("WWW-Authenticate", offer.to_www_authenticate(REALM))
                for offer in (zone_offer, tempo_offer)
            ]
            return httpx.Response(402, headers=headers)

        transport = PaymentTransport(
            [tempo_client._client_method(method)], inner=httpx.MockTransport(respond)
        )
        async with httpx.AsyncClient(transport=transport) as client:
            with pytest.raises(ZoneWithdrawalBouncedError):
                await client.get(f"https://{REALM}/paid")
        # No credential was sent, and the other offer was not paid.
        assert len(requests) == 1
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_short_settlement_timeout_still_finds_a_settled_withdrawal(self) -> None:
        # The Tempo RPC answers in 1s, far beyond the 0.2s settlement timeout.
        async def tempo_l1(method: str, params: list[Any]) -> dict[str, Any]:
            if method == "eth_chainId":
                return {"result": hex(MODERATO)}
            await asyncio.sleep(1)
            if method == "eth_blockNumber":
                return {"result": "0x20"}
            tag = params[0]["topics"][2]
            return {"result": [processed_log(sender_tag=tag)]}

        calls: list[str] = []
        zone = replace(
            scripted_zone(calls, eth_sendRawTransactionSync=sent_receipt()),
            settlement_timeout=0.2,
        )
        method = payer_method(zone, zone_rpc_client(tempo_l1))
        issued = await zone_challenge([3])
        credential = await method._create_zone_credential(issued, ZONE_ID)  # pyright: ignore[reportPrivateUsage]
        assert credential.payload["hash"] == SETTLEMENT_HASH

    @pytest.mark.asyncio
    async def test_a_stalled_settlement_search_stops_at_the_challenge_expiry(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The withdrawal may be sent this close to expiry only because the test says so.
        monkeypatch.setattr(
            tempo_client,
            "_zone_valid_before",
            lambda *_: tempo_client._expiring_valid_before(None),  # pyright: ignore[reportPrivateUsage]
        )

        reads: list[str] = []

        async def tempo_l1(method: str, params: list[Any]) -> dict[str, Any]:
            if method == "eth_chainId":
                return {"result": hex(MODERATO)}
            reads.append(method)
            # Where the search starts is read before the send; the search itself stalls.
            if reads == ["eth_blockNumber"]:
                return {"result": "0x20"}
            await asyncio.sleep(30)
            raise AssertionError("unreachable")

        calls: list[str] = []
        zone = replace(
            scripted_zone(calls, eth_sendRawTransactionSync=sent_receipt()),
            settlement_timeout=0.2,
        )
        method = payer_method(zone, zone_rpc_client(tempo_l1))
        issued = await zone_challenge([3], expires_in=timedelta(seconds=2))
        started = asyncio.get_running_loop().time()
        with pytest.raises(ZoneSettlementPendingError):
            await method._create_zone_credential(issued, ZONE_ID)  # pyright: ignore[reportPrivateUsage]
        # It ends at the expiry (at most 2s away), not at FIRST_SCAN_TIMEOUT (10s).
        assert asyncio.get_running_loop().time() - started < 3

    @pytest.mark.asyncio
    async def test_concurrent_payments_of_a_challenge_share_one_withdrawal(self) -> None:
        calls: list[str] = []
        method = payer_method(
            scripted_zone(calls, eth_sendRawTransactionSync=sent_receipt()), settled_l1()
        )
        issued = await zone_challenge([3])
        pay = method._create_zone_credential  # pyright: ignore[reportPrivateUsage]
        first, second = await asyncio.gather(pay(issued, ZONE_ID), pay(issued, ZONE_ID))
        assert first.payload == second.payload
        assert calls.count("eth_sendRawTransactionSync") == 1


def zone_intent(
    withdrawals: Callable[[], list[Fixture]], store: MemoryStore | None = None, **failing: Any
) -> ChargeIntent:
    handle = tempo_rpc(withdrawals)

    def answer(method: str, params: list[Any]) -> Any:
        if method in failing:
            raise failing[method]
        return handle(method, params)

    return ChargeIntent(
        chain_id=MODERATO,
        http_client=rpc_client(answer),
        store=MemoryStore() if store is None else store,
    )


class TestServerZoneCoverage:
    """Edge cases of the server's Zone credential checks."""

    @pytest.mark.asyncio
    async def test_broadcast_releases_its_claim_and_rejects_a_replay(self) -> None:
        fixture: list[Fixture] = []
        issued, memo = await issue(setup(lambda: fixture))
        intent = zone_intent(lambda: fixture)
        credential = zone_credential(issued, TAG_A)
        fixture[:] = [Fixture(TAG_A, memo, amount=1)]
        with pytest.raises(VerificationError, match="Zone withdrawal not found"):
            await intent.broadcast(credential, issued.request)
        fixture[:] = [Fixture(TAG_A, memo)]
        receipt = await intent.broadcast(credential, issued.request)
        assert receipt.reference == SETTLEMENT_HASH
        with pytest.raises(CredentialReplayedError, match="already been used"):
            await intent.broadcast(credential, issued.request)

    @pytest.mark.asyncio
    async def test_reserves_nothing_without_a_store(self) -> None:
        from mpp.methods.tempo.schemas import ZoneCredentialPayload

        intent = ChargeIntent(chain_id=MODERATO)
        payload = ZoneCredentialPayload.model_validate(
            {"hash": SETTLEMENT_HASH, "senderTag": TAG_A, "type": "zone", "zoneId": ZONE_ID}
        )
        assert await intent._reserve_zone_withdrawal(payload) is None  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    async def test_fails_internally_when_the_settlement_transaction_cannot_be_read(
        self,
    ) -> None:
        from mpp.errors import InternalPaymentError

        fixture: list[Fixture] = []
        issued, memo = await issue(setup(lambda: fixture))
        fixture[:] = [Fixture(TAG_A, memo)]
        intent = zone_intent(lambda: fixture, eth_getTransactionByHash=RuntimeError("down"))
        with pytest.raises(InternalPaymentError):
            await intent.verify(zone_credential(issued, TAG_A), issued.request)


def stalling_l1(
    settled: Callable[[], bool],
    queries: list[dict[str, Any]] | None = None,
    *,
    settles: int = -1,
    callback_success: Callable[[], bool] = lambda: True,
    allow_pull: bool = False,
):
    """Tempo RPC whose portal logs show the withdrawal settled once settled() is true.

    With several candidate tags, the one at index `settles` settled; it bounced unless
    callback_success() is true.
    """

    def tempo_l1(method: str, params: list[Any]) -> Any:
        if allow_pull and method in ("eth_gasPrice", "eth_estimateGas"):
            return "0x10000"
        if method == "eth_chainId":
            return hex(MODERATO)
        if method == "eth_blockNumber":
            return "0x20"
        if method == "eth_getLogs":
            if queries is not None:
                queries.append(params[0])
            tag = params[0]["topics"][2]
            tag = tag[settles] if isinstance(tag, list) else tag
            if not settled():
                return []
            return [processed_log(sender_tag=tag, callback_success=callback_success())]
        raise AssertionError(method)

    return rpc_client(tempo_l1)


class TestClientZoneStalledWithdrawals:
    """A withdrawal a caller gave up on may still pay, so it is never sent twice."""

    @pytest.mark.asyncio
    async def test_retrying_the_challenge_resumes_the_withdrawal(self) -> None:
        settled = False
        calls: list[str] = []
        queries: list[dict[str, Any]] = []
        zone = replace(
            scripted_zone(calls, eth_sendRawTransactionSync=sent_receipt()), settlement_timeout=0
        )
        method = payer_method(zone, stalling_l1(lambda: settled, queries))
        server = setup()
        first, _ = await issue(server)
        pending = await error_of(method.create_credential(first))
        assert isinstance(pending, ZoneSettlementPendingError)

        again = await error_of(method.create_credential(first))
        assert isinstance(again, ZoneSettlementPendingError)

        settled = True
        credential = await method.create_credential(first)
        assert credential.challenge.id == first.id
        assert calls.count("eth_sendRawTransactionSync") == 1
        # Every search after the first starts where the first one did.
        assert {query["fromBlock"] for query in queries} == {hex(0)}

    @pytest.mark.asyncio
    async def test_a_withdrawal_that_settled_after_its_challenge_expired_is_reported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        settled = False
        calls: list[str] = []
        zone = replace(
            scripted_zone(calls, eth_sendRawTransactionSync=sent_receipt()), settlement_timeout=0
        )
        method = payer_method(zone, stalling_l1(lambda: settled))
        issued = await zone_challenge([3])
        assert isinstance(
            await error_of(method.create_credential(issued)), ZoneSettlementPendingError
        )
        settled = True
        monkeypatch.setattr(tempo_client, "_zone_challenge_expired", lambda expires: True)
        # A server may still accept it within its grace period, so it is returned. It is
        # kept for a retry of its own Challenge, which would otherwise pay again (mppx).
        credential = await method.create_credential(issued)
        assert credential.challenge.id == issued.id
        again = await method.create_credential(issued)
        assert again.payload == credential.payload
        assert calls.count("eth_sendRawTransactionSync") == 1
        assert method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    async def test_a_withdrawal_cancelled_after_it_was_sent_is_not_sent_again(self) -> None:
        calls: list[str] = []
        sending = asyncio.Event()

        async def send() -> dict[str, Any]:
            sending.set()
            await asyncio.Event().wait()
            raise AssertionError("unreachable")

        method = payer_method(preparing_zone(calls, send))
        issued = await zone_challenge([3])
        caller = asyncio.ensure_future(method.create_credential(issued))
        await sending.wait()
        # Cancel the shared withdrawal itself, as asyncio.run() does at shutdown.
        ((task, _),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        task.cancel()
        await error_of(caller)
        error = await error_of(method.create_credential(issued))
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert error.transaction_hash is not None
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_receipt_recovery_stops_at_the_challenge_expiry(self) -> None:
        async def handle(method: str, params: list[Any]) -> dict[str, Any]:
            await asyncio.sleep(5)
            return {"result": None}

        started = asyncio.get_running_loop().time()
        receipt = await tempo_client._recover_zone_receipt(  # pyright: ignore[reportPrivateUsage]
            "https://zone.test",
            "0x" + "cd" * 32,
            {"client": zone_rpc_client(handle)},
            time_left=0.05,
        )
        assert receipt is None
        assert asyncio.get_running_loop().time() - started < 1


class TestClientZoneLateCredentialAccepted:
    """A late credential the server accepted paid once, so its terms are free again."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("status", "kept"), [(200, False), (403, True)])
    async def test_an_accepted_late_credential_frees_its_terms(
        self, monkeypatch: pytest.MonkeyPatch, status: int, kept: bool
    ) -> None:
        from mpp.client.transport import PaymentTransport

        settled = False
        calls: list[str] = []
        zone = replace(
            scripted_zone(calls, eth_sendRawTransactionSync=sent_receipt()), settlement_timeout=0
        )
        method = payer_method(zone, stalling_l1(lambda: settled))
        issued = await zone_challenge([3])
        assert isinstance(
            await error_of(method.create_credential(issued)), ZoneSettlementPendingError
        )
        settled = True
        monkeypatch.setattr(tempo_client, "_zone_challenge_expired", lambda expires: True)
        paid: list[httpx.Request] = []

        def respond(request: httpx.Request) -> httpx.Response:
            if "authorization" in request.headers:
                paid.append(request)
                return httpx.Response(status)
            return httpx.Response(
                402, headers={"WWW-Authenticate": issued.to_www_authenticate(REALM)}
            )

        transport = PaymentTransport(
            [tempo_client._client_method(method)], inner=httpx.MockTransport(respond)
        )
        async with httpx.AsyncClient(transport=transport) as client:
            response = await client.get(f"https://{REALM}/paid")
        assert response.status_code == status
        assert len(paid) == 1
        assert calls.count("eth_sendRawTransactionSync") == 1
        # Until the server accepts it, the server may have redeemed or refused it, so
        # a Challenge with its terms still fails closed.
        assert bool(method._zone_withdrawals) is kept  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("outcome", ["accepted", "tool error", "refused"])
    async def test_an_accepted_late_credential_frees_its_terms_over_mcp(
        self, monkeypatch: pytest.MonkeyPatch, outcome: str
    ) -> None:
        from mcp.shared.exceptions import McpError
        from mcp.types import CallToolResult, ErrorData

        from mpp.extensions.mcp import McpClient, PaymentOutcomeUnknownError
        from mpp.extensions.mcp.constants import META_CREDENTIAL, META_RECEIPT
        from mpp.extensions.mcp.types import MCPChallenge

        settled = False
        calls: list[str] = []
        zone = replace(
            scripted_zone(calls, eth_sendRawTransactionSync=sent_receipt()), settlement_timeout=0
        )
        method = payer_method(zone, stalling_l1(lambda: settled))
        issued = await zone_challenge([3])
        assert isinstance(
            await error_of(method.create_credential(issued)), ZoneSettlementPendingError
        )
        settled = True
        monkeypatch.setattr(tempo_client, "_zone_challenge_expired", lambda expires: True)
        offered = MCPChallenge.from_core(issued, REALM, expires=issued.expires).to_dict()
        paid: list[dict[str, Any]] = []

        class Session:
            async def call_tool(
                self, name: str, arguments: Any, meta: dict[str, Any] | None = None
            ) -> CallToolResult:
                if not meta or META_CREDENTIAL not in meta:
                    raise McpError(
                        ErrorData(
                            code=-32042,
                            message="Payment Required",
                            data={"httpStatus": 402, "challenges": [offered]},
                        )
                    )
                paid.append(meta)
                if outcome == "refused":
                    raise McpError(ErrorData(code=-32043, message="Payment verification failed"))
                if outcome == "tool error":
                    return CallToolResult(content=[], isError=True)
                receipt = {
                    "status": "success",
                    "challengeId": issued.id,
                    "method": "tempo",
                    "timestamp": "2026-01-01T00:00:00Z",
                    "reference": "0xabc",
                }
                return CallToolResult(content=[], _meta={META_RECEIPT: receipt})

        client = McpClient(Session(), methods=[tempo_client._client_method(method)])
        if outcome == "refused":
            with pytest.raises(PaymentOutcomeUnknownError):
                await client.call_tool("paid", {})
        else:
            result = await client.call_tool("paid", {})
            assert (result.receipt is not None) is (outcome == "accepted")
        assert len(paid) == 1
        assert calls.count("eth_sendRawTransactionSync") == 1
        # The server verifies a credential before it runs the tool, so any result it
        # returned for the credential, even a tool error, frees its terms.
        kept = outcome == "refused"
        assert bool(method._zone_withdrawals) is kept  # pyright: ignore[reportPrivateUsage]


class TestWaitForSettlementFromBlock:
    @pytest.mark.asyncio
    async def test_pages_from_the_given_block(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(zone_lib, "LOOKBACK_BLOCKS", 10)
        ranges: list[tuple[int, int]] = []
        starts: list[int] = []

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_blockNumber":
                return hex(30)
            if method == "eth_getLogs":
                query = params[0]
                ranges.append((int(query["fromBlock"], 16), int(query["toBlock"], 16)))
                if int(query["toBlock"], 16) == 30:
                    return [processed_log(sender_tag=TAG_A)]
                return []
            raise AssertionError(method)

        settlement = await zone_lib.wait_for_settlement(
            "https://tempo.test",
            portal=PORTAL,
            sender_tag=TAG_A,
            timeout=0,
            from_block=0,
            on_search_start=starts.append,
            client=rpc_client(tempo_l1),
        )
        assert settlement.transaction_hash == SETTLEMENT_HASH
        assert ranges == [(0, 10), (11, 21), (22, 30)]
        assert starts == [0]


class TestServerZoneBinding:
    @pytest.mark.asyncio
    async def test_rejects_a_sender_tag_naming_two_withdrawals(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo), Fixture(TAG_A, memo, to=OTHER, event_address=OTHER)]
        with pytest.raises(VerificationError, match="Zone withdrawal not found"):
            await server.broadcast_credential(zone_credential(issued, TAG_A))

    @pytest.mark.asyncio
    async def test_rejects_a_settled_event_for_another_withdrawal(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        issued, memo = await issue(server)
        fixture[:] = [
            Fixture(TAG_A, memo, amount=5, in_calldata=False),
            Fixture(TAG_A, memo, event_address=OTHER),
        ]
        with pytest.raises(VerificationError, match="does not match the withdrawal"):
            await server.broadcast_credential(zone_credential(issued, TAG_A))

    @pytest.mark.asyncio
    async def test_compares_amounts_numerically(self) -> None:
        fixture: list[Fixture] = []
        issued, memo = await issue(setup(lambda: fixture))
        fixture[:] = [Fixture(TAG_A, memo)]
        intent = zone_intent(lambda: fixture)
        request = {**issued.request, "amount": "0" + issued.request["amount"]}
        receipt = await intent.verify(zone_credential(issued, TAG_A), request)
        assert receipt.reference == SETTLEMENT_HASH

    @pytest.mark.asyncio
    async def test_rejects_a_zone_credential_claiming_a_source(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo)]
        credential = replace(
            zone_credential(issued, TAG_A), source=f"did:pkh:eip155:{MODERATO}:{OTHER}"
        )
        with pytest.raises(VerificationError, match="must not include a source"):
            await server.broadcast_credential(credential)


class TestZoneRecordingIdempotency:
    def test_keys_zone_recordings_by_sender_tag(self) -> None:
        from mpp.methods.stripe.crypto_payment_recorder import (
            _idempotency_key,  # pyright: ignore[reportPrivateUsage]
        )

        issued = Challenge(id="c", method="tempo", intent="charge", request={}, realm=REALM)
        zone = zone_credential(issued, TAG_A)
        hash_credential = Credential(
            challenge=issued.to_echo(), payload={"type": "hash", "hash": SETTLEMENT_HASH}
        )
        assert _idempotency_key(SETTLEMENT_HASH, zone) == f"{SETTLEMENT_HASH}:{TAG_A}"
        assert _idempotency_key(SETTLEMENT_HASH, hash_credential) == SETTLEMENT_HASH
        assert _idempotency_key(SETTLEMENT_HASH, None) == SETTLEMENT_HASH


def iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, UTC).isoformat().replace("+00:00", "Z")


class TestServerZoneCredentialGrace:
    """A zone credential settled before its challenge expired redeems within the grace (mppx)."""

    @pytest.mark.asyncio
    async def test_accepts_a_withdrawal_settled_before_the_expiry_within_the_grace(self) -> None:
        now = time.time()
        fixture: list[Fixture] = []
        server = setup(
            lambda: fixture, settled_at=lambda: now - 31, zone_credential_grace_ms=60_000
        )
        issued, memo = await issue(server, expires=iso(now - 1))
        fixture[:] = [Fixture(TAG_A, memo)]
        receipt = await server.broadcast_credential(zone_credential(issued, TAG_A))
        assert receipt.reference == SETTLEMENT_HASH
        with pytest.raises(CredentialReplayedError, match="Zone withdrawal has already been used"):
            await server.broadcast_credential(zone_credential(issued, TAG_A))

    @pytest.mark.asyncio
    async def test_rejects_a_withdrawal_settled_after_the_expiry(self) -> None:
        now = time.time()
        fixture: list[Fixture] = []
        server = setup(lambda: fixture, settled_at=lambda: now, zone_credential_grace_ms=60_000)
        issued, memo = await issue(server, expires=iso(now - 1))
        fixture[:] = [Fixture(TAG_A, memo)]
        with pytest.raises(PaymentExpiredError):
            await server.broadcast_credential(zone_credential(issued, TAG_A))

    @pytest.mark.asyncio
    async def test_rejects_a_credential_after_the_grace_without_fetching_the_receipt(
        self,
    ) -> None:
        now = time.time()
        rpc_methods: list[str] = []
        fixture: list[Fixture] = []
        server = setup(
            lambda: fixture,
            rpc_methods=rpc_methods,
            settled_at=lambda: now - 200,
            zone_credential_grace_ms=60_000,
        )
        issued, memo = await issue(server, expires=iso(now - 61))
        fixture[:] = [Fixture(TAG_A, memo)]
        with pytest.raises(PaymentExpiredError):
            await server.broadcast_credential(zone_credential(issued, TAG_A))
        assert "eth_getTransactionReceipt" not in rpc_methods

    @pytest.mark.asyncio
    async def test_gives_no_grace_by_default(self) -> None:
        now = time.time()
        rpc_methods: list[str] = []
        fixture: list[Fixture] = []
        server = setup(lambda: fixture, rpc_methods=rpc_methods, settled_at=lambda: now - 31)
        issued, memo = await issue(server, expires=iso(now - 1))
        fixture[:] = [Fixture(TAG_A, memo)]
        with pytest.raises(PaymentExpiredError):
            await server.broadcast_credential(zone_credential(issued, TAG_A))
        assert "eth_getTransactionReceipt" not in rpc_methods

    @pytest.mark.asyncio
    async def test_gives_a_transaction_credential_no_grace(self) -> None:
        now = time.time()
        rpc_methods: list[str] = []
        server = setup(rpc_methods=rpc_methods, credential_grace_ms=60_000)
        issued, _ = await issue(server, expires=iso(now - 1))
        transaction = Credential(
            challenge=issued.to_echo(), payload={"type": "transaction", "signature": "0x76"}
        )
        with pytest.raises(PaymentExpiredError):
            await server.broadcast_credential(transaction)
        assert rpc_methods == []

    @pytest.mark.asyncio
    async def test_accepts_a_challenge_marked_by_an_earlier_release(self) -> None:
        # Earlier releases issued marker "1"; a zone credential keeps its grace for it.
        now = time.time()
        fixture: list[Fixture] = []
        server = setup(lambda: fixture, settled_at=lambda: now - 31, credential_grace_ms=60_000)
        issued, _ = await issue(server, expires=iso(now - 1))
        assert issued.opaque is not None
        earlier = Challenge.create(
            secret_key=SECRET,
            realm=issued.realm,
            method=issued.method,
            intent=issued.intent,
            request=issued.request,
            expires=issued.expires,
            meta={**issued.opaque, "_mppx_expiry_grace": "1"},
        )
        memo = encode_attribution(challenge_id=earlier.id, server_id=earlier.realm)
        fixture[:] = [Fixture(TAG_A, memo)]
        receipt = await server.broadcast_credential(zone_credential(earlier, TAG_A))
        assert receipt.reference == SETTLEMENT_HASH

    @pytest.mark.parametrize("grace", [-1, math.nan, math.inf, 300_001])
    def test_refuses_an_invalid_grace(self, grace: float) -> None:
        with pytest.raises(ValueError, match="credential_grace_ms must be"):
            tempo_server.charge(
                recipient=MERCHANT,
                currencies=[CURRENCY],
                chain_id=MODERATO,
                zones=[ZONE_ID],
                zone_credential_grace_ms=grace,
            )

    def test_accepts_the_largest_grace(self) -> None:
        tempo_server.charge(
            recipient=MERCHANT,
            currencies=[CURRENCY],
            chain_id=MODERATO,
            zones=[ZONE_ID],
            zone_credential_grace_ms=300_000,
        )


class TestServerZoneExpiryGraceMarker:
    """Only a challenge issued with the grace on carries the marker its grace needs (mppx)."""

    @pytest.mark.asyncio
    async def test_marks_challenges_only_when_a_grace_is_configured(self) -> None:
        marked, _ = await issue(setup(zone_credential_grace_ms=60_000))
        unmarked, _ = await issue(setup())
        assert marked.opaque is not None
        assert marked.opaque.get("_mppx_expiry_grace") == "2"
        assert "_mppx_expiry_grace" not in (unmarked.opaque or {})

    @pytest.mark.asyncio
    async def test_gives_no_grace_to_a_challenge_issued_without_the_marker(self) -> None:
        now = time.time()
        rpc_methods: list[str] = []
        fixture: list[Fixture] = []
        issued, memo = await issue(setup(), expires=iso(now - 1))
        server = setup(
            lambda: fixture,
            rpc_methods=rpc_methods,
            settled_at=lambda: now - 31,
            zone_credential_grace_ms=60_000,
        )
        fixture[:] = [Fixture(TAG_A, memo)]
        with pytest.raises(PaymentExpiredError):
            await server.broadcast_credential(zone_credential(issued, TAG_A))
        assert "eth_getTransactionReceipt" not in rpc_methods

    @pytest.mark.asyncio
    async def test_a_marked_challenge_still_verifies_before_it_expires(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture, zone_credential_grace_ms=60_000)
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo)]
        receipt = await server.broadcast_credential(zone_credential(issued, TAG_A))
        assert receipt.reference == SETTLEMENT_HASH

    def test_refuses_a_grace_with_a_relay(self) -> None:
        from mpp.methods.tempo.relay import Relay

        with pytest.raises(ValueError, match="relay"):
            tempo_server.charge(
                recipient=MERCHANT,
                currencies=[CURRENCY],
                chain_id=MODERATO,
                zones=[ZONE_ID],
                relay=Relay(api_key="test"),
                zone_credential_grace_ms=60_000,
            )

    @pytest.mark.parametrize(
        ("url", "origin"),
        [
            ("https://API.example.com:8443/x", "https://api.example.com:8443"),
            ("http://api.example.com/x", "http://api.example.com"),
            ("ws://api.example.com/x", None),
            ("file://host/x", None),
        ],
    )
    def test_only_http_origins_are_known(self, url: str, origin: str | None) -> None:
        request = httpx.Request("GET", url)
        assert tempo_client._request_origin(request) == origin  # pyright: ignore[reportPrivateUsage]


class TestCredentialChallenge:
    """Identity proofs bind to the Challenge a credential pays (mppx)."""

    @pytest.mark.asyncio
    async def test_a_resumed_credential_pays_its_earlier_challenge(self) -> None:
        from mpp import Credential
        from mpp.client.transport import (
            _credential_challenge,  # pyright: ignore[reportPrivateUsage]
        )

        server = setup(zones=[3])
        earlier, _ = await issue(server)
        selected, _ = await issue(server)
        paid = _credential_challenge(Credential(challenge=earlier.to_echo(), payload={}), selected)
        assert paid.id == earlier.id
        assert paid.opaque == earlier.opaque
        assert paid.credential_header == selected.credential_header
        same = Credential(challenge=selected.to_echo(), payload={})
        assert _credential_challenge(same, selected) is selected


class TestServerZoneSettlementRedeemsOnce:
    """A transfer from a Zone portal never matches a hash credential (mppx)."""

    @staticmethod
    def hash_credential(issued: Challenge, source: str | None = None) -> Credential:
        return Credential(
            challenge=issued.to_echo(),
            payload={"type": "hash", "hash": SETTLEMENT_HASH},
            source=source,
        )

    @pytest.mark.asyncio
    async def test_refuses_a_redeemed_settlement_as_a_hash_credential(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo)]
        await server.broadcast_credential(zone_credential(issued, TAG_A))
        with pytest.raises(VerificationError, match="Transfer log matching request parameters"):
            await server.broadcast_credential(self.hash_credential(issued))

    @pytest.mark.asyncio
    @pytest.mark.parametrize("source", [f"did:pkh:eip155:{MODERATO}:{PORTAL}", None])
    async def test_refuses_a_portal_transfer_as_a_hash_credential(self, source: str | None) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture)
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo)]
        with pytest.raises(VerificationError, match="Transfer log matching request parameters"):
            await server.broadcast_credential(self.hash_credential(issued, source))
        # The zone credential still redeems it, once.
        await server.broadcast_credential(zone_credential(issued, TAG_A))
        with pytest.raises(CredentialReplayedError):
            await server.broadcast_credential(zone_credential(issued, TAG_A))

    @pytest.mark.asyncio
    async def test_refuses_a_portal_transfer_whatever_validate_sender_says(self) -> None:
        fixture: list[Fixture] = []
        server = setup(lambda: fixture, validate_sender=lambda _: True)
        issued, memo = await issue(server)
        fixture[:] = [Fixture(TAG_A, memo)]
        with pytest.raises(VerificationError, match="Transfer log matching request parameters"):
            await server.broadcast_credential(
                self.hash_credential(issued, f"did:pkh:eip155:{MODERATO}:{OTHER}")
            )

    def test_is_portal_address(self) -> None:
        assert zone_lib.is_portal_address("0x5ad0000000000000000000000000000000000003")
        assert zone_lib.is_portal_address("0x5AD0000000000000000000000000000000000003")
        assert zone_lib.is_portal_address(zone_lib.portal_address(6))
        assert zone_lib.is_portal_address(zone_lib.portal_address(7).lower())
        assert not zone_lib.is_portal_address("0x5ad0000000000000000000010000000000000003")
        assert not zone_lib.is_portal_address(OTHER)


class TestClientZoneOneWithdrawalPerIntent:
    """A newly issued Challenge for the same terms never withdraws again (mppx)."""

    @staticmethod
    def stalled(
        calls: list[str],
        settled: Callable[[], bool],
        callback_success: Callable[[], bool] = lambda: True,
    ) -> Any:
        zone = replace(
            scripted_zone(calls, eth_sendRawTransactionSync=sent_receipt()), settlement_timeout=0
        )
        return payer_method(zone, stalling_l1(settled, callback_success=callback_success))

    @staticmethod
    def past_redemption(monkeypatch: pytest.MonkeyPatch, *challenges: Challenge) -> None:
        """As if `challenges` expired more than the server's grace ago."""
        past = {challenge.expires for challenge in challenges}
        monkeypatch.setattr(tempo_client, "_zone_past_redemption", lambda expires: expires in past)

    @pytest.mark.asyncio
    async def test_resumes_the_withdrawal_for_a_new_challenge_from_the_same_origin(self) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        pending = await error_of(method.create_credential(first, origin=ORIGIN))
        assert isinstance(pending, ZoneSettlementPendingError)
        settled = True
        credential = await method.create_credential(retried, origin=ORIGIN)
        assert credential.challenge.id == first.id
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("origin", ["https://other.example.com", None])
    async def test_refuses_a_new_challenge_from_another_or_an_unknown_origin(
        self, origin: str | None
    ) -> None:
        calls: list[str] = []
        method = self.stalled(calls, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        before = list(calls)
        error = await error_of(method.create_credential(retried, origin=origin))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert error.sender_tag is None
        assert not error.redeemed_late
        assert "withdrawal for challenge" in str(error)
        assert calls == before

    @pytest.mark.asyncio
    async def test_never_withdraws_again_past_the_redemption_grace_while_unresolved(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        method = self.stalled(calls, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        # As if the first Challenge expired more than five minutes ago.
        monkeypatch.setattr(zone_lib, "REDEMPTION_GRACE", -3600.0)
        # Its own Challenge fails closed: the withdrawal may have paid it.
        error = await error_of(method.create_credential(first, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert not error.redeemed_late
        # Expiry does not prove that the first withdrawal failed to pay.
        error = await error_of(method.create_credential(retried, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert error.__cause__ is not None
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_another_origin_learns_nothing_past_the_redemption_grace(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        method = self.stalled(calls, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        self.past_redemption(monkeypatch, first)
        before = list(calls)
        error = await error_of(method.create_credential(retried, origin="https://other.example"))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.sender_tags == ()
        assert calls == before

    @pytest.mark.asyncio
    @pytest.mark.parametrize("own_first", [True, False])
    async def test_a_withdrawal_that_settled_past_the_grace_is_reported_once(
        self, monkeypatch: pytest.MonkeyPatch, own_first: bool
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        settled = True
        self.past_redemption(monkeypatch, first)
        error = await error_of(
            method.create_credential(first if own_first else retried, origin=ORIGIN)
        )
        # It paid the merchant, but no server accepts its credential any more: reconcile.
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert error.redeemed_late
        assert error.sender_tag is not None
        # Reported once, then forgotten: a new Challenge is a new payment.
        credential = await method.create_credential(retried, origin=ORIGIN)
        assert credential.challenge.id == retried.id
        assert calls.count("eth_sendRawTransactionSync") == 2
        assert not method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    async def test_a_withdrawal_that_bounced_past_the_grace_lets_a_new_challenge_pay(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        outcomes = iter([False])
        method = self.stalled(calls, lambda: settled, lambda: next(outcomes, True))
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        settled = True
        self.past_redemption(monkeypatch, first)
        credential = await method.create_credential(retried, origin=ORIGIN)
        assert credential.challenge.id == retried.id
        assert calls.count("eth_sendRawTransactionSync") == 2
        assert not method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]

    async def found_bounced(
        self, monkeypatch: pytest.MonkeyPatch, calls: list[str]
    ) -> tuple[Any, Challenge]:
        """A method holding a sent withdrawal, past its Challenge's redemption, that bounced,
        and a Challenge with the same terms that finds it."""
        settled = False
        outcomes = iter([False])
        zone = replace(
            scripted_zone(
                calls, eth_call="0x" + f"{5:064x}", eth_sendRawTransactionSync=sent_receipt()
            ),
            settlement_timeout=0,
        )
        method = payer_method(
            zone, stalling_l1(lambda: settled, callback_success=lambda: next(outcomes, True))
        )
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        settled = True
        self.past_redemption(monkeypatch, first)
        # Paying it first looks up the withdrawal it finds, which may have settled: that
        # spends nothing new, so no fee is counted and the offer is never refused for one.
        assert await method.spending_fee(retried, origin=ORIGIN) == 0
        return method, retried

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("limit", "paid"), [(1_000_005, True), (1_000_004, False)])
    async def test_max_payment_checks_a_withdrawal_made_afresh_for_a_found_one(
        self, monkeypatch: pytest.MonkeyPatch, limit: int, paid: bool
    ) -> None:
        calls: list[str] = []
        method, retried = await self.found_bounced(monkeypatch, calls)
        fee = TestClientZoneWithdrawalFee
        if not paid:
            with pytest.raises(PaymentLimitExceededError):
                await fee.pay_with_limits(method, retried, max_payment=fee.limit(limit))
            assert calls.count("eth_sendRawTransactionSync") == 1
            return
        # It bounced: the withdrawal afresh pays a fee max_payment leaves room for.
        requests = await fee.pay_with_limits(method, retried, max_payment=fee.limit(limit))
        assert len(requests) == 2
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize("approved", [True, False])
    async def test_authorize_approves_a_withdrawal_made_afresh_for_a_found_one(
        self, monkeypatch: pytest.MonkeyPatch, approved: bool
    ) -> None:
        from mpp.client.spend import Context, Plan

        calls: list[str] = []
        method, retried = await self.found_bounced(monkeypatch, calls)
        amounts: list[int] = []

        def authorize(plan: Plan, context: Context) -> None:
            amounts.append(plan.requirement.amount)
            if not approved and plan.requirement.amount > 1_000_000:
                raise PaymentError("fee not approved")

        fee = TestClientZoneWithdrawalFee
        if not approved:
            with pytest.raises(PaymentError, match="fee not approved"):
                await fee.pay_with_limits(method, retried, authorize=authorize)
            assert calls.count("eth_sendRawTransactionSync") == 1
            return
        requests = await fee.pay_with_limits(method, retried, authorize=authorize)
        assert len(requests) == 2
        # Approved with no fee for the withdrawal found, then with the fee of the one made
        # afresh once it bounced.
        assert amounts == [1_000_000, 1_000_005]
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    async def test_its_own_challenge_reports_a_bounce_past_the_grace(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        settled = True
        self.past_redemption(monkeypatch, first)
        error = await error_of(method.create_credential(first, origin=ORIGIN))
        assert isinstance(error, ZoneWithdrawalBouncedError)
        assert calls.count("eth_sendRawTransactionSync") == 1
        assert not method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("origin", [ORIGIN, None])
    async def test_a_challenge_for_other_terms_to_the_same_recipient_never_withdraws_again(
        self, origin: str | None
    ) -> None:
        calls: list[str] = []
        method = self.stalled(calls, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        changed, _ = await issue(server, amount="2")
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        # The retry's Challenge asks for another amount, but pays the same recipient the
        # first withdrawal may already have paid.
        error = await error_of(method.create_credential(changed, origin=origin))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert not error.redeemed_late
        assert (error.sender_tags != ()) == (origin is not None)
        assert calls.count("eth_sendRawTransactionSync") == 1
        # Retrying the first Challenge still resumes its withdrawal.
        assert method._find_zone_withdrawal(first, 3) is not None  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("active", [True, False])
    async def test_pending_withdrawal_blocks_tempo_fallback(self, active: bool) -> None:
        calls: list[str] = []
        method = self.stalled(calls, lambda: False)
        first, _ = await issue(setup(zones=[3]))
        changed, _ = await issue(setup(), amount="2")
        details = dict(changed.request["methodDetails"])
        details.pop("zones", None)
        changed = replace(changed, request={**changed.request, "methodDetails": details})
        for offer in (first, changed):
            if offer is changed and active:
                _, state = next(iter(method._zone_withdrawals.values()))  # pyright: ignore[reportPrivateUsage]
                state.wanted = lambda: True
            error = await error_of(method.create_credential(offer, origin=ORIGIN))
            assert isinstance(error, ZoneSettlementPendingError)
            assert error.challenge_id == first.id
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("paid", "known"), [(True, False), (False, False), (True, True)])
    async def test_tempo_fallback_reconciles_expired_withdrawal(
        self, monkeypatch: pytest.MonkeyPatch, paid: bool, known: bool
    ) -> None:
        calls: list[str] = []
        settled = False
        zone = replace(
            scripted_zone(calls, eth_sendRawTransactionSync=sent_receipt()), settlement_timeout=0
        )
        method = payer_method(
            zone, stalling_l1(lambda: settled, callback_success=lambda: paid, allow_pull=True)
        )
        first, _ = await issue(setup(zones=[3]))
        changed, _ = await issue(setup(), amount="2")
        details = dict(changed.request["methodDetails"])
        details.pop("zones", None)
        details["supportedModes"] = ["pull"]
        changed = replace(changed, request={**changed.request, "methodDetails": details})
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        self.past_redemption(monkeypatch, first)
        settled = True
        if known:
            # Another caller discovered settlement. Only the issuing origin can consume it.
            report = await error_of(method.create_credential(changed, origin=None))
            assert isinstance(report, ZoneSettlementPendingError)
            assert report.redeemed_late and not report.redeemable
            settled = False  # A second lookup would no longer find the event.
        if paid:
            error = await error_of(method.create_credential(changed, origin=ORIGIN))
            assert isinstance(error, ZoneSettlementPendingError)
            assert error.redeemed_late and not error.redeemable
        credential = await method.create_credential(changed, origin=ORIGIN)
        assert credential.challenge.id == changed.id
        assert credential.payload["type"] == "transaction"
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_other_terms_for_another_recipient_or_origin_pay_their_own(self) -> None:
        calls: list[str] = []
        method = self.stalled(calls, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        changed, _ = await issue(server, amount="2")
        error = await error_of(method.create_credential(changed, origin="https://other.example"))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == changed.id
        assert calls.count("eth_sendRawTransactionSync") == 2
        elsewhere, _ = await issue(server, amount="3")
        elsewhere = replace(
            elsewhere,
            id="other-recipient",
            request={**elsewhere.request, "recipient": "0x" + "33" * 20},
        )
        error = await error_of(method.create_credential(elsewhere, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == elsewhere.id
        assert calls.count("eth_sendRawTransactionSync") == 3

    @pytest.mark.asyncio
    async def test_other_terms_wait_for_an_unredeemable_withdrawal_to_be_resolved(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        changed, _ = await issue(server, amount="2")
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        self.past_redemption(monkeypatch, first)
        # Expiry doesn't prove the first withdrawal paid nothing.
        error = await error_of(method.create_credential(changed, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert calls.count("eth_sendRawTransactionSync") == 1
        # It settled: reported once to reconcile, then the changed terms pay afresh.
        settled = True
        error = await error_of(method.create_credential(changed, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert error.redeemed_late
        assert not error.redeemable
        credential = await method.create_credential(changed, origin=ORIGIN)
        assert credential.challenge.id == changed.id
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    async def test_other_terms_pay_once_an_unredeemable_withdrawal_bounced(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        outcomes = iter([False])
        method = self.stalled(calls, lambda: settled, lambda: next(outcomes, True))
        server = setup(zones=[3])
        first, _ = await issue(server)
        changed, _ = await issue(server, amount="2")
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        settled = True
        self.past_redemption(monkeypatch, first)
        credential = await method.create_credential(changed, origin=ORIGIN)
        assert credential.challenge.id == changed.id
        assert calls.count("eth_sendRawTransactionSync") == 2
        assert not method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    async def test_other_terms_for_another_route_of_the_same_recipient_pay_their_own(
        self,
    ) -> None:
        calls: list[str] = []
        method = self.stalled(calls, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        # Another resource of the same merchant is another payment, not a retry.
        other, _ = await issue(server, amount="2")
        other = replace(
            other,
            id="other-route",
            request={**other.request, "_mppx_scope": {"http_method": "GET", "resource": "/b"}},
        )
        error = await error_of(method.create_credential(other, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == other.id
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    async def test_other_terms_from_another_realm_pay_their_own_without_an_origin(
        self,
    ) -> None:
        calls: list[str] = []
        method = self.stalled(calls, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first)),
            ZoneSettlementPendingError,
        )
        # Another server's Challenge for the same route and recipient, with no origin to
        # tell them apart (as for MCP tool calls), is another payment, not a retry.
        other, _ = await issue(server, amount="2")
        other = replace(other, id="other-realm", realm="other.example")
        error = await error_of(method.create_credential(other))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == other.id
        assert calls.count("eth_sendRawTransactionSync") == 2
        # The same server's changed terms are still held back.
        changed, _ = await issue(server, amount="3")
        error = await error_of(method.create_credential(changed))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    async def test_an_unredeemable_withdrawal_not_yet_settled_holds_other_terms_back_until_resolved(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        method = self.stalled(calls, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        changed, _ = await issue(server, amount="2")
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        self.past_redemption(monkeypatch, first)
        ((_, state),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        # Quoting the changed terms' fee (which the authorize hook may then refuse) finds
        # it without starting its hold.
        assert await method.spending_fee(changed, origin=ORIGIN) == 0
        # It landed on the Zone but its settlement isn't found yet: it may still pay the
        # merchant, so the changed terms must wait for reconciliation.
        for _ in range(2):
            error = await error_of(method.create_credential(changed, origin=ORIGIN))
            assert isinstance(error, ZoneSettlementPendingError)
            assert error.challenge_id == first.id
        assert state.held_since is None
        assert calls.count("eth_sendRawTransactionSync") == 1
        later = time.time() + zone_lib.REDEMPTION_GRACE + 1
        monkeypatch.setattr(tempo_client, "time", SimpleNamespace(time=lambda: later))
        error = await error_of(method.create_credential(changed, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_landed_withdrawal_is_never_paid_twice_when_terms_change(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        changed, _ = await issue(server, amount="2")
        retried, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        self.past_redemption(monkeypatch, first)
        assert isinstance(
            await error_of(method.create_credential(changed, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        key = tempo_client._zone_withdrawal_key(first)  # pyright: ignore[reportPrivateUsage]
        _, state = method._zone_withdrawals[key]  # pyright: ignore[reportPrivateUsage]
        # A retry with the original terms still waits for the same withdrawal.
        for challenge in (first, retried, first):
            error = await error_of(method.create_credential(challenge, origin=ORIGIN))
            assert isinstance(error, ZoneSettlementPendingError)
            assert error.challenge_id == first.id
        assert key in method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]
        assert state.held_since is None
        assert calls.count("eth_sendRawTransactionSync") == 1
        # Once it settles, its terms are told so, with its sender tag, still unpaid again.
        settled = True
        error = await error_of(method.create_credential(retried, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert error.redeemed_late
        assert error.sender_tag is not None
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_an_originless_caller_with_other_terms_leaves_a_settlement_for_its_origin(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        changed, _ = await issue(server, amount="2")
        repriced, _ = await issue(server, amount="3")
        same, _ = await issue(server)
        again, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        self.past_redemption(monkeypatch, first)
        key = tempo_client._zone_withdrawal_key(first)  # pyright: ignore[reportPrivateUsage]
        _, state = method._zone_withdrawals[key]  # pyright: ignore[reportPrivateUsage]
        look_up = method._look_up_unredeemable_zone_withdrawal  # pyright: ignore[reportPrivateUsage]

        async def unreadable(challenge: Challenge, *_: Any) -> Any:
            raise PaymentOutcomeUnknownError(challenge, tempo_client.TransactionError("unreadable"))

        # A receipt it can't read starts no hold on the issuing origin's withdrawal.
        monkeypatch.setattr(method, "_look_up_unredeemable_zone_withdrawal", unreadable)
        error = await error_of(method.create_credential(changed))
        assert type(error) is ZoneSettlementPendingError
        assert error.sender_tag is None
        assert state.held_since is None
        monkeypatch.setattr(method, "_look_up_unredeemable_zone_withdrawal", look_up)
        settled = True
        create = method._create_zone_credential  # pyright: ignore[reportPrivateUsage]
        # Found settled with every caller gone: nobody was told, so nothing is recorded.
        error = await error_of(create(changed, 3, wanted=lambda: False))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.sender_tag is None
        assert not state.settled_found
        # Told it settled, untagged, while the withdrawal stays for its origin.
        error = await error_of(method.create_credential(changed))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert error.redeemed_late
        assert error.sender_tag is None
        assert key in method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]
        assert state.settled_found
        assert state.sender_tag is not None
        assert not state.settled_late
        assert state.held_since is None
        # Told once: the next such caller pays afresh rather than looking it up again.
        find = method._find_zone_withdrawal  # pyright: ignore[reportPrivateUsage]
        assert find(changed, 3) is None
        assert find(repriced, 3, origin="https://other.example.com") is None
        # Its own terms, newly issued from no or another origin, pay afresh too.
        assert find(same, 3) is None
        assert find(same, 3, origin=ORIGIN) == key
        # Selection looks it up for the request's origin too: a short-lived offer with its
        # terms stays payable from the Zone only for the issuing origin, whose credential
        # creation reports the settlement.
        short, _ = await issue(server, expires=iso(time.time() + 5))
        may_pay = method._zone_may_pay  # pyright: ignore[reportPrivateUsage]
        assert may_pay(short, origin=ORIGIN)
        assert not may_pay(short)
        assert not may_pay(short, origin="https://other.example.com")
        # Over HTTP, offer selection passes the request's origin on.
        client = tempo_client._client_method(method)  # pyright: ignore[reportPrivateUsage]
        assert client.can_handle_request is not None
        assert client.can_handle_challenge is not None
        seen: list[tuple[str | None, bool]] = []

        def spy(
            challenge: Challenge, *, origin: str | None = None, any_origin: bool = False
        ) -> bool:
            seen.append((origin, any_origin))
            return may_pay(challenge, origin=origin, any_origin=any_origin)

        monkeypatch.setattr(method, "_zone_may_pay", spy)
        assert client.can_handle_request(short, httpx.Request("GET", f"{ORIGIN}/paid"))
        # Without a request it counts for whichever origin asks; the runtime checks both.
        assert client.can_handle_challenge(short)
        assert seen == [(ORIGIN, False), (None, True)]
        assert may_pay(short, any_origin=True)
        monkeypatch.setattr(method, "_zone_may_pay", may_pay)
        assert key in method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]
        credential = await method.create_credential(again, origin="https://other.example.com")
        assert credential.challenge.id == again.id
        assert calls.count("eth_sendRawTransactionSync") == 2
        # Long after the other-terms hold, the issuing origin, even with other terms,
        # still learns it settled, with its kept sender tag and no new lookup, and never
        # withdraws again.
        tag = state.sender_tag
        later = time.time() + 10 * zone_lib.REDEMPTION_GRACE
        monkeypatch.setattr(time, "time", lambda: later)
        monkeypatch.setattr(method, "_look_up_unredeemable_zone_withdrawal", unreadable)
        error = await error_of(method.create_credential(repriced, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert error.sender_tag == tag
        assert key not in method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    async def test_a_settlement_found_with_other_terms_outlasts_an_earlier_hold(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        changed, _ = await issue(server, amount="2")
        same, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        self.past_redemption(monkeypatch, first)
        key = tempo_client._zone_withdrawal_key(first)  # pyright: ignore[reportPrivateUsage]
        _, state = method._zone_withdrawals[key]  # pyright: ignore[reportPrivateUsage]
        look_up = method._look_up_unredeemable_zone_withdrawal  # pyright: ignore[reportPrivateUsage]

        async def unreadable(challenge: Challenge, *_: Any) -> Any:
            raise PaymentOutcomeUnknownError(challenge, tempo_client.TransactionError("unreadable"))

        # An unreadable receipt leaves the withdrawal unresolved.
        monkeypatch.setattr(method, "_look_up_unredeemable_zone_withdrawal", unreadable)
        assert isinstance(
            await error_of(method.create_credential(retried, origin=ORIGIN)),
            PaymentOutcomeUnknownError,
        )
        assert state.held_since is None
        # A caller with other terms then finds it settled: its outcome is known, so the
        # hold no longer forgets it.
        monkeypatch.setattr(method, "_look_up_unredeemable_zone_withdrawal", look_up)
        settled = True
        error = await error_of(method.create_credential(changed))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.redeemed_late
        assert error.sender_tag is None
        assert state.settled_found
        assert state.held_since is None
        tag = state.sender_tag
        assert tag is not None
        # Long after the hold would have ended, its own terms, retried or newly issued,
        # still find it for the issuing origin, which learns its sender tag and never
        # withdraws again.
        later = time.time() + 10 * zone_lib.REDEMPTION_GRACE
        monkeypatch.setattr(time, "time", lambda: later)
        find = method._find_zone_withdrawal  # pyright: ignore[reportPrivateUsage]
        assert find(same, 3, origin=ORIGIN) == key
        state.held_since = later - zone_lib.REDEMPTION_GRACE - 1
        assert find(same, 3, origin=ORIGIN) == key
        monkeypatch.setattr(method, "_look_up_unredeemable_zone_withdrawal", unreadable)
        error = await error_of(method.create_credential(retried, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert error.sender_tag == tag
        assert key not in method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_settlement_with_no_known_origin_is_kept_only_for_the_hold(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        changed, _ = await issue(server, amount="2")
        same, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first)), ZoneSettlementPendingError
        )
        self.past_redemption(monkeypatch, first)
        key = tempo_client._zone_withdrawal_key(first)  # pyright: ignore[reportPrivateUsage]
        _, state = method._zone_withdrawals[key]  # pyright: ignore[reportPrivateUsage]
        settled = True
        # No caller can be its issuing origin, so a settlement found with other terms isn't
        # kept for one with no time limit.
        error = await error_of(method.create_credential(changed))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.redeemed_late
        assert not state.settled_found
        assert state.settled_late
        assert state.held_since is not None
        find = method._find_zone_withdrawal  # pyright: ignore[reportPrivateUsage]
        assert find(same, 3) is None
        assert key in method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]
        state.held_since -= zone_lib.REDEMPTION_GRACE + 1
        assert find(same, 3) is None
        assert key not in method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_other_terms_pay_their_own_while_a_caller_waits_on_an_unredeemable_one(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        method = self.stalled(calls, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        changed, _ = await issue(server, amount="2")
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        self.past_redemption(monkeypatch, first)
        ((_, state),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        # Its own caller still waits on it: another payment in flight, whose lookup and
        # report the changed terms never take over.
        state.wanted = lambda: True
        error = await error_of(method.create_credential(changed, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == changed.id
        assert not error.redeemed_late
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    async def test_other_terms_fail_closed_while_a_late_credential_may_be_redeemed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        method = self.stalled(calls, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        changed, _ = await issue(server, amount="2")
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        ((_, state),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        # Its credential was returned after its Challenge expired; the server may still
        # accept or refuse it.
        tag = "0x" + "ab" * 32
        state.redeemed_late = True
        state.sender_tag = tag
        for origin, tags in ((ORIGIN, (tag,)), (None, ())):
            error = await error_of(method.create_credential(changed, origin=origin))
            assert isinstance(error, ZoneSettlementPendingError)
            assert error.challenge_id == first.id
            assert error.redeemed_late
            assert error.sender_tags == tags
        assert calls.count("eth_sendRawTransactionSync") == 1
        # Once its redemption window ends, the changed terms pay their own.
        self.past_redemption(monkeypatch, first)
        error = await error_of(method.create_credential(changed, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == changed.id
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    async def test_other_terms_lookup_skips_what_cannot_be_the_same_payment(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        method = self.stalled(calls, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        changed, _ = await issue(server, amount="2")
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        find = method._find_zone_withdrawal  # pyright: ignore[reportPrivateUsage]
        # Unreadable terms still match by recipient and route, unless only its own terms
        # are asked for.
        unreadable = replace(changed, opaque="junk")  # pyright: ignore[reportArgumentType]
        with pytest.raises(ZoneSettlementPendingError):
            find(unreadable, 3, origin=ORIGIN)
        assert find(unreadable, 3, origin=ORIGIN, other_terms=False) is None
        # No recipient names nothing to pay twice.
        unnamed = replace(changed, request={**changed.request, "recipient": None})
        assert find(unnamed, 3, origin=ORIGIN) is None
        ((_, state),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        # An unresolved withdrawal still blocks after the redemption window.
        self.past_redemption(monkeypatch, first)
        state.held_since = time.time() - zone_lib.REDEMPTION_GRACE - 1
        assert find(changed, 3, origin=ORIGIN) is not None
        # Never sent, it moved nothing.
        state.held_since = None
        state.sent = False
        assert find(changed, 3, origin=ORIGIN) is None

    @pytest.mark.asyncio
    async def test_selection_never_counts_a_withdrawal_for_other_terms(self) -> None:
        calls: list[str] = []
        method = self.stalled(calls, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        # Too close to expiry for a fresh withdrawal: the first one, for other terms,
        # doesn't make it payable from the Zone.
        changed, _ = await issue(server, amount="2", expires=iso(time.time() + 5))
        assert not method._zone_may_pay(changed)  # pyright: ignore[reportPrivateUsage]
        retried, _ = await issue(server, expires=iso(time.time() + 5))
        assert method._zone_may_pay(retried)  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    async def test_a_bounce_past_the_grace_fails_when_the_new_challenge_cannot_settle(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled, lambda: False)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        settled = True
        self.past_redemption(monkeypatch, first)
        monkeypatch.setattr(tempo_client, "_zone_settles_before_expiry", lambda *_: False)
        error = await error_of(method.create_credential(retried, origin=ORIGIN))
        assert isinstance(error, ZoneWithdrawalBouncedError)
        assert error.challenge_id == first.id
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_an_unsent_withdrawal_past_the_grace_does_not_block_a_new_challenge(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        # As if its transaction was never sent: its validity ended with its Challenge.
        ((_, state),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        state.sent = False
        self.past_redemption(monkeypatch, first)
        settled = True
        credential = await method.create_credential(retried, origin=ORIGIN)
        assert credential.challenge.id == retried.id

    @pytest.mark.asyncio
    async def test_a_resuming_challenge_is_not_blocked_by_an_older_unresolved_withdrawal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        older, _ = await issue(server)
        first, _ = await issue(server, amount="2")
        retried, _ = await issue(server, amount="2")
        # Issued by another origin, so its withdrawal doesn't hold back the other terms.
        for challenge, origin in (
            (older, "https://other.example"),
            (first, ORIGIN),
            (retried, ORIGIN),
        ):
            assert isinstance(
                await error_of(method.create_credential(challenge, origin=origin)),
                ZoneSettlementPendingError,
            )
        assert calls.count("eth_sendRawTransactionSync") == 2
        withdrawals = method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]
        (_, older_state), (_, state) = withdrawals.values()
        assert retried.id in state.resumed_by
        # An older withdrawal with the same terms whose outcome is unknown past the grace.
        older_state.terms = state.terms
        self.past_redemption(monkeypatch, older)
        settled = True
        credential = await method.create_credential(retried, origin=ORIGIN)
        assert credential.challenge.id == first.id
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    async def test_a_late_credential_is_returned_only_for_its_own_challenge(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        settled = True
        expired = {first.expires}
        monkeypatch.setattr(
            tempo_client, "_zone_challenge_expired", lambda expires: expires in expired
        )
        late = await method.create_credential(first, origin=ORIGIN)
        assert late.challenge.id == first.id
        # Its server may have redeemed or refused it, so another Challenge with the same
        # terms neither gets it nor withdraws again while its outcome is unresolved.
        error = await error_of(method.create_credential(retried, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert error.sender_tag == late.payload["senderTag"]
        assert str(late.payload["senderTag"]) in str(error)
        assert error.redeemed_late
        assert "settled, and its credential was returned after" in str(error)
        # A retry of its own Challenge gets the same credential again.
        assert (await method.create_credential(first, origin=ORIGIN)).payload == late.payload
        assert calls.count("eth_sendRawTransactionSync") == 1
        # Past its redemption window no server accepts it, so it no longer blocks.
        self.past_redemption(monkeypatch, first)
        credential = await method.create_credential(retried, origin=ORIGIN)
        assert credential.challenge.id == retried.id
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize("origin", ["https://other.example", None])
    async def test_a_bounce_past_the_grace_lets_any_origin_pay(
        self, monkeypatch: pytest.MonkeyPatch, origin: str | None
    ) -> None:
        calls: list[str] = []
        settled = False
        outcomes = iter([False])
        method = self.stalled(calls, lambda: settled, lambda: next(outcomes, True))
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        settled = True
        self.past_redemption(monkeypatch, first)
        # A bounce paid nothing, so the withdrawal no longer blocks the terms.
        credential = await method.create_credential(retried, origin=origin)
        assert credential.challenge.id == retried.id
        assert calls.count("eth_sendRawTransactionSync") == 2
        assert not method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    async def test_a_settlement_past_the_grace_reaches_another_origin_without_its_tag(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        settled = True
        self.past_redemption(monkeypatch, first)
        error = await error_of(method.create_credential(retried, origin="https://other.example"))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert error.redeemed_late
        assert error.sender_tag is None
        assert not error.redeemable
        # Kept, untagged, for the origin that issued it.
        assert len(method._zone_withdrawals) == 1  # pyright: ignore[reportPrivateUsage]
        credential = await method.create_credential(retried, origin="https://other.example")
        assert credential.challenge.id == retried.id
        assert calls.count("eth_sendRawTransactionSync") == 2
        # The issuing origin learns its sender tag once, and paying it never sends again.
        third, _ = await issue(server)
        error = await error_of(method.create_credential(third, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert error.redeemed_late
        assert not error.redeemable
        assert error.sender_tag is not None
        assert calls.count("eth_sendRawTransactionSync") == 2
        assert not any(  # pyright: ignore[reportPrivateUsage]
            state.challenge is first for _, state in method._zone_withdrawals.values()
        )

    @staticmethod
    def interrupted(calls: list[str], sending: asyncio.Event) -> Zone:
        """A Zone whose first send never answers; its receipt is still readable."""
        sends = 0

        async def handle(method: str, params: list[Any]) -> dict[str, Any]:
            nonlocal sends
            calls.append(method)
            if method == "eth_sendRawTransactionSync":
                sends += 1
                if sends == 1:
                    sending.set()
                    await asyncio.Event().wait()
                return {"result": sent_receipt()}
            if method == "eth_getTransactionReceipt":
                return {"result": sent_receipt()}
            if method == "eth_call":
                return {"result": "0x" + "00" * 32}
            if method == "eth_chainId":
                return {"result": hex(1_424_310_003)}
            return {"result": "0x1"}

        return replace(
            Zone(
                rpc_url="https://zone.test",
                chain_id=1_424_310_003,
                http_client=zone_rpc_client(handle),
            ),
            settlement_timeout=0,
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bounced", [False, True])
    @pytest.mark.parametrize("origin", [ORIGIN, "https://other.example", None])
    async def test_a_withdrawal_cancelled_after_it_was_sent_is_settled_past_the_grace(
        self, monkeypatch: pytest.MonkeyPatch, bounced: bool, origin: str | None
    ) -> None:
        calls: list[str] = []
        sending = asyncio.Event()
        outcomes = iter([not bounced])
        method = payer_method(
            self.interrupted(calls, sending),
            stalling_l1(lambda: True, callback_success=lambda: next(outcomes, True)),
        )
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        caller = asyncio.ensure_future(method.create_credential(first, origin=ORIGIN))
        await sending.wait()
        # Cancel the shared withdrawal itself, as asyncio.run() does at shutdown.
        ((task, _),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        task.cancel()
        await error_of(caller)
        self.past_redemption(monkeypatch, first)
        if bounced:
            # It paid nothing, so the new Challenge pays.
            credential = await method.create_credential(retried, origin=origin)
            assert credential.challenge.id == retried.id
            assert calls.count("eth_sendRawTransactionSync") == 2
        else:
            error = await error_of(method.create_credential(retried, origin=origin))
            assert isinstance(error, ZoneSettlementPendingError)
            assert error.challenge_id == first.id
            assert error.redeemed_late
            assert (error.sender_tag is not None) == (origin == ORIGIN)
            assert calls.count("eth_sendRawTransactionSync") == 1
        assert "eth_getTransactionReceipt" in calls
        # A settlement another origin found stays kept for the origin that issued it.
        assert bool(method._zone_withdrawals) == (  # pyright: ignore[reportPrivateUsage]
            not bounced and origin != ORIGIN
        )

    @staticmethod
    def interrupted_with(calls: list[str], sending: asyncio.Event, receipt: Any) -> Zone:
        """A Zone whose first send never answers; its receipt lookup answers receipt, and
        its latest block is past every transaction's valid_before."""
        sends = 0

        async def handle(method: str, params: list[Any]) -> dict[str, Any]:
            nonlocal sends
            calls.append(method)
            if method == "eth_sendRawTransactionSync":
                sends += 1
                if sends == 1:
                    sending.set()
                    await asyncio.Event().wait()
                return {"result": sent_receipt()}
            if method == "eth_getTransactionReceipt":
                if isinstance(receipt, dict) and "error" in receipt:
                    return dict[str, Any](receipt)
                return {"result": receipt}
            if method == "eth_getBlockByNumber":
                return {"result": {"number": "0x1", "timestamp": hex(int(time.time()) + 86_400)}}
            if method == "eth_call":
                return {"result": "0x" + "00" * 32}
            if method == "eth_chainId":
                return {"result": hex(1_424_310_003)}
            return {"result": "0x1"}

        return replace(
            Zone(
                rpc_url="https://zone.test",
                chain_id=1_424_310_003,
                http_client=zone_rpc_client(handle),
            ),
            settlement_timeout=0,
        )

    async def cancelled_after_send(
        self, monkeypatch: pytest.MonkeyPatch, receipt: Any
    ) -> tuple[Any, list[str], Challenge, Challenge]:
        """A withdrawal for the first Challenge, sent and then cancelled, past its grace."""
        calls: list[str] = []
        sending = asyncio.Event()
        method = payer_method(self.interrupted_with(calls, sending, receipt), settled_l1())
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        caller = asyncio.ensure_future(method.create_credential(first, origin=ORIGIN))
        await sending.wait()
        ((task, _),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        task.cancel()
        await error_of(caller)
        self.past_redemption(monkeypatch, first)
        return method, calls, first, retried

    @pytest.mark.asyncio
    async def test_a_reverted_withdrawal_cancelled_after_it_was_sent_is_forgotten(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        reverted = {**sent_receipt(), "status": "0x0"}
        method, calls, _, retried = await self.cancelled_after_send(monkeypatch, reverted)
        credential = await method.create_credential(retried, origin=ORIGIN)
        assert credential.challenge.id == retried.id
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "case", ["absent", "included", "gap", "redacted", "early", "changed", "fork", "long"]
    )
    async def test_only_complete_finalized_history_releases_a_missing_receipt(
        self, monkeypatch: pytest.MonkeyPatch, case: str
    ) -> None:
        original = tempo_client._rpc_call
        tx_hash = ""
        valid_before = 0

        async def rpc(url: str, method: str, params: list[Any], **kwargs: Any) -> Any:
            if url == "https://zone.test":
                if method == "eth_getBlockByNumber":
                    if not tx_hash:
                        return {"number": "0x1", "hash": TAG_A}
                    if case in ("fork", "long"):
                        # The expiry block alone does not prove the chain is canonical.
                        if params[0] == "finalized":
                            return {"number": "0x22", "hash": TAG_B}
                        number = int(params[0], 16)
                        return {
                            "number": hex(number),
                            "hash": TAG_B
                            if number == 34 and case == "long"
                            else f"0x{number:064x}",
                            "parentHash": TAG_A if number == 2 else f"0x{number - 1:064x}",
                            "timestamp": hex(valid_before + number),
                            "transactions": [],
                        }
                    return {
                        "number": "0x2",
                        "hash": TAG_B,
                        "parentHash": TAG_B if case == "gap" else TAG_A,
                        "timestamp": hex(valid_before - int(case == "early")),
                        "transactions": [tx_hash] if case == "included" else [],
                    }
                if method == "eth_getBlockTransactionCountByHash":
                    return "0x1" if case in ("included", "redacted") else "0x0"
            return await original(url, method, params, **kwargs)

        monkeypatch.setattr(tempo_client, "_rpc_call", rpc)
        method, calls, _, retried = await self.cancelled_after_send(monkeypatch, None)
        ((_, state),) = method._zone_withdrawals.values()
        assert state.checked_block == (1, TAG_A)
        tx_hash = state.tx_hash
        valid_before = state.valid_before
        assert tx_hash and valid_before
        if case == "changed":
            retried = replace(retried, request={**retried.request, "amount": "2000000"})
        if case in ("fork", "long"):
            error = await error_of(method.create_credential(retried, origin=ORIGIN))
            assert isinstance(error, PaymentOutcomeUnknownError)
            assert calls.count("eth_sendRawTransactionSync") == 1
            assert state.checked_block == (1, TAG_A)
            assert state.exclusion_scan is not None
        if case in ("absent", "changed", "long"):
            credential = await method.create_credential(retried, origin=ORIGIN)
            assert credential.challenge.id == retried.id
            assert calls.count("eth_sendRawTransactionSync") == 2
        else:
            error = await error_of(method.create_credential(retried, origin=ORIGIN))
            assert isinstance(error, PaymentOutcomeUnknownError)
            assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("case", ["canonical", "fork", "unsupported", "missing"])
    async def test_delayed_retry_checks_expiry_against_finalized_history(
        self, monkeypatch: pytest.MonkeyPatch, case: str
    ) -> None:
        original = tempo_client._rpc_call
        expiry = 0
        heights: list[int] = []
        intermediate = "0x" + "cc" * 32

        async def rpc(url: str, method: str, params: list[Any], **kwargs: Any) -> Any:
            if url == "https://zone.test":
                if method == "eth_getBlockByNumber":
                    if params[0] == "finalized":
                        return (
                            {"number": hex(9000), "hash": TAG_B}
                            if expiry
                            else {"number": "0x1", "hash": TAG_A}
                        )
                    height = int(params[0], 16)
                    heights.append(height)
                    return {
                        "number": hex(height),
                        "hash": f"0x{height:064x}",
                        "parentHash": TAG_A if height == 2 else f"0x{height - 1:064x}",
                        "transactions": [],
                        "timestamp": hex(expiry),
                    }
                if method == "eth_getBlockTransactionCountByHash":
                    return "0x0"
                if method == "eth_getCode":
                    return "0x" if case == "unsupported" else tempo_client._HISTORY_CODE
                if method == "eth_getStorageAt":
                    if params[1] == hex(9000 - 8191):
                        assert params[2] == {"blockHash": TAG_B, "requireCanonical": True}
                        return intermediate
                    assert params[1:] == [
                        "0x2",
                        {"blockHash": intermediate, "requireCanonical": True},
                    ]
                    if case == "missing":
                        raise ValueError("no state")
                    return TAG_A if case == "fork" else f"0x{2:064x}"
            return await original(url, method, params, **kwargs)

        monkeypatch.setattr(tempo_client, "_rpc_call", rpc)
        method, calls, _, retried = await self.cancelled_after_send(monkeypatch, None)
        ((_, state),) = method._zone_withdrawals.values()
        assert state.valid_before
        expiry = state.valid_before
        if case == "canonical":
            credential = await method.create_credential(retried, origin=ORIGIN)
            assert credential.challenge.id == retried.id
            assert heights == [2]
            assert calls.count("eth_sendRawTransactionSync") == 2
        else:
            error = await error_of(method.create_credential(retried, origin=ORIGIN))
            assert isinstance(error, PaymentOutcomeUnknownError)
            assert calls.count("eth_sendRawTransactionSync") == 1
            assert len(heights) == 32

    @pytest.mark.asyncio
    async def test_no_receipt_past_its_valid_before_fails_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        method, calls, _, retried = await self.cancelled_after_send(monkeypatch, None)
        # Past the transaction's valid_before, with a Zone tip past it too: the node
        # answering for its receipt may still lag behind the block that included it.
        now = time.time() + 86_400
        monkeypatch.setattr(tempo_client, "time", SimpleNamespace(time=lambda: now))
        error = await error_of(method.create_credential(retried, origin=ORIGIN))
        assert isinstance(error, PaymentOutcomeUnknownError)
        # A retry still fails closed even after the transaction expires.
        error = await error_of(method.create_credential(retried, origin=ORIGIN))
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert calls.count("eth_sendRawTransactionSync") == 1
        ((_, state),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        assert state.held_since is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("resumed", [False, True])
    async def test_unknown_send_keeps_blocking_after_the_grace(
        self, monkeypatch: pytest.MonkeyPatch, resumed: bool
    ) -> None:
        method, calls, _, retried = await self.cancelled_after_send(monkeypatch, None)
        ((_, state),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        if resumed:
            state.resumed_by.add(retried.id)
        error = await error_of(method.create_credential(retried, origin=ORIGIN))
        assert isinstance(error, PaymentOutcomeUnknownError)
        later = time.time() + zone_lib.REDEMPTION_GRACE + 1
        monkeypatch.setattr(tempo_client, "time", SimpleNamespace(time=lambda: later))
        error = await error_of(method.create_credential(retried, origin=ORIGIN))
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("receipt", ["settled", "reverted", "pending"])
    async def test_a_send_still_waiting_past_the_grace_is_read_by_its_hash(
        self, monkeypatch: pytest.MonkeyPatch, receipt: str
    ) -> None:
        calls: list[str] = []
        sending = asyncio.Event()
        answer = {
            "settled": sent_receipt(),
            "reverted": {**sent_receipt(), "status": "0x0"},
            "pending": None,
        }[receipt]
        method = payer_method(self.interrupted_with(calls, sending, answer), settled_l1())
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        caller = asyncio.ensure_future(method.create_credential(first, origin=ORIGIN))
        await sending.wait()
        # The caller stops waiting; the send itself never answers.
        ((task, _),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        caller.cancel()
        await error_of(caller)
        assert not task.done()
        self.past_redemption(monkeypatch, first)
        monkeypatch.setattr(tempo_client, "_ZONE_LATE_TAG_LOOKUP", 0.05)
        try:
            if receipt == "reverted":
                # It moved nothing, so the new Challenge pays.
                credential = await asyncio.wait_for(
                    method.create_credential(retried, origin=ORIGIN), 5
                )
                assert credential.challenge.id == retried.id
                assert calls.count("eth_sendRawTransactionSync") == 2
                return
            error = await asyncio.wait_for(
                error_of(method.create_credential(retried, origin=ORIGIN)), 5
            )
            assert calls.count("eth_sendRawTransactionSync") == 1
            assert "eth_getTransactionReceipt" in calls
            if receipt == "settled":
                assert isinstance(error, ZoneSettlementPendingError)
                assert error.challenge_id == first.id
                assert error.redeemed_late
                assert error.sender_tag is not None
                assert not method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]
            else:
                assert isinstance(error, PaymentOutcomeUnknownError)
                assert len(method._zone_withdrawals) == 1  # pyright: ignore[reportPrivateUsage]
        finally:
            task.cancel()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "receipt",
        [
            None,
            {"error": {"code": -32000, "message": "unavailable"}},
            "0xbad",
            {"status": "0x1", "transactionHash": "0x" + "cd" * 32, "logs": []},
        ],
        ids=["pending", "rpc-error", "not-a-receipt", "no-event-or-block"],
    )
    @pytest.mark.parametrize("origin", [ORIGIN, "https://other.example"])
    async def test_an_unreadable_receipt_past_the_grace_fails_closed(
        self, monkeypatch: pytest.MonkeyPatch, receipt: Any, origin: str
    ) -> None:
        method, calls, first, retried = await self.cancelled_after_send(monkeypatch, receipt)
        error = await error_of(method.create_credential(retried, origin=origin))
        if origin == ORIGIN:
            assert isinstance(error, PaymentOutcomeUnknownError)
        else:
            # Another origin learns nothing of the transaction.
            assert type(error) is ZoneSettlementPendingError
            assert error.challenge_id == first.id
            assert error.sender_tag is None
        assert calls.count("eth_sendRawTransactionSync") == 1
        assert len(method._zone_withdrawals) == 1  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    async def test_a_withdrawal_whose_sender_was_lost_fails_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        method, calls, _, retried = await self.cancelled_after_send(monkeypatch, sent_receipt())
        ((_, state),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        state.sender = None
        error = await error_of(method.create_credential(retried, origin=ORIGIN))
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_concurrent_callers_report_a_late_settlement_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        third, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        settled = True
        self.past_redemption(monkeypatch, first)
        # Two new Challenges for the same terms, so their calls aren't joined.
        results = await asyncio.gather(
            method.create_credential(retried, origin=ORIGIN),
            method.create_credential(third, origin=ORIGIN),
            return_exceptions=True,
        )
        reports = [
            result
            for result in results
            if isinstance(result, ZoneSettlementPendingError) and result.redeemed_late
        ]
        assert len(reports) == 1
        assert reports[0].sender_tag is not None
        # The other caller pays afresh, as it would after the report.
        (credential,) = [result for result in results if isinstance(result, Credential)]
        assert credential.challenge.id in (retried.id, third.id)
        assert calls.count("eth_sendRawTransactionSync") == 2

    @pytest.mark.asyncio
    async def test_a_late_settlement_its_own_challenge_cannot_pay_afresh_is_reported_untagged(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        settled = True
        self.past_redemption(monkeypatch, first)
        error = await error_of(method.create_credential(first, origin="https://other.example"))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.sender_tag is None
        # Reported once; the same Challenge can't pay afresh, so it is reported again
        # without its tag.
        error = await error_of(method.create_credential(first, origin="https://other.example"))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.redeemed_late
        assert not error.redeemable
        assert error.sender_tag is None
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("origin", ["https://other.example", None])
    async def test_a_resumed_challenge_of_a_late_settlement_kept_for_its_origin_pays_nothing(
        self, monkeypatch: pytest.MonkeyPatch, origin: str | None
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        third, _ = await issue(server)
        for challenge in (first, retried):
            assert isinstance(
                await error_of(method.create_credential(challenge, origin=ORIGIN)),
                ZoneSettlementPendingError,
            )
        settled = True
        self.past_redemption(monkeypatch, first)
        # Another origin finds it settled: it is kept for the origin that issued it.
        found = await error_of(method.create_credential(third, origin="https://other.example"))
        assert isinstance(found, ZoneSettlementPendingError)
        assert found.sender_tag is None
        # The Challenge that resumed it, from another (or an unknown) origin, is told it
        # settled and pays nothing again.
        error = await error_of(method.create_credential(retried, origin=origin))
        assert type(error) is ZoneSettlementPendingError
        assert error.challenge_id == first.id
        assert error.redeemed_late
        assert not error.redeemable
        assert error.sender_tag is None
        assert calls.count("eth_sendRawTransactionSync") == 1
        # The issuing origin still learns its sender tag.
        error = await error_of(method.create_credential(retried, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.sender_tag is not None
        assert not method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    async def test_a_late_settlement_found_with_no_caller_left_is_kept_for_the_next(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        third, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        settled = True
        self.past_redemption(monkeypatch, first)
        # Its lookup finds it settled once nobody waits on the report any more.
        pay = method._create_zone_credential  # pyright: ignore[reportPrivateUsage]
        error = await error_of(pay(retried, ZONE_ID, origin=ORIGIN, wanted=lambda: False))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.sender_tag is None
        ((_, state),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        assert state.settled_late
        # Kept for the next caller of the issuing origin, which learns its sender tag.
        error = await error_of(pay(third, ZONE_ID, origin=ORIGIN, wanted=lambda: False))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.sender_tag is None
        assert method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]
        error = await error_of(method.create_credential(third, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.redeemed_late
        assert not error.redeemable
        assert error.sender_tag is not None
        assert not method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_late_settlement_kept_for_its_origin_reaches_changed_terms_from_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        changed, _ = await issue(server, amount="2")
        assert isinstance(
            await error_of(method.create_credential(first, origin=ORIGIN)),
            ZoneSettlementPendingError,
        )
        settled = True
        self.past_redemption(monkeypatch, first)
        pay = method._create_zone_credential  # pyright: ignore[reportPrivateUsage]
        error = await error_of(pay(retried, ZONE_ID, origin=ORIGIN, wanted=lambda: False))
        assert isinstance(error, ZoneSettlementPendingError)
        ((_, state),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        assert state.settled_late
        # Another (or an unknown) origin's changed terms never learn its sender tag.
        lookup = method._other_terms_zone_withdrawal  # pyright: ignore[reportPrivateUsage]
        assert lookup(changed, ZONE_ID, None, None) is None
        assert lookup(changed, ZONE_ID, None, "https://other.example") is None
        # The issuing origin's changed terms get its kept report once, and withdraw
        # nothing before it.
        error = await error_of(method.create_credential(changed, origin=ORIGIN))
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge_id == first.id
        assert error.redeemed_late
        assert not error.redeemable
        assert error.sender_tag is not None
        assert not method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_nothing_is_sent_when_where_its_settlement_search_starts_is_unknown(
        self,
    ) -> None:
        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_chainId":
                return hex(MODERATO)
            raise RuntimeError(f"l1: {method}")

        calls: list[str] = []
        method = payer_method(
            scripted_zone(calls, eth_sendRawTransactionSync=sent_receipt()),
            rpc_client(tempo_l1),
        )
        issued = await zone_challenge([3])
        error = await error_of(method.create_credential(issued, origin=ORIGIN))
        assert isinstance(error, tempo_client.TransactionError)
        assert "eth_sendRawTransactionSync" not in calls
        # Nothing was sent, so a retry may pay.
        assert not method._zone_withdrawals  # pyright: ignore[reportPrivateUsage]

    @pytest.mark.asyncio
    async def test_the_settlement_search_start_is_pinned_as_the_withdrawal_is_sent(
        self,
    ) -> None:
        calls: list[str] = []
        sending = asyncio.Event()
        method = payer_method(self.interrupted(calls, sending), settled_l1())
        server = setup(zones=[3])
        first, _ = await issue(server)
        caller = asyncio.ensure_future(method.create_credential(first, origin=ORIGIN))
        await sending.wait()
        ((_, state),) = method._zone_withdrawals.values()  # pyright: ignore[reportPrivateUsage]
        for _ in range(100):
            if state.search_from is not None:
                break
            await asyncio.sleep(0)
        # Pinned while the send is still waiting for its answer.
        assert state.search_from is not None
        assert not caller.done()
        caller.cancel()
        await error_of(caller)

    def test_an_unredeemable_late_settlement_says_to_reconcile(self) -> None:
        error = ZoneSettlementPendingError(
            challenge_id="abc",
            sender_tag=TAG_A,
            zone_id=3,
            redeemed_late=True,
            redeemable=False,
        )
        assert "Reconcile the payment by its sender tag" in str(error)
        assert ZoneSettlementPendingError(challenge_id="abc", zone_id=3).redeemable

    @pytest.mark.asyncio
    async def test_the_http_transport_reports_a_late_settlement_without_paying_again(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from mpp.client.transport import PaymentTransport

        calls: list[str] = []
        settled = False
        method = self.stalled(calls, lambda: settled)
        server = setup(zones=[3])
        first, _ = await issue(server)
        assert isinstance(
            await error_of(method.create_credential(first, origin=f"https://{REALM}")),
            ZoneSettlementPendingError,
        )
        settled = True
        self.past_redemption(monkeypatch, first)
        paid: list[httpx.Request] = []

        def respond(request: httpx.Request) -> httpx.Response:
            if "authorization" in request.headers:
                paid.append(request)
                return httpx.Response(200)
            return httpx.Response(
                402, headers={"WWW-Authenticate": first.to_www_authenticate(REALM)}
            )

        transport = PaymentTransport(
            [tempo_client._client_method(method)], inner=httpx.MockTransport(respond)
        )
        async with httpx.AsyncClient(transport=transport) as client:
            error = await error_of(client.get(f"https://{REALM}/paid"))
        # The settlement paid the merchant: it surfaces for reconciliation, and the
        # transport's resume never sends the withdrawal again.
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.redeemed_late
        assert not paid
        assert calls.count("eth_sendRawTransactionSync") == 1

    def test_terms_leave_out_the_id_expiry_and_issuance_nonces(self) -> None:
        base = Challenge(
            id="a",
            method="tempo",
            intent="charge",
            request={"amount": "1"},
            realm=REALM,
            expires="2099-01-01T00:00:00Z",
            opaque={"_mppx_nonce": "n1", "_mppx_scope": "GET /x"},
        )
        terms = tempo_client._zone_terms  # pyright: ignore[reportPrivateUsage]
        same = replace(
            base,
            id="b",
            expires="2099-01-02T00:00:00Z",
            opaque={"_mpp_nonce": "n2", "_mppx_scope": "GET /x"},
        )
        assert terms(base, 3) == terms(same, 3)
        assert terms(base, 3) != terms(base, 4)
        assert terms(base, 3) != terms(replace(base, opaque={"_mppx_scope": "GET /y"}), 3)
        assert terms(replace(base, opaque="junk"), 3) is None  # pyright: ignore[reportArgumentType]

    def test_terms_key_one_digest_in_every_form(self) -> None:
        encoded = base64.b64encode(hashlib.sha256(b"hello").digest()).decode()
        base = Challenge(
            id="a",
            method="tempo",
            intent="charge",
            request={"amount": "1"},
            realm=REALM,
            digest=f"sha-256={encoded}",
        )
        terms = tempo_client._zone_terms  # pyright: ignore[reportPrivateUsage]
        for form in (f"sha-256=:{encoded}:", f"sha-256=:{encoded.rstrip('=')}:"):
            assert terms(replace(base, id="b", digest=form), 3) == terms(base, 3)
        other = base64.b64encode(hashlib.sha256(b"other").digest()).decode()
        assert terms(replace(base, digest=f"sha-256=:{other}:"), 3) != terms(base, 3)

    def test_request_origin(self) -> None:
        origin = tempo_client._request_origin  # pyright: ignore[reportPrivateUsage]
        assert origin(httpx.Request("GET", "https://API.example.com/paid")) == ORIGIN
        assert origin(httpx.Request("GET", "http://localhost:8443/x")) == "http://localhost:8443"
        assert origin(None) is None

    def test_zone_withdrawal_key_ignores_the_unbound_description(self) -> None:
        key = tempo_client._zone_withdrawal_key  # pyright: ignore[reportPrivateUsage]
        issued = Challenge(
            id="zone",
            method="tempo",
            intent="charge",
            request={"amount": "1"},
            realm=REALM,
            description="caf\u00e9 \u2014",
        )
        parsed = Challenge.from_www_authenticate(issued.to_www_authenticate(REALM))
        assert parsed.description != issued.description
        assert key(parsed) == key(issued)
        assert key(replace(issued, realm="other.example.com")) != key(issued)


REDACTED_TX = "0x" + "cd" * 32
ZONE_BLOCK_9 = "0x" + "09" * 32
ZONE_BLOCK_10 = "0x" + "0a" * 32
# Where a reorg moves the withdrawal: block 11, whose parent is another block 10.
ZONE_BLOCK_10_FORK = "0x" + "1a" * 32
ZONE_BLOCK_11_FORK = "0x" + "1b" * 32
ZONE_BLOCKS = {
    ZONE_BLOCK_10: ("0xa", ZONE_BLOCK_9),
    ZONE_BLOCK_11_FORK: ("0xb", ZONE_BLOCK_10_FORK),
}


def block_header(block_hash: str) -> dict[str, Any]:
    """The header `eth_getBlockBy*` returns for a Zone block in `ZONE_BLOCKS`."""
    number, parent = ZONE_BLOCKS[block_hash]
    return {"hash": block_hash, "number": number, "parentHash": parent}


class TestSenderTagCandidates:
    """Sender tags derived from the outbox when a Zone RPC redacts its event (mppx)."""

    SENDER = "0x0000000000000000000000000000000000000001"
    TX = "0x" + "ab" * 32

    @staticmethod
    def client_with(
        before: int, after: int, header: dict[str, Any] | None = None
    ) -> httpx.AsyncClient:
        """A Zone whose outbox reports `before` at block 9 and `after` at block 10."""

        def handle(method: str, params: list[Any]) -> Any:
            if method == "eth_getBlockByNumber":
                assert params == ["0xa", False]
                return header or block_header(ZONE_BLOCK_10)
            if method == "eth_getBlockByHash":
                assert params == [ZONE_BLOCK_10, False]
                return header or block_header(ZONE_BLOCK_10)
            assert method == "eth_call"
            call, block = params
            assert call == {
                "to": zone_lib.ZONE_OUTBOX,
                "data": "0x" + zone_lib.LAST_FALLBACK_NONCE_SELECTOR,
            }
            # Both reads are pinned to a block hash (EIP-1898), never a height.
            assert block["requireCanonical"] is True
            return "0x" + f"{before if block['blockHash'] == ZONE_BLOCK_9 else after:064x}"

        return rpc_client(handle)

    async def candidates(
        self, before: int, after: int, header: dict[str, Any] | None = None
    ) -> tuple[str, ...]:
        return await zone_lib.sender_tag_candidates(
            "https://zone.test",
            block_number=10,
            sender=self.SENDER,
            transaction_hash=self.TX,
            client=self.client_with(before, after, header),
        )

    @pytest.mark.asyncio
    async def test_derives_one_tag_per_nonce_the_block_added(self) -> None:
        assert await self.candidates(4, 6) == (
            zone_lib.sender_tag(self.SENDER, self.TX, 5),
            zone_lib.sender_tag(self.SENDER, self.TX, 6),
        )

    @pytest.mark.asyncio
    async def test_derives_from_a_block_named_by_hash(self) -> None:
        tags = await zone_lib.sender_tag_candidates(
            "https://zone.test",
            block_hash=ZONE_BLOCK_10.upper().replace("0X", "0x"),
            sender=self.SENDER,
            transaction_hash=self.TX,
            client=self.client_with(4, 5),
        )
        assert tags == (zone_lib.sender_tag(self.SENDER, self.TX, 5),)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "header",
        [
            {"hash": ZONE_BLOCK_10, "number": "0xb", "parentHash": ZONE_BLOCK_9},
            {"hash": ZONE_BLOCK_10, "number": "0xa"},
            {"hash": "0x1", "number": "0xa", "parentHash": ZONE_BLOCK_9},
            {"hash": ZONE_BLOCK_10, "number": "zz", "parentHash": ZONE_BLOCK_9},
        ],
    )
    async def test_rejects_a_block_header_that_is_not_the_one_named(
        self, header: dict[str, Any]
    ) -> None:
        with pytest.raises(ValueError, match="no valid block") as raised:
            await self.candidates(4, 5, header)
        assert not isinstance(raised.value, zone_lib.SenderTagUnderivableError)

    @pytest.mark.asyncio
    async def test_rejects_an_unknown_block(self) -> None:
        def handle(method: str, params: list[Any]) -> Any:
            assert method == "eth_getBlockByHash"
            return None

        with pytest.raises(ValueError, match="no valid block"):
            await zone_lib.sender_tag_candidates(
                "https://zone.test",
                block_hash=ZONE_BLOCK_10,
                sender=self.SENDER,
                transaction_hash=self.TX,
                client=rpc_client(handle),
            )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("block", [{}, {"block_number": 10, "block_hash": ZONE_BLOCK_10}])
    async def test_needs_exactly_one_block(self, block: dict[str, Any]) -> None:
        with pytest.raises(ValueError, match="exactly one"):
            await zone_lib.sender_tag_candidates(
                "https://zone.test", sender=self.SENDER, transaction_hash=self.TX, **block
            )

    @pytest.mark.asyncio
    async def test_rejects_the_genesis_block(self) -> None:
        genesis = {"hash": ZONE_BLOCK_10, "number": "0x0", "parentHash": "0x" + "00" * 32}
        with pytest.raises(zone_lib.SenderTagUnderivableError, match="did not request"):
            await zone_lib.sender_tag_candidates(
                "https://zone.test",
                block_hash=ZONE_BLOCK_10,
                sender=self.SENDER,
                transaction_hash=self.TX,
                client=self.client_with(0, 1, genesis),
            )

    @pytest.mark.asyncio
    async def test_rejects_a_block_that_added_no_withdrawal(self) -> None:
        with pytest.raises(
            zone_lib.SenderTagUnderivableError, match="did not request a withdrawal"
        ):
            await self.candidates(4, 4)

    @pytest.mark.asyncio
    async def test_rejects_a_nonce_range_no_block_could_hold(self) -> None:
        with pytest.raises(zone_lib.SenderTagUnderivableError, match="more than 64"):
            await self.candidates(0, 2**63)

    @pytest.mark.asyncio
    async def test_a_failed_read_cancels_the_other(self) -> None:
        stalled = asyncio.Event()
        cancelled = asyncio.Event()

        async def handle(method: str, params: list[Any]) -> dict[str, Any]:
            if method == "eth_getBlockByNumber":
                return {"result": block_header(ZONE_BLOCK_10)}
            if params[1]["blockHash"] == ZONE_BLOCK_9:
                await stalled.wait()
                return {"error": {"code": -32000, "message": "read failed"}}
            stalled.set()
            try:
                await asyncio.sleep(3600)
            except asyncio.CancelledError:
                cancelled.set()
                raise
            raise AssertionError("unreachable")

        with pytest.raises(Exception, match="read failed"):
            await zone_lib.sender_tag_candidates(
                "https://zone.test",
                block_number=10,
                sender=self.SENDER,
                transaction_hash=self.TX,
                client=zone_rpc_client(handle),
            )
        # The other read ended with the derivation, not after it.
        assert cancelled.is_set()

    @pytest.mark.asyncio
    async def test_waits_for_any_of_several_sender_tags(self) -> None:
        queries: list[dict[str, Any]] = []

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_blockNumber":
                return "0x20"
            queries.append(params[0])
            return [processed_log(sender_tag=TAG_B)]

        settlement, tag = await zone_lib.wait_for_settled_withdrawal(
            "https://tempo.test",
            portal=PORTAL,
            sender_tags=[TAG_A, TAG_B],
            timeout=0,
            client=rpc_client(tempo_l1),
        )
        assert (settlement, tag) == (zone_lib.Settlement(SETTLEMENT_HASH, True), TAG_B)
        assert queries[0]["topics"][2] == [TAG_A, TAG_B]

    @pytest.mark.asyncio
    async def test_settlement_needs_a_sender_tag(self) -> None:
        with pytest.raises(ValueError, match="at least one sender tag"):
            await zone_lib.wait_for_settled_withdrawal(
                "https://tempo.test", portal=PORTAL, sender_tags=[]
            )

    @pytest.mark.asyncio
    async def test_times_out_naming_every_candidate(self) -> None:
        def tempo_l1(method: str, params: list[Any]) -> Any:
            # A log for another withdrawal is not a settlement of these.
            return "0x20" if method == "eth_blockNumber" else [processed_log(sender_tag=TAG_A)]

        with pytest.raises(TimeoutError, match=f"{TAG_B} or 0x"):
            await zone_lib.wait_for_settled_withdrawal(
                "https://tempo.test",
                portal=PORTAL,
                sender_tags=[TAG_B, "0x" + "c3" * 32],
                timeout=0,
                client=rpc_client(tempo_l1),
            )

    def test_pending_error_carries_every_candidate(self) -> None:
        several = ZoneSettlementPendingError(
            challenge_id="id", sender_tags=[TAG_A, TAG_B], zone_id=ZONE_ID
        )
        assert several.sender_tags == (TAG_A, TAG_B)
        assert several.sender_tag is None
        assert f"withdrawal with sender tag {TAG_A} or {TAG_B} for challenge" in str(several)
        one = ZoneSettlementPendingError(challenge_id="id", sender_tag=TAG_A, zone_id=ZONE_ID)
        assert (one.sender_tag, one.sender_tags) == (TAG_A, (TAG_A,))
        assert f"withdrawal {TAG_A} for challenge" in str(one)
        unread = ZoneSettlementPendingError(challenge_id="id", zone_id=ZONE_ID)
        assert (unread.sender_tag, unread.sender_tags) == (None, ())

    def test_pending_error_takes_a_bare_string_as_one_tag(self) -> None:
        error = ZoneSettlementPendingError(challenge_id="id", sender_tags=TAG_A, zone_id=ZONE_ID)
        assert (error.sender_tag, error.sender_tags) == (TAG_A, (TAG_A,))
        assert f"withdrawal {TAG_A} for challenge" in str(error)


def redacting_zone(
    calls: list[str],
    *,
    before: int = 4,
    after: int = 5,
    fail_reads: Callable[[], bool] = bool,
    stall_reads: Callable[[], bool] = bool,
    stall_receipts: Callable[[], bool] = bool,
    included_in: Callable[[], Any] = lambda: ZONE_BLOCK_10,
    reads: list[Any] | None = None,
    nonces: dict[str, int] | None = None,
) -> Zone:
    """A Zone RPC that leaves the outbox's event out of receipts, as production Zones do.

    The send's receipt names block 10. Its outbox reports `before` at block 9 and
    `after` at block 10 (`nonces` adds other blocks by hash); historical reads fail
    while `fail_reads()` and never answer while `stall_reads()`. A later receipt lookup
    names `included_in()`: a block hash, `None` for no receipt, or a whole receipt; it
    never answers while `stall_receipts()`.
    """
    outbox = {ZONE_BLOCK_9: before, ZONE_BLOCK_10: after, **(nonces or {})}

    async def handle(method: str, params: list[Any]) -> dict[str, Any]:
        calls.append(method)
        if method == "eth_call":
            call, block = params
            if block == "latest":
                return {"result": "0x" + "00" * 32}
            assert call["to"] == zone_lib.ZONE_OUTBOX
            assert block["requireCanonical"] is True
            if reads is not None:
                reads.append(block["blockHash"])
            if stall_reads():
                await asyncio.sleep(3600)
            if fail_reads():
                return {"error": {"code": -32000, "message": "read failed"}}
            return {"result": "0x" + f"{outbox[block['blockHash']]:064x}"}
        if method == "eth_getBlockByHash":
            return {"result": block_header(params[0])}
        if method == "eth_getTransactionReceipt":
            if stall_receipts():
                await asyncio.sleep(3600)
            included = included_in()
            if included is None or isinstance(included, dict):
                return {"result": included}
            return {
                "result": {
                    "status": "0x1",
                    "transactionHash": REDACTED_TX,
                    "blockHash": included,
                    "logs": [],
                }
            }
        if method == "eth_sendRawTransactionSync":
            return {
                "result": {
                    "status": "0x1",
                    "transactionHash": REDACTED_TX,
                    "blockHash": ZONE_BLOCK_10,
                    "blockNumber": "0xa",
                    "logs": [],
                }
            }
        return {"result": "0x1"}

    return Zone(
        rpc_url="https://zone.test", chain_id=1_424_310_003, http_client=zone_rpc_client(handle)
    )


class TestClientZoneRedactedOutbox:
    """Paying from a Zone whose RPC redacts the outbox's events (mppx#1284)."""

    @pytest.mark.asyncio
    async def test_pays_when_the_zone_rpc_redacts_outbox_logs(self) -> None:
        calls: list[str] = []
        queries: list[dict[str, Any]] = []
        reads: list[Any] = []
        expected_tag = zone_lib.sender_tag(PAYER.address, REDACTED_TX, 5)
        method = payer_method(
            redacting_zone(calls, reads=reads), stalling_l1(lambda: True, queries)
        )
        credential = await method.create_credential(await zone_challenge([3]))
        assert credential.payload["senderTag"] == expected_tag
        # The outbox is read at the receipt's block and its parent, by hash.
        assert sorted(reads) == [ZONE_BLOCK_9, ZONE_BLOCK_10]
        assert credential.payload["hash"] == SETTLEMENT_HASH
        assert queries[0]["topics"][2] == expected_tag
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_retries_a_failed_sender_tag_read_without_withdrawing_again(self) -> None:
        calls: list[str] = []
        failing = True
        method = payer_method(
            redacting_zone(calls, fail_reads=lambda: failing), stalling_l1(lambda: True)
        )
        issued = await zone_challenge([3])
        error = await error_of(method.create_credential(issued))
        # Resumable: the withdrawal was sent, so the error names its Challenge.
        assert isinstance(error, ZoneSettlementPendingError)
        assert error.challenge is issued
        assert error.sender_tags == ()
        assert isinstance(error.__cause__, tempo_client.TransactionError)
        assert "sender tag could not be read" in str(error.__cause__)
        assert REDACTED_TX in str(error.__cause__)
        assert error.__cause__.__cause__ is not None

        failing = False
        credential = await method.create_credential(issued)
        assert credential.challenge.id == issued.id
        assert credential.payload["senderTag"] == zone_lib.sender_tag(PAYER.address, REDACTED_TX, 5)
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_pending_error_carries_every_candidate_sender_tag(self) -> None:
        calls: list[str] = []
        queries: list[dict[str, Any]] = []
        settled = False
        zone = replace(redacting_zone(calls, before=4, after=6), settlement_timeout=0)
        method = payer_method(zone, stalling_l1(lambda: settled, queries))
        issued = await zone_challenge([3])
        candidates = (
            zone_lib.sender_tag(PAYER.address, REDACTED_TX, 5),
            zone_lib.sender_tag(PAYER.address, REDACTED_TX, 6),
        )
        pending = await error_of(method.create_credential(issued))
        assert isinstance(pending, ZoneSettlementPendingError)
        assert pending.sender_tags == candidates
        assert pending.sender_tag is None
        assert queries[0]["topics"][2] == list(candidates)

        settled = True
        credential = await method.create_credential(issued)
        # The Credential names the tag that settled, not just any candidate.
        assert credential.payload["senderTag"] == candidates[-1]
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_the_credential_names_the_candidate_that_settled(self) -> None:
        calls: list[str] = []
        method = payer_method(
            redacting_zone(calls, before=4, after=6), stalling_l1(lambda: True, settles=0)
        )
        credential = await method.create_credential(await zone_challenge([3]))
        assert credential.payload["senderTag"] == zone_lib.sender_tag(PAYER.address, REDACTED_TX, 5)

    @pytest.mark.asyncio
    async def test_a_withdrawal_moved_to_another_block_derives_its_tags_again(self) -> None:
        calls: list[str] = []
        reads: list[Any] = []
        settled = False
        included = ZONE_BLOCK_10
        zone = replace(
            redacting_zone(
                calls,
                before=4,
                after=6,
                included_in=lambda: included,
                reads=reads,
                nonces={ZONE_BLOCK_10_FORK: 7, ZONE_BLOCK_11_FORK: 8},
            ),
            settlement_timeout=0,
        )
        method = payer_method(zone, stalling_l1(lambda: settled))
        issued = await zone_challenge([3])
        pending = await error_of(method.create_credential(issued))
        assert isinstance(pending, ZoneSettlementPendingError)
        assert len(pending.sender_tags) == 2

        # A reorg moved the transaction to block 11 of another branch: the tags derived
        # from block 10 are dropped, and the retry derives them from the new block.
        included = ZONE_BLOCK_11_FORK
        reads.clear()
        settled = True
        credential = await method.create_credential(issued)
        assert credential.payload["senderTag"] == zone_lib.sender_tag(PAYER.address, REDACTED_TX, 8)
        assert sorted(reads) == [ZONE_BLOCK_10_FORK, ZONE_BLOCK_11_FORK]
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "lookup",
        [
            None,
            {"status": "0x1", "transactionHash": "0x" + "ee" * 32, "blockHash": ZONE_BLOCK_11_FORK},
            {"status": "0x0", "transactionHash": REDACTED_TX, "blockHash": ZONE_BLOCK_11_FORK},
            {"status": "0x1", "transactionHash": REDACTED_TX, "blockHash": "0x11"},
            "fail",
        ],
    )
    async def test_a_receipt_lookup_that_proves_nothing_keeps_the_block(self, lookup: Any) -> None:
        calls: list[str] = []
        reads: list[Any] = []
        settled = False

        def included_in() -> Any:
            if lookup == "fail":
                raise RuntimeError("lookup failed")
            return lookup

        zone = replace(
            redacting_zone(calls, before=4, after=6, included_in=included_in, reads=reads),
            settlement_timeout=0,
        )
        method = payer_method(zone, stalling_l1(lambda: settled))
        issued = await zone_challenge([3])
        pending = await error_of(method.create_credential(issued))
        assert isinstance(pending, ZoneSettlementPendingError)

        reads.clear()
        settled = True
        credential = await method.create_credential(issued)
        assert credential.payload["senderTag"] == pending.sender_tags[-1]
        # The kept tags still hold for the block, so the outbox isn't read again.
        assert reads == []
        assert "eth_getTransactionReceipt" in calls
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_receipt_with_no_block_hash_reports_the_transaction(self) -> None:
        calls: list[str] = []

        async def handle(method: str, params: list[Any]) -> dict[str, Any]:
            calls.append(method)
            if method == "eth_call":
                return {"result": "0x" + "00" * 32}
            if method == "eth_sendRawTransactionSync":
                return {
                    "result": {
                        "status": "0x1",
                        "transactionHash": REDACTED_TX,
                        "blockNumber": "0xa",
                        "logs": [],
                    }
                }
            return {"result": "0x1"}

        zone = Zone(
            rpc_url="https://zone.test",
            chain_id=1_424_310_003,
            http_client=zone_rpc_client(handle),
        )
        method = payer_method(zone, stalling_l1(lambda: True))
        error = await error_of(method.create_credential(await zone_challenge([3])))
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert error.transaction_hash == REDACTED_TX
        assert "names no block" in str(error.cause)

    @pytest.mark.asyncio
    async def test_the_http_transport_resumes_after_a_failed_sender_tag_read(self) -> None:
        from mpp.client.transport import PaymentTransport

        calls: list[str] = []
        reads = 0

        def fail_first_read() -> bool:
            nonlocal reads
            reads += 1
            return reads == 1

        method = payer_method(
            redacting_zone(calls, fail_reads=fail_first_read), stalling_l1(lambda: True)
        )
        issued = await zone_challenge([3])
        paid: list[httpx.Request] = []

        def respond(request: httpx.Request) -> httpx.Response:
            if "authorization" in request.headers:
                paid.append(request)
                return httpx.Response(200)
            return httpx.Response(
                402, headers={"WWW-Authenticate": issued.to_www_authenticate(REALM)}
            )

        transport = PaymentTransport(
            [tempo_client._client_method(method)], inner=httpx.MockTransport(respond)
        )
        async with httpx.AsyncClient(transport=transport) as client:
            response = await client.get(f"https://{REALM}/paid")
        assert response.status_code == 200
        assert len(paid) == 1
        credential = Credential.from_authorization(paid[0].headers["authorization"])
        assert credential.challenge.id == issued.id
        assert credential.payload["senderTag"] == zone_lib.sender_tag(PAYER.address, REDACTED_TX, 5)
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_an_outbox_naming_no_withdrawal_reports_the_transaction(self) -> None:
        calls: list[str] = []
        method = payer_method(redacting_zone(calls, before=4, after=4), stalling_l1(lambda: True))
        issued = await zone_challenge([3])
        error = await error_of(method.create_credential(issued))
        # Retrying reads the same outbox state, so the sent withdrawal is reported by its
        # hash rather than as a resumable read failure.
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert error.challenge is issued
        assert error.transaction_hash == REDACTED_TX
        assert isinstance(error.__cause__, zone_lib.SenderTagUnderivableError)
        again = await error_of(method.create_credential(issued))
        assert isinstance(again, PaymentOutcomeUnknownError)
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("scenario", ["resume", "missed", "lagging", "malformed"])
    async def test_retry_resumes_after_empty_pages_without_resending(self, scenario: str) -> None:
        missed = scenario in ("missed", "malformed")
        lagging = scenario == "lagging"
        calls: list[str] = []
        starts: list[int] = []
        latest = 10_000

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_chainId":
                return hex(MODERATO)
            if method == "eth_blockNumber":
                return hex(latest)
            if method == "eth_getLogs":
                starts.append(int(params[0]["fromBlock"], 16))
                if len(starts) == 3:
                    raise TimeoutError
                if len(starts) == 4 and scenario == "malformed":
                    return [{}]
                if len(starts) == 4 and not missed or len(starts) > 4 and starts[-1] == starts[0]:
                    return [processed_log(sender_tag=params[0]["topics"][2])]
                return []
            raise AssertionError(method)

        zone = replace(redacting_zone(calls), settlement_timeout=0)
        method = payer_method(zone, rpc_client(tempo_l1))
        issued = await zone_challenge([3])
        for height in (10_000, 30_000):
            latest = height
            assert isinstance(
                await error_of(method.create_credential(issued)), ZoneSettlementPendingError
            )
        if lagging:
            latest = starts[0] + 1
        if missed:
            # The provider returned an incomplete history on the first sweep.
            assert isinstance(
                await error_of(method.create_credential(issued)), ZoneSettlementPendingError
            )
        credential = await method.create_credential(issued)
        assert starts[3] == (starts[0] if lagging else starts[2] - 64)
        if missed:
            assert starts[-1] == starts[0]
        assert credential.payload["senderTag"] == zone_lib.sender_tag(PAYER.address, REDACTED_TX, 5)
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_concurrent_scan_cannot_restore_a_cleared_cursor(self) -> None:
        calls: list[str] = []
        starts: list[int] = []
        answers: list[Any] = []
        heights = [10_000]
        settled = False

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_chainId":
                return hex(MODERATO)
            if method == "eth_blockNumber":
                # The search start is pinned when the withdrawal is sent; the tip then moves.
                return hex(heights.pop(0) if heights else 30_000)
            if method == "eth_getLogs":
                starts.append(int(params[0]["fromBlock"], 16))
                if answers:
                    answer = answers.pop(0)
                    if isinstance(answer, BaseException):
                        raise answer
                    return answer
                if settled and starts[-1] == starts[0]:
                    return [processed_log(sender_tag=params[0]["topics"][2])]
                return []
            raise AssertionError(method)

        l1 = rpc_client(tempo_l1)
        original_post = l1.post
        scanning = asyncio.Event()
        release = asyncio.Event()
        gate = True

        async def gated_post(*args: Any, **kwargs: Any) -> httpx.Response:
            nonlocal gate
            if gate and kwargs["json"]["method"] == "eth_getLogs":
                gate = False
                scanning.set()
                await release.wait()
            return await original_post(*args, **kwargs)

        l1.post = gated_post  # type: ignore[method-assign]
        method = payer_method(replace(redacting_zone(calls), settlement_timeout=0), l1)
        server = setup(zones=[3])
        first, _ = await issue(server)
        retried, _ = await issue(server)
        # The first caller's scan pauses on its first page, and the caller gives up.
        caller = asyncio.ensure_future(pay_over_http(method, first))
        await scanning.wait()
        caller.cancel()
        assert isinstance(await error_of(caller), PaymentOutcomeUnknownError)
        # A retry under a new Challenge resumes the withdrawal, reads a malformed page
        # and clears the cursor.
        answers.append([{}])
        assert isinstance(
            await error_of(pay_over_http(method, retried)), ZoneSettlementPendingError
        )
        # The earlier scan then reads an empty first page and fails on the next one.
        answers.extend([[], TimeoutError()])
        release.set()
        for _ in range(50):
            await asyncio.sleep(0)
        assert not answers
        settled = True
        credential = await pay_over_http(method, retried)
        assert starts[-1] == starts[0]
        assert credential.payload["type"] == "zone"
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_scan_that_resets_a_stale_cursor_keeps_its_own_progress(self) -> None:
        calls: list[str] = []
        starts: list[int] = []
        latest = 10_000
        # Pages per attempt: the empty first sweep; two pages, then a failure; a lagging
        # RPC behind the cursor, one page, then a failure; the resumed retry.
        answers: list[Any] = [[], [], [], TimeoutError(), [], TimeoutError()]

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_chainId":
                return hex(MODERATO)
            if method == "eth_blockNumber":
                return hex(latest)
            if method == "eth_getLogs":
                starts.append(int(params[0]["fromBlock"], 16))
                if answers:
                    answer = answers.pop(0)
                    if isinstance(answer, BaseException):
                        raise answer
                    return answer
                return [processed_log(sender_tag=params[0]["topics"][2])]
            raise AssertionError(method)

        zone = replace(redacting_zone(calls), settlement_timeout=0)
        method = payer_method(zone, rpc_client(tempo_l1))
        issued = await zone_challenge([3])
        for height in (10_000, 40_000, 16_000):
            latest = height
            assert isinstance(
                await error_of(method.create_credential(issued)), ZoneSettlementPendingError
            )
        # The lagging scan reset the cursor, then covered its first page before failing.
        assert starts[4] == starts[0]
        credential = await method.create_credential(issued)
        assert starts[6] == starts[5] - 64
        assert credential.payload["senderTag"] == zone_lib.sender_tag(PAYER.address, REDACTED_TX, 5)
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_failed_sender_tag_read_pins_the_settlement_search(self) -> None:
        calls: list[str] = []
        queries: list[dict[str, Any]] = []
        failing = True
        latest = 10_000

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_chainId":
                return hex(MODERATO)
            if method == "eth_blockNumber":
                return hex(latest)
            if method == "eth_getLogs":
                queries.append(params[0])
                tag = params[0]["topics"][2]
                pinned = params[0]["fromBlock"] == hex(10_000 - zone_lib.LOOKBACK_BLOCKS)
                return [processed_log(sender_tag=tag)] if pinned else []
            raise AssertionError(method)

        zone = replace(redacting_zone(calls, fail_reads=lambda: failing), settlement_timeout=0)
        method = payer_method(zone, rpc_client(tempo_l1))
        issued = await zone_challenge([3])
        assert isinstance(
            await error_of(method.create_credential(issued)), ZoneSettlementPendingError
        )

        # Tempo moved past the lookback window before the tags could be read: the search
        # still starts where it would have when the read first failed.
        failing = False
        latest = 30_000
        credential = await method.create_credential(issued)
        assert queries[0]["fromBlock"] == hex(10_000 - zone_lib.LOOKBACK_BLOCKS)
        assert credential.payload["senderTag"] == zone_lib.sender_tag(PAYER.address, REDACTED_TX, 5)
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_slow_sender_tag_read_keeps_the_search_start_from_before_it(self) -> None:
        calls: list[str] = []
        queries: list[dict[str, Any]] = []
        latest = 10_000

        def tempo_moves_on() -> bool:
            # Tempo passes the lookback window while the Zone's outbox read is in flight.
            nonlocal latest
            latest = 30_000
            return False

        def tempo_l1(method: str, params: list[Any]) -> Any:
            if method == "eth_chainId":
                return hex(MODERATO)
            if method == "eth_blockNumber":
                return hex(latest)
            if method == "eth_getLogs":
                queries.append(params[0])
                tag = params[0]["topics"][2]
                # The settlement landed at the start of the window pinned before the read.
                pinned = params[0]["fromBlock"] == hex(10_000 - zone_lib.LOOKBACK_BLOCKS)
                return [processed_log(sender_tag=tag)] if pinned else []
            raise AssertionError(method)

        zone = replace(redacting_zone(calls, stall_reads=tempo_moves_on), settlement_timeout=0)
        method = payer_method(zone, rpc_client(tempo_l1))
        credential = await method.create_credential(await zone_challenge([3]))
        assert latest == 30_000
        assert queries[0]["fromBlock"] == hex(10_000 - zone_lib.LOOKBACK_BLOCKS)
        assert credential.payload["senderTag"] == zone_lib.sender_tag(PAYER.address, REDACTED_TX, 5)
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_retry_reuses_the_derived_sender_tags(self) -> None:
        calls: list[str] = []
        settled = False
        reads_fail = False
        zone = replace(
            redacting_zone(calls, before=4, after=6, fail_reads=lambda: reads_fail),
            settlement_timeout=0,
        )
        method = payer_method(zone, stalling_l1(lambda: settled))
        issued = await zone_challenge([3])
        pending = await error_of(method.create_credential(issued))
        assert isinstance(pending, ZoneSettlementPendingError)
        candidates = pending.sender_tags
        assert len(candidates) == 2

        # The Zone can no longer serve its history: the kept tags still find the settlement.
        reads_fail = True
        settled = True
        credential = await method.create_credential(issued)
        assert credential.payload["senderTag"] == candidates[-1]
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_stalled_receipt_lookup_keeps_the_derived_sender_tags(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        settled = False
        stalled = False
        zone = replace(
            redacting_zone(calls, before=4, after=6, stall_receipts=lambda: stalled),
            settlement_timeout=0,
        )
        method = payer_method(zone, stalling_l1(lambda: settled))
        issued = await zone_challenge([3])
        pending = await error_of(method.create_credential(issued))
        assert isinstance(pending, ZoneSettlementPendingError)
        candidates = pending.sender_tags
        assert len(candidates) == 2

        # The Zone's receipt lookup never answers within the derivation's deadline: the
        # retry falls back to the tags derived for the last known block.
        stalled = True
        settled = True
        monkeypatch.setattr(tempo_client, "_zone_time_left", lambda expires: 0.2)
        credential = await asyncio.wait_for(method.create_credential(issued), 5)
        assert credential.payload["senderTag"] == candidates[-1]
        assert "eth_getTransactionReceipt" in calls
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_stalled_sender_tag_read_stops_at_the_challenge_expiry(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        stalled = False
        method = payer_method(
            redacting_zone(calls, fail_reads=lambda: not stalled, stall_reads=lambda: stalled),
            stalling_l1(lambda: True),
        )
        issued = await zone_challenge([3])
        assert isinstance(
            await error_of(method.create_credential(issued)), ZoneSettlementPendingError
        )

        stalled = True
        monkeypatch.setattr(tempo_client, "_zone_time_left", lambda expires: 0.05)
        pending = await error_of(asyncio.wait_for(method.create_credential(issued), 5))
        assert isinstance(pending, ZoneSettlementPendingError)
        assert pending.challenge is issued
        assert isinstance(pending.__cause__, tempo_client.TransactionError)
        assert isinstance(pending.__cause__.__cause__, TimeoutError)
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_retry_past_redemption_names_the_derived_sender_tags(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        zone = replace(redacting_zone(calls, before=4, after=6), settlement_timeout=0)
        method = payer_method(zone, stalling_l1(lambda: False))
        issued = await zone_challenge([3])
        first = await error_of(method.create_credential(issued))
        assert isinstance(first, ZoneSettlementPendingError)
        assert len(first.sender_tags) == 2

        monkeypatch.setattr(tempo_client, "_zone_past_redemption", lambda expires: True)
        later = await error_of(method.create_credential(issued))
        assert isinstance(later, ZoneSettlementPendingError)
        assert later.sender_tags == first.sender_tags
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_a_failed_read_of_a_new_block_keeps_the_derived_sender_tags(self) -> None:
        calls: list[str] = []
        settled = False
        failing = False
        included: Any = ZONE_BLOCK_10
        zone = replace(
            redacting_zone(
                calls,
                before=4,
                after=6,
                fail_reads=lambda: failing,
                included_in=lambda: included,
                nonces={ZONE_BLOCK_10_FORK: 7, ZONE_BLOCK_11_FORK: 8},
            ),
            settlement_timeout=0,
        )
        method = payer_method(zone, stalling_l1(lambda: settled))
        issued = await zone_challenge([3])
        first = await error_of(method.create_credential(issued))
        assert isinstance(first, ZoneSettlementPendingError)
        assert len(first.sender_tags) == 2

        # The receipt names another block, but its outbox can't be read: the tags derived
        # for block 10 stay until the new block's tags are derived.
        included = ZONE_BLOCK_11_FORK
        failing = True
        second = await error_of(method.create_credential(issued))
        assert isinstance(second, ZoneSettlementPendingError)
        [(_, state)] = method._zone_withdrawals.values()
        assert state.derived_sender_tags == (ZONE_BLOCK_10, first.sender_tags)

        # A later lookup that proves nothing falls back to them, not the unread block.
        included = {"status": "0x0", "transactionHash": REDACTED_TX, "blockHash": ZONE_BLOCK_9}
        settled = True
        credential = await method.create_credential(issued)
        assert credential.payload["senderTag"] == first.sender_tags[-1]
        assert calls.count("eth_sendRawTransactionSync") == 1

    @pytest.mark.asyncio
    async def test_an_inconclusive_lookup_retries_the_observed_block_once_reads_recover(
        self,
    ) -> None:
        calls: list[str] = []
        reads: list[Any] = []
        failing = False
        included: Any = ZONE_BLOCK_11_FORK
        zone = redacting_zone(
            calls,
            fail_reads=lambda: failing,
            included_in=lambda: included,
            reads=reads,
            nonces={ZONE_BLOCK_10_FORK: 7, ZONE_BLOCK_11_FORK: 8},
        )
        method = payer_method(zone)
        withdrawal = tempo_client._ZoneWithdrawal(
            block_hash=ZONE_BLOCK_10,
            sender=PAYER.address,
            transaction_hash=REDACTED_TX,
            sender_tags=None,
        )
        kept = (ZONE_BLOCK_10, ("0x" + "01" * 32,))
        state = tempo_client._ZoneSend(
            derivation_started=True, derived_sender_tags=kept, observations=1, derived_observation=1
        )
        # After a reorg the receipt names block 11, but its outbox read fails.
        failing = True
        with pytest.raises(RpcError):
            await method._derive_zone_sender_tags(withdrawal, state, 5)
        assert state.derived_sender_tags is kept

        # The next lookup proves nothing while block 11's reads recover: its tags are
        # derived and kept, rather than block 10's reused.
        included = None
        failing = False
        reads.clear()
        tags = await method._derive_zone_sender_tags(withdrawal, state, 5)
        assert set(reads) == {ZONE_BLOCK_10_FORK, ZONE_BLOCK_11_FORK}
        assert tags != kept[1]
        assert state.derived_sender_tags == (ZONE_BLOCK_11_FORK, tags)

        # Once kept, a lookup that proves nothing reuses them without reading again.
        reads.clear()
        assert await method._derive_zone_sender_tags(withdrawal, state, 5) == tags
        assert reads == []

    @pytest.mark.asyncio
    async def test_a_timed_out_receipt_lookup_keeps_a_concurrent_retrys_block(self) -> None:
        calls: list[str] = []
        reads: list[Any] = []
        zone = redacting_zone(calls, stall_receipts=lambda: True, reads=reads)
        method = payer_method(zone)
        withdrawal = tempo_client._ZoneWithdrawal(
            block_hash=ZONE_BLOCK_10,
            sender=PAYER.address,
            transaction_hash=REDACTED_TX,
            sender_tags=None,
        )
        older = (ZONE_BLOCK_10, ("0x" + "01" * 32,))
        newer = (ZONE_BLOCK_11_FORK, ("0x" + "02" * 32,))
        state = tempo_client._ZoneSend(derivation_started=True, derived_sender_tags=older)
        derivation = asyncio.ensure_future(method._derive_zone_sender_tags(withdrawal, state, 0.2))
        await asyncio.sleep(0.02)
        # A concurrent retry keeps a newer block's tags while this one's lookup stalls.
        state.derived_sender_tags = newer
        assert await derivation == newer[1]
        assert state.derived_sender_tags is newer
        assert reads == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("older_finishes_first", [True, False])
    async def test_the_most_recently_observed_block_keeps_its_tags(
        self, monkeypatch: pytest.MonkeyPatch, older_finishes_first: bool
    ) -> None:
        # Two overlapping retries: the first's receipt lookup names block 10, the
        # second's, after a reorg, block 11. Whichever outbox read finishes first, the
        # tags of block 11 are the ones kept.
        calls: list[str] = []
        blocks = iter([ZONE_BLOCK_10, ZONE_BLOCK_11_FORK])
        zone = redacting_zone(calls, included_in=lambda: next(blocks))
        method = payer_method(zone)
        withdrawal = tempo_client._ZoneWithdrawal(
            block_hash=ZONE_BLOCK_10,
            sender=PAYER.address,
            transaction_hash=REDACTED_TX,
            sender_tags=None,
        )
        tags = {ZONE_BLOCK_10: ("0x" + "01" * 32,), ZONE_BLOCK_11_FORK: ("0x" + "02" * 32,)}
        reading = {block: asyncio.Event() for block in tags}
        release = {block: asyncio.Event() for block in tags}
        state = tempo_client._ZoneSend(derivation_started=True)

        async def candidates(*args: Any, block_hash: str, **kwargs: Any) -> tuple[str, ...]:
            reading[block_hash].set()
            await release[block_hash].wait()
            return tags[block_hash]

        monkeypatch.setattr(tempo_client._zones, "sender_tag_candidates", candidates)
        older = asyncio.ensure_future(method._derive_zone_sender_tags(withdrawal, state, 5))
        await asyncio.wait_for(reading[ZONE_BLOCK_10].wait(), 1)
        newer = asyncio.ensure_future(method._derive_zone_sender_tags(withdrawal, state, 5))
        await asyncio.wait_for(reading[ZONE_BLOCK_11_FORK].wait(), 1)

        first, second = (older, newer) if older_finishes_first else (newer, older)
        order = [ZONE_BLOCK_10, ZONE_BLOCK_11_FORK]
        if not older_finishes_first:
            order.reverse()
        release[order[0]].set()
        await first
        release[order[1]].set()
        await second
        assert older.result() == tags[ZONE_BLOCK_10]
        assert newer.result() == tags[ZONE_BLOCK_11_FORK]
        assert state.derived_sender_tags == (ZONE_BLOCK_11_FORK, tags[ZONE_BLOCK_11_FORK])

    @pytest.mark.asyncio
    async def test_a_newer_lookup_of_the_kept_block_outranks_an_older_derivation(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A retry that looked the receipt up before a reorg was undone still reads block
        # 11's outbox when a later retry finds the receipt back in block 10, whose tags
        # are kept: block 10's tags stay.
        calls: list[str] = []
        included = ZONE_BLOCK_11_FORK
        zone = redacting_zone(calls, included_in=lambda: included)
        method = payer_method(zone)
        withdrawal = tempo_client._ZoneWithdrawal(
            block_hash=ZONE_BLOCK_10,
            sender=PAYER.address,
            transaction_hash=REDACTED_TX,
            sender_tags=None,
        )
        kept = (ZONE_BLOCK_10, ("0x" + "01" * 32,))
        state = tempo_client._ZoneSend(
            derivation_started=True, derived_sender_tags=kept, observations=1, derived_observation=1
        )
        reading = asyncio.Event()
        release = asyncio.Event()

        async def candidates(*args: Any, **kwargs: Any) -> tuple[str, ...]:
            reading.set()
            await release.wait()
            return ("0x" + "02" * 32,)

        monkeypatch.setattr(tempo_client._zones, "sender_tag_candidates", candidates)
        older = asyncio.ensure_future(method._derive_zone_sender_tags(withdrawal, state, 5))
        await asyncio.wait_for(reading.wait(), 1)
        included = ZONE_BLOCK_10
        assert await method._derive_zone_sender_tags(withdrawal, state, 5) == kept[1]
        release.set()
        assert await older == ("0x" + "02" * 32,)
        assert state.derived_sender_tags is kept

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("before", "after", "reason"),
        [
            (5, 5, "did not request a withdrawal"),
            (4, 4 + zone_lib.MAX_SENDER_TAG_CANDIDATES + 1, "more than 64"),
        ],
    )
    async def test_an_underivable_sender_tag_reports_why(
        self, before: int, after: int, reason: str
    ) -> None:
        calls: list[str] = []
        method = payer_method(
            redacting_zone(calls, before=before, after=after), stalling_l1(lambda: True)
        )
        error = await error_of(method.create_credential(await zone_challenge([3])))
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert error.transaction_hash == REDACTED_TX
        assert reason in str(error.cause)
        assert "names no withdrawal" not in str(error.cause)


class TestZoneMayPay:
    """Selection's offline judgement of whether the configured Zone can pay an offer."""

    @staticmethod
    async def offer(**details: Any) -> Challenge:
        issued = await zone_challenge([3])
        method_details = {**issued.request["methodDetails"], **details}
        return replace(issued, request={**issued.request, "methodDetails": method_details})

    @pytest.mark.asyncio
    async def test_pays_a_payable_offer(self) -> None:
        assert payer_method(used_zone())._zone_may_pay(await self.offer())

    @pytest.mark.asyncio
    async def test_refuses_pull_mode_and_splits(self) -> None:
        offer = await self.offer()
        assert not payer_method(used_zone(), mode="pull")._zone_may_pay(offer)
        split = {"amount": "1", "recipient": "0x" + "22" * 20}
        assert not payer_method(used_zone())._zone_may_pay(await self.offer(splits=[split]))

    @pytest.mark.asyncio
    async def test_refuses_a_zone_whose_chain_id_names_no_zone(self) -> None:
        assert not payer_method(used_zone(MODERATO))._zone_may_pay(await self.offer())

    @pytest.mark.asyncio
    async def test_reads_the_chain_from_the_challenge_when_unpinned(self) -> None:
        method = _tempo_method(
            account=PAYER, currency=CURRENCY, zone=used_zone(), http_client=failing_l1()
        )
        assert method._zone_may_pay(await self.offer())
        assert not method._zone_may_pay(await self.offer(chainId=4217))

    @pytest.mark.asyncio
    async def test_keeps_an_offer_while_the_zone_id_is_unknown(self) -> None:
        zone = Zone(rpc_url="https://zone.test", http_client=httpx.AsyncClient())
        assert payer_method(zone)._zone_may_pay(await self.offer())

    @pytest.mark.asyncio
    async def test_refuses_an_offer_without_an_expiry(self) -> None:
        offer = replace(await self.offer(), expires=None)
        assert not payer_method(used_zone())._zone_may_pay(offer)

    def test_a_maximum_expiry_is_never_past_redemption(self) -> None:
        assert not tempo_client._zone_past_redemption("9999-12-31T23:59:59Z")
        assert tempo_client._zone_past_redemption("2000-01-01T00:00:00Z")

    @pytest.mark.asyncio
    async def test_keeps_an_offer_whose_withdrawal_is_pending(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        method = payer_method(used_zone())

        def pending(challenge: Challenge, zone_id: int, **_: Any) -> str | None:
            raise ZoneSettlementPendingError(challenge_id=challenge.id, zone_id=zone_id)

        monkeypatch.setattr(method, "_find_zone_withdrawal", pending)
        assert method._zone_may_pay(await self.offer())
