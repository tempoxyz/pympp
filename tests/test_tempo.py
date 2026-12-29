"""Tests for Tempo payment method."""

import asyncio
import itertools
import json
import os
import re
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import attrs
import httpx
import pytest
import rlp
from pytest_httpx import HTTPXMock

from mpp import Challenge, _b64url_encode
from mpp.amount import Amount
from mpp.errors import (
    CredentialReplayedError,
    InternalPaymentError,
    PaymentExpiredError,
    PaymentSimulationError,
    VerificationError,
    _BroadcastOutcomeUnknownError,  # pyright: ignore[reportPrivateUsage]
)
from mpp.methods.tempo import (
    CHAIN_ID,
    ESCROW_CONTRACTS,
    MACH,
    OUSD,
    PATH_USD,
    TESTNET_CHAIN_ID,
    USDC,
    TempoAccount,
    _fee_payer,
    escrow_contract_for_chain,
    fee_tokens_for_chain,
)
from mpp.methods.tempo import server as tempo_server
from mpp.methods.tempo._attribution import encode as encode_attribution
from mpp.methods.tempo._defaults import CHAIN_RPC_URLS
from mpp.methods.tempo._rpc import RpcError, _tip20_balance
from mpp.methods.tempo.client import (
    EXPIRING_NONCE_KEY,
    EXPIRING_NONCE_VALID_BEFORE_SECS,
    TempoMethod,
    TransactionError,
    _expiring_valid_before,
    _tempo_method,
)
from mpp.methods.tempo.fee_payer_envelope import decode_fee_payer_envelope
from mpp.methods.tempo.fee_payer_policy import MIN_REMAINING_VALIDITY_SECONDS, get_policy
from mpp.methods.tempo.intents import (
    APPROVE_SELECTOR,
    STABLECOIN_DEX,
    SWAP_EXACT_AMOUNT_OUT_SELECTOR,
    TRANSFER_SELECTOR,
    TRANSFER_TOPIC,
    TRANSFER_WITH_MEMO_SELECTOR,
    TRANSFER_WITH_MEMO_TOPIC,
    VALID_BEFORE_GRACE,
    ChargeIntent,
    SenderValidation,
    _is_ambiguous_broadcast_error,
    _match_single_transfer_calldata,
    _parse_memo_bytes,
    _raw_transaction_hash,
    _rpc_error_msg,
    _transaction_valid_before,
    get_transfers,
)
from mpp.methods.tempo.schemas import (
    ChargeRequest,
    HashCredentialPayload,
    MethodDetails,
    Split,
    TransactionCredentialPayload,
)
from tests import TEST_REALM, challenges, http_request, internal_cause, make_credential

# Valid test private key (must be < secp256k1 order)
TEST_PRIVATE_KEY = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
# Tempo's answer to an expiring-nonce transaction it already accepted.
EXPIRING_NONCE_REPLAY_MESSAGE = (
    "nonce manager error: Tempo Transaction nonce error: ExpiringNonceReplay(ExpiringNonceReplay)"
)


def mock_response(status_code: int = 200, json: dict | None = None) -> httpx.Response:
    """Create a mock response with a request attached."""
    request = httpx.Request("POST", "https://rpc.test")
    response = httpx.Response(status_code, json=json, request=request)
    return response


def assert_unconfirmed_after_broadcast(error: BaseException, cause_match: str) -> None:
    """Post-broadcast failures are internal and chain the original verification error."""
    cause = internal_cause(error)
    assert isinstance(cause, VerificationError)
    assert re.search(cause_match, str(cause))


def with_chain_id(mock_client: AsyncMock) -> AsyncMock:
    """Answer chain identity before delegating existing receipt RPC mocks."""
    original_post = mock_client.post

    async def post(url: str, *, json: dict) -> httpx.Response:
        if json["method"] == "eth_chainId":
            return mock_response(200, {"jsonrpc": "2.0", "result": hex(CHAIN_ID), "id": 1})
        return await original_post(url, json=json)

    mock_client.post = AsyncMock(side_effect=post)
    return mock_client


def not_yet_included(mock_client: Any) -> Any:
    """Find no receipt for a transaction until it is sent, then delegate to the existing RPC mock.

    A charge server looks up a transaction Credential's receipt before broadcasting it, and a
    transaction is not yet included at that point.
    """
    original_post = mock_client.post
    sent: set[str] = set()

    async def post(url: str, **kwargs: Any) -> httpx.Response:
        method, params = kwargs["json"]["method"], kwargs["json"]["params"]
        if method == "eth_sendRawTransactionSync":
            sent.add(_raw_transaction_hash(params[0]).lower())
        elif method == "eth_getTransactionReceipt" and params[0].lower() not in sent:
            return mock_response(200, {"jsonrpc": "2.0", "result": None, "id": 1})
        return await original_post(url, **kwargs)

    mock_client.post = AsyncMock(side_effect=post)
    return mock_client


def rpc_methods(mock_client: Any) -> list[str]:
    """The JSON-RPC methods an RPC mock was called with, in order."""
    return [call.kwargs["json"]["method"] for call in mock_client.post.await_args_list]


def amount_data(amount: int) -> str:
    return "0x" + hex(amount)[2:].zfill(64)


def http_status_error(status_code: int) -> httpx.HTTPStatusError:
    request = httpx.Request("POST", "https://rpc.test")
    response = httpx.Response(status_code, request=request)
    return httpx.HTTPStatusError(f"HTTP {status_code}", request=request, response=response)


def chained(error: Exception, cause: Exception) -> Exception:
    error.__cause__ = cause
    return error


def tempo_tx(valid_before: int | None, type_id: str = "76") -> str:
    """Serialize a minimal Tempo transaction carrying ``valid_before``."""
    fields = [42431, 0, 0, 0, [], [], 0, 0, valid_before or b""]
    return "0x" + type_id + bytes(rlp.encode(fields)).hex()


@pytest.mark.asyncio
async def test_tip20_balance() -> None:
    client = AsyncMock()
    client.post.return_value = mock_response(json={"result": "0x2a"})
    address = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"

    balance = await _tip20_balance(
        "https://rpc.test",
        "0x20c0000000000000000000000000000000000000",
        address,
        client=client,
    )

    assert balance == 42
    client.post.assert_awaited_once_with(
        "https://rpc.test",
        json={
            "jsonrpc": "2.0",
            "method": "eth_call",
            "params": [
                {
                    "to": "0x20c0000000000000000000000000000000000000",
                    "data": "0x70a08231" + "0" * 24 + address[2:].lower(),
                },
                "latest",
            ],
            "id": 1,
        },
    )


class TestTempoAccount:
    def test_from_key(self) -> None:
        """Should create account from private key."""
        key = "0x" + "a" * 64
        account = TempoAccount.from_key(key)
        assert account.address.startswith("0x")
        assert len(account.address) == 42

    def test_from_env(self) -> None:
        """Should create account from environment variable."""
        key = "0x" + "b" * 64
        with patch.dict(os.environ, {"TEST_KEY": key}):
            account = TempoAccount.from_env("TEST_KEY")
            assert account.address.startswith("0x")

    def test_from_env_missing(self) -> None:
        """Should raise if env var not set."""
        with patch.dict(os.environ, {}, clear=True):
            os.environ.pop("MISSING_KEY", None)
            with pytest.raises(ValueError, match="not set"):
                TempoAccount.from_env("MISSING_KEY")

    def test_sign_hash(self) -> None:
        """Should sign a 32-byte hash."""
        key = "0x" + "c" * 64
        account = TempoAccount.from_key(key)
        msg_hash = b"\x00" * 32
        signature = account.sign_hash(msg_hash)
        assert len(signature) == 65


class TestTempoMethod:
    def test_mach_metadata_and_fee_tokens_are_public(self) -> None:
        assert MACH == "0x20c000000000000000000000f37de3740ADec032"
        assert fee_tokens_for_chain(CHAIN_ID) == (OUSD, USDC, PATH_USD)
        assert fee_tokens_for_chain(TESTNET_CHAIN_ID) == (OUSD, PATH_USD)

    def test_tempo_factory(self) -> None:
        """_tempo_method() should create a TempoMethod."""
        method = _tempo_method()
        assert isinstance(method, TempoMethod)
        assert method.name == "tempo"

    def test_tempo_default_currency_is_not_a_client_constraint(self) -> None:
        method = _tempo_method()

        assert method._currency_explicit is False

    def test_tempo_provided_currency_is_a_client_constraint(self) -> None:
        method = _tempo_method(currency="0xUsdc")

        assert method._currency_explicit is True

    @pytest.mark.parametrize("sponsored", [False, True])
    def test_transaction_hash_for_signed_transaction(self, sponsored: bool) -> None:
        """Unsponsored hashes match settlement; sponsored ones await the fee payer."""
        from pytempo import Call, TempoTransaction

        from mpp.methods.tempo.fee_payer_envelope import encode_fee_payer_envelope

        tx = TempoTransaction.create(
            chain_id=CHAIN_ID,
            gas_limit=100000,
            max_fee_per_gas=1,
            max_priority_fee_per_gas=1,
            nonce=0,
            nonce_key=0,
            fee_token=None if sponsored else PATH_USD,
            awaiting_fee_payer=sponsored,
            calls=(Call.create(to=PATH_USD, value=0, data="0x"),),
        )
        signed = tx.sign(TEST_PRIVATE_KEY)
        raw_tx = "0x" + (encode_fee_payer_envelope(signed) if sponsored else signed.encode()).hex()
        credential = make_credential(payload={"type": "transaction", "signature": raw_tx})

        trailing = make_credential(payload={"type": "transaction", "signature": raw_tx + "00"})

        expected = None if sponsored else _raw_transaction_hash(raw_tx)
        assert TempoMethod().transaction_hash(credential) == expected
        assert TempoMethod().transaction_hash(trailing) is None

    def test_transaction_hash_reads_a_pushed_hash(self) -> None:
        credential = make_credential(payload={"type": "hash", "hash": "0xabc"})

        assert TempoMethod().transaction_hash(credential) == "0xabc"

    @pytest.mark.parametrize(
        "payload",
        [
            {"type": "hash"},
            {"type": "transaction"},
            {"type": "transaction", "signature": ""},
            {"type": "transaction", "signature": "0xnothex"},
            {"type": "transaction", "signature": "0x01"},
            {"type": "transaction", "signature": "0x02" + "c0"},
            {"type": "transaction", "signature": "0x76"},
            {"type": "transaction", "signature": "0x76ff"},
            {"type": "transaction", "signature": "0x76" + bytes(rlp.encode(b"\x01")).hex()},
            {"type": "transaction", "signature": "0x76" + bytes(rlp.encode([b"\x01"] * 14)).hex()},
            {
                "type": "transaction",
                "signature": "0x76" + bytes(rlp.encode([b"\x01"] * 4 + [[]] + [b"\x01"] * 9)).hex(),
            },
            {
                "type": "transaction",
                "signature": "0x76"
                + bytes(rlp.encode([b"\x01"] * 4 + [[[b"\x01"]]] + [b""] * 9)).hex(),
            },
        ],
        ids=[
            "hash-without-hash",
            "missing",
            "empty",
            "not-hex",
            "unknown-type",
            "eip1559",
            "no-body",
            "malformed-rlp",
            "not-a-list",
            "calls-not-a-list",
            "no-calls",
            "unsigned",
        ],
    )
    def test_transaction_hash_unknown_without_signed_transaction(self, payload: dict) -> None:
        credential = make_credential(payload=payload)

        assert TempoMethod().transaction_hash(credential) is None

    def test_tempo_with_account(self) -> None:
        """_tempo_method() should accept account and rpc_url."""
        key = "0x" + "d" * 64
        account = TempoAccount.from_key(key)
        method = _tempo_method(
            account=account,
            rpc_url="https://custom.rpc",
        )
        assert method.account == account
        assert method.rpc_url == "https://custom.rpc"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("currency", [MACH])
    async def test_mach_access_key_uses_root_balance_for_fee_token(self, currency: str) -> None:
        access_key = TempoAccount.from_key(TEST_PRIVATE_KEY)
        root = "0x975937feafc6869a260c176854dda8764a78e122"
        method = _tempo_method(
            account=access_key,
            root_account=root,
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        challenge = Challenge(
            id="mach-fee-token",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000",
                "currency": currency,
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            },
        )

        async def fake_rpc_call(
            _rpc_url: str,
            method_name: str,
            _params: list[object],
            *,
            client: object | None = None,
        ) -> str:
            del client
            return {
                "eth_chainId": hex(CHAIN_ID),
                "eth_gasPrice": "0x1",
            }[method_name]

        async def fake_balance(_rpc_url: str, token: str, address: str) -> int:
            assert address == root
            return 1 if token.lower() == PATH_USD.lower() else 0

        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=fake_rpc_call),
            patch("mpp.methods.tempo.client._tip20_balance", side_effect=fake_balance),
            patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=100_000)),
        ):
            credential = await method.create_credential(challenge)

        decoded = rlp.decode(bytes.fromhex(credential.payload["signature"][2:])[1:])
        assert decoded[10] == bytes.fromhex(PATH_USD[2:])
        assert credential.source is not None
        assert credential.source.endswith(f":{root}")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("currency", [MACH])
    @pytest.mark.parametrize(
        "chain_id,fee_token",
        [(CHAIN_ID, OUSD), (CHAIN_ID, USDC), (CHAIN_ID, PATH_USD), (TESTNET_CHAIN_ID, PATH_USD)],
    )
    async def test_charge_selects_funded_supported_fee_token(
        self, currency: str, chain_id: int, fee_token: str
    ) -> None:
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(
            account=account,
            chain_id=chain_id,
            rpc_url="https://rpc.test",
        )
        challenge = Challenge(
            id="mach-usdc-fee-token",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000",
                "currency": currency,
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            },
        )

        async def fake_rpc_call(
            _rpc_url: str,
            method_name: str,
            _params: list[object],
            *,
            client: object | None = None,
        ) -> str:
            del client
            return {
                "eth_chainId": hex(chain_id),
                "eth_gasPrice": "0x1",
            }[method_name]

        async def fake_balance(_rpc_url: str, token: str, _address: str) -> int:
            return 1 if token.lower() == fee_token.lower() else 0

        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=fake_rpc_call),
            patch("mpp.methods.tempo.client._tip20_balance", side_effect=fake_balance),
            patch(
                "mpp.methods.tempo.client.estimate_gas",
                new=AsyncMock(return_value=100_000),
            ),
        ):
            credential = await method.create_credential(challenge)

        decoded = rlp.decode(bytes.fromhex(credential.payload["signature"][2:])[1:])
        assert decoded[10] == bytes.fromhex(fee_token[2:])

    @pytest.mark.asyncio
    @pytest.mark.parametrize("currency", [MACH])
    async def test_mach_charge_skips_fee_token_that_cannot_cover_the_default_fee_budget(
        self, currency: str
    ) -> None:
        from mpp.methods.tempo._fee_token import DEFAULT_FEE_BUDGET

        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(
            account=account,
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        challenge = Challenge(
            id="mach-fee-token-balance",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000",
                "currency": currency,
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            },
        )

        async def fake_rpc_call(
            _rpc_url: str,
            method_name: str,
            _params: list[object],
            *,
            client: object | None = None,
        ) -> str:
            del client
            return {
                "eth_chainId": hex(CHAIN_ID),
                # 1,000,000 gas at this price costs 1,000 microdollars.
                "eth_gasPrice": hex(1_000_000_000),
            }[method_name]

        async def fake_balance(_rpc_url: str, token: str, _address: str) -> int:
            # As mppx, MACH charges pick a fee token covering the default gas budget.
            return 1 if token.lower() == OUSD.lower() else DEFAULT_FEE_BUDGET

        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=fake_rpc_call),
            patch("mpp.methods.tempo.client._tip20_balance", side_effect=fake_balance),
            patch(
                "mpp.methods.tempo.client.estimate_gas",
                new=AsyncMock(return_value=100_000),
            ),
        ):
            credential = await method.create_credential(challenge)

        decoded = rlp.decode(bytes.fromhex(credential.payload["signature"][2:])[1:])
        assert decoded[10] == bytes.fromhex(USDC[2:])

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("currency", "fee_payer", "expected"),
        [
            pytest.param(PATH_USD, False, OUSD, id="unsponsored"),
            pytest.param(MACH, False, OUSD, id="unsponsored-mach-skips-resolution"),
            pytest.param(PATH_USD, True, None, id="sponsored-defers-to-fee-payer"),
        ],
    )
    async def test_explicit_payer_fee_token(
        self, currency: str, fee_payer: bool, expected: str | None
    ) -> None:
        """An explicit fee token pays an unsponsored charge's fee (mppx#1149)."""
        method = _tempo_method(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
            payer_fee_token=OUSD,
        )
        challenge = Challenge(
            id="explicit-fee-token",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000",
                "currency": currency,
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"feePayer": fee_payer, "chainId": CHAIN_ID},
            },
        )

        async def fake_rpc_call(
            _rpc_url: str,
            method_name: str,
            _params: list[object],
            *,
            client: object | None = None,
        ) -> str:
            del client
            return {"eth_chainId": hex(CHAIN_ID), "eth_gasPrice": "0x1"}[method_name]

        balance = AsyncMock(return_value=10**12)
        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=fake_rpc_call),
            patch("mpp.methods.tempo.client._tip20_balance", balance),
            patch(
                "mpp.methods.tempo.client.estimate_gas",
                new=AsyncMock(return_value=100_000),
            ),
        ):
            credential = await method.create_credential(challenge)

        decoded = _decode_signed_charge(credential.payload["signature"])
        assert decoded[10] == (b"" if expected is None else bytes.fromhex(expected[2:]))
        balance.assert_not_awaited()

    def test_charge_rejects_invalid_fee_token(self) -> None:
        from mpp.methods.tempo.client import charge

        with pytest.raises(ValueError, match="Invalid Tempo fee token address"):
            charge(account=TempoAccount.from_key(TEST_PRIVATE_KEY), fee_token="usdc")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("currency", [MACH, OUSD])
    async def test_sponsored_mach_charge_defers_fee_token_to_fee_payer(self, currency: str) -> None:
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(
            account=account,
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        challenge = Challenge(
            id="mach-sponsored",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000",
                "currency": currency,
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"feePayer": True, "chainId": CHAIN_ID},
            },
        )

        async def fake_rpc_call(
            _rpc_url: str,
            method_name: str,
            _params: list[object],
            *,
            client: object | None = None,
        ) -> str:
            del client
            return {
                "eth_chainId": hex(CHAIN_ID),
                "eth_gasPrice": "0x1",
            }[method_name]

        balance = AsyncMock(return_value=0)
        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=fake_rpc_call),
            patch("mpp.methods.tempo.client._tip20_balance", new=balance),
            patch(
                "mpp.methods.tempo.client.estimate_gas",
                new=AsyncMock(return_value=100_000),
            ),
        ):
            credential = await method.create_credential(challenge)

        decoded, _, _, _ = decode_fee_payer_envelope(
            bytes.fromhex(credential.payload["signature"][2:])
        )
        assert decoded[10] == b""
        balance.assert_not_awaited()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("currency", [MACH])
    async def test_mach_charge_without_a_funded_fee_token_falls_back_to_path_usd(
        self, currency: str
    ) -> None:
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(
            account=account,
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        challenge = Challenge(
            id="mach-no-fee-token",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000",
                "currency": currency,
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            },
        )

        async def fake_rpc_call(
            _rpc_url: str,
            method_name: str,
            _params: list[object],
            *,
            client: object | None = None,
        ) -> str:
            del client
            return {
                "eth_chainId": hex(CHAIN_ID),
                "eth_gasPrice": "0x1",
            }[method_name]

        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=fake_rpc_call),
            patch("mpp.methods.tempo.client._tip20_balance", new=AsyncMock(return_value=0)),
            patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=100_000)),
        ):
            credential = await method.create_credential(challenge)

        # As mppx's resolveFeeToken: pathUSD rather than a leading OUSD.
        decoded = rlp.decode(bytes.fromhex(credential.payload["signature"][2:])[1:])
        assert decoded[10] == bytes.fromhex(PATH_USD[2:])

    @pytest.mark.asyncio
    @pytest.mark.parametrize("chain_id", [CHAIN_ID, TESTNET_CHAIN_ID])
    async def test_ousd_charge_pays_fees_in_ousd(self, chain_id: int) -> None:
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(account=account, chain_id=chain_id, rpc_url="https://rpc.test")
        challenge = Challenge(
            id="ousd-fee-token",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000",
                "currency": OUSD,
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            },
        )

        async def fake_rpc_call(
            _rpc_url: str,
            method_name: str,
            _params: list[object],
            *,
            client: object | None = None,
        ) -> str:
            del client
            if method_name == "eth_call":  # FeeManager.userTokens: no preference
                return "0x" + "0" * 64
            return {"eth_chainId": hex(chain_id), "eth_gasPrice": "0x1"}[method_name]

        async def fake_balance(_rpc_url: str, token: str, _address: str) -> int:
            return 1_000_000

        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=fake_rpc_call),
            patch("mpp.methods.tempo.client._tip20_balance", side_effect=fake_balance),
            patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=100_000)),
        ):
            credential = await method.create_credential(challenge)

        decoded = rlp.decode(bytes.fromhex(credential.payload["signature"][2:])[1:])
        assert decoded[10] == bytes.fromhex(OUSD[2:])

    @pytest.mark.asyncio
    async def test_create_credential_no_account(self) -> None:
        """Should raise if no account configured."""
        method = _tempo_method()
        challenge = Challenge(
            id="test",
            method="tempo",
            intent="charge",
            request={"amount": "1000", "currency": "0x123", "recipient": "0x456"},
        )
        with pytest.raises(ValueError, match="No account configured"):
            await method.create_credential(challenge)

    @pytest.mark.asyncio
    async def test_create_credential_unsupported_intent(self) -> None:
        """Should raise for unsupported intent."""
        key = "0x" + "e" * 64
        account = TempoAccount.from_key(key)
        method = _tempo_method(account=account)
        challenge = Challenge(
            id="test",
            method="tempo",
            intent="subscribe",
            request={},
        )
        with pytest.raises(ValueError, match="Unsupported intent"):
            await method.create_credential(challenge)

    def test_encode_transfer(self) -> None:
        """Should encode TIP-20 transfer correctly."""
        method = _tempo_method()
        data = method._encode_transfer("0x742d35Cc6634c0532925a3b844bC9e7595F8fE00", 1000000)
        assert data.startswith("0xa9059cbb")
        assert len(data) == 138

    @pytest.mark.asyncio
    async def test_create_credential_caches_chain_id_per_rpc_url(self) -> None:
        """Should reuse eth_chainId results for repeated calls to the same RPC URL."""
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(
            account=account,
            rpc_url="https://rpc.test",
        )
        challenge = Challenge(
            id="test-cache-chain-id",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            },
            realm="test.example.com",
            request_b64="e30",
        )

        rpc_methods: list[str] = []

        async def fake_rpc_call(
            rpc_url: str,
            method_name: str,
            params: list[object],
            *,
            client: object | None = None,
        ) -> str:
            del params, client
            assert rpc_url == "https://rpc.test"
            rpc_methods.append(method_name)
            if method_name == "eth_chainId":
                return "0x1079"
            if method_name == "eth_gasPrice":
                return "0x1"
            raise AssertionError(f"Unexpected RPC method: {method_name}")

        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=fake_rpc_call),
            patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=0x186A0)),
        ):
            first = await method.create_credential(challenge)
            second = await method.create_credential(challenge)

        assert first.payload["type"] == "transaction"
        assert second.payload["type"] == "transaction"
        assert rpc_methods.count("eth_chainId") == 1
        assert "eth_getTransactionCount" not in rpc_methods
        assert rpc_methods.count("eth_gasPrice") == 2

    @pytest.mark.asyncio
    async def test_create_credential_reuses_cached_rpc_chain_id_for_rejected_switch(self) -> None:
        """Should reject switched chains without refetching an already-cached RPC chain ID."""
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(
            account=account,
            rpc_url="https://rpc.main",
        )
        initial_challenge = Challenge(
            id="test-mainnet-cache",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            },
            realm="test.example.com",
            request_b64="e30",
        )
        switched_challenge = Challenge(
            id="test-testnet-cache",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"chainId": 42431},
            },
            realm="test.example.com",
            request_b64="e30",
        )

        rpc_calls: list[tuple[str, str]] = []

        async def fake_rpc_call(
            rpc_url: str,
            method_name: str,
            params: list[object],
            *,
            client: object | None = None,
        ) -> str:
            del params, client
            rpc_calls.append((rpc_url, method_name))
            if method_name == "eth_chainId":
                return "0x1079"
            if method_name == "eth_gasPrice":
                return "0x1"
            raise AssertionError(f"Unexpected RPC call: {rpc_url} {method_name}")

        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=fake_rpc_call),
            patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=0x186A0)),
        ):
            await method.create_credential(initial_challenge)
            with pytest.raises(ValueError, match="client is restricted to 4217"):
                await method.create_credential(switched_challenge)

        chain_id_calls = [call for call in rpc_calls if call[1] == "eth_chainId"]
        assert chain_id_calls == [("https://rpc.main", "eth_chainId")]

    @pytest.mark.asyncio
    async def test_create_credential_binds_auto_memo_to_challenge(self) -> None:
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(account=account, client_id="client-app")
        challenge = Challenge(
            id="challenge-123",
            method="tempo",
            intent="charge",
            realm="api.example.com",
            request={
                "amount": "1000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            },
        )

        with (
            patch(
                "mpp.methods.tempo.client.encode_attribution",
                return_value="0x" + "11" * 32,
            ) as encode_mock,
            patch.object(
                method,
                "_build_tempo_transfer",
                AsyncMock(return_value=("0xdeadbeef", 4217)),
            ) as build_mock,
        ):
            await method.create_credential(challenge)

        encode_mock.assert_called_once_with(
            challenge_id="challenge-123",
            server_id="api.example.com",
            client_id="client-app",
        )
        await_args = build_mock.await_args
        assert await_args is not None
        assert await_args.kwargs["memo"] == "0x" + "11" * 32

    @pytest.mark.asyncio
    async def test_create_credential_uses_server_memo_when_valid(self) -> None:
        server_memo = "0x" + "ab" * 32
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(account=account, client_id="client-app")
        challenge = Challenge(
            id="challenge-123",
            method="tempo",
            intent="charge",
            realm="api.example.com",
            request={
                "amount": "1000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"memo": server_memo},
            },
        )

        with (
            patch(
                "mpp.methods.tempo.client.encode_attribution",
                return_value="0x" + "22" * 32,
            ) as encode_mock,
            patch.object(
                method,
                "_build_tempo_transfer",
                AsyncMock(return_value=("0xdeadbeef", 4217)),
            ) as build_mock,
        ):
            await method.create_credential(challenge)

        encode_mock.assert_not_called()
        await_args = build_mock.await_args
        assert await_args is not None
        assert await_args.kwargs["memo"] == server_memo

    @pytest.mark.asyncio
    async def test_create_credential_falls_back_to_attribution_for_empty_memo(self) -> None:
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(account=account, client_id="client-app")
        challenge = Challenge(
            id="challenge-123",
            method="tempo",
            intent="charge",
            realm="api.example.com",
            request={
                "amount": "1000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"memo": ""},
            },
        )

        with (
            patch(
                "mpp.methods.tempo.client.encode_attribution",
                return_value="0x" + "22" * 32,
            ) as encode_mock,
            patch.object(
                method,
                "_build_tempo_transfer",
                AsyncMock(return_value=("0xdeadbeef", 4217)),
            ) as build_mock,
        ):
            await method.create_credential(challenge)

        encode_mock.assert_called_once_with(
            challenge_id="challenge-123",
            server_id="api.example.com",
            client_id="client-app",
        )
        await_args = build_mock.await_args
        assert await_args is not None
        assert await_args.kwargs["memo"] == "0x" + "22" * 32

    @pytest.mark.asyncio
    async def test_create_credential_caps_fee_payer_priority_fee_to_policy(self) -> None:
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(
            account=account,
            chain_id=1337,
            rpc_url="https://rpc.test",
        )
        challenge = Challenge(
            id="test-sponsored-priority-cap",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"feePayer": True, "chainId": 1337},
            },
            realm="test.example.com",
            request_b64="e30",
        )

        async def fake_rpc_call(
            rpc_url: str,
            method_name: str,
            params: list[object],
            *,
            client: object | None = None,
        ) -> str:
            del params, client
            assert rpc_url == "https://rpc.test"
            if method_name == "eth_chainId":
                return hex(1337)
            if method_name == "eth_gasPrice":
                return hex(20_000_000_000)
            raise AssertionError(f"Unexpected RPC method: {method_name}")

        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=fake_rpc_call),
            patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=0x186A0)),
        ):
            credential = await method.create_credential(challenge)

        decoded, _, _, _ = decode_fee_payer_envelope(
            bytes.fromhex(credential.payload["signature"][2:])
        )
        max_priority_fee_per_gas = int.from_bytes(decoded[1], "big") if decoded[1] else 0
        assert max_priority_fee_per_gas == get_policy(1337).max_priority_fee_per_gas


def _decode_signed_charge(signature: str) -> list:
    """Decode the RLP fields of a signed 0x76 tx or 0x78 fee payer envelope."""
    raw = bytes.fromhex(signature.removeprefix("0x"))
    if raw[0] == 0x78:
        decoded, _, _, _ = decode_fee_payer_envelope(raw)
        return decoded
    return rlp.decode(raw[1:])


_NOW = 1_800_000_000


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, UTC).isoformat().replace("+00:00", "Z")


class TestExpiringNonce:
    """Charges sign with expiring nonces instead of sequential account nonces."""

    @staticmethod
    def _challenge(
        challenge_id: str,
        *,
        fee_payer: bool,
        expires: str | None = None,
        extra: dict | None = None,
    ) -> Challenge:
        return Challenge(
            id=challenge_id,
            method="tempo",
            intent="charge",
            request={
                "amount": "1000",
                "currency": PATH_USD,
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"feePayer": fee_payer, "chainId": CHAIN_ID},
                **(extra or {}),
            },
            realm="api.example.com",
            expires=expires,
        )

    @staticmethod
    def _fake_rpc(rpc_methods: list[str]):
        async def fake_rpc_call(
            _rpc_url: str,
            method_name: str,
            _params: list[object],
            *,
            client: object | None = None,
        ) -> str:
            del client
            rpc_methods.append(method_name)
            return {"eth_chainId": hex(CHAIN_ID), "eth_gasPrice": "0x1"}[method_name]

        return fake_rpc_call

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "fee_payer,expires_in,extra",
        [
            pytest.param(False, None, None, id="unsponsored"),
            pytest.param(True, None, None, id="sponsored"),
            pytest.param(False, 10, None, id="unsponsored-capped-by-challenge-expiry"),
            pytest.param(True, 20, None, id="sponsored-capped-by-challenge-expiry"),
            pytest.param(False, None, {"nonce_key": "0x5"}, id="ignores-challenge-nonce-key"),
        ],
    )
    async def test_charge_signs_with_expiring_nonce(
        self, fee_payer: bool, expires_in: int | None, extra: dict | None
    ) -> None:
        method = _tempo_method(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        start = time.time()
        expires = None
        window = EXPIRING_NONCE_VALID_BEFORE_SECS
        if expires_in is not None:
            expires = datetime.fromtimestamp(start + expires_in, UTC).isoformat()
            window = min(window, expires_in + 1)
        rpc_methods: list[str] = []

        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=self._fake_rpc(rpc_methods)),
            patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=100_000)),
        ):
            credential = await method.create_credential(
                self._challenge("expiring", fee_payer=fee_payer, expires=expires, extra=extra)
            )

        decoded = _decode_signed_charge(credential.payload["signature"])
        assert int.from_bytes(decoded[6], "big") == EXPIRING_NONCE_KEY
        assert int.from_bytes(decoded[7], "big") == 0
        valid_before = int.from_bytes(decoded[8], "big")
        assert int(start) + window <= valid_before <= int(time.time()) + window
        assert "eth_getTransactionCount" not in rpc_methods
        signature = credential.payload["signature"]
        expected_hash = None if fee_payer else _raw_transaction_hash(signature)
        assert method.transaction_hash(credential) == expected_hash

    @pytest.mark.asyncio
    @pytest.mark.parametrize("fixed_memo", [None, "0x" + "dd" * 32])
    async def test_split_client_uses_plain_transfer_when_split_has_no_memo(
        self, fixed_memo: str | None
    ) -> None:
        method = _tempo_method(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        challenge = self._challenge("split-charge", fee_payer=False)
        split = {"amount": "300", "recipient": "0x" + "11" * 20}
        if fixed_memo is not None:
            split["memo"] = fixed_memo
        challenge.request["methodDetails"]["splits"] = [split]
        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=self._fake_rpc([])),
            patch("mpp.methods.tempo.client.estimate_gas", AsyncMock(return_value=100000)),
        ):
            credential = await method.create_credential(challenge)
        calls = _decode_signed_charge(credential.payload["signature"])[4]
        bound = encode_attribution(challenge_id=challenge.id, server_id=challenge.realm)
        assert len(calls) == 2
        primary_data = calls[0][2].hex()
        assert primary_data.startswith(TRANSFER_WITH_MEMO_SELECTOR)
        assert primary_data[-64:] == bound.removeprefix("0x")
        split_data = calls[1][2].hex()
        if fixed_memo is None:
            assert split_data.startswith("a9059cbb")
        else:
            assert split_data.startswith(TRANSFER_WITH_MEMO_SELECTOR)
            assert split_data[-64:] == fixed_memo.removeprefix("0x")

    @pytest.mark.asyncio
    async def test_splits_with_server_memo(self) -> None:
        server_memo = "0x" + "00" * 28 + "deadbeef"
        split_memo = "0x" + "00" * 29 + "c0ffee"
        method = _tempo_method(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        challenge = self._challenge("split-server-memo", fee_payer=False)
        challenge.request["methodDetails"]["memo"] = server_memo
        challenge.request["methodDetails"]["splits"] = [
            {"amount": "300", "recipient": "0x" + "11" * 20},
            {"amount": "100", "recipient": "0x" + "22" * 20, "memo": split_memo},
        ]
        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=self._fake_rpc([])),
            patch("mpp.methods.tempo.client.estimate_gas", AsyncMock(return_value=100000)),
        ):
            credential = await method.create_credential(challenge)
        calls = _decode_signed_charge(credential.payload["signature"])[4]
        assert len(calls) == 3
        assert calls[0][2].hex().startswith(TRANSFER_WITH_MEMO_SELECTOR)
        assert calls[0][2].hex()[-64:] == server_memo.removeprefix("0x")
        assert calls[1][2].hex().startswith("a9059cbb")
        assert calls[2][2].hex().startswith(TRANSFER_WITH_MEMO_SELECTOR)
        assert calls[2][2].hex()[-64:] == split_memo.removeprefix("0x")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("prefix", ["0x", "0X"])
    async def test_server_memo_requires_fee_payer_without_digest(self, prefix: str) -> None:
        from mpp import Credential
        from mpp.errors import CredentialReplayedError
        from mpp.methods.tempo.intents import ChargeIntent

        server_memo = prefix + "ab" * 32
        method = _tempo_method(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        fee_payer = TempoAccount.from_key("0x" + "33" * 32)
        expires = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
        challenge = self._challenge("server-memo-sponsored", fee_payer=True, expires=expires)
        challenge.request["methodDetails"]["memo"] = server_memo
        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=self._fake_rpc([])),
            patch("mpp.methods.tempo.client.estimate_gas", AsyncMock(return_value=100000)),
        ):
            credential = await method.create_credential(challenge)

        sponsored_intent = ChargeIntent(rpc_url="https://rpc.test", fee_payer=fee_payer)
        validation = await sponsored_intent.validate(credential, challenge.request)
        assert validation.details["mode"] == "pull"

        wrong_request = {
            **challenge.request,
            "methodDetails": {**challenge.request["methodDetails"], "memo": "0x" + "cd" * 32},
        }
        with pytest.raises(VerificationError, match="no matching payment call"):
            await sponsored_intent.validate(credential, wrong_request)

        wrong_request["methodDetails"]["memo"] = 123
        with pytest.raises(VerificationError, match="Invalid primary memo"):
            await sponsored_intent.validate(credential, wrong_request)

        # With a body digest, a bound attribution memo is still required.
        from dataclasses import replace

        digest_challenge = replace(
            credential.challenge,
            digest="sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
        )
        digest_cred = Credential(
            challenge=digest_challenge, payload=credential.payload, source=credential.source
        )
        with pytest.raises(CredentialReplayedError, match="memo is not bound"):
            await sponsored_intent.validate(digest_cred, challenge.request)

        # Unsponsored pull with a server memo still requires a bound attribution memo.
        unsponsored_challenge = self._challenge(
            "server-memo-unsponsored", fee_payer=False, expires=expires
        )
        unsponsored_challenge.request["methodDetails"]["memo"] = server_memo
        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=self._fake_rpc([])),
            patch("mpp.methods.tempo.client.estimate_gas", AsyncMock(return_value=100000)),
        ):
            unsponsored_cred = await method.create_credential(unsponsored_challenge)
        unsponsored_intent = ChargeIntent(rpc_url="https://rpc.test")
        with pytest.raises(CredentialReplayedError, match="memo is not bound"):
            await unsponsored_intent.validate(unsponsored_cred, unsponsored_challenge.request)

    @pytest.mark.asyncio
    async def test_client_rejects_fixed_attribution_before_payment(self):
        method = _tempo_method(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=CHAIN_ID,
        )
        challenge = self._challenge("split-charge", fee_payer=False)
        challenge.request["methodDetails"]["splits"] = [
            {
                "amount": "300",
                "recipient": "0x" + "11" * 20,
                "memo": encode_attribution(challenge_id="other", server_id=challenge.realm),
            }
        ]
        with patch("mpp.methods.tempo.client._rpc_call", AsyncMock()) as rpc:
            with pytest.raises(ValueError, match="Fixed split memos"):
                await method.create_credential(challenge)
        rpc.assert_not_awaited()
        # Selection skips the offer so another offered challenge can be paid.
        assert method.can_handle_challenge(challenge) is False

    @pytest.mark.asyncio
    async def test_verify_broadcasts_canonical_recovery_id(self) -> None:
        """Raw 0/1 recovery IDs are canonicalized before hashing and broadcast."""
        from mpp.store import MemoryStore

        method = _tempo_method(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=self._fake_rpc([])),
            patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=100_000)),
        ):
            expires = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
            challenge = self._challenge("canonical", fee_payer=False, expires=expires)
            credential = await method.create_credential(challenge)

        canonical_tx = credential.payload["signature"]
        fields = _decode_signed_charge(canonical_tx)
        signature = fields[-1]
        assert len(signature) == 65 and signature[64] in (27, 28)
        raw_signature = signature[:64] + bytes([signature[64] - 27])
        submitted_tx = "0x" + (b"\x76" + bytes(rlp.encode([*fields[:-1], raw_signature]))).hex()
        canonical_hash = _raw_transaction_hash(canonical_tx)
        assert _raw_transaction_hash(submitted_tx) != canonical_hash

        broadcasts: list[str] = []

        async def post(url: str, *, json: dict) -> httpx.Response:
            assert json["method"] == "eth_sendRawTransactionSync"
            broadcasts.append(json["params"][0])
            receipt = {"transactionHash": canonical_hash, "status": "0x1", "logs": []}
            return mock_response(200, {"jsonrpc": "2.0", "result": receipt, "id": 1})

        intent = ChargeIntent(rpc_url="https://rpc.test", store=MemoryStore())
        intent._http_client = with_chain_id(AsyncMock(post=AsyncMock(side_effect=post)))
        not_yet_included(intent._http_client)
        request = challenge.request
        submitted = make_credential(
            payload={"type": "transaction", "signature": submitted_tx},
            challenge_id=credential.challenge.id,
            realm=credential.challenge.realm,
            request=credential.challenge.request,
            expires=expires,
        )

        with patch.object(ChargeIntent, "_verify_receipt_transfers"):
            receipt = await intent.verify(submitted, request)
            assert receipt.reference == canonical_hash
            assert broadcasts == [canonical_tx]

            replay = make_credential(
                payload={"type": "transaction", "signature": canonical_tx},
                challenge_id=credential.challenge.id,
                realm=credential.challenge.realm,
                request=credential.challenge.request,
                expires=expires,
            )
            with pytest.raises(CredentialReplayedError):
                await intent.verify(replay, request)
        assert broadcasts == [canonical_tx]

    @pytest.mark.asyncio
    async def test_valid_before_is_set_after_slow_rpc_preparation(self) -> None:
        method = _tempo_method(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        clock = [float(_NOW)]

        async def slow_rpc(_url: str, method_name: str, *_: object, **__: object) -> str:
            clock[0] += 30
            return {"eth_chainId": hex(CHAIN_ID), "eth_gasPrice": "0x1"}[method_name]

        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=slow_rpc),
            patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=100_000)),
            patch("mpp.methods.tempo.client.time.time", side_effect=lambda: clock[0]),
        ):
            credential = await method.create_credential(self._challenge("slow", fee_payer=False))

        decoded = _decode_signed_charge(credential.payload["signature"])
        assert int.from_bytes(decoded[8], "big") == int(clock[0]) + EXPIRING_NONCE_VALID_BEFORE_SECS

    @pytest.mark.parametrize(
        "now,expires,expected",
        [
            pytest.param(_NOW, None, _NOW + EXPIRING_NONCE_VALID_BEFORE_SECS, id="no-expiry"),
            pytest.param(
                _NOW,
                _iso(_NOW + 60),
                _NOW + EXPIRING_NONCE_VALID_BEFORE_SECS,
                id="expiry-after-window",
            ),
            pytest.param(_NOW, _iso(_NOW + 10), _NOW + 11, id="expiry-inside-window"),
            pytest.param(_NOW, _iso(_NOW + 10.5), _NOW + 11, id="fractional-expiry"),
            pytest.param(_NOW + 0.2, _iso(_NOW + 0.5), _NOW + 1, id="sub-second-expiry"),
            pytest.param(_NOW + 0.5, _iso(_NOW + 0.5), _NOW + 1, id="expiry-is-now"),
            pytest.param(_NOW, _iso(_NOW), _NOW + 1, id="whole-second-expiry-is-now"),
            pytest.param(
                _NOW + 0.999,
                "2027-01-15T08:00:00.999999Z",
                _NOW + 1,
                id="microsecond-expiry",
            ),
            pytest.param(
                _NOW, "not-a-date", _NOW + EXPIRING_NONCE_VALID_BEFORE_SECS, id="unparsable"
            ),
        ],
    )
    def test_valid_before_is_capped_at_challenge_expiry(
        self, now: float, expires: str | None, expected: int
    ) -> None:
        with patch("mpp.methods.tempo.client.time.time", return_value=now):
            valid_before = _expiring_valid_before(expires)
        assert valid_before == expected
        # Still valid at signing time, even when the challenge expires this second.
        assert valid_before > now

    def test_window_is_sixty_seconds(self) -> None:
        """The window leaves ~45s of clock-skew budget above the server's 15s floor."""
        assert EXPIRING_NONCE_VALID_BEFORE_SECS == 60
        assert EXPIRING_NONCE_VALID_BEFORE_SECS - MIN_REMAINING_VALIDITY_SECONDS == 45
        with patch("mpp.methods.tempo.client.time.time", return_value=_NOW):
            assert _expiring_valid_before(_iso(_NOW + 300)) == _NOW + 60
            # The challenge expiry cap still binds inside the window.
            assert _expiring_valid_before(_iso(_NOW + 30)) == _NOW + 31

    @pytest.mark.asyncio
    @pytest.mark.parametrize("seconds_left", [14.9, 10, 0.5])
    async def test_sponsored_challenge_near_expiry_is_refused(self, seconds_left: float) -> None:
        """A sponsored challenge with under 15s left is refused before signing."""
        method = _tempo_method(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        rpc_methods: list[str] = []
        expires = _iso(time.time() + seconds_left)
        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=self._fake_rpc(rpc_methods)),
            patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=100_000)),
            pytest.raises(PaymentExpiredError) as excinfo,
        ):
            await method.create_credential(
                self._challenge("near-expiry", fee_payer=True, expires=expires)
            )
        assert "expires in less than 15 seconds" in str(excinfo.value.__cause__)
        assert rpc_methods == []

    @pytest.mark.asyncio
    async def test_sponsored_challenge_rechecked_after_slow_preparation(self) -> None:
        """A sponsored challenge that drops under 15s while preparing is not signed."""
        method = _tempo_method(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        clock = [float(_NOW)]
        rpc_methods: list[str] = []

        async def slow_rpc(_url: str, method_name: str, *_: object, **__: object) -> str:
            rpc_methods.append(method_name)
            clock[0] += 10
            return {"eth_chainId": hex(CHAIN_ID), "eth_gasPrice": "0x1"}[method_name]

        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=slow_rpc),
            patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=100_000)),
            patch("mpp.methods.tempo.client.time.time", side_effect=lambda: clock[0]),
            pytest.raises(PaymentExpiredError) as excinfo,
        ):
            await method.create_credential(
                self._challenge("slow-sponsored", fee_payer=True, expires=_iso(_NOW + 20))
            )
        # Fresh enough before preparation, under the floor once the RPC calls return.
        assert rpc_methods
        assert clock[0] > _NOW + 5
        assert "expires in less than 15 seconds" in str(excinfo.value.__cause__)

    @pytest.mark.asyncio
    async def test_unsponsored_challenge_near_expiry_still_signs(self) -> None:
        method = _tempo_method(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=self._fake_rpc([])),
            patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=100_000)),
        ):
            credential = await method.create_credential(
                self._challenge("near-expiry", fee_payer=False, expires=_iso(time.time() + 10))
            )
        assert credential.payload["type"] == "transaction"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("fee_payer", [False, True], ids=["unsponsored", "sponsored"])
    async def test_concurrent_charges_do_not_share_a_sequential_nonce(
        self, fee_payer: bool
    ) -> None:
        method = _tempo_method(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=CHAIN_ID,
            rpc_url="https://rpc.test",
        )
        rpc_methods: list[str] = []
        challenges = [self._challenge(f"concurrent-{i}", fee_payer=fee_payer) for i in range(5)]

        with (
            patch("mpp.methods.tempo.client._rpc_call", side_effect=self._fake_rpc(rpc_methods)),
            patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=100_000)),
        ):
            credentials = await asyncio.gather(
                *(method.create_credential(challenge) for challenge in challenges)
            )

        signatures = [credential.payload["signature"] for credential in credentials]
        assert len({_raw_transaction_hash(signature) for signature in signatures}) == len(
            challenges
        )
        for signature in signatures:
            decoded = _decode_signed_charge(signature)
            assert int.from_bytes(decoded[6], "big") == EXPIRING_NONCE_KEY
            assert int.from_bytes(decoded[7], "big") == 0
        assert "eth_getTransactionCount" not in rpc_methods


class TestInFlightSigning:
    """Concurrent calls for one challenge share an in-flight signing."""

    @staticmethod
    def _method() -> tuple[TempoMethod, AsyncMock]:
        method = _tempo_method(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=CHAIN_ID,
        )
        signings = iter(range(1_000))

        async def build(**_: object) -> tuple[str, int]:
            await asyncio.sleep(0)
            return f"0x76{next(signings):04x}", CHAIN_ID

        return method, AsyncMock(side_effect=build)

    @staticmethod
    def _challenge(challenge_id: str = "shared", recipient: str | None = None) -> Challenge:
        return Challenge(
            id=challenge_id,
            method="tempo",
            intent="charge",
            request={
                "amount": "1000",
                "currency": PATH_USD,
                "recipient": recipient or "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            },
            realm="api.example.com",
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "concurrent,other_id,signings",
        [
            pytest.param(True, "shared", 1, id="concurrent-same-challenge"),
            pytest.param(False, "shared", 2, id="sequential-same-challenge"),
            pytest.param(True, "other", 2, id="concurrent-different-challenge"),
        ],
    )
    async def test_signings(self, concurrent: bool, other_id: str, signings: int) -> None:
        method, build = self._method()

        with patch.object(method, "_build_tempo_transfer", build):
            if concurrent:
                first, second = await asyncio.gather(
                    method.create_credential(self._challenge()),
                    method.create_credential(self._challenge(other_id)),
                )
            else:
                first = await method.create_credential(self._challenge())
                second = await method.create_credential(self._challenge(other_id))

        assert build.await_count == signings
        assert (first == second) is (signings == 1)
        assert method._signing == {}

    @pytest.mark.asyncio
    async def test_concurrent_calls_from_two_origins_share_one_signing(self) -> None:
        method, build = self._method()

        with patch.object(method, "_build_tempo_transfer", build):
            first, second = await asyncio.gather(
                method.create_credential(self._challenge(), origin="https://a.example"),
                method.create_credential(self._challenge(), origin="https://b.example"),
            )

        # One Challenge is paid once, whichever origin asks for it.
        assert build.await_count == 1
        assert first == second

    @pytest.mark.asyncio
    async def test_an_expired_challenge_is_not_paid(self) -> None:
        method, build = self._method()
        expired = self._challenge()
        expired = replace(expired, expires="2000-01-01T00:00:00Z")

        with patch.object(method, "_build_tempo_transfer", build):
            with pytest.raises(PaymentExpiredError):
                await method.create_credential(expired)

        assert build.await_count == 0

    @pytest.mark.asyncio
    async def test_failed_signing_is_not_shared_with_a_later_call(self) -> None:
        method, build = self._method()
        build.side_effect = [TransactionError("rpc down"), ("0x76ok", CHAIN_ID)]

        with patch.object(method, "_build_tempo_transfer", build):
            with pytest.raises(TransactionError):
                await method.create_credential(self._challenge())
            credential = await method.create_credential(self._challenge())

        assert build.await_count == 2
        assert credential.payload["signature"] == "0x76ok"

    @pytest.mark.asyncio
    async def test_policy_is_enforced_when_joining_a_signing(self) -> None:
        method, build = self._method()
        method.expected_recipients = ("0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",)

        with patch.object(method, "_build_tempo_transfer", build):
            results = await asyncio.gather(
                method.create_credential(self._challenge()),
                method.create_credential(self._challenge(recipient="0x" + "44" * 20)),
                return_exceptions=True,
            )

        first, second = results
        assert not isinstance(first, BaseException)
        assert first.payload["type"] == "transaction"
        assert isinstance(second, ValueError)
        assert build.await_count == 1


class TestChargeIntent:
    @pytest.mark.asyncio
    async def test_context_manager(self) -> None:
        """Should work as async context manager."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        async with intent:
            assert intent.name == "charge"

    @pytest.mark.asyncio
    async def test_external_client(self) -> None:
        """Should accept external HTTP client."""
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        intent = ChargeIntent(http_client=mock_client)
        assert intent._owns_client is False
        await intent.aclose()

    @pytest.mark.asyncio
    async def test_verify_expired_request(self) -> None:
        """Should reject expired requests."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        expired = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
        credential = make_credential(payload={"type": "hash", "hash": "0x123"}, expires=expired)

        with pytest.raises(VerificationError, match="expired"):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x" + "12" * 20,
                    "recipient": "0x" + "45" * 20,
                },
            )

    @pytest.mark.asyncio
    async def test_verify_rejects_request_at_expiry_instant(self) -> None:
        """Should treat a challenge as expired once its expires instant is reached."""
        now = datetime(2030, 1, 1, tzinfo=UTC)

        class FrozenDatetime(datetime):
            @classmethod
            def now(cls, tz=None):  # type: ignore[override]
                return now

        intent = ChargeIntent(rpc_url="https://rpc.test")
        credential = make_credential(
            payload={"type": "hash", "hash": "0x123"}, expires="2030-01-01T00:00:00Z"
        )

        with (
            patch("mpp.methods.tempo.intents.datetime", FrozenDatetime),
            pytest.raises(VerificationError, match="expired"),
        ):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x" + "12" * 20,
                    "recipient": "0x" + "45" * 20,
                },
            )

    @pytest.mark.asyncio
    async def test_verify_transaction_rechecks_expiry_before_broadcast(self) -> None:
        """Should not broadcast a transaction whose challenge expired during verification."""
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(200, {"jsonrpc": "2.0", "result": None, "id": 1})
        )
        intent._http_client = mock_client
        credential = make_credential(
            payload={"type": "transaction", "signature": "0xabcdef1234567890"},
            expires=future,
        )

        # Fresh when the credential is prepared, expired by the time of the send.
        with (
            patch(
                "mpp.methods.tempo.intents._challenge_expired",
                side_effect=[False, True],
            ),
            pytest.raises(PaymentExpiredError),
        ):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )

        methods = [call.kwargs["json"]["method"] for call in mock_client.post.await_args_list]
        assert "eth_sendRawTransactionSync" not in methods
        # The hash claim is released, so a fresh challenge can settle it.
        assert intent._store is not None
        tx_hash = _raw_transaction_hash("0xabcdef1234567890")
        assert await intent._store.get(f"mpp:charge:{tx_hash.lower()}") is None

    @pytest.mark.asyncio
    async def test_verify_missing_expires_rejected(self) -> None:
        """Should reject credentials with no expires (fail-closed)."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        credential = make_credential(payload={"type": "hash", "hash": "0x123"}, expires=None)

        with pytest.raises(VerificationError, match="no expires"):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x" + "12" * 20,
                    "recipient": "0x" + "45" * 20,
                },
            )

    @pytest.mark.asyncio
    async def test_verify_invalid_payload(self) -> None:
        """Should reject invalid credential payload."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        credential = make_credential(payload="not-a-dict", expires=future)  # type: ignore[arg-type]

        with pytest.raises(VerificationError, match="Invalid credential payload"):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x" + "12" * 20,
                    "recipient": "0x" + "45" * 20,
                },
            )

    @pytest.mark.asyncio
    async def test_verify_unknown_credential_type(self) -> None:
        """Should reject unknown credential types."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        credential = make_credential(payload={"type": "unknown"}, expires=future)

        with pytest.raises(VerificationError, match="Invalid credential type"):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x" + "12" * 20,
                    "recipient": "0x" + "45" * 20,
                },
            )

    @pytest.mark.asyncio
    async def test_verify_hash_success(self) -> None:
        """Should verify hash credential with matching transfer logs."""
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")
        realm = "api.example.com"
        challenge_id = "challenge-123"
        memo = encode_attribution(challenge_id=challenge_id, server_id=realm)

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {
                    "jsonrpc": "2.0",
                    "result": {
                        "status": "0x1",
                        "logs": [
                            {
                                "address": "0x20c0000000000000000000000000000000000000",
                                "topics": [
                                    TRANSFER_WITH_MEMO_TOPIC,
                                    "0x0000000000000000000000001234567890123456789012345678901234567890",
                                    "0x000000000000000000000000742d35cc6634c0532925a3b844bc9e7595f8fe00",
                                    memo,
                                ],
                                "data": amount_data(1000),
                            }
                        ],
                    },
                    "id": 1,
                },
            )
        )
        intent._http_client = mock_client
        with_chain_id(mock_client)

        credential = make_credential(
            payload={"type": "hash", "hash": "0xabc123"},
            challenge_id=challenge_id,
            expires=future,
            realm=realm,
        )
        receipt = await intent.verify(
            credential,
            {
                "amount": "1000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            },
        )

        assert receipt.status == "success"
        assert receipt.reference == "0xabc123"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("route", ["direct", "swap", "other_signer", "unrecognized", "missing"])
    async def test_verify_hash_reports_funding_currency(self, route: str) -> None:
        """Final hash receipts report the token the sender's payment route spent."""
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        realm = "api.example.com"
        challenge_id = "challenge-123"
        memo = encode_attribution(challenge_id=challenge_id, server_id=realm)
        sender = "0x1234567890123456789012345678901234567890"
        currency = "0x20c0000000000000000000000000000000000000"
        token_in = "0x20c0000000000000000000000000000000000001"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"

        def word(value: str | int) -> str:
            return (value[2:].lower() if isinstance(value, str) else hex(value)[2:]).zfill(64)

        transfer = {
            "to": currency,
            "value": "0x0",
            "input": f"0x{TRANSFER_WITH_MEMO_SELECTOR}{word(recipient)}{word(1000)}{memo[2:]}",
        }
        calls: list[dict[str, str]] = [transfer]
        if route == "swap":
            calls = [
                {
                    "to": token_in,
                    "value": "0x0",
                    "input": f"0x{APPROVE_SELECTOR}{word(STABLECOIN_DEX)}{word(2000)}",
                },
                {
                    "to": STABLECOIN_DEX,
                    "value": "0x0",
                    "input": (
                        f"0x{SWAP_EXACT_AMOUNT_OUT_SELECTOR}"
                        f"{word(token_in)}{word(currency)}{word(1000)}{word(2000)}"
                    ),
                },
                transfer,
            ]
        elif route == "unrecognized":
            calls = [transfer, {"to": currency, "value": "0x0", "input": "0xdeadbeef"}]
        transaction = {
            "from": "0x" + "99" * 20 if route == "other_signer" else sender,
            "calls": calls,
        }
        receipt_data = {
            "status": "0x1",
            "from": sender,
            "logs": [
                {
                    "address": currency,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + word(sender),
                        "0x" + word(recipient),
                        memo,
                    ],
                    "data": amount_data(1000),
                }
            ],
        }
        methods: list[str] = []

        async def post(url: str, *, json: dict) -> httpx.Response:
            methods.append(json["method"])
            if json["method"] == "eth_chainId":
                return mock_response(200, {"jsonrpc": "2.0", "result": hex(CHAIN_ID), "id": 1})
            if json["method"] == "eth_getTransactionByHash":
                if route == "missing":
                    return mock_response(200, {"jsonrpc": "2.0", "error": {"code": -1}, "id": 1})
                return mock_response(200, {"jsonrpc": "2.0", "result": transaction, "id": 1})
            assert json["method"] == "eth_getTransactionReceipt"
            return mock_response(200, {"jsonrpc": "2.0", "result": receipt_data, "id": 1})

        intent = ChargeIntent(rpc_url="https://rpc.test")
        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        credential = make_credential(
            payload={"type": "hash", "hash": "0xabc123"},
            challenge_id=challenge_id,
            expires=future,
            realm=realm,
        )
        request = {"amount": "1000", "currency": currency, "recipient": recipient}

        await intent.validate(credential, request)
        assert "eth_getTransactionByHash" not in methods

        receipt = await intent.verify(credential, request)

        expected = {"direct": currency, "swap": token_in}.get(route)
        assert receipt.status == "success"
        assert receipt.payer == sender
        assert receipt.funding_currency == expected
        assert methods[-1] == "eth_getTransactionByHash"

    @pytest.mark.asyncio
    async def test_verify_hash_rejects_plain_transfer_without_challenge_bound_memo(self) -> None:
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {
                    "jsonrpc": "2.0",
                    "result": {
                        "status": "0x1",
                        "logs": [
                            {
                                "address": "0x20c0000000000000000000000000000000000000",
                                "topics": [
                                    TRANSFER_TOPIC,
                                    "0x0000000000000000000000001234567890123456789012345678901234567890",
                                    "0x000000000000000000000000742d35cc6634c0532925a3b844bc9e7595f8fe00",
                                ],
                                "data": amount_data(1000),
                            }
                        ],
                    },
                    "id": 1,
                },
            )
        )
        intent._http_client = mock_client
        with_chain_id(mock_client)

        credential = make_credential(
            payload={"type": "hash", "hash": "0xabc123"},
            challenge_id="challenge-123",
            expires=future,
            realm="api.example.com",
        )

        with pytest.raises(VerificationError, match="memo is not bound to this challenge"):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x20c0000000000000000000000000000000000000",
                    "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                },
            )

    @pytest.mark.asyncio
    async def test_verify_hash_rejects_wrong_challenge_nonce(self) -> None:
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")
        memo = encode_attribution(challenge_id="challenge-a", server_id="api.example.com")

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {
                    "jsonrpc": "2.0",
                    "result": {
                        "status": "0x1",
                        "logs": [
                            {
                                "address": "0x20c0000000000000000000000000000000000000",
                                "topics": [
                                    TRANSFER_WITH_MEMO_TOPIC,
                                    "0x0000000000000000000000001234567890123456789012345678901234567890",
                                    "0x000000000000000000000000742d35cc6634c0532925a3b844bc9e7595f8fe00",
                                    memo,
                                ],
                                "data": amount_data(1000),
                            }
                        ],
                    },
                    "id": 1,
                },
            )
        )
        intent._http_client = mock_client
        with_chain_id(mock_client)

        credential = make_credential(
            payload={"type": "hash", "hash": "0xabc123"},
            challenge_id="challenge-b",
            expires=future,
            realm="api.example.com",
        )

        with pytest.raises(VerificationError, match="memo is not bound to this challenge"):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x20c0000000000000000000000000000000000000",
                    "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                },
            )

    @pytest.mark.asyncio
    async def test_verify_hash_rejects_non_mpp_memo(self) -> None:
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {
                    "jsonrpc": "2.0",
                    "result": {
                        "status": "0x1",
                        "logs": [
                            {
                                "address": "0x20c0000000000000000000000000000000000000",
                                "topics": [
                                    TRANSFER_WITH_MEMO_TOPIC,
                                    "0x0000000000000000000000001234567890123456789012345678901234567890",
                                    "0x000000000000000000000000742d35cc6634c0532925a3b844bc9e7595f8fe00",
                                    "0x" + "ab" * 32,
                                ],
                                "data": amount_data(1000),
                            }
                        ],
                    },
                    "id": 1,
                },
            )
        )
        intent._http_client = mock_client
        with_chain_id(mock_client)

        credential = make_credential(
            payload={"type": "hash", "hash": "0xabc123"},
            challenge_id="challenge-123",
            expires=future,
            realm="api.example.com",
        )

        with pytest.raises(VerificationError, match="memo is not bound to this challenge"):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x20c0000000000000000000000000000000000000",
                    "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                },
            )

    @pytest.mark.asyncio
    async def test_verify_hash_rejects_binding_on_dust_transfer(self) -> None:
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")
        realm = "api.example.com"
        challenge_id = "challenge-123"
        correct_memo = encode_attribution(challenge_id=challenge_id, server_id=realm)
        wrong_memo = encode_attribution(challenge_id="challenge-other", server_id=realm)

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {
                    "jsonrpc": "2.0",
                    "result": {
                        "status": "0x1",
                        "logs": [
                            {
                                "address": "0x20c0000000000000000000000000000000000000",
                                "topics": [
                                    TRANSFER_WITH_MEMO_TOPIC,
                                    "0x0000000000000000000000001234567890123456789012345678901234567890",
                                    "0x0000000000000000000000001111111111111111111111111111111111111111",
                                    correct_memo,
                                ],
                                "data": amount_data(1),
                            },
                            {
                                "address": "0x20c0000000000000000000000000000000000000",
                                "topics": [
                                    TRANSFER_WITH_MEMO_TOPIC,
                                    "0x0000000000000000000000001234567890123456789012345678901234567890",
                                    "0x000000000000000000000000742d35cc6634c0532925a3b844bc9e7595f8fe00",
                                    wrong_memo,
                                ],
                                "data": amount_data(1000),
                            },
                        ],
                    },
                    "id": 1,
                },
            )
        )
        intent._http_client = mock_client
        with_chain_id(mock_client)

        credential = make_credential(
            payload={"type": "hash", "hash": "0xabc123"},
            challenge_id=challenge_id,
            expires=future,
            realm=realm,
        )

        with pytest.raises(VerificationError, match="memo is not bound to this challenge"):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x20c0000000000000000000000000000000000000",
                    "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                },
            )

    @pytest.mark.asyncio
    async def test_verify_hash_tx_failed(self) -> None:
        """Should raise VerificationError for failed transaction."""
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {"jsonrpc": "2.0", "result": {"status": "0x0", "logs": []}, "id": 1},
            )
        )
        intent._http_client = mock_client
        with_chain_id(mock_client)

        credential = make_credential(payload={"type": "hash", "hash": "0xabc"}, expires=future)
        with pytest.raises(VerificationError, match="Transaction reverted"):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )

    @pytest.mark.asyncio
    async def test_verify_hash_no_matching_logs(self) -> None:
        """Should reject when no matching transfer logs."""
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {"jsonrpc": "2.0", "result": {"status": "0x1", "logs": []}, "id": 1},
            )
        )
        intent._http_client = mock_client
        with_chain_id(mock_client)

        credential = make_credential(payload={"type": "hash", "hash": "0xabc"}, expires=future)
        with pytest.raises(VerificationError, match="Transfer log"):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )

    @pytest.mark.asyncio
    async def test_verify_hash_duplicate_rejects_without_receipt_fetch(self) -> None:
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        store = MemoryStore()
        tx_hash = "0xabc123"
        # As an earlier release's put_if_absent stored the claim: still claimed after upgrade.
        await store.put(f"mpp:charge:{tx_hash}", tx_hash)
        intent = ChargeIntent(rpc_url="https://rpc.test", store=store)

        mock_client = AsyncMock()
        mock_client.post = AsyncMock()
        intent._http_client = mock_client

        credential = make_credential(payload={"type": "hash", "hash": tx_hash}, expires=future)

        with pytest.raises(VerificationError, match="Transaction hash already used"):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )

        mock_client.post.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_verify_hash_releases_reservation_on_validation_error(self) -> None:
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        store = MemoryStore()
        tx_hash = "0xabc123"
        intent = ChargeIntent(rpc_url="https://rpc.test", store=store)

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {"jsonrpc": "2.0", "result": {"status": "0x0", "logs": []}, "id": 1},
            )
        )
        intent._http_client = mock_client
        with_chain_id(mock_client)

        credential = make_credential(payload={"type": "hash", "hash": tx_hash}, expires=future)

        with pytest.raises(VerificationError, match="Transaction reverted"):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )

        assert await store.get(f"mpp:charge:{tx_hash}") is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("store_source", "expected_warnings"),
        [("default", 1), ("intent", 0)],
    )
    async def test_default_memory_store_warns_once_per_process(
        self,
        caplog: pytest.LogCaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
        store_source: str,
        expected_warnings: int,
    ) -> None:
        from mpp.store import MemoryStore

        monkeypatch.setattr("mpp.methods.tempo.intents._warned_fallback_stores", set())
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        request = {
            "amount": "1000",
            "currency": "0x1234567890123456789012345678901234567890",
            "recipient": "0x4567890123456789012345678901234567890123",
        }
        credential = make_credential(payload={"type": "hash", "hash": "0xabc123"}, expires=future)

        for _ in range(2):
            store = MemoryStore()
            intent = ChargeIntent(
                rpc_url="https://rpc.test",
                store=store if store_source == "intent" else None,
            )
            mock_client = AsyncMock()
            mock_client.post = AsyncMock(
                return_value=mock_response(
                    200,
                    {"jsonrpc": "2.0", "result": {"status": "0x0", "logs": []}, "id": 1},
                )
            )
            intent._http_client = mock_client
            with_chain_id(mock_client)

            for _ in range(2):
                with pytest.raises(VerificationError, match="Transaction reverted"):
                    await intent.broadcast(credential, request)

            assert (intent._store is store) == (store_source != "default")
            assert isinstance(intent._store, MemoryStore)

        warnings = [r for r in caplog.records if "in-memory store" in r.getMessage()]
        assert len(warnings) == expected_warnings
        assert all("tempo.charge has no store configured" in r.getMessage() for r in warnings)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("lookup", "cause", "cause_text"),
        [
            (httpx.ReadTimeout("timed out"), httpx.ReadTimeout, "timed out"),
            (mock_response(500), httpx.HTTPStatusError, "500"),
            (
                mock_response(200, {"error": {"message": "header not found"}}),
                RuntimeError,
                "header not found",
            ),
            (mock_response(200, {"result": None}), RuntimeError, "Transaction not found"),
            (mock_response(200, {"result": "0x1"}), RuntimeError, "Invalid transaction receipt"),
        ],
        ids=["transport", "http", "rpc", "missing", "malformed"],
    )
    async def test_verify_hash_receipt_lookup_failure_is_internal(
        self,
        lookup: httpx.Response | Exception,
        cause: type[Exception],
        cause_text: str,
    ) -> None:
        """A failed receipt lookup cannot prove a pushed payment invalid."""
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        store = MemoryStore()
        tx_hash = "0xabc123"
        intent = ChargeIntent(rpc_url="https://rpc.test", store=store)

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=[lookup])
        intent._http_client = mock_client
        with_chain_id(mock_client)

        credential = make_credential(payload={"type": "hash", "hash": tx_hash}, expires=future)

        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )

        error = internal_cause(raised.value)
        assert isinstance(error, cause)
        assert cause_text in str(error)
        assert await store.get(f"mpp:charge:{tx_hash}") is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("chain_id", "cause", "cause_text"),
        [
            (httpx.ConnectError("connection refused"), httpx.ConnectError, "refused"),
            (mock_response(503), httpx.HTTPStatusError, "503"),
            (
                mock_response(200, {"error": {"message": "upstream down"}}),
                RuntimeError,
                "upstream down",
            ),
            (mock_response(200, {"jsonrpc": "2.0", "id": 1}), KeyError, "result"),
            (mock_response(200, {"result": "0xzz"}), ValueError, "0xzz"),
            (mock_response(200, {"result": hex(CHAIN_ID + 1)}), RuntimeError, "does not match"),
        ],
        ids=["transport", "http", "rpc", "missing", "malformed", "mismatch"],
    )
    async def test_validate_hash_chain_id_failure_is_internal(
        self,
        chain_id: httpx.Response | Exception,
        cause: type[Exception],
        cause_text: str,
    ) -> None:
        """A settlement RPC that cannot confirm its chain is a server fault."""
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=[chain_id])
        intent._http_client = mock_client

        credential = make_credential(payload={"type": "hash", "hash": "0xabc123"}, expires=future)

        with pytest.raises(InternalPaymentError) as raised:
            await intent.validate(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )

        error = internal_cause(raised.value)
        assert isinstance(error, cause)
        assert cause_text in str(error)
        methods = [call.kwargs["json"]["method"] for call in mock_client.post.await_args_list]
        assert methods == ["eth_chainId"]

    @pytest.mark.asyncio
    async def test_verify_transaction_success(self) -> None:
        """Should verify transaction credential with matching transfer logs."""
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")

        asset = "0x1234567890123456789012345678901234567890"
        destination = "0x4567890123456789012345678901234567890123"
        amount = 1000
        challenge_id = "challenge-transaction-success"
        realm = "api.example.com"
        memo = encode_attribution(challenge_id=challenge_id, server_id=realm)

        from_topic = "0x" + "0" * 24 + "abcd" * 10
        to_topic = "0x" + "0" * 24 + destination[2:]

        receipt_with_logs = {
            "transactionHash": _raw_transaction_hash("0xabcdef1234567890"),
            "status": "0x1",
            "logs": [
                {
                    "address": asset,
                    "topics": [TRANSFER_WITH_MEMO_TOPIC, from_topic, to_topic, memo],
                    "data": "0x" + hex(amount)[2:].zfill(64),
                }
            ],
        }

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200, {"jsonrpc": "2.0", "result": receipt_with_logs, "id": 1}
            )
        )
        intent._http_client = not_yet_included(mock_client)

        credential = make_credential(
            payload={"type": "transaction", "signature": "0xabcdef1234567890"},
            challenge_id=challenge_id,
            expires=future,
            realm=realm,
        )
        receipt = await intent.verify(
            credential,
            {
                "amount": str(amount),
                "currency": asset,
                "recipient": destination,
            },
        )

        assert receipt.status == "success"
        assert receipt.reference == _raw_transaction_hash("0xabcdef1234567890")
        assert mock_client.post.await_args is not None
        assert mock_client.post.await_args.kwargs["json"]["method"] == "eth_sendRawTransactionSync"

    @pytest.mark.asyncio
    async def test_verify_transaction_accepts_transfer_with_memo_logs(self) -> None:
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")

        asset = "0x1234567890123456789012345678901234567890"
        destination = "0x4567890123456789012345678901234567890123"
        amount = 1000
        memo = encode_attribution(challenge_id="test", server_id="test.example.com")

        receipt_with_logs = {
            "transactionHash": _raw_transaction_hash("0xabcdef1234567890"),
            "status": "0x1",
            "logs": [
                {
                    "address": asset,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + destination[2:],
                        memo,
                    ],
                    "data": "0x" + hex(amount)[2:].zfill(64),
                }
            ],
        }

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200, {"jsonrpc": "2.0", "result": receipt_with_logs, "id": 1}
            )
        )
        intent._http_client = not_yet_included(mock_client)

        credential = make_credential(
            payload={"type": "transaction", "signature": "0xabcdef1234567890"},
            expires=future,
        )
        receipt = await intent.verify(
            credential,
            {
                "amount": str(amount),
                "currency": asset,
                "recipient": destination,
            },
        )

        assert receipt.status == "success"
        assert receipt.reference == _raw_transaction_hash("0xabcdef1234567890")

    @pytest.mark.asyncio
    async def test_verify_transaction_rejects_plain_transfer_without_challenge_bound_memo(
        self,
    ) -> None:
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")

        asset = "0x1234567890123456789012345678901234567890"
        destination = "0x4567890123456789012345678901234567890123"
        amount = 1000

        receipt_with_logs = {
            "transactionHash": "0xtxhash123",
            "status": "0x1",
            "logs": [
                {
                    "address": asset,
                    "topics": [
                        TRANSFER_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + destination[2:],
                    ],
                    "data": "0x" + hex(amount)[2:].zfill(64),
                }
            ],
        }

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200, {"jsonrpc": "2.0", "result": receipt_with_logs, "id": 1}
            )
        )
        intent._http_client = not_yet_included(mock_client)

        credential = make_credential(
            payload={"type": "transaction", "signature": "0xabcdef1234567890"},
            challenge_id="challenge-123",
            expires=future,
            realm="api.example.com",
        )

        # The transfer landed, so this is a final answer rather than an internal error.
        with pytest.raises(CredentialReplayedError, match="memo is not bound to this challenge"):
            await intent.verify(
                credential,
                {
                    "amount": str(amount),
                    "currency": asset,
                    "recipient": destination,
                },
            )

    @pytest.mark.asyncio
    async def test_verify_transaction_rejects_wrong_challenge_bound_memo(self) -> None:
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")

        asset = "0x1234567890123456789012345678901234567890"
        destination = "0x4567890123456789012345678901234567890123"
        amount = 1000
        memo = encode_attribution(challenge_id="challenge-a", server_id="api.example.com")

        receipt_with_logs = {
            "transactionHash": "0xtxhash123",
            "status": "0x1",
            "logs": [
                {
                    "address": asset,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + destination[2:],
                        memo,
                    ],
                    "data": "0x" + hex(amount)[2:].zfill(64),
                }
            ],
        }

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200, {"jsonrpc": "2.0", "result": receipt_with_logs, "id": 1}
            )
        )
        intent._http_client = not_yet_included(mock_client)

        credential = make_credential(
            payload={"type": "transaction", "signature": "0xabcdef1234567890"},
            challenge_id="challenge-b",
            expires=future,
            realm="api.example.com",
        )

        # The transfer landed, so this is a final answer rather than an internal error.
        with pytest.raises(CredentialReplayedError, match="memo is not bound to this challenge"):
            await intent.verify(
                credential,
                {
                    "amount": str(amount),
                    "currency": asset,
                    "recipient": destination,
                },
            )

    @pytest.mark.asyncio
    async def test_verify_transaction_records_hash_and_blocks_hash_reuse(self) -> None:
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        store = MemoryStore()
        intent = ChargeIntent(rpc_url="https://rpc.test", store=store)

        asset = "0x1234567890123456789012345678901234567890"
        destination = "0x4567890123456789012345678901234567890123"
        raw_signature = "0xabcdef1234567890"
        tx_hash = _raw_transaction_hash(raw_signature)
        memo = encode_attribution(
            challenge_id="challenge-123",
            server_id="api.example.com",
        )
        receipt_with_logs = {
            "transactionHash": tx_hash,
            "status": "0x1",
            "logs": [
                {
                    "address": asset,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + destination[2:],
                        memo,
                    ],
                    "data": amount_data(1000),
                }
            ],
        }

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            side_effect=[
                mock_response(200, {"jsonrpc": "2.0", "result": receipt_with_logs, "id": 1}),
                mock_response(200, {"jsonrpc": "2.0", "result": receipt_with_logs, "id": 1}),
            ]
        )
        intent._http_client = not_yet_included(mock_client)

        transaction_credential = make_credential(
            payload={"type": "transaction", "signature": raw_signature},
            challenge_id="challenge-123",
            expires=future,
            realm="api.example.com",
        )
        request = {
            "amount": "1000",
            "currency": asset,
            "recipient": destination,
        }

        receipt = await intent.verify(transaction_credential, request)
        assert receipt.status == "success"
        assert receipt.reference == tx_hash
        assert await store.get(f"mpp:charge:{tx_hash}") is not None

        hash_credential = make_credential(
            payload={"type": "hash", "hash": tx_hash},
            challenge_id="challenge-123",
            expires=future,
            realm="api.example.com",
        )

        with pytest.raises(VerificationError, match="Transaction hash already used"):
            await intent.verify(hash_credential, request)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("explicit_store", [False, True])
    async def test_verify_transaction_rejects_duplicate_without_rpc(
        self,
        explicit_store: bool,
    ) -> None:
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        store = MemoryStore()
        intent = ChargeIntent(rpc_url="https://rpc.test", store=store if explicit_store else None)

        asset = "0x1234567890123456789012345678901234567890"
        destination = "0x4567890123456789012345678901234567890123"
        raw_signature = "0xabcdef1234567890"
        tx_hash = _raw_transaction_hash(raw_signature)
        challenge_id = "challenge-123"
        realm = "api.example.com"
        memo = encode_attribution(challenge_id=challenge_id, server_id=realm)
        receipt_with_logs = {
            "transactionHash": tx_hash,
            "status": "0x1",
            "logs": [
                {
                    "address": asset,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + destination[2:],
                        memo,
                    ],
                    "data": amount_data(1000),
                }
            ],
        }

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            side_effect=[
                mock_response(200, {"jsonrpc": "2.0", "result": receipt_with_logs, "id": 1}),
                mock_response(200, {"jsonrpc": "2.0", "result": receipt_with_logs, "id": 1}),
            ]
        )
        intent._http_client = mock_client

        credential = make_credential(
            payload={"type": "transaction", "signature": raw_signature},
            challenge_id=challenge_id,
            expires=future,
            realm=realm,
        )
        request = {
            "amount": "1000",
            "currency": asset,
            "recipient": destination,
        }

        started = asyncio.Event()
        finish = asyncio.Event()

        async def broadcast(*args, **kwargs):
            started.set()
            await finish.wait()
            return mock_response(200, {"jsonrpc": "2.0", "result": receipt_with_logs, "id": 1})

        mock_client.post.side_effect = broadcast
        not_yet_included(mock_client)
        first = asyncio.create_task(intent.verify(credential, request))
        await started.wait()
        try:
            with pytest.raises(VerificationError, match="Transaction hash already used"):
                await asyncio.wait_for(intent.verify(credential, request), timeout=1)
        finally:
            finish.set()
        first_receipt = await first
        with pytest.raises(VerificationError, match="Transaction hash already used"):
            await asyncio.wait_for(intent.verify(credential, request), timeout=1)

        assert first_receipt.reference == tx_hash
        methods = [call.kwargs["json"]["method"] for call in mock_client.post.await_args_list]
        assert methods == ["eth_getTransactionReceipt", "eth_sendRawTransactionSync"]

        if not explicit_store:
            assert intent._store is not None
            for index in range(9_999):
                await intent._store.put(f"reserved:{index}", "hash")
            with pytest.raises(RuntimeError, match="Replay store capacity reached"):
                await intent._store.put("overflow", "hash")
            with pytest.raises(VerificationError, match="Transaction hash already used"):
                await intent.verify(credential, request)

    @pytest.mark.asyncio
    async def test_verify_transaction_releases_hash_on_failed_receipt(self) -> None:
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        store = MemoryStore()
        intent = ChargeIntent(rpc_url="https://rpc.test", store=store)
        raw_signature = "0xabcdef1234567890"
        tx_hash = _raw_transaction_hash(raw_signature)

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {
                    "jsonrpc": "2.0",
                    "result": {"transactionHash": tx_hash, "status": "0x0", "logs": []},
                    "id": 1,
                },
            )
        )
        intent._http_client = mock_client

        credential = make_credential(
            payload={"type": "transaction", "signature": raw_signature},
            expires=future,
        )

        with pytest.raises(VerificationError, match="transaction reverted") as raised:
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )
        # A reverted receipt for the signed hash is final, so it is not an internal error.
        assert raised.value.details == {"revertedTransaction": tx_hash}

        assert await store.get(f"mpp:charge:{tx_hash}") is None

    @pytest.mark.asyncio
    async def test_reverted_transaction_is_retried_with_a_fresh_challenge(self) -> None:
        from mpp import Challenge, Credential
        from mpp.methods.tempo.intents import _assert_not_reverted
        from mpp.server.verify import verify_or_challenge

        tx_hash = "0x" + "ab" * 32

        class Reverted:
            name = "charge"

            async def verify(self, credential, request):
                _assert_not_reverted({"transactionHash": tx_hash, "status": "0x0"}, tx_hash)

        options = {
            "intent": Reverted(),
            "request": {"amount": "100"},
            "realm": "example.com",
            "secret_key": "secret",
        }
        issued = await verify_or_challenge(authorization=None, **options)
        assert isinstance(issued, Challenge)
        credential = Credential(challenge=issued.to_echo(), payload={})
        with pytest.raises(VerificationError, match="transaction reverted") as raised:
            await verify_or_challenge(authorization=credential.to_authorization(), **options)
        # The reverted Credential is final, so the 402 offers a new Challenge instead of
        # inviting the client to resend it.
        assert isinstance(raised.value.retry_challenge, Challenge)
        assert raised.value.retry_challenge.id != issued.id
        assert raised.value.details == {"revertedTransaction": tx_hash}

    @pytest.mark.asyncio
    async def test_reverted_sponsored_charge_near_route_expiry_keeps_its_402(self) -> None:
        from mpp import Challenge, Credential
        from mpp.methods.tempo.intents import _assert_not_reverted
        from mpp.server.verify import verify_or_challenge

        tx_hash = "0x" + "ab" * 32

        class Reverted:
            name = "charge"

            async def verify(self, credential, request):
                _assert_not_reverted({"transactionHash": tx_hash, "status": "0x0"}, tx_hash)

        options = {
            "intent": Reverted(),
            "method": "tempo",
            "request": {
                "amount": "100",
                "currency": PATH_USD,
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
            },
            "realm": "example.com",
            "secret_key": "secret",
            "expires": (datetime.now(UTC) + timedelta(seconds=16)).isoformat(),
        }
        issued = await verify_or_challenge(authorization=None, **options)
        assert isinstance(issued, Challenge)
        credential = Credential(challenge=issued.to_echo(), payload={})
        # Less than the 15 seconds a sponsored Challenge needs is left of the route's expiry.
        await asyncio.sleep(1.2)
        with pytest.raises(VerificationError, match="transaction reverted") as raised:
            await verify_or_challenge(authorization=credential.to_authorization(), **options)
        assert isinstance(raised.value.retry_challenge, Challenge)
        assert raised.value.details == {"revertedTransaction": tx_hash}

    @pytest.mark.asyncio
    @pytest.mark.parametrize("fail_prepare", [False, True])
    async def test_prepare_broadcast_receives_the_broadcast_bytes(self, fail_prepare: bool) -> None:
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        prepared: list[str] = []

        async def prepare_broadcast(serialized_transaction: str) -> None:
            prepared.append(serialized_transaction)
            if fail_prepare:
                raise RuntimeError("fence write failed")

        store = MemoryStore()
        intent = ChargeIntent(
            rpc_url="https://rpc.test", store=store, prepare_broadcast=prepare_broadcast
        )
        raw_signature = "0xabcdef1234567890"
        tx_hash = _raw_transaction_hash(raw_signature)
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {
                    "jsonrpc": "2.0",
                    "result": {"transactionHash": tx_hash, "status": "0x0", "logs": []},
                    "id": 1,
                },
            )
        )
        intent._http_client = not_yet_included(mock_client)
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_signature},
            expires=future,
        )
        request = {
            "amount": "1000",
            "currency": "0x1234567890123456789012345678901234567890",
            "recipient": "0x4567890123456789012345678901234567890123",
        }

        if fail_prepare:
            with pytest.raises(RuntimeError, match="fence write failed"):
                await intent.verify(credential, request)
            # Nothing is broadcast, and the credential stays redeemable.
            [lookup] = mock_client.post.await_args_list
            assert lookup.kwargs["json"]["method"] == "eth_getTransactionReceipt"
            assert await store.get(f"mpp:charge:{tx_hash}") is None
        else:
            with pytest.raises(VerificationError, match="transaction reverted"):
                await intent.verify(credential, request)
            [lookup, call] = mock_client.post.await_args_list
            assert lookup.kwargs["json"]["method"] == "eth_getTransactionReceipt"
            assert call.kwargs["json"]["method"] == "eth_sendRawTransactionSync"
            assert call.kwargs["json"]["params"][0] == prepared[0]
        assert prepared == [raw_signature]

    def test_prepare_broadcast_is_refused_with_a_relay(self) -> None:
        from mpp.methods.tempo.relay import Relay

        async def prepare_broadcast(serialized_transaction: str) -> None:
            pass

        with pytest.raises(ValueError, match="prepare_broadcast is not supported with relay"):
            tempo_server.charge(
                recipient="0x4567890123456789012345678901234567890123",
                currencies=[PATH_USD],
                chain_id=TESTNET_CHAIN_ID,
                relay=Relay(api_key="test"),
                prepare_broadcast=prepare_broadcast,
            )

    @pytest.mark.asyncio
    async def test_verify_transaction_rpc_error(self) -> None:
        """Should raise on RPC error."""
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {"jsonrpc": "2.0", "error": {"message": "insufficient funds"}, "id": 1},
            )
        )
        intent._http_client = not_yet_included(mock_client)

        credential = make_credential(
            payload={"type": "transaction", "signature": "0xabcdef1234567890"},
            expires=future,
        )
        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )
        assert_unconfirmed_after_broadcast(raised.value, "Transaction submission failed")

    @pytest.mark.asyncio
    async def test_verify_transaction_releases_reservation_on_rpc_error(self) -> None:
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        store = MemoryStore()
        intent = ChargeIntent(rpc_url="https://rpc.test", store=store)
        raw_signature = "0xabcdef1234567890"
        tx_hash = _raw_transaction_hash(raw_signature)

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {"jsonrpc": "2.0", "error": {"message": "insufficient funds"}, "id": 1},
            )
        )
        intent._http_client = not_yet_included(mock_client)

        credential = make_credential(
            payload={"type": "transaction", "signature": raw_signature},
            expires=future,
        )

        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )
        assert_unconfirmed_after_broadcast(raised.value, "Transaction submission failed")

        assert await store.get(f"mpp:charge:{tx_hash}") is None

    @pytest.mark.asyncio
    async def test_verify_transaction_unknown_type_error_releases_reservation(self) -> None:
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        store = MemoryStore()
        intent = ChargeIntent(rpc_url="https://rpc.test", store=store)
        raw_signature = "0xabcdef1234567890"
        tx_hash = _raw_transaction_hash(raw_signature)

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {
                    "jsonrpc": "2.0",
                    "error": {"message": "unknown transaction type"},
                    "id": 1,
                },
            )
        )
        intent._http_client = not_yet_included(mock_client)

        credential = make_credential(
            payload={"type": "transaction", "signature": raw_signature},
            expires=future,
        )

        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )
        assert_unconfirmed_after_broadcast(raised.value, "Transaction submission failed")

        assert await store.get(f"mpp:charge:{tx_hash}") is None
        methods = [call.kwargs["json"]["method"] for call in mock_client.post.await_args_list]
        # A definitive error still gets one receipt lookup before giving up.
        assert methods == [
            "eth_getTransactionReceipt",
            "eth_sendRawTransactionSync",
            "eth_getTransactionReceipt",
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("outcome", "expected_error"),
        [
            pytest.param("included", None, id="included"),
            pytest.param("missing", "Broadcast reply unavailable", id="missing"),
            pytest.param("lookup_error", "Broadcast reply unavailable", id="lookup-error"),
            pytest.param("wrong_hash", "does not match submitted", id="wrong-hash"),
            pytest.param("wrong_transfer", None, id="wrong-transfer"),
            pytest.param("reverted", None, id="reverted"),
        ],
    )
    async def test_verify_transaction_recovers_receipt_after_rpc_error(
        self, outcome: str, expected_error: str | None
    ) -> None:
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        store = MemoryStore()
        intent = ChargeIntent(rpc_url="https://rpc.test", store=store)

        asset = "0x1234567890123456789012345678901234567890"
        destination = "0x4567890123456789012345678901234567890123"
        raw_signature = "0xabcdef1234567890"
        tx_hash = _raw_transaction_hash(raw_signature)
        challenge_id = "challenge-123"
        realm = "api.example.com"
        memo = encode_attribution(challenge_id=challenge_id, server_id=realm)
        receipt = {
            "transactionHash": "0x" + "12" * 32 if outcome == "wrong_hash" else tx_hash,
            "status": "0x0" if outcome == "reverted" else "0x1",
            "logs": [
                {
                    "address": asset,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + destination[2:],
                        memo,
                    ],
                    "data": amount_data(1 if outcome == "wrong_transfer" else 1000),
                }
            ],
        }
        lookups: list[str] = []

        async def post(url: str, *, json: dict) -> httpx.Response:
            if json["method"] == "eth_sendRawTransactionSync":
                return mock_response(
                    200, {"error": {"code": -32000, "message": "Broadcast reply unavailable"}}
                )
            assert json["method"] == "eth_getTransactionReceipt"
            lookups.append(json["params"][0])
            if outcome == "missing":
                return mock_response(200, {"result": None})
            if outcome == "lookup_error":
                raise httpx.ConnectError("lookup unavailable")
            return mock_response(200, {"result": receipt})

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=post)
        intent._http_client = not_yet_included(mock_client)

        credential = make_credential(
            payload={"type": "transaction", "signature": raw_signature},
            challenge_id=challenge_id,
            expires=future,
            realm=realm,
        )
        request = {"amount": "1000", "currency": asset, "recipient": destination}

        if outcome == "included":
            result = await intent.verify(credential, request)
            assert result.reference == tx_hash
            assert await store.get(f"mpp:charge:{tx_hash}") is not None
        elif outcome == "reverted":
            with pytest.raises(VerificationError, match="transaction reverted") as raised:
                await intent.verify(credential, request)
            assert raised.value.details == {"revertedTransaction": tx_hash}
            assert await store.get(f"mpp:charge:{tx_hash}") is None
        else:
            with pytest.raises(InternalPaymentError) as raised:
                await intent.verify(credential, request)
            if expected_error is not None:
                assert expected_error in str(internal_cause(raised.value))
            assert await store.get(f"mpp:charge:{tx_hash}") is None
        assert lookups == [tx_hash]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "lookup_failure",
        [None, "rpc", "transport", "cancelled", "initial_missing", "initial_malformed"],
    )
    async def test_verify_transaction_already_known_error_fetches_receipt(
        self,
        lookup_failure: str | None,
    ) -> None:
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        store = MemoryStore()
        intent = ChargeIntent(rpc_url="https://rpc.test", store=store)

        asset = "0x1234567890123456789012345678901234567890"
        destination = "0x4567890123456789012345678901234567890123"
        raw_signature = "0xabcdef1234567890"
        tx_hash = _raw_transaction_hash(raw_signature)
        challenge_id = "challenge-123"
        realm = "api.example.com"
        memo = encode_attribution(challenge_id=challenge_id, server_id=realm)
        receipt_with_logs = {
            "transactionHash": tx_hash,
            "status": "0x1",
            "logs": [
                {
                    "address": asset,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + destination[2:],
                        memo,
                    ],
                    "data": amount_data(1000),
                }
            ],
        }

        # Each attempt first finds the transaction not yet included.
        not_included = mock_response(200, {"jsonrpc": "2.0", "result": None, "id": 1})
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            side_effect=[
                not_included,
                mock_response(
                    200,
                    {"jsonrpc": "2.0", "error": {"message": "already known"}, "id": 1},
                ),
                mock_response(200, {"jsonrpc": "2.0", "result": receipt_with_logs, "id": 1}),
            ]
        )
        intent._http_client = mock_client

        credential = make_credential(
            payload={"type": "transaction", "signature": raw_signature},
            challenge_id=challenge_id,
            expires=future,
            realm=realm,
        )
        request = {
            "amount": "1000",
            "currency": asset,
            "recipient": destination,
        }

        if lookup_failure is not None:
            failed_lookup = {
                "rpc": mock_response(200, {"error": {"message": "temporarily unavailable"}}),
                "transport": httpx.ReadTimeout("receipt lookup timed out"),
                "cancelled": asyncio.CancelledError(),
                "initial_missing": mock_response(200, {"result": None}),
                "initial_malformed": mock_response(200, {"result": "invalid"}),
            }[lookup_failure]
            mock_client.post.side_effect = [
                not_included,
                mock_response(200, {"error": {"message": "already known"}}),
                failed_lookup,
                not_included,
                mock_response(200, {"error": {"message": "already known"}}),
                mock_response(200, {"result": receipt_with_logs}),
            ]
            if lookup_failure.startswith("initial_"):
                mock_client.post.side_effect = [
                    not_included,
                    failed_lookup,
                    not_included,
                    mock_response(200, {"error": {"message": "already known"}}),
                    mock_response(200, {"result": receipt_with_logs}),
                ]
            with pytest.raises((InternalPaymentError, asyncio.CancelledError)):
                await intent.verify(credential, request)
            assert await store.get(f"mpp:charge:{tx_hash}") is None

        receipt = await intent.verify(credential, request)
        with pytest.raises(CredentialReplayedError):
            await intent.verify(credential, request)

        assert receipt.reference == tx_hash
        assert await store.get(f"mpp:charge:{tx_hash}") is not None
        methods = [call.kwargs["json"]["method"] for call in mock_client.post.await_args_list]
        expected_methods = [
            "eth_getTransactionReceipt",
            "eth_sendRawTransactionSync",
            "eth_getTransactionReceipt",
        ]
        if lookup_failure:
            expected_methods = (
                ["eth_getTransactionReceipt", "eth_sendRawTransactionSync"]
                if lookup_failure.startswith("initial_")
                else expected_methods
            ) + expected_methods
        assert methods == expected_methods

    @pytest.mark.parametrize(
        ("error", "expected"),
        [
            pytest.param(httpx.ReadTimeout("read timed out"), True, id="read-timeout"),
            pytest.param(httpx.WriteTimeout("write timed out"), True, id="write-timeout"),
            pytest.param(httpx.ReadError("connection reset"), True, id="read-error"),
            pytest.param(httpx.RemoteProtocolError("disconnected"), True, id="disconnect"),
            pytest.param(TimeoutError("deadline"), True, id="local-deadline"),
            pytest.param(http_status_error(502), True, id="http-502"),
            pytest.param(
                chained(VerificationError("send failed"), httpx.ReadTimeout("read timed out")),
                True,
                id="chained-timeout",
            ),
            pytest.param(VerificationError("AlreadyKnown"), True, id="already-known-exception"),
            pytest.param({"error": {"code": -32000, "message": "already known"}}, True),
            pytest.param({"error": {"code": -32010, "message": "Known transaction: 0xab"}}, True),
            pytest.param({"error": {"code": 4, "message": "not confirmed"}}, True, id="eip-7966"),
            pytest.param(
                {
                    "error": {
                        "code": -32000,
                        "message": EXPIRING_NONCE_REPLAY_MESSAGE,
                    }
                },
                True,
                id="expiring-nonce-replay",
            ),
            pytest.param(
                VerificationError(
                    f"Transaction submission failed: {EXPIRING_NONCE_REPLAY_MESSAGE}"
                ),
                True,
                id="expiring-nonce-replay-exception",
            ),
            pytest.param(httpx.ConnectError("connection refused"), False, id="connect-error"),
            pytest.param(httpx.ConnectTimeout("connect timed out"), False, id="connect-timeout"),
            pytest.param(httpx.PoolTimeout("pool exhausted"), False, id="pool-timeout"),
            pytest.param(http_status_error(429), False, id="http-429"),
            pytest.param(
                chained(VerificationError("send failed"), httpx.ConnectError("refused")),
                False,
                id="chained-connect-error",
            ),
            pytest.param(VerificationError("invalid signature"), False, id="other-exception"),
            pytest.param({"error": {"code": -32601, "message": "method not found"}}, False),
            pytest.param({"error": {"code": -32602, "message": "invalid params"}}, False),
            pytest.param({"error": {"code": -32000, "message": "insufficient funds"}}, False),
            pytest.param({"error": {"code": -32000, "message": "invalid signature"}}, False),
            pytest.param({"error": {"code": -32000, "message": "execution reverted"}}, False),
            pytest.param({"error": {"code": -32000, "message": "unknown transaction type"}}, False),
        ],
    )
    def test_is_ambiguous_broadcast_error(self, error: Exception | dict, expected: bool) -> None:
        assert _is_ambiguous_broadcast_error(error, resubmitted=True) is expected

    @pytest.mark.parametrize(
        "error",
        [
            pytest.param(
                {"error": {"code": -32000, "message": EXPIRING_NONCE_REPLAY_MESSAGE}},
                id="rpc-error",
            ),
            pytest.param(
                VerificationError(
                    f"Transaction submission failed: {EXPIRING_NONCE_REPLAY_MESSAGE}"
                ),
                id="exception",
            ),
        ],
    )
    def test_expiring_nonce_replay_is_definitive_for_a_first_submission(
        self, error: Exception | dict
    ) -> None:
        """Another envelope of the same sender transaction may hold the replay slot."""
        assert _is_ambiguous_broadcast_error(error) is False

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("send", "lookup_plan", "expected_error", "expected_lookups"),
        [
            pytest.param("already_known", ["pending", "mined"], None, 2, id="already-known-mined"),
            pytest.param(
                "expiring_nonce_replay",
                ["mined"],
                None,
                1,
                id="expiring-nonce-replay-mined",
            ),
            pytest.param("sync_timeout", ["pending", "mined"], None, 2, id="sync-timeout-mined"),
            pytest.param("read_timeout", ["pending", "mined"], None, 2, id="read-timeout-mined"),
            pytest.param("disconnect", ["mined"], None, 1, id="disconnect-mined"),
            pytest.param("gateway", ["mined"], None, 1, id="http-5xx-mined"),
            pytest.param("hang", ["mined"], None, 1, id="send-budget-exhausted-mined"),
            pytest.param(
                "already_known",
                ["pending"],
                (VerificationError, "already known"),
                2,
                id="already-known-never-mined",
            ),
            pytest.param(
                "read_timeout",
                ["pending"],
                (httpx.ReadTimeout, "send timed out"),
                2,
                id="read-timeout-never-mined",
            ),
            pytest.param(
                "hang",
                ["pending"],
                (TimeoutError, "timed out after 0.2s"),
                2,
                id="send-budget-exhausted-polls-reserved-window",
            ),
            pytest.param(
                "expiring_nonce_replay",
                ["pending"],
                (VerificationError, "ExpiringNonceReplay"),
                1,
                id="expiring-nonce-replay-not-mined",
            ),
            pytest.param(
                "already_known",
                ["rpc_error"],
                (VerificationError, "already known"),
                1,
                id="lookup-rpc-error-keeps-broadcast-error",
            ),
            pytest.param(
                "read_timeout",
                ["transport_error"],
                (httpx.ReadTimeout, "send timed out"),
                1,
                id="lookup-transport-error-keeps-broadcast-error",
            ),
            pytest.param(
                "already_known",
                ["hang"],
                (VerificationError, "already known"),
                1,
                id="lookup-bounded-by-deadline",
            ),
            pytest.param(
                "already_known",
                ["wrong_hash"],
                (VerificationError, "does not match submitted transaction"),
                1,
                id="receipt-hash-mismatch",
            ),
        ],
    )
    async def test_verify_transaction_recovers_receipt_after_ambiguous_send(
        self,
        monkeypatch: pytest.MonkeyPatch,
        send: str,
        lookup_plan: list[str],
        expected_error: tuple[type[Exception], str | None] | None,
        expected_lookups: int,
    ) -> None:
        from mpp.store import MemoryStore

        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        store = MemoryStore()
        intent = ChargeIntent(rpc_url="https://rpc.test", store=store, confirmation_timeout=0.3)

        asset = "0x1234567890123456789012345678901234567890"
        destination = "0x4567890123456789012345678901234567890123"
        raw_signature = "0xabcdef1234567890"
        tx_hash = _raw_transaction_hash(raw_signature)
        challenge_id = "challenge-123"
        realm = "api.example.com"
        memo = encode_attribution(challenge_id=challenge_id, server_id=realm)
        receipt_with_logs = {
            "transactionHash": tx_hash,
            "status": "0x1",
            "logs": [
                {
                    "address": asset,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + destination[2:],
                        memo,
                    ],
                    "data": amount_data(1000),
                }
            ],
        }
        send_results: dict[str, httpx.Response | Exception] = {
            "already_known": mock_response(200, {"error": {"message": "already known"}}),
            "expiring_nonce_replay": mock_response(
                200, {"error": {"code": -32000, "message": EXPIRING_NONCE_REPLAY_MESSAGE}}
            ),
            "sync_timeout": mock_response(
                200, {"error": {"code": 4, "message": "wasn't confirmed within 200ms"}}
            ),
            "read_timeout": httpx.ReadTimeout("send timed out"),
            "disconnect": httpx.RemoteProtocolError("server disconnected"),
            "gateway": mock_response(502, {}),
        }
        lookup_results = {
            "pending": {"result": None},
            "mined": {"result": receipt_with_logs},
            "wrong_hash": {"result": {**receipt_with_logs, "transactionHash": "0x" + "12" * 32}},
            "rpc_error": {"error": {"message": "lookup unavailable"}},
        }
        sync_params: list[list] = []
        lookups: list[str] = []

        async def post(url: str, *, json: dict) -> httpx.Response:
            if json["method"] == "eth_sendRawTransactionSync":
                sync_params.append(json["params"])
                if send == "hang":
                    await asyncio.sleep(10)
                result = send_results[send]
                if isinstance(result, Exception):
                    raise result
                return result
            assert json["method"] == "eth_getTransactionReceipt"
            assert json["params"] == [tx_hash]
            outcome = lookup_plan[min(len(lookups), len(lookup_plan) - 1)]
            lookups.append(outcome)
            if outcome == "hang":
                await asyncio.sleep(10)
            if outcome == "transport_error":
                raise httpx.ConnectError("lookup unavailable")
            return mock_response(200, lookup_results[outcome])

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=post)
        intent._http_client = not_yet_included(mock_client)

        credential = make_credential(
            payload={"type": "transaction", "signature": raw_signature},
            challenge_id=challenge_id,
            expires=future,
            realm=realm,
        )
        request = {"amount": "1000", "currency": asset, "recipient": destination}

        started = time.monotonic()
        if expected_error is None:
            receipt = await intent.verify(credential, request)
            assert receipt.reference == tx_hash
            assert len(lookups) == expected_lookups
            assert await store.get(f"mpp:charge:{tx_hash}") is not None
        else:
            # After broadcast, giving up surfaces the original broadcast error as the cause.
            error_type, error_match = expected_error
            with pytest.raises(InternalPaymentError) as raised:
                await intent.verify(credential, request)
            cause = internal_cause(raised.value)
            assert isinstance(cause, error_type)
            assert re.search(error_match or "", str(cause))
            assert len(lookups) >= expected_lookups
            assert await store.get(f"mpp:charge:{tx_hash}") is None
            # No receipt appeared for an ambiguous broadcast: a server answers
            # payment-outcome-unknown for this transaction (mppx#1658).
            definite = error_match in (
                "ExpiringNonceReplay",
                "does not match submitted transaction",
            )
            assert isinstance(raised.value, _BroadcastOutcomeUnknownError) is not definite
            if isinstance(raised.value, _BroadcastOutcomeUnknownError):
                assert raised.value.transaction_hash == tx_hash
        assert time.monotonic() - started < 1
        assert sync_params == [[raw_signature, 200]]

    @pytest.mark.parametrize(
        ("raw_tx", "expected"),
        [
            pytest.param(tempo_tx(1_700_000_000), 1_700_000_000, id="0x76"),
            pytest.param(tempo_tx(1_700_000_000, type_id="78"), 1_700_000_000, id="0x78"),
            pytest.param(tempo_tx(None), None, id="no-valid-before"),
            pytest.param(tempo_tx(1, type_id="02"), None, id="not-tempo"),
            pytest.param("0x76" + bytes(rlp.encode([1, 2])).hex(), None, id="short"),
            pytest.param("0x76ff", None, id="malformed-rlp"),
            pytest.param("0x76zz", None, id="malformed-hex"),
        ],
    )
    def test_transaction_valid_before(self, raw_tx: str, expected: int | None) -> None:
        assert _transaction_valid_before(raw_tx) == expected

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("validity_left", "deadline_left", "lookup", "expected_lookups", "elapsed"),
        [
            pytest.param(None, 0.3, "pending", None, (0.29, 0.6), id="no-valid-before"),
            pytest.param(3600.0, 0.3, "pending", None, (0.29, 0.6), id="long-validity"),
            pytest.param(0.1, 0.3, "pending", None, (0.09, 0.25), id="cap-ends-polling"),
            pytest.param(0.1, 0.3, "late", None, (0.09, 0.25), id="cap-final-lookup-mined"),
            pytest.param(3600.0, 0.3, "mined", 1, (0.0, 0.1), id="valid-mined"),
            pytest.param(-8.0, 0.3, "mined", 1, (0.0, 0.05), id="expired-final-lookup-mined"),
            pytest.param(-8.0, 0.3, "pending", 1, (0.0, 0.05), id="expired-final-lookup-pending"),
            pytest.param(-8.0, 0.3, "error", 1, (0.0, 0.05), id="expired-final-lookup-error"),
            pytest.param(-8.0, -1.0, "mined", 1, (0.0, 0.05), id="expired-no-deadline-left"),
        ],
    )
    async def test_recover_receipt_stops_after_transaction_expiry(
        self,
        monkeypatch: pytest.MonkeyPatch,
        validity_left: float | None,
        deadline_left: float,
        lookup: str,
        expected_lookups: int | None,
        elapsed: tuple[float, float],
    ) -> None:
        from types import SimpleNamespace

        from mpp.methods.tempo.intents import VALID_BEFORE_GRACE

        # Pin wall-clock time so ``valid_before + grace`` is ``validity_left`` away.
        valid_before = 1_000_000
        now = valid_before + VALID_BEFORE_GRACE - (validity_left or 0.0)
        monkeypatch.setattr(
            "mpp.methods.tempo.intents.time",
            SimpleNamespace(time=lambda: now, monotonic=time.monotonic),
        )
        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)

        asset = "0x1234567890123456789012345678901234567890"
        destination = "0x4567890123456789012345678901234567890123"
        challenge_id = "challenge-123"
        realm = "api.example.com"
        raw_tx = tempo_tx(None if validity_left is None else valid_before)
        tx_hash = _raw_transaction_hash(raw_tx)
        receipt = {
            "transactionHash": tx_hash,
            "status": "0x1",
            "logs": [
                {
                    "address": asset,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + destination[2:],
                        encode_attribution(challenge_id=challenge_id, server_id=realm),
                    ],
                    "data": amount_data(1000),
                }
            ],
        }
        started = time.monotonic()

        async def post(url: str, *, json: dict) -> httpx.Response:
            if lookup == "error":
                raise httpx.ReadError("lookup unavailable")
            # "late" receipts only appear once the validity cap has ended polling.
            mined = lookup == "mined" or (
                lookup == "late" and time.monotonic() >= started + (validity_left or 0.0)
            )
            return mock_response(200, {"result": receipt if mined else None})

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=post)
        intent = ChargeIntent(rpc_url="https://rpc.test")
        error = VerificationError("Transaction submission failed: already known")
        request = ChargeRequest.model_validate(
            {"amount": "1000", "currency": asset, "recipient": destination}
        )

        recovery = intent._recover_broadcast_receipt(
            mock_client,
            raw_tx,
            tx_hash,
            request,
            challenge_id=challenge_id,
            realm=realm,
            deadline=started + deadline_left,
            error=error,
        )
        if lookup in ("mined", "late"):
            assert (await recovery).reference == tx_hash
        else:
            with pytest.raises(VerificationError) as exc_info:
                await recovery
            assert exc_info.value is error
        assert elapsed[0] <= time.monotonic() - started < elapsed[1]
        if expected_lookups is None:
            assert mock_client.post.await_count > 1
        else:
            assert mock_client.post.await_count == expected_lookups

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "send_result",
        [
            pytest.param(httpx.ConnectError("connection refused"), id="connect-error"),
            pytest.param(httpx.PoolTimeout("pool exhausted"), id="pool-timeout"),
            pytest.param({"error": {"code": -32601, "message": "method not found"}}, id="-32601"),
            pytest.param({"error": {"code": -32602, "message": "invalid params"}}, id="-32602"),
            pytest.param(
                {"error": {"code": -32000, "message": "invalid signature"}}, id="invalid-signature"
            ),
            pytest.param(
                {"error": {"code": -32000, "message": "execution reverted"}}, id="generic-32000"
            ),
            pytest.param(429, id="http-429"),
        ],
    )
    async def test_verify_transaction_definitive_send_failure_raises_original_error(
        self, send_result: Exception | dict | int
    ) -> None:
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        store = MemoryStore()
        intent = ChargeIntent(rpc_url="https://rpc.test", store=store)
        raw_signature = "0xabcdef1234567890"
        tx_hash = _raw_transaction_hash(raw_signature)

        mock_client = AsyncMock()
        if isinstance(send_result, Exception):
            mock_client.post = AsyncMock(side_effect=send_result)
        elif isinstance(send_result, int):
            mock_client.post = AsyncMock(return_value=mock_response(send_result, {}))
        else:
            mock_client.post = AsyncMock(return_value=mock_response(200, send_result))
        intent._http_client = not_yet_included(mock_client)

        credential = make_credential(
            payload={"type": "transaction", "signature": raw_signature},
            expires=future,
        )

        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )

        assert isinstance(internal_cause(raised.value), (VerificationError, httpx.HTTPError))
        assert await store.get(f"mpp:charge:{tx_hash}") is None
        # The node rejected the send, so this server has no evidence it sent the transaction.
        assert await store.get(f"mpp:charge:broadcast:{tx_hash}") is None
        methods = [call.kwargs["json"]["method"] for call in mock_client.post.await_args_list]
        # Transport failures never reached the node; JSON-RPC errors get one lookup.
        expected = ["eth_getTransactionReceipt", "eth_sendRawTransactionSync"]
        if isinstance(send_result, dict):
            expected.append("eth_getTransactionReceipt")
        assert methods == expected

    @pytest.mark.asyncio
    async def test_verify_transaction_missing_receipt(self) -> None:
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(200, {"jsonrpc": "2.0", "result": None, "id": 1})
        )
        intent._http_client = mock_client

        credential = make_credential(
            payload={"type": "transaction", "signature": "0xabcdef1234567890"},
            expires=future,
        )

        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )
        assert_unconfirmed_after_broadcast(raised.value, "No transaction receipt returned")

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("sent", "cause"),
        [
            (httpx.ReadTimeout("send timed out"), httpx.ReadTimeout),
            (mock_response(502), httpx.HTTPStatusError),
            (
                httpx.Response(
                    200, content=b"not json", request=httpx.Request("POST", "https://rpc.test")
                ),
                json.JSONDecodeError,
            ),
        ],
        ids=["timeout", "http", "invalid-json"],
    )
    async def test_verify_transaction_post_broadcast_failure_is_internal(
        self, sent: httpx.Response | Exception, cause: type[Exception]
    ) -> None:
        """Any failure once the transaction was sent may hide a landed payment."""
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        store = MemoryStore()
        intent = ChargeIntent(rpc_url="https://rpc.test", store=store)
        raw_signature = "0xabcdef1234567890"
        tx_hash = _raw_transaction_hash(raw_signature)

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=[sent])
        intent._http_client = mock_client

        credential = make_credential(
            payload={"type": "transaction", "signature": raw_signature},
            expires=future,
        )

        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )

        assert isinstance(internal_cause(raised.value), cause)
        assert await store.get(f"mpp:charge:{tx_hash}") is None

    @pytest.mark.asyncio
    async def test_verify_transaction_cancelled_broadcast_is_not_wrapped(self) -> None:
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        intent = ChargeIntent(rpc_url="https://rpc.test")

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=asyncio.CancelledError())
        intent._http_client = mock_client

        credential = make_credential(
            payload={"type": "transaction", "signature": "0xabcdef1234567890"},
            expires=future,
        )

        with pytest.raises(asyncio.CancelledError):
            await intent.verify(
                credential,
                {
                    "amount": "1000",
                    "currency": "0x1234567890123456789012345678901234567890",
                    "recipient": "0x4567890123456789012345678901234567890123",
                },
            )


class TestSponsoredTransfer:
    @pytest.mark.asyncio
    async def test_client_builds_sponsored_transaction(self, httpx_mock: HTTPXMock) -> None:
        """Client should build and return raw tx when fee_payer=True."""
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(
            account=account,
            rpc_url="https://rpc.test",
        )

        # eth_chainId
        httpx_mock.add_response(
            url="https://rpc.test",
            json={"jsonrpc": "2.0", "result": "0x1079", "id": 1},
        )
        httpx_mock.add_response(
            url="https://rpc.test",
            json={"jsonrpc": "2.0", "result": "0x1", "id": 1},
        )
        # eth_estimateGas
        httpx_mock.add_response(
            url="https://rpc.test",
            json={"jsonrpc": "2.0", "result": "0x186a0", "id": 1},
        )

        challenge = Challenge(
            id="test-sponsored",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"feePayer": True},
            },
            realm="test.example.com",
            request_b64="e30",
        )

        credential = await method.create_credential(challenge)

        assert credential.challenge.id == "test-sponsored"
        assert credential.payload["type"] == "transaction"
        assert credential.payload["signature"].startswith("0x78")


class TestCosignAsFeePayer:
    """Tests for local fee payer co-signing."""

    def _make_intent(self) -> ChargeIntent:
        fee_payer = TempoAccount.from_key("0x" + "ab" * 32)
        # Pin the fee token so these RPC mocks don't need fee payer balance lookups.
        return ChargeIntent(rpc_url="https://rpc.test", fee_payer=fee_payer, fee_token=PATH_USD)

    def _encode_transfer_data(
        self,
        recipient: str,
        amount: int,
        memo: str | None = None,
        padding: str = "",
    ) -> str:
        selector = TRANSFER_WITH_MEMO_SELECTOR if memo is not None else TRANSFER_SELECTOR
        to_padded = recipient[2:].lower().zfill(64)
        amount_padded = hex(amount)[2:].zfill(64)
        data = f"0x{selector}{to_padded}{amount_padded}"
        if memo is not None:
            data += memo[2:] if memo.startswith("0x") else memo
        data += padding
        return data

    def _encode_approve_data(self, spender: str, amount: int) -> str:
        spender_padded = spender[2:].lower().zfill(64)
        amount_padded = hex(amount)[2:].zfill(64)
        return f"0x{APPROVE_SELECTOR}{spender_padded}{amount_padded}"

    def _encode_swap_data(
        self,
        token_in: str,
        token_out: str,
        amount_out: int,
        max_amount_in: int,
    ) -> str:
        return (
            f"0x{SWAP_EXACT_AMOUNT_OUT_SELECTOR}"
            f"{token_in[2:].lower().zfill(64)}"
            f"{token_out[2:].lower().zfill(64)}"
            f"{hex(amount_out)[2:].zfill(64)}"
            f"{hex(max_amount_in)[2:].zfill(64)}"
        )

    def _build_client_tx(
        self,
        currency: str = "0x20c0000000000000000000000000000000000000",
        recipient: str = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
        amount: int = 1000000,
        chain_id: int = 42431,
        calls: tuple | None = None,
        access_list: tuple = (),
        gas_limit: int = 100000,
        max_fee_per_gas: int = 1,
        max_priority_fee_per_gas: int = 1,
        valid_before: int | None = None,
        with_memo: str | None = None,
        tempo_authorization_list: tuple[bytes, ...] = (),
    ) -> str:
        """Build a client-signed fee-payer-awaiting transaction."""
        from pytempo import Call, TempoTransaction

        if calls is None:
            calls = (
                Call.create(
                    to=currency,
                    value=0,
                    data=self._encode_transfer_data(recipient, amount, with_memo),
                ),
            )

        if valid_before is None:
            valid_before = int(datetime.now(UTC).timestamp()) + 300

        tx = TempoTransaction.create(
            chain_id=chain_id,
            gas_limit=gas_limit,
            max_fee_per_gas=max_fee_per_gas,
            max_priority_fee_per_gas=max_priority_fee_per_gas,
            nonce=0,
            nonce_key=(1 << 256) - 1,
            fee_token=None,
            awaiting_fee_payer=True,
            valid_before=valid_before,
            calls=calls,
            access_list=access_list,
            tempo_authorization_list=tempo_authorization_list,
        )

        signed = tx.sign(TEST_PRIVATE_KEY)

        from mpp.methods.tempo.fee_payer_envelope import encode_fee_payer_envelope

        return "0x" + encode_fee_payer_envelope(signed).hex()

    def test_cosign_roundtrip(self) -> None:
        """Should successfully co-sign a valid client transaction."""
        intent = self._make_intent()

        raw_tx = self._build_client_tx()
        result, _ = intent._cosign_as_fee_payer(
            raw_tx, "0x20c0000000000000000000000000000000000000"
        )

        assert result.startswith("0x76")
        assert len(result) > len(raw_tx)

    def test_cosign_rejects_wrong_tx_type(self) -> None:
        """Should reject transactions that aren't type 0x78."""
        intent = self._make_intent()

        with pytest.raises(VerificationError, match="Failed to deserialize"):
            intent._cosign_as_fee_payer("0x02abcdef", "0x20c0000000000000000000000000000000000000")

    def test_cosign_rejects_malformed_hex(self) -> None:
        """Should reject non-hex input."""
        intent = self._make_intent()

        with pytest.raises(VerificationError, match="Failed to deserialize"):
            intent._cosign_as_fee_payer("0xZZZZ", "0x20c0000000000000000000000000000000000000")

    def test_cosign_rejects_no_fee_payer(self) -> None:
        """Should raise when no fee payer account is configured."""
        intent = ChargeIntent(rpc_url="https://rpc.test")

        with pytest.raises(InternalPaymentError) as raised:
            intent._cosign_as_fee_payer("0x76abcdef", "0x20c0000000000000000000000000000000000000")
        assert "No fee payer account configured" in str(internal_cause(raised.value))

    def test_cosign_validates_call_target(self) -> None:
        """Should reject tx targeting wrong currency when request is provided."""
        intent = self._make_intent()

        raw_tx = self._build_client_tx(
            currency="0x20c0000000000000000000000000000000000000",
            amount=1000000,
        )

        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0xDEAD000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )

        with pytest.raises(VerificationError, match="no matching payment call"):
            intent._cosign_as_fee_payer(raw_tx, request.currency, request=request)

    def test_cosign_validates_amount(self) -> None:
        """Should reject tx with wrong amount when request is provided."""
        intent = self._make_intent()

        raw_tx = self._build_client_tx(amount=1000000)

        request = ChargeRequest.model_validate(
            {
                "amount": "9999999",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )

        with pytest.raises(VerificationError, match="no matching payment call"):
            intent._cosign_as_fee_payer(raw_tx, request.currency, request=request)

    def test_cosign_validates_recipient(self) -> None:
        """Should reject tx with wrong recipient when request is provided."""
        intent = self._make_intent()

        raw_tx = self._build_client_tx(recipient="0x742d35Cc6634c0532925a3b844bC9e7595F8fE00")

        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0xDEAD000000000000000000000000000000000000",
            }
        )

        with pytest.raises(VerificationError, match="no matching payment call"):
            intent._cosign_as_fee_payer(raw_tx, request.currency, request=request)

    def test_cosign_accepts_matching_request(self) -> None:
        """Should succeed when tx matches request parameters."""
        intent = self._make_intent()

        raw_tx = self._build_client_tx(
            currency="0x20c0000000000000000000000000000000000000",
            recipient="0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            amount=1000000,
        )

        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )

        result, _ = intent._cosign_as_fee_payer(raw_tx, request.currency, request=request)
        assert result.startswith("0x76")

    def test_cosign_rejects_padded_transfer_calldata(self) -> None:
        """Should reject padded calldata before fee payer signing."""
        from pytempo import Call

        intent = self._make_intent()
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        raw_tx = self._build_client_tx(
            calls=(
                Call.create(
                    to=currency,
                    value=0,
                    data=self._encode_transfer_data(recipient, 1000000, padding="01" * 5500),
                ),
            )
        )
        request = ChargeRequest.model_validate(
            {"amount": "1000000", "currency": currency, "recipient": recipient}
        )

        with pytest.raises(VerificationError, match="no matching payment call"):
            intent._cosign_as_fee_payer(raw_tx, request.currency, request=request)

    def test_cosign_rejects_extra_trailing_call(self) -> None:
        """Should reject sponsored transactions with extra trailing calls."""
        from pytempo import Call

        intent = self._make_intent()
        raw_tx = self._build_client_tx(
            calls=(
                Call.create(
                    to="0x20c0000000000000000000000000000000000000",
                    value=0,
                    data=self._encode_transfer_data(
                        "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00", 1000000
                    ),
                ),
                Call.create(
                    to="0x20c0000000000000000000000000000000000000",
                    value=0,
                    data=self._encode_transfer_data(
                        "0x1111111111111111111111111111111111111111", 1
                    ),
                ),
            )
        )
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )

        with pytest.raises(VerificationError, match="unauthorized extra calls"):
            intent._cosign_as_fee_payer(raw_tx, request.currency, request=request)

    def test_cosign_rejects_extra_leading_call(self) -> None:
        """Should reject sponsored transactions with extra leading calls."""
        from pytempo import Call

        intent = self._make_intent()
        raw_tx = self._build_client_tx(
            calls=(
                Call.create(
                    to="0x20c0000000000000000000000000000000000000",
                    value=0,
                    data=self._encode_transfer_data(
                        "0x1111111111111111111111111111111111111111", 1
                    ),
                ),
                Call.create(
                    to="0x20c0000000000000000000000000000000000000",
                    value=0,
                    data=self._encode_transfer_data(
                        "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00", 1000000
                    ),
                ),
            )
        )
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )

        with pytest.raises(VerificationError, match="unauthorized extra calls"):
            intent._cosign_as_fee_payer(raw_tx, request.currency, request=request)

    def test_cosign_rejects_disallowed_selector(self) -> None:
        """Should reject sponsored transactions with non-payment selectors."""
        from pytempo import Call

        intent = self._make_intent()
        raw_tx = self._build_client_tx(
            calls=(
                Call.create(
                    to="0x20c0000000000000000000000000000000000000",
                    value=0,
                    data="0xdeadbeef",
                ),
            )
        )
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )

        with pytest.raises(VerificationError, match="disallowed call pattern"):
            intent._cosign_as_fee_payer(raw_tx, request.currency, request=request)

    def test_funding_currency_reports_route_source_token(self) -> None:
        """Pull-mode receipts report the token that funds the payment."""
        from pytempo import Call

        from mpp.methods.tempo.intents import _funding_currency

        currency = "0x20c0000000000000000000000000000000000000"
        token_in = "0x20c0000000000000000000000000000000000001"
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": currency,
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )
        assert _funding_currency(self._build_client_tx(), request) == currency

        swap_tx = self._build_client_tx(
            calls=(
                Call.create(
                    to=token_in,
                    value=0,
                    data=self._encode_approve_data(STABLECOIN_DEX, 2000000),
                ),
                Call.create(
                    to=STABLECOIN_DEX,
                    value=0,
                    data=self._encode_swap_data(token_in, currency, 1000000, 2000000),
                ),
                Call.create(
                    to=currency,
                    value=0,
                    data=self._encode_transfer_data(
                        "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00", 1000000
                    ),
                ),
            )
        )
        assert _funding_currency(swap_tx, request) == token_in
        assert _funding_currency("0x76abcdef", request) is None

    def test_cosign_rejects_approve_binding_mismatch(self) -> None:
        """Should reject swap prefixes whose approval is bound to the wrong token."""
        from pytempo import Call

        intent = self._make_intent()
        raw_tx = self._build_client_tx(
            calls=(
                Call.create(
                    to="0x0000000000000000000000000000000000000004",
                    value=0,
                    data=self._encode_approve_data(STABLECOIN_DEX, 2000000),
                ),
                Call.create(
                    to=STABLECOIN_DEX,
                    value=0,
                    data=self._encode_swap_data(
                        "0x0000000000000000000000000000000000000003",
                        "0x20c0000000000000000000000000000000000000",
                        1000000,
                        2000000,
                    ),
                ),
                Call.create(
                    to="0x20c0000000000000000000000000000000000000",
                    value=0,
                    data=self._encode_transfer_data(
                        "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00", 1000000
                    ),
                ),
            )
        )
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )

        with pytest.raises(VerificationError, match="approve target does not match"):
            intent._cosign_as_fee_payer(raw_tx, request.currency, request=request)

    def test_cosign_rejects_padded_approve_calldata(self) -> None:
        """Should reject padded approve calldata before co-signing."""
        from pytempo import Call

        intent = self._make_intent()
        raw_tx = self._build_client_tx(
            calls=(
                Call.create(
                    to="0x0000000000000000000000000000000000000003",
                    value=0,
                    data=self._encode_approve_data(STABLECOIN_DEX, 2000000) + "00",
                ),
                Call.create(
                    to=STABLECOIN_DEX,
                    value=0,
                    data=self._encode_swap_data(
                        "0x0000000000000000000000000000000000000003",
                        "0x20c0000000000000000000000000000000000000",
                        1000000,
                        2000000,
                    ),
                ),
                Call.create(
                    to="0x20c0000000000000000000000000000000000000",
                    value=0,
                    data=self._encode_transfer_data(
                        "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00", 1000000
                    ),
                ),
            )
        )
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )

        with pytest.raises(VerificationError, match="malformed approve call data"):
            intent._cosign_as_fee_payer(raw_tx, request.currency, request=request)

    def test_cosign_rejects_padded_swap_calldata(self) -> None:
        """Should reject padded swap calldata before co-signing."""
        from pytempo import Call

        intent = self._make_intent()
        raw_tx = self._build_client_tx(
            calls=(
                Call.create(
                    to="0x0000000000000000000000000000000000000003",
                    value=0,
                    data=self._encode_approve_data(STABLECOIN_DEX, 2000000),
                ),
                Call.create(
                    to=STABLECOIN_DEX,
                    value=0,
                    data=self._encode_swap_data(
                        "0x0000000000000000000000000000000000000003",
                        "0x20c0000000000000000000000000000000000000",
                        1000000,
                        2000000,
                    )
                    + "00",
                ),
                Call.create(
                    to="0x20c0000000000000000000000000000000000000",
                    value=0,
                    data=self._encode_transfer_data(
                        "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00", 1000000
                    ),
                ),
            )
        )
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )

        with pytest.raises(VerificationError, match="malformed swap call data"):
            intent._cosign_as_fee_payer(raw_tx, request.currency, request=request)

    def test_cosign_rejects_swap_amount_over_uint128(self) -> None:
        """Should reject swap amounts the uint128 DEX ABI cannot represent."""
        from pytempo import Call

        intent = self._make_intent()
        too_large = 2**128
        raw_tx = self._build_client_tx(
            calls=(
                Call.create(
                    to="0x0000000000000000000000000000000000000003",
                    value=0,
                    data=self._encode_approve_data(STABLECOIN_DEX, too_large),
                ),
                Call.create(
                    to=STABLECOIN_DEX,
                    value=0,
                    data=self._encode_swap_data(
                        "0x0000000000000000000000000000000000000003",
                        "0x20c0000000000000000000000000000000000000",
                        1000000,
                        too_large,
                    ),
                ),
                Call.create(
                    to="0x20c0000000000000000000000000000000000000",
                    value=0,
                    data=self._encode_transfer_data(
                        "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00", 1000000
                    ),
                ),
            )
        )
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )

        with pytest.raises(VerificationError, match="malformed swap call data"):
            intent._cosign_as_fee_payer(raw_tx, request.currency, request=request)

    def test_cosign_rejects_gas_over_policy(self) -> None:
        """Should reject sponsored transactions above the gas limit policy."""
        intent = self._make_intent()
        raw_tx = self._build_client_tx(gas_limit=2_000_001)

        with pytest.raises(VerificationError, match="gas limit exceeds sponsor policy"):
            intent._cosign_as_fee_payer(raw_tx, "0x20c0000000000000000000000000000000000000")

    def test_cosign_rejects_max_fee_over_policy(self) -> None:
        """Should reject sponsored transactions above the max fee per gas policy."""
        intent = self._make_intent()
        raw_tx = self._build_client_tx(max_fee_per_gas=100_000_000_001)

        with pytest.raises(VerificationError, match="max fee per gas exceeds sponsor policy"):
            intent._cosign_as_fee_payer(raw_tx, "0x20c0000000000000000000000000000000000000")

    def test_cosign_rejects_priority_fee_above_max_fee(self) -> None:
        """Should reject inconsistent fee caps."""
        intent = self._make_intent()
        with patch("pytempo.models.TempoTransaction.validate", return_value=None):
            raw_tx = self._build_client_tx(max_fee_per_gas=5, max_priority_fee_per_gas=6)

        with pytest.raises(VerificationError, match="max priority fee per gas exceeds max fee"):
            intent._cosign_as_fee_payer(raw_tx, "0x20c0000000000000000000000000000000000000")

    def test_cosign_rejects_total_fee_budget_over_policy(self) -> None:
        """Should reject sponsored transactions above the total fee budget."""
        intent = self._make_intent()
        raw_tx = self._build_client_tx(gas_limit=1_000_000, max_fee_per_gas=60_000_000_000)

        with pytest.raises(VerificationError, match="total fee budget exceeds sponsor policy"):
            intent._cosign_as_fee_payer(raw_tx, "0x20c0000000000000000000000000000000000000")

    def test_cosign_rejects_validity_window_over_policy(self) -> None:
        """Should reject sponsored transactions whose validity window is too long."""
        intent = self._make_intent()
        with patch("mpp.methods.tempo.intents.time.time", return_value=1_700_000_000):
            raw_tx = self._build_client_tx(valid_before=1_700_000_000 + 901)
            with pytest.raises(VerificationError, match="validity window exceeds sponsor policy"):
                intent._cosign_as_fee_payer(raw_tx, "0x20c0000000000000000000000000000000000000")

    @pytest.mark.parametrize(
        ("milliseconds", "remaining", "accepted"),
        [(0, 14, False), (0, 15, True), (1, 15, False), (1, 16, True), (999, 16, True)],
    )
    def test_cosign_requires_minimum_remaining_validity(
        self, milliseconds: int, remaining: int, accepted: bool
    ) -> None:
        """Should require 15 seconds of remaining validity before sponsoring."""
        intent = self._make_intent()
        now = 2_000_000_000 + milliseconds / 1000
        raw_tx = self._build_client_tx(valid_before=2_000_000_000 + remaining)
        with patch("mpp.methods.tempo.intents.time.time", return_value=now):
            if accepted:
                intent._cosign_as_fee_payer(raw_tx, "0x20c0000000000000000000000000000000000000")
            else:
                with pytest.raises(VerificationError, match="at least 15 seconds"):
                    intent._cosign_as_fee_payer(
                        raw_tx, "0x20c0000000000000000000000000000000000000"
                    )

    def test_cosign_rejects_non_empty_access_list(self) -> None:
        """Should reject sponsored transactions with access lists."""
        from pytempo import AccessListItem

        intent = self._make_intent()
        raw_tx = self._build_client_tx(
            access_list=(
                AccessListItem.create(
                    address="0x1111111111111111111111111111111111111111",
                    storage_keys=(b"\x00" * 32,),
                ),
            )
        )

        with pytest.raises(VerificationError, match="access list is not allowed"):
            intent._cosign_as_fee_payer(raw_tx, "0x20c0000000000000000000000000000000000000")

    def test_cosign_accepts_swap_prefix_when_bound_correctly(self) -> None:
        """Should accept approve + swap + transfer when the swap is bound correctly."""
        from pytempo import Call

        intent = self._make_intent()
        raw_tx = self._build_client_tx(
            calls=(
                Call.create(
                    to="0x0000000000000000000000000000000000000003",
                    value=0,
                    data=self._encode_approve_data(STABLECOIN_DEX, 2000000),
                ),
                Call.create(
                    to=STABLECOIN_DEX,
                    value=0,
                    data=self._encode_swap_data(
                        "0x0000000000000000000000000000000000000003",
                        "0x20c0000000000000000000000000000000000000",
                        1000000,
                        2000000,
                    ),
                ),
                Call.create(
                    to="0x20c0000000000000000000000000000000000000",
                    value=0,
                    data=self._encode_transfer_data(
                        "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00", 1000000
                    ),
                ),
            )
        )
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )

        result, _ = intent._cosign_as_fee_payer(raw_tx, request.currency, request=request)
        assert result.startswith("0x76")

    @pytest.mark.parametrize(
        ("amount_out", "max_input", "approval", "token_out", "error"),
        [
            (1, 2, 2, None, None),
            (500000, 600000, 600000, None, None),
            (0, 1, 1, None, "swap output must be positive"),
            (1000001, 2000000, 2000000, None, "not exceed payment"),
            (1000000, 0, 0, None, "positive swap maximum input"),
            (1000000, 2000000, 3000000, None, "approval must match"),
            (
                1000000,
                2000000,
                2000000,
                "0x0000000000000000000000000000000000000004",
                "output token",
            ),
        ],
    )
    def test_cosign_bounds_swap_amounts(
        self,
        amount_out: int,
        max_input: int,
        approval: int,
        token_out: str | None,
        error: str | None,
    ) -> None:
        from pytempo import Call

        currency = "0x20c0000000000000000000000000000000000000"
        token_in = "0x0000000000000000000000000000000000000003"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        raw_tx = self._build_client_tx(
            calls=(
                Call.create(
                    to=token_in, value=0, data=self._encode_approve_data(STABLECOIN_DEX, approval)
                ),
                Call.create(
                    to=STABLECOIN_DEX,
                    value=0,
                    data=self._encode_swap_data(
                        token_in, token_out or currency, amount_out, max_input
                    ),
                ),
                Call.create(
                    to=currency, value=0, data=self._encode_transfer_data(recipient, 1000000)
                ),
            )
        )
        request = ChargeRequest.model_validate(
            {"amount": "1000000", "currency": currency, "recipient": recipient}
        )
        intent = self._make_intent()
        if error:
            with pytest.raises(VerificationError, match=error):
                intent._cosign_as_fee_payer(raw_tx, currency, request=request)
        else:
            result, _ = intent._cosign_as_fee_payer(raw_tx, currency, request=request)
            assert result.startswith("0x76")

    # Like mppx, the co-signed tx is simulated with eth_call twice: from the sender
    # with no fee fields, then as the final sponsored tx naming its fee payer, fee
    # token and fee payer signature (the node bills the sender without it). The
    # sender's signature is never sent and `feePayer: true` is refused by the node.
    def test_cosign_returns_simulate_payload_with_sponsor_abi(self) -> None:
        intent = self._make_intent()
        currency = "0x20c0000000000000000000000000000000000000"

        raw_tx = self._build_client_tx(currency=currency)
        _result, payload = intent._cosign_as_fee_payer(raw_tx, currency)
        assert payload is not None
        sender_request, build_sponsored = payload
        assert isinstance(sender_request, dict) and callable(build_sponsored)
        sponsored = build_sponsored()

        sender = TempoAccount.from_key(TEST_PRIVATE_KEY).address
        assert sender_request["type"] == "0x76"
        assert sender_request["from"].lower() == sender.lower()
        # The sender simulation is the gas-bounded check: the broadcast gas, no fees.
        assert not {
            "maxFeePerGas",
            "maxPriorityFeePerGas",
            "feeToken",
            "feePayer",
            "feePayerSignature",
        } & set(sender_request)
        assert (
            int(sponsored["gas"], 16)
            == int(sender_request["gas"], 16) + _fee_payer.SPONSORED_SIMULATION_GAS_BUFFER
        )
        assert sponsored["from"].lower() == sender.lower()
        assert sponsored["feeToken"].lower() == currency.lower()
        assert intent.fee_payer is not None
        assert sponsored["feePayer"].lower() == intent.fee_payer.address.lower()
        assert set(sponsored["feePayerSignature"]) == {"r", "s", "yParity"}
        assert "signature" not in sponsored
        assert sponsored["nonceKey"].startswith("0x")
        assert sponsored["validBefore"].startswith("0x")
        for request in (sender_request, sponsored):
            [call] = request["calls"]
            assert call["to"].lower() == currency.lower()
            assert call["data"].startswith("0x")
            assert "to" not in request and "data" not in request

    def test_cosigns_split_transfers_with_memos(self) -> None:
        """Like mppx, a sponsored charge may carry splits: one transferWithMemo per leg."""
        from pytempo import Call

        intent = self._make_intent()
        currency = PATH_USD
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        partner = "0x1111111111111111111111111111111111111111"
        memo = encode_attribution(challenge_id="split", server_id=TEST_REALM)
        split_memo = "0x" + "ee" * 32
        raw = self._build_client_tx(
            calls=(
                Call.create(
                    to=currency, value=0, data=self._encode_transfer_data(recipient, 700000, memo)
                ),
                Call.create(
                    to=currency,
                    value=0,
                    data=self._encode_transfer_data(partner, 300000, split_memo),
                ),
            )
        )
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": currency,
                "recipient": recipient,
                "methodDetails": MethodDetails(
                    feePayer=True,
                    splits=[
                        Split.model_validate(
                            {"amount": "300000", "recipient": partner, "memo": split_memo}
                        )
                    ],
                ),
            }
        )

        cosigned, simulate_payload = intent._cosign_as_fee_payer(raw, PATH_USD, request=request)

        assert cosigned.startswith("0x76")
        for entry in simulate_payload:
            call_request = entry() if callable(entry) else entry
            assert [c["to"] for c in call_request["calls"]] == [currency, currency]

    def test_build_simulate_payload_multi_call_preserves_order(self) -> None:
        from types import SimpleNamespace

        intent = self._make_intent()

        def _call(byte: int) -> SimpleNamespace:
            return SimpleNamespace(
                to=bytes([byte]) * 20,
                value=0,
                data=bytes([byte]) * 4,
            )

        calls = (_call(0xA1), _call(0xB2), _call(0xC3))
        tx = SimpleNamespace(
            fee_payer_signature=SimpleNamespace(r=1, s=2, v=27),
            chain_id=42431,
            nonce=0,
            nonce_key=(1 << 256) - 1,
            gas_limit=100000,
            max_fee_per_gas=1,
            max_priority_fee_per_gas=1,
            fee_token=bytes(20),
            calls=calls,
            valid_before=None,
            valid_after=None,
        )

        sender = "0x" + "11" * 20
        signature = _fee_payer.fee_payer_signature_rpc(0, 1, 2)
        sender_request, _ = intent._build_simulate_payload(tx, sender)
        assert isinstance(sender_request, dict)
        sponsored = _fee_payer.sponsored_simulation_request(tx, sender, sender, signature)
        for request in (sender_request, sponsored):
            assert [c["to"] for c in request["calls"]] == [
                "0x" + "a1" * 20,
                "0x" + "b2" * 20,
                "0x" + "c3" * 20,
            ]
            assert all("data" in c and "input" not in c for c in request["calls"])

    def _recovery_case(self):
        from mpp.store import MemoryStore

        intent = self._make_intent()
        store = MemoryStore()
        intent._store = store
        currency = PATH_USD
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        memo = encode_attribution(challenge_id="test", server_id=TEST_REALM)
        raw = self._build_client_tx(currency=currency, recipient=recipient, with_memo=memo)
        signed, _ = intent._cosign_as_fee_payer(raw, PATH_USD)
        tx_hash = _raw_transaction_hash(signed)
        credential = make_credential(
            payload={"type": "transaction", "signature": raw},
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )
        request = {
            "amount": "1000000",
            "currency": currency,
            "recipient": recipient,
            "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
        }
        receipt = {
            "transactionHash": tx_hash,
            "status": "0x1",
            "logs": [
                {
                    "address": currency,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "00" * 32,
                        "0x" + "0" * 24 + recipient[2:],
                        memo,
                    ],
                    "data": amount_data(1000000),
                }
            ],
        }
        return intent, store, raw, signed, credential, request, receipt

    @pytest.mark.asyncio
    @pytest.mark.parametrize("outcome", ["success", "reverted", "unknown", "preflight"])
    async def test_sponsored_challenge_cannot_fund_distinct_envelopes(self, outcome):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        replacement = self._build_client_tx(
            currency=PATH_USD,
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
            valid_before=int(time.time()) + 250,
        )
        assert replacement != raw
        second = replace(credential, payload={"type": "transaction", "signature": replacement})
        intent._confirmation_timeout = 0.01
        if outcome == "unknown":
            post = AsyncMock(side_effect=httpx.ReadTimeout("unknown"))
        else:
            if outcome == "reverted":
                receipt = {**receipt, "status": "0x0", "logs": []}
            post = AsyncMock(return_value=mock_response(200, {"result": receipt}))
        intent._http_client = AsyncMock(post=post)
        not_yet_included(intent._http_client)
        simulation = AsyncMock(
            side_effect=VerificationError("preflight failed") if outcome == "preflight" else None
        )
        with patch.object(intent, "_simulate_before_broadcast", simulation):
            if outcome == "success":
                await intent.verify(credential, request)
            elif outcome == "preflight":
                with pytest.raises(VerificationError):
                    await intent.verify(credential, request)
            elif outcome == "reverted":
                with pytest.raises(VerificationError, match="transaction reverted") as raised:
                    await intent.verify(credential, request)
                assert raised.value.details == {"revertedTransaction": receipt["transactionHash"]}
            else:
                with pytest.raises(InternalPaymentError):
                    await intent.verify(credential, request)
            calls = simulation.await_count
            sends = post.await_count
            if outcome == "preflight":
                with pytest.raises(VerificationError, match="preflight failed"):
                    await intent.verify(second, request)
                assert simulation.await_count == calls + 1
            elif outcome == "reverted":
                # A confirmed revert moved no funds and its 402 reoffers the Challenge, so a
                # replacement transaction for it is admitted rather than refused as replayed.
                with pytest.raises((VerificationError, InternalPaymentError)) as replacement:
                    await intent.verify(second, request)
                assert not isinstance(replacement.value, CredentialReplayedError)
                assert simulation.await_count == calls + 1
                assert post.await_count > sends
                return
            else:
                with pytest.raises(CredentialReplayedError):
                    await intent.verify(second, request)
                assert simulation.await_count == calls
            assert post.await_count == sends

    @pytest.mark.asyncio
    async def test_prepare_broadcast_runs_beside_the_final_simulation(self):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        events: list[str] = []
        prepared_event = asyncio.Event()

        async def prepare_broadcast(serialized_transaction: str) -> None:
            events.append("prepare")
            prepared.append(serialized_transaction)
            prepared_event.set()

        async def simulate(client, payload, rpc_url) -> None:
            events.append(f"simulate {len(payload)}")
            if events.count("simulate 1") == 2:
                # The final simulation is still pending while the bytes are prepared.
                await asyncio.wait_for(prepared_event.wait(), 1)

        prepared: list[str] = []
        intent._prepare_broadcast = prepare_broadcast
        post = AsyncMock(return_value=mock_response(200, {"result": receipt}))
        intent._http_client = AsyncMock(post=post)
        not_yet_included(intent._http_client)
        with patch.object(intent, "_simulate_before_broadcast", side_effect=simulate):
            result = await intent.verify(credential, request)

        assert result.reference == receipt["transactionHash"]
        # The sender simulation passes first; the sponsored one runs beside preparation.
        assert events == ["simulate 1", "simulate 1", "prepare"]
        [send] = [
            call
            for call in post.await_args_list
            if call.kwargs["json"]["method"] == "eth_sendRawTransactionSync"
        ]
        # The prepared bytes are the co-signed envelope that is broadcast.
        assert prepared == [send.kwargs["json"]["params"][0]]
        assert _raw_transaction_hash(prepared[0]) == receipt["transactionHash"]

    @pytest.mark.asyncio
    async def test_prepare_broadcast_failure_stops_a_sponsored_broadcast(self):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()

        async def prepare_broadcast(serialized_transaction: str) -> None:
            raise RuntimeError("fence write failed")

        intent._prepare_broadcast = prepare_broadcast
        post = AsyncMock(return_value=mock_response(200, {"result": receipt}))
        intent._http_client = AsyncMock(post=post)
        not_yet_included(intent._http_client)
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            pytest.raises(RuntimeError, match="fence write failed"),
        ):
            await intent.verify(credential, request)
        assert not [
            call
            for call in post.await_args_list
            if call.kwargs["json"]["method"] == "eth_sendRawTransactionSync"
        ]

    @pytest.mark.asyncio
    async def test_failed_final_simulation_waits_for_preparation(self):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        events: list[str] = []
        finish_preparation = asyncio.Event()
        simulations = 0

        async def prepare_broadcast(serialized_transaction: str) -> None:
            await finish_preparation.wait()
            events.append("prepared")

        async def simulate(client, payload, rpc_url) -> None:
            nonlocal simulations
            simulations += 1
            if simulations == 2:
                raise PaymentSimulationError("reverted", phase="sponsored")

        intent._prepare_broadcast = prepare_broadcast
        post = AsyncMock(return_value=mock_response(200, {"result": receipt}))
        intent._http_client = AsyncMock(post=post)
        not_yet_included(intent._http_client)

        async def run() -> None:
            try:
                await intent.verify(credential, request)
            finally:
                events.append("rejected")

        with patch.object(intent, "_simulate_before_broadcast", side_effect=simulate):
            task = asyncio.create_task(run())
            for _ in range(100):
                if simulations == 2:
                    break
                await asyncio.sleep(0.001)
            await asyncio.sleep(0.01)
            assert simulations == 2
            assert events == []
            finish_preparation.set()
            with pytest.raises(PaymentSimulationError, match="reverted"):
                await task
        assert events == ["prepared", "rejected"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("final_simulation", ["pending", "failed"])
    async def test_cancelled_charge_cancels_and_joins_preparation(self, final_simulation):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        events: list[str] = []
        preparing = asyncio.Event()
        simulations = 0

        async def prepare_broadcast(serialized_transaction: str) -> None:
            preparing.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                events.append("preparation cancelled")
                raise

        async def simulate(client, payload, rpc_url) -> None:
            nonlocal simulations
            simulations += 1
            if simulations == 2:
                if final_simulation == "failed":
                    raise PaymentSimulationError("reverted", phase="sponsored")
                await asyncio.Event().wait()

        intent._prepare_broadcast = prepare_broadcast
        post = AsyncMock(return_value=mock_response(200, {"result": receipt}))
        intent._http_client = AsyncMock(post=post)
        not_yet_included(intent._http_client)

        async def run() -> None:
            try:
                await intent.verify(credential, request)
            finally:
                events.append("released")

        with patch.object(intent, "_simulate_before_broadcast", side_effect=simulate):
            task = asyncio.create_task(run())
            await asyncio.wait_for(preparing.wait(), 1)
            await asyncio.sleep(0.01)
            assert simulations == 2
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, 1)
        # Preparation is cancelled and settles before the request releases its claims.
        assert events == ["preparation cancelled", "released"]
        assert await store.get(f"mpp:charge:{receipt['transactionHash']}") is None
        assert not [
            call
            for call in post.await_args_list
            if call.kwargs["json"]["method"] == "eth_sendRawTransactionSync"
        ]

    @pytest.mark.asyncio
    async def test_reconciled_resend_rechecks_validity_after_preparation(self, monkeypatch):
        import mpp.methods.tempo.intents as intents_module

        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        marker = f"mpp:charge-broadcast:{_raw_transaction_hash(raw)}"
        await store.put(marker, signed)
        prepared: list[str] = []

        async def prepare_broadcast(serialized_transaction: str) -> None:
            prepared.append(serialized_transaction)
            # A slow preparation leaves the stored envelope below the validity floor.
            monkeypatch.setattr(intents_module, "MIN_REMAINING_VALIDITY_SECONDS", 10**9)

        async def post(url, *, json):
            if json["method"] == "eth_getTransactionReceipt":
                return mock_response(200, {"result": None})
            return mock_response(200, {"result": receipt})

        intent._prepare_broadcast = prepare_broadcast
        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        with pytest.raises(InternalPaymentError):
            await intent.verify(credential, request)
        assert prepared == [signed]
        assert not [
            call
            for call in intent._http_client.post.await_args_list
            if call.kwargs["json"]["method"] == "eth_sendRawTransactionSync"
        ]

    @pytest.mark.asyncio
    async def test_repeated_cancellation_still_waits_for_preparation(self):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        events: list[str] = []
        preparing = asyncio.Event()
        unwinding = asyncio.Event()
        finish_unwinding = asyncio.Event()
        simulations = 0

        async def prepare_broadcast(serialized_transaction: str) -> None:
            preparing.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                # Cancellation cleanup that takes a while, such as rolling back a fence write.
                unwinding.set()
                await finish_unwinding.wait()
                events.append("preparation settled")
                raise

        async def simulate(client, payload, rpc_url) -> None:
            nonlocal simulations
            simulations += 1
            if simulations == 2:
                await asyncio.Event().wait()

        intent._prepare_broadcast = prepare_broadcast
        intent._http_client = AsyncMock(
            post=AsyncMock(return_value=mock_response(200, {"result": receipt}))
        )
        not_yet_included(intent._http_client)

        async def run() -> None:
            try:
                await intent.verify(credential, request)
            finally:
                events.append("released")

        with patch.object(intent, "_simulate_before_broadcast", side_effect=simulate):
            task = asyncio.create_task(run())
            await asyncio.wait_for(preparing.wait(), 1)
            task.cancel()
            await asyncio.wait_for(unwinding.wait(), 1)
            task.cancel()
            await asyncio.sleep(0.01)
            assert events == []
            finish_unwinding.set()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, 1)
        assert events == ["preparation settled", "released"]

    @pytest.mark.asyncio
    async def test_failed_preparation_of_a_reconciled_resend_is_not_retryable(self):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        marker = f"mpp:charge-broadcast:{_raw_transaction_hash(raw)}"
        await store.put(marker, signed)

        async def prepare_broadcast(serialized_transaction: str) -> None:
            raise VerificationError("fence write refused")

        async def post(url, *, json):
            if json["method"] == "eth_getTransactionReceipt":
                return mock_response(200, {"result": None})
            return mock_response(200, {"result": receipt})

        intent._prepare_broadcast = prepare_broadcast
        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        # The earlier submission may still land, so the failure never invites a new payment.
        with pytest.raises(InternalPaymentError):
            await intent.verify(credential, request)
        assert await store.get(marker) == signed

    @pytest.mark.asyncio
    async def test_reconciled_revert_names_the_reverted_transaction(self):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        marker = f"mpp:charge-broadcast:{_raw_transaction_hash(raw)}"
        await store.put(marker, signed)
        reverted = {**receipt, "status": "0x0", "logs": []}
        intent._http_client = AsyncMock(
            post=AsyncMock(return_value=mock_response(200, {"result": reverted}))
        )
        with pytest.raises(VerificationError, match="transaction reverted") as raised:
            await intent.verify(credential, request)
        assert raised.value.details == {"revertedTransaction": receipt["transactionHash"]}

    @pytest.mark.asyncio
    async def test_sponsored_revert_after_challenge_expiry_reports_the_revert(self):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        credential = replace(
            credential,
            challenge=replace(
                credential.challenge,
                expires=(datetime.now(UTC) + timedelta(seconds=0.3)).isoformat(),
            ),
        )
        reverted = {**receipt, "status": "0x0", "logs": []}

        async def post(url, *, json):
            if json["method"] == "eth_sendRawTransactionSync":
                # The challenge expires while the transaction is being confirmed.
                await asyncio.sleep(0.4)
            return mock_response(200, {"result": reverted})

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            pytest.raises(VerificationError, match="transaction reverted") as raised,
        ):
            await intent.verify(credential, request)
        assert raised.value.details == {"revertedTransaction": receipt["transactionHash"]}

    @pytest.mark.asyncio
    @pytest.mark.parametrize("challenge_seconds", [60, 3600])
    async def test_unknown_recovery_expires_after_challenge_and_transaction(
        self, challenge_seconds
    ):
        from mpp.methods.tempo.intents import VALID_BEFORE_GRACE, _transaction_valid_before

        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        credential = replace(
            credential,
            challenge=replace(
                credential.challenge,
                expires=(datetime.now(UTC) + timedelta(seconds=challenge_seconds)).isoformat(),
            ),
        )
        assert credential.challenge.expires is not None
        expires_at = datetime.fromisoformat(credential.challenge.expires).timestamp()
        marker = f"mpp:charge-broadcast:{_raw_transaction_hash(raw)}"
        intent._confirmation_timeout = 0.01
        intent._http_client = AsyncMock(post=AsyncMock(side_effect=httpx.ReadTimeout("unknown")))
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            patch.object(intent, "_get_transaction_receipt", AsyncMock(return_value=None)),
        ):
            with pytest.raises(InternalPaymentError):
                await intent.verify(credential, request)
        valid_before = _transaction_valid_before(signed)
        assert valid_before is not None
        deadline = max(expires_at, valid_before + VALID_BEFORE_GRACE)
        # The marker is put with a ttl_ms counted from the write, so allow its few
        # microseconds of drift around the deadline.
        with patch("time.time", return_value=deadline - 0.5):
            assert await store.get(marker) == signed
        with patch("time.time", return_value=deadline + 0.5):
            assert await store.get(marker) is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("stage", ["sign", "simulate"])
    async def test_expired_recovery_cannot_invite_second_payment(self, stage):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        assert credential.challenge.expires is not None
        expires_at = datetime.fromisoformat(credential.challenge.expires).timestamp()
        marker = f"mpp:charge-broadcast:{_raw_transaction_hash(raw)}"

        def fail_after_expiry(*args, **kwargs):
            # An earlier concurrent send's record expired while this request
            # was suspended, so absence cannot establish that it never paid.
            clock.return_value = expires_at + 1
            raise VerificationError("valid_before expired")

        method = "_cosign_as_fee_payer" if stage == "sign" else "_simulate_before_broadcast"
        failing = fail_after_expiry if stage == "sign" else AsyncMock(side_effect=fail_after_expiry)
        with patch("time.time", return_value=expires_at - 3600) as clock:
            with patch.object(intent, method, side_effect=failing):
                with pytest.raises(InternalPaymentError):
                    await intent.verify(credential, request)
        assert await store.get(marker) is None

    @pytest.mark.asyncio
    async def test_claims_last_until_valid_before_when_the_challenge_expires_first(self):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        credential = replace(
            credential,
            challenge=replace(
                credential.challenge,
                expires=(datetime.now(UTC) + timedelta(seconds=60)).isoformat(),
            ),
        )
        assert credential.challenge.expires is not None
        expires_at = datetime.fromisoformat(credential.challenge.expires).timestamp()
        valid_before = _transaction_valid_before(signed)
        assert valid_before is not None and valid_before > expires_at
        intent._http_client = AsyncMock(
            post=AsyncMock(return_value=mock_response(200, {"result": receipt}))
        )
        not_yet_included(intent._http_client)
        with patch.object(intent, "_simulate_before_broadcast", AsyncMock()):
            await intent.verify(credential, request)
        key = f"mpp:charge:{receipt['transactionHash']}"
        stored = await store.get(key)
        assert stored is not None
        claim = json.loads(stored)
        assert claim["expires"] == (valid_before + VALID_BEFORE_GRACE) * 1000
        with patch("time.time", return_value=expires_at + 1):
            assert await store.get(key) is not None
        with patch("time.time", return_value=valid_before + VALID_BEFORE_GRACE + 1):
            assert await store.get(key) is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("path", ["direct", "rpc_error", "timeout", "reconcile"])
    @pytest.mark.parametrize("deleted", [False, True])
    async def test_cleanup_cancellation_preserves_settled_reservation(self, path, deleted):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        marker = f"mpp:charge-broadcast:{_raw_transaction_hash(raw)}"
        if path == "reconcile":
            await store.put(marker, signed)

        async def post(url, *, json):
            if json["method"] == "eth_sendRawTransactionSync":
                if path == "rpc_error":
                    return mock_response(200, {"error": {"message": "rejected"}})
                if path == "timeout":
                    raise httpx.ReadTimeout("unknown")
            return mock_response(200, {"result": receipt})

        original_delete = store.delete

        async def cancel_cleanup(key):
            if key == marker:
                if deleted:
                    await original_delete(key)
                raise asyncio.CancelledError()
            await original_delete(key)

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        not_yet_included(intent._http_client)
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            patch.object(store, "delete", side_effect=cancel_cleanup),
        ):
            with pytest.raises(asyncio.CancelledError):
                await intent.verify(credential, request)
        assert await store.get(f"mpp:charge:{receipt['transactionHash']}") is not None
        intent.fee_payer = TempoAccount.from_key("0x" + "cd" * 32)
        with pytest.raises(CredentialReplayedError):
            await intent.verify(credential, request)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("as_bytes", [False, True])
    @pytest.mark.parametrize("probe_capacity", [False, True])
    async def test_recovery_uses_original_sponsor_transaction(self, as_bytes, probe_capacity):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        marker = f"mpp:charge-broadcast:{_raw_transaction_hash(raw)}"
        await store.put(marker, signed.encode() if as_bytes else signed)
        if not probe_capacity:
            update = store.update

            async def refuse_new_probe(key, fn):
                if key.startswith("mpp:charge-admission:probe:"):
                    raise RuntimeError("store capacity exhausted")
                return await update(key, fn)

            store.update = refuse_new_probe
        intent.fee_payer = TempoAccount.from_key("0x" + "cd" * 32)
        lookups = []

        async def post(url, *, json):
            assert json["method"] == "eth_getTransactionReceipt"
            lookups.append(json["params"][0])
            return mock_response(200, {"result": receipt})

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        with patch.object(intent, "_cosign_as_fee_payer", side_effect=AssertionError("re-signed")):
            result = await intent.verify(credential, request)
        assert result.reference == receipt["transactionHash"]
        assert lookups == [receipt["transactionHash"]]
        assert await store.get(marker) is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("as_bytes", [False, True])
    @pytest.mark.parametrize("outcome", ["confirmed", "missing", "rotated"])
    async def test_legacy_token_marker_only_recovers_confirmed_payments(self, as_bytes, outcome):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        marker = f"mpp:charge-broadcast:{_raw_transaction_hash(raw)}"
        token = PATH_USD.encode() if as_bytes else PATH_USD
        await store.put(marker, token)
        if outcome == "rotated":
            intent.fee_payer = TempoAccount.from_key("0x" + "cd" * 32)

        async def post(url, *, json):
            assert json["method"] == "eth_getTransactionReceipt"
            found = outcome == "confirmed" and json["params"][0] == receipt["transactionHash"]
            return mock_response(200, {"result": receipt if found else None})

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        with patch("mpp.methods.tempo.intents.time.time", return_value=time.time() + 600):
            if outcome == "confirmed":
                result = await intent.verify(credential, request)
                assert result.reference == receipt["transactionHash"]
            else:
                with pytest.raises(InternalPaymentError) as raised:
                    await intent.verify(credential, request)
                assert raised.value.retry_challenge is None
                assert await store.get(marker) == token

    @pytest.mark.asyncio
    async def test_missing_live_recovery_rebroadcasts_original_envelope(self):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        marker = f"mpp:charge-broadcast:{_raw_transaction_hash(raw)}"
        await store.put(marker, signed)
        intent.fee_payer = TempoAccount.from_key("0x" + "cd" * 32)
        sent = []

        async def post(url, *, json):
            if json["method"] == "eth_getTransactionReceipt":
                return mock_response(200, {"result": None})
            assert json["method"] == "eth_sendRawTransactionSync"
            sent.append(json["params"][0])
            return mock_response(200, {"result": receipt})

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        with patch.object(intent, "_cosign_as_fee_payer", side_effect=AssertionError("re-signed")):
            result = await intent.verify(credential, request)
        assert result.reference == receipt["transactionHash"]
        assert sent == [signed]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("phase", ["signing", "simulation"])
    async def test_late_recovery_record_prevents_payable_validity_error(self, phase):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        marker = f"mpp:charge-broadcast:{_raw_transaction_hash(raw)}"
        clock = [time.time()]

        async def resolve(*args):
            if phase == "signing":
                await store.put(marker, signed)
                clock[0] += 600
            return PATH_USD

        async def simulate(*args):
            await store.put(marker, signed)
            clock[0] += 600

        intent._http_client = AsyncMock()
        not_yet_included(intent._http_client)
        with (
            patch("mpp.methods.tempo.intents.time.time", side_effect=lambda: clock[0]),
            patch.object(intent, "_resolve_fee_token", side_effect=resolve),
            patch.object(intent, "_simulate_before_broadcast", side_effect=simulate),
            pytest.raises(InternalPaymentError),
        ):
            await intent.verify(credential, request)
        assert await store.get(marker) == signed
        assert "eth_sendRawTransactionSync" not in rpc_methods(intent._http_client)

    @pytest.mark.asyncio
    async def test_invalid_utf8_recovery_record_is_internal(self):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        await store.put(f"mpp:charge-broadcast:{_raw_transaction_hash(raw)}", b"\xff")
        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(credential, request)
        assert isinstance(raised.value.__cause__, UnicodeDecodeError)

    @pytest.mark.asyncio
    async def test_concurrent_sponsors_do_not_overwrite_unknown_submission(self):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        other = self._make_intent()
        other._store = store
        other.fee_token = "0x20c0000000000000000000000000000000000001"
        other.allowed_fee_tokens = (PATH_USD, other.fee_token)
        intent._confirmation_timeout = other._confirmation_timeout = 0.01
        ready = asyncio.Event()
        count = 0
        sends = []

        async def resolve(token):
            nonlocal count
            count += 1
            if count == 2:
                ready.set()
            await asyncio.wait_for(ready.wait(), 2)
            return token

        async def post(url, *, json):
            if json["method"] == "eth_sendRawTransactionSync":
                sends.append(json["params"][0])
                raise httpx.ReadTimeout("unknown")
            assert json["method"] == "eth_getTransactionReceipt"
            return mock_response(200, {"result": None})

        async def first_token(*args):
            return await resolve(PATH_USD)

        async def second_token(*args):
            return await resolve("0x20c0000000000000000000000000000000000001")

        intent._http_client = other._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            patch.object(other, "_simulate_before_broadcast", AsyncMock()),
            patch.object(intent, "_resolve_fee_token", side_effect=first_token),
            patch.object(other, "_resolve_fee_token", side_effect=second_token),
        ):
            results = await asyncio.gather(
                intent.verify(credential, request),
                other.verify(credential, request),
                return_exceptions=True,
            )
        assert sum(isinstance(result, InternalPaymentError) for result in results) == 1
        assert sum(isinstance(result, CredentialReplayedError) for result in results) == 1
        assert len(sends) == 1
        marker = f"mpp:charge-broadcast:{_raw_transaction_hash(raw)}"
        assert await store.get(marker) == sends[0]
        # The unknown submission also keeps its fee reserved against the sponsor budget.
        budget = [key for key in store._data if key.startswith("mpp:charge:sponsor-budget:")]
        admissions = [key for key in store._data if key.startswith("mpp:charge-admission:")]
        assert len(admissions) == 2
        for key in admissions:
            claim_value = await store.get(key)
            assert isinstance(claim_value, str)
            assert _raw_transaction_hash(raw) in claim_value
        # This server's broadcast whose outcome is unknown is remembered for its challenge.
        own = f"mpp:charge:broadcast:{_raw_transaction_hash(sends[0]).lower()}"
        assert sorted(store._data) == sorted([marker, own, *budget, *admissions])
        assert len(budget) == 1

    def _sponsor_budget_key(self, intent: ChargeIntent) -> str:
        assert intent.fee_payer is not None
        return f"mpp:charge:sponsor-budget:{TESTNET_CHAIN_ID}:{intent.fee_payer.address.lower()}"

    @pytest.mark.asyncio
    async def test_sponsor_budget_at_capacity_refuses_before_broadcast(self):
        from mpp.methods.tempo import SponsorBudget, sponsor_budget

        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        intent._sponsor_budget = budget = SponsorBudget(max_in_flight_reservations=1)
        assert intent.fee_payer is not None
        now = int(time.time() * 1000)
        await sponsor_budget.reserve(
            store,
            budget,
            chain_id=TESTNET_CHAIN_ID,
            sponsor=intent.fee_payer.address,
            transaction_hash="0x" + "11" * 32,
            fee=1,
            expires_at=now + 60_000,
            wait_until=now + 60_000,
            is_settled=AsyncMock(return_value=False),
        )
        expires = (datetime.now(UTC) + timedelta(seconds=0.2)).isoformat()
        credential = replace(credential, challenge=replace(credential.challenge, expires=expires))
        intent._http_client = AsyncMock()
        not_yet_included(intent._http_client)
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            pytest.raises(InternalPaymentError) as raised,
        ):
            await intent.verify(credential, request)
        # The challenge expired while waiting, so the refusal is not a retryable 402.
        assert "waiting for sponsor budget" in str(internal_cause(raised.value))
        assert rpc_methods(intent._http_client) == ["eth_getTransactionReceipt"]
        state = await store.get(self._sponsor_budget_key(intent))
        assert state is not None
        assert len(json.loads(state)["reservations"]) == 1

    @pytest.mark.asyncio
    async def test_sponsor_budget_is_released_after_settlement(self):
        from mpp.methods.tempo import sponsor_budget

        intent, store, raw, signed, credential, request, receipt = self._recovery_case()

        async def post(url, *, json):
            return mock_response(200, {"result": receipt})

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        not_yet_included(intent._http_client)
        reserve = AsyncMock(side_effect=sponsor_budget.reserve)
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            patch.object(sponsor_budget, "reserve", reserve),
        ):
            await intent.verify(credential, request)
        assert reserve.await_args is not None
        assert reserve.await_args.kwargs["fee"] > 0
        assert await store.get(self._sponsor_budget_key(intent)) is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("server_memo", [True, False], ids=["server-memo", "attribution"])
    async def test_transfer_paying_a_shared_server_memo_stays_claimed(self, server_memo):
        """A server memo is shared by every Challenge of a route, so a transfer that paid one
        would also satisfy a later one: its hash claims never expire (mppx). Without one, they
        lapse with the Challenge and the transaction's validity."""
        from mpp.store import _NEVER_EXPIRES_MS, _replay_marker_expires

        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        if server_memo:
            memo = "0x" + "ab" * 32
            raw = self._build_client_tx(
                currency=PATH_USD, recipient=request["recipient"], with_memo=memo
            )
            signed, _ = intent._cosign_as_fee_payer(raw, PATH_USD)
            request = {**request, "methodDetails": {**request["methodDetails"], "memo": memo}}
            credential = make_credential(
                payload={"type": "transaction", "signature": raw},
                request=_b64url_encode(json.dumps(request)),
                expires=credential.challenge.expires,
            )
            [log] = receipt["logs"]
            receipt = {
                **receipt,
                "transactionHash": _raw_transaction_hash(signed),
                "logs": [{**log, "topics": [*log["topics"][:3], memo]}],
            }

        async def post(url, *, json):
            return mock_response(200, {"result": receipt})

        intent._http_client = not_yet_included(AsyncMock(post=AsyncMock(side_effect=post)))
        with patch.object(intent, "_simulate_before_broadcast", AsyncMock()):
            result = await intent.verify(credential, request)
        assert result.reference == _raw_transaction_hash(signed)
        keys = [
            f"mpp:charge-client:{_raw_transaction_hash(raw).lower()}",
            f"mpp:charge:{_raw_transaction_hash(signed).lower()}",
        ]
        for key in keys:
            expires = _replay_marker_expires(await store.get(key))
            assert expires is not None, key
            assert (expires == _NEVER_EXPIRES_MS) is server_memo, key

    def test_null_server_memo_claims_lapse_with_the_challenge(self):
        """A null memo is no server memo: the claims lapse like any other Challenge's."""
        from mpp.store import _NEVER_EXPIRES_MS

        intent, _, _, _, credential, request, _ = self._recovery_case()
        request = {**request, "methodDetails": {**request["methodDetails"], "memo": None}}
        credential = make_credential(
            payload=credential.payload,
            request=_b64url_encode(json.dumps(request)),
            expires=credential.challenge.expires,
        )
        assert intent._transaction_replay_expires_ms(credential) != _NEVER_EXPIRES_MS

    @pytest.mark.asyncio
    @pytest.mark.parametrize("enabled", [True, False])
    async def test_sponsor_budget_keeps_unknown_broadcast_reserved(self, enabled):
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        if not enabled:
            intent = ChargeIntent(
                rpc_url="https://rpc.test",
                fee_payer=intent.fee_payer,
                fee_token=PATH_USD,
                store=store,
                sponsor_budget=False,
            )
        intent._confirmation_timeout = 0.01
        intent._http_client = AsyncMock(post=AsyncMock(side_effect=httpx.ReadTimeout("unknown")))
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            patch.object(intent, "_get_transaction_receipt", AsyncMock(return_value=None)),
            pytest.raises(InternalPaymentError),
        ):
            await intent.verify(credential, request)
        state = await store.get(self._sponsor_budget_key(intent))
        if not enabled:
            assert state is None
            return
        assert state is not None
        (entry,) = json.loads(state)["reservations"].values()
        assert entry["phase"] == "pending"
        assert entry["transactionHash"] == _raw_transaction_hash(signed)
        # It can still be included for a short grace after valid_before.
        valid_before = _transaction_valid_before(signed)
        assert valid_before is not None
        assert entry["expiresAt"] == (valid_before + VALID_BEFORE_GRACE) * 1000

    @pytest.mark.asyncio
    @pytest.mark.parametrize("lands", [False, True], ids=["unknown-again", "settles"])
    async def test_resent_credential_resumes_its_sponsor_budget_reservation(self, lands):
        """The same credential sent again after an unknown outcome takes over the reservation
        its first broadcast left pending: it stays pending while the outcome is still unknown
        and is released once the payment settles (mppx#1658)."""
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        intent._confirmation_timeout = 0.01
        intent._http_client = AsyncMock(post=AsyncMock(side_effect=httpx.ReadTimeout("unknown")))
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            patch.object(intent, "_get_transaction_receipt", AsyncMock(return_value=None)),
            pytest.raises(_BroadcastOutcomeUnknownError),
        ):
            await intent.verify(credential, request)
        pending = await store.get(self._sponsor_budget_key(intent))
        assert pending is not None
        (first,) = json.loads(pending)["reservations"].values()
        assert first["phase"] == "pending"

        async def post(url, *, json):
            # The node already holds the first broadcast.
            return mock_response(200, {"error": {"message": "already known"}})

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        lookup = AsyncMock(return_value=receipt if lands else None)
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            patch.object(intent, "_get_transaction_receipt", lookup),
        ):
            if lands:
                settled = await intent.verify(credential, request)
                assert settled.reference == _raw_transaction_hash(signed)
            else:
                with pytest.raises(_BroadcastOutcomeUnknownError):
                    await intent.verify(credential, request)
        state = await store.get(self._sponsor_budget_key(intent))
        if lands:
            assert state is None
        else:
            assert state is not None
            (entry,) = json.loads(state)["reservations"].values()
            assert entry["phase"] == "pending"
            assert entry["transactionHash"] == first["transactionHash"]
            # This attempt took the reservation over.
            assert entry["owner"] != first["owner"]

    @pytest.mark.asyncio
    async def test_resumed_sponsor_budget_reservation_stays_pending_when_reconciling_fails(self):
        """A resent credential whose reconciliation fails before it is broadcast again (the
        receipt lookup fails) keeps the reservation it took over pending: its first broadcast
        may still land."""
        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        intent._confirmation_timeout = 0.01
        intent._http_client = AsyncMock(post=AsyncMock(side_effect=httpx.ReadTimeout("unknown")))
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            patch.object(intent, "_get_transaction_receipt", AsyncMock(return_value=None)),
            pytest.raises(_BroadcastOutcomeUnknownError),
        ):
            await intent.verify(credential, request)
        pending = await store.get(self._sponsor_budget_key(intent))
        assert pending is not None
        (first,) = json.loads(pending)["reservations"].values()

        intent._http_client = AsyncMock()
        lookup = AsyncMock(side_effect=httpx.ConnectError("rpc down"))
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            patch.object(intent, "_get_transaction_receipt", lookup),
            pytest.raises(Exception),  # noqa: B017
        ):
            await intent.verify(credential, request)
        intent._http_client.post.assert_not_awaited()
        state = await store.get(self._sponsor_budget_key(intent))
        assert state is not None
        (entry,) = json.loads(state)["reservations"].values()
        assert entry["phase"] == "pending"
        assert entry["transactionHash"] == first["transactionHash"]

    @pytest.mark.asyncio
    async def test_simulation_precedes_the_sponsor_budget_reservation(self):
        from mpp.methods.tempo import sponsor_budget

        intent, store, raw, signed, credential, request, receipt = self._recovery_case()

        async def post(url, *, json):
            return mock_response(200, {"result": receipt})

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        not_yet_included(intent._http_client)
        calls: list[str] = []
        real_reserve = sponsor_budget.reserve

        async def reserve(*args, **kwargs):
            calls.append("reserve")
            return await real_reserve(*args, **kwargs)

        async def simulate(*args, **kwargs):
            calls.append("simulate")

        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock(side_effect=simulate)),
            patch.object(sponsor_budget, "reserve", AsyncMock(side_effect=reserve)),
        ):
            await intent.verify(credential, request)
        # Like mppx: a reverting transaction is refused before it holds budget.
        assert calls == ["simulate", "reserve"]

    @pytest.mark.asyncio
    async def test_failed_sponsored_simulation_reports_the_preflight_stage(self):
        from mpp import _payment_stage

        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        intent._http_client = AsyncMock()
        not_yet_included(intent._http_client)
        simulation = PaymentSimulationError("would revert", phase="sponsored")

        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock(side_effect=simulation)),
            pytest.raises(PaymentSimulationError) as raised,
        ):
            await intent.verify(credential, request)
        # Like mppx's payment.failed stage: the failing step is named on the error.
        assert _payment_stage.of(raised.value) == "preflightSponsorship"

    @pytest.mark.asyncio
    async def test_sponsor_budget_wait_is_followed_by_a_fresh_simulation(self):
        from mpp.methods.tempo import sponsor_budget

        intent, store, raw, signed, credential, request, receipt = self._recovery_case()

        async def post(url, *, json):
            return mock_response(200, {"result": receipt})

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        not_yet_included(intent._http_client)
        calls: list[str] = []
        real_reserve = sponsor_budget.reserve

        async def reserve(*args, **kwargs):
            calls.append("reserve")
            reservation = await real_reserve(*args, **kwargs)
            return replace(reservation, waited=True)

        async def simulate(*args, **kwargs):
            calls.append("simulate")

        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock(side_effect=simulate)),
            patch.object(sponsor_budget, "reserve", AsyncMock(side_effect=reserve)),
        ):
            await intent.verify(credential, request)
        assert calls == ["simulate", "reserve", "simulate"]

    def test_sponsor_budget_must_be_a_sponsor_budget(self):
        with pytest.raises(TypeError, match="SponsorBudget"):
            ChargeIntent(rpc_url="https://rpc.test", sponsor_budget=True)  # type: ignore[arg-type]

    @pytest.mark.asyncio
    async def test_sponsor_budget_wait_ends_before_the_floor_and_client_timeout(self):
        from mpp._defaults import DEFAULT_PAID_RETRY_TIMEOUT
        from mpp.methods.tempo import sponsor_budget
        from mpp.methods.tempo.fee_payer_policy import MIN_REMAINING_VALIDITY_SECONDS

        intent, store, raw, signed, credential, request, receipt = self._recovery_case()

        async def post(url, *, json):
            return mock_response(200, {"result": receipt})

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        not_yet_included(intent._http_client)
        reserve = AsyncMock(side_effect=sponsor_budget.reserve)
        started = time.time()
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            patch.object(sponsor_budget, "reserve", reserve),
        ):
            await intent.verify(credential, request)
        assert reserve.await_args is not None
        wait_until = reserve.await_args.kwargs["wait_until"]
        valid_before = _transaction_valid_before(signed)
        assert valid_before is not None
        # A reservation it could no longer broadcast is not worth waiting for.
        assert wait_until <= (valid_before - MIN_REMAINING_VALIDITY_SECONDS) * 1000
        # The client must still be waiting for the answer when the confirmation ends.
        max_wait = DEFAULT_PAID_RETRY_TIMEOUT - intent._confirmation_timeout
        assert wait_until <= (time.time() + max_wait) * 1000 + 1
        assert wait_until >= (started + max_wait) * 1000 - 1

    def test_sponsor_budget_fallback_is_shared_across_intents(self):
        class PlainStore:
            async def get(self, key):
                return None

            async def put(self, key, value, *, ttl_ms=None):
                pass

            async def delete(self, key):
                pass

        first = self._make_intent()
        second = ChargeIntent(
            rpc_url="https://rpc.test", fee_payer=first.fee_payer, fee_token=PATH_USD
        )
        first._store = PlainStore()
        second._store = PlainStore()
        fallback = first._sponsor_budget_store()
        assert fallback is not None
        assert second._sponsor_budget_store() is fallback

    @pytest.mark.asyncio
    async def test_sponsored_admission_rejects_store_without_working_update(self):
        from mpp.methods.tempo import sponsor_budget
        from mpp.store import AtomicStore

        intent, store, raw, signed, credential, request, receipt = self._recovery_case()

        async def no_eval(key, fn):
            raise NotImplementedError("Redis server refused EVAL")

        store.update = no_eval  # type: ignore[method-assign]
        assert isinstance(store, AtomicStore)

        async def post(url, *, json):
            return mock_response(200, {"result": receipt})

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        not_yet_included(intent._http_client)
        reserve = AsyncMock(side_effect=sponsor_budget.reserve)
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            patch.object(sponsor_budget, "reserve", reserve),
        ):
            with pytest.raises(InternalPaymentError):
                await intent.verify(credential, request)
        reserve.assert_not_awaited()
        assert rpc_methods(intent._http_client) == ["eth_getTransactionReceipt"]
        assert not any(key.startswith("mpp:charge-admission:") for key in store._data)

    @pytest.mark.asyncio
    async def test_admission_uses_explicit_sponsor_store_and_maps_backend_failure(self):
        from mpp.methods.tempo import SponsorBudget
        from mpp.store import MemoryStore

        intent, store, raw, signed, credential, request, receipt = self._recovery_case()
        admission_store = MemoryStore()
        intent._sponsor_budget = SponsorBudget(store=admission_store)
        failure = RuntimeError("admission storage unavailable")
        admission_store.update = AsyncMock(side_effect=failure)
        intent._http_client = AsyncMock()
        not_yet_included(intent._http_client)
        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(credential, request)
        assert raised.value.__cause__ is failure
        admission_store.update.assert_awaited()
        assert rpc_methods(intent._http_client) == ["eth_getTransactionReceipt"]
        assert not any(key.startswith("mpp:charge-admission:") for key in store._data)

    def _cosign_payload(self, intent: ChargeIntent) -> list[Any]:
        currency = "0x20c0000000000000000000000000000000000000"
        raw_tx = self._build_client_tx(currency=currency)
        _result, payload = intent._cosign_as_fee_payer(raw_tx, currency)
        assert payload is not None
        return payload

    # A reverting simulation must block the broadcast so the sponsor never pays
    # gas for a failing transaction.
    @pytest.mark.asyncio
    async def test_simulate_before_broadcast_rejects_revert(self) -> None:
        intent = self._make_intent()
        payload = self._cosign_payload(intent)
        revert = {
            "jsonrpc": "2.0",
            "error": {"code": 3, "message": "execution reverted", "data": "0x"},
            "id": 1,
        }
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(return_value=mock_response(200, revert))

        with pytest.raises(VerificationError, match="would revert"):
            await intent._simulate_before_broadcast(mock_client, payload, "https://rpc.test")
        sent = mock_client.post.await_args.kwargs["json"]
        assert sent["method"] == "eth_call"
        assert sent["params"] == [payload[0], "latest"]

    @pytest.mark.asyncio
    async def test_simulate_before_broadcast_http_error_leaves_out_the_rpc_url(self) -> None:
        intent = self._make_intent()
        payload = self._cosign_payload(intent)
        rpc_url = "https://rpc.example/secret-key"
        transport = httpx.MockTransport(lambda request: httpx.Response(401))

        async with httpx.AsyncClient(transport=transport) as client:
            with pytest.raises(InternalPaymentError) as raised:
                await intent._simulate_before_broadcast(client, payload, rpc_url)

        cause = raised.value.__cause__
        assert isinstance(cause, httpx.HTTPStatusError)
        assert str(cause) == "RPC request failed with HTTP 401"

    @pytest.mark.asyncio
    async def test_simulate_before_broadcast_client_http_error_leaves_out_the_rpc_url(
        self,
    ) -> None:
        intent = self._make_intent()
        payload = self._cosign_payload(intent)

        async def raise_for_status(response: httpx.Response) -> None:
            response.raise_for_status()

        transport = httpx.MockTransport(lambda request: httpx.Response(503))
        async with httpx.AsyncClient(
            transport=transport, event_hooks={"response": [raise_for_status]}
        ) as client:
            with pytest.raises(InternalPaymentError) as raised:
                await intent._simulate_before_broadcast(
                    client, payload, "https://rpc.example/secret-key"
                )

        cause = raised.value.__cause__
        assert isinstance(cause, httpx.HTTPStatusError)
        assert str(cause) == "RPC request failed with HTTP 503"
        assert cause.__context__ is None

    # Both simulations must pass: the sender's calls, then the sponsored tx.
    @pytest.mark.asyncio
    async def test_simulate_before_broadcast_accepts_success(self) -> None:
        intent = self._make_intent()
        payload = self._cosign_payload(intent)
        success = {"jsonrpc": "2.0", "result": "0x", "id": 1}
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(return_value=mock_response(200, success))

        assert (
            await intent._simulate_before_broadcast(mock_client, payload, "https://rpc.test")
            is None
        )
        sent = [call.kwargs["json"] for call in mock_client.post.await_args_list]
        assert [r["method"] for r in sent] == ["eth_call", "eth_call"]
        sender_request, build_sponsored = payload
        assert callable(build_sponsored)
        # The fee payer's signature is deterministic (RFC 6979), so rebuilding matches.
        assert [r["params"][0] for r in sent] == [sender_request, build_sponsored()]

    # Since Tempo v1.18, eth_call bills the fee token to the fee payer it recovers from
    # feePayerSignature, and to the sender without one. The sponsored eth_call also
    # charges more gas than the mined tx uses, so the local fee payer signs a
    # simulation-only copy with SPONSORED_SIMULATION_GAS_BUFFER more gas.
    def test_local_sponsored_simulation_signs_a_gas_buffered_copy(self) -> None:
        from eth_account import Account
        from pytempo import TempoTransaction

        intent = self._make_intent()
        assert intent.fee_payer is not None
        currency = "0x20c0000000000000000000000000000000000000"
        cosigned_raw, payload = intent._cosign_as_fee_payer(
            self._build_client_tx(currency=currency, gas_limit=67_894), currency
        )
        broadcast = TempoTransaction.decode(bytes.fromhex(cosigned_raw[2:]))
        _, build_sponsored = payload
        assert callable(build_sponsored)

        sponsored = build_sponsored()

        # The broadcast tx keeps the client's gas; only the simulation copy is raised.
        assert broadcast.gas_limit == 67_894
        assert _fee_payer.SPONSORED_SIMULATION_GAS_BUFFER == 6_000
        assert sponsored["gas"] == hex(67_894 + 6_000)
        assert "signature" not in sponsored
        signature = sponsored["feePayerSignature"]
        simulated = attrs.evolve(broadcast, gas_limit=67_894 + 6_000, fee_payer_signature=None)
        recovered = Account._recover_hash(
            simulated.get_signing_hash(for_fee_payer=True),
            vrs=(int(signature["yParity"], 16), int(signature["r"], 16), int(signature["s"], 16)),
        )
        assert recovered == intent.fee_payer.address
        # The broadcast co-signature still covers the broadcast gas.
        assert broadcast.recover_fee_payer() == intent.fee_payer.address

    # Like mppx's preflightSponsorship: simulate as the sender, sign, then simulate
    # the sponsored tx, so a reverting tx is never signed for simulation.
    @pytest.mark.asyncio
    async def test_simulation_signs_only_after_the_sender_simulation_passes(self) -> None:
        intent = self._make_intent()
        payload = self._cosign_payload(intent)
        events: list[str] = []
        real_build = _fee_payer.local_sponsored_simulation_request

        def build(*args: Any) -> dict[str, Any]:
            events.append("sign")
            return real_build(*args)

        async def post(url: str, json: dict[str, Any]) -> Any:
            request = json["params"][0]
            events.append("simulate:" + ("sponsored" if "feePayer" in request else "sender"))
            return mock_response(200, {"jsonrpc": "2.0", "result": "0x", "id": 1})

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=post)
        with patch.object(_fee_payer, "local_sponsored_simulation_request", side_effect=build):
            await intent._simulate_before_broadcast(mock_client, payload, "https://rpc.test")

        assert events == ["simulate:sender", "sign", "simulate:sponsored"]

    @pytest.mark.asyncio
    async def test_failed_sender_simulation_signs_nothing(self) -> None:
        intent = self._make_intent()
        payload = self._cosign_payload(intent)
        revert = {"jsonrpc": "2.0", "error": {"code": 3, "message": "execution reverted"}, "id": 1}
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(return_value=mock_response(200, revert))

        with patch.object(_fee_payer, "local_sponsored_simulation_request") as build:
            with pytest.raises(VerificationError, match="would revert"):
                await intent._simulate_before_broadcast(mock_client, payload, "https://rpc.test")
            build.assert_not_called()
        assert mock_client.post.await_count == 1

    # The sponsored tx can fail after the sender's calls pass (an unfunded sponsor).
    @pytest.mark.asyncio
    async def test_simulate_before_broadcast_rejects_failing_sponsored_tx(self) -> None:
        intent = self._make_intent()
        payload = self._cosign_payload(intent)
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            side_effect=[
                mock_response(200, {"jsonrpc": "2.0", "result": "0x", "id": 1}),
                mock_response(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "error": {"code": 3, "message": "execution reverted"},
                        "id": 1,
                    },
                ),
            ]
        )

        with pytest.raises(VerificationError, match="would revert"):
            await intent._simulate_before_broadcast(mock_client, payload, "https://rpc.test")

    # Like mppx's PaymentSimulationError: a failed simulation names its phase, sender,
    # fee payer (sponsored only) and payment token, with the node's error as its cause.
    @pytest.mark.asyncio
    async def test_failed_sender_simulation_is_tagged(self) -> None:
        from eth_account import Account

        intent = self._make_intent()
        payload = self._cosign_payload(intent)
        node_error = {"code": 3, "message": "execution reverted"}
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(200, {"jsonrpc": "2.0", "error": node_error, "id": 1})
        )

        with pytest.raises(PaymentSimulationError, match="would revert") as raised:
            await intent._simulate_before_broadcast(mock_client, payload, "https://rpc.test")
        error = raised.value
        assert isinstance(error, VerificationError)
        assert error.phase == "sender"
        assert error.sender == Account.from_key(TEST_PRIVATE_KEY).address
        assert error.fee_payer is None
        assert error.payment_token == "0x20c0000000000000000000000000000000000000"
        assert isinstance(error.__cause__, RpcError)
        assert error.__cause__.response["error"] == node_error
        # The problem type and message are unchanged.
        assert error.to_problem_details()["type"] == VerificationError.type
        assert str(error) == (
            "Sponsored transaction would revert in pre-broadcast simulation: execution reverted"
        )

    @pytest.mark.asyncio
    async def test_failed_sponsored_simulation_is_tagged(self) -> None:
        from eth_account import Account
        from pytempo import Call

        intent = self._make_intent()
        assert intent.fee_payer is not None
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        transfer = self._encode_transfer_data(recipient, 1)
        calls = (
            Call.create(to=currency, value=0, data=transfer),
            Call.create(to=currency, value=0, data=transfer),
        )
        _raw, payload = intent._cosign_as_fee_payer(
            self._build_client_tx(currency=currency, calls=calls), currency
        )
        node_error = {"code": 3, "message": "execution reverted"}
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            side_effect=[
                mock_response(200, {"jsonrpc": "2.0", "result": "0x", "id": 1}),
                mock_response(200, {"jsonrpc": "2.0", "error": node_error, "id": 1}),
            ]
        )

        with pytest.raises(PaymentSimulationError, match="would revert") as raised:
            await intent._simulate_before_broadcast(mock_client, payload, "https://rpc.test")
        error = raised.value
        assert error.phase == "sponsored"
        assert error.sender == Account.from_key(TEST_PRIVATE_KEY).address
        assert error.fee_payer == intent.fee_payer.address
        # Not a single transfer call, so no payment token.
        assert error.payment_token is None
        assert isinstance(error.__cause__, RpcError)
        assert error.__cause__.response["error"] == node_error

    # A node error other than an execution failure, such as the sponsor's
    # insufficient fee token balance, stays internal but carries the tag as its cause.
    @pytest.mark.asyncio
    async def test_failed_sponsored_simulation_non_execution_error_is_tagged_cause(
        self,
    ) -> None:
        intent = self._make_intent()
        assert intent.fee_payer is not None
        payload = self._cosign_payload(intent)
        node_error = {"code": -32003, "message": "insufficient fee token balance"}
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            side_effect=[
                mock_response(200, {"jsonrpc": "2.0", "result": "0x", "id": 1}),
                mock_response(200, {"jsonrpc": "2.0", "error": node_error, "id": 1}),
            ]
        )

        with pytest.raises(InternalPaymentError) as raised:
            await intent._simulate_before_broadcast(mock_client, payload, "https://rpc.test")
        assert not isinstance(raised.value, PaymentSimulationError)
        simulation = raised.value.__cause__
        assert isinstance(simulation, PaymentSimulationError)
        assert simulation.phase == "sponsored"
        assert simulation.fee_payer == intent.fee_payer.address
        assert isinstance(simulation.__cause__, RpcError)
        assert simulation.__cause__.response["error"] == node_error

    # A transport failure never reached the node, so it is not a simulation failure.
    @pytest.mark.asyncio
    async def test_simulation_transport_error_is_not_tagged(self) -> None:
        intent = self._make_intent()
        payload = self._cosign_payload(intent)
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=httpx.ConnectError("connection refused"))

        with pytest.raises(InternalPaymentError) as raised:
            await intent._simulate_before_broadcast(mock_client, payload, "https://rpc.test")
        assert not isinstance(raised.value, PaymentSimulationError)
        assert isinstance(internal_cause(raised.value), httpx.ConnectError)

    # An RPC that refuses the call (not an execution failure) fails closed as internal.
    @pytest.mark.asyncio
    async def test_simulate_before_broadcast_internal_on_non_execution_error(self) -> None:
        intent = self._make_intent()
        payload = self._cosign_payload(intent)
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200,
                {
                    "jsonrpc": "2.0",
                    "error": {"code": -32601, "message": "method not allowed"},
                    "id": 1,
                },
            )
        )

        with pytest.raises(InternalPaymentError):
            await intent._simulate_before_broadcast(mock_client, payload, "https://rpc.test")

    # If the simulation RPC itself errors, fail closed.
    @pytest.mark.asyncio
    async def test_simulate_before_broadcast_fails_closed_on_rpc_error(self) -> None:
        intent = self._make_intent()
        payload = self._cosign_payload(intent)
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=RuntimeError("node unavailable"))

        with pytest.raises(InternalPaymentError) as raised:
            await intent._simulate_before_broadcast(mock_client, payload, "https://rpc.test")
        assert str(internal_cause(raised.value)) == "node unavailable"

    # End-to-end: a reverting simulation for a locally co-signed sponsored charge
    # must abort `verify` before the tx is broadcast, so the sponsor never pays
    # gas. We register only the simulate response; if the code wrongly attempted
    # eth_sendRawTransactionSync, no response would match and the test would fail.
    @pytest.mark.asyncio
    async def test_verify_local_fee_payer_revert_does_not_broadcast(
        self, httpx_mock: HTTPXMock
    ) -> None:
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"

        intent = self._make_intent()
        raw_tx = self._build_client_tx(
            currency=currency,
            recipient=recipient,
            amount=1000000,
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
        )
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=future,
        )

        # Not yet included before the broadcast.
        httpx_mock.add_response(
            url="https://rpc.test", json={"jsonrpc": "2.0", "result": None, "id": 1}
        )
        # eth_call reports the sender's calls would revert.
        httpx_mock.add_response(
            url="https://rpc.test",
            json={
                "jsonrpc": "2.0",
                "error": {"code": 3, "message": "execution reverted"},
                "id": 1,
            },
        )

        with pytest.raises(VerificationError, match="would revert"):
            await intent.verify(
                credential,
                {
                    "amount": "1000000",
                    "currency": currency,
                    "recipient": recipient,
                    "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
                },
            )

        # The receipt lookup and the sender simulation; no broadcast was attempted.
        requests = httpx_mock.get_requests()
        methods = [json.loads(r.read().decode())["method"] for r in requests]
        assert methods == ["eth_getTransactionReceipt", "eth_call"]
        assert "eth_sendRawTransactionSync" not in methods

    # A gas limit too low for the mined tx fails the sender simulation, which runs
    # at the exact broadcast gas: the sponsored simulation's padding cannot hide it.
    @pytest.mark.asyncio
    async def test_verify_local_fee_payer_low_gas_does_not_broadcast(
        self, httpx_mock: HTTPXMock
    ) -> None:
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"

        intent = self._make_intent()
        raw_tx = self._build_client_tx(
            currency=currency,
            recipient=recipient,
            amount=1000000,
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
        )
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=future,
        )
        # Not yet included before the broadcast.
        httpx_mock.add_response(
            url="https://rpc.test", json={"jsonrpc": "2.0", "result": None, "id": 1}
        )
        # Tempo v1.18.1's reply to an eth_call whose gas runs out.
        httpx_mock.add_response(
            url="https://rpc.test",
            json={
                "jsonrpc": "2.0",
                "error": {
                    "code": -32003,
                    "message": "out of gas: gas exhausted during precompiled contract execution",
                },
                "id": 1,
            },
        )

        with pytest.raises(VerificationError, match="out of gas"):
            await intent.verify(
                credential,
                {
                    "amount": "1000000",
                    "currency": currency,
                    "recipient": recipient,
                    "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
                },
            )

        [lookup, request] = httpx_mock.get_requests()
        assert json.loads(lookup.read().decode())["method"] == "eth_getTransactionReceipt"
        body = json.loads(request.read().decode())
        assert body["method"] == "eth_call"
        [sender_simulation, _] = body["params"]
        assert "feePayerSignature" not in sender_simulation
        assert "maxFeePerGas" not in sender_simulation
        assert sender_simulation["gas"].startswith("0x")

    @pytest.mark.asyncio
    async def test_verify_local_fee_payer_rechecks_validity_after_simulation(
        self, httpx_mock: HTTPXMock
    ) -> None:
        """A slow simulation must not lead to broadcasting an expiring transaction."""
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        start = float(int(time.time()))
        clock = [start]

        intent = self._make_intent()
        raw_tx = self._build_client_tx(
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
            currency=currency,
            recipient=recipient,
            amount=1000000,
            valid_before=int(start) + 30,
        )
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=future,
        )

        async def slow_simulation(*_args: object) -> None:
            clock[0] = start + 20

        # Not yet included before the broadcast.
        httpx_mock.add_response(
            url="https://rpc.test", json={"jsonrpc": "2.0", "result": None, "id": 1}
        )

        with (
            patch("mpp.methods.tempo.intents.time.time", side_effect=lambda: clock[0]),
            patch.object(intent, "_simulate_before_broadcast", side_effect=slow_simulation),
            pytest.raises(VerificationError, match="at least 15 seconds"),
        ):
            await intent.verify(
                credential,
                {
                    "amount": "1000000",
                    "currency": currency,
                    "recipient": recipient,
                    "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
                },
            )

        # Only the receipt lookup before the broadcast ran: nothing was sent.
        [lookup] = httpx_mock.get_requests()
        assert json.loads(lookup.read().decode())["method"] == "eth_getTransactionReceipt"

    @pytest.mark.asyncio
    async def test_verify_rejects_conflicting_pull_memo_before_broadcast(
        self, httpx_mock: HTTPXMock
    ) -> None:
        """A transaction memo bound elsewhere is rejected before any RPC call moves funds."""
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        split_recipient = "0x1111111111111111111111111111111111111111"
        bound = encode_attribution(challenge_id="test", server_id=TEST_REALM)
        other = encode_attribution(challenge_id="other", server_id=TEST_REALM)

        from pytempo import Call

        raw_tx = self._build_client_tx(
            calls=(
                Call.create(
                    to=currency,
                    value=0,
                    data=self._encode_transfer_data(recipient, 700000, bound),
                ),
                Call.create(
                    to=currency,
                    value=0,
                    data=self._encode_transfer_data(split_recipient, 300000, other),
                ),
            )
        )
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=future,
        )

        with pytest.raises(CredentialReplayedError, match="memo is not bound to this challenge"):
            await self._make_intent().verify(
                credential,
                {
                    "amount": "1000000",
                    "currency": currency,
                    "recipient": recipient,
                    "methodDetails": {
                        "feePayer": True,
                        "chainId": TESTNET_CHAIN_ID,
                        "splits": [{"amount": "300000", "recipient": split_recipient}],
                    },
                },
            )

        assert httpx_mock.get_requests() == []

    @pytest.mark.asyncio
    async def test_verify_local_fee_payer_rejects_authorization_list(
        self, httpx_mock: HTTPXMock
    ) -> None:
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        amount = 1000000
        challenge_id = "challenge-auth-bearing"
        realm = "api.example.com"
        memo = encode_attribution(challenge_id=challenge_id, server_id=realm)

        intent = self._make_intent()
        raw_tx = self._build_client_tx(
            currency=currency,
            recipient=recipient,
            amount=amount,
            with_memo=memo,
            tempo_authorization_list=(b"\x77" * 20, b"\x88" * 32),
        )
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            challenge_id=challenge_id,
            expires=future,
            realm=realm,
        )

        with pytest.raises(VerificationError, match="unsupported fields: authorizationList"):
            await intent.verify(
                credential,
                {
                    "amount": str(amount),
                    "currency": currency,
                    "recipient": recipient,
                    "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
                },
            )

        assert httpx_mock.get_requests() == []

    @pytest.mark.asyncio
    async def test_verify_duplicate_rejects_without_simulation_or_receipt_fetch(self) -> None:
        from mpp.store import MemoryStore

        intent = self._make_intent()
        store = MemoryStore()
        intent._store = store
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        raw_tx = self._build_client_tx(
            currency=currency,
            recipient=recipient,
            amount=1000000,
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
        )
        cosigned_raw, _ = intent._cosign_as_fee_payer(raw_tx, currency)
        tx_hash = _raw_transaction_hash(cosigned_raw)
        # As an earlier release's put_if_absent stored the claim: still claimed after upgrade.
        await store.put(f"mpp:charge:{tx_hash.lower()}", tx_hash)
        mock_client = AsyncMock()
        intent._http_client = mock_client
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )
        with pytest.raises(VerificationError, match="Transaction hash already used"):
            await intent.verify(
                credential,
                {
                    "amount": "1000000",
                    "currency": currency,
                    "recipient": recipient,
                    "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
                },
            )
        mock_client.post.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_verify_replay_near_expiry_is_terminal(self) -> None:
        """A replay in its last 15s gets the terminal replay error, not a payable 402."""
        from mpp.store import MemoryStore

        intent = self._make_intent()
        store = MemoryStore()
        intent._store = store
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        raw_tx = self._build_client_tx(
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
            currency=currency,
            recipient=recipient,
            amount=1000000,
            valid_before=int(time.time()) + 10,
        )
        cosigned_raw, _ = intent._cosign_as_fee_payer(
            raw_tx, currency, require_remaining_validity=False
        )
        tx_hash = _raw_transaction_hash(cosigned_raw)
        # As an earlier release's put_if_absent stored the claim: still claimed after upgrade.
        await store.put(f"mpp:charge:{tx_hash.lower()}", tx_hash)
        mock_client = AsyncMock()
        intent._http_client = mock_client
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )
        with pytest.raises(CredentialReplayedError, match="Transaction hash already used"):
            await intent.verify(
                credential,
                {
                    "amount": "1000000",
                    "currency": currency,
                    "recipient": recipient,
                    "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
                },
            )
        mock_client.post.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_verify_ambiguous_submission_retry_under_floor_is_not_payable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A retry of a submission with unknown outcome is reconciled, not a payable 402."""
        from mpp.store import MemoryStore

        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        start = float(int(time.time()))
        clock = [start]

        intent = self._make_intent()
        intent._store = MemoryStore()
        intent._confirmation_timeout = 0.2
        raw_tx = self._build_client_tx(
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
            currency=currency,
            recipient=recipient,
            amount=1000000,
            valid_before=int(start) + 20,
        )
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )
        request = {
            "amount": "1000000",
            "currency": currency,
            "recipient": recipient,
            "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
        }
        methods: list[str] = []

        async def post(url: str, *, json: dict) -> httpx.Response:
            methods.append(json["method"])
            if json["method"] == "eth_sendRawTransactionSync":
                raise httpx.ReadTimeout("send timed out")
            assert json["method"] == "eth_getTransactionReceipt"
            return mock_response(200, {"result": None})

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=post)
        intent._http_client = mock_client

        async def simulate(*_args: object) -> None:
            return None

        with (
            patch("mpp.methods.tempo.intents.time.time", side_effect=lambda: clock[0]),
            patch.object(intent, "_simulate_before_broadcast", side_effect=simulate),
        ):
            # The first submission's outcome is unknown and its reservation is released.
            with pytest.raises(InternalPaymentError):
                await intent.verify(credential, request)
            assert methods.count("eth_sendRawTransactionSync") == 1

            # The same credential retried under the floor must not be refused as unpaid.
            clock[0] = start + 10
            methods.clear()
            with pytest.raises(InternalPaymentError):
                await intent.verify(credential, request)
            assert methods == ["eth_getTransactionReceipt"]

    @pytest.mark.asyncio
    async def test_expiring_retry_preserves_unknown_sponsored_outcome(self) -> None:
        from mpp.store import MemoryStore

        intent = self._make_intent()
        store = MemoryStore()
        intent._store = store
        raw = self._build_client_tx(
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM)
        )
        marker = f"mpp:charge-broadcast:{_raw_transaction_hash(raw)}"
        await store.put(marker, PATH_USD)
        credential = make_credential(
            payload={"type": "transaction", "signature": raw},
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )
        client = AsyncMock(post=AsyncMock(return_value=mock_response(200, {"result": None})))
        intent._http_client = client
        with (
            patch("mpp.methods.tempo.intents._challenge_expired", side_effect=[False, True]),
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            pytest.raises(InternalPaymentError) as raised,
        ):
            await intent.verify(
                credential,
                {
                    "amount": "1000000",
                    "currency": PATH_USD,
                    "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                    "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
                },
            )
        assert raised.value.retry_challenge is None
        assert await store.get(marker) == PATH_USD
        assert [call.kwargs["json"]["method"] for call in client.post.await_args_list] == [
            "eth_getTransactionReceipt"
        ]

    @pytest.mark.asyncio
    async def test_verify_ambiguous_retry_reuses_fee_token(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A retry co-signs with the first attempt's fee token, so it reconciles the same tx."""
        from mpp.store import MemoryStore

        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        other_token = "0x20c0000000000000000000000000000000000001"
        start = float(int(time.time()))
        clock = [start]

        intent = self._make_intent()
        intent._store = MemoryStore()
        intent._confirmation_timeout = 0.2
        raw_tx = self._build_client_tx(
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
            currency=currency,
            recipient=recipient,
            amount=1000000,
            valid_before=int(start) + 20,
        )
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )
        request = {
            "amount": "1000000",
            "currency": currency,
            "recipient": recipient,
            "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
        }
        first_hash = _raw_transaction_hash(
            intent._cosign_as_fee_payer(raw_tx, PATH_USD, require_remaining_validity=False)[0]
        )
        receipt_lookups: list[str] = []

        async def post(url: str, *, json: dict) -> httpx.Response:
            if json["method"] == "eth_sendRawTransactionSync":
                raise httpx.ReadTimeout("send timed out")
            assert json["method"] == "eth_getTransactionReceipt"
            receipt_lookups.append(json["params"][0])
            return mock_response(200, {"result": None})

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=post)
        intent._http_client = mock_client
        # The fee token selection flips between attempts.
        resolve = AsyncMock(side_effect=[PATH_USD, other_token])

        async def simulate(*_args: object) -> None:
            return None

        with (
            patch("mpp.methods.tempo.intents.time.time", side_effect=lambda: clock[0]),
            patch.object(intent, "_simulate_before_broadcast", side_effect=simulate),
            patch.object(intent, "_resolve_fee_token", resolve),
        ):
            with pytest.raises(InternalPaymentError):
                await intent.verify(credential, request)

            clock[0] = start + 10
            receipt_lookups.clear()
            with pytest.raises(InternalPaymentError):
                await intent.verify(credential, request)
        assert resolve.await_count == 1
        assert receipt_lookups == [first_hash]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("reconciling", [False, True], ids=["first-submission", "reconciled"])
    async def test_sponsored_expiring_nonce_replay_polls_only_a_resubmitted_envelope(
        self, monkeypatch: pytest.MonkeyPatch, reconciling: bool
    ) -> None:
        """ExpiringNonceReplay is per sender transaction, not per co-signed envelope.

        A first submission may collide with another envelope of the same sender
        transaction whose hash differs, so it gets one receipt lookup. Only a
        reconciled retry, which rebroadcasts this server's own envelope, polls.
        """
        from mpp.store import MemoryStore

        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        start = float(int(time.time()))
        clock = [start]

        intent = self._make_intent()
        store = MemoryStore()
        intent._store = store
        intent._confirmation_timeout = 0.2
        raw_tx = self._build_client_tx(
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
            currency=currency,
            recipient=recipient,
            amount=1000000,
            valid_before=int(start) + 60,
        )
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )
        request = {
            "amount": "1000000",
            "currency": currency,
            "recipient": recipient,
            "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
        }
        sends: list[str] = []
        lookups: list[str] = []
        send_results = ["timeout", "replay"] if reconciling else ["replay"]

        async def post(url: str, *, json: dict) -> httpx.Response:
            if json["method"] == "eth_sendRawTransactionSync":
                outcome = send_results[len(sends)]
                sends.append(outcome)
                if outcome == "timeout":
                    raise httpx.ReadTimeout("send timed out")
                return mock_response(
                    200, {"error": {"code": -32000, "message": EXPIRING_NONCE_REPLAY_MESSAGE}}
                )
            assert json["method"] == "eth_getTransactionReceipt"
            lookups.append(json["params"][0])
            return mock_response(200, {"result": None})

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=post)
        intent._http_client = mock_client
        not_yet_included(intent._http_client)
        marker = f"mpp:charge-broadcast:{_raw_transaction_hash(raw_tx).lower()}"

        with (
            patch("mpp.methods.tempo.intents.time.time", side_effect=lambda: clock[0]),
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            patch.object(intent, "_resolve_fee_token", AsyncMock(return_value=PATH_USD)),
        ):
            if reconciling:
                with pytest.raises(InternalPaymentError):
                    await intent.verify(credential, request)
                assert await store.get(marker) is not None
                clock[0] = start + 1
                lookups.clear()
            with pytest.raises(InternalPaymentError) as raised:
                await intent.verify(credential, request)

        cause = internal_cause(raised.value)
        assert isinstance(cause, VerificationError)
        assert "ExpiringNonceReplay" in str(cause)
        assert sends[-1] == "replay"
        if reconciling:
            # This server's own envelope may still be pooled: poll for it.
            assert len(lookups) > 1
            assert len(set(lookups)) == 1
            assert await store.get(marker) is not None
        else:
            # Another envelope may hold the replay slot: one lookup, then release.
            assert len(lookups) == 1
            assert await store.get(marker) is None

    @pytest.mark.asyncio
    async def test_verify_ambiguous_retry_after_expiry_is_reconciled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An expired retry of an ambiguous submission is reconciled before any 402."""
        from mpp.store import MemoryStore

        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        start = float(int(time.time()))
        clock = [start]

        intent = self._make_intent()
        store = MemoryStore()
        intent._store = store
        intent._confirmation_timeout = 0.2
        raw_tx = self._build_client_tx(
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
            currency=currency,
            recipient=recipient,
            amount=1000000,
            valid_before=int(start) + 20,
        )
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )
        request = {
            "amount": "1000000",
            "currency": currency,
            "recipient": recipient,
            "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
        }
        methods: list[str] = []
        block_timestamp = [int(start)]

        async def post(url: str, *, json: dict) -> httpx.Response:
            methods.append(json["method"])
            if json["method"] == "eth_sendRawTransactionSync":
                raise httpx.ReadTimeout("send timed out")
            if json["method"] == "eth_getBlockByNumber":
                return mock_response(200, {"result": {"timestamp": hex(block_timestamp[0])}})
            assert json["method"] == "eth_getTransactionReceipt"
            return mock_response(200, {"result": None})

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=post)
        intent._http_client = mock_client

        async def simulate(*_args: object) -> None:
            return None

        broadcast_key = f"mpp:charge-broadcast:{_raw_transaction_hash(raw_tx).lower()}"
        with (
            patch("mpp.methods.tempo.intents.time.time", side_effect=lambda: clock[0]),
            patch.object(intent, "_simulate_before_broadcast", side_effect=simulate),
        ):
            with pytest.raises(InternalPaymentError):
                await intent.verify(credential, request)
            assert await store.get(broadcast_key) is not None

            # Past valid_before but within the grace: still unknown, not payable.
            clock[0] = start + 21
            methods.clear()
            with pytest.raises(InternalPaymentError):
                await intent.verify(credential, request)
            assert methods == ["eth_getTransactionReceipt"]

            # Past the grace by the local clock, but chain time is still before
            # valid_before: the transaction may yet land, so it stays unknown.
            clock[0] = start + 23
            block_timestamp[0] = int(start) + 19
            methods.clear()
            with pytest.raises(InternalPaymentError):
                await intent.verify(credential, request)
            assert methods == [
                "eth_getTransactionReceipt",
                "eth_getBlockByNumber",
            ]
            assert await store.get(broadcast_key) is not None

            # Chain time is past valid_before and a later lookup still finds no
            # receipt: it never landed, so reject and clear.
            block_timestamp[0] = int(start) + 20
            methods.clear()
            with pytest.raises(VerificationError, match="expired"):
                await intent.verify(credential, request)
            assert methods == [
                "eth_getTransactionReceipt",
                "eth_getBlockByNumber",
                "eth_getTransactionReceipt",
            ]
            assert await store.get(broadcast_key) is None
            assert not any(key.startswith("mpp:charge-admission:") for key in store._data)

    @pytest.mark.asyncio
    async def test_verify_local_fee_payer_does_not_broadcast_without_marker(self) -> None:
        """A sponsored submission whose outcome marker cannot be saved is never sent."""
        from mpp.store import MemoryStore

        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"

        intent = self._make_intent()
        # The replay reservation takes the only free entry.
        store = MemoryStore(max_entries=1)
        intent._store = store
        raw_tx = self._build_client_tx(
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
            currency=currency,
            recipient=recipient,
            amount=1000000,
            valid_before=int(time.time()) + 25,
        )
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )
        request = {
            "amount": "1000000",
            "currency": currency,
            "recipient": recipient,
            "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
        }
        methods: list[str] = []

        async def post(url: str, *, json: dict) -> httpx.Response:
            methods.append(json["method"])
            raise httpx.ReadTimeout("send timed out")

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=post)
        intent._http_client = mock_client

        async def simulate(*_args: object) -> None:
            return None

        with (
            patch.object(intent, "_simulate_before_broadcast", side_effect=simulate),
            patch.object(intent, "_resolve_fee_token", AsyncMock(return_value=PATH_USD)),
        ):
            with pytest.raises(InternalPaymentError):
                await intent.verify(credential, request)
        assert "eth_sendRawTransactionSync" not in methods
        # The reservation is released, so a retry can verify again.
        assert len(store._data) == 0

    @pytest.mark.asyncio
    async def test_verify_ambiguous_retry_reads_bytes_marker(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A store returning bytes (like RedisStore) still yields the saved fee token."""
        from mpp.store import MemoryStore

        class BytesStore(MemoryStore):
            async def get(self, key: str) -> Any | None:
                value = await super().get(key)
                return value.encode() if isinstance(value, str) else value

        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        other_token = "0x20c0000000000000000000000000000000000001"
        start = float(int(time.time()))
        clock = [start]

        intent = self._make_intent()
        intent._store = BytesStore()
        intent._confirmation_timeout = 0.2
        raw_tx = self._build_client_tx(
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
            currency=currency,
            recipient=recipient,
            amount=1000000,
            valid_before=int(start) + 20,
        )
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )
        request = {
            "amount": "1000000",
            "currency": currency,
            "recipient": recipient,
            "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
        }
        first_hash = _raw_transaction_hash(
            intent._cosign_as_fee_payer(raw_tx, PATH_USD, require_remaining_validity=False)[0]
        )
        receipt_lookups: list[str] = []

        async def post(url: str, *, json: dict) -> httpx.Response:
            if json["method"] == "eth_sendRawTransactionSync":
                raise httpx.ReadTimeout("send timed out")
            assert json["method"] == "eth_getTransactionReceipt"
            receipt_lookups.append(json["params"][0])
            return mock_response(200, {"result": None})

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=post)
        intent._http_client = mock_client
        resolve = AsyncMock(side_effect=[PATH_USD, other_token])

        async def simulate(*_args: object) -> None:
            return None

        with (
            patch("mpp.methods.tempo.intents.time.time", side_effect=lambda: clock[0]),
            patch.object(intent, "_simulate_before_broadcast", side_effect=simulate),
            patch.object(intent, "_resolve_fee_token", resolve),
        ):
            with pytest.raises(InternalPaymentError):
                await intent.verify(credential, request)

            clock[0] = start + 10
            receipt_lookups.clear()
            with pytest.raises(InternalPaymentError):
                await intent.verify(credential, request)
        assert resolve.await_count == 1
        assert receipt_lookups == [first_hash]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("fee_payer", [True, False])
    async def test_verify_rejected_submission_retains_no_marker(self, fee_payer: bool) -> None:
        """A definitively rejected submission leaves nothing in the store."""
        from mpp.store import MemoryStore

        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        intent = self._make_intent()
        store = MemoryStore()
        intent._store = store
        raw_tx = self._build_client_tx(
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
            currency=currency,
            recipient=recipient,
            amount=1000000,
        )
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )
        request = {
            "amount": "1000000",
            "currency": currency,
            "recipient": recipient,
            "methodDetails": {"feePayer": fee_payer, "chainId": TESTNET_CHAIN_ID},
        }

        async def post(url: str, *, json: dict) -> httpx.Response:
            assert json["method"] == "eth_sendRawTransactionSync"
            return mock_response(
                200, {"error": {"code": -32000, "message": "insufficient funds for transfer"}}
            )

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(side_effect=post)
        intent._http_client = mock_client

        async def simulate(*_args: object) -> None:
            return None

        with (
            patch.object(intent, "_simulate_before_broadcast", side_effect=simulate),
            patch.object(intent, "_transaction_payer", return_value=None),
            pytest.raises(InternalPaymentError),
        ):
            await intent.verify(credential, request)
        assert store._data == {}

    @pytest.mark.asyncio
    async def test_verify_near_expiry_releases_reservation(self) -> None:
        """A fresh sponsored tx under the floor is refused and its reservation released."""
        from mpp.store import MemoryStore

        intent = self._make_intent()
        store = MemoryStore()
        intent._store = store
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
        raw_tx = self._build_client_tx(
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
            currency=currency,
            recipient=recipient,
            amount=1000000,
            valid_before=int(time.time()) + 10,
        )
        cosigned_raw, _ = intent._cosign_as_fee_payer(
            raw_tx, currency, require_remaining_validity=False
        )
        tx_hash = _raw_transaction_hash(cosigned_raw)
        mock_client = AsyncMock()
        intent._http_client = mock_client
        not_yet_included(intent._http_client)
        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )
        with pytest.raises(VerificationError, match="at least 15 seconds") as raised:
            await intent.verify(
                credential,
                {
                    "amount": "1000000",
                    "currency": currency,
                    "recipient": recipient,
                    "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
                },
            )
        assert not isinstance(raised.value, CredentialReplayedError)
        assert rpc_methods(mock_client) == ["eth_getTransactionReceipt"]
        assert await store.get(f"mpp:charge:{tx_hash.lower()}") is None

    # A simulation failure releases the reservation and does not broadcast.
    @pytest.mark.asyncio
    async def test_verify_simulation_failure_releases_reservation(self) -> None:
        from mpp.store import MemoryStore

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        currency = "0x20c0000000000000000000000000000000000000"
        recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"

        intent = self._make_intent()
        store = MemoryStore()
        intent._store = store

        raw_tx = self._build_client_tx(
            currency=currency,
            recipient=recipient,
            amount=1000000,
            with_memo=encode_attribution(challenge_id="test", server_id=TEST_REALM),
        )
        cosigned_raw, _ = intent._cosign_as_fee_payer(raw_tx, currency)
        tx_hash = _raw_transaction_hash(cosigned_raw)

        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(
                200, {"jsonrpc": "2.0", "error": {"message": "node busy"}, "id": 1}
            )
        )
        intent._http_client = mock_client
        not_yet_included(intent._http_client)

        credential = make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            expires=future,
        )

        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(
                credential,
                {
                    "amount": "1000000",
                    "currency": currency,
                    "recipient": recipient,
                    "methodDetails": {"feePayer": True, "chainId": TESTNET_CHAIN_ID},
                },
            )
        assert "Pre-broadcast simulation failed: node busy" in str(internal_cause(raised.value))

        assert await store.get(f"mpp:charge:{tx_hash.lower()}") is None
        methods = [call.kwargs["json"]["method"] for call in mock_client.post.await_args_list]
        assert methods == ["eth_getTransactionReceipt", "eth_call"]
        assert "eth_sendRawTransactionSync" not in methods


class TestValidateTransactionPayload:
    """Tests for _validate_transaction_payload with both 0x76 and 0x78."""

    @pytest.mark.parametrize("envelope", ["0x76", "0x78"])
    def test_rejects_transaction_on_other_chain(self, envelope: str) -> None:
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": PATH_USD,
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": MethodDetails(chainId=TESTNET_CHAIN_ID),
            }
        )
        signature = self._build_0x76_tx() if envelope == "0x76" else self._build_0x78_envelope()

        with pytest.raises(VerificationError, match="Transaction chain ID"):
            intent._validate_transaction_payload(signature, request, strict=True)

    def _encode_transfer_data(
        self,
        recipient: str,
        amount: int,
        memo: str | None = None,
        padding: str = "",
    ) -> str:
        selector = TRANSFER_WITH_MEMO_SELECTOR if memo is not None else TRANSFER_SELECTOR
        to_padded = recipient[2:].lower().zfill(64)
        amount_padded = hex(amount)[2:].zfill(64)
        data = f"0x{selector}{to_padded}{amount_padded}"
        if memo is not None:
            data += memo[2:] if memo.startswith("0x") else memo
        data += padding
        return data

    def _build_0x78_envelope(
        self,
        currency: str = "0x20c0000000000000000000000000000000000000",
        recipient: str = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
        amount: int = 1000000,
        memo: str | None = None,
        padding: str = "",
    ) -> str:
        """Build a 0x78 fee payer envelope."""
        from pytempo import Call, TempoTransaction

        from mpp.methods.tempo.fee_payer_envelope import encode_fee_payer_envelope

        transfer_data = self._encode_transfer_data(recipient, amount, memo, padding)

        tx = TempoTransaction.create(
            chain_id=CHAIN_ID,
            gas_limit=100000,
            max_fee_per_gas=1,
            max_priority_fee_per_gas=1,
            nonce=0,
            nonce_key=(1 << 256) - 1,
            fee_token=None,
            awaiting_fee_payer=True,
            valid_before=9999999999,
            calls=(Call.create(to=currency, value=0, data=transfer_data),),
        )
        signed = tx.sign(TEST_PRIVATE_KEY)
        return "0x" + encode_fee_payer_envelope(signed).hex()

    def _build_0x76_tx(
        self,
        currency: str = "0x20c0000000000000000000000000000000000000",
        recipient: str = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
        amount: int = 1000000,
        memo: str | None = None,
        padding: str = "",
    ) -> str:
        """Build a standard 0x76 transaction."""
        import attrs
        from pytempo import Call, TempoTransaction
        from pytempo.models import Signature

        transfer_data = self._encode_transfer_data(recipient, amount, memo, padding)

        tx = TempoTransaction.create(
            chain_id=CHAIN_ID,
            gas_limit=100000,
            max_fee_per_gas=1,
            max_priority_fee_per_gas=1,
            nonce=0,
            nonce_key=0,
            fee_token=currency,
            calls=(Call.create(to=currency, value=0, data=transfer_data),),
        )
        signed = tx.sign(TEST_PRIVATE_KEY)
        signed = attrs.evolve(signed, fee_payer_signature=Signature(r=1, s=1, v=27))
        return "0x" + signed.encode().hex()

    def test_accepts_0x78_with_matching_call(self) -> None:
        """Should accept a 0x78 envelope with a valid payment call."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )
        sig = self._build_0x78_envelope()
        # Should not raise
        intent._validate_transaction_payload(sig, request)

    def test_accepts_0x78_with_transfer_with_memo_when_no_server_memo(self) -> None:
        """Should accept 0x78 envelopes with client attribution memos."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )
        memo = encode_attribution(challenge_id="challenge-123", server_id="api.example.com")
        sig = self._build_0x78_envelope(memo=memo)

        intent._validate_transaction_payload(sig, request)

    def test_rejects_0x78_with_padded_transfer_calldata(self) -> None:
        """Should reject ABI calldata with trailing bytes."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )
        sig = self._build_0x78_envelope(padding="01" * 5500)

        with pytest.raises(VerificationError, match="no matching payment call"):
            intent._validate_transaction_payload(sig, request)

    def test_rejects_0x76_with_padded_transfer_calldata(self) -> None:
        """Should reject padded calldata for standard Tempo transactions too."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )
        sig = self._build_0x76_tx(padding="01" * 5500)

        with pytest.raises(VerificationError, match="no matching payment call"):
            intent._validate_transaction_payload(sig, request)

    def test_rejects_0x78_with_wrong_amount(self) -> None:
        """Should reject a 0x78 envelope with mismatched amount."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": "9999999",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )
        sig = self._build_0x78_envelope(amount=1000000)
        with pytest.raises(VerificationError, match="no matching payment call"):
            intent._validate_transaction_payload(sig, request)

    def test_rejects_0x78_with_wrong_currency(self) -> None:
        """Should reject a 0x78 envelope targeting wrong currency."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0xDEAD000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )
        sig = self._build_0x78_envelope()
        with pytest.raises(VerificationError, match="no matching payment call"):
            intent._validate_transaction_payload(sig, request)

    def test_rejects_0x78_with_extra_call(self) -> None:
        """Should reject a 0x78 envelope with unauthorized extra calls."""
        from pytempo import Call, TempoTransaction

        from mpp.methods.tempo.fee_payer_envelope import encode_fee_payer_envelope

        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )
        tx = TempoTransaction.create(
            chain_id=CHAIN_ID,
            gas_limit=100000,
            max_fee_per_gas=1,
            max_priority_fee_per_gas=1,
            nonce=0,
            nonce_key=(1 << 256) - 1,
            fee_token=None,
            awaiting_fee_payer=True,
            valid_before=9999999999,
            calls=(
                Call.create(
                    to=request.currency,
                    value=0,
                    data=self._encode_transfer_data(request.recipient, 1000000),
                ),
                Call.create(
                    to=request.currency,
                    value=0,
                    data=self._encode_transfer_data(
                        "0x1111111111111111111111111111111111111111", 1
                    ),
                ),
            ),
        )
        sig = "0x" + encode_fee_payer_envelope(tx.sign(TEST_PRIVATE_KEY)).hex()

        with pytest.raises(VerificationError, match="unauthorized extra calls"):
            intent._validate_transaction_payload(sig, request)

    def test_accepts_0x76_with_matching_call(self) -> None:
        """Should still accept standard 0x76 transactions."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )
        sig = self._build_0x76_tx()
        # Should not raise
        intent._validate_transaction_payload(sig, request)

    def test_silently_skips_unknown_prefix(self) -> None:
        """Should silently skip transactions with unrecognized type prefix."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )
        # 0x02 prefix — should silently skip (not raise)
        intent._validate_transaction_payload("0x02abcdef", request)


class TestFeePayerConfiguration:
    def test_fee_payer_configured(self) -> None:
        fee_payer = TempoAccount.from_key("0x" + "ab" * 32)
        intent = ChargeIntent(rpc_url="https://rpc.test", fee_payer=fee_payer)
        assert intent.fee_payer is fee_payer

    def test_fee_payer_none_standalone(self) -> None:
        """ChargeIntent should have no fee_payer when used standalone."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        assert intent.fee_payer is None


class TestSchemas:
    def test_charge_request_valid(self) -> None:
        """Should validate charge request with default methodDetails."""
        req = ChargeRequest.model_validate(
            {
                "amount": "1000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )
        assert req.amount == Amount(1000)
        assert req.recipient == "0x742D35CC6634C0532925A3B844BC9E7595F8FE00"
        assert req.methodDetails.feePayer is False
        assert req.methodDetails.chainId == 4217

    def test_charge_request_with_fee_payer(self) -> None:
        """Should accept methodDetails with feePayer, ignoring a legacy feePayerUrl."""
        req = ChargeRequest.model_validate(
            {
                "amount": "1000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"feePayer": True, "feePayerUrl": "https://sponsor.test"},
            }
        )
        assert req.methodDetails.feePayer is True
        assert "feePayerUrl" not in req.methodDetails.model_dump()

    def test_hash_credential_payload(self) -> None:
        """Should validate hash credential payload."""
        payload = HashCredentialPayload(type="hash", hash="0xabc123")
        assert payload.type == "hash"
        assert payload.hash == "0xabc123"

    def test_transaction_credential_payload(self) -> None:
        """Should validate transaction credential payload."""
        payload = TransactionCredentialPayload(type="transaction", signature="0xdef456")
        assert payload.type == "transaction"
        assert payload.signature == "0xdef456"

    def test_charge_request_with_description(self) -> None:
        """Should accept optional description field."""
        req = ChargeRequest.model_validate(
            {
                "amount": "1000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "description": "Payment for API access",
            }
        )
        assert req.description == "Payment for API access"

    def test_charge_request_with_external_id(self) -> None:
        """Should accept optional externalId field."""
        req = ChargeRequest.model_validate(
            {
                "amount": "1000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "externalId": "order-12345",
            }
        )
        assert req.externalId == "order-12345"

    def test_charge_request_description_and_external_id_default_none(self) -> None:
        """description and externalId should default to None."""
        req = ChargeRequest.model_validate(
            {
                "amount": "1000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            }
        )
        assert req.description is None
        assert req.externalId is None

    def test_charge_request_serializes_optional_fields(self) -> None:
        """Optional fields should appear in model_dump when set."""
        req = ChargeRequest.model_validate(
            {
                "amount": "1000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "description": "Test payment",
                "externalId": "ext-001",
            }
        )
        data = req.model_dump()
        assert data["description"] == "Test payment"
        assert data["externalId"] == "ext-001"


class TestDefaults:
    """Tests for chain-aware defaults and exports."""

    def test_chain_id_constants(self) -> None:
        """CHAIN_ID and TESTNET_CHAIN_ID should be exported and correct."""
        assert CHAIN_ID == 4217
        assert TESTNET_CHAIN_ID == 42431

    def test_escrow_contracts_per_chain(self) -> None:
        """ESCROW_CONTRACTS should map both mainnet and testnet."""
        assert CHAIN_ID in ESCROW_CONTRACTS
        assert TESTNET_CHAIN_ID in ESCROW_CONTRACTS
        assert ESCROW_CONTRACTS[CHAIN_ID] == "0x33b901018174DDabE4841042ab76ba85D4e24f25"
        assert ESCROW_CONTRACTS[TESTNET_CHAIN_ID] == "0xe1c4d3dce17bc111181ddf716f75bae49e61a336"

    def test_escrow_contract_for_chain_mainnet(self) -> None:
        """escrow_contract_for_chain should return mainnet address."""
        addr = escrow_contract_for_chain(4217)
        assert addr == "0x33b901018174DDabE4841042ab76ba85D4e24f25"

    def test_escrow_contract_for_chain_testnet(self) -> None:
        """escrow_contract_for_chain should return testnet address."""
        addr = escrow_contract_for_chain(42431)
        assert addr == "0xe1c4d3dce17bc111181ddf716f75bae49e61a336"

    def test_escrow_contract_for_chain_unknown(self) -> None:
        """escrow_contract_for_chain should raise for unknown chain."""
        with pytest.raises(ValueError, match="Unknown chain_id 99999"):
            escrow_contract_for_chain(99999)

    def test_chain_rpc_urls_matches_escrow_contracts(self) -> None:
        """CHAIN_RPC_URLS and ESCROW_CONTRACTS should cover the same chains."""
        assert set(CHAIN_RPC_URLS.keys()) == set(ESCROW_CONTRACTS.keys())


class TestChainIdPropagation:
    """Tests for chain_id configuration and client chain pinning."""

    def test_tempo_factory_stores_chain_id(self) -> None:
        """chain_id should be stored on the method."""
        method = _tempo_method(chain_id=42431)
        assert method.chain_id == 42431

    def test_tempo_factory_chain_id_defaults_mainnet(self) -> None:
        """chain_id should default to 4217 (mainnet)."""
        method = _tempo_method()
        assert method.chain_id == 4217

    def test_tempo_factory_chain_id_resolves_rpc(self) -> None:
        """chain_id=42431 should resolve the testnet RPC URL."""
        method = _tempo_method(chain_id=42431)
        assert method.rpc_url == "https://rpc.moderato.tempo.xyz"

    def test_tempo_factory_rpc_url_overrides_chain_id(self) -> None:
        """Explicit rpc_url should override chain_id resolution."""
        method = _tempo_method(
            chain_id=42431,
            rpc_url="https://custom.rpc",
        )
        assert method.rpc_url == "https://custom.rpc"

    @pytest.mark.asyncio
    async def test_unpinned_client_signs_on_the_challenge_chain(self) -> None:
        """As mppx: without chain_id or rpc_url, a client pays on the chain the challenge
        names, through that chain's default RPC."""
        from mpp.methods.tempo._defaults import TESTNET_RPC_URL

        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(account=account)
        challenge = Challenge(
            id="test-chain-follow",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"chainId": 42431},
            },
            realm="test.example.com",
            request_b64="e30",
        )
        assert method.can_handle_challenge(challenge)
        seen = {}

        async def build(**kwargs):
            seen.update(kwargs)
            return "0x76", 42431

        with patch.object(method, "_build_tempo_transfer", side_effect=build):
            credential = await method.create_credential(challenge)
        assert seen["rpc_url"] == TESTNET_RPC_URL
        assert seen["expected_chain_id"] == 42431
        assert credential.source is not None
        assert credential.source.startswith("did:pkh:eip155:42431:")

    def test_directly_built_method_stays_pinned(self) -> None:
        """A TempoMethod built directly keeps its chain, as before."""
        from mpp.methods.tempo._defaults import TESTNET_RPC_URL
        from mpp.methods.tempo.client import TempoMethod

        method = TempoMethod(
            account=TempoAccount.from_key(TEST_PRIVATE_KEY),
            chain_id=42431,
            rpc_url=TESTNET_RPC_URL,
        )
        challenge = Challenge(
            id="test-direct-pin",
            method="tempo",
            intent="charge",
            request={
                "amount": "1",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"chainId": 4217},
            },
            realm="test.example.com",
            request_b64="e30",
        )
        assert not method.can_handle_challenge(challenge)

    def test_unpinned_client_skips_an_unknown_chain(self) -> None:
        method = _tempo_method(account=TempoAccount.from_key(TEST_PRIVATE_KEY))
        challenge = Challenge(
            id="test-chain-unknown",
            method="tempo",
            intent="charge",
            request={
                "amount": "1",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"chainId": 1},
            },
            realm="test.example.com",
            request_b64="e30",
        )
        assert not method.can_handle_challenge(challenge)

    @pytest.mark.asyncio
    async def test_client_rejects_challenge_chain_id_that_switches_explicit_rpc(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Client should reject challenges that try to switch away from a pinned RPC."""
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(
            account=account,
            rpc_url="https://rpc.custom",
        )
        get_chain_id = AsyncMock(return_value=TESTNET_CHAIN_ID)
        monkeypatch.setattr(method, "_get_chain_id", get_chain_id)

        challenge = Challenge(
            id="test-chain-switch-explicit-rpc",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"chainId": CHAIN_ID},
            },
            realm="test.example.com",
            request_b64="e30",
        )

        with pytest.raises(ValueError, match=rf"client is restricted to {TESTNET_CHAIN_ID}"):
            await method.create_credential(challenge)

        get_chain_id.assert_awaited_once_with("https://rpc.custom")

    @pytest.mark.asyncio
    async def test_client_ignores_non_numeric_chain_id(self, httpx_mock: HTTPXMock) -> None:
        """Client should ignore non-numeric chainId and fall back to method rpc_url."""
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(
            account=account,
            rpc_url="https://rpc.custom",
        )

        # eth_chainId
        httpx_mock.add_response(
            url="https://rpc.custom",
            json={"jsonrpc": "2.0", "result": "0x1079", "id": 1},
        )
        httpx_mock.add_response(
            url="https://rpc.custom",
            json={"jsonrpc": "2.0", "result": "0x1", "id": 1},
        )
        httpx_mock.add_response(
            url="https://rpc.custom",
            json={"jsonrpc": "2.0", "result": "0x186a0", "id": 1},
        )
        # FeeManager.userTokens and the fee-token balance reads: none set or held.
        for _ in range(4):
            httpx_mock.add_response(
                url="https://rpc.custom",
                json={"jsonrpc": "2.0", "result": "0x" + "0" * 64, "id": 1},
            )

        challenge = Challenge(
            id="test-bad-chain-id",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"chainId": "not-a-number"},
            },
            realm="test.example.com",
            request_b64="e30",
        )

        credential = await method.create_credential(challenge)
        assert credential.payload["type"] == "transaction"

    @pytest.mark.asyncio
    async def test_client_chain_id_mismatch_raises(self, httpx_mock: HTTPXMock) -> None:
        """Client should raise TransactionError when RPC chain ID != challenge chain ID."""
        from mpp.methods.tempo.client import TransactionError

        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(
            account=account,
            chain_id=TESTNET_CHAIN_ID,
            rpc_url="https://rpc.custom",
        )

        httpx_mock.add_response(
            url="https://rpc.custom",
            json={"jsonrpc": "2.0", "result": "0x1079", "id": 1},  # 4217, wrong!
        )
        httpx_mock.add_response(
            url="https://rpc.custom",
            json={"jsonrpc": "2.0", "result": "0x1", "id": 1},
        )

        challenge = Challenge(
            id="test-mismatch",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"chainId": TESTNET_CHAIN_ID},
            },
            realm="test.example.com",
            request_b64="e30",
        )

        with pytest.raises(TransactionError, match="Chain ID mismatch"):
            await method.create_credential(challenge)


class TestAccessKeySigning:
    """Tests for access key (root_account) signing flow."""

    @pytest.mark.asyncio
    async def test_access_key_builds_keychain_signature(self, httpx_mock: HTTPXMock) -> None:
        """When root_account is set, should use sign_tx_access_key."""
        access_key = TempoAccount.from_key(TEST_PRIVATE_KEY)
        root = "0x975937feafc6869a260c176854dda8764a78e122"
        method = _tempo_method(
            account=access_key,
            root_account=root,
            rpc_url="https://rpc.test",
        )

        # Mock RPC: chain_id (4217=0x1079), a key without limits (getKey) and
        # 0x1 for everything else (balances, nonce, gas).
        def rpc(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            data = (body.get("params") or [{}])[0]
            data = data.get("data", "") if isinstance(data, dict) else ""
            if body["method"] == "eth_chainId":
                result = "0x1079"
            elif data.startswith("0xbc298553"):
                result = "0x" + "0" * 320
            else:
                result = "0x1"
            return httpx.Response(200, json={"jsonrpc": "2.0", "result": result, "id": 1})

        httpx_mock.add_callback(rpc, url="https://rpc.test", is_reusable=True)

        challenge = Challenge(
            id="test-access-key",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            },
            realm="test.example.com",
            request_b64="e30",
        )

        credential = await method.create_credential(challenge)

        assert credential.payload["type"] == "transaction"
        # source should be the root account, not the access key
        assert credential.source is not None
        assert root.lower() in credential.source.lower()
        assert access_key.address.lower() not in credential.source.lower()

    @pytest.mark.asyncio
    async def test_access_key_with_fee_payer(self, httpx_mock: HTTPXMock) -> None:
        """Access key + feePayer should produce a 0x78 envelope with keychain sig."""
        access_key = TempoAccount.from_key(TEST_PRIVATE_KEY)
        root = "0x975937feafc6869a260c176854dda8764a78e122"
        method = _tempo_method(
            account=access_key,
            root_account=root,
            rpc_url="https://rpc.test",
        )

        # Mock RPC: chain_id (4217=0x1079), gas_price, estimateGas
        httpx_mock.add_response(
            url="https://rpc.test",
            json={"jsonrpc": "2.0", "result": "0x1079", "id": 1},
        )
        for _ in range(2):
            httpx_mock.add_response(
                url="https://rpc.test",
                json={"jsonrpc": "2.0", "result": "0x1", "id": 1},
            )

        challenge = Challenge(
            id="test-access-key-sponsored",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": {"feePayer": True, "chainId": 4217},
            },
            realm="test.example.com",
            request_b64="e30",
        )

        credential = await method.create_credential(challenge)

        assert credential.payload["type"] == "transaction"
        assert credential.payload["signature"].startswith("0x78")
        assert credential.source is not None
        assert root.lower() in credential.source.lower()

    @pytest.mark.asyncio
    async def test_no_root_account_uses_regular_signing(self, httpx_mock: HTTPXMock) -> None:
        """Without root_account, should use regular tx.sign()."""
        account = TempoAccount.from_key(TEST_PRIVATE_KEY)
        method = _tempo_method(
            account=account,
            rpc_url="https://rpc.test",
        )

        # Mock RPC: chain_id (4217=0x1079), gas_price, estimateGas
        httpx_mock.add_response(
            url="https://rpc.test",
            json={"jsonrpc": "2.0", "result": "0x1079", "id": 1},
        )
        for _ in range(2):
            httpx_mock.add_response(
                url="https://rpc.test",
                json={"jsonrpc": "2.0", "result": "0x1", "id": 1},
            )
        # FeeManager.userTokens and the fee-token balance reads: none set or held.
        for _ in range(4):
            httpx_mock.add_response(
                url="https://rpc.test",
                json={"jsonrpc": "2.0", "result": "0x" + "0" * 64, "id": 1},
            )

        challenge = Challenge(
            id="test-no-root",
            method="tempo",
            intent="charge",
            request={
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            },
            realm="test.example.com",
            request_b64="e30",
        )

        credential = await method.create_credential(challenge)

        assert credential.payload["type"] == "transaction"
        assert credential.source is not None
        assert account.address in credential.source


class TestVerifyTransferLogsWithMemo:
    """Tests for matching transfer logs before challenge-binding verification."""

    CURRENCY = "0x20c0000000000000000000000000000000000000"
    RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
    AMOUNT = 1000000
    MEMO = "0x" + "ab" * 32

    def _make_receipt(self, logs: list) -> dict:
        return {"status": "0x1", "logs": logs}

    def _make_request(self) -> ChargeRequest:
        return ChargeRequest.model_validate(
            {
                "amount": str(self.AMOUNT),
                "currency": self.CURRENCY,
                "recipient": self.RECIPIENT,
                "methodDetails": MethodDetails(),
            }
        )

    def test_primary_memo_is_not_a_method_detail(self) -> None:
        request = self._make_request()
        assert "memo" not in request.methodDetails.model_dump()

    def test_memo_log_accepted(self) -> None:
        """TransferWithMemo log with correct memo should be accepted."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = self._make_request()
        receipt = self._make_receipt(
            [
                {
                    "address": self.CURRENCY,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + self.RECIPIENT[2:].lower(),
                        self.MEMO,
                    ],
                    "data": "0x" + hex(self.AMOUNT)[2:].zfill(64),
                }
            ]
        )
        matched_logs = intent._verify_transfer_logs(receipt, request)
        assert len(matched_logs) == 1
        assert matched_logs[0].kind == "memo"
        assert matched_logs[0].memo == self.MEMO

    def test_memo_log_too_few_topics_rejected(self) -> None:
        """TransferWithMemo log with < 4 topics should be skipped."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = self._make_request()
        receipt = self._make_receipt(
            [
                {
                    "address": self.CURRENCY,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + self.RECIPIENT[2:].lower(),
                    ],
                    "data": "0x" + hex(self.AMOUNT)[2:].zfill(64),
                }
            ]
        )
        assert intent._verify_transfer_logs(receipt, request) == []

    def test_no_memo_accepts_transfer_and_transfer_with_memo_logs(self) -> None:
        """When no memo is configured, both matching log types should be accepted."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = self._make_request()

        receipt_memo_topic = self._make_receipt(
            [
                {
                    "address": self.CURRENCY,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + self.RECIPIENT[2:].lower(),
                        self.MEMO,
                    ],
                    "data": "0x" + hex(self.AMOUNT)[2:].zfill(64),
                }
            ]
        )
        matched_memo_logs = intent._verify_transfer_logs(receipt_memo_topic, request)
        assert len(matched_memo_logs) == 1
        assert matched_memo_logs[0].kind == "memo"

        receipt_plain = self._make_receipt(
            [
                {
                    "address": self.CURRENCY,
                    "topics": [
                        TRANSFER_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + self.RECIPIENT[2:].lower(),
                    ],
                    "data": "0x" + hex(self.AMOUNT)[2:].zfill(64),
                }
            ]
        )
        matched_plain_logs = intent._verify_transfer_logs(receipt_plain, request)
        assert len(matched_plain_logs) == 1
        assert matched_plain_logs[0].kind == "transfer"

    def test_no_memo_prefers_matching_memo_logs_over_plain_transfer_logs(self) -> None:
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = self._make_request()
        receipt = self._make_receipt(
            [
                {
                    "address": self.CURRENCY,
                    "topics": [
                        TRANSFER_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + self.RECIPIENT[2:].lower(),
                    ],
                    "data": "0x" + hex(self.AMOUNT)[2:].zfill(64),
                },
                {
                    "address": self.CURRENCY,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + self.RECIPIENT[2:].lower(),
                        self.MEMO,
                    ],
                    "data": "0x" + hex(self.AMOUNT)[2:].zfill(64),
                },
            ]
        )

        matched_logs = intent._verify_transfer_logs(receipt, request)
        assert [matched_log.kind for matched_log in matched_logs] == ["memo", "transfer"]


class TestValidateTransactionPayload0x76:
    """Tests for _validate_transaction_payload with 0x76 transactions."""

    CURRENCY = "0x20c0000000000000000000000000000000000000"
    RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"

    def _make_request(self) -> ChargeRequest:
        return ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": self.CURRENCY,
                "recipient": self.RECIPIENT,
            }
        )

    def test_non_tempo_tx_returns_silently(self) -> None:
        """Non-0x76 prefix transaction should be silently skipped."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = self._make_request()
        # 0x02 is a standard EIP-1559 tx prefix
        intent._validate_transaction_payload("0x02abcdef", request)

    def test_invalid_hex_returns_silently(self) -> None:
        """Non-hex signature should be silently skipped."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = self._make_request()
        intent._validate_transaction_payload("0xZZZZ", request)

    def test_empty_calls_raises(self) -> None:
        """Transaction with no calls should raise VerificationError."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = self._make_request()

        # Build minimal RLP: [chain_id, mpfpg, mfpg, gas, calls=[], ...]
        chain = CHAIN_ID.to_bytes(2, "big")
        decoded = [chain, b"\x01", b"\x01", b"\x01", [], b"", b"", b"\x00", b"", b"", b""]
        payload = b"\x76" + bytes(rlp.encode(decoded))
        sig = "0x" + payload.hex()

        with pytest.raises(VerificationError, match="no calls"):
            intent._validate_transaction_payload(sig, request)

    def test_valid_tx_with_matching_call_passes(self) -> None:
        """Transaction with a matching transfer call should not raise."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = self._make_request()

        selector = bytes.fromhex("a9059cbb")
        to_padded = bytes.fromhex(self.RECIPIENT[2:].lower().zfill(64))
        amount_padded = bytes.fromhex(hex(1000000)[2:].zfill(64))
        call_data = selector + to_padded + amount_padded

        currency_bytes = bytes.fromhex(self.CURRENCY[2:])
        call = [currency_bytes, b"", call_data]
        chain = CHAIN_ID.to_bytes(2, "big")
        decoded = [chain, b"\x01", b"\x01", b"\x01", [call], b"", b"", b"\x00", b"", b"", b""]
        payload = b"\x76" + rlp.encode(decoded)  # type: ignore[operator]
        sig = "0x" + payload.hex()

        intent._validate_transaction_payload(sig, request)

    def test_valid_tx_with_transfer_with_memo_passes_when_no_server_memo(self) -> None:
        """Transaction credentials should allow client attribution memos."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = self._make_request()
        memo = encode_attribution(challenge_id="challenge-123", server_id="api.example.com")

        selector = bytes.fromhex(TRANSFER_WITH_MEMO_SELECTOR)
        to_padded = bytes.fromhex(self.RECIPIENT[2:].lower().zfill(64))
        amount_padded = bytes.fromhex(hex(1000000)[2:].zfill(64))
        call_data = selector + to_padded + amount_padded + bytes.fromhex(memo[2:])

        currency_bytes = bytes.fromhex(self.CURRENCY[2:])
        call = [currency_bytes, b"", call_data]
        chain = CHAIN_ID.to_bytes(2, "big")
        decoded = [chain, b"\x01", b"\x01", b"\x01", [call], b"", b"", b"\x00", b"", b"", b""]
        payload = b"\x76" + rlp.encode(decoded)  # type: ignore[operator]
        sig = "0x" + payload.hex()

        intent._validate_transaction_payload(sig, request)

    def test_no_matching_call_raises(self) -> None:
        """Transaction with no matching call should raise VerificationError."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = self._make_request()

        # Call targeting wrong currency
        wrong_currency = bytes.fromhex("dead" + "00" * 18)
        selector = bytes.fromhex("a9059cbb")
        to_padded = bytes.fromhex(self.RECIPIENT[2:].lower().zfill(64))
        amount_padded = bytes.fromhex(hex(1000000)[2:].zfill(64))
        call_data = selector + to_padded + amount_padded

        call = [wrong_currency, b"", call_data]
        chain = CHAIN_ID.to_bytes(2, "big")
        decoded = [chain, b"\x01", b"\x01", b"\x01", [call], b"", b"", b"\x00", b"", b"", b""]
        payload = b"\x76" + rlp.encode(decoded)  # type: ignore[operator]
        sig = "0x" + payload.hex()

        with pytest.raises(VerificationError, match="no matching payment call"):
            intent._validate_transaction_payload(sig, request)


class TestRpcErrorMsg:
    """Tests for _rpc_error_msg helper."""

    def test_dict_error_with_message_and_data(self) -> None:
        result = {"error": {"message": "insufficient funds", "data": "0xdead"}}
        msg = _rpc_error_msg(result)
        assert "insufficient funds" in msg
        assert "0xdead" in msg

    def test_dict_error_message_only(self) -> None:
        result = {"error": {"message": "nonce too low"}}
        msg = _rpc_error_msg(result)
        assert msg == "nonce too low"

    def test_dict_error_name_fallback(self) -> None:
        result = {"error": {"name": "SomeError"}}
        msg = _rpc_error_msg(result)
        assert "SomeError" in msg

    def test_string_error(self) -> None:
        result = {"error": "something broke"}
        msg = _rpc_error_msg(result)
        assert msg == "something broke"


class TestDefaultsImmutability:
    """Tests for read-only defaults dicts."""

    def test_escrow_contracts_is_immutable(self) -> None:
        """ESCROW_CONTRACTS should reject mutation."""
        with pytest.raises(TypeError):
            ESCROW_CONTRACTS[9999] = "0xdead"  # type: ignore[index]

    def test_chain_rpc_urls_is_immutable(self) -> None:
        """CHAIN_RPC_URLS should reject mutation."""
        with pytest.raises(TypeError):
            CHAIN_RPC_URLS[9999] = "https://evil.rpc"  # type: ignore[index]


class TestGetTransfers:
    """Tests for get_transfers() split computation."""

    def test_no_splits_returns_single_transfer(self) -> None:
        transfers = get_transfers(1_000_000, "0x01", None, None)
        assert len(transfers) == 1
        assert transfers[0].amount == 1_000_000
        assert transfers[0].recipient == "0x01"
        assert transfers[0].memo is None

    def test_empty_splits_returns_single_transfer(self) -> None:
        transfers = get_transfers(1_000_000, "0x01", None, [])
        assert len(transfers) == 1

    def test_single_split(self) -> None:
        splits = [
            Split.model_validate(
                {
                    "amount": "300000",
                    "recipient": "0x1111111111111111111111111111111111111111",
                }
            )
        ]
        transfers = get_transfers(
            1_000_000,
            "0x2222222222222222222222222222222222222222",
            None,
            splits,
        )
        assert len(transfers) == 2
        assert transfers[0].amount == 700_000  # primary gets remainder
        assert transfers[1].amount == 300_000

    def test_primary_inherits_memo(self) -> None:
        memo = "0x" + "ab" * 32
        splits = [
            Split.model_validate(
                {
                    "amount": "100000",
                    "recipient": "0x1111111111111111111111111111111111111111",
                }
            )
        ]
        transfers = get_transfers(
            1_000_000,
            "0x2222222222222222222222222222222222222222",
            memo,
            splits,
        )
        assert transfers[0].memo is not None
        assert transfers[1].memo is None

    def test_split_with_memo(self) -> None:
        split_memo = "0x" + "cd" * 32
        splits = [
            Split.model_validate(
                {
                    "amount": "100000",
                    "recipient": "0x1111111111111111111111111111111111111111",
                    "memo": split_memo,
                }
            )
        ]
        transfers = get_transfers(
            1_000_000,
            "0x2222222222222222222222222222222222222222",
            None,
            splits,
        )
        assert transfers[1].memo is not None
        assert transfers[1].memo[0] == 0xCD

    def test_multiple_splits_preserve_order(self) -> None:
        splits = [
            Split.model_validate(
                {"amount": "100000", "recipient": "0x1111111111111111111111111111111111111111"}
            ),
            Split.model_validate(
                {"amount": "200000", "recipient": "0x2222222222222222222222222222222222222222"}
            ),
            Split.model_validate(
                {"amount": "50000", "recipient": "0x3333333333333333333333333333333333333333"}
            ),
        ]
        transfers = get_transfers(
            1_000_000,
            "0x4444444444444444444444444444444444444444",
            None,
            splits,
        )
        assert len(transfers) == 4
        assert transfers[0].amount == 650_000  # primary
        assert transfers[1].amount == 100_000
        assert transfers[2].amount == 200_000
        assert transfers[3].amount == 50_000

    def test_rejects_sum_equals_total(self) -> None:
        splits = [
            Split.model_validate(
                {"amount": "1000000", "recipient": "0x1111111111111111111111111111111111111111"}
            )
        ]
        with pytest.raises(VerificationError, match="must be less than"):
            get_transfers(1_000_000, "0x2222222222222222222222222222222222222222", None, splits)

    def test_rejects_sum_exceeds_total(self) -> None:
        splits = [
            Split.model_validate(
                {"amount": "1500000", "recipient": "0x1111111111111111111111111111111111111111"}
            )
        ]
        with pytest.raises(VerificationError):
            get_transfers(1_000_000, "0x2222222222222222222222222222222222222222", None, splits)

    def test_rejects_zero_split_amount(self) -> None:
        splits = [
            Split.model_validate(
                {"amount": "0", "recipient": "0x1111111111111111111111111111111111111111"}
            )
        ]
        with pytest.raises(VerificationError, match="greater than zero"):
            get_transfers(1_000_000, "0x2222222222222222222222222222222222222222", None, splits)

    def test_rejects_too_many_splits(self) -> None:
        splits = [
            Split.model_validate({"amount": "1000", "recipient": f"0x{hex(i + 2)[2:].zfill(40)}"})
            for i in range(11)
        ]
        with pytest.raises(VerificationError, match="Too many splits"):
            get_transfers(1_000_000, "0x0000000000000000000000000000000000000001", None, splits)

    def test_max_splits_allowed(self) -> None:
        splits = [
            Split.model_validate({"amount": "1000", "recipient": f"0x{hex(i + 2)[2:].zfill(40)}"})
            for i in range(10)
        ]
        transfers = get_transfers(
            1_000_000,
            "0x0000000000000000000000000000000000000001",
            None,
            splits,
        )
        assert len(transfers) == 11
        assert transfers[0].amount == 990_000


class TestVerifyTransferLogsWithSplits:
    """Tests for _verify_transfer_logs with split payments."""

    CURRENCY = "0x20c0000000000000000000000000000000000000"
    RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
    SPLIT_RECIPIENT = "0x1111111111111111111111111111111111111111"
    AMOUNT = 1000000
    SENDER = "0x" + "ab" * 20

    def _make_transfer_log(self, recipient: str, amount: int, memo: str | None = None) -> dict:
        to_padded = "0x" + "0" * 24 + recipient[2:].lower()
        from_padded = "0x" + "0" * 24 + self.SENDER[2:].lower()
        if memo:
            return {
                "address": self.CURRENCY,
                "topics": [TRANSFER_WITH_MEMO_TOPIC, from_padded, to_padded, memo],
                "data": "0x" + hex(amount)[2:].zfill(64),
            }
        return {
            "address": self.CURRENCY,
            "topics": [TRANSFER_TOPIC, from_padded, to_padded],
            "data": "0x" + hex(amount)[2:].zfill(64),
        }

    def test_split_logs_accepted(self) -> None:
        """Receipt with matching split logs should be accepted."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": str(self.AMOUNT),
                "currency": self.CURRENCY,
                "recipient": self.RECIPIENT,
                "methodDetails": MethodDetails(
                    splits=[
                        Split.model_validate(
                            {"amount": "300000", "recipient": self.SPLIT_RECIPIENT}
                        )
                    ]
                ),
            }
        )
        receipt = {
            "status": "0x1",
            "logs": [
                self._make_transfer_log(self.RECIPIENT, 700000),  # primary
                self._make_transfer_log(self.SPLIT_RECIPIENT, 300000),  # split
            ],
        }
        assert intent._verify_transfer_logs(receipt, request)

    def test_split_logs_wrong_amount_rejected(self) -> None:
        """Receipt with wrong split amount should be rejected."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": str(self.AMOUNT),
                "currency": self.CURRENCY,
                "recipient": self.RECIPIENT,
                "methodDetails": MethodDetails(
                    splits=[
                        Split.model_validate(
                            {"amount": "300000", "recipient": self.SPLIT_RECIPIENT}
                        )
                    ]
                ),
            }
        )
        receipt = {
            "status": "0x1",
            "logs": [
                self._make_transfer_log(self.RECIPIENT, 700000),
                self._make_transfer_log(self.SPLIT_RECIPIENT, 200000),  # wrong
            ],
        }
        assert not intent._verify_transfer_logs(receipt, request)

    def test_split_logs_missing_split_rejected(self) -> None:
        """Receipt missing a split log should be rejected."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": str(self.AMOUNT),
                "currency": self.CURRENCY,
                "recipient": self.RECIPIENT,
                "methodDetails": MethodDetails(
                    splits=[
                        Split.model_validate(
                            {"amount": "300000", "recipient": self.SPLIT_RECIPIENT}
                        )
                    ]
                ),
            }
        )
        receipt = {
            "status": "0x1",
            "logs": [self._make_transfer_log(self.RECIPIENT, 700000)],
        }
        assert not intent._verify_transfer_logs(receipt, request)

    def test_split_with_memo_accepted(self) -> None:
        """Split with memo should match TransferWithMemo log."""
        split_memo = "0x" + "dd" * 32
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": str(self.AMOUNT),
                "currency": self.CURRENCY,
                "recipient": self.RECIPIENT,
                "methodDetails": MethodDetails(
                    splits=[
                        Split.model_validate(
                            {
                                "amount": "300000",
                                "recipient": self.SPLIT_RECIPIENT,
                                "memo": split_memo,
                            }
                        )
                    ]
                ),
            }
        )
        receipt = {
            "status": "0x1",
            "logs": [
                self._make_transfer_log(self.RECIPIENT, 700000),
                self._make_transfer_log(self.SPLIT_RECIPIENT, 300000, memo=split_memo),
            ],
        }
        assert intent._verify_transfer_logs(receipt, request)

    def test_split_order_insensitive(self) -> None:
        """Logs in different order from splits should still match."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        split2 = "0x2222222222222222222222222222222222222222"
        request = ChargeRequest.model_validate(
            {
                "amount": str(self.AMOUNT),
                "currency": self.CURRENCY,
                "recipient": self.RECIPIENT,
                "methodDetails": MethodDetails(
                    splits=[
                        Split.model_validate(
                            {"amount": "200000", "recipient": self.SPLIT_RECIPIENT}
                        ),
                        Split.model_validate({"amount": "100000", "recipient": split2}),
                    ]
                ),
            }
        )
        receipt = {
            "status": "0x1",
            "logs": [
                self._make_transfer_log(split2, 100000),  # split2 first
                self._make_transfer_log(self.RECIPIENT, 700000),
                self._make_transfer_log(self.SPLIT_RECIPIENT, 200000),
            ],
        }
        assert intent._verify_transfer_logs(receipt, request)


class TestSplitSchemas:
    """Tests for Split schema."""

    def test_split_model(self) -> None:
        s = Split.model_validate(
            {"amount": "300000", "recipient": "0x1111111111111111111111111111111111111111"}
        )
        assert s.amount == Amount(300000)
        assert s.memo is None

    def test_split_with_memo(self) -> None:
        s = Split.model_validate(
            {"amount": "300000", "recipient": "0x" + "11" * 20, "memo": "0x" + "ab" * 32}
        )
        assert s.memo is not None

    def test_method_details_with_splits(self) -> None:
        md = MethodDetails(
            splits=[
                Split.model_validate(
                    {"amount": "300000", "recipient": "0x1111111111111111111111111111111111111111"}
                )
            ]
        )
        assert md.splits is not None
        assert len(md.splits) == 1

    def test_method_details_splits_serialization(self) -> None:
        md = MethodDetails(
            splits=[
                Split.model_validate(
                    {"amount": "300000", "recipient": "0x1111111111111111111111111111111111111111"}
                )
            ]
        )
        data = md.model_dump()
        assert "splits" in data
        assert data["splits"][0]["amount"] == "300000"

    def test_charge_request_with_splits(self) -> None:
        req = ChargeRequest.model_validate(
            {
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                "methodDetails": MethodDetails(
                    splits=[
                        Split.model_validate(
                            {
                                "amount": "300000",
                                "recipient": "0x1111111111111111111111111111111111111111",
                            }
                        ),
                        Split.model_validate(
                            {
                                "amount": "200000",
                                "recipient": "0x2222222222222222222222222222222222222222",
                            }
                        ),
                    ]
                ),
            }
        )
        assert req.methodDetails.splits is not None
        assert len(req.methodDetails.splits) == 2


class TestParseMemoBytes:
    """Tests for _parse_memo_bytes fail-closed behavior."""

    def test_none_returns_none(self) -> None:
        assert _parse_memo_bytes(None) is None

    def test_valid_32_byte_hex(self) -> None:
        memo = "0x" + "ab" * 32
        result = _parse_memo_bytes(memo)
        assert result is not None
        assert len(result) == 32
        assert result[0] == 0xAB

    def test_valid_without_0x_prefix(self) -> None:
        memo = "cd" * 32
        result = _parse_memo_bytes(memo)
        assert result is not None
        assert len(result) == 32

    def test_invalid_hex_raises(self) -> None:
        with pytest.raises(VerificationError, match="Invalid memo hex"):
            _parse_memo_bytes("0xnothex")

    def test_short_memo_raises(self) -> None:
        with pytest.raises(VerificationError, match="exactly 32 bytes"):
            _parse_memo_bytes("0x" + "ab" * 16)

    def test_long_memo_raises(self) -> None:
        with pytest.raises(VerificationError, match="exactly 32 bytes"):
            _parse_memo_bytes("0x" + "ab" * 33)

    def test_empty_hex_raises(self) -> None:
        with pytest.raises(VerificationError, match="exactly 32 bytes"):
            _parse_memo_bytes("0x")


class TestEncodeTransferWithMemo:
    """transferWithMemo calldata only accepts a 32-byte hex memo."""

    RECIPIENT = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"

    def test_encodes_hex_memo(self) -> None:
        data = TempoMethod()._encode_transfer_with_memo(self.RECIPIENT, 500000, "0x" + "AB" * 32)
        assert data.startswith("0x95777d59")
        assert data.endswith("ab" * 32)
        assert len(data) == 2 + 8 + 64 * 3

    @pytest.mark.parametrize(
        "memo",
        ["0x" + "zz" * 32, "0x" + " a" * 32, "0x" + "é" * 64, "0x" + "+1" * 32],
    )
    def test_rejects_non_hex_memo(self, memo: str) -> None:
        with pytest.raises(ValueError, match="hex"):
            TempoMethod()._encode_transfer_with_memo(self.RECIPIENT, 500000, memo)


class TestMatchSingleTransferCalldata:
    """Tests for _match_single_transfer_calldata memo strictness."""

    RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
    AMOUNT = 1000000
    MEMO = bytes.fromhex("ab" * 32)

    def _build_calldata(
        self,
        selector: str,
        recipient: str,
        amount: int,
        memo_hex: str = "",
    ) -> str:
        to_padded = recipient[2:].lower().zfill(64)
        amount_padded = hex(amount)[2:].zfill(64)
        return f"{selector}{to_padded}{amount_padded}{memo_hex}"

    def test_memo_requires_transfer_with_memo_selector(self) -> None:
        calldata = self._build_calldata(
            TRANSFER_SELECTOR,
            self.RECIPIENT,
            self.AMOUNT,
            "ab" * 32,
        )
        assert (
            _match_single_transfer_calldata(
                calldata,
                self.RECIPIENT,
                self.AMOUNT,
                self.MEMO,
            )
            is False
        )

    def test_memo_accepts_correct_selector(self) -> None:
        calldata = self._build_calldata(
            TRANSFER_WITH_MEMO_SELECTOR,
            self.RECIPIENT,
            self.AMOUNT,
            "ab" * 32,
        )
        assert (
            _match_single_transfer_calldata(
                calldata,
                self.RECIPIENT,
                self.AMOUNT,
                self.MEMO,
            )
            is True
        )

    def test_memo_rejects_trailing_padding(self) -> None:
        calldata = (
            self._build_calldata(
                TRANSFER_WITH_MEMO_SELECTOR,
                self.RECIPIENT,
                self.AMOUNT,
                "ab" * 32,
            )
            + "01"
        )
        assert (
            _match_single_transfer_calldata(
                calldata,
                self.RECIPIENT,
                self.AMOUNT,
                self.MEMO,
            )
            is False
        )

    def test_no_memo_accepts_transfer_with_memo_selector(self) -> None:
        """When no memo expected, transferWithMemo calldata should be accepted."""
        calldata = self._build_calldata(
            TRANSFER_WITH_MEMO_SELECTOR,
            self.RECIPIENT,
            self.AMOUNT,
            "ab" * 32,
        )
        assert _match_single_transfer_calldata(calldata, self.RECIPIENT, self.AMOUNT, None) is True

    def test_no_memo_rejects_short_transfer_with_memo_calldata(self) -> None:
        """When no memo expected, truncated transferWithMemo calldata should be rejected."""
        calldata = self._build_calldata(TRANSFER_WITH_MEMO_SELECTOR, self.RECIPIENT, self.AMOUNT)
        assert _match_single_transfer_calldata(calldata, self.RECIPIENT, self.AMOUNT, None) is False

    def test_rejects_padded_transfer_calldata(self) -> None:
        calldata = self._build_calldata(TRANSFER_SELECTOR, self.RECIPIENT, self.AMOUNT) + "00"
        assert _match_single_transfer_calldata(calldata, self.RECIPIENT, self.AMOUNT, None) is False

    def test_rejects_padded_transfer_with_memo_calldata(self) -> None:
        calldata = (
            self._build_calldata(
                TRANSFER_WITH_MEMO_SELECTOR,
                self.RECIPIENT,
                self.AMOUNT,
                "ab" * 32,
            )
            + "00"
        )
        assert (
            _match_single_transfer_calldata(
                calldata,
                self.RECIPIENT,
                self.AMOUNT,
                self.MEMO,
            )
            is False
        )

    def test_no_memo_accepts_plain_transfer(self) -> None:
        calldata = self._build_calldata(TRANSFER_SELECTOR, self.RECIPIENT, self.AMOUNT)
        assert _match_single_transfer_calldata(calldata, self.RECIPIENT, self.AMOUNT, None) is True

    def test_no_memo_rejects_plain_transfer_trailing_padding(self) -> None:
        calldata = self._build_calldata(TRANSFER_SELECTOR, self.RECIPIENT, self.AMOUNT) + "01"
        assert _match_single_transfer_calldata(calldata, self.RECIPIENT, self.AMOUNT, None) is False


class TestSplitLogMemoStrictness:
    """Tests that memo-less split logs can still preserve attribution memos."""

    CURRENCY = "0x20c0000000000000000000000000000000000000"
    RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
    SPLIT_RECIPIENT = "0x1111111111111111111111111111111111111111"
    AMOUNT = 1000000
    SENDER = "0x" + "ab" * 20

    def _make_log(self, topic: str, recipient: str, amount: int, memo: str | None = None) -> dict:
        to_padded = "0x" + "0" * 24 + recipient[2:].lower()
        from_padded = "0x" + "0" * 24 + self.SENDER[2:].lower()
        topics = [topic, from_padded, to_padded]
        if memo:
            topics.append(memo)
        return {
            "address": self.CURRENCY,
            "topics": topics,
            "data": "0x" + hex(amount)[2:].zfill(64),
        }

    @pytest.mark.parametrize("movements", [1, 2, 3])
    @pytest.mark.parametrize("plain_first", [False, True])
    @pytest.mark.parametrize("explicit_memo", [False, True])
    def test_companion_events_count_as_one_split_payment(
        self, movements: int, plain_first: bool, explicit_memo: bool
    ) -> None:
        memo = "0x" + "ff" * 32
        request = ChargeRequest.model_validate(
            {
                "amount": "2000000",
                "currency": self.CURRENCY,
                "recipient": self.RECIPIENT,
                "methodDetails": MethodDetails(
                    splits=[
                        Split.model_validate(
                            {
                                "amount": "1000000",
                                "recipient": self.RECIPIENT,
                                "memo": memo if explicit_memo else None,
                            }
                        )
                    ]
                ),
            }
        )
        logs = []
        for _ in range(movements):
            pair = [
                self._make_log(TRANSFER_TOPIC, self.RECIPIENT, 1000000),
                self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 1000000, memo),
            ]
            logs.extend(pair if plain_first else pair[::-1])
        matches = ChargeIntent(rpc_url="https://rpc.test")._verify_transfer_logs(
            {"logs": logs}, request
        )
        assert bool(matches) == (movements >= 2)

    def test_plain_transfer_and_memo_movement_can_pay_equal_splits(self) -> None:
        request = ChargeRequest.model_validate(
            {
                "amount": "2000000",
                "currency": self.CURRENCY,
                "recipient": self.RECIPIENT,
                "methodDetails": MethodDetails(
                    splits=[
                        Split.model_validate(
                            {
                                "amount": "1000000",
                                "recipient": self.RECIPIENT,
                            }
                        )
                    ]
                ),
            }
        )
        logs = [
            self._make_log(TRANSFER_TOPIC, self.RECIPIENT, 1000000),
            self._make_log(TRANSFER_TOPIC, self.RECIPIENT, 1000000),
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 1000000, "0x" + "ff" * 32),
        ]
        assert ChargeIntent(rpc_url="https://rpc.test")._verify_transfer_logs(
            {"logs": logs}, request
        )

    def _split_request(self) -> ChargeRequest:
        return ChargeRequest.model_validate(
            {
                "amount": str(self.AMOUNT),
                "currency": self.CURRENCY,
                "recipient": self.RECIPIENT,
                "methodDetails": MethodDetails(
                    splits=[
                        Split.model_validate(
                            {"amount": "300000", "recipient": self.SPLIT_RECIPIENT}
                        )
                    ]
                ),
            }
        )

    @pytest.mark.parametrize("kind", ["plain", "neutral", "fixed"])
    @pytest.mark.parametrize("challenge_id", ["challenge-a", "challenge-b"])
    def test_split_cannot_share_neutral_leg_between_challenges(
        self, kind: str, challenge_id: str
    ) -> None:
        request = self._split_request()
        memo = "0x" + "dd" * 32
        if kind == "fixed":
            assert request.methodDetails.splits is not None
            request.methodDetails.splits[0].memo = memo
        shared = self._make_log(
            TRANSFER_TOPIC if kind == "plain" else TRANSFER_WITH_MEMO_TOPIC,
            self.SPLIT_RECIPIENT,
            300000,
            None if kind == "plain" else memo,
        )
        logs = [shared] + [
            self._make_log(
                TRANSFER_WITH_MEMO_TOPIC,
                self.RECIPIENT,
                700000,
                encode_attribution(challenge_id=cid, server_id="api.example.com"),
            )
            for cid in ("challenge-a", "challenge-b")
        ]
        with pytest.raises(CredentialReplayedError, match="Unbound split leg"):
            ChargeIntent(rpc_url="https://rpc.test")._verify_receipt_transfers(
                {"status": "0x1", "logs": logs},
                request,
                challenge_id=challenge_id,
                realm="api.example.com",
            )

    @pytest.mark.parametrize(
        "order", [(0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0)]
    )
    def test_fixed_memo_cannot_share_split_between_challenges(self, order):
        memo_a = encode_attribution(challenge_id="challenge-a", server_id="api.example.com")
        memo_b = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        request_a = self._split_request()
        assert request_a.methodDetails.splits is not None
        request_a.methodDetails.splits[0].memo = memo_b
        logs = [
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.SPLIT_RECIPIENT, 300000, memo_b),
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, memo_a),
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, memo_b),
        ]
        receipt = {"status": "0x1", "logs": [logs[i] for i in order]}
        intent = ChargeIntent(rpc_url="https://rpc.test")
        with pytest.raises(CredentialReplayedError, match="memo is not bound"):
            intent._verify_receipt_transfers(
                receipt, request_a, challenge_id="challenge-a", realm="api.example.com"
            )
        matches = intent._verify_receipt_transfers(
            receipt, self._split_request(), challenge_id="challenge-b", realm="api.example.com"
        )
        assert len(matches) == 2
        assert all(match.memo == memo_b for match in matches)

    def test_split_rejects_conflicting_challenge_memo(self) -> None:
        """A split leg bound to another challenge cannot ride on this payment."""
        bound = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        other = encode_attribution(challenge_id="challenge-a", server_id="api.example.com")
        receipt = {
            "status": "0x1",
            "logs": [
                self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, bound),
                self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.SPLIT_RECIPIENT, 300000, other),
            ],
        }
        with pytest.raises(CredentialReplayedError, match="memo is not bound to this challenge"):
            ChargeIntent(rpc_url="https://rpc.test")._verify_receipt_transfers(
                receipt, self._split_request(), challenge_id="challenge-b", realm="api.example.com"
            )

    def test_split_rejects_conflicting_realm_memo(self) -> None:
        bound = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        other = encode_attribution(challenge_id="challenge-b", server_id="other.example.com")
        receipt = {
            "status": "0x1",
            "logs": [
                self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, bound),
                self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.SPLIT_RECIPIENT, 300000, other),
            ],
        }
        with pytest.raises(CredentialReplayedError, match="memo is not bound to this challenge"):
            ChargeIntent(rpc_url="https://rpc.test")._verify_receipt_transfers(
                receipt, self._split_request(), challenge_id="challenge-b", realm="api.example.com"
            )

    def test_single_transfer_prefers_leg_bound_to_this_challenge(self) -> None:
        """An equal transfer for another challenge in the same receipt is not this payment."""
        bound = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        other = encode_attribution(challenge_id="challenge-a", server_id="api.example.com")
        request = ChargeRequest.model_validate(
            {"amount": str(self.AMOUNT), "currency": self.CURRENCY, "recipient": self.RECIPIENT}
        )
        for logs in (
            [
                self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, self.AMOUNT, other),
                self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, self.AMOUNT, bound),
            ],
            [
                self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, self.AMOUNT, bound),
                self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, self.AMOUNT, other),
            ],
        ):
            matches = ChargeIntent(rpc_url="https://rpc.test")._verify_receipt_transfers(
                {"status": "0x1", "logs": logs},
                request,
                challenge_id="challenge-b",
                realm="api.example.com",
            )
            assert [m.memo for m in matches] == [bound]

    def test_split_prefers_legs_bound_to_this_challenge(self) -> None:
        """Unrelated equal transfers for another challenge don't fill this charge's legs."""
        bound = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        other = encode_attribution(challenge_id="challenge-a", server_id="api.example.com")
        receipt = {
            "status": "0x1",
            "logs": [
                self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.SPLIT_RECIPIENT, 300000, other),
                self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, other),
                self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, bound),
                self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.SPLIT_RECIPIENT, 300000, bound),
            ],
        }
        matches = ChargeIntent(rpc_url="https://rpc.test")._verify_receipt_transfers(
            receipt, self._split_request(), challenge_id="challenge-b", realm="api.example.com"
        )
        assert [m.memo for m in matches] == [bound, bound]

    @pytest.mark.parametrize("reverse", [False, True])
    def test_fixed_memo_split_cannot_also_pay_single_transfer_challenge(self, reverse):
        memo_a = encode_attribution(challenge_id="challenge-a", server_id="api.example.com")
        memo_b = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        # An outstanding request issued before fixed attribution was rejected
        # still parses, so verification reaches the memo binding check.
        request_a = ChargeRequest.model_validate(
            {
                **self._split_request().model_dump(exclude_none=True),
                "methodDetails": {
                    "splits": [
                        {"amount": "300000", "recipient": self.SPLIT_RECIPIENT, "memo": memo_b}
                    ]
                },
            }
        )
        logs = [
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, memo_a),
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.SPLIT_RECIPIENT, 300000, memo_b),
        ]
        receipt = {"status": "0x1", "logs": logs[::-1] if reverse else logs}
        intent = ChargeIntent(rpc_url="https://rpc.test")
        with pytest.raises(CredentialReplayedError, match="memo is not bound"):
            intent._verify_receipt_transfers(
                receipt, request_a, challenge_id="challenge-a", realm="api.example.com"
            )
        request_b = ChargeRequest.model_validate(
            {"amount": "300000", "currency": self.CURRENCY, "recipient": self.SPLIT_RECIPIENT}
        )
        matches = intent._verify_receipt_transfers(
            receipt, request_b, challenge_id="challenge-b", realm="api.example.com"
        )
        assert len(matches) == 1 and matches[0].memo == memo_b

    def test_split_allows_plain_and_non_mpp_memo_legs(self) -> None:
        bound = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        for split_log in (
            self._make_log(TRANSFER_TOPIC, self.SPLIT_RECIPIENT, 300000),
            self._make_log(
                TRANSFER_WITH_MEMO_TOPIC, self.SPLIT_RECIPIENT, 300000, "0x" + "ff" * 32
            ),
        ):
            receipt = {
                "status": "0x1",
                "logs": [
                    self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, bound),
                    split_log,
                ],
            }
            assert ChargeIntent(rpc_url="https://rpc.test")._verify_receipt_transfers(
                receipt, self._split_request(), challenge_id="challenge-b", realm="api.example.com"
            )

    def _push(self, logs: list[dict], request: ChargeRequest | None = None, **kwargs: Any):
        """Match logs as a push payment (hash credential) for challenge-b."""
        return ChargeIntent(rpc_url="https://rpc.test")._verify_receipt_transfers(
            {"status": "0x1", "logs": logs},
            request or self._split_request(),
            challenge_id="challenge-b",
            realm="api.example.com",
            push=True,
            **kwargs,
        )

    @pytest.mark.parametrize("primary_memo", [None, "0x" + "ff" * 32])
    def test_push_requires_attribution_memo_on_primary(self, primary_memo) -> None:
        """A push payment's attribution memo only on a split doesn't bind it."""
        bound = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        logs = [
            self._make_log(
                TRANSFER_WITH_MEMO_TOPIC if primary_memo else TRANSFER_TOPIC,
                self.RECIPIENT,
                700000,
                primary_memo,
            ),
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.SPLIT_RECIPIENT, 300000, bound),
        ]
        with pytest.raises(VerificationError, match="memo is not bound to this challenge"):
            self._push(logs)

    @pytest.mark.parametrize("order", list(itertools.permutations(range(4))))
    def test_push_ignores_split_transfers_for_other_challenge(self, order) -> None:
        """Transfers paying another challenge in the same batch are skipped, in any order."""
        bound = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        other = encode_attribution(challenge_id="challenge-a", server_id="api.example.com")
        logs = [
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, other),
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.SPLIT_RECIPIENT, 300000, other),
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, bound),
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.SPLIT_RECIPIENT, 300000, bound),
        ]
        matches = self._push([logs[i] for i in order])
        assert [m.memo for m in matches] == [bound, bound]

    @pytest.mark.parametrize("other_first", [True, False])
    def test_push_ignores_single_transfer_for_other_challenge(self, other_first) -> None:
        bound = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        other = encode_attribution(challenge_id="challenge-a", server_id="api.example.com")
        request = ChargeRequest.model_validate(
            {"amount": str(self.AMOUNT), "currency": self.CURRENCY, "recipient": self.RECIPIENT}
        )
        logs = [
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, self.AMOUNT, other),
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, self.AMOUNT, bound),
        ]
        matches = self._push(logs[::-1] if not other_first else logs, request)
        assert [m.memo for m in matches] == [bound]

    def test_push_split_never_counts_other_challenge_memo(self) -> None:
        bound = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        other = encode_attribution(challenge_id="challenge-a", server_id="api.example.com")
        logs = [
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, bound),
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.SPLIT_RECIPIENT, 300000, other),
        ]
        with pytest.raises(VerificationError, match="memo is not bound to this challenge"):
            self._push(logs)

    def test_push_rejects_plain_split_when_batch_pays_another_realm(self) -> None:
        """A plain split counts only when the transaction pays no other challenge."""
        bound = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        other = encode_attribution(challenge_id="challenge-x", server_id="other.example.com")
        logs = [
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, bound),
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, other),
            self._make_log(TRANSFER_TOPIC, self.SPLIT_RECIPIENT, 300000),
        ]
        with pytest.raises(CredentialReplayedError, match="Unbound split leg"):
            self._push(logs)

    def test_push_counts_split_matched_by_its_fixed_memo(self) -> None:
        """A split's configured memo still pays it in a push payment."""
        bound = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        fixed = "0x" + "dd" * 32
        request = self._split_request()
        assert request.methodDetails.splits is not None
        request.methodDetails.splits[0].memo = fixed
        logs = [
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.SPLIT_RECIPIENT, 300000, fixed),
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, bound),
        ]
        matches = self._push(logs, request)
        assert sorted(m.memo or "" for m in matches) == sorted([bound, fixed])

    def test_push_checks_sender_of_one_plain_split_only(self) -> None:
        bound = encode_attribution(challenge_id="challenge-b", server_id="api.example.com")
        checked: list[str] = []

        def validate_sender(validation: SenderValidation) -> bool:
            checked.append(validation.sender)
            return True

        logs = [
            self._make_log(TRANSFER_WITH_MEMO_TOPIC, self.RECIPIENT, 700000, bound),
            *(self._make_log(TRANSFER_TOPIC, self.SPLIT_RECIPIENT, 300000) for _ in range(3)),
        ]
        matches = self._push(logs, source_address="0x" + "cd" * 20, validate_sender=validate_sender)
        assert [m.kind for m in matches] == ["memo", "transfer"]
        # The primary and the one split used, never the two unused splits.
        assert len(checked) == 2

    def test_single_transfer_accepts_transfer_with_memo_log(self) -> None:
        """A memo-less single transfer accepts TransferWithMemo logs.

        When memo=None the single-transfer path matches TransferWithMemo
        events (memo binding is checked later by _assert_challenge_bound_memo).
        """
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": str(self.AMOUNT),
                "currency": self.CURRENCY,
                "recipient": self.RECIPIENT,
                "methodDetails": MethodDetails(),
            }
        )
        receipt = {
            "logs": [
                self._make_log(
                    TRANSFER_WITH_MEMO_TOPIC,
                    self.RECIPIENT,
                    self.AMOUNT,
                    memo="0x" + "ff" * 32,
                )
            ],
        }
        assert intent._verify_transfer_logs(receipt, request)

    def test_multi_split_accepts_transfer_with_memo_log_for_memoless(self) -> None:
        """Memo-less split legs should accept TransferWithMemo logs."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": str(self.AMOUNT),
                "currency": self.CURRENCY,
                "recipient": self.RECIPIENT,
                "methodDetails": MethodDetails(
                    splits=[
                        Split.model_validate(
                            {"amount": "300000", "recipient": self.SPLIT_RECIPIENT}
                        )
                    ]
                ),
            }
        )
        receipt = {
            "logs": [
                # primary as Transfer (correct)
                self._make_log(TRANSFER_TOPIC, self.RECIPIENT, 700000),
                # split as TransferWithMemo (accepted; challenge binding is checked later)
                self._make_log(
                    TRANSFER_WITH_MEMO_TOPIC,
                    self.SPLIT_RECIPIENT,
                    300000,
                    memo="0x" + "ff" * 32,
                ),
            ],
        }
        matched_logs = intent._verify_transfer_logs(receipt, request)
        assert [matched_log.kind for matched_log in matched_logs] == ["transfer", "memo"]

    def test_multi_split_prefers_transfer_with_memo_log_for_memoless(self) -> None:
        """Memo-less split legs should prefer memo logs over plain transfers when both exist."""
        intent = ChargeIntent(rpc_url="https://rpc.test")
        request = ChargeRequest.model_validate(
            {
                "amount": str(self.AMOUNT),
                "currency": self.CURRENCY,
                "recipient": self.RECIPIENT,
                "methodDetails": MethodDetails(
                    splits=[
                        Split.model_validate(
                            {"amount": "300000", "recipient": self.SPLIT_RECIPIENT}
                        )
                    ]
                ),
            }
        )
        receipt = {
            "logs": [
                self._make_log(TRANSFER_TOPIC, self.RECIPIENT, 700000),
                self._make_log(TRANSFER_TOPIC, self.SPLIT_RECIPIENT, 300000),
                self._make_log(
                    TRANSFER_WITH_MEMO_TOPIC,
                    self.SPLIT_RECIPIENT,
                    300000,
                    memo="0x" + "ee" * 32,
                ),
            ],
        }
        matched_logs = intent._verify_transfer_logs(receipt, request)
        assert [matched_log.kind for matched_log in matched_logs] == ["transfer", "memo"]


class TestSplitsWithFeePayer:
    """Splits and fee sponsorship bind independently, as in mppx."""

    @pytest.mark.anyio
    async def test_splits_with_fee_payer_issue_one_challenge(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from mpp.server import Mpp

        monkeypatch.setenv("MPP_SECRET_KEY", "test-secret-key")
        server = Mpp(
            methods=tempo_server.charge(
                rpc_url="https://rpc.test",
                recipient="0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                fee_payer=TempoAccount.from_key(TEST_PRIVATE_KEY),
            ),
        )
        splits = [{"amount": "300000", "recipient": "0x1111111111111111111111111111111111111111"}]
        result = await server.charge(amount="1.00", splits=splits, fee_payer=True)(http_request())

        issued = challenges(result)
        assert issued
        for challenge in issued:
            details = challenge.request["methodDetails"]
            assert details["feePayer"] is True
            assert details["splits"] == splits


class TestSponsoredChallengeLifetime:
    """Servers refuse to issue sponsored charges that expire before the 15s floor."""

    @staticmethod
    def _server(monkeypatch: pytest.MonkeyPatch):
        from mpp.server import Mpp

        monkeypatch.setenv("MPP_SECRET_KEY", "test-secret-key")
        return Mpp(
            methods=tempo_server.charge(
                rpc_url="https://rpc.test",
                recipient="0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                fee_payer=TempoAccount.from_key(TEST_PRIVATE_KEY),
            ),
        )

    @pytest.mark.anyio
    @pytest.mark.parametrize("seconds", [0, 10, 14])
    async def test_sponsored_challenge_under_floor_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, seconds: int
    ) -> None:
        server = self._server(monkeypatch)
        expires = (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat()
        with pytest.raises(ValueError, match="at least 15 seconds after issuance"):
            await server.charge(amount="1.00", fee_payer=True, expires=expires)(http_request())

    @pytest.mark.anyio
    async def test_local_routes_sponsor_only_when_opted_in(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unsponsored default route does not inherit the sponsorship validity floor."""
        server = self._server(monkeypatch)
        expires = (datetime.now(UTC) + timedelta(seconds=10)).isoformat()
        result = await server.charge(amount="1.00", expires=expires)(http_request())
        assert challenges(result)
        for challenge in challenges(result):
            assert not challenge.request.get("methodDetails", {}).get("feePayer")

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        ("fee_payer", "seconds"),
        [(True, 20), (True, None), (False, 10)],
        ids=["sponsored-20s", "sponsored-default", "unsponsored-10s"],
    )
    async def test_challenge_issued(
        self, monkeypatch: pytest.MonkeyPatch, fee_payer: bool, seconds: int | None
    ) -> None:
        server = self._server(monkeypatch)
        expires = (
            None
            if seconds is None
            else (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat()
        )
        result = await server.charge(amount="1.00", fee_payer=fee_payer, expires=expires)(
            http_request()
        )
        issued = challenges(result)
        assert issued
        for challenge in issued:
            assert isinstance(challenge, Challenge)
            assert bool(challenge.request.get("methodDetails", {}).get("feePayer")) is fee_payer


class TestSponsorshipDefault:
    """Local sponsorship is opt-in; hosted sponsorship defaults on."""

    @staticmethod
    def _issued(server_methods, **options):
        from mpp.server import Mpp

        async def run():
            server = Mpp(methods=server_methods, realm="test.com", secret_key="k" * 32)
            return challenges(await server.charge(amount="1.00", **options)(http_request()))

        return run()

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        ("sponsor", "options", "sponsored"),
        [
            ("local", {}, False),
            ("local", {"fee_payer": True}, True),
            ("local", {"fee_payer": False}, False),
            (None, {}, False),
            (None, {"fee_payer": True}, False),
            ("remote", {}, True),
            ("remote", {"fee_payer": False}, False),
        ],
    )
    async def test_fee_payer_follows_the_configured_sponsor(
        self, sponsor: str | None, options: dict, sponsored: bool
    ) -> None:
        methods = tempo_server.charge(
            rpc_url="https://rpc.test",
            recipient="0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
            fee_payer=(
                TempoAccount.from_key(TEST_PRIVATE_KEY)
                if sponsor == "local"
                else "https://sponsor.test"
                if sponsor == "remote"
                else None
            ),
        )
        for challenge in await self._issued(methods, **options):
            assert bool(challenge.request.get("methodDetails", {}).get("feePayer")) is sponsored


class TestGetTransfersInvalidMemo:
    """Tests that get_transfers rejects invalid memos (fail-closed)."""

    def test_invalid_primary_memo_raises(self) -> None:
        with pytest.raises(VerificationError, match="Invalid memo hex"):
            get_transfers(1_000_000, "0x01", "not-hex", None)

    def test_short_primary_memo_raises(self) -> None:
        with pytest.raises(VerificationError, match="exactly 32 bytes"):
            get_transfers(1_000_000, "0x01", "0x" + "ab" * 10, None)

    def test_invalid_split_memo_raises(self) -> None:
        splits = [
            Split.model_validate(
                {
                    "amount": "100000",
                    "recipient": "0x1111111111111111111111111111111111111111",
                    "memo": "badhex",
                }
            )
        ]
        with pytest.raises(VerificationError, match="Invalid memo hex"):
            get_transfers(1_000_000, "0x01", None, splits)

    def test_short_split_memo_raises(self) -> None:
        splits = [
            Split.model_validate(
                {
                    "amount": "100000",
                    "recipient": "0x1111111111111111111111111111111111111111",
                    "memo": "0x" + "ab" * 5,
                }
            )
        ]
        with pytest.raises(VerificationError, match="exactly 32 bytes"):
            get_transfers(1_000_000, "0x01", None, splits)


class TestHashCredentialSourceValidation:
    """Hash credential source validation (did:pkh) and validate_sender hook."""

    CURRENCY = "0x20c0000000000000000000000000000000000000"
    RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
    CHAIN_ID = 4217
    SOURCE_ADDR = "0x00000000000000000000000000000000000000aa"
    RELAYER = "0x00000000000000000000000000000000000000bb"

    def _topic(self, address: str) -> str:
        return "0x" + address.lower().removeprefix("0x").zfill(64)

    def _memo_log(self, frm: str, memo: str, amount: int = 1000) -> dict:
        return {
            "address": self.CURRENCY,
            "topics": [
                TRANSFER_WITH_MEMO_TOPIC,
                self._topic(frm),
                self._topic(self.RECIPIENT),
                memo,
            ],
            "data": amount_data(amount),
        }

    def _did(self, chain_id: int, address: str) -> str:
        return f"did:pkh:eip155:{chain_id}:{address}"

    def _intent(self, receipt: dict, *, validate_sender=None, store=None) -> ChargeIntent:
        intent = ChargeIntent(
            rpc_url="https://rpc.test", validate_sender=validate_sender, store=store
        )
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(
            return_value=mock_response(200, {"jsonrpc": "2.0", "result": receipt, "id": 1})
        )
        intent._http_client = mock_client
        with_chain_id(mock_client)
        return intent

    async def _verify(self, intent: ChargeIntent, source: str | None, memo_value=None):
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        request: dict = {
            "amount": "1000",
            "currency": self.CURRENCY,
            "recipient": self.RECIPIENT,
        }
        if memo_value is not None:
            request["methodDetails"] = {"memo": memo_value}
        credential = make_credential(
            payload={"type": "hash", "hash": "0xabc123"},
            challenge_id="challenge-123",
            realm="api.example.com",
            expires=future,
            source=source,
        )
        return await intent.verify(credential, request)

    @property
    def _bound_memo(self) -> str:
        return encode_attribution(challenge_id="challenge-123", server_id="api.example.com")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("modes", [None, ["pull", "push"], ["push"]])
    @pytest.mark.parametrize("signed_only", [False, True])
    async def test_hash_rejected_when_challenge_sets_memo(self, modes, signed_only) -> None:
        """A server memo can't bind a pushed transfer, whatever supportedModes says."""
        receipt = {
            "status": "0x1",
            "from": self.SOURCE_ADDR,
            "logs": [self._memo_log(self.SOURCE_ADDR, self._bound_memo)],
        }
        intent = self._intent(receipt)
        request: dict = {
            "amount": "1000",
            "currency": self.CURRENCY,
            "recipient": self.RECIPIENT,
        }
        details: dict = {"memo": "0x" + "de" * 32}
        if modes is not None:
            details["supportedModes"] = modes
        signed = {**request, "methodDetails": details}
        credential = make_credential(
            payload={"type": "hash", "hash": "0xabc123"},
            challenge_id="challenge-123",
            realm="api.example.com",
            request=_b64url_encode(json.dumps(signed)),
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            source=self._did(self.CHAIN_ID, self.SOURCE_ADDR),
        )
        with pytest.raises(
            VerificationError,
            match="Hash credentials are not supported for a challenge with a memo",
        ):
            await intent.verify(credential, request if signed_only else signed)

    # ---- parse unit tests ----

    def test_parse_absent_is_none(self) -> None:
        intent = ChargeIntent(rpc_url="https://rpc.test")
        assert intent._parse_hash_credential_source(None, self.CHAIN_ID) is None

    def test_parse_valid_returns_address(self) -> None:
        intent = ChargeIntent(rpc_url="https://rpc.test")
        source = self._did(self.CHAIN_ID, self.SOURCE_ADDR)
        assert intent._parse_hash_credential_source(source, self.CHAIN_ID) == self.SOURCE_ADDR

    def test_parse_chain_mismatch_raises(self) -> None:
        intent = ChargeIntent(rpc_url="https://rpc.test")
        with pytest.raises(VerificationError, match="Hash credential source is invalid"):
            intent._parse_hash_credential_source(self._did(1, self.SOURCE_ADDR), self.CHAIN_ID)

    def test_parse_malformed_variants_raise(self) -> None:
        intent = ChargeIntent(rpc_url="https://rpc.test")
        cases = [
            "not-a-valid-did",
            f"did:pkh:solana:{self.CHAIN_ID}:{self.SOURCE_ADDR}",
            f"did:pkh:eip155:04217:{self.SOURCE_ADDR}",
            f"did:pkh:eip155:not-a-number:{self.SOURCE_ADDR}",
            f"did:pkh:eip155:{self.CHAIN_ID}:extra:{self.SOURCE_ADDR}",
            f"did:pkh:eip155:{self.CHAIN_ID}:not-an-address",
        ]
        for source in cases:
            with pytest.raises(VerificationError, match="Hash credential source is invalid"):
                intent._parse_hash_credential_source(source, self.CHAIN_ID)

    def test_parse_rejects_non_ascii_chain_digits(self) -> None:
        intent = ChargeIntent(rpc_url="https://rpc.test")
        source = f"did:pkh:eip155:4\uff1217:{self.SOURCE_ADDR}"  # full-width digits
        with pytest.raises(VerificationError, match="Hash credential source is invalid"):
            intent._parse_hash_credential_source(source, self.CHAIN_ID)

    # ---- end-to-end verify tests ----

    @pytest.mark.asyncio
    async def test_hash_accepts_source_matching_transfer_sender(self) -> None:
        receipt = {
            "status": "0x1",
            "from": self.SOURCE_ADDR,
            "logs": [self._memo_log(self.SOURCE_ADDR, self._bound_memo)],
        }
        intent = self._intent(receipt)
        result = await self._verify(intent, source=self._did(self.CHAIN_ID, self.SOURCE_ADDR))
        assert result.reference == "0xabc123"

    @pytest.mark.asyncio
    async def test_hash_accepts_source_when_receipt_sender_differs(self) -> None:
        # Relayer submitted the tx (receipt.from = RELAYER) but the transfer is
        # from the declared source.
        receipt = {
            "status": "0x1",
            "from": self.RELAYER,
            "logs": [self._memo_log(self.SOURCE_ADDR, self._bound_memo)],
        }
        intent = self._intent(receipt)
        result = await self._verify(intent, source=self._did(self.CHAIN_ID, self.SOURCE_ADDR))
        assert result.reference == "0xabc123"

    @pytest.mark.asyncio
    async def test_hash_rejects_source_differing_from_transfer_sender(self) -> None:
        receipt = {
            "status": "0x1",
            "from": self.RELAYER,
            "logs": [self._memo_log(self.RELAYER, self._bound_memo)],
        }
        intent = self._intent(receipt)
        with pytest.raises(VerificationError, match="must contain a Transfer log"):
            await self._verify(intent, source=self._did(self.CHAIN_ID, self.SOURCE_ADDR))

    @pytest.mark.asyncio
    async def test_hash_validate_sender_override_allows_mismatch(self) -> None:
        seen: dict = {}

        def validate_sender(v) -> bool:
            seen["v"] = v
            return True

        receipt = {
            "status": "0x1",
            "from": self.RELAYER,
            "logs": [self._memo_log(self.RELAYER, self._bound_memo)],
        }
        intent = self._intent(receipt, validate_sender=validate_sender)
        source = self._did(self.CHAIN_ID, self.SOURCE_ADDR)
        result = await self._verify(intent, source=source)

        assert result.reference == "0xabc123"
        assert seen["v"].expected_sender.lower() == self.SOURCE_ADDR.lower()
        assert seen["v"].sender.lower() == self.RELAYER.lower()
        assert seen["v"].source == source

    @pytest.mark.asyncio
    async def test_hash_validate_sender_returning_false_rejects(self) -> None:
        receipt = {
            "status": "0x1",
            "from": self.RELAYER,
            "logs": [self._memo_log(self.RELAYER, self._bound_memo)],
        }
        intent = self._intent(receipt, validate_sender=lambda v: False)
        with pytest.raises(VerificationError, match="must contain a Transfer log"):
            await self._verify(intent, source=self._did(self.CHAIN_ID, self.SOURCE_ADDR))

    @pytest.mark.asyncio
    async def test_hash_validate_sender_not_called_when_sender_matches(self) -> None:
        def boom(v) -> bool:
            raise AssertionError("validate_sender must not be called")

        receipt = {
            "status": "0x1",
            "from": self.SOURCE_ADDR,
            "logs": [self._memo_log(self.SOURCE_ADDR, self._bound_memo)],
        }
        intent = self._intent(receipt, validate_sender=boom)
        result = await self._verify(intent, source=self._did(self.CHAIN_ID, self.SOURCE_ADDR))
        assert result.reference == "0xabc123"

    @pytest.mark.asyncio
    async def test_hash_validate_sender_not_called_for_non_candidate_logs(self) -> None:
        def boom(v) -> bool:
            raise AssertionError("validate_sender must not be called")

        # First log has a wrong sender and a non-matching amount (non-candidate);
        # second log matches fully, so the callback is never reached.
        receipt = {
            "status": "0x1",
            "from": self.SOURCE_ADDR,
            "logs": [
                {**self._memo_log(self.RELAYER, self._bound_memo), "data": amount_data(1)},
                self._memo_log(self.SOURCE_ADDR, self._bound_memo),
            ],
        }
        intent = self._intent(receipt, validate_sender=boom)
        result = await self._verify(intent, source=self._did(self.CHAIN_ID, self.SOURCE_ADDR))
        assert result.reference == "0xabc123"

    @pytest.mark.asyncio
    async def test_hash_rejects_source_from_different_chain(self) -> None:
        receipt = {
            "status": "0x1",
            "from": self.SOURCE_ADDR,
            "logs": [self._memo_log(self.SOURCE_ADDR, self._bound_memo)],
        }
        intent = self._intent(receipt)
        with pytest.raises(VerificationError, match="Hash credential source is invalid"):
            await self._verify(intent, source=self._did(1, self.SOURCE_ADDR))

    @pytest.mark.asyncio
    async def test_hash_malformed_source_does_not_consume_hash(self) -> None:
        from mpp.store import MemoryStore

        store = MemoryStore()
        receipt = {
            "status": "0x1",
            "from": self.SOURCE_ADDR,
            "logs": [self._memo_log(self.SOURCE_ADDR, self._bound_memo)],
        }
        intent = self._intent(receipt, store=store)

        # Malformed source is rejected before the hash is reserved.
        with pytest.raises(VerificationError, match="Hash credential source is invalid"):
            await self._verify(intent, source="not-a-valid-did")
        assert await store.get("mpp:charge:0xabc123") is None

        # A valid retry then succeeds.
        result = await self._verify(intent, source=self._did(self.CHAIN_ID, self.SOURCE_ADDR))
        assert result.reference == "0xabc123"

    def test_public_types_are_exported(self) -> None:
        from mpp.methods.tempo import SenderValidation, ValidateSender  # noqa: F401

        validation = SenderValidation(
            expected_sender=self.SOURCE_ADDR, sender=self.RELAYER, source=None
        )
        assert validation.expected_sender == self.SOURCE_ADDR

    @pytest.mark.asyncio
    async def test_broadcast_path_does_not_bind_sender(self) -> None:
        # No source is threaded through the broadcast path, so a transfer whose
        # `from` differs from the receipt sender still passes and the
        # validate_sender callback is never consulted.
        def boom(v) -> bool:
            raise AssertionError("validate_sender must not be called on the broadcast path")

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        receipt = {
            "transactionHash": _raw_transaction_hash("0xabcdef1234567890"),
            "status": "0x1",
            "from": self.SOURCE_ADDR,
            "logs": [self._memo_log(self.RELAYER, self._bound_memo)],
        }
        intent = self._intent(receipt, validate_sender=boom)
        not_yet_included(intent._http_client)
        credential = make_credential(
            payload={"type": "transaction", "signature": "0xabcdef1234567890"},
            challenge_id="challenge-123",
            realm="api.example.com",
            expires=future,
        )
        result = await intent.verify(
            credential,
            {"amount": "1000", "currency": self.CURRENCY, "recipient": self.RECIPIENT},
        )
        assert result.reference == _raw_transaction_hash("0xabcdef1234567890")

    @pytest.mark.asyncio
    async def test_hash_without_source_does_not_bind_sender(self) -> None:
        # Hash credential with no source: the transfer sender differs from the
        # receipt sender but there is nothing to bind against, so it passes.
        def boom(v) -> bool:
            raise AssertionError("validate_sender must not be called without a source")

        receipt = {
            "status": "0x1",
            "from": self.SOURCE_ADDR,
            "logs": [self._memo_log(self.RELAYER, self._bound_memo)],
        }
        intent = self._intent(receipt, validate_sender=boom)
        result = await self._verify(intent, source=None)
        assert result.reference == "0xabc123"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("source", "log_senders", "accept_other", "expected"),
        [
            (True, [SOURCE_ADDR], False, SOURCE_ADDR),
            (False, [SOURCE_ADDR], False, SOURCE_ADDR),
            (True, [RELAYER], True, RELAYER),
            (False, [SOURCE_ADDR, RELAYER], False, None),
        ],
    )
    async def test_validate_reports_debited_account_as_payer(
        self, source: bool, log_senders: list[str], accept_other: bool, expected: str | None
    ) -> None:
        # The payer is the sender of the matched transfers, not the transaction
        # submitter (a relayer here), and is unset when matched senders differ.
        receipt = {
            "status": "0x1",
            "from": self.RELAYER if not accept_other else self.SOURCE_ADDR,
            "logs": [self._memo_log(sender, self._bound_memo) for sender in log_senders],
        }
        intent = self._intent(receipt, validate_sender=(lambda v: True) if accept_other else None)
        credential = make_credential(
            payload={"type": "hash", "hash": "0xabc123"},
            challenge_id="challenge-123",
            realm="api.example.com",
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            source=self._did(self.CHAIN_ID, self.SOURCE_ADDR) if source else None,
        )
        request = {"amount": "1000", "currency": self.CURRENCY, "recipient": self.RECIPIENT}

        validation = await intent.validate(credential, request)

        assert validation.payer == expected


PKH_ADDRESS = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (f"did:pkh:eip155:4217:{PKH_ADDRESS}", (PKH_ADDRESS, 4217)),
        (f"did:pkh:eip155:1:{PKH_ADDRESS.lower()}", (PKH_ADDRESS.lower(), 1)),
        (f"did:pkh:eip155:0:0x{PKH_ADDRESS[2:].upper()}", (f"0x{PKH_ADDRESS[2:].upper()}", 0)),
        (f"did:pkh:eip155:{2**53 - 1}:{PKH_ADDRESS}", (PKH_ADDRESS, 2**53 - 1)),
        (f"did:pkh:eip155:{2**53}:{PKH_ADDRESS}", None),
        (f"did:pkh:eip155:{'9' * 17}:{PKH_ADDRESS}", None),
        (f"did:pkh:eip155:{'9' * 5000}:{PKH_ADDRESS}", None),
        ("", None),
        ("did:example:client", None),
        (f"did:pkh:solana:4217:{PKH_ADDRESS}", None),
        (f"DID:PKH:EIP155:4217:{PKH_ADDRESS}", None),
        (f"did:pkh:eip155:04217:{PKH_ADDRESS}", None),
        (f"did:pkh:eip155:-1:{PKH_ADDRESS}", None),
        (f"did:pkh:eip155::{PKH_ADDRESS}", None),
        (f"did:pkh:eip155:4\uff1217:{PKH_ADDRESS}", None),
        (f"did:pkh:eip155:4217:extra:{PKH_ADDRESS}", None),
        (f"did:pkh:eip155:4217:{PKH_ADDRESS[2:]}", None),
        (f"did:pkh:eip155:4217:{PKH_ADDRESS[:-1]}", None),
        (f"did:pkh:eip155:4217:{PKH_ADDRESS}0", None),
        (f"did:pkh:eip155:4217:0x{'g' * 40}", None),
        (f"did:pkh:eip155:4217:{PKH_ADDRESS}\n", None),
        (f" did:pkh:eip155:4217:{PKH_ADDRESS}", None),
    ],
)
def test_parse_pkh_source(source: str, expected: tuple[str, int] | None) -> None:
    from mpp.methods.tempo import PkhSource, parse_pkh_source

    parsed = parse_pkh_source(source)

    assert parsed == expected
    assert parsed is None or isinstance(parsed, PkhSource)


@pytest.mark.asyncio
async def test_oversized_hash_source_chain_id_is_rejected() -> None:
    credential = make_credential(
        payload={"type": "hash", "hash": "0x" + "ab" * 32},
        expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        source=f"did:pkh:eip155:{'9' * 5000}:{PKH_ADDRESS}",
    )
    request = {"amount": "1000", "currency": PATH_USD, "recipient": PKH_ADDRESS}

    with pytest.raises(VerificationError, match="Hash credential source is invalid"):
        await ChargeIntent(rpc_url="https://rpc.test").validate(credential, request)


async def _broadcast(*, intent: ChargeIntent, credential: Any, request: dict) -> Any:
    """Validate then broadcast, copying the validated payer onto the receipt."""
    validation = await intent.validate(credential, request)
    receipt = await intent.broadcast(credential, request)
    if validation.payer is not None and receipt.payer is None:
        receipt = replace(receipt, payer=validation.payer)
    return receipt


class TestTransactionCredentialPayer:
    """Pull-mode credentials report the transaction sender as the verified payer."""

    CHAIN_ID = 42431
    CURRENCY = "0x20c0000000000000000000000000000000000000"
    RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
    CHALLENGE_ID = "challenge-123"
    REALM = "api.example.com"
    ACCESS_KEY = "0x" + "11" * 32
    FEE_PAYER_KEY = "0x" + "22" * 32
    OTHER_KEY = "0x" + "33" * 32
    ROOT = "0x00000000000000000000000000000000000000aa"
    OTHER = "0x00000000000000000000000000000000000000bb"
    PUBKEY = bytes(range(64))
    KINDS = [
        "secp256k1",
        "key_authorization",
        "sponsored",
        "envelope",
        "keychain",
        "keychain_envelope",
        "p256",
        "webauthn",
        "multisig",
    ]

    @property
    def _memo(self) -> str:
        return encode_attribution(challenge_id=self.CHALLENGE_ID, server_id=self.REALM)

    def _tx(self, **overrides):
        from pytempo import Call, TempoTransaction

        to = self.RECIPIENT[2:].lower().zfill(64)
        data = f"0x{TRANSFER_WITH_MEMO_SELECTOR}{to}{1000:064x}{self._memo[2:]}"
        fields = {
            "chain_id": self.CHAIN_ID,
            "gas_limit": 100_000,
            "max_fee_per_gas": 1,
            "max_priority_fee_per_gas": 1,
            "calls": (Call.create(to=self.CURRENCY, value=0, data=data),),
        }
        return TempoTransaction.create(**{**fields, **overrides})

    def _replace_field(self, raw_tx: str, index: int, value: bytes) -> str:
        tx_bytes = bytes.fromhex(raw_tx[2:])
        fields = rlp.decode(tx_bytes[1:])
        fields[index] = value
        return "0x" + tx_bytes[:1].hex() + bytes(rlp.encode(fields)).hex()

    def _envelope(self, private_key: str = TEST_PRIVATE_KEY) -> str:
        from mpp.methods.tempo.fee_payer_envelope import encode_fee_payer_envelope

        tx = self._tx(awaiting_fee_payer=True).sign(private_key)
        return "0x" + encode_fee_payer_envelope(tx).hex()

    def _signed(self, kind: str) -> tuple[str, str]:
        """Return ``(raw_tx, expected_sender)`` for a signature kind."""
        from eth_account import Account
        from eth_hash.auto import keccak
        from pytempo.keychain import KeyAuthorization

        from mpp.methods.tempo.fee_payer_envelope import encode_fee_payer_envelope

        payer = Account.from_key(TEST_PRIVATE_KEY).address
        pubkey_address = "0x" + keccak(self.PUBKEY)[-20:].hex()
        base = "0x" + self._tx().sign(TEST_PRIVATE_KEY).encode().hex()
        rs = b"\x01" * 64

        if kind == "secp256k1":
            return base, payer
        if kind == "key_authorization":
            key_id = Account.from_key(self.ACCESS_KEY).address
            auth = KeyAuthorization(key_id=key_id, chain_id=self.CHAIN_ID).sign(TEST_PRIVATE_KEY)
            tx = self._tx(key_authorization=auth).sign(TEST_PRIVATE_KEY)
            return "0x" + tx.encode().hex(), payer
        if kind == "sponsored":
            tx = self._tx(awaiting_fee_payer=True).sign(TEST_PRIVATE_KEY)
            return "0x" + tx.sign(self.FEE_PAYER_KEY, for_fee_payer=True).encode().hex(), payer
        if kind == "envelope":
            return self._envelope(), payer
        if kind == "keychain":
            tx = self._tx().sign_access_key(self.ACCESS_KEY, self.ROOT)
            return "0x" + tx.encode().hex(), self.ROOT
        if kind == "keychain_envelope":
            tx = self._tx(awaiting_fee_payer=True).sign_access_key(self.ACCESS_KEY, self.ROOT)
            return "0x" + encode_fee_payer_envelope(tx).hex(), self.ROOT
        if kind == "p256":
            signature = b"\x01" + rs + self.PUBKEY + b"\x00"
            return self._replace_field(base, -1, signature), pubkey_address
        if kind == "webauthn":
            webauthn_data = b"\x00" * 37 + b'{"type":"webauthn.get"}'
            signature = b"\x02" + webauthn_data + rs + self.PUBKEY
            return self._replace_field(base, -1, signature), pubkey_address
        if kind == "multisig":
            account = bytes.fromhex(self.ROOT[2:])
            signature = b"\x05" + bytes(rlp.encode([account, b"\x01", [], b""]))
            return self._replace_field(base, -1, signature), self.ROOT
        raise AssertionError(kind)

    def _credential(self, raw_tx: str, source: str | None):
        return make_credential(
            payload={"type": "transaction", "signature": raw_tx},
            challenge_id=self.CHALLENGE_ID,
            realm=self.REALM,
            expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            source=source,
        )

    def _did(self, address: str) -> str:
        return f"did:pkh:eip155:{self.CHAIN_ID}:{address}"

    def _request(self, **method_details) -> dict:
        return {
            "amount": "1000",
            "currency": self.CURRENCY,
            "recipient": self.RECIPIENT,
            "methodDetails": {"chainId": self.CHAIN_ID, **method_details},
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize("kind", KINDS)
    @pytest.mark.parametrize("source", ["match", "match_lowercase", None])
    async def test_validate_reports_sender(self, kind: str, source: str | None) -> None:
        raw_tx, sender = self._signed(kind)
        did = None
        if source == "match":
            did = self._did(sender)
        elif source == "match_lowercase":
            did = self._did(sender.lower())

        validation = await ChargeIntent(rpc_url="https://rpc.test").validate(
            self._credential(raw_tx, did), self._request()
        )

        assert validation.details["mode"] == "pull"
        assert validation.payer == sender.lower()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("kind", KINDS)
    async def test_validate_reports_settlement_details(self, kind: str) -> None:
        from mpp.methods.tempo.intents import _canonical_raw_transaction, _raw_transaction_hash

        raw_tx, _ = self._signed(kind)

        validation = await ChargeIntent(rpc_url="https://rpc.test").validate(
            self._credential(raw_tx, None), self._request()
        )

        details = validation.details
        # Only a 65-byte secp256k1 sender signature authenticates the payer before broadcast.
        assert details["payer_verified"] is (
            kind in ("secp256k1", "key_authorization", "sponsored", "envelope")
        )
        if kind in ("envelope", "keychain_envelope"):
            # The fee payer has not signed yet, so the final hash is unknown.
            assert details["transaction_hash"] is None
        else:
            expected = _raw_transaction_hash(_canonical_raw_transaction(raw_tx)).lower()
            assert details["transaction_hash"] == expected
        assert details["valid_before"] is None

    @pytest.mark.parametrize("raw_tx", ["0x76zz", "0x1234", "0x76", "0x76ff"])
    def test_settlement_helpers_reject_malformed_transactions(self, raw_tx: str) -> None:
        from mpp.methods.tempo.intents import _pull_transaction_hash, _sender_recovered

        assert _pull_transaction_hash(raw_tx) is None
        assert _sender_recovered(raw_tx) is False

    def test_canonical_signature_normalizes_65_byte_signature_with_wrapper_lead_byte(self) -> None:
        from mpp.methods.tempo.intents import _canonical_signature

        for lead in (0x03, 0x04):
            signature = bytes([lead]) + bytes(63) + bytes([1])
            expected = bytes([lead]) + bytes(63) + bytes([28])
            assert _canonical_signature(signature) == expected
            wrapper = bytes([0x03]) + bytes(20)
            assert _canonical_signature(wrapper + signature) == wrapper + expected

    def test_canonical_signature_survives_deep_keychain_nesting(self) -> None:
        from mpp.methods.tempo.intents import _canonical_signature

        wrapper = bytes([0x03]) + bytes(20)
        deep = wrapper * 5000 + bytes(64) + bytes([1])

        assert _canonical_signature(deep) == wrapper * 5000 + bytes(64) + bytes([28])

    @pytest.mark.asyncio
    async def test_validate_reports_valid_before(self) -> None:
        raw_tx = "0x" + self._tx(valid_before=1_900_000_000).sign(TEST_PRIVATE_KEY).encode().hex()

        validation = await ChargeIntent(rpc_url="https://rpc.test").validate(
            self._credential(raw_tx, None), self._request()
        )

        assert validation.details["valid_before"] == 1_900_000_000

    @pytest.mark.asyncio
    @pytest.mark.parametrize("kind", KINDS)
    @pytest.mark.parametrize(
        ("source", "error"),
        [
            (f"did:pkh:eip155:{CHAIN_ID}:{OTHER}", "source does not match the sender"),
            ("did:pkh:eip155:4217:{sender}", "source is invalid"),
            (f"did:pkh:eip155:{'9' * 5000}:{{sender}}", "source is invalid"),
            ("did:example:client", "source is invalid"),
            (f"did:pkh:eip155:{CHAIN_ID}:not-an-address", "source is invalid"),
        ],
    )
    async def test_validate_rejects_source(self, kind: str, source: str, error: str) -> None:
        raw_tx, sender = self._signed(kind)
        credential = self._credential(raw_tx, source.format(sender=sender))

        with pytest.raises(VerificationError, match=f"Transaction credential {error}"):
            await ChargeIntent(rpc_url="https://rpc.test").validate(credential, self._request())

    @pytest.mark.asyncio
    @pytest.mark.parametrize("claimed", ["victim", "signer"])
    async def test_envelope_sender_slot_must_match_signer(self, claimed: str) -> None:
        from eth_account import Account

        signer = Account.from_key(self.OTHER_KEY).address
        victim = Account.from_key(TEST_PRIVATE_KEY).address
        forged = self._replace_field(self._envelope(self.OTHER_KEY), 11, bytes.fromhex(victim[2:]))
        intent = ChargeIntent(rpc_url="https://rpc.test")

        source = self._did(victim if claimed == "victim" else signer)
        with pytest.raises(VerificationError, match="source does not match the sender"):
            await intent.validate(self._credential(forged, source), self._request())
        validation = await intent.validate(self._credential(forged, None), self._request())
        assert validation.payer is None

    @pytest.mark.parametrize(
        "raw_tx",
        [
            "0x76abcdef",
            "0x77" + bytes(rlp.encode([b""] * 14)).hex(),
            "0x76" + bytes(rlp.encode([b""] * 14)).hex(),
            "0x78" + bytes(rlp.encode([b""] * 14)).hex(),
            "0x76" + bytes(rlp.encode([b""] * 13 + [b"\x06" + b"\x00" * 20])).hex(),
        ],
    )
    def test_unknown_sender(self, raw_tx: str) -> None:
        assert ChargeIntent._transaction_payer(raw_tx, None, self.CHAIN_ID) is None
        with pytest.raises(VerificationError, match="does not match the sender"):
            ChargeIntent._transaction_payer(raw_tx, self._did(self.ROOT), self.CHAIN_ID)


@pytest.mark.parametrize("encoding", ["prefixed", "bare", "uppercase", "spaced"])
async def test_server_rejects_fixed_attribution_before_issuing_challenge(monkeypatch, encoding):
    from mpp.server import Mpp

    monkeypatch.setenv("MPP_SECRET_KEY", "test-secret-key")
    server = Mpp(methods=tempo_server.charge(recipient="0x" + "11" * 20))
    memo = encode_attribution(challenge_id="other", server_id="api.example.com")
    if encoding == "bare":
        memo = memo[2:]
    elif encoding == "uppercase":
        memo = "0x" + memo[2:].upper()
    elif encoding == "spaced":
        memo = "0x" + " ".join(memo[i : i + 2] for i in range(2, len(memo), 2))
    with pytest.raises(ValueError, match="Fixed split memos"):
        await server.charge(
            amount="1.00",
            splits=[
                {
                    "amount": "300000",
                    "recipient": "0x" + "22" * 20,
                    "memo": memo,
                }
            ],
        )(http_request())


def _fixed_attribution_request() -> dict:
    memo = encode_attribution(challenge_id="other", server_id="api.example.com")
    return {
        "amount": "1000000",
        "currency": "0x20c0000000000000000000000000000000000000",
        "recipient": "0x" + "11" * 20,
        "methodDetails": {
            "splits": [{"amount": "300000", "recipient": "0x" + "22" * 20, "memo": memo}]
        },
    }


async def test_verify_or_challenge_rejects_fixed_attribution_before_issuing():
    from mpp.server.verify import verify_or_challenge

    with pytest.raises(ValueError, match="Fixed split memos"):
        await verify_or_challenge(
            authorization=None,
            intent=ChargeIntent(),
            request=_fixed_attribution_request(),
            realm="api.example.com",
            secret_key="test-secret-key",
            method="tempo",
        )


async def test_mcp_verify_or_challenge_rejects_fixed_attribution():
    pytest.importorskip("mcp")
    from mpp.extensions.mcp import verify_or_challenge
    from mpp.server import Mpp

    server = Mpp(
        methods=tempo_server.charge(recipient="0x" + "11" * 20),
        realm="api.example.com",
        secret_key="test-secret-key",
    )
    request = _fixed_attribution_request()
    with pytest.raises(ValueError, match="Fixed split memos"):
        await verify_or_challenge(
            server.charge(amount="1.00", splits=request["methodDetails"]["splits"]),
            tool="paid-tool",
        )


class TestChargeHttpClient:
    """The payer's RPC calls go through a caller-supplied httpx client."""

    @pytest.mark.asyncio
    async def test_charge_sends_rpc_through_http_client(self) -> None:
        seen: list[tuple[str, str | None]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            seen.append((body["method"], request.headers.get("tempo-api-key")))
            result = {
                "eth_chainId": hex(TESTNET_CHAIN_ID),
                "eth_gasPrice": "0x1",
                "eth_estimateGas": hex(100_000),
                "eth_call": hex(10**12),
            }[body["method"]]
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler), headers={"tempo-api-key": "test-key"}
        ) as http:
            method = _tempo_method(
                account=TempoAccount.from_key(TEST_PRIVATE_KEY),
                rpc_url="https://api.tempo.xyz/rpc/testnet",
                http_client=http,
            )
            challenge = Challenge(
                id="http-client",
                method="tempo",
                intent="charge",
                request={
                    "amount": "1000",
                    "currency": PATH_USD,
                    "recipient": "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
                    "methodDetails": {"chainId": TESTNET_CHAIN_ID},
                },
            )
            await method.create_credential(challenge)

        assert {"eth_chainId", "eth_gasPrice"} <= {name for name, _ in seen}
        assert all(key == "test-key" for _, key in seen)


class TestTransactionIncludedBeforeBroadcast:
    """A transaction Credential whose transaction is already onchain before this server
    broadcasts it settles only as this server's own earlier broadcast for its Challenge (mppx)."""

    RAW = "0xabcdef1234567890"
    CHALLENGE_ID = "challenge-123"
    REALM = "api.example.com"
    ASSET = "0x1234567890123456789012345678901234567890"
    DESTINATION = "0x4567890123456789012345678901234567890123"

    class Chain:
        """A Tempo RPC whose receipt for every hash is ``included`` (``None`` while not
        included) and whose sends answer ``send``."""

        def __init__(self, send: httpx.Response | Exception) -> None:
            self.included: dict | None = None
            self.lookup_error: Exception | None = None
            self.send = send
            self.sends: list[str] = []

        async def post(self, url: str, *, json: dict) -> httpx.Response:
            method = json["method"]
            if method == "eth_getTransactionReceipt":
                if self.lookup_error is not None:
                    raise self.lookup_error
                return mock_response(200, {"jsonrpc": "2.0", "result": self.included, "id": 1})
            if method == "eth_sendRawTransactionSync":
                self.sends.append(json["params"][0])
                if isinstance(self.send, Exception):
                    raise self.send
                return self.send
            if method == "eth_call":
                return mock_response(200, {"jsonrpc": "2.0", "result": "0x", "id": 1})
            raise AssertionError(f"unexpected RPC method {method}")

    def _receipt(self, tx_hash: str, *, status: str = "0x1", amount: int = 1000) -> dict:
        memo = encode_attribution(challenge_id=self.CHALLENGE_ID, server_id=self.REALM)
        return {
            "transactionHash": tx_hash,
            "status": status,
            "logs": [
                {
                    "address": self.ASSET,
                    "topics": [
                        TRANSFER_WITH_MEMO_TOPIC,
                        "0x" + "0" * 24 + "abcd" * 10,
                        "0x" + "0" * 24 + self.DESTINATION[2:],
                        memo,
                    ],
                    "data": amount_data(amount),
                }
            ],
        }

    def _case(
        self, sponsored: bool, send: httpx.Response | Exception
    ) -> tuple[
        ChargeIntent, Any, Any, dict, str, "TestTransactionIncludedBeforeBroadcast.Chain", dict
    ]:
        """The intent, its store, a credential, its request, the final transaction hash, the
        chain and a receipt that settles the payment."""
        from mpp.store import MemoryStore

        chain = self.Chain(send)
        if sponsored:
            intent, store, _, signed, credential, request, receipt = (
                TestCosignAsFeePayer()._recovery_case()
            )
            final_hash = _raw_transaction_hash(signed)
        else:
            store = MemoryStore()
            intent = ChargeIntent(rpc_url="https://rpc.test", store=store)
            credential = make_credential(
                payload={"type": "transaction", "signature": self.RAW},
                challenge_id=self.CHALLENGE_ID,
                realm=self.REALM,
                expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            )
            request = {"amount": "1000", "currency": self.ASSET, "recipient": self.DESTINATION}
            final_hash = _raw_transaction_hash(self.RAW)
            receipt = self._receipt(final_hash)
        intent._http_client = AsyncMock(post=AsyncMock(side_effect=chain.post))
        intent._confirmation_timeout = 0.05
        return intent, store, credential, request, final_hash, chain, receipt

    @staticmethod
    def _broadcast_record_key(tx_hash: str) -> str:
        return f"mpp:charge:broadcast:{tx_hash.lower()}"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("sponsored", [False, True], ids=["unsponsored", "sponsored"])
    async def test_is_refused_as_a_replay_without_a_broadcast(self, sponsored: bool) -> None:
        """Another server or an earlier settlement may have counted it already, so an empty
        store is no evidence it is unpaid."""
        already_known = mock_response(200, {"error": {"message": "already known"}})
        intent, store, credential, request, final_hash, chain, receipt = self._case(
            sponsored, already_known
        )
        chain.included = receipt
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            pytest.raises(CredentialReplayedError, match="already included onchain"),
        ):
            await intent.verify(credential, request)
        assert chain.sends == []
        # The claims are released and no broadcast is remembered.
        assert await store.get(f"mpp:charge:{final_hash.lower()}") is None
        assert await store.get(self._broadcast_record_key(final_hash)) is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("sponsored", [False, True], ids=["unsponsored", "sponsored"])
    async def test_reverted_before_broadcast_reports_the_reverted_hash(
        self, sponsored: bool
    ) -> None:
        """A reverted transaction can never settle, whoever broadcast it."""
        already_known = mock_response(200, {"error": {"message": "already known"}})
        intent, store, credential, request, final_hash, chain, receipt = self._case(
            sponsored, already_known
        )
        chain.included = {**receipt, "status": "0x0", "logs": []}
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            pytest.raises(VerificationError, match="transaction reverted") as raised,
        ):
            await intent.verify(credential, request)
        assert not isinstance(raised.value, (CredentialReplayedError, InternalPaymentError))
        assert raised.value.details == {"revertedTransaction": final_hash}
        assert chain.sends == []
        assert await store.get(f"mpp:charge:{final_hash.lower()}") is None

    @pytest.mark.asyncio
    async def test_receipt_for_another_transaction_fails_verification_before_sending(
        self,
    ) -> None:
        intent, _, credential, request, _, chain, receipt = self._case(
            False, mock_response(200, {"error": {"message": "already known"}})
        )
        chain.included = {**receipt, "transactionHash": "0x" + "12" * 32}
        with pytest.raises(VerificationError, match="does not match the signed") as raised:
            await intent.verify(credential, request)
        assert not isinstance(raised.value, (CredentialReplayedError, InternalPaymentError))
        assert chain.sends == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("sponsored", [False, True], ids=["unsponsored", "sponsored"])
    async def test_failed_receipt_lookup_sends_nothing_and_is_not_a_replay(
        self, sponsored: bool
    ) -> None:
        intent, store, credential, request, final_hash, chain, _ = self._case(
            sponsored, mock_response(200, {"error": {"message": "already known"}})
        )
        chain.lookup_error = httpx.ConnectError("lookup unavailable")
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            pytest.raises(InternalPaymentError) as raised,
        ):
            await intent.verify(credential, request)
        assert not isinstance(raised.value, CredentialReplayedError)
        assert chain.sends == []
        assert await store.get(f"mpp:charge:{final_hash.lower()}") is None

    @pytest.mark.asyncio
    async def test_failed_broadcast_record_read_is_not_a_replay(self) -> None:
        intent, store, credential, request, _, chain, receipt = self._case(
            False, mock_response(200, {"error": {"message": "already known"}})
        )
        chain.included = receipt
        original_get = store.get

        async def get(key: str) -> Any:
            if ":broadcast:" in key:
                raise RuntimeError("store unavailable")
            return await original_get(key)

        store.get = get
        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(credential, request)
        assert not isinstance(raised.value, CredentialReplayedError)
        assert chain.sends == []

    @pytest.mark.asyncio
    async def test_own_broadcast_with_an_unknown_outcome_settles_once_included(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """This server's own broadcast is remembered for its Challenge, so a retry that finds
        it included settles it, without sending it again; another Challenge cannot."""
        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        intent, store, credential, request, final_hash, chain, receipt = self._case(
            False, mock_response(502, {})
        )
        with pytest.raises(_BroadcastOutcomeUnknownError):
            await intent.verify(credential, request)
        assert len(chain.sends) == 1
        record = json.loads(await store.get(self._broadcast_record_key(final_hash)))
        assert record["challengeId"] == self.CHALLENGE_ID
        assert record["type"] == "mppx:broadcast"
        assert record["expires"] > time.time() * 1000

        chain.included = receipt
        other = replace(credential, challenge=replace(credential.challenge, id="other"))
        with pytest.raises(CredentialReplayedError):
            await intent.verify(other, request)
        result = await intent.verify(credential, request)
        assert result.reference == final_hash
        assert len(chain.sends) == 1
        assert await store.get(self._broadcast_record_key(final_hash)) is None
        with pytest.raises(CredentialReplayedError):
            await intent.verify(credential, request)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "record",
        [
            "hash payment",
            "transaction attempt",
            "earlier release",
            "other challenge",
            "no record",
            "pending",
            "reverted",
        ],
    )
    async def test_own_broadcast_counted_by_a_hash_payment_fails_verification(
        self, monkeypatch: pytest.MonkeyPatch, record: str
    ) -> None:
        """A retry of this server's own broadcast fails verification once a hash payment counted
        its transfer (mppx's "a claimed transfer during recovery"). Any other claim, record or
        receipt leaves it a replay."""
        from mpp.store import try_claim

        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        intent, store, credential, request, final_hash, chain, receipt = self._case(
            False, mock_response(502, {})
        )
        with pytest.raises(_BroadcastOutcomeUnknownError):
            await intent.verify(credential, request)

        # The payer presents the hash of the included transaction instead.
        chain.included = receipt
        intent._assert_rpc_chain_id = AsyncMock()
        pushed = replace(credential, payload={"type": "hash", "hash": final_hash})
        assert (await intent.verify(pushed, request)).reference == final_hash
        key = f"mpp:charge:{final_hash.lower()}"
        counted_key = f"mpp:charge:counted:{final_hash.lower()}"
        claim = json.loads(await store.get(key))
        assert json.loads(await store.get(counted_key))["expires"] == claim["expires"]

        broadcast_key = self._broadcast_record_key(final_hash)
        if record == "transaction attempt":
            await store.delete(counted_key)
            await store.delete(key)
            assert await try_claim(store, key, claim["expires"], "attempt")
        elif record == "earlier release":
            await store.delete(counted_key)
            await store.put(key, final_hash)
        elif record == "other challenge":
            broadcast = json.loads(await store.get(broadcast_key))
            await store.put(broadcast_key, json.dumps({**broadcast, "challengeId": "other"}))
        elif record == "no record":
            await store.delete(broadcast_key)
        elif record == "pending":
            chain.included = None
        elif record == "reverted":
            chain.included = {**receipt, "status": "0x0", "logs": []}

        with pytest.raises(VerificationError, match="already used") as raised:
            await intent.verify(credential, request)
        assert isinstance(raised.value, CredentialReplayedError) is (record != "hash payment")
        problem = "verification-failed" if record == "hash payment" else "invalid-challenge"
        assert raised.value.type == f"https://paymentauth.org/problems/{problem}"
        assert len(chain.sends) == 1
        assert await store.get(key) is not None

    @pytest.mark.asyncio
    async def test_ordinary_hash_payment_takes_one_store_entry(self) -> None:
        """Only a hash this server broadcast needs a counted record."""
        from mpp.store import MemoryStore

        intent, _, credential, request, final_hash, chain, receipt = self._case(
            False, mock_response(502, {})
        )
        store = MemoryStore(max_entries=1)
        intent._store = store
        chain.included = receipt
        intent._assert_rpc_chain_id = AsyncMock()
        pushed = replace(credential, payload={"type": "hash", "hash": final_hash})
        assert (await intent.verify(pushed, request)).reference == final_hash
        assert await store.get(f"mpp:charge:{final_hash.lower()}") is not None
        assert await store.get(f"mpp:charge:counted:{final_hash.lower()}") is None

    @pytest.mark.asyncio
    async def test_hash_payment_settles_when_its_counted_record_cannot_be_written(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The counted record is best effort: the hash claim still blocks reuse, and a retry of
        the transaction is a replay."""
        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        intent, store, credential, request, final_hash, chain, receipt = self._case(
            False, mock_response(502, {})
        )
        with pytest.raises(_BroadcastOutcomeUnknownError):
            await intent.verify(credential, request)
        chain.included = receipt
        intent._assert_rpc_chain_id = AsyncMock()
        original = store.try_claim
        failed: list[str] = []

        def claim(key: str, expires: float, owner: str | None = None) -> bool:
            if ":counted:" in key:
                failed.append(key)
                raise RuntimeError("store unavailable")
            return original(key, expires, owner)

        store.try_claim = claim
        pushed = replace(credential, payload={"type": "hash", "hash": final_hash})
        assert (await intent.verify(pushed, request)).reference == final_hash
        assert len(failed) == 1
        for again in (pushed, credential):
            with pytest.raises(CredentialReplayedError):
                await intent.verify(again, request)

    @pytest.mark.asyncio
    async def test_transaction_claim_that_expires_reports_payment_expired(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A Challenge that expires before its hash is claimed is an expired payment, not an
        internal error, and nothing is sent."""
        intent, _, credential, request, _, chain, _ = self._case(False, mock_response(502, {}))
        expires = datetime.now(UTC) + timedelta(seconds=0.5)
        credential = replace(
            credential, challenge=replace(credential.challenge, expires=expires.isoformat())
        )

        async def late_claim(*_: Any) -> bool:
            await asyncio.sleep((expires - datetime.now(UTC)).total_seconds() + 0.05)
            return False

        monkeypatch.setattr("mpp.methods.tempo.intents.try_claim", late_claim)
        with pytest.raises(PaymentExpiredError):
            await intent.verify(credential, request)
        assert chain.sends == []

    @pytest.mark.asyncio
    async def test_own_broadcast_that_fails_settlement_is_remembered(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The transaction is onchain after this server sent it, so a retry recovers it as
        this server's own rather than refusing it as a replay, whatever made the first
        settlement fail."""
        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        intent, store, credential, request, final_hash, chain, _ = self._case(
            False, mock_response(502, {})
        )
        original_post = chain.post

        async def post(url: str, *, json: dict) -> httpx.Response:
            if json["method"] == "eth_sendRawTransactionSync":
                # Included once sent, with a transfer that does not pay the request.
                chain.included = self._receipt(final_hash, amount=1)
            return await original_post(url, json=json)

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        with pytest.raises(InternalPaymentError):
            await intent.verify(credential, request)
        assert len(chain.sends) == 1
        record = json.loads(await store.get(self._broadcast_record_key(final_hash)))
        assert record["challengeId"] == self.CHALLENGE_ID

    @pytest.mark.asyncio
    async def test_duplicate_of_another_submission_is_not_remembered(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A first attempt that found the node already holding the transaction has no evidence
        this server sent it, so its unknown outcome leaves no broadcast record."""
        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        intent, store, credential, request, final_hash, chain, receipt = self._case(
            False, mock_response(200, {"error": {"message": "already known"}})
        )
        with pytest.raises(_BroadcastOutcomeUnknownError):
            await intent.verify(credential, request)
        assert await store.get(self._broadcast_record_key(final_hash)) is None

        chain.included = receipt
        with pytest.raises(CredentialReplayedError, match="already included onchain"):
            await intent.verify(credential, request)
        assert len(chain.sends) == 1

    @staticmethod
    def _fail_record_writes(store: Any, when: Callable[[], bool] = lambda: True) -> None:
        """Make writes of this server's broadcast record fail while ``when()`` holds."""
        original_put = store.put

        async def put(key: str, value: Any, **kwargs: Any) -> None:
            if key.startswith("mpp:charge:broadcast:") and when():
                raise RuntimeError("store unavailable")
            await original_put(key, value, **kwargs)

        store.put = put

    @pytest.mark.asyncio
    @pytest.mark.parametrize("sponsored", [False, True], ids=["unsponsored", "sponsored"])
    async def test_broadcast_record_write_failure_sends_nothing(self, sponsored: bool) -> None:
        """Without its record, a resend after an unknown outcome would be refused as a replay
        once the transaction lands, so a record that can't be written sends nothing."""
        intent, store, credential, request, final_hash, chain, receipt = self._case(
            sponsored, mock_response(502, {})
        )
        chain.send = mock_response(200, {"jsonrpc": "2.0", "result": receipt, "id": 1})
        self._fail_record_writes(store)
        with (
            patch.object(intent, "_simulate_before_broadcast", AsyncMock()),
            pytest.raises(InternalPaymentError) as raised,
        ):
            await intent.verify(credential, request)
        assert not isinstance(raised.value, CredentialReplayedError)
        assert chain.sends == []
        # The claims and the sponsored recovery marker are released, so the same Credential
        # can be sent again.
        assert await store.get(f"mpp:charge:{final_hash.lower()}") is None
        assert not [key for key in store._data if key.startswith("mpp:charge-broadcast:")]
        assert await store.get(self._broadcast_record_key(final_hash)) is None

    @pytest.mark.asyncio
    async def test_resend_after_unknown_outcome_settles_when_the_store_fails_after_the_send(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The record is written before the send, so a store that fails once the transaction is
        sent can't make the resend of a paid Credential look like a replay."""
        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        intent, store, credential, request, final_hash, chain, receipt = self._case(
            False, mock_response(502, {})
        )
        self._fail_record_writes(store, when=lambda: bool(chain.sends))
        with pytest.raises(_BroadcastOutcomeUnknownError):
            await intent.verify(credential, request)
        assert len(chain.sends) == 1

        chain.included = receipt
        result = await intent.verify(credential, request)
        assert result.reference == final_hash
        assert len(chain.sends) == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("sponsored", [False, True], ids=["unsponsored", "sponsored"])
    async def test_record_is_written_before_the_send_and_removed_once_settled(
        self, sponsored: bool
    ) -> None:
        intent, store, credential, request, final_hash, chain, receipt = self._case(
            sponsored, mock_response(200, {})
        )
        chain.send = mock_response(200, {"jsonrpc": "2.0", "result": receipt, "id": 1})
        record_key = self._broadcast_record_key(final_hash)
        at_send: list[Any] = []
        original_post = chain.post

        async def post(url: str, *, json: dict) -> httpx.Response:
            if json["method"] == "eth_sendRawTransactionSync":
                at_send.append(await store.get(record_key))
            return await original_post(url, json=json)

        intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
        with patch.object(intent, "_simulate_before_broadcast", AsyncMock()):
            result = await intent.verify(credential, request)
        assert result.reference == final_hash
        assert len(at_send) == 1
        assert json.loads(at_send[0])["challengeId"] == credential.challenge.id
        assert await store.get(record_key) is None

    async def _leave_unknown_outcome(self, intent: Any, credential: Any, request: dict) -> None:
        with pytest.raises(_BroadcastOutcomeUnknownError):
            await intent.verify(credential, request)

    @pytest.mark.asyncio
    async def test_retry_whose_record_read_fails_sends_nothing_and_keeps_the_earlier_record(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A retry that can't read the record an earlier attempt left sends nothing, so a
        rejected send can't remove that record as if the retry had written it."""
        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        intent, store, credential, request, final_hash, chain, receipt = self._case(
            False, mock_response(502, {})
        )
        await self._leave_unknown_outcome(intent, credential, request)
        original_get = store.get
        failing = [True]

        async def get(key: str, *args: Any, **kwargs: Any) -> Any:
            if key.startswith("mpp:charge:broadcast:") and failing[0]:
                raise RuntimeError("store unavailable")
            return await original_get(key, *args, **kwargs)

        store.get = get
        chain.send = mock_response(200, {"error": {"code": -32000, "message": "nonce too high"}})
        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(credential, request)
        assert not isinstance(raised.value, CredentialReplayedError)
        assert len(chain.sends) == 1
        failing[0] = False
        assert await store.get(self._broadcast_record_key(final_hash)) is not None

        chain.included = receipt
        result = await intent.verify(credential, request)
        assert result.reference == final_hash
        assert len(chain.sends) == 1

    @pytest.mark.asyncio
    async def test_retry_whose_record_write_fails_keeps_the_earlier_record(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A retry that can't rewrite the record sends nothing and leaves the record an earlier
        attempt's unknown outcome left, so the next retry still settles once it lands."""
        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        intent, store, credential, request, final_hash, chain, receipt = self._case(
            False, mock_response(502, {})
        )
        await self._leave_unknown_outcome(intent, credential, request)
        failing = [True]
        self._fail_record_writes(store, when=lambda: failing[0])
        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(credential, request)
        assert not isinstance(raised.value, CredentialReplayedError)
        assert len(chain.sends) == 1
        assert await store.get(self._broadcast_record_key(final_hash)) is not None

        failing[0] = False
        chain.included = receipt
        result = await intent.verify(credential, request)
        assert result.reference == final_hash
        assert len(chain.sends) == 1

    @pytest.mark.asyncio
    async def test_retry_whose_send_is_rejected_keeps_the_earlier_record(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        intent, store, credential, request, final_hash, chain, receipt = self._case(
            False, mock_response(502, {})
        )
        await self._leave_unknown_outcome(intent, credential, request)
        chain.send = mock_response(200, {"error": {"code": -32000, "message": "nonce too high"}})
        with pytest.raises(InternalPaymentError):
            await intent.verify(credential, request)
        assert len(chain.sends) == 2
        assert await store.get(self._broadcast_record_key(final_hash)) is not None

        chain.included = receipt
        result = await intent.verify(credential, request)
        assert result.reference == final_hash
        assert len(chain.sends) == 2

    @pytest.mark.asyncio
    async def test_own_included_receipt_that_does_not_pay_is_not_payable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The transaction moved funds, so a mismatch never invites a new payment."""
        monkeypatch.setattr("mpp.methods.tempo.intents.RECEIPT_POLL_INTERVAL", 0.01)
        intent, store, credential, request, final_hash, chain, _ = self._case(
            False, mock_response(502, {})
        )
        await self._leave_unknown_outcome(intent, credential, request)
        chain.included = self._receipt(final_hash, amount=1)
        with pytest.raises(InternalPaymentError) as raised:
            await intent.verify(credential, request)
        assert isinstance(internal_cause(raised.value), VerificationError)
        assert len(chain.sends) == 1
        assert await store.get(self._broadcast_record_key(final_hash)) is not None
