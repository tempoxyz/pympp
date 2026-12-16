"""TIP-1165 pre-authorized proof signatures from unregistered access keys, as mppx."""

from __future__ import annotations

import time
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import rlp
from eth_abi.abi import decode, encode
from eth_account import Account
from eth_hash.auto import keccak

from mpp.errors import InternalPaymentError, VerificationError
from mpp.methods.tempo import _pre_authorized as pre_authorized
from mpp.methods.tempo._proof import proof_hash, proof_source, sign_proof
from mpp.methods.tempo.intents import ACCOUNT_KEYCHAIN, GET_KEY_SELECTOR, ChargeIntent
from tests.test_tempo_proof import (
    ACCESS,
    CHAIN,
    OTHER,
    PROOF,
    ROOT,
    VIEM_KEYCHAIN_SIGNATURE,
    VIEM_SIGNATURE,
    _intent,
    _proof_credential,
    _request,
)

# viem 2.58.13 / ox 1.10.4: Account.fromSecp256k1(ACCESS_KEY, {access: ROOT.address,
# keyAuthorization}) signTypedData of the PROOF typed data, where keyAuthorization is
# KeyAuthorization.from({address: ACCESS.address, chainId: 42431n, type: 'secp256k1'})
# signed by privateKeyToAccount(ROOT_KEY).sign({hash: getSignPayload(authorization)}).
VIEM_PRE_AUTHORIZED_SIGNATURE = (
    "0xf8b7b856" + VIEM_KEYCHAIN_SIGNATURE[2:] + "f85dd982a5bf80941563915e194d8cfba1943570603f"
    "7606a3115508b841f838c69aea94993ffb533ebc7d9548e67c7a0db3841f5082e928ee48ea0b51d62c410a32"
    "4664307a3ab246b8a5bdf5cf51eba7ca64584272c4d95b6a076fe8641c" + "1165" * 16
)
VIEM_SIGN_PAYLOAD = "0xe7c05dc172573223f4b8ee0f98cee2aa0f81a5344de17746ab58d2760617c566"
TIP20 = "0x20c0000000000000000000000000000000000001"
ZERO = "0x" + "00" * 20


def _authorization(
    *,
    chain_id: int = CHAIN,
    key_type: int = 0,
    key: str = ACCESS.address,
    expiry: int | None = None,
    limits: Any = None,
    scopes: Any = None,
    witness: bytes | None = None,
    is_admin: bool = False,
    account: str | None = None,
) -> list[Any]:
    """A key authorization's RLP items, trailing-canonical as ox encodes them."""
    optionals: list[Any] = [
        expiry,
        limits,
        scopes,
        witness,
        1 if is_admin else None,
        bytes.fromhex(account[2:]) if account else None,
    ]
    while optionals and optionals[-1] is None:
        optionals.pop()
    items = [chain_id, key_type, bytes.fromhex(key[2:])]
    return items + [b"" if value is None else value for value in optionals]


def _wrap(
    authorization: list[Any] | None = None,
    *,
    root: Any = ROOT,
    keychain: str | None = None,
    trailing: bytes = b"",
) -> str:
    authorization = _authorization() if authorization is None else authorization
    root_signature = root.sign_hash(keccak(rlp.encode(authorization)))
    keychain = keychain or sign_proof(ACCESS, **PROOF)
    body = rlp.encode([bytes.fromhex(keychain[2:]), [authorization, root_signature]])
    return "0x" + (body + trailing + pre_authorized.MAGIC).hex()


def _word(value: bool) -> str:
    return "0x" + encode(["bool"], [value]).hex()


def _chain(
    intent: ChargeIntent,
    *,
    key: tuple[str, int, bool] = (ZERO, 0, False),
    admin: dict[str, bool] | None = None,
    burned: bool = False,
    timestamp: int | None = None,
    revert: str | None = None,
    fail: str | None = None,
    raw: dict[str, str] | None = None,
    rpc_error: str | None = None,
) -> list[dict]:
    """Answer the pre-authorized reads as a chain would; returns the eth_calls made.

    ``key`` is ``getKey``'s ``(keyId, expiry, isRevoked)``. ``SignatureVerifier.verify``
    recovers the secp256k1 signer. ``revert`` names a selector whose read reverts,
    ``fail`` one whose request fails (or ``"block"``), ``rpc_error`` one whose read gets a
    JSON-RPC error other than a revert, and ``raw`` maps selectors to raw return data.
    """
    admin = {ROOT.address.lower(): True, ACCESS.address.lower(): True} | (admin or {})
    calls: list[dict] = []

    async def post(url: str, *, json: dict) -> httpx.Response:
        request = httpx.Request("POST", url)
        method = json["method"]
        if method == "eth_chainId":
            result: Any = hex(CHAIN)
        elif method == "eth_getBlockByNumber":
            if fail == "block":
                raise httpx.ConnectError("down")
            result = {"timestamp": hex(timestamp or int(time.time()))}
        else:
            assert method == "eth_call"
            call = json["params"][0]
            calls.append(call)
            data = bytes.fromhex(call["data"][2:])
            selector, args = data[:4].hex(), data[4:]
            if selector == fail:
                raise httpx.ConnectError("down")
            if selector == rpc_error:
                error = {"code": -32005, "message": "rate limited"}
                return httpx.Response(
                    200, json={"jsonrpc": "2.0", "id": 1, "error": error}, request=request
                )
            if selector == revert:
                error = {"code": 3, "message": "execution reverted"}
                return httpx.Response(
                    200, json={"jsonrpc": "2.0", "id": 1, "error": error}, request=request
                )
            if raw and selector in raw:
                result = raw[selector]
            elif selector == GET_KEY_SELECTOR:
                assert call["to"] == ACCOUNT_KEYCHAIN
                key_id, expiry, revoked = key
                result = (
                    "0x"
                    + encode(
                        ["uint8", "address", "uint64", "bool", "bool"],
                        [0, key_id, expiry, False, revoked],
                    ).hex()
                )
            elif selector == pre_authorized.IS_ADMIN_KEY_SELECTOR:
                assert call["to"] == ACCOUNT_KEYCHAIN
                account, key_id = decode(["address", "address"], args)
                result = _word(account == key_id and admin.get(account.lower(), False))
            elif selector == pre_authorized.IS_WITNESS_BURNED_SELECTOR:
                result = _word(burned)
            else:
                assert call["to"] == pre_authorized.SIGNATURE_VERIFIER
                assert selector == pre_authorized.VERIFY_SELECTOR
                signer, digest, signature = decode(["address", "bytes32", "bytes"], args)
                recovered = Account._recover_hash(digest, signature=signature)
                result = _word(recovered.lower() == signer.lower())
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": 1, "result": result}, request=request
        )

    intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
    return calls


async def _validate(
    intent: ChargeIntent, signature: str, account: str = ROOT.address
) -> str | None:
    credential = _proof_credential(signature, source=proof_source(account, CHAIN))
    return (await intent.validate(credential, _request())).payer


def _selectors(calls: list[dict]) -> list[str]:
    return sorted(call["data"][2:10] for call in calls)


class TestPreAuthorizedProofs:
    """The server verifies TIP-1165 pre-authorized proofs as viem's ``allowAccessKey`` mode."""

    def test_wraps_as_viem(self) -> None:
        assert _wrap() == VIEM_PRE_AUTHORIZED_SIGNATURE
        assert pre_authorized.is_pre_authorized(VIEM_PRE_AUTHORIZED_SIGNATURE)
        assert not pre_authorized.is_pre_authorized(VIEM_KEYCHAIN_SIGNATURE)
        assert not pre_authorized.is_pre_authorized("0x" + "1165" * 16)
        unwrapped = pre_authorized.unwrap(VIEM_PRE_AUTHORIZED_SIGNATURE)
        assert unwrapped is not None
        assert unwrapped.user == ROOT.address.lower()
        assert unwrapped.key_id == ACCESS.address.lower()
        assert unwrapped.chain_id == CHAIN
        assert "0x" + unwrapped.sign_payload.hex() == VIEM_SIGN_PAYLOAD

    async def test_accepts_unregistered_access_key(self) -> None:
        intent = _intent()
        calls = _chain(intent)

        assert await _validate(intent, VIEM_PRE_AUTHORIZED_SIGNATURE) == ROOT.address.lower()

        verify = next(c for c in calls if c["to"] == pre_authorized.SIGNATURE_VERIFIER)
        assert verify["data"].startswith("0x" + pre_authorized.VERIFY_SELECTOR)
        assert VIEM_SIGN_PAYLOAD[2:] in verify["data"]
        assert _selectors(calls) == sorted(
            [GET_KEY_SELECTOR] * 2
            + [pre_authorized.IS_ADMIN_KEY_SELECTOR] * 2
            + [pre_authorized.VERIFY_SELECTOR]
        )

    async def test_accepts_registered_access_key_without_authorization(self) -> None:
        intent = _intent()
        calls = _chain(intent, key=(ACCESS.address, 2**63, False))
        # Signed by another root key: the registered key verifies on its own.
        signature = _wrap(root=OTHER)

        assert await _validate(intent, signature) == ROOT.address.lower()
        assert _selectors(calls) == [GET_KEY_SELECTOR]

    async def test_accepts_unexpired_authorization_with_witness(self) -> None:
        intent = _intent()
        calls = _chain(intent)
        expiry = int(time.time()) + 3600
        signature = _wrap(_authorization(expiry=expiry, witness=b"\x07" * 32))

        assert await _validate(intent, signature) == ROOT.address.lower()
        assert pre_authorized.IS_WITNESS_BURNED_SELECTOR in _selectors(calls)

    @pytest.mark.parametrize(
        ("signature", "chain"),
        [
            pytest.param(lambda: _wrap(root=OTHER), {}, id="root-signed-by-another-key"),
            pytest.param(
                lambda: _wrap(_authorization(chain_id=CHAIN + 1)), {}, id="other-chain-id"
            ),
            pytest.param(
                lambda: _wrap(_authorization(expiry=int(time.time()) - 60)), {}, id="expired"
            ),
            pytest.param(
                lambda: VIEM_PRE_AUTHORIZED_SIGNATURE,
                {"key": (ACCESS.address, 2**63, True)},
                id="registered-then-revoked",
            ),
            pytest.param(
                lambda: VIEM_PRE_AUTHORIZED_SIGNATURE,
                {"key": (ZERO, 0, True)},
                id="revoked",
            ),
            pytest.param(
                lambda: VIEM_PRE_AUTHORIZED_SIGNATURE,
                {"admin": {ROOT.address.lower(): False}},
                id="root-key-retired",
            ),
            pytest.param(
                lambda: VIEM_PRE_AUTHORIZED_SIGNATURE,
                {"admin": {ACCESS.address.lower(): False}},
                id="access-key-is-a-retired-root",
            ),
            pytest.param(
                lambda: _wrap(_authorization(witness=b"\x07" * 32)),
                {"burned": True},
                id="witness-burned",
            ),
            pytest.param(
                lambda: VIEM_PRE_AUTHORIZED_SIGNATURE,
                {"revert": pre_authorized.VERIFY_SELECTOR},
                id="reverted-read",
            ),
            pytest.param(
                lambda: VIEM_PRE_AUTHORIZED_SIGNATURE,
                {"revert": GET_KEY_SELECTOR},
                id="reverted-key-read",
            ),
            pytest.param(
                lambda: VIEM_PRE_AUTHORIZED_SIGNATURE,
                {"raw": {GET_KEY_SELECTOR: "0x01"}},
                id="malformed-key",
            ),
            pytest.param(
                lambda: VIEM_PRE_AUTHORIZED_SIGNATURE,
                {"raw": {pre_authorized.IS_ADMIN_KEY_SELECTOR: "0xzz"}},
                id="malformed-read",
            ),
        ],
    )
    async def test_rejects(self, signature: Any, chain: dict[str, Any]) -> None:
        intent = _intent()
        _chain(intent, **chain)
        with pytest.raises(VerificationError, match="Proof signature does not match source."):
            await _validate(intent, signature())

    @pytest.mark.parametrize(
        "signature",
        [
            pytest.param(lambda: _wrap(trailing=b"\x00"), id="trailing-bytes"),
            pytest.param(
                lambda: _wrap(_authorization() + [b""]), id="trailing-authorization-placeholder"
            ),
            pytest.param(lambda: _wrap(_authorization(is_admin=True)), id="admin-key"),
            pytest.param(lambda: _wrap(_authorization(key_type=1)), id="key-type-mismatch"),
            pytest.param(lambda: _wrap(_authorization(key_type=3)), id="configurable-key-type"),
            pytest.param(
                lambda: _wrap(keychain=sign_proof(ACCESS, **{**PROOF, "realm": "other"})),
                id="keychain-over-another-digest",
            ),
            pytest.param(lambda: _wrap(keychain=VIEM_SIGNATURE), id="not-a-keychain"),
            pytest.param(
                lambda: VIEM_PRE_AUTHORIZED_SIGNATURE[:-64] + "00" + "1165" * 16, id="truncated"
            ),
        ],
    )
    async def test_rejects_malformed_without_chain_reads(self, signature: Any) -> None:
        intent = _intent()
        calls = _chain(intent)
        with pytest.raises(VerificationError, match="Proof signature does not match source."):
            await _validate(intent, signature())
        # At most the registered-key lookup runs before the authorization is checked.
        assert set(_selectors(calls)) <= {GET_KEY_SELECTOR}

    async def test_rejects_keychain_for_another_account(self) -> None:
        intent = _intent()
        calls = _chain(intent)
        with pytest.raises(VerificationError, match="Proof signature does not match source."):
            await _validate(intent, VIEM_PRE_AUTHORIZED_SIGNATURE, account=OTHER.address)
        assert calls == []

    @pytest.mark.parametrize("fail", [pre_authorized.IS_ADMIN_KEY_SELECTOR, "block"])
    async def test_failed_read_is_an_internal_error(self, fail: str) -> None:
        intent = _intent()
        _chain(intent, fail=fail)
        with pytest.raises(InternalPaymentError):
            await _validate(intent, VIEM_PRE_AUTHORIZED_SIGNATURE)

    async def test_rpc_error_on_a_read_is_an_internal_error(self) -> None:
        intent = _intent()
        _chain(intent, rpc_error=pre_authorized.IS_ADMIN_KEY_SELECTOR)
        with pytest.raises(InternalPaymentError):
            await _validate(intent, VIEM_PRE_AUTHORIZED_SIGNATURE)

    def test_inner_signature_must_be_the_authorized_key(self) -> None:
        unwrapped = pre_authorized.unwrap(_wrap(_authorization(key=OTHER.address)))
        assert unwrapped is not None
        digest = proof_hash(**PROOF)
        assert not pre_authorized.is_signed_by_key(unwrapped, account=ROOT.address, digest=digest)


# A P256 envelope whose pre-hash flag is not 0 or 1: it parses, but does not encode back.
P256_NON_CANONICAL = b"\x01" + b"\x01" * 128 + b"\x02"
ROOT_BYTES = bytes.fromhex(ROOT.address[2:])


def _raw(body: Any) -> str:
    return "0x" + (rlp.encode(body) + pre_authorized.MAGIC).hex()


def _keychain() -> bytes:
    return bytes.fromhex(sign_proof(ACCESS, **PROOF)[2:])


def _signed(authorization: list[Any]) -> str:
    return _raw([_keychain(), [authorization, ROOT.sign_hash(keccak(rlp.encode(authorization)))]])


class TestUnwrap:
    """Only an exact TIP-1165 encoding unwraps."""

    @pytest.mark.parametrize(
        "signature",
        [
            pytest.param(lambda: "0xzz" + "1165" * 16, id="not-hex"),
            pytest.param(lambda: "1165" * 17, id="no-prefix"),
            pytest.param(lambda: _raw(b"abc"), id="not-a-list"),
            pytest.param(lambda: _raw([b"a", [], b"b"]), id="three-items"),
            pytest.param(lambda: _raw([_keychain(), [_authorization()]]), id="unsigned"),
            pytest.param(lambda: _raw([[], [_authorization(), b""]]), id="keychain-list"),
            pytest.param(
                lambda: _raw([b"\x04" + ROOT_BYTES + P256_NON_CANONICAL, [_authorization(), b""]]),
                id="non-canonical-keychain",
            ),
            pytest.param(
                lambda: _raw([_keychain(), [_authorization(), P256_NON_CANONICAL]]),
                id="non-canonical-root-signature",
            ),
            pytest.param(lambda: _signed(_authorization()[:2]), id="short-authorization"),
            pytest.param(
                lambda: _signed([b"\x00\x01", *_authorization()[1:]]), id="leading-zero-int"
            ),
            pytest.param(
                lambda: _signed([*_authorization()[:3], b"", b"", b"", b"", 2]), id="admin-2"
            ),
            pytest.param(lambda: _signed(_authorization(limits=b"\x01")), id="limits-not-list"),
            pytest.param(lambda: _signed(_authorization(limits=[[ROOT_BYTES]])), id="short-limit"),
            pytest.param(
                lambda: _signed(_authorization(limits=[[ROOT_BYTES, 1, b""]])), id="zero-period"
            ),
            pytest.param(lambda: _signed(_authorization(scopes=[[ROOT_BYTES]])), id="short-scope"),
            pytest.param(
                lambda: _signed(_authorization(scopes=[[ROOT_BYTES, [[b"\x01\x02\x03\x04"]]]])),
                id="short-rule",
            ),
            pytest.param(lambda: _signed(_authorization(witness=b"\x07" * 31)), id="short-witness"),
        ],
    )
    def test_rejects(self, signature: Any) -> None:
        assert pre_authorized.unwrap(signature()) is None

    def test_accepts_limit_period(self) -> None:
        unwrapped = pre_authorized.unwrap(_signed(_authorization(limits=[[ROOT_BYTES, 1, 60]])))
        assert unwrapped is not None
        assert unwrapped.limits == ((ROOT.address.lower(), 1),)

    def test_unverifiable_inner_signature(self) -> None:
        keychain = b"\x04" + ROOT_BYTES + b"\x01" + b"\x01" * 128 + b"\x00"
        authorization = _authorization(key_type=1)
        root = ROOT.sign_hash(keccak(rlp.encode(authorization)))
        unwrapped = pre_authorized.unwrap(_raw([keychain, [authorization, root]]))
        assert unwrapped is not None
        digest = proof_hash(**PROOF)
        assert not pre_authorized.is_signed_by_key(unwrapped, account=ROOT.address, digest=digest)


class TestIsRegistrable:
    """Stateless key authorization checks (viem ``isRegistrable``)."""

    @staticmethod
    def _registrable(**fields: Any) -> bool:
        unwrapped = pre_authorized.unwrap(_wrap(_authorization(**fields)))
        assert unwrapped is not None
        return pre_authorized.is_registrable(unwrapped, ROOT.address)

    def test_plain_authorization(self) -> None:
        assert self._registrable()
        assert self._registrable(account=ROOT.address)
        assert self._registrable(limits=[[bytes.fromhex(TIP20[2:]), 10]])
        assert self._registrable(
            scopes=[
                [
                    bytes.fromhex(TIP20[2:]),
                    [[bytes.fromhex("a9059cbb"), [bytes.fromhex(ACCESS.address[2:])]]],
                ]
            ]
        )
        assert self._registrable(scopes=[[bytes.fromhex("11" * 20), [[b"\x12\x34\x56\x78", []]]]])

    def test_unregistrable(self) -> None:
        token = bytes.fromhex(TIP20[2:])
        other = bytes.fromhex("11" * 20)
        transfer = bytes.fromhex("a9059cbb")
        recipient = bytes.fromhex(ACCESS.address[2:])
        assert not self._registrable(key=ZERO)
        assert not self._registrable(account=OTHER.address)
        assert not self._registrable(limits=[[token, 1], [token, 2]])
        assert not self._registrable(limits=[[token, 2**128]])
        assert not self._registrable(limits=[[token, 1]] * 257)
        assert not self._registrable(scopes=[[bytes(20), []]])
        assert not self._registrable(scopes=[[token, [[transfer, []], [transfer, []]]]])
        assert not self._registrable(scopes=[[token, [[b"\x01\x02", []]]]])
        assert not self._registrable(scopes=[[other, [[transfer, [recipient]]]]])
        assert not self._registrable(scopes=[[token, [[b"\x12\x34\x56\x78", [recipient]]]]])
        assert not self._registrable(scopes=[[token, [[transfer, [bytes(20)]]]]])
        assert not self._registrable(scopes=[[token, [[transfer, [recipient, recipient]]]]])
        many = [i.to_bytes(20, "big") for i in range(1, 66)]
        assert not self._registrable(scopes=[[token, [[transfer, many]]]])
        targets = [[i.to_bytes(20, "big"), []] for i in range(1, 66)]
        assert not self._registrable(scopes=targets)
        # 64 tokens of 3 rules of 64 recipients each exceed the transaction gas cap.
        recipients = [i.to_bytes(20, "big") for i in range(1, 65)]
        rules = [[bytes.fromhex(s), recipients] for s in ("a9059cbb", "095ea7b3", "95777d59")]
        heavy = [[bytes.fromhex("20c0") + i.to_bytes(18, "big"), rules] for i in range(1, 65)]
        assert self._registrable(scopes=heavy[:2])
        assert not self._registrable(scopes=heavy)

    def test_repeated_scope_target_does_not_decode(self) -> None:
        token = bytes.fromhex(TIP20[2:])
        signature = _wrap(_authorization(scopes=[[token, []], [token, []]]))
        assert pre_authorized.unwrap(signature) is None


def test_unwrap_declines_deeply_nested_rlp() -> None:
    body = b"\xc0"
    for _ in range(5000):
        size = len(body)
        if size < 56:
            body = bytes([0xC0 + size]) + body
        else:
            length = size.to_bytes((size.bit_length() + 7) // 8, "big")
            body = bytes([0xF7 + len(length)]) + length + body
    signature = "0x" + (body + pre_authorized.MAGIC).hex()
    assert pre_authorized.unwrap(signature) is None
