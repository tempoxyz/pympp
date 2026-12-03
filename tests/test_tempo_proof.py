"""Zero-amount Tempo proof credentials and `supportedModes`, as mppx."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from eth_abi.abi import encode
from eth_account.messages import encode_typed_data
from eth_hash.auto import keccak
from pydantic import ValidationError

from mpp import Challenge
from mpp.errors import CredentialReplayedError, VerificationError
from mpp.methods.tempo import PATH_USD, TempoAccount
from mpp.methods.tempo import server as tempo_server
from mpp.methods.tempo._proof import (
    proof_hash,
    proof_source,
    recover_proof_signer,
    sign_proof,
    typed_data,
)
from mpp.methods.tempo.client import TransactionError, _tempo_method
from mpp.methods.tempo.intents import ACCOUNT_KEYCHAIN, GET_KEY_SELECTOR, ChargeIntent
from mpp.methods.tempo.schemas import ChargeInput
from mpp.server import Mpp
from mpp.server.http import PaymentVerified
from mpp.store import MemoryStore
from tests import challenge, challenges, http_request, make_credential

ROOT_KEY = "0x" + "11" * 32
ACCESS_KEY = "0x" + "22" * 32
OTHER_KEY = "0x" + "33" * 32
CHAIN = 42431
CHALLENGE_ID = "kM9xPqWvT2nJrHsY4aDfEb"
REALM = "api.example.com"
RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
ROOT = TempoAccount.from_key(ROOT_KEY)
ACCESS = TempoAccount.from_key(ACCESS_KEY)
OTHER = TempoAccount.from_key(OTHER_KEY)

# Computed with viem 2.57.1 (mppx's pinned version) from mppx's
# src/tempo/internal/proof.ts typedData({account: ROOT.address, chainId: CHAIN,
# challengeId: CHALLENGE_ID, realm: REALM}): hashTypedData, then signTypedData by
# privateKeyToAccount(ROOT_KEY), and by viem/tempo
# Account.fromSecp256k1(ACCESS_KEY, {access: ROOT.address}) (a Keychain V2 envelope).
VIEM_PROOF_HASH = "0x2db9f3ad46355ef4479f0b322396221c624618117d42cfa3ddcce707682ab155"
VIEM_SIGNATURE = (
    "0x3baf02ba159042829a9bcaa17774cecb25b0194cccff0dd076db7474befcaa2b"
    "26592fc409ed59c24888f9d3b276debe61696c86793e9a35632cbff79c3496d01c"
)
VIEM_KEYCHAIN_SIGNATURE = (
    "0x0419e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
    "a64ad10a15b8ed2c208c147daf58f5ec3989b4de18173565f10d3acad84fc1cf"
    "3ccc20181099d57723b7b9f9ed3821442c44f641e0eb4e8a4f2965d15be9e8621c"
)
PROOF = {"account": ROOT.address, "chain_id": CHAIN, "challenge_id": CHALLENGE_ID, "realm": REALM}


def _expires(seconds: int = 3600) -> str:
    return (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def _request(amount: str = "0", **details: Any) -> dict[str, Any]:
    return {
        "amount": amount,
        "currency": PATH_USD,
        "recipient": RECIPIENT,
        "methodDetails": {"chainId": CHAIN, **details},
    }


def _challenge(amount: str = "0", **details: Any) -> Challenge:
    return Challenge(
        id=CHALLENGE_ID,
        method="tempo",
        intent="charge",
        realm=REALM,
        request=_request(amount, **details),
        expires=_expires(),
    )


def _proof_credential(
    signature: str, source: str | None = proof_source(ROOT.address, CHAIN), **kwargs: Any
) -> Any:
    return make_credential(
        {"type": "proof", "signature": signature},
        challenge_id=CHALLENGE_ID,
        realm=REALM,
        source=source,
        expires=_expires(),
        **kwargs,
    )


def _intent(**kwargs: Any) -> ChargeIntent:
    return ChargeIntent(chain_id=CHAIN, rpc_url="https://rpc.test", **kwargs)


def _keychain_rpc(intent: ChargeIntent, *, expiry: int, revoked: bool = False) -> list[dict]:
    """Answer the intent's AccountKeychain `getKey` lookups; returns the eth_calls made."""
    calls: list[dict] = []

    async def post(url: str, *, json: dict) -> httpx.Response:
        if json["method"] == "eth_chainId":
            result = hex(CHAIN)
        else:
            assert json["method"] == "eth_call"
            calls.append(json["params"][0])
            words = encode(
                ["uint8", "address", "uint64", "bool", "bool"],
                [0, ACCESS.address, expiry, False, revoked],
            )
            result = "0x" + words.hex()
        request = httpx.Request("POST", url)
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": 1, "result": result}, request=request
        )

    intent._http_client = AsyncMock(post=AsyncMock(side_effect=post))
    return calls


class TestProofTypedData:
    """pympp signs the exact EIP-712 typed data mppx's proof.ts defines."""

    def test_typed_data_reproduces_mppx(self) -> None:
        assert typed_data(**PROOF) == {
            "domain": {"name": "MPP", "version": "3", "chainId": CHAIN},
            "types": {
                "Proof": [
                    {"name": "account", "type": "address"},
                    {"name": "challengeId", "type": "string"},
                    {"name": "realm", "type": "string"},
                ]
            },
            "primaryType": "Proof",
            "message": {"account": ROOT.address, "challengeId": CHALLENGE_ID, "realm": REALM},
        }

    def test_hash_matches_viem_and_eth_account(self) -> None:
        data = typed_data(**PROOF)
        domain_type = [
            {"name": "name", "type": "string"},
            {"name": "version", "type": "string"},
            {"name": "chainId", "type": "uint256"},
        ]
        signable = encode_typed_data(
            full_message={**data, "types": {**data["types"], "EIP712Domain": domain_type}}
        )
        eth_account_hash = keccak(b"\x19" + signable.version + signable.header + signable.body)
        assert "0x" + proof_hash(**PROOF).hex() == VIEM_PROOF_HASH
        assert "0x" + eth_account_hash.hex() == VIEM_PROOF_HASH

    def test_signatures_match_viem(self) -> None:
        assert sign_proof(ROOT, **PROOF) == VIEM_SIGNATURE
        assert sign_proof(ACCESS, **PROOF) == VIEM_KEYCHAIN_SIGNATURE

    def test_recovers_viem_signatures(self) -> None:
        digest = bytes.fromhex(VIEM_PROOF_HASH[2:])
        plain = recover_proof_signer(VIEM_SIGNATURE, account=ROOT.address, digest=digest)
        keychain = recover_proof_signer(
            VIEM_KEYCHAIN_SIGNATURE, account=ROOT.address, digest=digest
        )
        assert plain is not None and (plain.address, plain.keychain) == (ROOT.address, False)
        assert keychain is not None
        assert (keychain.address, keychain.keychain) == (ACCESS.address, True)
        # A Keychain envelope must name the proof's account as its user.
        assert (
            recover_proof_signer(VIEM_KEYCHAIN_SIGNATURE, account=OTHER.address, digest=digest)
            is None
        )

    def test_recovers_keychain_v1(self) -> None:
        digest = proof_hash(**PROOF)
        v1 = "0x03" + ROOT.address[2:].lower() + ACCESS.sign_hash(digest).hex()
        signer = recover_proof_signer(v1, account=ROOT.address, digest=digest)
        assert signer is not None and (signer.address, signer.keychain) == (ACCESS.address, True)


class TestZeroAmountClient:
    """Zero-amount charges are paid with a proof, not a transaction (mppx client/Charge.ts)."""

    async def test_signs_proof_without_transaction(self) -> None:
        method = _tempo_method(account=ROOT, chain_id=CHAIN)
        build = AsyncMock(side_effect=AssertionError("no transaction for a zero amount"))
        with patch.object(method, "_build_tempo_transfer", build):
            credential = await method.create_credential(_challenge())

        assert credential.payload == {"type": "proof", "signature": VIEM_SIGNATURE}
        assert credential.source == f"did:pkh:eip155:{CHAIN}:{ROOT.address}"

    async def test_access_key_signs_keychain_proof_for_root(self) -> None:
        method = _tempo_method(account=ACCESS, chain_id=CHAIN, root_account=ROOT.address)
        credential = await method.create_credential(_challenge())

        assert credential.payload == {"type": "proof", "signature": VIEM_KEYCHAIN_SIGNATURE}
        assert credential.source == f"did:pkh:eip155:{CHAIN}:{ROOT.address}"

    async def test_mode_does_not_apply_to_zero_amount(self) -> None:
        method = _tempo_method(account=ROOT, chain_id=CHAIN, mode="push")
        credential = await method.create_credential(_challenge(supportedModes=["pull"]))
        assert credential.payload["type"] == "proof"


class TestProofVerification:
    """The server verifies proofs as mppx's server/Charge.ts does."""

    async def test_valid_proof(self) -> None:
        intent = _intent()
        credential = _proof_credential(VIEM_SIGNATURE)

        validation = await intent.validate(credential, _request())
        receipt = await intent.broadcast(credential, _request())

        assert validation.payer == ROOT.address.lower()
        assert validation.details == {"mode": "proof", "payer_verified": True}
        assert receipt.reference == CHALLENGE_ID
        assert receipt.payer == ROOT.address.lower()

    async def test_proof_requires_zero_amount(self) -> None:
        with pytest.raises(VerificationError, match="only valid for zero-amount"):
            await _intent().validate(_proof_credential(VIEM_SIGNATURE), _request("1000"))

    @pytest.mark.parametrize(
        "payload",
        [{"type": "hash", "hash": "0x" + "ab" * 32}, {"type": "transaction", "signature": "0x76"}],
    )
    async def test_zero_amount_requires_proof(self, payload: dict) -> None:
        credential = make_credential(payload, CHALLENGE_ID, REALM, expires=_expires())
        with pytest.raises(VerificationError, match="require a proof credential"):
            await _intent().broadcast(credential, _request())

    @pytest.mark.parametrize(
        ("source", "match"),
        [
            (None, "must include a source"),
            (proof_source(ROOT.address, 4217), "source is invalid"),
            ("did:pkh:eip155:42431:0xnot-an-address", "source is invalid"),
        ],
    )
    async def test_invalid_source(self, source: str | None, match: str) -> None:
        with pytest.raises(VerificationError, match=match):
            await _intent().validate(_proof_credential(VIEM_SIGNATURE, source=source), _request())

    async def test_proof_is_bound_to_challenge_and_realm(self) -> None:
        intent = _intent()
        _keychain_rpc(intent, expiry=0)
        other_realm = sign_proof(ROOT, **{**PROOF, "realm": "other.example"})
        other_id = sign_proof(ROOT, **{**PROOF, "challenge_id": "other"})
        for signature in (other_realm, other_id):
            with pytest.raises(VerificationError, match="does not match source"):
                await intent.validate(_proof_credential(signature), _request())

    async def test_proof_for_another_account_is_rejected(self) -> None:
        intent = _intent()
        calls = _keychain_rpc(intent, expiry=0)
        # Signed by ROOT but claiming OTHER as the payer.
        signature = sign_proof(ROOT, **{**PROOF, "account": OTHER.address})
        with pytest.raises(VerificationError, match="does not match source"):
            await intent.validate(
                _proof_credential(signature, source=proof_source(OTHER.address, CHAIN)), _request()
            )
        # The signer is looked up as one of OTHER's access keys, and isn't one.
        assert len(calls) == 1

    async def test_keychain_for_another_account_is_rejected(self) -> None:
        intent = _intent()
        calls = _keychain_rpc(intent, expiry=2**63)
        signature = sign_proof(ACCESS, **{**PROOF, "account": OTHER.address})
        with pytest.raises(VerificationError, match="does not match source"):
            await intent.validate(_proof_credential(signature), _request())
        assert calls == []

    @pytest.mark.parametrize("keychain", [True, False], ids=["keychain-v2", "bare"])
    async def test_active_access_key(self, keychain: bool) -> None:
        intent = _intent()
        calls = _keychain_rpc(intent, expiry=2**63)
        digest = proof_hash(**PROOF)
        signature = VIEM_KEYCHAIN_SIGNATURE if keychain else "0x" + ACCESS.sign_hash(digest).hex()

        validation = await intent.validate(_proof_credential(signature), _request())

        assert validation.payer == ROOT.address.lower()
        [call] = calls
        assert call["to"] == ACCOUNT_KEYCHAIN
        assert call["data"] == (
            "0x"
            + GET_KEY_SELECTOR
            + ROOT.address[2:].lower().zfill(64)
            + ACCESS.address[2:].lower().zfill(64)
        )

    @pytest.mark.parametrize(("expiry", "revoked"), [(2**63, True), (1, False), (0, False)])
    async def test_inactive_access_key(self, expiry: int, revoked: bool) -> None:
        intent = _intent()
        _keychain_rpc(intent, expiry=expiry, revoked=revoked)
        with pytest.raises(VerificationError, match="does not match source"):
            await intent.validate(_proof_credential(VIEM_KEYCHAIN_SIGNATURE), _request())

    async def test_configured_store_claims_proof_once(self) -> None:
        store = MemoryStore()
        intent = _intent(store=store)
        credential = _proof_credential(VIEM_SIGNATURE)

        await intent.broadcast(credential, _request())

        assert await store.get(f"mppx:charge:proof:{CHALLENGE_ID}") is not None
        with pytest.raises(CredentialReplayedError, match="already been used"):
            await intent.validate(credential, _request())
        with pytest.raises(CredentialReplayedError, match="already been used"):
            await intent.broadcast(credential, _request())

    async def test_proof_claimed_by_session_bootstrap_is_not_reused(self) -> None:
        from mpp.methods.tempo.session.server._bootstrap import (
            _claim_proof,  # pyright: ignore[reportPrivateUsage]
        )

        store = MemoryStore()
        intent = _intent(store=store)
        credential = _proof_credential(VIEM_SIGNATURE)
        assert credential.challenge.expires is not None

        assert await _claim_proof(store, CHALLENGE_ID, credential.challenge.expires)
        with pytest.raises(CredentialReplayedError, match="already been used"):
            await intent.validate(credential, _request())

    async def test_proof_claim_outlives_challenge_expiry(self) -> None:
        from mpp.methods.tempo.intents import _PROOF_CLAIM_GRACE

        store = MemoryStore()
        intent = _intent(store=store)
        credential = _proof_credential(VIEM_SIGNATURE)

        await intent.broadcast(credential, _request())

        deadline = store._expiry_deadlines[f"mppx:charge:proof:{CHALLENGE_ID}"]
        expires = datetime.fromisoformat(credential.challenge.expires.replace("Z", "+00:00"))
        assert deadline == expires.timestamp() + _PROOF_CLAIM_GRACE

    async def test_without_store_proof_stays_reusable(self) -> None:
        # As mppx: replay protection for proofs needs an explicitly configured store.
        intent = _intent()
        credential = _proof_credential(VIEM_SIGNATURE)
        await intent.broadcast(credential, _request())
        await intent.broadcast(credential, _request())

    async def test_mpp_round_trip_with_shared_store(self) -> None:
        server = Mpp(
            methods=tempo_server.charge(
                recipient=RECIPIENT,
                chain_id=CHAIN,
                rpc_url="https://rpc.test",
                currencies=[PATH_USD],
            ),
            realm=REALM,
            secret_key="test-secret",
            store=MemoryStore(),
        )
        handler = server.charge(amount="0")
        issued = challenge(await handler(http_request()))
        assert issued.request["amount"] == "0"

        method = _tempo_method(account=ROOT, chain_id=CHAIN)
        credential = await method.create_credential(issued)
        authorization = credential.to_authorization()
        paid = await handler(http_request(authorization))

        assert isinstance(paid, PaymentVerified)
        assert paid.receipt.reference == issued.id
        assert paid.receipt.payer == ROOT.address.lower()
        replayed = await handler(http_request(authorization))
        assert not isinstance(replayed, PaymentVerified)
        assert b"already been used" in replayed.challenge.body


class TestSupportedModes:
    """`methodDetails.supportedModes` (mppx Methods.ts) picks push or pull."""

    def test_charge_input_serializes_supported_modes(self) -> None:
        wire = ChargeInput(
            amount="1", currency=PATH_USD, recipient=RECIPIENT, supportedModes=["push"]
        ).model_dump()
        assert wire["methodDetails"] == {"supportedModes": ["push"]}
        with pytest.raises(ValidationError):
            ChargeInput(amount="1", currency=PATH_USD, recipient=RECIPIENT, supportedModes=[])

    async def test_server_advertises_supported_modes(self) -> None:
        server = Mpp(
            methods=tempo_server.charge(
                recipient=RECIPIENT,
                chain_id=CHAIN,
                rpc_url="https://rpc.test",
                currencies=[PATH_USD],
                supported_modes=["push"],
            ),
            realm=REALM,
            secret_key="test-secret",
        )
        default = challenge(await server.charge(amount="1")(http_request()))
        route = challenge(
            await server.charge(amount="1", supported_modes=["pull", "push"])(http_request())
        )
        assert default.request["methodDetails"]["supportedModes"] == ["push"]
        assert route.request["methodDetails"]["supportedModes"] == ["pull", "push"]

    @pytest.mark.parametrize("modes", [[], "push", ["fast"]])
    def test_server_rejects_invalid_supported_modes(self, modes: Any) -> None:
        with pytest.raises(ValueError, match="supported_modes|mode"):
            tempo_server.charge(recipient=RECIPIENT, supported_modes=modes)

    async def test_push_only_sponsored_challenge_skips_lifetime_floor(self) -> None:
        server = Mpp(
            methods=tempo_server.charge(
                recipient=RECIPIENT,
                chain_id=CHAIN,
                rpc_url="https://rpc.test",
                currencies=[PATH_USD],
                fee_payer=OTHER,
            ),
            realm=REALM,
            secret_key="test-secret",
        )
        expires = (datetime.now(UTC) + timedelta(seconds=5)).isoformat()
        for options in ({"amount": "0"}, {"amount": "1", "supported_modes": ["push"]}):
            result = await server.charge(fee_payer=True, expires=expires, **options)(http_request())
            assert challenges(result)

    @pytest.mark.parametrize(
        ("modes", "payload", "match"),
        [
            (["push"], {"type": "transaction", "signature": "0x76"}, "Transaction credentials"),
            (["pull"], {"type": "hash", "hash": "0x" + "ab" * 32}, "Hash credentials"),
        ],
    )
    async def test_server_rejects_unsupported_mode(
        self, modes: list[str], payload: dict, match: str
    ) -> None:
        credential = make_credential(payload, CHALLENGE_ID, REALM, expires=_expires())
        with pytest.raises(VerificationError, match=match):
            await _intent().validate(credential, _request("1000", supportedModes=modes))

    @staticmethod
    def _push_rpc(status: str = "0x1") -> AsyncMock:
        async def rpc(url: str, method: str, params: list[Any], **_: Any) -> Any:
            assert (method, params) == ("eth_sendRawTransactionSync", ["0x76signed"])
            return {"transactionHash": "0x" + "cd" * 32, "status": status}

        return AsyncMock(side_effect=rpc)

    @pytest.mark.parametrize(
        ("mode", "details"),
        [(None, {"supportedModes": ["push"]}), ("push", {})],
        ids=["push-only-challenge", "explicit-push"],
    )
    async def test_client_pushes(self, mode: Any, details: dict) -> None:
        method = _tempo_method(account=ROOT, chain_id=CHAIN, mode=mode)
        build = AsyncMock(return_value=("0x76signed", CHAIN))
        with (
            patch.object(method, "_build_tempo_transfer", build),
            patch("mpp.methods.tempo.client._rpc_call", self._push_rpc()),
        ):
            credential = await method.create_credential(_challenge("1000", **details))

        assert credential.payload == {"type": "hash", "hash": "0x" + "cd" * 32}
        assert credential.source == f"did:pkh:eip155:{CHAIN}:{ROOT.address}"
        # The client pays its own fees when it broadcasts.
        assert build.await_args is not None
        assert build.await_args.kwargs["awaiting_fee_payer"] is False

    @pytest.mark.parametrize(
        ("mode", "modes"), [(None, ["push"]), ("push", ["push", "pull"])], ids=["push-only", "push"]
    )
    async def test_client_refuses_to_push_a_sponsored_charge(
        self, mode: Any, modes: list[str]
    ) -> None:
        method = _tempo_method(account=ROOT, chain_id=CHAIN, mode=mode)
        build = AsyncMock(return_value=("0x76signed", CHAIN))
        with patch.object(method, "_build_tempo_transfer", build), pytest.raises(ValueError):
            await method.create_credential(_challenge("1000", supportedModes=modes, feePayer=True))
        build.assert_not_awaited()

    @pytest.mark.parametrize("amount", ["0", "00"])
    def test_client_selects_a_zero_amount_sponsored_charge(self, amount: str) -> None:
        method = _tempo_method(account=ROOT, chain_id=CHAIN, mode="push")
        assert method.can_handle_challenge(
            _challenge(amount, supportedModes=["push"], feePayer=True)
        )
        assert not method.can_handle_challenge(
            _challenge("1000", supportedModes=["push"], feePayer=True)
        )

    def test_client_selects_a_sponsored_push_only_charge_its_zone_may_pay(self) -> None:
        from mpp.methods.tempo.client import Zone

        zone = Zone(rpc_url="https://zone.test", chain_id=1_424_310_003)
        method = _tempo_method(account=ROOT, chain_id=CHAIN, zone=zone)
        sponsored = {"supportedModes": ["push"], "feePayer": True}
        assert method.can_handle_challenge(_challenge("1000", zones=True, **sponsored))
        assert not method.can_handle_challenge(_challenge("1000", **sponsored))

    def test_client_checks_a_zone_charge_against_its_rpc_chain_once_read(self) -> None:
        from mpp.methods.tempo.client import Zone

        zone = Zone(rpc_url="https://zone.test", chain_id=1_424_310_003)
        method = _tempo_method(account=ROOT, rpc_url="https://rpc.test", zone=zone)
        challenge = _challenge("1000", zones=True, supportedModes=["push"], feePayer=True)
        del challenge.request["methodDetails"]["chainId"]
        # The RPC's chain isn't read yet: the offer counts, and paying checks the parent chain.
        assert method.can_handle_challenge(challenge)
        method._cached_chain_ids["https://rpc.test"] = 4_217  # pyright: ignore[reportPrivateUsage]
        assert not method.can_handle_challenge(challenge)
        method._cached_chain_ids["https://rpc.test"] = CHAIN  # pyright: ignore[reportPrivateUsage]
        assert method.can_handle_challenge(challenge)

    def test_client_counts_a_zone_allowlist_until_it_knows_its_zone_id(self) -> None:
        from mpp.methods.tempo import _zone as _zones
        from mpp.methods.tempo.client import Zone

        zone = Zone(rpc_url="https://zone.test")
        method = _tempo_method(account=ROOT, chain_id=CHAIN, zone=zone)
        zone_id = _zones.id_from_chain_id(1_424_310_003)
        sponsored = {"supportedModes": ["push"], "feePayer": True}
        listed = _challenge("1000", zones=[zone_id], **sponsored)
        other = _challenge("1000", zones=[zone_id + 1], **sponsored)
        # The Zone's ID is unknown until a Zone payment reads it, so any allowlist counts.
        assert method.can_handle_challenge(listed)
        assert method.can_handle_challenge(other)
        # Once the Zone's chain ID is read, the allowlist is checked against its ID.
        method._zone_chain_id = 1_424_310_003  # pyright: ignore[reportPrivateUsage]
        assert method.can_handle_challenge(listed)
        assert not method.can_handle_challenge(other)

    def test_client_waives_zone_settlement_window_only_for_a_matching_withdrawal(self) -> None:
        from mpp.methods.tempo import _zone as _zones
        from mpp.methods.tempo.client import (
            Zone,
            _zone_terms,
            _zone_withdrawal_key,
            _ZoneSend,
        )

        zone = Zone(rpc_url="https://zone.test", chain_id=1_424_310_003)
        zone_id = _zones.id_from_chain_id(1_424_310_003)
        method = _tempo_method(account=ROOT, chain_id=CHAIN, zone=zone)
        sponsored = {"zones": True, "supportedModes": ["push"], "feePayer": True}
        soon = dataclasses.replace(_challenge("1000", **sponsored), expires=_expires(1))
        other = _challenge("2000", **sponsored)
        task: Any = object()
        method._zone_withdrawals[_zone_withdrawal_key(other)] = (
            task,
            _ZoneSend(challenge=other, terms=_zone_terms(other, zone_id)),
        )
        # A withdrawal for other terms doesn't let a short-lived offer through.
        assert not method.can_handle_challenge(soon)
        # One for this Challenge does: creation resumes it instead of withdrawing again.
        method._zone_withdrawals[_zone_withdrawal_key(soon)] = (task, _ZoneSend(challenge=soon))
        assert method.can_handle_challenge(soon)

    def test_client_waives_zone_settlement_window_not_for_another_callers_withdrawal(
        self,
    ) -> None:
        from mpp.methods.tempo import _zone as _zones
        from mpp.methods.tempo.client import (
            Zone,
            _zone_terms,
            _zone_withdrawal_key,
            _ZoneSend,
        )

        zone = Zone(rpc_url="https://zone.test", chain_id=1_424_310_003)
        zone_id = _zones.id_from_chain_id(1_424_310_003)
        method = _tempo_method(account=ROOT, chain_id=CHAIN, zone=zone)
        sponsored = {"zones": True, "supportedModes": ["push"], "feePayer": True}
        soon = dataclasses.replace(_challenge("1000", **sponsored), expires=_expires(1))
        earlier = _challenge("1000", **sponsored)
        origin = "https://api.example.com"
        awaited = True
        task: Any = object()
        method._zone_withdrawals[_zone_withdrawal_key(earlier)] = (
            task,
            _ZoneSend(
                challenge=earlier,
                origin=origin,
                terms=_zone_terms(earlier, zone_id),
                wanted=lambda: awaited,
            ),
        )
        # Another caller still awaits it, so creation would refuse to resume it: the
        # short-lived offer is skipped for one this client can pay.
        assert not method.can_handle_challenge(soon, origin=origin)
        # Once nobody awaits it, a retry with the same terms from its origin resumes it.
        awaited = False
        assert method.can_handle_challenge(soon, origin=origin)
        # Creation never resumes it from another or an unknown origin.
        assert not method.can_handle_challenge(soon, origin="https://other.example.com")
        assert not method.can_handle_challenge(soon)

    @pytest.mark.parametrize(
        ("zone_chain_id", "zones", "expires"),
        [
            (1_424_310_003, [4], _expires()),
            (421_700_003, True, _expires()),
            (1_424_310_003, True, None),
            (1_424_310_003, True, _expires(1)),
        ],
        ids=["zone-not-accepted", "other-parent-chain", "no-expiry", "expires-before-settling"],
    )
    def test_client_skips_a_sponsored_push_only_charge_its_zone_cannot_pay(
        self, zone_chain_id: int, zones: Any, expires: str | None
    ) -> None:
        from mpp.methods.tempo.client import Zone

        zone = Zone(rpc_url="https://zone.test", chain_id=zone_chain_id)
        method = _tempo_method(account=ROOT, chain_id=CHAIN, zone=zone)
        challenge = _challenge("1000", zones=zones, supportedModes=["push"], feePayer=True)
        challenge = dataclasses.replace(challenge, expires=expires)
        assert not method.can_handle_challenge(challenge)

    @pytest.mark.parametrize(
        ("mode", "request_fields", "details"),
        [
            (None, {}, {"memo": "0x" + "ab" * 32}),
            (None, {"externalId": 5}, {}),
            (None, {}, {"splits": [{"amount": "1", "recipient": RECIPIENT}]}),
            ("pull", {}, {}),
        ],
        ids=["server-memo", "malformed-request", "splits", "pull-client"],
    )
    def test_client_skips_a_zone_charge_its_zone_cannot_push(
        self, mode: Any, request_fields: dict, details: dict
    ) -> None:
        from mpp.methods.tempo.client import Zone

        zone = Zone(rpc_url="https://zone.test", chain_id=1_424_310_003)
        method = _tempo_method(account=ROOT, chain_id=CHAIN, zone=zone, mode=mode)
        offer = _challenge("1000", zones=True, supportedModes=["push"], feePayer=True)
        assert (mode == "pull") or method.can_handle_challenge(offer)
        challenge = _challenge(
            "1000", zones=True, supportedModes=["push"], feePayer=True, **details
        )
        challenge = dataclasses.replace(challenge, request={**challenge.request, **request_fields})
        assert not method.can_handle_challenge(challenge)

    def test_client_skips_a_zone_whose_chain_id_names_no_zone(self) -> None:
        from mpp.methods.tempo.client import Zone

        zone = Zone(rpc_url="https://zone.test", chain_id=CHAIN)
        method = _tempo_method(account=ROOT, chain_id=CHAIN, zone=zone)
        challenge = _challenge("1000", zones=True, supportedModes=["push"], feePayer=True)
        assert not method.can_handle_challenge(challenge)

    @pytest.mark.parametrize(
        ("zone_chain_id", "chain_id", "payable"),
        [
            (1_424_310_003, CHAIN, True),
            (421_700_003, CHAIN, False),
            (421_700_003, None, True),
            (1_424_310_003, None, True),
        ],
        ids=["challenge-chain", "other-challenge-chain", "default-chain", "unread-rpc-chain"],
    )
    def test_client_matches_a_zone_to_the_chain_an_rpc_pinned_client_pays_on(
        self, zone_chain_id: int, chain_id: int | None, payable: bool
    ) -> None:
        from mpp.methods.tempo.client import Zone

        # A custom rpc_url without a chain ID pins a chain only its RPC reports, so the
        # Zone's parent chain is matched against the challenge's chain; until the RPC is
        # read, a challenge without one leaves the check to credential creation.
        zone = Zone(rpc_url="https://zone.test", chain_id=zone_chain_id)
        method = _tempo_method(account=ROOT, rpc_url="https://rpc.test", zone=zone)
        challenge = _challenge("1000", zones=True, supportedModes=["push"], feePayer=True)
        if chain_id is None:
            details = {
                k: v for k, v in challenge.request["methodDetails"].items() if k != "chainId"
            }
            challenge = dataclasses.replace(
                challenge, request={**challenge.request, "methodDetails": details}
            )
        assert method.can_handle_challenge(challenge) is payable

    def test_client_waives_zone_settlement_window_not_for_unreadable_terms(self) -> None:
        from mpp.methods.tempo.client import Zone

        zone = Zone(rpc_url="https://zone.test", chain_id=1_424_310_003)
        method = _tempo_method(account=ROOT, chain_id=CHAIN, zone=zone)
        challenge = _challenge("1000", zones=True, supportedModes=["push"], feePayer=True)
        opaque: Any = ["not", "a", "mapping"]
        unreadable = dataclasses.replace(challenge, opaque=opaque)
        # No kept withdrawal can match terms that can't be read, so only the window counts.
        assert method.can_handle_challenge(unreadable)
        assert not method.can_handle_challenge(dataclasses.replace(unreadable, expires=_expires(1)))

    def test_client_pays_a_malformed_amount_by_its_mode(self) -> None:
        method = _tempo_method(account=ROOT, chain_id=CHAIN, mode="pull")
        zero = _challenge("0", supportedModes=["push"])
        assert method.can_handle_challenge(zero)
        # Only a zero amount is paid with a proof whatever the modes.
        malformed = dataclasses.replace(zero, request={**zero.request, "amount": "zero"})
        assert not method.can_handle_challenge(malformed)

    @pytest.mark.parametrize(
        "details",
        [
            {"splits": [{"amount": "1", "recipient": RECIPIENT}] * 11},
            {"feePayer": "true"},
            {"feePayer": 1},
        ],
        ids=["eleven-splits", "string-fee-payer", "int-fee-payer"],
    )
    async def test_client_refuses_details_the_server_refuses(self, details: dict) -> None:
        method = _tempo_method(account=ROOT, chain_id=CHAIN, mode="push")
        challenge = _challenge("1000", **details)
        assert not method.can_handle_challenge(challenge)
        build = AsyncMock(return_value=("0x76signed", CHAIN))
        with patch.object(method, "_build_tempo_transfer", build), pytest.raises(ValueError):
            await method.create_credential(challenge)
        build.assert_not_awaited()

    async def test_client_pays_an_empty_split_list_as_unsplit(self) -> None:
        # An earlier release issued unsplit charges with an empty splits list.
        method = _tempo_method(account=ROOT, chain_id=CHAIN, mode="pull")
        challenge = _challenge("1000", splits=[])
        assert method.can_handle_challenge(challenge)
        build = AsyncMock(return_value=("0x76signed", CHAIN))
        with patch.object(method, "_build_tempo_transfer", build):
            await method.create_credential(challenge)
        build.assert_awaited_once()
        assert build.await_args is not None
        assert not build.await_args.kwargs.get("splits")

    def test_charge_input_refuses_more_than_max_splits(self) -> None:
        split = {"amount": "1", "recipient": RECIPIENT}
        fields = {"amount": "100", "currency": PATH_USD, "recipient": RECIPIENT}
        with pytest.raises(ValidationError, match="name at most 10"):
            ChargeInput.model_validate({**fields, "splits": [split] * 11})
        wire = ChargeInput.model_validate({**fields, "splits": [split] * 10}).model_dump()
        assert len(wire["methodDetails"]["splits"]) == 10

    def test_a_push_only_route_offers_no_fee_payer(self) -> None:
        wire = ChargeInput(
            amount="1",
            currency=PATH_USD,
            recipient=RECIPIENT,
            supportedModes=["push"],
            feePayer=True,
        ).model_dump()
        assert wire["methodDetails"] == {"supportedModes": ["push"]}
        sponsored = ChargeInput(
            amount="1", currency=PATH_USD, recipient=RECIPIENT, feePayer=True
        ).model_dump()
        assert sponsored["methodDetails"] == {"feePayer": True}

    async def test_a_push_only_route_with_a_remote_fee_payer_is_issued_unsponsored(self) -> None:
        server = Mpp(
            methods=tempo_server.charge(
                recipient=RECIPIENT,
                chain_id=CHAIN,
                rpc_url="https://rpc.test",
                currencies=[PATH_USD],
                supported_modes=["push"],
                fee_payer="https://fee-payer.test",
            ),
            realm=REALM,
            secret_key="test-secret",
        )
        issued = challenge(await server.charge(amount="1")(http_request()))
        assert "feePayer" not in issued.request["methodDetails"]
        assert _tempo_method(account=ROOT, chain_id=CHAIN).can_handle_challenge(issued)

    def test_issuable_charge_request(self) -> None:
        from mpp.methods.tempo.schemas import issuable_charge_request

        assert issuable_charge_request(_request("1000", splits=[]))["methodDetails"] == {
            "chainId": CHAIN
        }
        push_only = _request("1000", supportedModes=["push"], feePayer=True)
        assert issuable_charge_request(push_only)["methodDetails"] == {
            "chainId": CHAIN,
            "supportedModes": ["push"],
        }
        sponsored = _request("1000", supportedModes=["pull"], feePayer=True)
        assert issuable_charge_request(sponsored) == sponsored
        # A sponsored charge never offers push, whose hash credentials it refuses.
        for modes in ({}, {"supportedModes": ["push", "pull"]}):
            assert issuable_charge_request(_request("1000", feePayer=True, **modes)) == sponsored
        # A Zone withdrawal travels under push, and a zero amount is paid with a proof.
        zones = _request("1000", feePayer=True, zones=True)
        assert issuable_charge_request(zones) == zones
        zero = _request("0", feePayer=True)
        assert issuable_charge_request(zero) == zero
        # Zone credentials are refused for a split charge, so a sponsored one offers no push.
        split = [{"amount": "1", "recipient": RECIPIENT}]
        assert issuable_charge_request(
            _request("1000", feePayer=True, zones=True, splits=split)
        ) == _request("1000", feePayer=True, zones=True, splits=split, supportedModes=["pull"])
        with pytest.raises(ValueError, match="splits"):
            issuable_charge_request(
                _request("1000", splits=[{"amount": "1", "recipient": RECIPIENT}] * 11)
            )

    async def test_a_challenge_issued_with_empty_splits_still_matches(self) -> None:
        from mpp import Credential, Receipt
        from mpp.server.verify import (
            _requests_match,  # pyright: ignore[reportPrivateUsage]
            verify_or_challenge,
        )
        from tests import make_bound_credential

        settled: list[dict[str, Any]] = []

        class Charge:
            name = "charge"

            async def verify(self, credential: Credential, request: dict[str, Any]) -> Receipt:
                settled.append(request)
                return Receipt.success("0x123")

        # An earlier release issued the empty list; issuance now drops it.
        echoed = _request("1000", splits=[])
        credential = make_bound_credential(
            {"type": "hash", "hash": "0x" + "ab" * 32},
            echoed,
            secret_key="test-secret",
            realm=REALM,
            expires=_expires(),
        )
        result = await verify_or_challenge(
            authorization=credential.to_authorization(),
            intent=Charge(),
            request=_request("1000", splits=[]),
            realm=REALM,
            secret_key="test-secret",
        )
        assert isinstance(result, tuple)
        assert settled == [_request("1000")]
        assert _requests_match(_request("1000"), echoed, None, method="tempo", intent="charge")
        split = [{"amount": "1", "recipient": RECIPIENT}]
        assert not _requests_match(
            _request("1000", splits=split), _request("1000"), None, method="tempo", intent="charge"
        )

    @pytest.mark.parametrize(
        ("echoed", "expected"),
        [
            # An earlier release issued feePayer on push-only routes.
            (
                {"supportedModes": ["push"], "feePayer": True},
                {"supportedModes": ["push"]},
            ),
            # ... and offered push on sponsored ones.
            ({"feePayer": True}, {"feePayer": True, "supportedModes": ["pull"]}),
            (
                {"feePayer": True, "supportedModes": ["push", "pull"]},
                {"feePayer": True, "supportedModes": ["pull"]},
            ),
        ],
        ids=["push-only-fee-payer", "sponsored-without-modes", "sponsored-with-push"],
    )
    def test_a_sponsored_challenge_an_earlier_release_issued_still_matches(
        self, echoed: dict[str, Any], expected: dict[str, Any]
    ) -> None:
        from mpp.server.verify import _requests_match  # pyright: ignore[reportPrivateUsage]

        assert _requests_match(
            _request("1000", **echoed),
            _request("1000", **expected),
            None,
            method="tempo",
            intent="charge",
        )
        assert not _requests_match(
            _request("1000", **echoed),
            _request("1000", supportedModes=["pull"]),
            None,
            method="tempo",
            intent="charge",
        )

    def test_mpp_matches_a_challenge_issued_with_empty_splits(self) -> None:
        from mpp.server.mpp import _comparable  # pyright: ignore[reportPrivateUsage]

        assert _comparable(_request("1000", splits=[]), "tempo", "charge") == _request("1000")
        split = [{"amount": "1", "recipient": RECIPIENT}]
        assert _comparable(_request("1000", splits=split), "tempo", "charge") == _request(
            "1000", splits=split
        )

    async def test_server_rejects_a_hash_credential_for_a_sponsored_charge(self) -> None:
        credential = make_credential(
            {"type": "hash", "hash": "0x" + "ab" * 32}, CHALLENGE_ID, REALM, expires=_expires()
        )
        with pytest.raises(VerificationError, match="sponsored"):
            await _intent().validate(credential, _request("1000", feePayer=True))

    @pytest.mark.parametrize("count", [0, 11])
    async def test_server_rejects_empty_or_more_than_ten_splits(self, count: int) -> None:
        credential = make_credential(
            {"type": "hash", "hash": "0x" + "ab" * 32}, CHALLENGE_ID, REALM, expires=_expires()
        )
        splits = [{"amount": "1", "recipient": ROOT.address} for _ in range(count)]
        with pytest.raises(VerificationError, match="splits"):
            await _intent().validate(credential, _request("1000", splits=splits))

    async def test_client_reports_reverted_push(self) -> None:
        method = _tempo_method(account=ROOT, chain_id=CHAIN)
        with (
            patch.object(
                method, "_build_tempo_transfer", AsyncMock(return_value=("0x76signed", CHAIN))
            ),
            patch("mpp.methods.tempo.client._rpc_call", self._push_rpc(status="0x0")),
            pytest.raises(TransactionError, match="reverted"),
        ):
            await method.create_credential(_challenge("1000", supportedModes=["push"]))

    @pytest.mark.parametrize(
        "reply",
        [
            pytest.param(None, id="null-result"),
            pytest.param({"status": "0x1"}, id="no-hash"),
            pytest.param({"transactionHash": "0x" + "cd" * 32}, id="no-status"),
            pytest.param({"transactionHash": "0x" + "cd" * 32, "status": "0x2"}, id="bad-status"),
            pytest.param(KeyError("result"), id="no-result-member"),
        ],
    )
    async def test_client_reports_incomplete_push_reply_as_unknown(self, reply: Any) -> None:
        from mpp.errors import PaymentOutcomeUnknownError

        method = _tempo_method(account=ROOT, chain_id=CHAIN)
        rpc = (
            AsyncMock(side_effect=reply)
            if isinstance(reply, Exception)
            else AsyncMock(return_value=reply)
        )
        with (
            patch.object(
                method, "_build_tempo_transfer", AsyncMock(return_value=("0x76ab", CHAIN))
            ),
            patch("mpp.methods.tempo.client._rpc_call", rpc),
            pytest.raises(PaymentOutcomeUnknownError) as raised,
        ):
            await method.create_credential(_challenge("1000", supportedModes=["push"]))
        assert raised.value.transaction_hash is not None

    @pytest.mark.parametrize(
        "rpc_error",
        [
            {"code": 4, "message": "transaction pooled but not yet confirmed"},
            {"code": -32000, "message": "already known"},
        ],
    )
    async def test_client_reports_pooled_push_as_unknown(self, rpc_error: dict) -> None:
        from mpp.errors import PaymentOutcomeUnknownError
        from mpp.methods.tempo._rpc import RpcError

        method = _tempo_method(account=ROOT, chain_id=CHAIN)
        rpc = AsyncMock(side_effect=RpcError({"jsonrpc": "2.0", "id": 1, "error": rpc_error}))
        with (
            patch.object(
                method, "_build_tempo_transfer", AsyncMock(return_value=("0x76ab", CHAIN))
            ),
            patch("mpp.methods.tempo.client._rpc_call", rpc),
            pytest.raises(PaymentOutcomeUnknownError) as raised,
        ):
            await method.create_credential(_challenge("1000", supportedModes=["push"]))
        assert raised.value.transaction_hash is not None

    async def test_client_reports_refused_push_as_failed(self) -> None:
        from mpp.methods.tempo._rpc import RpcError

        method = _tempo_method(account=ROOT, chain_id=CHAIN)
        error = {"code": -32000, "message": "insufficient funds for gas"}
        rpc = AsyncMock(side_effect=RpcError({"jsonrpc": "2.0", "id": 1, "error": error}))
        with (
            patch.object(
                method, "_build_tempo_transfer", AsyncMock(return_value=("0x76signed", CHAIN))
            ),
            patch("mpp.methods.tempo.client._rpc_call", rpc),
            pytest.raises(TransactionError, match="insufficient funds"),
        ):
            await method.create_credential(_challenge("1000", supportedModes=["push"]))

    @pytest.mark.parametrize("details", [{}, {"supportedModes": ["push", "pull"]}])
    async def test_client_pulls_by_default(self, details: dict) -> None:
        method = _tempo_method(account=ROOT, chain_id=CHAIN)
        with patch.object(
            method, "_build_tempo_transfer", AsyncMock(return_value=("0x76signed", CHAIN))
        ):
            credential = await method.create_credential(_challenge("1000", **details))
        assert credential.payload == {"type": "transaction", "signature": "0x76signed"}

    async def test_client_rejects_unsupported_explicit_mode(self) -> None:
        method = _tempo_method(account=ROOT, chain_id=CHAIN, mode="pull")
        with pytest.raises(ValueError, match="does not support pull mode"):
            await method.create_credential(_challenge("1000", supportedModes=["push"]))

    def test_client_rejects_invalid_mode(self) -> None:
        with pytest.raises(ValueError, match="Invalid Tempo charge mode"):
            _tempo_method(account=ROOT, chain_id=CHAIN, mode="fast")  # pyright: ignore[reportArgumentType]


class TestPushSafety:
    """Push payments are on chain once broadcast: never pay twice, never lose the hash."""

    async def test_lost_broadcast_response_is_an_unknown_outcome_with_the_hash(self) -> None:
        import httpx
        from eth_hash.auto import keccak

        from mpp.errors import PaymentOutcomeUnknownError

        method = _tempo_method(account=ROOT, chain_id=CHAIN)
        raw = "0x76" + "ab" * 40
        with (
            patch.object(method, "_build_tempo_transfer", AsyncMock(return_value=(raw, CHAIN))),
            patch(
                "mpp.methods.tempo.client._rpc_call",
                AsyncMock(side_effect=httpx.ReadTimeout("lost")),
            ),
            pytest.raises(PaymentOutcomeUnknownError) as raised,
        ):
            await method.create_credential(_challenge("1000", supportedModes=["push"]))
        assert raised.value.transaction_hash == "0x" + keccak(bytes.fromhex(raw[2:])).hex()

    @pytest.mark.parametrize(
        "reply",
        [
            None,
            {},
            {"status": "0x1"},
            {"transactionHash": "0x" + "cd" * 32},
            {"transactionHash": "0x" + "cd" * 32, "status": "unknown"},
            {"transactionHash": "invalid", "status": "0x1"},
            KeyError("result"),
        ],
    )
    async def test_incomplete_push_response_preserves_unknown_hash(self, reply: Any) -> None:
        from eth_hash.auto import keccak

        from mpp.errors import PaymentOutcomeUnknownError

        method = _tempo_method(account=ROOT, chain_id=CHAIN)
        raw = "0x76" + "ab" * 40
        rpc = (
            AsyncMock(side_effect=reply)
            if isinstance(reply, Exception)
            else AsyncMock(return_value=reply)
        )
        with (
            patch.object(method, "_build_tempo_transfer", AsyncMock(return_value=(raw, CHAIN))),
            patch("mpp.methods.tempo.client._rpc_call", rpc),
            pytest.raises(PaymentOutcomeUnknownError) as raised,
        ):
            await method.create_credential(_challenge("1000", supportedModes=["push"]))
        assert raised.value.transaction_hash == "0x" + keccak(bytes.fromhex(raw[2:])).hex()

    async def test_node_rejection_is_a_plain_transaction_error(self) -> None:
        method = _tempo_method(account=ROOT, chain_id=CHAIN)
        with (
            patch.object(
                method, "_build_tempo_transfer", AsyncMock(return_value=("0x76signed", CHAIN))
            ),
            patch(
                "mpp.methods.tempo.client._rpc_call",
                AsyncMock(side_effect=RuntimeError("RPC error: nonce too low")),
            ),
            pytest.raises(TransactionError, match="nonce too low"),
        ):
            await method.create_credential(_challenge("1000", supportedModes=["push"]))

    def test_transaction_hash_reads_hash_credentials(self) -> None:
        from mpp import Credential

        method = _tempo_method(account=ROOT, chain_id=CHAIN)
        tx_hash = "0x" + "cd" * 32
        credential = Credential(
            challenge=_challenge("1000").to_echo(), payload={"type": "hash", "hash": tx_hash}
        )
        assert method.transaction_hash(credential) == tx_hash

    @pytest.mark.parametrize(
        ("mode", "details", "payable"),
        [
            ("pull", {"supportedModes": ["push"]}, False),
            ("push", {"supportedModes": ["pull"]}, False),
            ("pull", {"supportedModes": ["push", "pull"]}, True),
            ("pull", {}, True),
        ],
    )
    def test_selection_skips_offers_without_the_client_mode(
        self, mode: Any, details: dict, payable: bool
    ) -> None:
        method = _tempo_method(account=ROOT, chain_id=CHAIN, mode=mode)
        assert method.can_handle_challenge(_challenge("1000", **details)) is payable
        # A zero amount pays with a proof, whatever the modes.
        assert method.can_handle_challenge(_challenge("0", **details))

    @pytest.mark.parametrize(
        ("mode", "details", "resolved"),
        [
            (None, {}, "pull"),
            (None, {"supportedModes": ["push", "pull"]}, "pull"),
            (None, {"supportedModes": ["push"]}, None),
            ("pull", {}, "pull"),
            ("push", {}, None),
            ("push", {"supportedModes": ["push", "pull"]}, None),
        ],
    )
    def test_challenge_with_memo_is_paid_by_pull(
        self, mode: Any, details: dict, resolved: str | None
    ) -> None:
        """Servers refuse a pushed payment for a server memo, so the client never pushes one."""
        method = _tempo_method(account=ROOT, chain_id=CHAIN, mode=mode)
        memo_details = {**details, "memo": "0x" + "ab" * 32}
        offer = _challenge("1000", **memo_details)
        assert method.can_handle_challenge(offer) is (resolved is not None)
        if resolved is None:
            with pytest.raises(ValueError, match="memo"):
                method._resolve_mode(offer.request["methodDetails"])  # pyright: ignore[reportPrivateUsage]
        else:
            assert method._resolve_mode(offer.request["methodDetails"]) == resolved  # pyright: ignore[reportPrivateUsage]
        # A zero amount pays with a proof, whatever the memo.
        assert method.can_handle_challenge(_challenge("0", **memo_details))

    @pytest.mark.parametrize(
        ("modes", "offered"),
        [(None, ["pull"]), (["pull", "push"], ["pull"]), (["pull"], ["pull"])],
    )
    async def test_server_never_offers_push_for_a_memo(
        self, modes: list[str] | None, offered: list[str]
    ) -> None:
        """A Challenge with a server memo is issued, and matched, without push."""
        from mpp import Credential, Receipt
        from mpp.server.verify import verify_or_challenge

        seen: list[dict[str, Any]] = []

        class Paid:
            name = "charge"

            async def verify(self, credential: Credential, request: dict[str, Any]) -> Receipt:
                seen.append(request)
                return Receipt.success("0x" + "cd" * 32)

        details: dict[str, Any] = {"chainId": CHAIN, "memo": "0x" + "ab" * 32}
        if modes is not None:
            details["supportedModes"] = modes
        options: dict[str, Any] = {
            "intent": Paid(),
            "request": {**_request("1000"), "methodDetails": details},
            "realm": REALM,
            "secret_key": "test-secret",
        }
        issued = await verify_or_challenge(authorization=None, **options)
        assert isinstance(issued, Challenge)
        assert issued.request["methodDetails"]["supportedModes"] == offered
        credential = Credential(
            challenge=issued.to_echo(), payload={"type": "transaction", "signature": "0x00"}
        )
        paid = await verify_or_challenge(authorization=credential.to_authorization(), **options)
        assert isinstance(paid, tuple)
        assert seen[0]["methodDetails"]["supportedModes"] == offered

    @pytest.mark.parametrize(
        ("amount", "details"),
        [("1000", {}), ("0", {"memo": "0x" + "ab" * 32})],
    )
    async def test_server_keeps_modes_without_a_memo_or_amount(
        self, amount: str, details: dict
    ) -> None:
        from mpp.server.verify import verify_or_challenge

        request = _request(amount, supportedModes=["push"], **details)
        issued = await verify_or_challenge(
            authorization=None,
            intent=ChargeIntent(rpc_url="https://rpc.test", store=MemoryStore()),
            request=request,
            realm=REALM,
            secret_key="test-secret",
        )
        assert isinstance(issued, Challenge)
        assert issued.request == request

    async def test_server_refuses_a_push_only_memo_charge(self) -> None:
        from mpp.server.verify import verify_or_challenge

        with pytest.raises(ValueError, match="memo can't be paid by push"):
            await verify_or_challenge(
                authorization=None,
                intent=ChargeIntent(rpc_url="https://rpc.test", store=MemoryStore()),
                request=_request("1000", memo="0x" + "ab" * 32, supportedModes=["push"]),
                realm=REALM,
                secret_key="test-secret",
            )

    async def test_explicit_push_refuses_challenge_with_memo_before_broadcast(self) -> None:
        method = _tempo_method(account=ROOT, chain_id=CHAIN, mode="push")
        offer = _challenge("1000", memo="0x" + "ab" * 32)
        with (
            patch.object(method, "_build_tempo_transfer", new=AsyncMock()) as build,
            patch("mpp.methods.tempo.client._send_raw_transaction_sync", new=AsyncMock()) as send,
            pytest.raises(
                ValueError, match="Push mode is not supported for a challenge with a memo"
            ),
        ):
            await method.create_credential(offer)
        build.assert_not_called()
        send.assert_not_called()


class TestZeroAmountSplits:
    def test_routes_reject_splits_that_leave_nothing(self) -> None:
        from mpp.methods.tempo.schemas import ChargeInput

        def charge(amount: str, split_amount: str = "1") -> ChargeInput:
            return ChargeInput.model_validate(
                {
                    "amount": amount,
                    "currency": "0x20c0000000000000000000000000000000000000",
                    "recipient": ROOT.address,
                    "splits": [{"amount": split_amount, "recipient": "0x" + "11" * 20}],
                }
            )

        for amount, split_amount in (("0", "1"), ("0.000001", "1"), ("1", "0")):
            with pytest.raises(ValueError, match="Invalid splits"):
                charge(amount, split_amount)
        assert charge("0.000002")

    async def test_proof_on_a_wire_request_with_splits_is_rejected(self) -> None:
        credential = make_credential(
            {"type": "proof", "signature": "0x" + "00" * 65},
            CHALLENGE_ID,
            REALM,
            expires=_expires(),
            source=f"did:pkh:eip155:{CHAIN}:{ROOT.address}",
        )
        request = _request("0", splits=[{"amount": "1", "recipient": "0x" + "11" * 20}])
        with pytest.raises(VerificationError, match="Invalid splits"):
            await _intent().validate(credential, request)


class TestPushCancellation:
    async def test_push_is_not_broadcast_after_every_caller_is_cancelled(self) -> None:
        import asyncio

        method = _tempo_method(account=ROOT, chain_id=CHAIN)
        built = asyncio.Event()
        release = asyncio.Event()

        async def build(**_: Any) -> tuple[str, int]:
            built.set()
            await release.wait()
            return ("0x76signed", CHAIN)

        rpc = AsyncMock()
        with (
            patch.object(method, "_build_tempo_transfer", build),
            patch("mpp.methods.tempo.client._rpc_call", rpc),
        ):
            caller = asyncio.ensure_future(
                method.create_credential(_challenge("1000", supportedModes=["push"]))
            )
            await built.wait()
            caller.cancel()
            with pytest.raises(asyncio.CancelledError):
                await caller
            release.set()
            for _ in range(5):
                await asyncio.sleep(0)

        rpc.assert_not_awaited()


class TestP256AndWebAuthnProofs:
    """P256 and WebAuthn access-key proofs, signed and verified with pytempo."""

    @pytest.mark.parametrize("kind", ["p256", "webauthn"])
    def test_access_key_proofs_recover_their_key(self, kind: str) -> None:
        from pytempo.signatures import (  # pyright: ignore[reportMissingTypeStubs]
            P256Account,
            WebAuthnAccount,
        )

        key = "0x" + "44" * 32
        access: Any = (
            P256Account(key)
            if kind == "p256"
            else WebAuthnAccount(key, rp_id=REALM, origin=f"https://{REALM}")
        )
        digest = proof_hash(
            account=ROOT.address, chain_id=CHAIN, challenge_id=CHALLENGE_ID, realm=REALM
        )
        wrapped = keccak(bytes([0x04]) + digest + bytes.fromhex(ROOT.address[2:]))
        inner = bytes(access.sign_hash(wrapped).to_bytes())
        envelope = "0x" + (bytes([0x04]) + bytes.fromhex(ROOT.address[2:]) + inner).hex()

        signer = recover_proof_signer(envelope, account=ROOT.address, digest=digest)

        assert signer is not None and signer.keychain
        assert signer.address.lower() == access.address.lower()
        assert recover_proof_signer(envelope, account=ACCESS.address, digest=digest) is None
        assert recover_proof_signer(envelope, account=ROOT.address, digest=bytes(32)) is None
        assert recover_proof_signer("0x" + inner.hex(), account=ROOT.address, digest=wrapped)


@pytest.mark.parametrize("during_build", [False, True])
async def test_push_reserves_time_to_deliver_hash_credential(monkeypatch, during_build):
    import time
    from dataclasses import replace

    from mpp.errors import PaymentExpiredError
    from mpp.methods.tempo.client import _expiring_valid_before

    now = [float(int(time.time()))]
    expiry = now[0] + (60 if during_build else 15)
    offered = replace(
        _challenge("1000", supportedModes=["push"]),
        expires=datetime.fromtimestamp(expiry, UTC).isoformat(),
    )
    method = _tempo_method(account=ROOT, chain_id=CHAIN)
    monkeypatch.setattr("mpp.methods.tempo.client.time.time", lambda: now[0])

    async def build(**kwargs):
        assert _expiring_valid_before(kwargs["expires"]) <= int(expiry) - 15
        now[0] = expiry - 10
        return "0x76signed", CHAIN

    rpc = AsyncMock()
    with (
        patch.object(method, "_build_tempo_transfer", side_effect=build) as builder,
        patch("mpp.methods.tempo.client._rpc_call", rpc),
        pytest.raises(PaymentExpiredError),
    ):
        await method.create_credential(offered)
    assert builder.call_count == int(during_build)
    rpc.assert_not_awaited()


async def test_cancelled_push_after_submission_returns_recovery_hash():
    import asyncio

    from eth_hash.auto import keccak

    from mpp.errors import PaymentOutcomeUnknownError

    method = _tempo_method(account=ROOT, chain_id=CHAIN)
    raw = "0x76" + "ab" * 40
    tx_hash = "0x" + keccak(bytes.fromhex(raw[2:])).hex()
    started, finish = asyncio.Event(), asyncio.Event()

    async def rpc(*args, **kwargs):
        started.set()
        await finish.wait()
        return {"transactionHash": tx_hash, "status": "0x1"}

    with (
        patch.object(method, "_build_tempo_transfer", AsyncMock(return_value=(raw, CHAIN))),
        patch("mpp.methods.tempo.client._rpc_call", rpc),
    ):
        waiter = asyncio.create_task(
            method.create_credential(_challenge("1000", supportedModes=["push"]))
        )
        await asyncio.wait_for(started.wait(), 2)
        attempt = next(iter(method._signing.values()))[0]
        waiter.cancel()
        try:
            with pytest.raises(PaymentOutcomeUnknownError) as raised:
                await waiter
            assert raised.value.transaction_hash == tx_hash
        finally:
            finish.set()
            await attempt
        assert not method._signing


@pytest.mark.parametrize("amount", ["0", "1"])
def test_empty_splits_are_an_unsplit_charge(amount):
    from mpp.methods.tempo.schemas import ChargeInput

    request = ChargeInput.model_validate(
        {
            "amount": amount,
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": ROOT.address,
            "splits": [],
        }
    )
    assert "splits" not in request.model_dump(by_alias=True)
