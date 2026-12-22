"""x402 through the server APIs without HTTP: route handlers and verify_or_challenge."""

from __future__ import annotations

import gc
import json
import threading
import time
import types
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import anyio
import pytest
from eth_account import Account

from mpp import Challenge, ChallengeEcho, Credential, Receipt
from mpp.errors import InvalidPayloadError, VerificationFailedError
from mpp.events import PAYMENT_FAILED, EventDispatcher
from mpp.methods.evm import BASE_SEPOLIA_USDC, BASE_USDC, evm
from mpp.methods.evm import client as evm_client
from mpp.methods.evm import intents as evm_intents
from mpp.methods.evm.intents import AuthorizationPayload, ChargeIntent
from mpp.methods.evm.server import charge as evm_charge
from mpp.methods.evm.server import facilitator_pay_to
from mpp.methods.tempo import ChargeIntent as TempoChargeIntent
from mpp.methods.tempo import server as tempo_server
from mpp.runtime import CredentialParams
from mpp.server import Mpp, PaymentRequired, PaymentVerified, compose
from mpp.server.method import RequestContext, ServerMethod
from mpp.server.verify import verify_or_challenge
from mpp.store import MemoryStore
from mpp.x402 import (
    X402Input,
    decode_payment_required,
    decode_payment_response,
    decode_payment_signature,
    payment_response_header,
    siwx,
    x402_challenges,
)
from mpp.x402._header import encode_payment_signature
from mpp.x402.siwx import SiwxOptions
from tests import MockRequest, challenge, challenges, http_request
from tests.x402_harness import sign_x402_payment

PAYER = Account.from_key("0x" + "11" * 32)
RECIPIENT = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
URL = "https://api.example.com/paid"
REALM = "api.example.com"
TEMPO_PAYOUT = "0x" + "55" * 20


def evm_method(**kwargs: Any):
    return evm(
        currency=BASE_SEPOLIA_USDC,
        recipient=RECIPIENT,
        settle=kwargs.pop("settle", lambda authorization: "0x" + "cd" * 32),
        **kwargs,
    )


def tempo_method():
    return tempo_server.charge(recipient=RECIPIENT, chain_id=42431)


def x402_request(signature: str | None = None, *, url: str = URL, method: str = "GET"):
    headers = {"PAYMENT-SIGNATURE": signature} if signature is not None else None
    return http_request(url=url, method=method, headers=headers)


def payment_required(result: Any) -> str | None:
    assert isinstance(result, PaymentRequired), result
    return result.challenge.headers.get("PAYMENT-REQUIRED")


async def accepted(server: Mpp) -> dict[str, Any]:
    header = payment_required(await server.charge(amount="0.01")(x402_request()))
    assert header is not None
    return dict(decode_payment_required(header)["accepts"][0])


async def signed(server: Mpp, resource_url: str | None = URL) -> str:
    header = payment_required(await server.charge(amount="0.01")(x402_request()))
    assert header is not None
    required = decode_payment_required(header)
    return sign_x402_payment(
        PAYER,
        dict(required["accepts"][0]),
        resource_url,
        extensions=dict(required.get("extensions", {})),
    )


class TestCharge:
    async def test_pays_with_payment_signature(self) -> None:
        server = Mpp(methods=evm_method(), realm=REALM, secret_key="k")
        signature = await signed(server)

        result = await server.charge(amount="0.01")(x402_request(signature))

        assert isinstance(result, PaymentVerified)
        credential, receipt = result.credential, result.receipt
        assert receipt.reference == "0x" + "cd" * 32
        assert receipt.payer == PAYER.address
        assert payment_response_header(credential, receipt) is not None

    async def test_payment_signature_needs_the_resource_url(self) -> None:
        server = Mpp(methods=evm_method(), realm=REALM, secret_key="k")
        result = await server.charge(amount="0.01")(x402_request("abc", url="/paid"))
        challenge(result)
        assert payment_required(result) is None

    async def test_ignores_payment_signature_without_x402_context(self) -> None:
        server = Mpp(methods=evm_method(), realm=REALM, secret_key="k")
        result = await server.charge(amount="0.01")(http_request())
        challenge(result)

    async def test_mismatched_payment_raises_with_a_retry_challenge(self) -> None:
        server = Mpp(methods=evm_method(), realm=REALM, secret_key="k")
        signature = await signed(server)
        result = await server.charge(amount="0.02")(x402_request(signature))
        assert challenge(result).request["amount"] == "20000"
        header = payment_required(result)
        assert header is not None
        assert "does not match" in decode_payment_required(header).get("error", "")

    async def test_composed_server_routes_payment_signature_to_evm(self) -> None:
        server = Mpp(methods=[tempo_method(), evm_method()], realm=REALM, secret_key="k")
        handler = server.charge(amount="0.01")
        unpaid = await handler(x402_request())
        assert "evm" in [c.method for c in challenges(unpaid)]
        header = payment_required(unpaid)
        assert header is not None
        required = decode_payment_required(header)
        offer = dict(required["accepts"][0])
        extensions = dict(required.get("extensions", {}))

        result = await handler(
            x402_request(sign_x402_payment(PAYER, offer, URL, extensions=extensions))
        )
        assert isinstance(result, PaymentVerified)
        assert result.credential.challenge.method == "evm"

    async def test_x402_payment_must_pay_a_selected_offer(self) -> None:
        allow_evm = True
        server = Mpp(
            methods=[tempo_method(), evm_method()],
            realm=REALM,
            secret_key="k",
            select_offers=lambda offers, _context: [
                offer for offer in offers if allow_evm or offer.method.name != "evm"
            ],
        )
        handler = server.charge(amount="0.01")
        header = payment_required(await handler(x402_request()))
        assert header is not None
        required = decode_payment_required(header)
        signature = sign_x402_payment(
            PAYER,
            dict(required["accepts"][0]),
            URL,
            extensions=dict(required.get("extensions", {})),
        )

        allow_evm = False
        result = await handler(x402_request(signature))

        assert {c.method for c in challenges(result)} == {"tempo"}
        assert "does not match" in (result.challenge.body or b"").decode()

    async def test_x402_requirements_come_from_the_selected_offer(self) -> None:
        server = Mpp(
            methods=[evm_method(max_timeout_seconds=60), evm_method(max_timeout_seconds=120)],
            realm=REALM,
            secret_key="k",
            select_offers=lambda offers, _context: offers[1:],
        )
        handler = server.charge(amount="0.01")
        header = payment_required(await handler(x402_request()))
        assert header is not None
        required = decode_payment_required(header)
        assert [accept["maxTimeoutSeconds"] for accept in required["accepts"]] == [120]
        signature = sign_x402_payment(
            PAYER,
            dict(required["accepts"][0]),
            URL,
            extensions=dict(required.get("extensions", {})),
        )

        assert isinstance(await handler(x402_request(signature)), PaymentVerified)

    async def test_composed_server_reports_a_malformed_payment(self) -> None:
        server = Mpp(methods=[tempo_method(), evm_method()], realm=REALM, secret_key="k")
        handler = server.charge(amount="0.01")
        result = await handler(x402_request("%%%"))
        assert "evm" in [c.method for c in challenges(result)]
        assert isinstance(result, PaymentRequired)
        assert "invalid PAYMENT-SIGNATURE header" in (result.challenge.body or b"").decode()
        header = payment_required(result)
        assert header is not None
        assert "invalid PAYMENT-SIGNATURE header" in decode_payment_required(header).get(
            "error", ""
        )

    async def test_x402_payment_required_forms(self) -> None:
        server = Mpp(methods=[tempo_method(), evm_method()], realm=REALM, secret_key="k")
        unpaid = await server.charge(amount="0.01")(x402_request())
        assert payment_required(unpaid) is not None

        tempo_only = await server.tempo.charge(amount="0.01")(x402_request())
        assert payment_required(tempo_only) is None

        relative = await server.evm.charge(amount="0.01")(x402_request(url="/paid"))
        assert payment_required(relative) is None


class TestVerifyOrChallenge:
    async def test_unexpected_settlement_errors_propagate_and_are_reported(self) -> None:
        def settle(authorization: Any) -> str:
            raise RuntimeError("boom")

        method = evm_method(settle=settle)
        intent = method.x402
        assert method.resolve_request is not None
        request = method.resolve_request(RequestContext(request={"amount": "0.01"}))
        assert isinstance(request, dict) and intent is not None
        server = Mpp(methods=evm_method(), realm=REALM, secret_key="k")
        signature = sign_x402_payment(PAYER, await accepted(server), URL)
        events = EventDispatcher()
        failures: list[Any] = []
        events.on(PAYMENT_FAILED, failures.append)

        with pytest.raises(RuntimeError, match="boom"):
            await verify_or_challenge(
                authorization=None,
                intent=intent,
                request=request,
                realm=REALM,
                secret_key="k",
                method="evm",
                events=events,
                x402=X402Input(resource_url=URL, payment_signature=signature),
            )
        [failure] = failures
        assert failure["credential"].challenge.id.startswith("x402:")

    async def test_invalid_method_name_fails_before_settling(self) -> None:
        settled: list[Any] = []

        def settle(authorization: Any) -> str:
            settled.append(authorization)
            return "0x" + "cd" * 32

        method = evm_method(settle=settle)
        intent = method.x402
        assert method.resolve_request is not None
        request = method.resolve_request(RequestContext(request={"amount": "0.01"}))
        assert isinstance(request, dict) and intent is not None
        server = Mpp(methods=evm_method(), realm=REALM, secret_key="k")
        signature = sign_x402_payment(PAYER, await accepted(server), URL)

        for x402 in (X402Input(resource_url=URL, payment_signature=signature), None):
            with pytest.raises(ValueError, match="lowercase letters only"):
                await verify_or_challenge(
                    authorization=None,
                    intent=intent,
                    request=request,
                    realm=REALM,
                    secret_key="k",
                    method="vendor-v2",
                    x402=x402,
                )
        assert settled == []

    async def test_intents_without_x402_issue_a_challenge(self) -> None:
        result = await verify_or_challenge(
            authorization="Bearer api-key",
            intent=TempoChargeIntent(),
            request={"amount": "1", "currency": "0x" + "aa" * 20, "recipient": RECIPIENT},
            realm=REALM,
            secret_key="k",
            x402=X402Input(resource_url=URL, payment_signature="anything"),
        )
        assert isinstance(result, Challenge)


def test_payment_response_needs_a_chain_id() -> None:
    echo = ChallengeEcho(id="x402:1", realm=REALM, method="evm", intent="charge", request="!!")
    credential = Credential(challenge=echo, payload={"from": PAYER.address})
    assert payment_response_header(credential, Receipt.success("0x1", method="evm")) is None


async def test_plain_data_is_left_to_the_framework(caplog: pytest.LogCaptureFixture) -> None:
    """FastAPI applies response_model and status_code to returned data, so keep it."""
    import mpp.server.http as http
    from mpp.server import pay

    echo = ChallengeEcho(id="x402:1", realm=REALM, method="evm", intent="charge", request="e30")
    credential = Credential(challenge=echo, payload={"from": PAYER.address})
    receipt = Receipt.success("0x1", method="evm")

    async def verify(request: Any) -> Any:
        return PaymentVerified(credential=credential, receipt=receipt)

    async def handler(request: Any, credential: Any, receipt: Any) -> dict[str, str]:
        return {"secret": "kept for response_model to filter"}

    wrapped = pay(verify)(handler)  # type: ignore[arg-type]
    http._warned_plain_x402_response = False
    with caplog.at_level("WARNING"):
        result = await wrapped(MockRequest())
        await wrapped(MockRequest())

    assert result == {"secret": "kept for response_model to filter"}
    warnings = [r for r in caplog.records if "returned dict instead of a response" in r.message]
    assert len(warnings) == 1


async def test_charge_rejects_a_payment_without_route_metadata() -> None:
    server = Mpp(methods=evm_method(), realm=REALM, secret_key="k")
    signature = sign_x402_payment(PAYER, await accepted(server), None)
    result = await server.charge(amount="0.01")(x402_request(signature))
    assert isinstance(result, PaymentRequired)
    assert "does not bind required route metadata" in (result.challenge.body or b"").decode()


async def test_charge_advertises_the_http_method() -> None:
    server = Mpp(methods=evm_method(), realm=REALM, secret_key="k")
    handler = server.charge(amount="0.01")
    header = payment_required(await handler(x402_request(method="POST")))
    assert header is not None
    extensions = decode_payment_required(header).get("extensions", {})
    assert extensions["mppx"]["info"]["method"] == "POST"

    offer = dict(decode_payment_required(header)["accepts"][0])
    signature = sign_x402_payment(PAYER, offer, URL, extensions=extensions)
    paid = await handler(x402_request(signature, method="POST"))
    assert isinstance(paid, PaymentVerified)
    rejected = await handler(x402_request(signature, method="GET"))
    assert isinstance(rejected, PaymentRequired)
    assert "extensions do not match" in (rejected.challenge.body or b"").decode()


class TestX402Extra:
    async def test_adds_extra_to_the_x402_requirements(self) -> None:
        server = Mpp(
            methods=evm_method(x402_extra={"tempoSettlement": "0x" + "55" * 20}),
            realm=REALM,
            secret_key="k",
        )
        offer = await accepted(server)
        assert offer["extra"] == {
            "tempoSettlement": "0x" + "55" * 20,
            "assetTransferMethod": "eip3009",
            "name": "USDC",
            "version": "2",
        }

    def test_edits_to_nested_extra_do_not_change_later_requirements(self) -> None:
        method = evm_method(x402_extra={"nested": {"value": 1}})
        intent = method.x402
        assert intent is not None
        request = {
            "amount": "1",
            "currency": "0x" + "11" * 20,
            "recipient": "0x" + "22" * 20,
            "methodDetails": {"chainId": 8453},
        }
        intent.x402_requirements(request)["extra"]["nested"]["value"] = 2  # type: ignore[attr-defined]
        assert intent.x402_requirements(request)["extra"]["nested"] == {"value": 1}  # type: ignore[attr-defined]

    async def test_extra_cannot_override_the_eip3009_fields(self) -> None:
        server = Mpp(
            methods=evm_method(
                x402_extra={"assetTransferMethod": "permit2", "name": "x", "version": "9"}
            ),
            realm=REALM,
            secret_key="k",
        )
        offer = await accepted(server)
        assert offer["extra"] == {"assetTransferMethod": "eip3009", "name": "USDC", "version": "2"}

    async def test_payment_echoing_the_extra_settles_through_the_facilitator(self) -> None:
        settled: list[dict[str, Any]] = []
        deposit = "0x" + "44" * 20

        class DepositFacilitator:
            async def verify(self, payment_payload: Any, payment_requirements: Any) -> Any:
                return {"isValid": True, "payer": PAYER.address}

            async def settle(self, payment_payload: Any, payment_requirements: Any) -> Any:
                settled.append(dict(payment_requirements))
                return {
                    "success": True,
                    "transaction": "0x" + "cd" * 32,
                    "network": "eip155:84532",
                    "payer": PAYER.address,
                }

            async def supported(self) -> Any:
                return {
                    "kinds": [
                        {
                            "x402Version": 2,
                            "scheme": "exact",
                            "network": "eip155:84532",
                            "extra": {"payTo": deposit},
                        }
                    ]
                }

        facilitator = DepositFacilitator()
        recipient = await facilitator_pay_to(facilitator, network="eip155:84532")  # type: ignore[arg-type]
        server = Mpp(
            methods=evm_charge(
                currency=BASE_SEPOLIA_USDC,
                recipient=recipient,
                facilitator=facilitator,  # type: ignore[arg-type]
                x402_extra={"tempoSettlement": "0x" + "55" * 20},
            ),
            realm=REALM,
            secret_key="k",
        )
        offer = await accepted(server)
        assert offer["payTo"].lower() == deposit

        result = await server.charge(amount="0.01")(x402_request(await signed(server)))

        assert isinstance(result, PaymentVerified), result
        assert settled[0]["payTo"].lower() == deposit
        assert settled[0]["extra"]["tempoSettlement"] == "0x" + "55" * 20

    @staticmethod
    def _tempo_bound_server(calls: list[tuple[str, dict[str, Any]]]) -> Mpp:
        class RecordingFacilitator:
            async def verify(self, payment_payload: Any, payment_requirements: Any) -> Any:
                calls.append(("verify", dict(payment_payload["payload"])))
                return {"isValid": True, "payer": PAYER.address}

            async def settle(self, payment_payload: Any, payment_requirements: Any) -> Any:
                calls.append(("settle", dict(payment_payload["payload"])))
                return {
                    "success": True,
                    "transaction": "0x" + "cd" * 32,
                    "network": "eip155:84532",
                    "payer": PAYER.address,
                }

        return Mpp(
            methods=evm_charge(
                currency=BASE_SEPOLIA_USDC,
                recipient=RECIPIENT,
                facilitator=RecordingFacilitator(),  # type: ignore[arg-type]
                x402_extra={"tempoSettlement": TEMPO_PAYOUT, "tempoSettlementBinding": "nonce-v1"},
            ),
            realm=REALM,
            secret_key="k",
        )

    async def test_route_bound_tempo_commitment_is_accepted_and_its_salt_forwarded(
        self,
    ) -> None:
        calls: list[tuple[str, dict[str, Any]]] = []
        server = self._tempo_bound_server(calls)
        handler = server.charge(amount="0.01")
        header = payment_required(await handler(x402_request()))
        assert header is not None
        client = evm_client.charge(currency=BASE_SEPOLIA_USDC, account=PAYER)
        signature = await client.create_credential(
            CredentialParams(challenge=x402_challenges(header)[0])
        )
        salt = decode_payment_signature(signature)["payload"]["tempoSettlementSalt"]

        result = await handler(x402_request(signature))

        assert isinstance(result, PaymentVerified), result
        assert [name for name, _ in calls] == ["verify", "settle"]
        assert all(payload["tempoSettlementSalt"] == salt for _, payload in calls)

    async def test_route_bound_nonce_without_the_tempo_commitment_is_rejected(self) -> None:
        calls: list[tuple[str, dict[str, Any]]] = []
        server = self._tempo_bound_server(calls)
        result = await server.charge(amount="0.01")(x402_request(await signed(server)))
        assert isinstance(result, PaymentRequired)
        assert "does not match route binding" in (result.challenge.body or b"").decode()
        assert calls == []

    async def test_native_credentials_do_not_forward_a_salt(self) -> None:
        calls: list[tuple[str, dict[str, Any]]] = []
        server = self._tempo_bound_server(calls)
        issued = await server.charge(amount="0.01")(x402_request())
        assert isinstance(issued, PaymentRequired)
        client = evm_client.charge(currency=BASE_SEPOLIA_USDC, account=PAYER)
        native = challenge(issued)
        authorization = await client.create_credential(CredentialParams(challenge=native))
        credential = Credential.from_authorization(authorization)
        payload = {**credential.payload, "tempoSettlementSalt": "0x" + "ab" * 32}
        salted = Credential(
            challenge=credential.challenge, payload=payload, source=credential.source
        )
        result = await server.charge(amount="0.01")(
            http_request(salted.to_authorization(), url=URL)
        )
        assert isinstance(result, PaymentVerified), result
        assert calls and all("tempoSettlementSalt" not in payload for _, payload in calls)

    async def test_a_settle_hook_never_sees_a_native_credentials_salt(self) -> None:
        seen: list[dict[str, Any]] = []

        def settle(authorization: Any) -> str:
            seen.append(authorization.payload)
            return "0x" + "cd" * 32

        server = Mpp(methods=evm_method(settle=settle), realm=REALM, secret_key="k")
        issued = await server.charge(amount="0.01")(http_request(url=URL))
        client = evm_client.charge(currency=BASE_SEPOLIA_USDC, account=PAYER)
        authorization = await client.create_credential(
            CredentialParams(challenge=challenge(issued))
        )
        credential = Credential.from_authorization(authorization)
        salted = Credential(
            challenge=credential.challenge,
            payload={**credential.payload, "tempoSettlementSalt": "0x" + "ab" * 32},
            source=credential.source,
        )

        result = await server.charge(amount="0.01")(
            http_request(salted.to_authorization(), url=URL)
        )

        assert isinstance(result, PaymentVerified), result
        assert len(seen) == 1 and "tempoSettlementSalt" not in seen[0]

    @pytest.mark.parametrize("key", ["tempoSettlementSalt", "tempo_settlement_salt"])
    def test_a_malformed_salt_is_refused_under_either_name(self, key: str) -> None:
        payload = {
            "type": "authorization",
            "from": PAYER.address,
            "to": RECIPIENT,
            "value": "1",
            "validAfter": "0",
            "validBefore": "1",
            "nonce": "0x" + "00" * 32,
            "signature": "0x" + "00" * 65,
            key: "not a salt",
        }
        with pytest.raises(InvalidPayloadError, match="tempoSettlementSalt is malformed"):
            AuthorizationPayload.model_validate(payload)

    @staticmethod
    def _extensions_facilitator(extensions: dict[str, Any] | None) -> Any:
        class Facilitator:
            async def verify(self, payment_payload: Any, payment_requirements: Any) -> Any:
                return {"isValid": True, "payer": PAYER.address}

            async def settle(self, payment_payload: Any, payment_requirements: Any) -> Any:
                settled: dict[str, Any] = {
                    "success": True,
                    "transaction": "0x" + "cd" * 32,
                    "network": "eip155:84532",
                }
                if extensions is not None:
                    settled["extensions"] = extensions
                return settled

        return Facilitator()

    async def test_facilitator_settle_extensions_reach_the_receipt_and_payment_response(
        self,
    ) -> None:
        extensions = {
            "tempoSettlement": {
                "network": "eip155:4217",
                "payoutId": "payout_1",
                "status": "submitted",
                "transaction": "0x" + "9" * 64,
            }
        }
        receipts: list[Receipt] = []
        server = Mpp(
            methods=evm_charge(
                currency=BASE_SEPOLIA_USDC,
                recipient=RECIPIENT,
                facilitator=self._extensions_facilitator(extensions),
                x402_extra={"tempoSettlement": "0x" + "55" * 20},
                on_payment_success=lambda event: receipts.append(event["receipt"]),
            ),
            realm=REALM,
            secret_key="k",
        )

        result = await server.charge(amount="0.01")(x402_request(await signed(server)))

        assert isinstance(result, PaymentVerified), result
        assert result.receipt.extensions == {"extensions": extensions}
        assert receipts and receipts[0].extensions == {"extensions": extensions}
        header = payment_response_header(result.credential, result.receipt)
        assert header is not None
        response = decode_payment_response(header)
        assert response["transaction"] == "0x" + "cd" * 32
        assert response.get("extensions") == extensions

    async def test_payment_response_omits_extensions_when_the_facilitator_returns_none(
        self,
    ) -> None:
        server = Mpp(
            methods=evm_charge(
                currency=BASE_SEPOLIA_USDC,
                recipient=RECIPIENT,
                facilitator=self._extensions_facilitator(None),
            ),
            realm=REALM,
            secret_key="k",
        )

        result = await server.charge(amount="0.01")(x402_request(await signed(server)))

        assert isinstance(result, PaymentVerified), result
        header = payment_response_header(result.credential, result.receipt)
        assert header is not None
        assert "extensions" not in decode_payment_response(header)

    def test_rejects_a_non_object_extra(self) -> None:
        with pytest.raises(ValueError, match="x402_extra"):
            evm_method(x402_extra=["nope"])

    @pytest.mark.parametrize(
        "value",
        [Decimal("1.5"), float("nan"), float("inf"), 9007199254740993, {"at": datetime.now(UTC)}],
    )
    def test_rejects_a_non_canonical_json_extra(self, value: Any) -> None:
        with pytest.raises(ValueError, match="x402_extra must be canonical JSON"):
            evm_method(x402_extra={"nested": {"value": value}})

    @pytest.mark.parametrize("value", [1e20, -1e16, 2.0**53, [{"deep": 1e300}]])
    def test_rejects_floats_a_javascript_client_cannot_echo(self, value: Any) -> None:
        with pytest.raises(ValueError, match="at most 2\\*\\*53 - 1"):
            evm_method(x402_extra={"nested": {"value": value}})

    def test_accepts_small_floats(self) -> None:
        assert evm_method(x402_extra={"rate": 1.5, "big": 2**53 - 1}) is not None

    @pytest.mark.parametrize("extra", [{"1": "a", 1: "b"}, {"nested": [{2: "x"}]}, {None: 1}])
    def test_rejects_non_string_keys(self, extra: Any) -> None:
        with pytest.raises(ValueError, match="keys must be strings"):
            evm_method(x402_extra=extra)

    def test_rejects_deep_nesting(self) -> None:
        extra: Any = {"leaf": 1}
        # Shallow enough for json.dumps, too deep to deep-copy safely.
        for _ in range(300):
            extra = {"n": extra}
        with pytest.raises(ValueError, match="nest at most 64 levels"):
            evm_method(x402_extra=extra)

    def test_accepts_nesting_within_the_limit(self) -> None:
        extra: Any = 1
        for _ in range(63):
            extra = {"n": extra}
        assert evm_method(x402_extra=extra) is not None

    def test_rejects_an_oversized_extra(self) -> None:
        with pytest.raises(ValueError, match="at most 8192 bytes"):
            evm_method(x402_extra={"blob": "a" * 8192})


async def test_x402_settlement_failure_rebuilds_the_retry_challenge() -> None:
    state = {"amount": "0.01"}

    def settle(_authorization: Any) -> str:
        # The quote is retired once settlement fails.
        state["amount"] = "0.02"
        raise VerificationFailedError("quote expired")

    method = evm_method(settle=settle)
    original = method.resolve_request
    assert original is not None

    def resolve_request(context: RequestContext) -> Any:
        return original(
            RequestContext(
                request={**context.request, "amount": state["amount"]},
                credential=context.credential,
                input=context.input,
            )
        )

    server = Mpp(
        methods=replace(method, resolve_request=resolve_request, rebuild_challenge_on_failure=True),
        realm=REALM,
        secret_key="k",
    )
    signature = await signed(server)

    result = await server.charge(amount="0.01")(x402_request(signature))
    # Like a Payment credential, the retry offers the terms a fresh 402 would.
    assert challenge(result).request["amount"] == "20000"
    header = payment_required(result)
    assert header is not None
    assert decode_payment_required(header)["accepts"][0]["amount"] == "20000"


class SupportedFacilitator:
    """A facilitator whose ``GET /supported`` answer is configurable; it counts the calls."""

    def __init__(self, supported: Any = None, *, delay: float = 0.0) -> None:
        self.answer = supported
        self.delay = delay
        self.calls = 0

    async def verify(self, payment_payload: Any, payment_requirements: Any) -> Any:
        return {"isValid": True, "payer": PAYER.address}

    async def settle(self, payment_payload: Any, payment_requirements: Any) -> Any:
        return {"success": True, "transaction": "0x" + "cd" * 32, "network": "eip155:84532"}

    async def supported(self) -> Any:
        self.calls += 1
        if self.delay:
            await anyio.sleep(self.delay)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def kinds(*networks: str, version: int = 2, scheme: str = "exact") -> dict[str, Any]:
    return {
        "kinds": [
            {"x402Version": version, "scheme": scheme, "network": network} for network in networks
        ]
    }


async def unpaid(server: Mpp) -> PaymentRequired:
    result = await server.charge(amount="0.01")(x402_request())
    assert isinstance(result, PaymentRequired), result
    return result


class TestFacilitatorNetworkCheck:
    """x402 is offered only on networks the facilitator lists in GET /supported (mppx#1534)."""

    async def test_withholds_x402_on_a_network_the_facilitator_does_not_support(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        facilitator = SupportedFacilitator(kinds("eip155:8453"))
        server = Mpp(methods=facilitator_method(facilitator), realm=REALM, secret_key="k")

        with caplog.at_level("WARNING"):
            result = await unpaid(server)

        assert result.challenge.headers.get("PAYMENT-REQUIRED") is None
        assert [c.method for c in challenges(result)] == ["evm"]
        assert (
            "does not support exact payments on eip155:84532, so routes on it offer no x402 "
            "payment. It supports: eip155:8453." in caplog.text
        )

    async def test_offers_x402_on_a_supported_network_and_asks_once(self) -> None:
        facilitator = SupportedFacilitator(kinds("eip155:8453", "eip155:84532"))
        server = Mpp(methods=facilitator_method(facilitator), realm=REALM, secret_key="k")

        assert payment_required(await unpaid(server)) is not None
        assert payment_required(await unpaid(server)) is not None
        assert facilitator.calls == 1

    @pytest.mark.parametrize(
        "answer",
        [kinds("eip155:84532", version=1), kinds("eip155:84532", scheme="upto"), kinds()],
    )
    async def test_counts_only_exact_x402_v2_kinds(self, answer: dict[str, Any]) -> None:
        server = Mpp(
            methods=facilitator_method(SupportedFacilitator(answer)), realm=REALM, secret_key="k"
        )
        assert payment_required(await unpaid(server)) is None

    async def test_asks_again_a_minute_after_an_unsupported_answer(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        now = [1000.0]
        monkeypatch.setattr(evm_intents.time, "monotonic", lambda: now[0])
        facilitator = SupportedFacilitator(kinds("eip155:8453"))
        server = Mpp(methods=facilitator_method(facilitator), realm=REALM, secret_key="k")

        assert payment_required(await unpaid(server)) is None
        now[0] += 59
        assert payment_required(await unpaid(server)) is None
        assert facilitator.calls == 1

        facilitator.answer = kinds("eip155:84532")
        now[0] += 2
        assert payment_required(await unpaid(server)) is not None
        assert facilitator.calls == 2

    @pytest.mark.parametrize(
        "answer", [RuntimeError("facilitator down"), {"kinds": "nope"}, None, "unreadable"]
    )
    async def test_offers_when_the_check_fails_and_remembers_it_for_a_minute(
        self, answer: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        now = [1000.0]
        monkeypatch.setattr(evm_intents.time, "monotonic", lambda: now[0])
        facilitator = SupportedFacilitator(answer)
        server = Mpp(methods=facilitator_method(facilitator), realm=REALM, secret_key="k")

        assert payment_required(await unpaid(server)) is not None
        assert payment_required(await unpaid(server)) is not None
        assert facilitator.calls == 1

        now[0] += 61
        assert payment_required(await unpaid(server)) is not None
        assert facilitator.calls == 2

    async def test_offers_when_the_check_times_out(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(evm_intents, "_SUPPORTED_TIMEOUT_SECONDS", 0.05)
        facilitator = SupportedFacilitator(kinds("eip155:8453"), delay=5)
        server = Mpp(methods=facilitator_method(facilitator), realm=REALM, secret_key="k")

        with anyio.fail_after(2):
            assert payment_required(await unpaid(server)) is not None
            assert payment_required(await unpaid(server)) is not None
        assert facilitator.calls == 1

    async def test_concurrent_402s_share_one_check(self) -> None:
        facilitator = SupportedFacilitator(kinds("eip155:8453"), delay=0.05)
        server = Mpp(methods=facilitator_method(facilitator), realm=REALM, secret_key="k")
        headers: list[str | None] = []

        async def ask() -> None:
            headers.append(payment_required(await unpaid(server)))

        async with anyio.create_task_group() as group:
            for _ in range(3):
                group.start_soon(ask)

        assert headers == [None, None, None]
        assert facilitator.calls == 1

    async def test_keeps_the_mpp_and_other_x402_offers(self) -> None:
        unsupported = SupportedFacilitator(kinds("eip155:8453"))
        supported = SupportedFacilitator(kinds("eip155:84532"))
        withheld = facilitator_method(unsupported)
        offered = facilitator_method(supported)
        server = Mpp(methods=[tempo_method(), withheld, offered], realm=REALM, secret_key="k")
        handler = server.compose(
            ("tempo/charge", {"amount": "0.01"}),
            (withheld, {"amount": "0.01"}),
            (offered, {"amount": "0.02"}),
        )

        result = await handler(x402_request())

        methods = [c.method for c in challenges(result)]
        assert "tempo" in methods
        assert methods.count("evm") == 2
        header = payment_required(result)
        assert header is not None
        assert [a["amount"] for a in decode_payment_required(header)["accepts"]] == ["20000"]

    async def test_offers_sharing_a_facilitator_share_its_check(self) -> None:
        facilitator = SupportedFacilitator(kinds("eip155:84532"))
        first = facilitator_method(facilitator)
        second = facilitator_method(facilitator)
        server = Mpp(methods=[first, second], realm=REALM, secret_key="k")
        handler = server.compose((first, {"amount": "0.01"}), (second, {"amount": "0.02"}))

        header = payment_required(await handler(x402_request()))

        assert header is not None
        assert len(decode_payment_required(header)["accepts"]) == 2
        assert facilitator.calls == 1

    async def test_follows_a_facilitator_swapped_into_the_intent(self) -> None:
        method = facilitator_method(SupportedFacilitator(kinds("eip155:8453")))
        server = Mpp(methods=method, realm=REALM, secret_key="k")
        assert payment_required(await unpaid(server)) is None

        assert isinstance(method.x402, ChargeIntent)
        method.x402.facilitator = SupportedFacilitator(kinds("eip155:84532"))  # type: ignore[assignment]
        assert payment_required(await unpaid(server)) is not None

    async def test_a_custom_settle_skips_the_check(self) -> None:
        facilitator = SupportedFacilitator(kinds("eip155:8453"))
        method = facilitator_method(facilitator, settle=lambda authorization: "0x" + "cd" * 32)
        server = Mpp(methods=method, realm=REALM, secret_key="k")

        assert payment_required(await unpaid(server)) is not None
        assert facilitator.calls == 0

    async def test_a_siwx_route_keeps_its_x402_offer(self) -> None:
        facilitator = SupportedFacilitator(kinds("eip155:8453"))
        options = siwx.SiwxOptions(origin=URL, store=MemoryStore(), grant=lambda *_: True)
        server = Mpp(
            methods=facilitator_method(facilitator, siwx=options), realm=REALM, secret_key="k"
        )

        header = payment_required(await unpaid(server))

        assert header is not None
        assert siwx.EXTENSION_KEY in decode_payment_required(header).get("extensions", {})
        assert facilitator.calls == 0

    async def test_a_facilitator_without_supported_is_not_checked(self) -> None:
        class Plain:
            async def verify(self, payment_payload: Any, payment_requirements: Any) -> Any:
                return {"isValid": True}

            async def settle(self, payment_payload: Any, payment_requirements: Any) -> Any:
                return {"success": True, "transaction": "0x" + "cd" * 32}

        server = Mpp(methods=facilitator_method(Plain()), realm=REALM, secret_key="k")
        assert payment_required(await unpaid(server)) is not None

    async def test_a_synchronous_supported_is_answered_from_a_thread(self) -> None:
        class Synchronous(SupportedFacilitator):
            def supported(self) -> Any:  # type: ignore[override]
                self.calls += 1
                return kinds("eip155:8453")

        facilitator = Synchronous()
        server = Mpp(methods=facilitator_method(facilitator), realm=REALM, secret_key="k")

        assert payment_required(await unpaid(server)) is None
        assert facilitator.calls == 1

    async def test_a_blocking_supported_neither_holds_the_loop_nor_withholds(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(evm_intents, "_SUPPORTED_TIMEOUT_SECONDS", 0.05)
        released = threading.Event()

        class Blocking(SupportedFacilitator):
            def supported(self) -> Any:  # type: ignore[override]
                self.calls += 1
                released.wait(5)
                return kinds("eip155:8453")

        facilitator = Blocking()
        server = Mpp(methods=facilitator_method(facilitator), realm=REALM, secret_key="k")
        try:
            with anyio.fail_after(1):
                assert payment_required(await unpaid(server)) is not None
        finally:
            released.set()
        # The late answer is dropped: the failed check is remembered and x402 stays offered.
        await anyio.sleep(0.05)
        assert payment_required(await unpaid(server)) is not None
        assert facilitator.calls == 1

    async def test_a_blocked_supported_does_not_hold_up_another_network(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(evm_intents, "_SUPPORTED_TIMEOUT_SECONDS", 0.05)
        released = threading.Event()

        class FirstBlocks(SupportedFacilitator):
            def supported(self) -> Any:  # type: ignore[override]
                self.calls += 1
                if self.calls == 1:
                    released.wait(5)
                return kinds("eip155:84532")

        facilitator = FirstBlocks()
        check = evm_intents._SupportCheck()  # pyright: ignore[reportPrivateUsage]
        try:
            assert await check.supports(facilitator, "eip155:8453") is True
            assert await check.supports(facilitator, "eip155:84532") is True
            assert facilitator.calls == 2
        finally:
            released.set()

    async def test_a_thread_that_never_started_leaves_the_check_usable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(evm_intents, "_SUPPORTED_TIMEOUT_SECONDS", 0.05)

        async def never_dispatched(*args: Any, **kwargs: Any) -> Any:
            await anyio.sleep_forever()

        class Synchronous(SupportedFacilitator):
            def supported(self) -> Any:  # type: ignore[override]
                self.calls += 1
                return kinds("eip155:84532")

        facilitator = Synchronous()
        check = evm_intents._SupportCheck()  # pyright: ignore[reportPrivateUsage]
        with monkeypatch.context() as patch:
            patch.setattr(anyio.to_thread, "run_sync", never_dispatched)
            assert await check.supports(facilitator, "eip155:84532") is True
        assert check._workers == set()  # pyright: ignore[reportPrivateUsage]

    async def test_a_still_blocked_supported_starts_no_second_thread(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(evm_intents, "_SUPPORTED_TIMEOUT_SECONDS", 0.05)
        now = [1000.0]
        # Only the check's clock: the event loop's timeouts keep the real one.
        clock = types.SimpleNamespace(monotonic=lambda: now[0], time=time.time)
        monkeypatch.setattr(evm_intents, "time", clock)
        released = threading.Event()
        returned = threading.Event()

        class Blocking(SupportedFacilitator):
            def supported(self) -> Any:  # type: ignore[override]
                self.calls += 1
                released.wait(5)
                returned.set()
                return kinds("eip155:84532")

        facilitator = Blocking()
        server = Mpp(methods=facilitator_method(facilitator), realm=REALM, secret_key="k")
        try:
            assert payment_required(await unpaid(server)) is not None
            # Past the cooldown, the first call's thread is still blocked: none is added.
            now[0] += 61
            assert payment_required(await unpaid(server)) is not None
            assert facilitator.calls == 1
        finally:
            released.set()
        assert await anyio.to_thread.run_sync(returned.wait, 5)
        check = evm_intents._support_check(facilitator)  # pyright: ignore[reportPrivateUsage]
        with anyio.fail_after(5):
            while check._workers:  # pyright: ignore[reportPrivateUsage]
                await anyio.sleep(0.01)
        # Once it returned, the next check after the cooldown asks again.
        now[0] += 61
        assert payment_required(await unpaid(server)) is not None
        assert facilitator.calls == 2

    @pytest.mark.parametrize(
        "answer",
        [
            {"kinds": [None]},
            {"kinds": [{"x402Version": 2, "scheme": "exact"}]},
            {"kinds": [{"x402Version": "2", "scheme": "exact", "network": "eip155:8453"}]},
        ],
    )
    async def test_offers_when_supported_kinds_are_malformed(self, answer: Any) -> None:
        facilitator = SupportedFacilitator(answer)
        server = Mpp(methods=facilitator_method(facilitator), realm=REALM, secret_key="k")

        assert payment_required(await unpaid(server)) is not None
        assert payment_required(await unpaid(server)) is not None
        assert facilitator.calls == 1

    async def test_composed_offers_check_their_facilitators_together(self) -> None:
        first = SupportedFacilitator(kinds("eip155:84532"), delay=0.3)
        second = SupportedFacilitator(kinds("eip155:84532"), delay=0.3)
        one = facilitator_method(first)
        two = facilitator_method(second)
        server = Mpp(methods=[one, two], realm=REALM, secret_key="k")
        handler = server.compose((one, {"amount": "0.01"}), (two, {"amount": "0.02"}))

        # The checks are shielded from cancellation, so time them rather than use a deadline.
        start = time.monotonic()
        header = payment_required(await handler(x402_request()))
        assert time.monotonic() - start < 0.5

        assert header is not None
        assert len(decode_payment_required(header)["accepts"]) == 2
        assert (first.calls, second.calls) == (1, 1)

    async def test_the_check_does_not_shorten_an_expires_in_challenge(self) -> None:
        facilitator = SupportedFacilitator(kinds("eip155:84532"), delay=0.3)
        server = Mpp(methods=facilitator_method(facilitator), realm=REALM, secret_key="k")
        start = datetime.now(UTC)

        result = await server.charge(amount="0.01", expires_in=timedelta(seconds=60))(
            x402_request()
        )

        expires = challenge(result).expires
        assert expires is not None
        assert datetime.fromisoformat(expires.replace("Z", "+00:00")) - start >= timedelta(
            seconds=60.25
        )

    async def test_logs_only_network_ids(self, caplog: pytest.LogCaptureFixture) -> None:
        answer = kinds("eip155:8453", "bad\nline", "x" * 200)
        server = Mpp(
            methods=facilitator_method(SupportedFacilitator(answer)), realm=REALM, secret_key="k"
        )

        with caplog.at_level("WARNING"):
            await unpaid(server)

        assert "It supports: eip155:8453." in caplog.text
        assert "bad" not in caplog.text

    async def test_equal_clients_get_their_own_checks(self) -> None:
        class Equal(SupportedFacilitator):
            def __eq__(self, other: object) -> bool:
                return isinstance(other, Equal)

            def __hash__(self) -> int:
                return 0

        first = Equal(kinds("eip155:8453"))
        second = Equal(kinds("eip155:84532"))
        request = {"methodDetails": {"chainId": 84532}}

        assert not await ChargeIntent(
            name="USDC", version="2", facilitator=first
        ).x402_offers_network(request)
        assert await ChargeIntent(name="USDC", version="2", facilitator=second).x402_offers_network(
            request
        )
        assert (first.calls, second.calls) == (1, 1)

    async def test_a_collected_client_drops_its_check(self) -> None:
        facilitator = SupportedFacilitator(kinds("eip155:84532"))
        key = id(facilitator)
        intent = ChargeIntent(name="USDC", version="2", facilitator=facilitator)
        assert await intent.x402_offers_network({"methodDetails": {"chainId": 84532}})
        assert key in evm_intents._support_checks  # pyright: ignore[reportPrivateUsage]

        del intent, facilitator
        gc.collect()

        assert key not in evm_intents._support_checks  # pyright: ignore[reportPrivateUsage]

    async def test_a_cancelled_402_still_records_the_answer(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(evm_intents, "_SUPPORTED_TIMEOUT_SECONDS", 0.05)
        facilitator = SupportedFacilitator(kinds("eip155:8453"), delay=5)
        server = Mpp(methods=facilitator_method(facilitator), realm=REALM, secret_key="k")

        with anyio.move_on_after(0.01):
            await unpaid(server)
        with anyio.fail_after(2):
            assert payment_required(await unpaid(server)) is not None
        assert facilitator.calls == 1

    def test_checks_on_separate_event_loops(self) -> None:
        facilitator = SupportedFacilitator(kinds("eip155:84532"), delay=0.2)
        intent = ChargeIntent(name="USDC", version="2", facilitator=facilitator)
        request = {"methodDetails": {"chainId": 84532}}
        results: list[bool] = []

        def run() -> None:
            results.append(anyio.run(intent.x402_offers_network, request))

        threads = [threading.Thread(target=run, daemon=True) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)

        assert results == [True, True]

    async def test_an_offer_that_was_not_advertised_is_not_asked(self) -> None:
        unavailable = SupportedFacilitator(kinds("eip155:8453"))
        available = SupportedFacilitator(kinds("eip155:84532"))
        off = facilitator_method(unavailable, can_offer=lambda request: False)
        on = facilitator_method(available)
        server = Mpp(methods=[off, on], realm=REALM, secret_key="k")
        handler = server.compose((off, {"amount": "0.01"}), (on, {"amount": "0.01"}))

        header = payment_required(await handler(x402_request()))

        assert header is not None
        assert [a["network"] for a in decode_payment_required(header)["accepts"]] == [
            "eip155:84532"
        ]
        assert (unavailable.calls, available.calls) == (0, 1)

    async def test_a_paid_retry_settles_through_the_offer_the_402_advertised(self) -> None:
        class Counting(SupportedFacilitator):
            settles = 0

            async def settle(self, payment_payload: Any, payment_requirements: Any) -> Any:
                self.settles += 1
                return await super().settle(payment_payload, payment_requirements)

        withheld = Counting(kinds("eip155:8453"))
        offered = Counting(kinds("eip155:84532"))
        first = facilitator_method(withheld)
        second = facilitator_method(offered)
        server = Mpp(methods=[first, second], realm=REALM, secret_key="k")
        handler = server.compose((first, {"amount": "0.01"}), (second, {"amount": "0.01"}))

        header = payment_required(await handler(x402_request()))
        assert header is not None
        required = decode_payment_required(header)
        assert len(required["accepts"]) == 1
        signature = sign_x402_payment(
            PAYER,
            dict(required["accepts"][0]),
            URL,
            extensions=dict(required.get("extensions", {})),
        )

        result = await handler(x402_request(signature))

        assert isinstance(result, PaymentVerified), result
        assert (withheld.settles, offered.settles) == (0, 1)

    async def test_a_paid_retry_settles_through_the_offer_its_route_binding_names(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class Counting(SupportedFacilitator):
            settles = 0

            async def settle(self, payment_payload: Any, payment_requirements: Any) -> Any:
                self.settles += 1
                return await super().settle(payment_payload, payment_requirements)

        now = [1000.0]
        monkeypatch.setattr(evm_intents.time, "monotonic", lambda: now[0])
        withheld = Counting(kinds("eip155:8453"))
        offered = Counting(kinds("eip155:84532"))
        first = facilitator_method(withheld)
        second = facilitator_method(offered)
        handler = compose(
            Mpp(methods=first, realm="first.example.com", secret_key="k").compose(
                (first, {"amount": "0.01", "meta": {"plan": "first"}})
            ),
            Mpp(methods=second, realm="second.example.com", secret_key="k").compose(
                (second, {"amount": "0.01", "meta": {"plan": "second"}})
            ),
        )

        header = payment_required(await handler(x402_request()))
        assert header is not None
        required = decode_payment_required(header)
        assert len(required["accepts"]) == 1
        signature = sign_x402_payment(
            PAYER,
            dict(required["accepts"][0]),
            URL,
            extensions=dict(required.get("extensions", {})),
        )
        # The first offer's facilitator starts settling the network before the retry.
        withheld.answer = kinds("eip155:84532")
        now[0] += 61

        result = await handler(x402_request(signature))

        assert isinstance(result, PaymentVerified), result
        assert (withheld.settles, offered.settles) == (0, 1)

    async def test_a_cancelled_request_starts_no_check(self) -> None:
        facilitator = SupportedFacilitator(kinds("eip155:84532"))
        check = evm_intents._SupportCheck()  # pyright: ignore[reportPrivateUsage]

        with anyio.CancelScope() as scope:
            scope.cancel()
            await check.supports(facilitator, "eip155:84532")

        assert scope.cancelled_caught
        assert facilitator.calls == 0


class TestComposedDigestSettings:
    """x402 offers advertised in one PAYMENT-REQUIRED share one route binding (mppx#1398)."""

    async def test_keeps_native_challenges_when_digest_settings_cannot_share_a_header(
        self,
    ) -> None:
        method = evm_method()
        server = Mpp(methods=method, realm=REALM, secret_key="k")
        handler = server.compose(
            (method, {"amount": "0.01", "digest": True}),
            (method, {"amount": "0.02"}),
        )

        # A bodyless request gets no digest, so both offers share one header.
        header = payment_required(await handler(x402_request()))
        assert header is not None
        assert [a["amount"] for a in decode_payment_required(header)["accepts"]] == [
            "10000",
            "20000",
        ]

        # With a body, only the first offer's binding fits the header; every Payment
        # challenge stays.
        result = await handler(http_request(url=URL, method="POST", body=b'{"a":1}'))
        assert {c.request["amount"] for c in challenges(result)} == {"10000", "20000"}
        header = payment_required(result)
        assert header is not None
        required = decode_payment_required(header)
        assert [a["amount"] for a in required["accepts"]] == ["10000"]
        assert "different digest settings" in required.get("error", "")

    async def test_serves_same_terms_offers_with_different_digest_settings(self) -> None:
        method = evm_method()
        server = Mpp(methods=method, realm=REALM, secret_key="k")
        handler = server.compose(
            (method, {"amount": "0.01", "digest": True}),
            (method, {"amount": "0.01"}),
        )

        header = payment_required(
            await handler(http_request(url=URL, method="POST", body=b'{"a":1}'))
        )
        assert header is not None
        required = decode_payment_required(header)
        assert [a["amount"] for a in required["accepts"]] == ["10000"]
        assert "Cannot merge" not in required.get("error", "")

    async def test_serves_different_digest_settings_when_one_offer_is_selected(self) -> None:
        method = evm_method()
        server = Mpp(
            methods=method,
            realm=REALM,
            secret_key="k",
            select_offers=lambda offers, _context: offers[:1],
        )
        handler = server.compose(
            (method, {"amount": "0.01", "digest": True}),
            (method, {"amount": "0.02"}),
        )

        header = payment_required(
            await handler(http_request(url=URL, method="POST", body=b'{"a":1}'))
        )
        assert header is not None
        assert [a["amount"] for a in decode_payment_required(header)["accepts"]] == ["10000"]

    async def test_composes_different_digest_settings_without_x402(self) -> None:
        server = Mpp(methods=tempo_method(), realm=REALM, secret_key="k")
        handler = server.compose(
            ("tempo/charge", {"amount": "1", "digest": True}),
            ("tempo/charge", {"amount": "2"}),
        )

        result = await handler(http_request(url=URL, method="POST", body=b'{"a":1}'))
        amounts = {c.request["amount"] for c in challenges(result)}
        assert amounts == {"1000000", "2000000"}
        assert payment_required(result) is None


@pytest.mark.parametrize("payout", [None, "0x1234", 5])
def test_rejects_a_tempo_binding_without_a_payout_address(payout: Any) -> None:
    extra: dict[str, Any] = {"tempoSettlementBinding": "nonce-v1"}
    if payout is not None:
        extra["tempoSettlement"] = payout
    with pytest.raises(ValueError, match="x402_extra: x402 nonce-v1 binding requires"):
        evm_method(x402_extra=extra)


BAZAAR: dict[str, Any] = {
    "info": {"input": {"method": "GET", "type": "http"}, "output": {"type": "json"}},
    "schema": {"type": "object"},
}


class RecordingFacilitator:
    """Records the payment payloads it was asked to verify and settle."""

    def __init__(self) -> None:
        self.verified: list[dict[str, Any]] = []
        self.settled: list[dict[str, Any]] = []

    async def verify(self, payment_payload: Any, payment_requirements: Any) -> Any:
        self.verified.append(dict(payment_payload))
        return {"isValid": True, "payer": PAYER.address}

    async def settle(self, payment_payload: Any, payment_requirements: Any) -> Any:
        self.settled.append(dict(payment_payload))
        return {
            "success": True,
            "transaction": "0x" + "cd" * 32,
            "network": payment_requirements["network"],
        }

    def payloads(self) -> list[dict[str, Any]]:
        assert len(self.verified) == 1 and len(self.settled) == 1
        return [self.verified[0], self.settled[0]]


def with_resource(signature: str, resource: dict[str, Any] | None) -> str:
    """Replace a payment payload's resource, which the authorization does not sign."""
    payment = dict(decode_payment_signature(signature))
    if resource is None:
        payment.pop("resource", None)
    else:
        payment["resource"] = resource
    return encode_payment_signature(payment)  # type: ignore[arg-type]


async def required_for(server: Mpp, url: str = URL) -> dict[str, Any]:
    header = payment_required(await server.charge(amount="0.01")(x402_request(url=url)))
    assert header is not None
    return dict(decode_payment_required(header))


def facilitator_method(facilitator: Any, **kwargs: Any) -> ServerMethod:
    return evm_charge(
        currency=BASE_SEPOLIA_USDC,
        recipient=RECIPIENT,
        facilitator=facilitator,
        **kwargs,
    )


async def verify_unscoped(
    method: ServerMethod, sign: Any, url: str = URL
) -> tuple[Credential, Receipt]:
    """Pay a route without scope, body or metadata, which third-party x402 clients can pay."""
    assert method.resolve_request is not None and method.x402 is not None
    request = method.resolve_request(RequestContext(request={"amount": "0.01"}))
    assert isinstance(request, dict)
    result = await verify_or_challenge(
        authorization=None,
        intent=method.x402,
        request=request,
        realm=REALM,
        secret_key="k",
        method="evm",
        x402=X402Input(
            resource_url=url, payment_signature=sign(method.x402.x402_requirements(request))
        ),
    )
    assert isinstance(result, tuple), result
    return result


class TestX402Extensions:
    async def test_declared_extensions_sit_beside_the_route_binding_and_reach_the_facilitator(
        self,
    ) -> None:
        facilitator = RecordingFacilitator()
        server = Mpp(
            methods=evm_charge(
                currency=BASE_SEPOLIA_USDC,
                recipient=RECIPIENT,
                facilitator=facilitator,  # type: ignore[arg-type]
                # A declared `mppx` extension can't replace the route binding.
                x402_extensions={"bazaar": BAZAAR, "mppx": BAZAAR},
            ),
            realm=REALM,
            secret_key="k",
        )
        required = await required_for(server)
        assert required["extensions"]["bazaar"] == BAZAAR
        assert required["extensions"]["mppx"]["info"]["method"] == "GET"

        signature = sign_x402_payment(
            PAYER, dict(required["accepts"][0]), URL, extensions=dict(required["extensions"])
        )
        result = await server.charge(amount="0.01")(x402_request(signature))

        assert isinstance(result, PaymentVerified), result
        echoed = decode_payment_signature(signature)["extensions"]  # type: ignore[typeddict-item]
        assert "mppx" in echoed
        for payload in facilitator.payloads():
            # The route binding is checked here and stays here.
            assert payload["extensions"] == {"bazaar": echoed["bazaar"]}
            assert payload["resource"] == {"url": URL}

    async def test_facilitator_gets_a_third_party_clients_extensions_and_resource(self) -> None:
        facilitator = RecordingFacilitator()
        resource = {"description": "A paid route.", "url": URL}

        await verify_unscoped(
            facilitator_method(facilitator),
            lambda offer: with_resource(
                sign_x402_payment(PAYER, dict(offer), URL, extensions={"bazaar": BAZAAR}),
                resource,
            ),
        )

        for payload in facilitator.payloads():
            assert payload["extensions"] == {"bazaar": BAZAAR}
            assert payload["resource"] == resource

    async def test_payload_without_a_resource_reaches_the_facilitator_with_the_route_resource(
        self,
    ) -> None:
        facilitator = RecordingFacilitator()

        await verify_unscoped(
            facilitator_method(facilitator),
            lambda offer: sign_x402_payment(
                PAYER, dict(offer), None, extensions={"bazaar": BAZAAR}
            ),
        )

        for payload in facilitator.payloads():
            assert payload["extensions"] == {"bazaar": BAZAAR}
            assert payload["resource"] == {"url": URL}

    async def test_facilitator_does_not_get_an_echoed_siwx_extension(self) -> None:
        facilitator = RecordingFacilitator()
        server = Mpp(
            methods=evm_charge(
                currency=BASE_SEPOLIA_USDC,
                recipient=RECIPIENT,
                facilitator=facilitator,  # type: ignore[arg-type]
                x402_extensions={"bazaar": BAZAAR},
                siwx=SiwxOptions(
                    origin="https://api.example.com",
                    store=MemoryStore(),
                    grant=lambda *_: False,
                ),
            ),
            realm=REALM,
            secret_key="k",
        )
        queried = URL + "?q=private&token=abc"
        required = await required_for(server, queried)
        assert "token=abc" in required["extensions"]["sign-in-with-x"]["info"]["uri"]
        # A spec-compliant client echoes every extension the challenge declared.
        signature = sign_x402_payment(
            PAYER, dict(required["accepts"][0]), queried, extensions=dict(required["extensions"])
        )

        result = await server.charge(amount="0.01")(x402_request(signature, url=queried))

        assert isinstance(result, PaymentVerified), result
        for payload in facilitator.payloads():
            # Neither the SIWX proof nor the route binding, whose scope holds the query.
            assert sorted(payload["extensions"]) == ["bazaar"]
            assert "token=abc" not in json.dumps(payload)
            assert "_mppx_scope" not in json.dumps(payload)

    async def test_facilitator_edits_to_verify_do_not_reach_settle(self) -> None:
        class Editing(RecordingFacilitator):
            async def verify(self, payment_payload: Any, payment_requirements: Any) -> Any:
                payment_payload["extensions"]["bazaar"]["info"]["edited"] = True
                payment_payload["resource"]["description"] = "edited"
                return await super().verify(payment_payload, payment_requirements)

        facilitator = Editing()
        resource = {"description": "A paid route.", "url": URL}

        await verify_unscoped(
            facilitator_method(facilitator),
            lambda offer: with_resource(
                sign_x402_payment(PAYER, dict(offer), URL, extensions={"bazaar": BAZAAR}),
                resource,
            ),
        )

        settled = facilitator.payloads()[-1]
        assert settled["extensions"] == {"bazaar": BAZAAR}
        assert settled["resource"] == resource

    async def test_facilitator_gets_no_resource_whose_url_cannot_be_parsed(self) -> None:
        facilitator = RecordingFacilitator()

        await verify_unscoped(
            facilitator_method(facilitator),
            lambda offer: with_resource(
                sign_x402_payment(PAYER, dict(offer), URL), {"url": "http://[::1"}
            ),
            "http://[::1",
        )

        for payload in facilitator.payloads():
            assert "resource" not in payload

    def test_refuses_oversized_extensions(self) -> None:
        big = {"info": {"blob": "a" * (16 * 1024)}, "schema": {}}
        with pytest.raises(ValueError, match="at most 16384 bytes"):
            facilitator_method(RecordingFacilitator(), x402_extensions={"bazaar": big})

    async def test_facilitator_gets_the_resource_without_the_query_string(self) -> None:
        facilitator = RecordingFacilitator()
        queried = URL + "?q=private&token=abc#section"
        resource = {"description": "A paid route.", "url": queried}

        await verify_unscoped(
            facilitator_method(facilitator),
            lambda offer: with_resource(
                sign_x402_payment(PAYER, dict(offer), queried, extensions={"bazaar": BAZAAR}),
                resource,
            ),
            queried,
        )

        for payload in facilitator.payloads():
            assert payload["resource"] == {"description": "A paid route.", "url": URL}

    async def test_native_credentials_forward_no_extensions(self) -> None:
        facilitator = RecordingFacilitator()
        intent = ChargeIntent(
            name="USDC",
            version="2",
            facilitator=facilitator,  # type: ignore[arg-type]
            x402_extensions={"bazaar": BAZAAR},
        )
        echo = ChallengeEcho(id="c", realm=REALM, method="evm", intent="charge", request="e30")
        credential = Credential(challenge=echo, payload={}, _x402_payment={"extensions": {}})
        payload = {
            "from": PAYER.address,
            "to": RECIPIENT,
            "value": "1",
            "validAfter": "0",
            "validBefore": "1",
            "nonce": "0x" + "00" * 32,
            "signature": "0x" + "00" * 65,
        }
        request = {"amount": "1", "currency": RECIPIENT, "recipient": RECIPIENT}
        request["methodDetails"] = {"chainId": 84532}  # type: ignore[assignment]
        payment, _ = intent._facilitator_payment(credential, payload, request)
        assert "extensions" not in payment
        assert "resource" not in payment

    async def test_composed_offers_keep_every_offer_when_one_declares_extensions(self) -> None:
        facilitator = RecordingFacilitator()
        server = Mpp(
            methods=[
                evm_charge(
                    currency=BASE_SEPOLIA_USDC,
                    recipient=RECIPIENT,
                    facilitator=facilitator,  # type: ignore[arg-type]
                    x402_extensions={"bazaar": BAZAAR},
                ),
                evm_charge(
                    currency=BASE_USDC,
                    recipient=RECIPIENT,
                    facilitator=facilitator,  # type: ignore[arg-type]
                ),
            ],
            realm=REALM,
            secret_key="k",
        )
        required = await required_for(server)
        assert "Cannot merge" not in required.get("error", "")
        assert [offer["network"] for offer in required["accepts"]] == [
            "eip155:84532",
            "eip155:8453",
        ]
        assert required["extensions"]["bazaar"] == BAZAAR

    async def test_composed_offers_declaring_one_extension_differently_are_not_merged(
        self,
    ) -> None:
        facilitator = RecordingFacilitator()
        server = Mpp(
            methods=[
                evm_charge(
                    currency=BASE_SEPOLIA_USDC,
                    recipient=RECIPIENT,
                    facilitator=facilitator,  # type: ignore[arg-type]
                    x402_extensions={"bazaar": BAZAAR},
                ),
                evm_charge(
                    currency=BASE_USDC,
                    recipient=RECIPIENT,
                    facilitator=facilitator,  # type: ignore[arg-type]
                    x402_extensions={"bazaar": {**BAZAAR, "schema": {}}},
                ),
            ],
            realm=REALM,
            secret_key="k",
        )
        required = await required_for(server)
        assert "Cannot merge" in required["error"]
        assert len(required["accepts"]) == 1

    def test_rejects_a_non_object_extensions(self) -> None:
        with pytest.raises(ValueError, match="x402_extensions must be an object"):
            evm_method(x402_extensions=["bazaar"])

    def test_rejects_non_json_extensions(self) -> None:
        with pytest.raises(ValueError, match="x402_extensions must be canonical JSON"):
            evm_method(x402_extensions={"bazaar": object()})

    @pytest.mark.parametrize(
        "declared",
        [{"bazaar": "on"}, {"bazaar": {"info": {}}}, {"bazaar": {"info": [], "schema": {}}}],
    )
    def test_rejects_extensions_without_info_and_schema(self, declared: dict[str, Any]) -> None:
        with pytest.raises(ValueError, match="x402_extensions.bazaar must be an object"):
            evm_method(x402_extensions=declared)
