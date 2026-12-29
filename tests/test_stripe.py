"""Tests for the Stripe payment method."""

from __future__ import annotations

import base64
import math
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib.metadata import version
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from pydantic import ValidationError

from mpp import Challenge, ChallengeEcho, Credential, errors
from mpp.amount import Amount
from mpp.errors import (
    CredentialReplayedError,
    InvalidChallengeError,
    NoMethodFoundError,
    PaymentActionRequiredError,
    PaymentExpiredError,
    PaymentOutcomeUnknownError,
    StripeChargeError,
    VerificationFailedError,
)
from mpp.methods.stripe import ChargeIntent, StripeMethod
from mpp.methods.stripe import client as stripe_client
from mpp.methods.stripe import server as stripe_server
from mpp.methods.stripe._defaults import MACHINE_PAYMENTS_API_VERSION
from mpp.methods.stripe.client import OnChallengeParameters, SptTerms
from mpp.methods.stripe.intents import _resolve_payment_intents
from mpp.methods.stripe.schemas import ChargeRequest, StripeCredentialPayload
from mpp.runtime import CredentialParams
from mpp.server import Mpp, ServerMethod
from tests import challenges, http_request

# ──────────────────────────────────────────────────────────────────
# Schema tests
# ──────────────────────────────────────────────────────────────────


class TestStripeCredentialPayload:
    def test_valid_payload(self):
        payload = StripeCredentialPayload.model_validate({"spt": "spt_test_123"})
        assert payload.spt == "spt_test_123"

    def test_missing_spt(self):
        with pytest.raises(ValidationError):
            StripeCredentialPayload.model_validate({"externalId": "order-42"})


class TestChargeRequest:
    def test_valid_request(self):
        req = ChargeRequest.model_validate(
            {
                "amount": "150",
                "currency": "usd",
                "methodDetails": {
                    "networkId": "bn_test",
                    "paymentMethodTypes": ["card"],
                },
            }
        )
        assert req.amount == Amount(150)
        assert req.currency == "usd"
        assert req.methodDetails.networkId == "bn_test"
        assert req.methodDetails.paymentMethodTypes == ["card"]

    def test_missing_method_details(self):
        with pytest.raises(ValidationError):
            ChargeRequest.model_validate(
                {
                    "amount": "150",
                    "currency": "usd",
                }
            )

    def test_empty_payment_method_types(self):
        with pytest.raises(ValidationError):
            ChargeRequest.model_validate(
                {
                    "amount": "150",
                    "currency": "usd",
                    "methodDetails": {
                        "networkId": "bn_test",
                        "paymentMethodTypes": [],
                    },
                }
            )


# ──────────────────────────────────────────────────────────────────
# Client tests
# ──────────────────────────────────────────────────────────────────


def _make_challenge(**overrides: Any) -> Challenge:
    defaults = {
        "id": "test-challenge-id",
        "method": "stripe",
        "intent": "charge",
        "request": {
            "amount": "150",
            "currency": "usd",
            "methodDetails": {
                "networkId": "bn_test",
                "paymentMethodTypes": ["card"],
            },
        },
        "realm": "api.example.com",
        "request_b64": "eyJ0ZXN0IjoidHJ1ZSJ9",
        "expires": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
    }
    defaults.update(overrides)
    return Challenge(**defaults)


async def _wire(method: ServerMethod, **options: Any) -> dict[str, Any]:
    """Return the wire request of the challenge ``method`` issues for route ``options``."""
    server = Mpp(methods=method, realm="api.example.com", secret_key="secret")
    [issued] = challenges(await server.charge(**options)(http_request()))
    return issued.request


class TestStripeMethod:
    @pytest.mark.asyncio
    async def test_create_credential(self):
        async def fake_create_token(params: OnChallengeParameters) -> str:
            assert params.amount == "150"
            assert params.currency == "usd"
            assert params.external_id is None
            assert params.network_id == "bn_test"
            assert params.payment_method_types == ["card"]
            assert params.payment_method == "pm_card_visa"
            return "spt_test_abc"

        method = StripeMethod(
            create_token=fake_create_token,
            payment_method="pm_card_visa",
        )

        challenge = _make_challenge()
        cred = await method.create_credential(challenge)

        assert cred.payload["spt"] == "spt_test_abc"
        assert cred.challenge.method == "stripe"
        assert cred.challenge.intent == "charge"

    @pytest.mark.asyncio
    async def test_create_credential_passes_request_external_id_to_callback(self):
        async def fake_create_token(params: OnChallengeParameters) -> str:
            assert params.external_id == "order-42"
            return "spt_test_abc"

        method = StripeMethod(
            create_token=fake_create_token,
            payment_method="pm_card_visa",
        )

        challenge = _make_challenge(
            request={
                "amount": "150",
                "currency": "usd",
                "externalId": "order-42",
                "methodDetails": {
                    "networkId": "bn_test",
                    "paymentMethodTypes": ["card"],
                },
            }
        )
        cred = await method.create_credential(challenge)

        assert cred.payload == {"spt": "spt_test_abc", "externalId": "order-42"}

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("request_external_id", "fallback", "expected"),
        [
            (None, None, None),
            (None, "fallback-7", "fallback-7"),
            ("order-42", "fallback-7", "order-42"),
        ],
    )
    async def test_create_credential_payload_external_id(
        self, request_external_id: str | None, fallback: str | None, expected: str | None
    ):
        """The request externalId is echoed and takes precedence over the fallback."""

        async def fake_create_token(params: OnChallengeParameters) -> str:
            return "spt_test_abc"

        method = StripeMethod(
            create_token=fake_create_token,
            payment_method="pm_card_visa",
            external_id=fallback,
        )
        request: dict[str, Any] = {
            "amount": "150",
            "currency": "usd",
            "methodDetails": {"networkId": "bn_test", "paymentMethodTypes": ["card"]},
        }
        if request_external_id is not None:
            request["externalId"] = request_external_id

        cred = await method.create_credential(_make_challenge(request=request))

        assert cred.payload.get("externalId") == expected

    @pytest.mark.asyncio
    async def test_create_credential_no_create_token_raises(self):
        method = StripeMethod(
            payment_method="pm_card_visa",
        )

        challenge = _make_challenge()
        with pytest.raises(ValueError, match="create_token"):
            await method.create_credential(challenge)

    @pytest.mark.asyncio
    async def test_create_credential_no_payment_method_raises(self):
        async def fake_create_token(params: OnChallengeParameters) -> str:
            return "spt_test_abc"

        method = StripeMethod(
            create_token=fake_create_token,
        )

        challenge = _make_challenge()
        with pytest.raises(ValueError, match="payment_method"):
            await method.create_credential(challenge)

    @pytest.mark.asyncio
    async def test_create_credential_missing_network_id_raises(self):
        """networkId is required in challenge.methodDetails."""

        async def fake_create_token(params: OnChallengeParameters) -> str:
            return "spt_test_abc"

        method = StripeMethod(
            create_token=fake_create_token,
            payment_method="pm_card_visa",
        )

        challenge = _make_challenge(
            request={
                "amount": "150",
                "currency": "usd",
                "methodDetails": {
                    "paymentMethodTypes": ["card"],
                },
            }
        )
        with pytest.raises(ValueError, match="networkId is required"):
            await method.create_credential(challenge)

    @pytest.mark.asyncio
    async def test_create_credential_missing_payment_method_types_raises(self):
        async def fake_create_token(params: OnChallengeParameters) -> str:
            return "spt_test_abc"

        method = StripeMethod(
            create_token=fake_create_token,
            payment_method="pm_card_visa",
        )

        challenge = _make_challenge(
            request={
                "amount": "150",
                "currency": "usd",
                "methodDetails": {
                    "networkId": "bn_test",
                },
            }
        )

        with pytest.raises(ValueError, match="paymentMethodTypes is required"):
            await method.create_credential(challenge)

    @pytest.mark.asyncio
    async def test_create_credential_rejects_metadata_external_id(self):
        """metadata.externalId is reserved."""

        async def fake_create_token(params: OnChallengeParameters) -> str:
            return "spt_test_abc"

        method = StripeMethod(
            create_token=fake_create_token,
            payment_method="pm_card_visa",
        )

        challenge = _make_challenge(
            request={
                "amount": "150",
                "currency": "usd",
                "methodDetails": {
                    "networkId": "bn_test",
                    "paymentMethodTypes": ["card"],
                    "metadata": {"externalId": "should-fail"},
                },
            }
        )
        with pytest.raises(ValueError, match="externalId is reserved"):
            await method.create_credential(challenge)

    async def test_transform_request(self):
        method = stripe_server.charge(
            external_id="order-42",
            network_id="bn_test",
            payment_method_types=["card"],
            secret_key="sk_test_123",
        )

        result = await _wire(method, amount="1.50", currency="usd")

        assert result["externalId"] == "order-42"
        assert result["methodDetails"]["networkId"] == "bn_test"
        assert result["methodDetails"]["paymentMethodTypes"] == ["card"]

    async def test_transform_request_rejects_network_id_override(self):
        method = stripe_server.charge(
            network_id="bn_default",
            payment_method_types=["card"],
            secret_key="sk_test_123",
        )

        with pytest.raises(ValueError, match="network_id does not match the configured value"):
            await _wire(method, amount="1.50", currency="usd", network_id="bn_override")

    async def test_transform_request_rejects_payment_method_types_override(self):
        method = stripe_server.charge(
            network_id="bn_test",
            payment_method_types=["card"],
            secret_key="sk_test_123",
        )

        with pytest.raises(
            ValueError, match="payment_method_types does not match the configured value"
        ):
            await _wire(method, amount="1.50", currency="usd", payment_method_types=["sepa_debit"])

    def test_method_name(self):
        method = stripe_server.charge(network_id="bn_test", secret_key="sk_test_123")
        assert method.name == "stripe"

    @pytest.mark.asyncio
    async def test_expires_at_from_challenge(self):
        """Verify expires_at is computed from the challenge's expires field."""
        recorded_params: list[OnChallengeParameters] = []

        async def fake_create_token(params: OnChallengeParameters) -> str:
            recorded_params.append(params)
            return "spt_test"

        method = StripeMethod(
            create_token=fake_create_token,
            payment_method="pm_card_visa",
        )

        expires = (datetime.now(UTC) + timedelta(hours=2)).isoformat()
        challenge = _make_challenge(expires=expires)
        await method.create_credential(challenge)

        expected = math.floor(datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp())
        assert recorded_params[0].expires_at == expected

    @pytest.mark.asyncio
    async def test_expires_at_fallback_when_no_expires(self):
        """When challenge has no expires, default to now + 1 hour."""
        recorded_params: list[OnChallengeParameters] = []

        async def fake_create_token(params: OnChallengeParameters) -> str:
            recorded_params.append(params)
            return "spt_test"

        method = StripeMethod(
            create_token=fake_create_token,
            payment_method="pm_card_visa",
        )

        challenge = _make_challenge(expires=None)
        before = math.floor(time.time()) + 3600
        await method.create_credential(challenge)
        after = math.floor(time.time()) + 3600

        assert before <= recorded_params[0].expires_at <= after


class TestStripeChargeSpt:
    @pytest.mark.asyncio
    async def test_pays_with_held_spt_string(self):
        method = StripeMethod(spt="spt_held_123")
        request = {
            "amount": "150",
            "currency": "usd",
            "externalId": "order_456",
            "methodDetails": {"networkId": "bn_test", "paymentMethodTypes": ["card"]},
        }

        cred = await method.create_credential(_make_challenge(request=request))

        assert cred.payload == {"spt": "spt_held_123", "externalId": "order_456"}

    @pytest.mark.asyncio
    async def test_spt_callback_receives_challenge_terms(self):
        received: list[SptTerms] = []

        async def spt(terms: SptTerms) -> str:
            received.append(terms)
            return "spt_held_123"

        challenge = _make_challenge()
        cred = await StripeMethod(spt=spt).create_credential(challenge)

        assert cred.payload == {"spt": "spt_held_123"}
        [terms] = received
        assert terms.amount == "150"
        assert terms.currency == "usd"
        assert terms.network_id == "bn_test"
        assert terms.challenge is challenge
        assert isinstance(terms.expires_at, int)
        assert not hasattr(terms, "payment_method")

    @pytest.mark.asyncio
    async def test_needs_no_payment_method(self):
        method = stripe_client.charge(spt=lambda _terms: "spt_held_123")
        challenge = _make_challenge()

        authorization = await method.create_credential(CredentialParams(challenge=challenge))

        assert Credential.from_authorization(authorization).payload == {"spt": "spt_held_123"}

    @pytest.mark.asyncio
    async def test_rejects_empty_spt(self):
        async def spt(_terms: SptTerms) -> str:
            return ""

        with pytest.raises(ValueError, match="An SPT is required to pay"):
            await StripeMethod(spt=spt).create_credential(_make_challenge())

    @pytest.mark.asyncio
    async def test_rejects_empty_created_token(self):
        async def fake_create_token(params: OnChallengeParameters) -> str:
            return ""

        method = StripeMethod(create_token=fake_create_token, payment_method="pm_card_visa")
        with pytest.raises(ValueError, match="An SPT is required to pay"):
            await method.create_credential(_make_challenge())

    def test_requires_create_token_or_spt(self):
        with pytest.raises(ValueError, match="requires either create_token or spt"):
            stripe_client.charge()

    def test_rejects_spt_with_create_token_or_payment_method(self):
        async def fake_create_token(params: OnChallengeParameters) -> str:
            return "spt_test"

        with pytest.raises(ValueError, match="can't be combined"):
            stripe_client.charge(spt="spt_held_123", create_token=fake_create_token)
        with pytest.raises(ValueError, match="can't be combined"):
            stripe_client.charge(spt="spt_held_123", payment_method="pm_card_visa")


# ──────────────────────────────────────────────────────────────────
# Server intent tests
# ──────────────────────────────────────────────────────────────────


def _make_credential(
    spt: str = "spt_test_abc",
    expires: str | None = None,
    external_id: str | None = None,
) -> Credential:
    if expires is None:
        expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    payload: dict[str, Any] = {"spt": spt}
    if external_id is not None:
        payload["externalId"] = external_id
    return Credential(
        challenge=ChallengeEcho(
            id="test-challenge-id",
            realm="api.example.com",
            method="stripe",
            intent="charge",
            request="eyJ0ZXN0IjoidHJ1ZSJ9",
            expires=expires,
        ),
        payload=payload,
        source="stripe:test",
    )


SAMPLE_REQUEST: dict[str, Any] = {
    "amount": "150",
    "currency": "usd",
    "methodDetails": {
        "networkId": "bn_test",
        "paymentMethodTypes": ["card"],
    },
}


@dataclass
class FakeLastResponse:
    headers: dict[str, str] | None = None


@dataclass
class FakePaymentIntent:
    id: str = "pi_test_123"
    status: str = "succeeded"
    last_response: FakeLastResponse | None = None


class FakePaymentIntents:
    def __init__(self, result: FakePaymentIntent | None = None):
        self._result = result or FakePaymentIntent()

    def create(self, *args: Any, **kwargs: Any) -> FakePaymentIntent:
        return self._result


class FakeAsyncPaymentIntents:
    def __init__(self, result: FakePaymentIntent | None = None):
        self._result = result or FakePaymentIntent()
        self.create_async = AsyncMock(return_value=self._result)

    def create(self, *args: Any, **kwargs: Any) -> FakePaymentIntent:
        raise AssertionError("create() should not be called when create_async() is available")


class FakeStripeClient:
    """Legacy-style client with client.payment_intents."""

    def __init__(self, result: FakePaymentIntent | None = None):
        self.payment_intents = FakePaymentIntents(result)


class FakeV1:
    def __init__(self, result: FakePaymentIntent | None = None):
        self.payment_intents = FakePaymentIntents(result)


class FakeModernStripeClient:
    """Modern-style client with client.v1.payment_intents (stripe-python v8+)."""

    def __init__(self, result: FakePaymentIntent | None = None):
        self.v1 = FakeV1(result)


class FakeAsyncStripeClient:
    def __init__(self, result: FakePaymentIntent | None = None):
        self.payment_intents = FakeAsyncPaymentIntents(result)


class TestResolvePaymentIntents:
    def test_modern_client_v1(self):
        client = FakeModernStripeClient()
        pi = _resolve_payment_intents(client)
        assert pi is client.v1.payment_intents

    def test_legacy_client(self):
        client = FakeStripeClient()
        pi = _resolve_payment_intents(client)
        assert pi is client.payment_intents

    def test_unsupported_client_raises(self):
        with pytest.raises(TypeError, match="Unsupported Stripe client"):
            _resolve_payment_intents(object())


class TestChargeIntent:
    @pytest.mark.asyncio
    async def test_verify_with_client_success(self):
        intent = ChargeIntent(client=FakeStripeClient())
        credential = _make_credential()
        receipt = await intent.verify(credential, SAMPLE_REQUEST)

        assert receipt.status == "success"
        assert receipt.reference == "pi_test_123"
        assert receipt.method == "stripe"

    @pytest.mark.asyncio
    async def test_verify_with_modern_client_success(self):
        """Verify works with client.v1.payment_intents (stripe-python v8+)."""
        intent = ChargeIntent(client=FakeModernStripeClient())
        credential = _make_credential()
        receipt = await intent.verify(credential, SAMPLE_REQUEST)

        assert receipt.status == "success"
        assert receipt.reference == "pi_test_123"
        assert receipt.method == "stripe"

    @pytest.mark.asyncio
    async def test_verify_prefers_async_client_method(self):
        intent = ChargeIntent(client=FakeAsyncStripeClient())
        credential = _make_credential()
        receipt = await intent.verify(credential, SAMPLE_REQUEST)

        assert receipt.status == "success"
        assert intent._client is not None
        intent._client.payment_intents.create_async.assert_awaited_once()

    # Scenarios from mpp-tools conformance/vectors/stripe-external-id-binding.json.
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("request_external_id", "payload_external_id", "expected"),
        [
            ("server-order-123", "server-order-123", "server-order-123"),
            (None, "attacker-order-999", None),
        ],
        ids=["matching_external_id", "payload_only_external_id_not_attributed"],
    )
    async def test_verify_external_id_binding(
        self,
        request_external_id: str | None,
        payload_external_id: str,
        expected: str | None,
    ):
        intent = ChargeIntent(client=FakeStripeClient())
        request = dict(SAMPLE_REQUEST)
        if request_external_id is not None:
            request["externalId"] = request_external_id

        receipt = await intent.verify(_make_credential(external_id=payload_external_id), request)

        assert receipt.status == "success"
        assert receipt.reference == "pi_test_123"
        assert receipt.external_id == expected

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "payload_external_id",
        ["attacker-order-999", None],
        ids=["forged_payload_external_id", "missing_payload_external_id"],
    )
    async def test_verify_rejects_unbound_external_id_before_stripe(
        self, payload_external_id: str | None
    ):
        client = FakeAsyncStripeClient()
        intent = ChargeIntent(client=client)

        with pytest.raises(InvalidChallengeError) as excinfo:
            await intent.verify(
                _make_credential(external_id=payload_external_id),
                {**SAMPLE_REQUEST, "externalId": "server-order-123"},
            )

        assert excinfo.value.type == "https://paymentauth.org/problems/invalid-challenge"
        assert "credential externalId does not match this route request" in str(excinfo.value)
        client.payment_intents.create_async.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_verify_rejects_replayed_payment_intent_with_bound_external_id(self):
        replayed_pi = FakePaymentIntent(
            last_response=FakeLastResponse(headers={"idempotent-replayed": "true"})
        )
        intent = ChargeIntent(client=FakeStripeClient(result=replayed_pi))

        with pytest.raises(CredentialReplayedError) as excinfo:
            await intent.verify(
                _make_credential(external_id="server-order-123"),
                {**SAMPLE_REQUEST, "externalId": "server-order-123"},
            )

        assert excinfo.value.type == "https://paymentauth.org/problems/invalid-challenge"

    @pytest.mark.asyncio
    async def test_verify_expired_challenge(self):
        intent = ChargeIntent(client=FakeStripeClient())
        expired = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
        credential = _make_credential(expires=expired)

        with pytest.raises(PaymentExpiredError):
            await intent.verify(credential, SAMPLE_REQUEST)

    @pytest.mark.asyncio
    async def test_verify_requires_action(self):
        pi = FakePaymentIntent(status="requires_action")
        intent = ChargeIntent(client=FakeStripeClient(result=pi))
        credential = _make_credential()

        with pytest.raises(PaymentActionRequiredError):
            await intent.verify(credential, SAMPLE_REQUEST)

    @pytest.mark.asyncio
    async def test_verify_failed_status(self):
        pi = FakePaymentIntent(status="requires_payment_method")
        intent = ChargeIntent(client=FakeStripeClient(result=pi))
        credential = _make_credential()

        with pytest.raises(StripeChargeError) as caught:
            await intent.verify(credential, SAMPLE_REQUEST)
        assert caught.value.code == "stripe.payment_failed"
        assert caught.value.stripe["status"] == "requires_payment_method"

    @pytest.mark.asyncio
    async def test_verify_missing_spt(self):
        intent = ChargeIntent(client=FakeStripeClient())
        credential = Credential(
            challenge=ChallengeEcho(
                id="test-challenge-id",
                realm="api.example.com",
                method="stripe",
                intent="charge",
                request="eyJ0ZXN0IjoidHJ1ZSJ9",
                expires=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            ),
            payload={"not_spt": "bad"},
        )

        with pytest.raises(VerificationFailedError, match="spt"):
            await intent.verify(credential, SAMPLE_REQUEST)

    @pytest.mark.asyncio
    async def test_verify_invalid_method_details(self):
        intent = ChargeIntent(client=FakeStripeClient())
        credential = _make_credential()

        with pytest.raises(VerificationFailedError, match="Invalid charge request"):
            await intent.verify(credential, {**SAMPLE_REQUEST, "methodDetails": "bad"})

    @pytest.mark.asyncio
    async def test_verify_client_exception(self):
        class FailingIntents:
            def create(self, *args: Any, **kwargs: Any) -> Any:
                raise RuntimeError("Stripe API error")

        class FailingClient:
            payment_intents = FailingIntents()

        intent = ChargeIntent(client=FailingClient())
        credential = _make_credential()

        with pytest.raises(PaymentOutcomeUnknownError):
            await intent.verify(credential, SAMPLE_REQUEST)

    def test_no_client_or_secret_key_raises(self):
        with pytest.raises(ValueError, match="Either client or secret_key"):
            ChargeIntent()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "headers",
        [
            {"idempotent-replayed": "true"},
            {"Idempotent-Replayed": "TRUE"},
            {"IDEMPOTENT-REPLAYED": "true"},
        ],
    )
    async def test_rejects_replayed_credential_client(self, headers: dict[str, str]):
        replayed_pi = FakePaymentIntent(last_response=FakeLastResponse(headers=headers))
        intent = ChargeIntent(client=FakeStripeClient(result=replayed_pi))
        credential = _make_credential()

        with pytest.raises(CredentialReplayedError, match="already been processed"):
            await intent.verify(credential, SAMPLE_REQUEST)

    @pytest.mark.asyncio
    async def test_analytics_metadata(self):
        """Verify analytics metadata is passed to PaymentIntent creation."""
        captured: list[tuple[tuple, dict]] = []

        class CapturingIntents:
            def create(self, *args: Any, **kwargs: Any) -> FakePaymentIntent:
                captured.append((args, kwargs))
                return FakePaymentIntent()

        class CapturingClient:
            payment_intents = CapturingIntents()

        intent = ChargeIntent(client=CapturingClient())
        credential = _make_credential()
        await intent.verify(credential, SAMPLE_REQUEST)

        params = captured[0][0][0]
        metadata = params["metadata"]
        assert metadata == {
            "machine_payment": "true",
            "mpp_sdk": f"pympp/{version('pympp')}",
            "mpp_challenge_id": "test-challenge-id",
            "mpp_intent": "charge",
        }

    @pytest.mark.asyncio
    async def test_idempotency_key(self):
        """Verify idempotency keys use the MPP namespace."""
        captured: list[tuple[tuple, dict]] = []

        class CapturingIntents:
            def create(self, *args: Any, **kwargs: Any) -> FakePaymentIntent:
                captured.append((args, kwargs))
                return FakePaymentIntent()

        class CapturingClient:
            payment_intents = CapturingIntents()

        intent = ChargeIntent(client=CapturingClient())
        credential = _make_credential(spt="spt_test_xyz")
        await intent.verify(credential, SAMPLE_REQUEST)

        options = captured[0][1]["options"]
        assert options["idempotency_key"] == "mpp_test-challenge-id_spt_test_xyz"
        assert options["max_network_retries"] == 0
        assert options["headers"] == {
            "X-Request-Source": 'service="pympp"; project="machine_payments"'
        }
        assert options["stripe_version"] == MACHINE_PAYMENTS_API_VERSION

    @pytest.mark.asyncio
    async def test_client_request_body_is_first_positional_arg(self):
        """Verify request body is passed as first positional arg (Stripe SDK convention)."""
        captured: list[tuple[tuple, dict]] = []

        class CapturingIntents:
            def create(self, *args: Any, **kwargs: Any) -> FakePaymentIntent:
                captured.append((args, kwargs))
                return FakePaymentIntent()

        class CapturingClient:
            payment_intents = CapturingIntents()

        intent = ChargeIntent(client=CapturingClient())
        credential = _make_credential()
        await intent.verify(credential, SAMPLE_REQUEST)

        assert len(captured[0][0]) == 1
        body = captured[0][0][0]
        assert body["amount"] == 150
        assert body["currency"] == "usd"
        assert body["confirm"] is True
        assert body["payment_method_types"] == ["card"]
        assert body["shared_payment_granted_token"] == "spt_test_abc"
        assert "options" in captured[0][1]

    @pytest.mark.asyncio
    async def test_user_metadata_overrides_analytics(self):
        """User-supplied metadata should override analytics keys."""
        captured: list[tuple[tuple, dict]] = []

        class CapturingIntents:
            def create(self, *args: Any, **kwargs: Any) -> FakePaymentIntent:
                captured.append((args, kwargs))
                return FakePaymentIntent()

        class CapturingClient:
            payment_intents = CapturingIntents()

        intent = ChargeIntent(client=CapturingClient())
        credential = _make_credential()
        request_with_metadata = {
            **SAMPLE_REQUEST,
            "methodDetails": {
                **SAMPLE_REQUEST["methodDetails"],
                "metadata": {
                    "mpp_version": "custom",
                    "user_key": "user_val",
                },
            },
        }
        await intent.verify(credential, request_with_metadata)

        metadata = captured[0][0][0]["metadata"]
        assert metadata["machine_payment"] == "true"
        assert metadata["mpp_version"] == "custom"
        assert metadata["user_key"] == "user_val"


# ──────────────────────────────────────────────────────────────────
# Raw HTTP path tests (_create_with_secret_key)
# ──────────────────────────────────────────────────────────────────


class TestChargeIntentRawHttp:
    @pytest.mark.asyncio
    async def test_verify_with_secret_key_success(self):
        """Verify the raw HTTP path creates a PaymentIntent successfully."""
        mock_response = httpx.Response(
            200,
            json={"id": "pi_http_123", "status": "succeeded"},
            request=httpx.Request("POST", "https://api.stripe.com/v1/payment_intents"),
        )
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.post.return_value = mock_response

        intent = ChargeIntent(secret_key="sk_test_raw", http_client=mock_client)
        credential = _make_credential()
        receipt = await intent.verify(credential, SAMPLE_REQUEST)

        assert receipt.status == "success"
        assert receipt.reference == "pi_http_123"
        assert receipt.method == "stripe"

        call_kwargs = mock_client.post.call_args
        assert "api.stripe.com/v1/payment_intents" in call_kwargs.args[0]

        headers = call_kwargs.kwargs["headers"]
        expected_auth = base64.b64encode(b"sk_test_raw:").decode()
        assert headers["Authorization"] == f"Basic {expected_auth}"
        assert headers["Idempotency-Key"] == "mpp_test-challenge-id_spt_test_abc"
        assert headers["Stripe-Version"] == MACHINE_PAYMENTS_API_VERSION
        assert headers["X-Request-Source"] == 'service="pympp"; project="machine_payments"'

        data = call_kwargs.kwargs["data"]
        assert data["amount"] == "150"
        assert data["currency"] == "usd"
        assert data["payment_method_types[0]"] == "card"
        assert data["shared_payment_granted_token"] == "spt_test_abc"

    @pytest.mark.asyncio
    async def test_verify_with_secret_key_stripe_error(self):
        """A card decline reports its code, and Stripe's message stays on the server."""
        mock_response = httpx.Response(
            400,
            json={
                "error": {
                    "message": "Invalid card number",
                    "type": "card_error",
                    "code": "card_declined",
                    "decline_code": "stolen_card",
                }
            },
            request=httpx.Request("POST", "https://api.stripe.com/v1/payment_intents"),
        )
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.post.return_value = mock_response

        intent = ChargeIntent(secret_key="sk_test_raw", http_client=mock_client)
        credential = _make_credential()

        with pytest.raises(StripeChargeError) as caught:
            await intent.verify(credential, SAMPLE_REQUEST)
        assert caught.value.code == "stripe.card_declined"
        assert caught.value.stripe["decline_code"] == "stolen_card"
        problem = str(caught.value.to_problem_details())
        assert "Invalid card number" not in problem
        assert "stolen_card" not in problem

    @pytest.mark.asyncio
    async def test_verify_with_secret_key_non_json_error(self):
        """Verify non-JSON error responses are handled gracefully."""
        mock_response = httpx.Response(
            500,
            text="Internal Server Error",
            request=httpx.Request("POST", "https://api.stripe.com/v1/payment_intents"),
        )
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.post.return_value = mock_response

        intent = ChargeIntent(secret_key="sk_test_raw", http_client=mock_client)
        credential = _make_credential()

        with pytest.raises(PaymentOutcomeUnknownError):
            await intent.verify(credential, SAMPLE_REQUEST)

    @pytest.mark.asyncio
    async def test_rejects_replayed_credential_raw_http(self):
        mock_response = httpx.Response(
            200,
            json={"id": "pi_replayed", "status": "succeeded"},
            headers={"idempotent-replayed": "true"},
            request=httpx.Request("POST", "https://api.stripe.com/v1/payment_intents"),
        )
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.post.return_value = mock_response

        intent = ChargeIntent(secret_key="sk_test_raw", http_client=mock_client)
        credential = _make_credential()

        with pytest.raises(CredentialReplayedError, match="already been processed"):
            await intent.verify(credential, SAMPLE_REQUEST)

    @pytest.mark.asyncio
    async def test_verify_with_secret_key_metadata_in_form(self):
        """Verify metadata is encoded as form fields."""
        mock_response = httpx.Response(
            200,
            json={"id": "pi_meta", "status": "succeeded"},
            request=httpx.Request("POST", "https://api.stripe.com/v1/payment_intents"),
        )
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        mock_client.post.return_value = mock_response

        intent = ChargeIntent(secret_key="sk_test_raw", http_client=mock_client)
        credential = _make_credential()
        await intent.verify(credential, SAMPLE_REQUEST)

        data = mock_client.post.call_args.kwargs["data"]
        assert data["metadata[machine_payment]"] == "true"
        assert data["metadata[mpp_intent]"] == "charge"


# ──────────────────────────────────────────────────────────────────
# Async context manager tests
# ──────────────────────────────────────────────────────────────────


class TestChargeIntentLifecycle:
    @pytest.mark.asyncio
    async def test_aclose_closes_owned_client(self):
        """Owned HTTP client is closed on aclose()."""
        intent = ChargeIntent(secret_key="sk_test")
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        intent._http_client = mock_client
        intent._owns_client = True

        await intent.aclose()

        mock_client.aclose.assert_awaited_once()
        assert intent._http_client is None

    @pytest.mark.asyncio
    async def test_aclose_does_not_close_injected_client(self):
        """Injected HTTP client is NOT closed on aclose()."""
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        intent = ChargeIntent(secret_key="sk_test", http_client=mock_client)

        await intent.aclose()

        mock_client.aclose.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_context_manager_closes_owned_client(self):
        """__aexit__ closes the owned HTTP client."""
        intent = ChargeIntent(secret_key="sk_test")
        mock_client = AsyncMock(spec=httpx.AsyncClient)
        intent._http_client = mock_client
        intent._owns_client = True

        async with intent:
            pass

        mock_client.aclose.assert_awaited_once()


# ──────────────────────────────────────────────────────────────────
# Integration: server charge() factory
# ──────────────────────────────────────────────────────────────────


class TestStripeFactory:
    async def test_defaults(self):
        method = stripe_server.charge(network_id="bn_test", secret_key="sk_test")
        assert method.name == "stripe"
        assert method.defaults is None  # no default currency
        request = await _wire(method, amount="1.50", currency="usd")
        assert request["amount"] == "150"  # 2 decimals
        assert request["methodDetails"]["paymentMethodTypes"] == ["card"]

    async def test_custom_params(self):
        method = stripe_server.charge(
            secret_key="sk_test",
            currency="eur",
            decimals=0,
            network_id="bn_custom",
            payment_method_types=["card", "sepa_debit"],
            recipient="acct_123",
        )
        request = await _wire(method, amount="150")
        assert request["currency"] == "eur"
        assert request["amount"] == "150"  # 0 decimals
        assert request["methodDetails"]["networkId"] == "bn_custom"
        assert request["methodDetails"]["paymentMethodTypes"] == ["card", "sepa_debit"]
        assert request["recipient"] == "acct_123"

    async def test_livemode_in_challenge(self):
        method = stripe_server.charge(network_id="bn_test", secret_key="sk_test", livemode=False)
        request = await _wire(method, amount="1.50", currency="usd")
        assert request["methodDetails"]["livemode"] is False

        without = await _wire(
            stripe_server.charge(network_id="bn_test", secret_key="sk_test"),
            amount="1.50",
            currency="usd",
        )
        assert "livemode" not in without["methodDetails"]


def _livemode_challenge(livemode: bool | None) -> Challenge:
    details: dict[str, Any] = {"networkId": "profile_123", "paymentMethodTypes": ["card"]}
    if livemode is not None:
        details["livemode"] = livemode
    return _make_challenge(request={"amount": "100", "currency": "usd", "methodDetails": details})


class TestStripeLivemode:
    async def test_gives_challenge_livemode_to_create_token(self):
        seen: list[bool | None] = []

        async def create_token(params: OnChallengeParameters) -> str:
            seen.append(params.livemode)
            return "spt_test_123"

        method = StripeMethod(create_token=create_token, payment_method="pm_card_visa")
        await method.create_credential(_livemode_challenge(False))
        assert seen == [False]

    async def test_gives_challenge_livemode_to_spt_callback(self):
        seen: list[bool | None] = []

        def spt(terms: SptTerms) -> str:
            seen.append(terms.livemode)
            return "spt_held_123"

        await StripeMethod(spt=spt).create_credential(_livemode_challenge(True))
        assert seen == [True]

    async def test_refuses_other_mode_before_calling_spt(self):
        spt = MagicMock(return_value="spt_held_123")
        method = StripeMethod(spt=spt, livemode=False)
        with pytest.raises(ValueError, match="pays in test mode"):
            await method.create_credential(_livemode_challenge(True))
        spt.assert_not_called()

    @pytest.mark.parametrize("livemode", [False, None])
    async def test_pays_same_mode_or_unstated_mode(self, livemode: bool | None):
        method = StripeMethod(
            create_token=AsyncMock(return_value="spt_test_123"),
            payment_method="pm_card_visa",
            livemode=False,
        )
        cred = await method.create_credential(_livemode_challenge(livemode))
        assert cred.payload["spt"] == "spt_test_123"

    async def test_refuses_other_mode_before_creating_token(self):
        create_token = AsyncMock(return_value="spt_123")
        method = StripeMethod(
            create_token=create_token, payment_method="pm_card_visa", livemode=True
        )
        with pytest.raises(
            ValueError, match="This client pays in live mode, but the challenge is for test mode."
        ):
            await method.create_credential(_livemode_challenge(False))
        create_token.assert_not_called()

    def test_charge_skips_an_offer_for_the_other_mode(self):
        from mpp.runtime import PaymentRuntime

        method = stripe_client.charge(spt="spt_live_123", livemode=True)
        test_offer, live_offer, unstated = (
            _livemode_challenge(False),
            _livemode_challenge(True),
            _livemode_challenge(None),
        )
        runtime = PaymentRuntime([method])
        candidates = runtime.challenge_candidates([test_offer, live_offer, unstated])
        assert [candidate.challenge for candidate in candidates] == [live_offer, unstated]

    def test_charge_explains_a_skipped_offer_for_the_other_mode(self):
        method = stripe_client.charge(spt="spt_live_123", livemode=True)
        error = NoMethodFoundError([_livemode_challenge(False)], [method])
        assert error.reasons == (
            "stripe.charge: This client pays in live mode, but the challenge is for test mode",
        )
        assert method.rejection_reason is not None
        assert method.rejection_reason(_livemode_challenge(True)) is None

    def test_charge_without_livemode_selects_every_offer(self):
        method = stripe_client.charge(spt="spt_123")
        assert method.can_handle_challenge is None
        assert method.rejection_reason is None


@pytest.mark.parametrize("backend", ["sdk", "http"])
@pytest.mark.parametrize(
    "status", ["succeeded", "requires_action", "processing", "requires_payment_method", "canceled"]
)
async def test_replayed_payment_intent_is_a_replayed_credential(backend, status):
    from mpp.server.verify import verify_or_challenge
    from tests import TEST_SECRET

    if backend == "sdk":
        intent = ChargeIntent(
            client=FakeStripeClient(
                result=FakePaymentIntent(
                    status=status,
                    last_response=FakeLastResponse(headers={"idempotent-replayed": "true"}),
                )
            )
        )
    else:
        http_client = AsyncMock(spec=httpx.AsyncClient)
        http_client.post.return_value = httpx.Response(
            200,
            json={"id": "pi_settled", "status": status},
            headers={"idempotent-replayed": "true"},
            request=httpx.Request("POST", "https://api.stripe.com/v1/payment_intents"),
        )
        intent = ChargeIntent(secret_key="sk_test_raw", http_client=http_client)
    options: dict[str, Any] = {
        "intent": intent,
        "request": SAMPLE_REQUEST,
        "realm": "test",
        "secret_key": TEST_SECRET,
        "method": "stripe",
    }
    challenge = await verify_or_challenge(authorization=None, **options)
    assert isinstance(challenge, Challenge)
    credential = Credential(challenge=challenge.to_echo(), payload={"spt": "spt_test_123"})
    with pytest.raises(CredentialReplayedError) as caught:
        await verify_or_challenge(authorization=credential.to_authorization(), **options)
    assert caught.value.status == 402
    # Whatever the cached status, a replay is an invalid challenge, as in mppx.
    assert caught.value.retry_challenge is not None


@pytest.mark.parametrize("backend", ["sdk", "http"])
@pytest.mark.parametrize(
    "outcome",
    [
        "timeout",
        "cancelled",
        "500",
        "302",
        "405",
        "408",
        "425",
        "replayed-500",
        "processing",
        "requires_capture",
        "malformed",
    ],
)
async def test_uncertain_stripe_payment_has_no_retry_offer(backend, outcome):
    from mpp.server.verify import verify_or_challenge
    from tests import TEST_SECRET

    if backend == "sdk":
        client = FakeAsyncStripeClient(FakePaymentIntent(status=outcome))
        if outcome == "timeout":
            client.payment_intents.create_async.side_effect = TimeoutError("lost reply")
        elif outcome == "cancelled":
            import asyncio

            client.payment_intents.create_async.side_effect = asyncio.CancelledError()
        elif outcome in {"500", "replayed-500", "302", "405", "408", "425"}:

            class ServerError(RuntimeError):
                http_status = 500 if outcome == "replayed-500" else int(outcome)
                headers = {"idempotent-replayed": "true"} if outcome == "replayed-500" else {}

            client.payment_intents.create_async.side_effect = ServerError("internal error")
        intent = ChargeIntent(client=client)
    else:
        client = AsyncMock(spec=httpx.AsyncClient)
        if outcome == "timeout":
            client.post.side_effect = httpx.ReadTimeout("lost reply")
        elif outcome == "cancelled":
            import asyncio

            client.post.side_effect = asyncio.CancelledError()
        elif outcome == "replayed-500":
            # Stripe replays a stored 5xx: the first request's outcome stays unknown.
            client.post.return_value = httpx.Response(
                500, json={"error": {}}, headers={"idempotent-replayed": "true"}
            )
        else:
            client.post.return_value = httpx.Response(
                int(outcome) if outcome.isdigit() else 200,
                json={} if outcome == "malformed" else {"id": "pi_pending", "status": outcome},
            )
        intent = ChargeIntent(secret_key="sk_test", http_client=client)
    options: dict[str, Any] = {
        "intent": intent,
        "request": SAMPLE_REQUEST,
        "realm": "test",
        "secret_key": TEST_SECRET,
        "method": "stripe",
    }
    challenge = await verify_or_challenge(authorization=None, **options)
    assert isinstance(challenge, Challenge)
    credential = Credential(challenge=challenge.to_echo(), payload={"spt": "spt_test"})
    with pytest.raises(PaymentOutcomeUnknownError) as caught:
        await verify_or_challenge(authorization=credential.to_authorization(), **options)
    assert caught.value.retry_challenge is None
    assert caught.value.credential.payload == credential.payload


@pytest.mark.parametrize(
    ("backend", "status", "error", "replayed", "detail"),
    [
        ("sdk", 409, {"code": "idempotency_key_in_use"}, False, "already being processed"),
        ("sdk", 400, {"type": "idempotency_error"}, False, "already being processed"),
        ("sdk", 400, None, False, "already being processed"),
        ("sdk", 402, {"code": "card_declined"}, True, "already been processed"),
        ("http", 409, {"code": "idempotency_key_in_use"}, False, "already being processed"),
        ("http", 402, {"code": "card_declined"}, True, "already been processed"),
        ("http", 400, {"type": "idempotency_error"}, False, "already being processed"),
        ("http", 400, {"code": "idempotency_key_in_use"}, False, "already being processed"),
    ],
)
async def test_stripe_idempotency_conflict_is_invalid_challenge(
    backend, status, error, replayed, detail
):
    from mpp.server.verify import verify_or_challenge
    from tests import TEST_SECRET

    if backend == "sdk":
        client = FakeAsyncStripeClient(FakePaymentIntent(status="succeeded"))

        class IdempotencyError(RuntimeError):
            http_status = status
            json_body = None if error is None else {"error": error}

        class CardError(RuntimeError):
            http_status = status
            json_body = {"error": error}
            headers = {"idempotent-replayed": "true"}

        # Without a JSON body, the Stripe SDK's error class name marks the conflict.
        client.payment_intents.create_async.side_effect = (
            CardError() if replayed else IdempotencyError()
        )
        intent = ChargeIntent(client=client)
    else:
        client = AsyncMock(spec=httpx.AsyncClient)
        client.post.return_value = httpx.Response(
            status,
            json={"error": error} if error else {},
            headers={"idempotent-replayed": "true"} if replayed else {},
        )
        intent = ChargeIntent(secret_key="sk_test", http_client=client)
    options: dict[str, Any] = {
        "intent": intent,
        "request": SAMPLE_REQUEST,
        "realm": "test",
        "secret_key": TEST_SECRET,
        "method": "stripe",
    }
    challenge = await verify_or_challenge(authorization=None, **options)
    assert isinstance(challenge, Challenge)
    credential = Credential(challenge=challenge.to_echo(), payload={"spt": "spt_test"})
    with pytest.raises(CredentialReplayedError) as caught:
        await verify_or_challenge(authorization=credential.to_authorization(), **options)
    assert detail in str(caught.value)
    assert caught.value.type == "https://paymentauth.org/problems/invalid-challenge"
    assert caught.value.retry_challenge is not None


@pytest.mark.parametrize("backend", ["sdk", "http"])
@pytest.mark.parametrize("outcome", ["requires_payment_method", "canceled", "429"])
async def test_definitive_stripe_rejection_remains_retryable(backend, outcome):
    if backend == "sdk":
        client = FakeAsyncStripeClient(FakePaymentIntent(status=outcome))
        if outcome == "429":

            class RateLimitError(RuntimeError):
                http_status = 429
                json_body = {"error": {"type": "invalid_request_error", "code": "rate_limit"}}

            client.payment_intents.create_async.side_effect = RateLimitError()
        intent = ChargeIntent(client=client)
    else:
        client = AsyncMock(spec=httpx.AsyncClient)
        client.post.return_value = httpx.Response(
            429 if outcome == "429" else 200,
            json=(
                {"error": {"type": "invalid_request_error", "code": "rate_limit"}}
                if outcome == "429"
                else {"id": "pi_declined", "status": outcome}
            ),
        )
        intent = ChargeIntent(secret_key="sk_test", http_client=client)
    with pytest.raises(VerificationFailedError):
        await intent.verify(_make_credential(), SAMPLE_REQUEST)


async def test_invalid_sdk_amount_fails_before_submission():
    client = FakeAsyncStripeClient(FakePaymentIntent())
    intent = ChargeIntent(client=client)
    with pytest.raises(VerificationFailedError, match="amount must be a string of digits"):
        await intent.verify(_make_credential(), {**SAMPLE_REQUEST, "amount": "1.5"})
    client.payment_intents.create_async.assert_not_called()


class TestStripeChallengeBinding:
    @staticmethod
    def _mock_client() -> tuple[Any, list[dict[str, Any]]]:
        calls: list[dict[str, Any]] = []

        class Intents:
            def create(self, body: dict[str, Any], **kwargs: Any) -> FakePaymentIntent:
                del kwargs
                calls.append(body)
                return FakePaymentIntent(id=f"pi_mock_{len(calls)}", status="succeeded")

        class Client:
            payment_intents = Intents()

        return Client(), calls

    @pytest.mark.asyncio
    async def test_rejects_credential_for_different_network_id(self) -> None:
        from mpp.server import PaymentRequired

        client, calls = self._mock_client()
        secret = "s" * 32
        issuer = Mpp(
            methods=stripe_server.charge(
                client=client, network_id="profile_other", payment_method_types=["card"]
            ),
            realm="api.example.com",
            secret_key=secret,
        )
        verifier = Mpp(
            methods=stripe_server.charge(
                client=client, network_id="internal", payment_method_types=["card"]
            ),
            realm="api.example.com",
            secret_key=secret,
        )
        [issued] = challenges(await issuer.charge(amount="1", currency="usd")(http_request()))
        cred = Credential(challenge=issued.to_echo(), payload={"spt": "spt_test_token"})
        result = await verifier.charge(amount="1", currency="usd")(
            http_request(authorization=cred.to_authorization())
        )
        assert isinstance(result, PaymentRequired)
        assert calls == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("issue_meta", "route_meta"),
        [
            ({"plan": "free"}, {"plan": "pro"}),
            (None, {"plan": "pro"}),
            ({"plan": "pro"}, None),
        ],
    )
    async def test_rejects_credential_with_mismatched_metadata(
        self, issue_meta: dict[str, str] | None, route_meta: dict[str, str] | None
    ) -> None:
        from mpp.server import PaymentRequired

        client, calls = self._mock_client()
        server = Mpp(
            methods=stripe_server.charge(
                client=client, network_id="internal", payment_method_types=["card"]
            ),
            realm="api.example.com",
            secret_key="s" * 32,
        )
        issue_kwargs: dict[str, Any] = {"amount": "1", "currency": "usd"}
        if issue_meta is not None:
            issue_kwargs["metadata"] = issue_meta
        route_kwargs: dict[str, Any] = {"amount": "1", "currency": "usd"}
        if route_meta is not None:
            route_kwargs["metadata"] = route_meta

        [issued] = challenges(await server.charge(**issue_kwargs)(http_request()))
        cred = Credential(challenge=issued.to_echo(), payload={"spt": "spt_test_token"})
        result = await server.charge(**route_kwargs)(
            http_request(authorization=cred.to_authorization())
        )
        assert isinstance(result, PaymentRequired)
        assert calls == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "offers",
        [
            [None, {"plan": "pro"}],
            [{"plan": "pro"}, None],
        ],
    )
    async def test_composed_twin_offers_differing_only_in_metadata(
        self, offers: list[dict[str, str] | None]
    ) -> None:
        from mpp.server import PaymentVerified

        client, calls = self._mock_client()
        method = stripe_server.charge(
            client=client, network_id="internal", payment_method_types=["card"]
        )
        server = Mpp(methods=method, realm="api.example.com", secret_key="s" * 32)
        composed = server.compose(
            *[
                (
                    method,
                    {
                        "amount": "1",
                        "currency": "usd",
                        **({"metadata": m} if m is not None else {}),
                    },
                )
                for m in offers
            ]
        )
        issued = challenges(await composed(http_request()))
        assert [c.request.get("methodDetails", {}).get("metadata") for c in issued] == offers
        for item in issued:
            cred = Credential(challenge=item.to_echo(), payload={"spt": f"spt_{item.id}"})
            paid = await composed(http_request(authorization=cred.to_authorization()))
            assert isinstance(paid, PaymentVerified)
        assert len(calls) == 2

    @pytest.mark.asyncio
    async def test_accepts_metadata_with_reordered_keys(self) -> None:
        from mpp.server import PaymentVerified

        client, calls = self._mock_client()
        server = Mpp(
            methods=stripe_server.charge(
                client=client, network_id="internal", payment_method_types=["card"]
            ),
            realm="api.example.com",
            secret_key="s" * 32,
        )
        [issued] = challenges(
            await server.charge(
                amount="1", currency="usd", metadata={"order": "order_123", "plan": "pro"}
            )(http_request())
        )
        cred = Credential(challenge=issued.to_echo(), payload={"spt": "spt_test_token"})
        paid = await server.charge(
            amount="1", currency="usd", metadata={"plan": "pro", "order": "order_123"}
        )(http_request(authorization=cred.to_authorization()))
        assert isinstance(paid, PaymentVerified)
        assert len(calls) == 1


def _sdk_error(status: int | None, error: dict[str, Any] | None = None) -> Exception:
    class StripeError(Exception):
        pass

    err = StripeError("Stripe says: secret details")
    if status is not None:
        err.http_status = status  # type: ignore[attr-defined]
    if error is not None:
        err.json_body = {"error": error}  # type: ignore[attr-defined]
    err.request_id = "req_123"  # type: ignore[attr-defined]
    return err


def _http_intent(status: int, body: dict[str, Any] | None) -> ChargeIntent:
    client = AsyncMock(spec=httpx.AsyncClient)
    client.post.return_value = httpx.Response(
        status,
        json=body,
        headers={"request-id": "req_123"},
        request=httpx.Request("POST", "https://api.stripe.com/v1/payment_intents"),
    )
    return ChargeIntent(secret_key="sk_test", http_client=client)


def _sdk_intent(error: Exception) -> ChargeIntent:
    client = FakeAsyncStripeClient(FakePaymentIntent())
    client.payment_intents.create_async.side_effect = error
    return ChargeIntent(client=client)


_REFUSALS = [
    (
        {"type": "card_error", "code": "card_declined", "decline_code": "fraudulent"},
        402,
        "stripe.card_declined",
    ),
    ({"type": "invalid_request_error", "code": "amount_too_small"}, 400, "stripe.amount_too_small"),
    (
        {"type": "invalid_request_error", "param": "shared_payment_granted_token"},
        400,
        "stripe.token_rejected",
    ),
    (
        {"type": "invalid_request_error", "code": "parameter_invalid"},
        400,
        "stripe.request_rejected",
    ),
    ({"type": "invalid_request_error", "code": "rate_limit"}, 429, "stripe.request_rejected"),
]


class TestStripeChargeError:
    @pytest.mark.parametrize("backend", ["sdk", "http"])
    @pytest.mark.parametrize(("error", "status", "code"), _REFUSALS)
    async def test_refusals_report_their_code(
        self, backend: str, error: dict[str, Any], status: int, code: str
    ) -> None:
        body = {"error": {**error, "message": "Stripe says: secret details"}}
        intent = (
            _sdk_intent(_sdk_error(status, body["error"]))
            if backend == "sdk"
            else _http_intent(status, body)
        )
        with pytest.raises(StripeChargeError) as caught:
            await intent.verify(_make_credential(), SAMPLE_REQUEST)
        failure = caught.value
        assert failure.code == code
        assert failure.outcome == "not_charged"
        assert failure.stripe["status_code"] == status
        assert failure.stripe["request_id"] == "req_123"
        problem = failure.to_problem_details()
        assert problem["code"] == code
        assert problem["status"] == 402
        assert "secret details" not in str(problem)
        assert "fraudulent" not in str(problem)

    @pytest.mark.parametrize("backend", ["sdk", "http"])
    @pytest.mark.parametrize("status", [500, 503])
    async def test_server_errors_are_unknown(self, backend: str, status: int) -> None:
        error = {"type": "api_error"}
        intent = (
            _sdk_intent(_sdk_error(status, error))
            if backend == "sdk"
            else _http_intent(status, {"error": error})
        )
        with pytest.raises(PaymentOutcomeUnknownError) as caught:
            await intent.verify(_make_credential(), SAMPLE_REQUEST)
        failure = errors.find(caught.value, StripeChargeError)
        assert failure is not None
        assert failure.code == "stripe.outcome_unknown"
        assert failure.outcome == "unknown"
        assert errors.code(caught.value.cause) == "stripe.outcome_unknown"

    async def test_no_response_is_unknown(self) -> None:
        intent = _sdk_intent(_sdk_error(None))
        with pytest.raises(PaymentOutcomeUnknownError) as caught:
            await intent.verify(_make_credential(), SAMPLE_REQUEST)
        assert errors.code(caught.value.cause) == "stripe.outcome_unknown"

    async def test_a_refusal_carrying_a_chargeable_payment_intent_is_unknown(self) -> None:
        error = {
            "type": "card_error",
            "code": "card_declined",
            "payment_intent": {"id": "pi_1", "status": "processing"},
        }
        with pytest.raises(PaymentOutcomeUnknownError) as caught:
            await _http_intent(402, {"error": error}).verify(_make_credential(), SAMPLE_REQUEST)
        failure = errors.find(caught.value, StripeChargeError)
        assert failure is not None
        assert failure.stripe["payment_intent"] == "pi_1"

    @pytest.mark.parametrize("backend", ["sdk", "http"])
    async def test_an_unreadable_refusal_is_unknown(self, backend: str) -> None:
        intent = _sdk_intent(_sdk_error(400)) if backend == "sdk" else _http_intent(400, None)
        with pytest.raises(PaymentOutcomeUnknownError) as caught:
            await intent.verify(_make_credential(), SAMPLE_REQUEST)
        assert errors.code(caught.value.cause) == "stripe.outcome_unknown"

    @pytest.mark.parametrize("backend", ["sdk", "http"])
    async def test_a_refusal_carrying_a_payment_intent_without_status_is_unknown(
        self, backend: str
    ) -> None:
        error = {"type": "card_error", "code": "card_declined", "payment_intent": {"id": "pi_1"}}
        intent = (
            _sdk_intent(_sdk_error(402, error))
            if backend == "sdk"
            else _http_intent(402, {"error": error})
        )
        with pytest.raises(PaymentOutcomeUnknownError) as caught:
            await intent.verify(_make_credential(), SAMPLE_REQUEST)
        assert errors.code(caught.value.cause) == "stripe.outcome_unknown"

    @pytest.mark.parametrize("backend", ["sdk", "http"])
    @pytest.mark.parametrize("payment_intent", ["pi_1", {}, {"object": "payment_intent"}])
    async def test_a_refusal_referencing_an_unresolved_payment_intent_is_unknown(
        self, backend: str, payment_intent: Any
    ) -> None:
        error = {"type": "card_error", "code": "card_declined", "payment_intent": payment_intent}
        intent = (
            _sdk_intent(_sdk_error(402, error))
            if backend == "sdk"
            else _http_intent(402, {"error": error})
        )
        with pytest.raises(PaymentOutcomeUnknownError) as caught:
            await intent.verify(_make_credential(), SAMPLE_REQUEST)
        failure = errors.find(caught.value, StripeChargeError)
        assert failure is not None
        assert failure.code == "stripe.outcome_unknown"
        if payment_intent == "pi_1":
            assert failure.stripe["payment_intent"] == "pi_1"

    @pytest.mark.parametrize("backend", ["sdk", "http"])
    async def test_a_refusal_naming_a_payment_intent_that_holds_no_charge_is_declined(
        self, backend: str
    ) -> None:
        error = {
            "type": "card_error",
            "code": "card_declined",
            "payment_intent": {"id": "pi_1", "status": "requires_payment_method"},
        }
        intent = (
            _sdk_intent(_sdk_error(402, error))
            if backend == "sdk"
            else _http_intent(402, {"error": error})
        )
        with pytest.raises(StripeChargeError) as caught:
            await intent.verify(_make_credential(), SAMPLE_REQUEST)
        assert caught.value.code == "stripe.card_declined"
        assert caught.value.outcome == "not_charged"

    @pytest.mark.parametrize(
        "status", ["requires_payment_method", "requires_confirmation", "canceled"]
    )
    async def test_statuses_without_a_charge_are_payment_failed(self, status: str) -> None:
        intent = ChargeIntent(client=FakeStripeClient(result=FakePaymentIntent(status=status)))
        with pytest.raises(StripeChargeError) as caught:
            await intent.verify(_make_credential(), SAMPLE_REQUEST)
        assert caught.value.code == "stripe.payment_failed"
        assert caught.value.outcome == "not_charged"

    @pytest.mark.parametrize("status", ["processing", "requires_capture", "something_new"])
    async def test_statuses_that_may_charge_are_unknown(self, status: str) -> None:
        intent = ChargeIntent(client=FakeStripeClient(result=FakePaymentIntent(status=status)))
        with pytest.raises(PaymentOutcomeUnknownError) as caught:
            await intent.verify(_make_credential(), SAMPLE_REQUEST)
        failure = errors.find(caught.value, StripeChargeError)
        assert failure is not None
        assert failure.code == "stripe.outcome_unknown"
        assert failure.stripe["status"] == status

    def test_error_survives_pickling(self) -> None:
        import pickle

        error = StripeChargeError("stripe.card_declined", stripe={"decline_code": "x"})
        restored = pickle.loads(pickle.dumps(error))
        assert restored.code == "stripe.card_declined"
        assert restored.stripe == {"decline_code": "x"}
        assert str(restored) == str(error)

    @pytest.mark.parametrize("assigned", ["custom.code", "stripe.token_rejected"])
    def test_copies_keep_a_reassigned_code_and_the_original_message(self, assigned: str) -> None:
        import copy
        import pickle

        error = StripeChargeError("stripe.card_declined")
        error.code = assigned
        for restored in (pickle.loads(pickle.dumps(error)), copy.copy(error)):
            assert restored.code == assigned
            assert str(restored) == str(error)
            assert restored.outcome == "not_charged"

    def test_rejects_unknown_codes(self) -> None:
        with pytest.raises(ValueError):
            StripeChargeError("stripe.nope")


def test_stripe_method_repr_omits_spt() -> None:
    from mpp.methods.stripe.client import StripeMethod

    method = StripeMethod(spt="spt_secret_value")
    assert "spt_secret_value" not in repr(method)
