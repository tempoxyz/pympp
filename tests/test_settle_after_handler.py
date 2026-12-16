"""Routes with ``settle="after-handler"``: evm charges that settle only after a handler succeeds."""

from __future__ import annotations

import gc
import importlib
import sys
import types
from datetime import UTC, datetime, timedelta
from typing import Any

import anyio
import pytest
from eth_account import Account

from mpp import Challenge
from mpp.events import PAYMENT_SUCCESS
from mpp.methods.evm import BASE_SEPOLIA_USDC, BASE_USDC
from mpp.methods.evm import client as evm_client
from mpp.methods.evm import server as evm_server
from mpp.methods.tempo import server as tempo_server
from mpp.runtime import CredentialParams
from mpp.server import Mpp, PaymentRequired, PaymentVerified, Response, compose, pay
from mpp.server.compose import _Claim, _CredentialClaims
from mpp.store import MemoryStore
from mpp.x402 import FacilitatorError
from tests import MockRequest, challenge, http_request
from tests.test_evm import FakeFacilitator
from tests.test_x402_server import payment_required, x402_request
from tests.x402_harness import sign_x402_payment

compose_module = importlib.import_module("mpp.server.compose")

PAYER = Account.from_key("0x" + "11" * 32)
RECIPIENT = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
REALM = "api.example.com"
URL = "https://api.example.com/paid"


def make_server(facilitator: Any = None, **kwargs: Any) -> tuple[Mpp, FakeFacilitator]:
    facilitator = facilitator or FakeFacilitator()
    method = evm_server.charge(
        currency=BASE_SEPOLIA_USDC, recipient=RECIPIENT, facilitator=facilitator, **kwargs
    )
    return Mpp(methods=method, realm=REALM, secret_key="k", store=MemoryStore()), facilitator


def route(server: Mpp) -> Any:
    return server.charge(amount="0.01", settle="after-handler")


async def paid_request(server: Mpp) -> Any:
    issued = challenge(await route(server)(http_request(url=URL)))
    client = evm_client.charge(currency=BASE_SEPOLIA_USDC, account=PAYER)
    authorization = await client.create_credential(CredentialParams(challenge=issued))
    return http_request(authorization, url=URL)


class TestSettleAfterHandler:
    async def test_settles_only_when_the_handler_response_succeeds(self) -> None:
        server, facilitator = make_server()
        settled: list[Any] = []
        server.on(PAYMENT_SUCCESS, settled.append)

        result = await route(server)(await paid_request(server))

        assert isinstance(result, PaymentVerified)
        # Nothing has settled yet.
        receipt: Any = result.receipt
        assert receipt is None
        assert len(facilitator.verified) == 1
        assert facilitator.settled == []
        assert settled == []

        response = await result.with_receipt(Response.json({"data": "paid"}))

        assert response.status == 200
        assert response.body == b'{"data": "paid"}'
        assert "Payment-Receipt" in response.headers
        assert "private" in response.headers["Cache-Control"]
        assert len(facilitator.settled) == 1
        assert len(settled) == 1
        assert settled[0]["receipt"].reference == "0x" + "ab" * 32
        # Settles once, however often it is called.
        assert await result.with_receipt(Response(200)) is response
        assert len(facilitator.settled) == 1

    async def test_failing_handler_charges_nothing_and_frees_the_credential(self) -> None:
        server, facilitator = make_server()
        paid = await paid_request(server)
        result = await route(server)(paid)
        assert isinstance(result, PaymentVerified)

        response = await result.with_receipt(
            Response(500, headers={"Cache-Control": "public, max-age=60"}, body="boom")
        )

        assert response.status == 500
        assert response.body == b"boom"
        assert "Payment-Receipt" not in response.headers
        assert response.headers["Cache-Control"] == "private, max-age=60"
        assert facilitator.settled == []
        # Nothing was charged, so the same Credential can pay again.
        again = await route(server)(paid)
        assert isinstance(again, PaymentVerified)
        await again.with_receipt(Response(200))
        assert len(facilitator.settled) == 1

    async def test_a_copy_of_the_credential_runs_the_handler_once(self) -> None:
        server, facilitator = make_server()
        paid = await paid_request(server)
        result = await route(server)(paid)
        assert isinstance(result, PaymentVerified)

        # In flight: the copy is refused.
        assert isinstance(await route(server)(paid), PaymentRequired)

        await result.with_receipt(Response(200))
        assert isinstance(await route(server)(paid), PaymentRequired)
        assert len(facilitator.settled) == 1

    async def test_failed_settlement_replaces_the_response_with_a_402(self) -> None:
        server, facilitator = make_server(
            FakeFacilitator(settle={"success": False, "errorReason": "insufficient_funds"})
        )
        paid = await paid_request(server)
        result = await route(server)(paid)
        assert isinstance(result, PaymentVerified)

        response = await result.with_receipt(Response.json({"data": "paid"}))

        assert response.status == 402
        assert "WWW-Authenticate" in response.headers
        assert len(facilitator.settled) == 1
        # The claim was released: a retry is checked again rather than refused as a copy.
        facilitator.settle_response = {
            "success": True,
            "transaction": "0x" + "ab" * 32,
            "network": "eip155:84532",
        }
        again = await route(server)(paid)
        assert isinstance(again, PaymentVerified)

    async def test_a_failed_verify_runs_no_handler(self) -> None:
        server, facilitator = make_server(
            FakeFacilitator(verify={"isValid": False, "invalidReason": "x"})
        )
        paid = await paid_request(server)

        assert isinstance(await route(server)(paid), PaymentRequired)
        # The claim was released, so the Credential is checked again (not called a copy).
        assert isinstance(await route(server)(paid), PaymentRequired)
        assert len(facilitator.verified) == 2

    async def test_an_outcome_unknown_settlement_raises(self) -> None:
        server, facilitator = make_server(FakeFacilitator(settle=FacilitatorError("timeout")))
        result = await route(server)(await paid_request(server))
        assert isinstance(result, PaymentVerified)

        with pytest.raises(Exception, match="internal payment error"):
            await result.with_receipt(Response(200))
        # The outcome is kept: a second call raises again instead of settling again.
        with pytest.raises(Exception, match="internal payment error"):
            await result.with_receipt(Response(200))
        assert len(facilitator.settled) == 1

    async def test_a_failed_settlement_answers_in_the_handler_response_kind(self) -> None:
        from starlette.responses import JSONResponse
        from starlette.responses import Response as StarletteResponse

        server, _ = make_server(
            FakeFacilitator(settle={"success": False, "errorReason": "insufficient_funds"})
        )
        result = await route(server)(await paid_request(server))
        assert isinstance(result, PaymentVerified)

        response = await result.with_receipt(JSONResponse({"data": "paid"}))

        assert isinstance(response, StarletteResponse)
        assert response.status_code == 402
        assert "www-authenticate" in response.headers

    @pytest.mark.parametrize(
        ("module", "framework"), [("django.http", "django"), ("werkzeug.wrappers", "werkzeug")]
    )
    async def test_a_failed_settlement_answers_django_and_flask_in_their_kind(
        self, module: str, framework: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class FrameworkResponse:
            """A stand-in for django.http.HttpResponse or werkzeug's Response."""

            def __init__(
                self, body: bytes = b"", status: int = 200, headers: Any = None, **_: Any
            ) -> None:
                self.body = body
                self.status_code = status
                self.headers: dict[str, str] = dict(headers or {})

            def __setitem__(self, name: str, value: str) -> None:
                self.headers[name] = value

        FrameworkResponse.__module__ = module
        fake = types.ModuleType(module)
        fake.HttpResponse = FrameworkResponse  # type: ignore[attr-defined]
        fake.Response = FrameworkResponse  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, module, fake)
        server, _ = make_server(
            FakeFacilitator(settle={"success": False, "errorReason": "insufficient_funds"})
        )
        result = await route(server)(await paid_request(server))
        assert isinstance(result, PaymentVerified)

        response = await result.with_receipt(FrameworkResponse(b"paid"))

        assert isinstance(response, FrameworkResponse), framework
        assert response.status_code == 402
        assert any(name.lower() == "www-authenticate" for name in response.headers)

    async def test_an_unknown_response_kind_gets_the_engine_response(self) -> None:
        class Custom:
            status_code = 200
            headers: dict[str, str] = {}

        server, _ = make_server(
            FakeFacilitator(settle={"success": False, "errorReason": "insufficient_funds"})
        )
        result = await route(server)(await paid_request(server))
        assert isinstance(result, PaymentVerified)

        response = await result.with_receipt(Custom())

        assert isinstance(response, Response)
        assert response.status == 402

    async def test_a_dropped_result_frees_the_credential(self) -> None:
        server, facilitator = make_server()
        paid = await paid_request(server)
        result = await route(server)(paid)
        assert isinstance(result, PaymentVerified)

        # The handler raised, so with_receipt() was never called.
        del result
        gc.collect()

        again = await route(server)(paid)
        assert isinstance(again, PaymentVerified)
        await again.with_receipt(Response(200))
        assert len(facilitator.settled) == 1

    async def test_a_settlement_cancelled_before_it_sends_frees_the_credential(self) -> None:
        class Slow(FakeFacilitator):
            async def verify(self, payment_payload: Any, payment_requirements: Any) -> Any:
                if len(self.verified) == 1:
                    # The settlement's own check: cancelled before anything is sent.
                    self.verified.append((payment_payload, payment_requirements))
                    await anyio.sleep_forever()
                return await super().verify(payment_payload, payment_requirements)

        server, facilitator = make_server(Slow())
        paid = await paid_request(server)
        result = await route(server)(paid)
        assert isinstance(result, PaymentVerified)

        with anyio.move_on_after(0.05):
            await result.with_receipt(Response(200))

        assert facilitator.settled == []
        assert isinstance(await route(server)(paid), PaymentVerified)

    def test_a_dropped_claim_is_released_without_the_store_lock(self) -> None:
        claims = compose_module._after_handler_claims
        claim = claimed(claims.claim("dropped-key", None))

        # A finalizer can run on a thread that already holds the lock.
        with claims._lock:
            compose_module._release_unsettled(compose_module._SettlementState(), claim)

        claimed(claims.claim("dropped-key", None))

    async def test_a_retry_challenge_counts_its_expiry_from_the_failed_settlement(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server, _ = make_server(
            FakeFacilitator(settle={"success": False, "errorReason": "insufficient_funds"})
        )
        handler = server.charge(
            amount="0.01", settle="after-handler", expires_in=timedelta(seconds=300)
        )
        issued = challenge(await handler(http_request(url=URL)))
        client = evm_client.charge(currency=BASE_SEPOLIA_USDC, account=PAYER)
        authorization = await client.create_credential(CredentialParams(challenge=issued))
        result = await handler(http_request(authorization, url=URL))
        assert isinstance(result, PaymentVerified)

        # The handler runs for four minutes before the payment settles.
        later = datetime.now(UTC) + timedelta(seconds=240)

        class Later(datetime):
            @classmethod
            def now(cls, tz: Any = None) -> Any:
                return later

        monkeypatch.setattr(compose_module, "datetime", Later)
        response = await result.with_receipt(Response(200))

        assert response.status == 402
        retry = Challenge.from_www_authenticate(response.headers["WWW-Authenticate"])
        assert retry.expires is not None
        expires = datetime.fromisoformat(retry.expires.replace("Z", "+00:00"))
        assert expires - later >= timedelta(seconds=299)

    async def test_a_sign_in_grant_keeps_an_awaitable_with_receipt(self) -> None:
        from mpp.server.http import Request
        from mpp.x402 import PAYMENT_REQUIRED_HEADER, decode_payment_required, siwx
        from tests.test_x402_siwx import ACCOUNT, ORIGIN, sign

        facilitator = FakeFacilitator()
        method = evm_server.charge(
            currency=BASE_SEPOLIA_USDC,
            recipient=RECIPIENT,
            facilitator=facilitator,
            siwx=siwx.SiwxOptions(origin=ORIGIN, store=MemoryStore(), grant=lambda *_: True),
        )
        server = Mpp(methods=method, realm=REALM, secret_key="k", store=MemoryStore())
        url = f"{ORIGIN}/credits"
        issued = await route(server)(Request("GET", url))
        assert isinstance(issued, PaymentRequired)
        header = issued.challenge.headers.get(PAYMENT_REQUIRED_HEADER)
        assert header is not None
        extension = siwx.from_payment_required(dict(decode_payment_required(header)))
        assert extension is not None

        result = await route(server)(
            Request("GET", url, headers={siwx.HEADER: sign(extension, ACCOUNT)})
        )

        assert isinstance(result, PaymentVerified)
        response = await result.with_receipt(Response(200))
        assert response.status == 200
        assert "Payment-Receipt" in response.headers
        assert facilitator.settled == []

    async def test_refuses_an_authorization_about_to_expire(self) -> None:
        server, facilitator = make_server()
        # The native client signs until the Challenge expires: 30 seconds is too short.
        expires = (datetime.now(UTC) + timedelta(seconds=30)).isoformat().replace("+00:00", "Z")
        short = server.charge(amount="0.01", settle="after-handler", expires=expires)
        issued = challenge(await short(http_request(url=URL)))
        client = evm_client.charge(currency=BASE_SEPOLIA_USDC, account=PAYER)
        authorization = await client.create_credential(CredentialParams(challenge=issued))

        result = await short(http_request(authorization, url=URL))

        assert isinstance(result, PaymentRequired)
        assert facilitator.verified == []

    async def test_x402_payments_settle_after_the_handler(self) -> None:
        server, facilitator = make_server()
        header = payment_required(await route(server)(x402_request()))
        assert header is not None
        from mpp.x402 import decode_payment_required

        required = decode_payment_required(header)
        signature = sign_x402_payment(
            PAYER,
            dict(required["accepts"][0]),
            URL,
            extensions=dict(required.get("extensions", {})),
        )

        result = await route(server)(x402_request(signature))

        assert isinstance(result, PaymentVerified)
        assert facilitator.settled == []
        response = await result.with_receipt(Response(200))
        assert "PAYMENT-RESPONSE" in response.headers
        assert len(facilitator.settled) == 1

    async def test_with_receipt_needs_the_handler_response(self) -> None:
        server, _ = make_server()
        result = await route(server)(await paid_request(server))
        assert isinstance(result, PaymentVerified)

        with pytest.raises(TypeError, match="needs the handler's response"):
            result.with_receipt()


class TestRefusals:
    def test_refuses_a_custom_settle_hook(self) -> None:
        method = evm_server.charge(
            currency=BASE_SEPOLIA_USDC, recipient=RECIPIENT, settle=lambda a: "0x1"
        )
        server = Mpp(methods=method, realm=REALM, secret_key="k", store=MemoryStore())
        with pytest.raises(TypeError, match="x402 facilitator only"):
            route(server)

    def test_refuses_a_short_expires_in(self) -> None:
        server, _ = make_server()
        with pytest.raises(TypeError, match="expires_in of at least 120 seconds"):
            server.charge(amount="0.01", settle="after-handler", expires_in=timedelta(seconds=60))

    def test_refuses_a_short_x402_timeout(self) -> None:
        server, _ = make_server(max_timeout_seconds=60)
        with pytest.raises(TypeError, match="at least 120"):
            route(server)

    def test_refuses_other_methods(self) -> None:
        # One of the methods tempo charge configures (one per currency).
        [tempo, *_] = tempo_server.charge(recipient=RECIPIENT, chain_id=42431)
        server = Mpp(
            methods=tempo,
            realm=REALM,
            secret_key="k",
            store=MemoryStore(),
        )
        with pytest.raises(TypeError, match="tempo/charge can't settle after the handler"):
            route(server)

    def test_refuses_an_invalid_value(self) -> None:
        server, _ = make_server()
        with pytest.raises(TypeError, match="Invalid settle option"):
            server.charge(amount="0.01", settle="later")

    def test_before_handler_is_the_default(self) -> None:
        server, _ = make_server()
        server.charge(amount="0.01", settle="before-handler")

    def test_refuses_an_intent_offering_several_methods(self) -> None:
        evm = evm_server.charge(
            currency=BASE_SEPOLIA_USDC, recipient=RECIPIENT, facilitator=FakeFacilitator()
        )
        tempo = tempo_server.charge(recipient=RECIPIENT, chain_id=42431)
        server = Mpp(methods=[tempo, evm], realm=REALM, secret_key="k", store=MemoryStore())
        with pytest.raises(TypeError, match="needs a route with one method"):
            route(server)
        server["evm/charge"](amount="0.01", settle="after-handler")

    def test_refuses_compose(self) -> None:
        server, _ = make_server()
        with pytest.raises(TypeError, match="compose"):
            compose(route(server))

    def test_refuses_compose_with_select_offers(self) -> None:
        evm = evm_server.charge(
            currency=BASE_SEPOLIA_USDC, recipient=RECIPIENT, facilitator=FakeFacilitator()
        )
        tempo = tempo_server.charge(recipient=RECIPIENT, chain_id=42431)
        server = Mpp(
            methods=[tempo, evm],
            realm=REALM,
            secret_key="k",
            store=MemoryStore(),
            select_offers=lambda offers, _context: offers,
        )
        with pytest.raises(TypeError, match="compose"):
            server.compose(
                ("evm/charge", {"amount": "0.01", "settle": "after-handler"}),
                ("tempo/charge", {"amount": "0.01"}),
            )

    def test_a_route_naming_one_of_several_currencies_offers_one_method(self) -> None:
        methods = [
            evm_server.charge(
                currency=BASE_SEPOLIA_USDC, recipient=RECIPIENT, facilitator=FakeFacilitator()
            ),
            evm_server.charge(
                currency=BASE_USDC, recipient=RECIPIENT, facilitator=FakeFacilitator()
            ),
        ]
        server = Mpp(methods=methods, realm=REALM, secret_key="k", store=MemoryStore())
        handler = server["evm/charge"](
            amount="0.01", currency=BASE_SEPOLIA_USDC.address, settle="after-handler"
        )
        assert [offer.after_handler for offer in handler._offers] == [True]
        with pytest.raises(TypeError, match="needs a route with one method"):
            server["evm/charge"](amount="0.01", settle="after-handler")

    def test_refuses_payment_middleware(self) -> None:
        from mpp.server.asgi import PaymentMiddleware

        async def app(scope: Any, receive: Any, send: Any) -> None:
            pass

        server, _ = make_server()
        with pytest.raises(TypeError, match="PaymentMiddleware"):
            PaymentMiddleware(app, route(server))

    def test_only_the_engine_marker_delays_payment_success(self) -> None:
        from mpp.server.verify import _settles_later

        class Intent:
            name = "charge"
            deferred = True

        assert not _settles_later(Intent())

    async def test_refuses_mcp(self) -> None:
        server, _ = make_server()
        with pytest.raises(TypeError, match="HTTP transport"):
            await route(server)(http_request(url="mcp:tools/call"))

    async def test_refuses_pay(self) -> None:
        server, _ = make_server()

        async def handler(request: Any) -> Response:
            return Response(200)

        with pytest.raises(TypeError, match="settle='after-handler'"):
            await pay(route(server))(handler)(MockRequest())


def claimed(result: object) -> _Claim:
    assert isinstance(result, _Claim), result
    return result


class TestCredentialClaims:
    def test_refuses_new_claims_when_pending_claims_are_full(self) -> None:
        claims = _CredentialClaims(max_claims=2)
        a = claimed(claims.claim("a", None))
        claimed(claims.claim("b", None))
        assert claims.claim("c", None) == "full"
        claims.release(a)
        claimed(claims.claim("c", None))

    def test_evicts_the_oldest_settled_claims(self) -> None:
        claims = _CredentialClaims(max_claims=2)
        for key in ("a", "b", "c"):
            claims.settle(claimed(claims.claim(key, None)))
        claimed(claims.claim("a", None))
        assert claims.claim("c", None) == "replayed"

    def test_a_claim_without_a_future_expiry_lasts_15_minutes(self) -> None:
        claims = _CredentialClaims()
        claimed(claims.claim("a", "2000-01-01T00:00:00Z"))
        assert claims.claim("a", None) == "replayed"

    def test_a_claim_lasts_until_its_authorization_expires(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        now = [1_000_000.0]
        monkeypatch.setattr(compose_module, "time", types.SimpleNamespace(time=lambda: now[0]))
        claims = _CredentialClaims()
        claimed(claims.claim("a", None, valid_before=int(now[0]) + 3600))

        now[0] += 16 * 60
        # Past the 15-minute fallback, the authorization is still payable.
        assert claims.claim("a", None) == "replayed"
        now[0] += 3600
        claimed(claims.claim("a", None))

    def test_a_stale_release_keeps_a_newer_claim(self) -> None:
        claims = _CredentialClaims()
        first = claimed(claims.claim("a", None))
        claims.release(first)
        second = claimed(claims.claim("a", None))

        claims.release(first)
        claims.settle(first)

        assert claims.claim("a", None) == "replayed"
        claims.release(second)
        claimed(claims.claim("a", None))
