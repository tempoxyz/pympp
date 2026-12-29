"""x402 and MPP clients paying a live pympp server over real HTTP.

Port of mppx's ``src/x402/Exact.e2e.test.ts``: the paid server and the
facilitator run as real HTTP servers on localhost, and clients pay over real
connections. Coinbase's official x402 client (the ``x402`` package) pays with
``PAYMENT-SIGNATURE``; pympp's client pays the same endpoint with a native
``evm/charge`` credential. The facilitator checks EIP-3009 signatures without
a chain; ``tests/test_x402_localnet.py`` settles on Anvil.
"""

from __future__ import annotations

import base64
import json
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route
from x402 import x402Client
from x402.http.clients import x402HttpxClient
from x402.mechanisms.evm.exact import register_exact_evm_client

from mpp import (
    Challenge,
    Credential,
    NoMethodFoundError,
    Receipt,
    _body_digest,  # pyright: ignore[reportPrivateUsage]
)
from mpp.client import ANY_ORIGIN
from mpp.client import PaymentClient as MppClient
from mpp.events import PAYMENT_FAILED, PAYMENT_SUCCESS
from mpp.methods.evm import BASE_SEPOLIA_USDC, CELO_USDT, evm
from mpp.methods.tempo import server as tempo_server
from mpp.server import Mpp, PaymentVerified, compose, pay
from mpp.server import Request as EngineRequest
from mpp.store import MemoryStore
from mpp.x402 import (
    PAYMENT_REQUIRED_HEADER,
    PAYMENT_RESPONSE_HEADER,
    PAYMENT_SIGNATURE_HEADER,
    decode_payment_required,
    decode_payment_response,
    is_x402_credential,
    route_extensions,
)
from tests.x402_harness import (
    StubFacilitator,
    hd_account,
    serve,
    sign_native,
    sign_x402_payment,
)

SECRET_KEY = "x402-e2e-secret-key-32-bytes-long"
REALM = "x402.e2e.test"
payer = hd_account(0)
recipient = hd_account(1)
other = hd_account(4)


def coinbase_client(account: Any = payer) -> x402HttpxClient:
    """Coinbase's x402 client, with its default Base Sepolia USDC allowlist."""
    client = x402Client()
    register_exact_evm_client(client, account)
    return x402HttpxClient(client, timeout=30)


def receipt_response(body: str, receipt: Receipt) -> PlainTextResponse:
    return PlainTextResponse(body, headers={"Payment-Receipt": receipt.to_payment_receipt()})


@dataclass
class Live:
    url: str
    facilitator: StubFacilitator
    server: Mpp
    events: list[tuple[str, dict[str, Any]]]

    async def unpaid(self, path: str = "/paid") -> httpx.Response:
        async with httpx.AsyncClient() as http:
            return await http.get(self.url + path)

    async def accepted(self, path: str = "/paid") -> dict[str, Any]:
        response = await self.unpaid(path)
        required = decode_payment_required(response.headers[PAYMENT_REQUIRED_HEADER])
        return dict(required["accepts"][0])

    async def get(self, path: str = "/paid", **headers: str) -> httpx.Response:
        async with httpx.AsyncClient(timeout=30) as http:
            return await http.get(self.url + path, headers=headers)


def build_app(server: Mpp) -> Starlette:
    @pay(server.charge(amount="0.01", description="x402 e2e"))
    async def paid(request: Request, credential: Credential, receipt: Receipt):
        return receipt_response("paid", receipt)

    @pay(server.charge(amount="0.00001"))
    async def sub_cent(request: Request, credential: Credential, receipt: Receipt):
        return receipt_response("sub-cent", receipt)

    @pay(server.charge(amount="0.01"))
    async def public(request: Request, credential: Credential, receipt: Receipt):
        return PlainTextResponse(
            "public", headers={"Cache-Control": "public, max-age=60, s-maxage=600"}
        )

    @pay(
        server.charge(
            amount="0.01", body=lambda request: httpx.URL(request.url).params.get("order", "")
        )
    )
    async def body_bound(request: Request, credential: Credential, receipt: Receipt):
        return receipt_response("body", receipt)

    two_prices = server.compose(
        ("evm/charge", {"amount": "0.01"}), ("evm/charge", {"amount": "0.02"})
    )

    @pay(two_prices)
    async def composed(request: Request, credential: Credential, receipt: Receipt):
        return receipt_response(request.app.state.last_amount(credential), receipt)

    async def direct(request: Request):
        result = await server.charge(amount="0.01")(
            EngineRequest(request.method, str(request.url), headers=request.headers.items())
        )
        if isinstance(result, PaymentVerified):
            credential, receipt = result.credential, result.receipt
            return JSONResponse({"x402": is_x402_credential(credential), "ref": receipt.reference})
        header = result.challenge.headers.get(PAYMENT_REQUIRED_HEADER)
        assert header is not None
        return JSONResponse({}, status_code=402, headers={PAYMENT_REQUIRED_HEADER: header})

    app = Starlette(
        routes=[
            Route("/paid", paid),
            Route("/sub-cent", sub_cent),
            Route("/public", public),
            Route("/body-bound", body_bound),
            Route("/composed", composed),
            Route("/direct", direct),
        ]
    )

    def last_amount(credential: Credential) -> str:
        request = json.loads(base64.urlsafe_b64decode(credential.challenge.request + "==").decode())
        return request["amount"]

    app.state.last_amount = last_amount
    return app


@pytest.fixture
async def live() -> AsyncIterator[Live]:
    facilitator = StubFacilitator()
    async with serve(facilitator.app()) as facilitator_url:
        server = Mpp(
            methods=evm(
                currency=BASE_SEPOLIA_USDC,
                recipient=recipient.address,
                facilitator=facilitator_url,
                route_binding="resource",
            ),
            realm=REALM,
            secret_key=SECRET_KEY,
        )
        events: list[tuple[str, dict[str, Any]]] = []
        server.on("payment.success", lambda payload: events.append((PAYMENT_SUCCESS, payload)))
        server.on("payment.failed", lambda payload: events.append((PAYMENT_FAILED, payload)))
        async with serve(build_app(server)) as url:
            yield Live(url, facilitator, server, events)


class TestUnpaid:
    async def test_offers_mpp_and_x402_in_one_402(self, live: Live) -> None:
        response = await live.unpaid()

        assert response.status_code == 402
        assert response.headers["content-type"] == "application/problem+json"
        challenge = Challenge.from_www_authenticate(response.headers["WWW-Authenticate"])
        assert (challenge.method, challenge.intent, challenge.realm) == ("evm", "charge", REALM)
        assert challenge.request["amount"] == "10000"
        assert challenge.request["currency"] == BASE_SEPOLIA_USDC.address
        assert challenge.request["recipient"] == recipient.address
        assert challenge.request["methodDetails"] == {
            "chainId": 84532,
            "credentialTypes": ["authorization"],
            "decimals": 6,
        }

        required = decode_payment_required(response.headers[PAYMENT_REQUIRED_HEADER])
        assert required == {
            "x402Version": 2,
            "accepts": [
                {
                    "scheme": "exact",
                    "network": "eip155:84532",
                    "amount": "10000",
                    "asset": BASE_SEPOLIA_USDC.address,
                    "payTo": recipient.address,
                    "maxTimeoutSeconds": 300,
                    "extra": {"assetTransferMethod": "eip3009", "name": "USDC", "version": "2"},
                }
            ],
            "resource": {"url": f"{live.url}/paid"},
            "error": "PAYMENT-SIGNATURE header is required",
            "extensions": route_extensions(
                http_method="GET", scope=challenge.request["_mppx_scope"]
            ),
        }

    async def test_resource_url_keeps_the_query_string(self, live: Live) -> None:
        response = await live.unpaid("/paid?q=1")
        required = decode_payment_required(response.headers[PAYMENT_REQUIRED_HEADER])
        assert required["resource"] == {"url": f"{live.url}/paid?q=1"}

    async def test_composed_offers_list_every_x402_requirement(self, live: Live) -> None:
        response = await live.unpaid("/composed")

        assert len(response.headers.get_list("WWW-Authenticate")) == 2
        required = decode_payment_required(response.headers[PAYMENT_REQUIRED_HEADER])
        assert [accepted["amount"] for accepted in required["accepts"]] == ["10000", "20000"]

    async def test_accept_payment_leaves_x402_requirements_in_server_order(
        self, live: Live
    ) -> None:
        # Accept-Payment orders the Payment Challenges only: the x402 retry pays the first
        # matching offer in server order, so PAYMENT-REQUIRED keeps every offer in that order.
        response = await live.get("/composed", **{"Accept-Payment": "tempo/charge, evm/charge;q=0"})

        assert len(response.headers.get_list("WWW-Authenticate")) == 2
        required = decode_payment_required(response.headers[PAYMENT_REQUIRED_HEADER])
        assert [accepted["amount"] for accepted in required["accepts"]] == ["10000", "20000"]


class TestCoinbaseClient:
    async def test_pays_with_payment_signature(self, live: Live) -> None:
        async with coinbase_client() as client:
            response = await client.get(f"{live.url}/paid")

        assert response.status_code == 200, response.text
        assert response.text == "paid"
        settled = decode_payment_response(response.headers[PAYMENT_RESPONSE_HEADER])
        assert settled["success"] is True
        assert settled["network"] == "eip155:84532"
        assert settled.get("payer") == payer.address
        assert settled["transaction"].startswith("0x")
        receipt = Receipt.from_payment_receipt(response.headers["Payment-Receipt"])
        assert receipt.reference == settled["transaction"]
        assert receipt.method == "evm"
        assert len(live.facilitator.verify_requests) == 1
        assert len(live.facilitator.settle_requests) == 1

    async def test_facilitator_gets_the_x402_payment(self, live: Live) -> None:
        async with coinbase_client() as client:
            await client.get(f"{live.url}/paid")

        body = live.facilitator.settle_requests[0]
        assert body["x402Version"] == 2
        assert body["paymentRequirements"] == body["paymentPayload"]["accepted"]
        assert body["paymentRequirements"]["amount"] == "10000"
        authorization = body["paymentPayload"]["payload"]["authorization"]
        assert authorization["from"] == payer.address
        assert authorization["to"] == recipient.address

    async def test_paid_responses_stay_out_of_shared_caches(self, live: Live) -> None:
        async with coinbase_client() as client:
            paid = await client.get(f"{live.url}/paid")
            public = await client.get(f"{live.url}/public")
        assert paid.headers["cache-control"] == "private"
        assert public.headers["cache-control"] == "private, max-age=60"

    async def test_body_bound_routes_advertise_their_digest(self, live: Live) -> None:
        unpaid = await live.unpaid("/body-bound?order=1")
        required = decode_payment_required(unpaid.headers[PAYMENT_REQUIRED_HEADER])
        challenge = Challenge.from_www_authenticate(unpaid.headers["WWW-Authenticate"])
        info = required.get("extensions", {})["mppx"]["info"]
        assert challenge.digest
        # The Challenge carries the RFC 9530 byte-sequence form;
        # its x402 binding carries the colonless form.
        assert challenge.digest.startswith("sha-256=:")
        assert info["digest"] == _body_digest.canonical(challenge.digest)
        assert ":" not in info["digest"]

        async with coinbase_client() as client:
            response = await client.get(f"{live.url}/body-bound?order=1")
        assert response.status_code == 200, response.text

    async def test_pays_a_sub_cent_price(self, live: Live) -> None:
        async with coinbase_client() as client:
            response = await client.get(f"{live.url}/sub-cent")
        assert response.status_code == 200, response.text
        assert live.facilitator.settle_requests[0]["paymentRequirements"]["amount"] == "10"

    async def test_pays_the_first_composed_offer(self, live: Live) -> None:
        async with coinbase_client() as client:
            response = await client.get(f"{live.url}/composed")
        assert response.status_code == 200, response.text
        assert response.text == "10000"

    async def test_pays_a_server_built_from_charge(self, live: Live) -> None:
        async with coinbase_client() as client:
            response = await client.get(f"{live.url}/direct")
        assert response.status_code == 200, response.text
        assert response.json()["x402"] is True

    async def test_emits_payment_success(self, live: Live) -> None:
        async with coinbase_client() as client:
            await client.get(f"{live.url}/paid")

        [(name, payload)] = live.events
        assert name == PAYMENT_SUCCESS
        assert payload["method"] == "evm"
        assert is_x402_credential(payload["credential"])
        assert payload["receipt"].payer == payer.address


class TestMppClient:
    async def test_pays_the_same_endpoint_natively(self, live: Live) -> None:
        method = evm(currency=BASE_SEPOLIA_USDC, account=payer, max_amount="0.05")
        async with MppClient(methods=[method], allowed_origins=ANY_ORIGIN) as client:
            response = await client.fetch(f"{live.url}/paid")

        assert response.status_code == 200, response.text
        assert PAYMENT_RESPONSE_HEADER not in response.headers
        receipt = Receipt.from_payment_receipt(response.headers["Payment-Receipt"])
        assert receipt.method == "evm"
        assert len(live.facilitator.settle_requests) == 1

    async def test_refuses_more_than_max_amount(self, live: Live) -> None:
        method = evm(currency=BASE_SEPOLIA_USDC, account=payer, max_amount="0.001")
        async with MppClient(methods=[method], allowed_origins=ANY_ORIGIN) as client:
            with pytest.raises(NoMethodFoundError, match="No method found for challenges"):
                await client.fetch(f"{live.url}/paid")
        assert live.facilitator.settle_requests == []

    async def test_payment_credential_wins_over_payment_signature(self, live: Live) -> None:
        unpaid = await live.unpaid()
        challenge = Challenge.from_www_authenticate(unpaid.headers["WWW-Authenticate"])
        credential = await sign_native(payer, challenge, BASE_SEPOLIA_USDC)
        accepted = decode_payment_required(unpaid.headers[PAYMENT_REQUIRED_HEADER])["accepts"][0]
        signature = sign_x402_payment(other, dict(accepted), f"{live.url}/paid")

        response = await live.get(
            Authorization=credential.to_authorization(), **{PAYMENT_SIGNATURE_HEADER: signature}
        )

        assert response.status_code == 200, response.text
        assert PAYMENT_RESPONSE_HEADER not in response.headers
        [settled] = live.facilitator.settle_requests
        assert settled["paymentPayload"]["payload"]["authorization"]["from"] == payer.address


class TestRejectedX402Payments:
    async def rejected(self, response: httpx.Response) -> str:
        assert response.status_code == 402
        assert response.headers.get("WWW-Authenticate")
        return decode_payment_required(response.headers[PAYMENT_REQUIRED_HEADER]).get("error", "")

    async def test_payment_for_a_different_amount(self, live: Live) -> None:
        accepted = await live.accepted()
        signature = sign_x402_payment(
            payer, {**accepted, "amount": "1"}, f"{live.url}/paid", value="1"
        )

        error = await self.rejected(await live.get(**{PAYMENT_SIGNATURE_HEADER: signature}))

        assert "does not match route requirements" in error
        assert live.facilitator.verify_requests == []
        assert live.facilitator.settle_requests == []
        [(name, payload)] = live.events
        assert name == PAYMENT_FAILED
        assert "does not match route requirements" in str(payload["error"])

    async def test_payment_for_a_different_recipient(self, live: Live) -> None:
        accepted = await live.accepted()
        signature = sign_x402_payment(
            payer, {**accepted, "payTo": other.address}, f"{live.url}/paid", to=other.address
        )
        error = await self.rejected(await live.get(**{PAYMENT_SIGNATURE_HEADER: signature}))
        assert "does not match route requirements" in error

    async def test_authorization_that_differs_from_its_accepted_terms(self, live: Live) -> None:
        accepted = await live.accepted()
        signature = sign_x402_payment(payer, accepted, f"{live.url}/paid", value="1")
        error = await self.rejected(await live.get(**{PAYMENT_SIGNATURE_HEADER: signature}))
        assert "amount mismatch" in error
        assert live.facilitator.settle_requests == []

    async def test_payment_for_another_resource(self, live: Live) -> None:
        accepted = await live.accepted()
        signature = sign_x402_payment(payer, accepted, f"{live.url}/sub-cent")
        error = await self.rejected(await live.get(**{PAYMENT_SIGNATURE_HEADER: signature}))
        assert "resource does not match" in error

    async def test_payment_without_a_resource(self, live: Live) -> None:
        accepted = await live.accepted()
        signature = sign_x402_payment(payer, accepted, None)
        error = await self.rejected(await live.get(**{PAYMENT_SIGNATURE_HEADER: signature}))
        assert "resource does not match" in error

    async def test_malformed_payment_signature(self, live: Live) -> None:
        error = await self.rejected(await live.get(**{PAYMENT_SIGNATURE_HEADER: "not-base64!"}))
        assert "invalid PAYMENT-SIGNATURE header" in error

    async def test_x402_v1_payload(self, live: Live) -> None:
        accepted = await live.accepted()
        payload = json.loads(
            base64.b64decode(sign_x402_payment(payer, accepted, f"{live.url}/paid"))
        )
        payload["x402Version"] = 1
        header = base64.b64encode(json.dumps(payload).encode()).decode()
        error = await self.rejected(await live.get(**{PAYMENT_SIGNATURE_HEADER: header}))
        assert "x402Version must be 2" in error

    async def test_permit2_payload(self, live: Live) -> None:
        accepted = await live.accepted()
        payload = json.loads(
            base64.b64decode(sign_x402_payment(payer, accepted, f"{live.url}/paid"))
        )
        payload["payload"] = {"permit2Authorization": {}, "signature": "0x00"}
        header = base64.b64encode(json.dumps(payload).encode()).decode()
        error = await self.rejected(await live.get(**{PAYMENT_SIGNATURE_HEADER: header}))
        assert "only supports x402 EIP-3009" in error

    async def test_signature_from_another_account(self, live: Live) -> None:
        accepted = await live.accepted()
        payload = json.loads(
            base64.b64decode(sign_x402_payment(other, accepted, f"{live.url}/paid"))
        )
        payload["payload"]["authorization"]["from"] = payer.address
        header = base64.b64encode(json.dumps(payload).encode()).decode()
        error = await self.rejected(await live.get(**{PAYMENT_SIGNATURE_HEADER: header}))
        assert "signature mismatch" in error
        assert live.facilitator.verify_requests == []

    async def test_expired_authorization(self, live: Live) -> None:
        accepted = await live.accepted()
        signature = sign_x402_payment(
            payer, accepted, f"{live.url}/paid", valid_before=int(time.time()) - 1
        )
        error = await self.rejected(await live.get(**{PAYMENT_SIGNATURE_HEADER: signature}))
        assert "has expired" in error

    async def test_not_yet_valid_authorization(self, live: Live) -> None:
        accepted = await live.accepted()
        signature = sign_x402_payment(
            payer, accepted, f"{live.url}/paid", valid_after=int(time.time()) + 600
        )
        error = await self.rejected(await live.get(**{PAYMENT_SIGNATURE_HEADER: signature}))
        assert "not valid yet" in error

    async def test_replayed_payment(self, live: Live) -> None:
        accepted = await live.accepted()
        signature = sign_x402_payment(payer, accepted, f"{live.url}/paid")

        first = await live.get(**{PAYMENT_SIGNATURE_HEADER: signature})
        second = await live.get(**{PAYMENT_SIGNATURE_HEADER: signature})

        assert first.status_code == 200
        # Claimed by the per-process fallback store: an invalid-challenge 402 (mppx),
        # and the authorization is never settled again.
        assert second.status_code == 402
        assert len(live.facilitator.settle_requests) == 1

    async def test_composed_payment_matching_no_offer(self, live: Live) -> None:
        accepted = await live.accepted("/composed")
        signature = sign_x402_payment(
            payer, {**accepted, "amount": "30000"}, f"{live.url}/composed", value="30000"
        )
        response = await live.get("/composed", **{PAYMENT_SIGNATURE_HEADER: signature})
        error = await self.rejected(response)
        assert "does not match route requirements" in error
        assert len(response.headers.get_list("WWW-Authenticate")) == 2
        [(name, payload)] = live.events
        assert name == PAYMENT_FAILED
        assert "does not match route requirements" in str(payload["error"])

    async def test_value_too_long_to_parse_is_a_402(self, live: Live) -> None:
        accepted = await live.accepted()
        payload = json.loads(
            base64.b64decode(sign_x402_payment(payer, accepted, f"{live.url}/paid"))
        )
        payload["payload"]["authorization"]["validBefore"] = "9" * 5000
        header = base64.b64encode(json.dumps(payload).encode()).decode()
        error = await self.rejected(await live.get(**{PAYMENT_SIGNATURE_HEADER: header}))
        assert "malformed" in error

    async def test_composed_payment_for_the_second_offer(self, live: Live) -> None:
        response = await live.unpaid("/composed")
        second = decode_payment_required(response.headers[PAYMENT_REQUIRED_HEADER])["accepts"][1]
        signature = sign_x402_payment(payer, dict(second), f"{live.url}/composed")
        paid = await live.get("/composed", **{PAYMENT_SIGNATURE_HEADER: signature})
        assert paid.status_code == 200, paid.text
        assert paid.text == "20000"


class TestFacilitatorFailures:
    async def test_settlement_failure_offers_a_new_challenge(self) -> None:
        facilitator = StubFacilitator(
            settle_result=lambda body: {
                "success": False,
                "errorReason": "insufficient_funds",
                "network": body["paymentRequirements"]["network"],
                "transaction": "",
            }
        )
        async with serve(facilitator.app()) as facilitator_url:
            server = Mpp(
                methods=evm(
                    currency=BASE_SEPOLIA_USDC,
                    recipient=recipient.address,
                    facilitator=facilitator_url,
                    route_binding="resource",
                ),
                realm=REALM,
                secret_key=SECRET_KEY,
            )
            async with serve(build_app(server)) as url, coinbase_client() as client:
                response = await client.get(f"{url}/paid")

        assert response.status_code == 402
        error = decode_payment_required(response.headers[PAYMENT_REQUIRED_HEADER]).get("error")
        assert error == "Payment verification failed: insufficient_funds."

    async def test_pending_settlement_is_a_server_error_without_a_challenge(self) -> None:
        facilitator = StubFacilitator(
            settle_result=lambda body: {
                "success": False,
                "errorReason": "settlement_pending",
                "network": body["paymentRequirements"]["network"],
                "transaction": "0x" + "ee" * 32,
            }
        )
        async with serve(facilitator.app()) as facilitator_url:
            server = Mpp(
                methods=evm(
                    currency=BASE_SEPOLIA_USDC,
                    recipient=recipient.address,
                    facilitator=facilitator_url,
                    route_binding="resource",
                ),
                realm=REALM,
                secret_key=SECRET_KEY,
            )
            async with serve(build_app(server)) as url, httpx.AsyncClient() as http:
                unpaid = await http.get(f"{url}/paid")
                accepted = dict(
                    decode_payment_required(unpaid.headers[PAYMENT_REQUIRED_HEADER])["accepts"][0]
                )
                signature = sign_x402_payment(payer, accepted, f"{url}/paid")
                response = await http.get(
                    f"{url}/paid", headers={PAYMENT_SIGNATURE_HEADER: signature}
                )

        assert response.status_code == 500
        assert PAYMENT_REQUIRED_HEADER not in response.headers

    async def test_unreadable_settlement_is_a_server_error(self) -> None:
        facilitator = StubFacilitator(settle_result=lambda body: {"oops": True})
        async with serve(facilitator.app()) as facilitator_url:
            server = Mpp(
                methods=evm(
                    currency=BASE_SEPOLIA_USDC,
                    recipient=recipient.address,
                    facilitator=facilitator_url,
                    route_binding="resource",
                ),
                realm=REALM,
                secret_key=SECRET_KEY,
            )
            app = build_app(server)
            async with serve(app) as url:
                accepted = dict(
                    decode_payment_required(
                        (await httpx.AsyncClient().get(f"{url}/paid")).headers[
                            PAYMENT_REQUIRED_HEADER
                        ]
                    )["accepts"][0]
                )
                signature = sign_x402_payment(payer, accepted, f"{url}/paid")
                async with httpx.AsyncClient() as http:
                    response = await http.get(
                        f"{url}/paid", headers={PAYMENT_SIGNATURE_HEADER: signature}
                    )

        # The transfer may have landed, so no retryable 402 invites a second payment.
        assert response.status_code == 500
        assert PAYMENT_REQUIRED_HEADER not in response.headers


class TestRouteBinding:
    """mppx's default ``routeBinding: 'required'`` on scoped routes."""

    @staticmethod
    async def strict(facilitator_url: str) -> Mpp:
        return Mpp(
            methods=evm(
                currency=BASE_SEPOLIA_USDC,
                recipient=recipient.address,
                facilitator=facilitator_url,
            ),
            realm=REALM,
            secret_key=SECRET_KEY,
        )

    @staticmethod
    async def offer(url: str, path: str, method: str = "GET") -> tuple[dict, dict]:
        async with httpx.AsyncClient() as http:
            unpaid = await http.request(method, url + path)
        required = decode_payment_required(unpaid.headers[PAYMENT_REQUIRED_HEADER])
        return dict(required["accepts"][0]), dict(required.get("extensions") or {})

    async def test_scoped_routes_refuse_unbound_payments(self) -> None:
        facilitator = StubFacilitator()
        async with serve(facilitator.app()) as facilitator_url:
            server = await self.strict(facilitator_url)
            async with serve(build_app(server)) as url, coinbase_client() as client:
                response = await client.get(f"{url}/paid")

        assert response.status_code == 402
        error = decode_payment_required(response.headers[PAYMENT_REQUIRED_HEADER]).get("error")
        assert error == (
            "Payment verification failed: x402 payment payload does not bind required "
            "route metadata."
        )
        assert facilitator.settle_requests == []

    async def test_route_bound_payments_pay_scoped_routes(self) -> None:
        facilitator = StubFacilitator()
        async with serve(facilitator.app()) as facilitator_url:
            server = await self.strict(facilitator_url)
            async with serve(build_app(server)) as url:
                accepted, extensions = await self.offer(url, "/paid")
                assert extensions["mppx"]["info"]["method"] == "GET"
                assert "_mppx_scope" in extensions["mppx"]["info"]
                signature = sign_x402_payment(payer, accepted, f"{url}/paid", extensions=extensions)
                async with httpx.AsyncClient() as http:
                    response = await http.get(
                        f"{url}/paid", headers={PAYMENT_SIGNATURE_HEADER: signature}
                    )

        assert response.status_code == 200, response.text
        assert PAYMENT_RESPONSE_HEADER in response.headers
        authorization = facilitator.settle_requests[0]["paymentPayload"]["payload"]["authorization"]
        bound = json.loads(base64.b64decode(signature))
        assert authorization["nonce"] == bound["payload"]["authorization"]["nonce"]

    async def test_body_bound_routes_take_route_bound_payments(self) -> None:
        facilitator = StubFacilitator()
        async with serve(facilitator.app()) as facilitator_url:
            server = await self.strict(facilitator_url)
            async with serve(build_app(server)) as url:
                accepted, extensions = await self.offer(url, "/body-bound?order=1")
                signature = sign_x402_payment(
                    payer, accepted, f"{url}/body-bound?order=1", extensions=extensions
                )
                async with httpx.AsyncClient() as http:
                    paid = await http.get(
                        f"{url}/body-bound?order=1",
                        headers={PAYMENT_SIGNATURE_HEADER: signature},
                    )
                    # The same payment can't pay for another order: its digest differs.
                    other = await http.get(
                        f"{url}/body-bound?order=2",
                        headers={PAYMENT_SIGNATURE_HEADER: signature},
                    )

        assert paid.status_code == 200, paid.text
        assert other.status_code == 402
        assert len(facilitator.settle_requests) == 1

    @pytest.mark.parametrize(
        ("tamper", "message"),
        [
            ("nonce", "nonce does not match route binding"),
            ("method", "extensions do not match route binding"),
            ("schema", "extensions do not match route binding"),
            ("resource", "resource does not match route resource"),
        ],
    )
    async def test_tampered_bindings_are_rejected(self, tamper: str, message: str) -> None:
        facilitator = StubFacilitator()
        async with serve(facilitator.app()) as facilitator_url:
            server = await self.strict(facilitator_url)
            async with serve(build_app(server)) as url:
                accepted, extensions = await self.offer(url, "/paid")
                resource = f"{url}/paid"
                if tamper == "method":
                    info = {**extensions["mppx"]["info"], "method": "POST"}
                    extensions = {"mppx": {**extensions["mppx"], "info": info}}
                elif tamper == "schema":
                    extensions = {"mppx": {**extensions["mppx"], "schema": {"type": "object"}}}
                signature = sign_x402_payment(
                    payer,
                    accepted,
                    resource,
                    extensions=extensions,
                    nonce="0x" + "00" * 32 if tamper == "nonce" else None,
                )
                if tamper == "resource":
                    payment = json.loads(base64.b64decode(signature))
                    payment["resource"] = {"url": resource, "description": "enriched"}
                    signature = base64.b64encode(json.dumps(payment).encode()).decode()
                async with httpx.AsyncClient() as http:
                    response = await http.get(
                        resource, headers={PAYMENT_SIGNATURE_HEADER: signature}
                    )

        assert response.status_code == 402
        error = decode_payment_required(response.headers[PAYMENT_REQUIRED_HEADER]).get("error", "")
        assert message in error
        assert facilitator.settle_requests == []

    async def test_uncanonicalizable_extension_is_a_402(self) -> None:
        facilitator = StubFacilitator()
        async with serve(facilitator.app()) as facilitator_url:
            server = await self.strict(facilitator_url)
            async with serve(build_app(server)) as url:
                accepted, extensions = await self.offer(url, "/paid")
                signature = sign_x402_payment(payer, accepted, f"{url}/paid", extensions=extensions)
                payment = json.loads(base64.b64decode(signature))
                payment["extensions"]["extra"] = {"info": {"value": 2**100}, "schema": {}}
                header = base64.b64encode(json.dumps(payment).encode()).decode()
                async with httpx.AsyncClient() as http:
                    response = await http.get(
                        f"{url}/paid", headers={PAYMENT_SIGNATURE_HEADER: header}
                    )

        assert response.status_code == 402
        assert facilitator.settle_requests == []

    async def test_native_authorization_wrapped_as_x402_is_refused(self) -> None:
        facilitator = StubFacilitator()
        async with serve(facilitator.app()) as facilitator_url:
            server = await self.strict(facilitator_url)
            async with serve(build_app(server)) as url:
                async with httpx.AsyncClient() as http:
                    unpaid = await http.get(f"{url}/paid")
                challenge = Challenge.from_www_authenticate(unpaid.headers["WWW-Authenticate"])
                native = await sign_native(payer, challenge, BASE_SEPOLIA_USDC)
                accepted, extensions = await self.offer(url, "/paid")
                # Wrap the native authorization (challenge-hash nonce) as an x402 payload.
                signature = sign_x402_payment(
                    payer,
                    accepted,
                    f"{url}/paid",
                    extensions=extensions,
                    nonce=native.payload["nonce"],
                )
                async with httpx.AsyncClient() as http:
                    response = await http.get(
                        f"{url}/paid", headers={PAYMENT_SIGNATURE_HEADER: signature}
                    )

        assert response.status_code == 402
        assert facilitator.settle_requests == []

    async def test_resource_mode_still_verifies_bound_payments(self) -> None:
        facilitator = StubFacilitator()
        async with serve(facilitator.app()) as facilitator_url:
            server = Mpp(
                methods=evm(
                    currency=BASE_SEPOLIA_USDC,
                    recipient=recipient.address,
                    facilitator=facilitator_url,
                    route_binding="resource",
                ),
                realm=REALM,
                secret_key=SECRET_KEY,
            )
            async with serve(build_app(server)) as url:
                accepted, extensions = await self.offer(url, "/paid")
                signature = sign_x402_payment(
                    payer, accepted, f"{url}/paid", extensions=extensions, nonce="0x" + "11" * 32
                )
                async with httpx.AsyncClient() as http:
                    response = await http.get(
                        f"{url}/paid", headers={PAYMENT_SIGNATURE_HEADER: signature}
                    )

        assert response.status_code == 402
        assert facilitator.settle_requests == []


class TestReplayStore:
    async def test_replay_with_a_store_is_an_invalid_challenge_402(self) -> None:
        facilitator = StubFacilitator()
        async with serve(facilitator.app()) as facilitator_url:
            server = Mpp(
                methods=evm(
                    currency=BASE_SEPOLIA_USDC,
                    recipient=recipient.address,
                    facilitator=facilitator_url,
                    route_binding="resource",
                    store=MemoryStore(),
                ),
                realm=REALM,
                secret_key=SECRET_KEY,
            )
            async with serve(build_app(server)) as url:
                async with httpx.AsyncClient() as http:
                    unpaid = await http.get(f"{url}/paid")
                    accepted = dict(
                        decode_payment_required(unpaid.headers[PAYMENT_REQUIRED_HEADER])["accepts"][
                            0
                        ]
                    )
                    headers = {
                        PAYMENT_SIGNATURE_HEADER: sign_x402_payment(payer, accepted, f"{url}/paid")
                    }
                    first = await http.get(f"{url}/paid", headers=headers)
                    second = await http.get(f"{url}/paid", headers=headers)

        assert first.status_code == 200
        # A replay is an invalid challenge (mppx), refused before the facilitator.
        assert second.status_code == 402
        assert len(facilitator.verify_requests) == 1


class TestComposedServers:
    async def test_can_offer_excludes_x402_payment(self) -> None:
        facilitator = StubFacilitator()
        async with serve(facilitator.app()) as facilitator_url:
            open_server = Mpp(
                methods=evm(
                    currency=BASE_SEPOLIA_USDC,
                    recipient=recipient.address,
                    facilitator=facilitator_url,
                    route_binding="resource",
                ),
                realm=REALM,
                secret_key=SECRET_KEY,
            )
            closed_server = Mpp(
                methods=evm(
                    currency=BASE_SEPOLIA_USDC,
                    recipient=recipient.address,
                    facilitator=facilitator_url,
                    can_offer=lambda request: False,
                    route_binding="resource",
                ),
                realm=REALM,
                secret_key=SECRET_KEY,
            )

            @pay(open_server.charge(amount="0.01"))
            async def open_route(request: Request, credential: Credential, receipt: Receipt):
                return receipt_response("open", receipt)

            closed = compose(closed_server.compose(("evm/charge", {"amount": "0.01"})))

            @pay(closed)
            async def closed_route(request: Request, credential: Credential, receipt: Receipt):
                return receipt_response("closed", receipt)

            app = Starlette(routes=[Route("/open", open_route), Route("/closed", closed_route)])
            async with serve(app) as url, httpx.AsyncClient() as http:
                unpaid = await http.get(f"{url}/open")
                accepted = dict(
                    decode_payment_required(unpaid.headers[PAYMENT_REQUIRED_HEADER])["accepts"][0]
                )
                signature = sign_x402_payment(payer, accepted, f"{url}/closed")
                response = await http.get(
                    f"{url}/closed", headers={PAYMENT_SIGNATURE_HEADER: signature}
                )

        assert response.status_code != 200
        assert facilitator.settle_requests == []

    async def test_shared_realm_advertises_each_tokens_domain(self) -> None:
        # The facilitator lists both networks in GET /supported, so both offers go out.
        facilitator = StubFacilitator(networks=("eip155:84532", f"eip155:{CELO_USDT.chain_id}"))
        async with serve(facilitator.app()) as facilitator_url:
            servers = [
                Mpp(
                    methods=evm(
                        currency=asset,
                        recipient=recipient.address,
                        facilitator=facilitator_url,
                        route_binding="resource",
                    ),
                    realm=REALM,
                    secret_key=SECRET_KEY,
                )
                for asset in (BASE_SEPOLIA_USDC, CELO_USDT)
            ]
            both = compose(
                *(server.compose(("evm/charge", {"amount": "0.01"})) for server in servers)
            )

            @pay(both)
            async def paid(request: Request, credential: Credential, receipt: Receipt):
                return receipt_response("paid", receipt)

            async with serve(Starlette(routes=[Route("/paid", paid)])) as url:
                async with httpx.AsyncClient() as http:
                    unpaid = await http.get(f"{url}/paid")

        accepts = decode_payment_required(unpaid.headers[PAYMENT_REQUIRED_HEADER])["accepts"]
        extras = {a["asset"]: a.get("extra") or {} for a in accepts}
        domains = {asset: (extra["name"], extra["version"]) for asset, extra in extras.items()}
        assert domains == {
            BASE_SEPOLIA_USDC.address: ("USDC", "2"),
            CELO_USDT.address: ("Tether USD", "1"),
        }


class TestOtherServers:
    async def test_tempo_and_x402_offers_share_one_endpoint(self) -> None:
        facilitator = StubFacilitator()
        async with serve(facilitator.app()) as facilitator_url:
            server = Mpp(
                methods=[
                    tempo_server.charge(recipient=recipient.address, chain_id=42431),
                    evm(
                        currency=BASE_SEPOLIA_USDC,
                        recipient=recipient.address,
                        facilitator=facilitator_url,
                        route_binding="resource",
                    ),
                ],
                realm=REALM,
                secret_key=SECRET_KEY,
            )

            @pay(server.charge(amount="0.01"))
            async def paid(request: Request, credential: Credential, receipt: Receipt):
                return receipt_response("paid", receipt)

            async with serve(Starlette(routes=[Route("/paid", paid)])) as url:
                async with httpx.AsyncClient() as http:
                    unpaid = await http.get(f"{url}/paid")
                async with coinbase_client() as client:
                    response = await client.get(f"{url}/paid")

        methods = [
            Challenge.from_www_authenticate(value).method
            for value in unpaid.headers.get_list("WWW-Authenticate")
        ]
        # Tempo offers each of its default Moderato currencies; evm offers one.
        assert methods.count("evm") == 1
        assert methods.count("tempo") >= 1
        required = decode_payment_required(unpaid.headers[PAYMENT_REQUIRED_HEADER])
        assert [accepted["network"] for accepted in required["accepts"]] == ["eip155:84532"]
        assert response.status_code == 200, response.text
        assert PAYMENT_RESPONSE_HEADER in response.headers

    async def test_tempo_only_routes_ignore_payment_signature(self) -> None:
        server = Mpp(
            methods=tempo_server.charge(recipient=recipient.address, chain_id=42431),
            realm=REALM,
            secret_key=SECRET_KEY,
        )

        @pay(server.charge(amount="0.01"))
        async def paid(request: Request, credential: Credential, receipt: Receipt):
            return receipt_response("paid", receipt)

        async with serve(Starlette(routes=[Route("/paid", paid)])) as url:
            async with httpx.AsyncClient() as http:
                response = await http.get(
                    f"{url}/paid", headers={PAYMENT_SIGNATURE_HEADER: "anything"}
                )

        assert response.status_code == 402
        assert PAYMENT_REQUIRED_HEADER not in response.headers

    async def test_standalone_pay_decorator_serves_x402(self) -> None:
        facilitator = StubFacilitator()
        async with serve(facilitator.app()) as facilitator_url:
            method = evm(
                currency=BASE_SEPOLIA_USDC,
                recipient=recipient.address,
                facilitator=facilitator_url,
                route_binding="resource",
            )

            @pay(Mpp(methods=method, realm=REALM, secret_key=SECRET_KEY).charge(amount="0.01"))
            async def paid(request: Request, credential: Credential, receipt: Receipt):
                return receipt_response("paid", receipt)

            async with serve(Starlette(routes=[Route("/paid", paid)])) as url:
                async with coinbase_client() as client:
                    response = await client.get(f"{url}/paid")

        assert response.status_code == 200, response.text
        assert PAYMENT_RESPONSE_HEADER in response.headers

    async def test_requires_auth_servers_still_serve_x402(self) -> None:
        facilitator = StubFacilitator()
        async with serve(facilitator.app()) as facilitator_url:
            server = Mpp(
                methods=evm(
                    currency=BASE_SEPOLIA_USDC,
                    recipient=recipient.address,
                    facilitator=facilitator_url,
                    route_binding="resource",
                ),
                realm=REALM,
                secret_key=SECRET_KEY,
                requires_auth=True,
            )
            async with serve(build_app(server)) as url, coinbase_client() as client:
                response = await client.get(
                    f"{url}/paid", headers={"Authorization": "Bearer app-key"}
                )

        assert response.status_code == 200, response.text
