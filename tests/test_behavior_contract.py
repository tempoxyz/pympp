"""Server and client payment contract the engine refactor must preserve.

Ported from the 0.15 API to the Mpp engine: fast, network-free tests over real
HTTP plumbing: a Starlette app served through `httpx.ASGITransport`, protected
with `mpp.server.pay` / `server.compose`, and paid by `mpp.client.PaymentTransport`
with an in-process payment method. They pin observable behaviour (status codes,
problem types, headers, event names and payload keys, challenge bindings, offer
order) rather than internals.

Behaviour already pinned elsewhere is not repeated here:
- realm and secret detection: tests/test_mpp_create.py
- can_offer hooks: tests/test_method_hooks.py
- store wiring and replay stores: tests/test_stores_wiring.py, tests/test_store.py,
  tests/test_store_expiry.py, tests/test_replay_store_ttl.py
- client retry limits, redirects and origin allowlists: tests/test_client.py
- HTTP verb and nonce binding: tests/test_request_binding.py
- challenge expiry and HMAC binding: tests/test_server.py, tests/test_challenge_id.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import Any, cast

import httpx
import pytest
from pydantic import BaseModel, ConfigDict, model_serializer, model_validator
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from mpp import Challenge, Credential, Receipt
from mpp._units import parse_units
from mpp.client import ANY_ORIGIN, PaymentTransport
from mpp.errors import (
    CredentialReplayedError,
    InvalidChallengeError,
    InvalidPayloadError,
    MalformedCredentialError,
    PaymentError,
    PaymentMethodUnsupportedError,
    PaymentOutcomeUnknownError,
    VerificationFailedError,
    _BroadcastOutcomeUnknownError,  # pyright: ignore[reportPrivateUsage]
)
from mpp.methods import Method
from mpp.runtime import ClientMethod, CredentialParams
from mpp.server import (
    ComposedHandler,
    Mpp,
    PaymentRequired,
    PaymentVerified,
    Request,
    ServerMethod,
    VerifyContext,
    compose,
    pay,
)

REALM = "contract.example.com"
SECRET = "contract-secret"
PROBLEMS = "https://paymentauth.org/problems"
URL = "https://contract.example.com/paid"

SERVER_EVENT_KEYS = {
    "challenge.created": {"challenge", "intent", "method", "request"},
    "payment.success": {"challenge", "credential", "intent", "method", "receipt", "request"},
    "payment.failed": {"challenge", "credential", "error", "intent", "method", "request"},
}
CLIENT_EVENT_KEYS = {
    "challenge.received": {"challenge", "challenges", "method", "request", "response"},
    "credential.created": {
        "challenge",
        "challenges",
        "credential",
        "method",
        "request",
        "response",
    },
    "payment.response": {"challenge", "credential", "method", "request", "response"},
}

# Tokens the in-process method maps to outcomes.
REJECTIONS: dict[str, Exception] = {
    "invalid-payload": InvalidPayloadError("payload is not understood"),
    "unsupported": PaymentMethodUnsupportedError("contract/other"),
    "verification-failed": VerificationFailedError("payment was not found"),
    "replayed": CredentialReplayedError(),
}


class ContractInput(BaseModel):
    """Route input: a decimal amount converted to base units with the SDK's parse_units."""

    model_config = ConfigDict(extra="forbid")

    amount: str
    currency: str
    recipient: str
    decimals: int = 2
    fee_payer: bool = False
    splits: list[dict[str, Any]] | None = None

    @model_validator(mode="after")
    def _check(self) -> ContractInput:
        parse_units(self.amount, self.decimals)
        if self.splits and self.fee_payer:
            raise ValueError("splits and fee_payer cannot be used together")
        return self

    @model_serializer
    def _wire(self) -> dict[str, Any]:
        return {
            "amount": str(parse_units(self.amount, self.decimals)),
            "currency": self.currency,
            "recipient": self.recipient,
        }


class ContractPayload(BaseModel):
    token: str


@dataclass(frozen=True, slots=True, kw_only=True)
class ContractDefinition(Method[ContractInput, ContractPayload]):
    pass


class ContractMethod:
    """A payment method usable on both the server and the client.

    `server` holds its configured server methods, one per currency like
    `tempo.charge(currencies=[...])`; `client` pays with `token`.
    """

    def __init__(
        self,
        name: str = "contract",
        token: str = "ok",
        decimals: int = 2,
        currencies: tuple[str, ...] | None = None,
        *,
        omit: str | None = None,
        can_offer: Callable[[dict[str, Any]], bool] | None = None,
    ) -> None:
        self.name = name
        self.token = token
        self.settled: list[str] = []
        self.definition = ContractDefinition(
            name=name,
            intent="charge",
            request_model=ContractInput,
            payload_model=ContractPayload,
        )
        self.server = []
        for currency in currencies or (f"{name}-usd",):
            defaults: dict[str, Any] = {
                "currency": currency,
                "decimals": decimals,
                "recipient": f"{name}-merchant",
            }
            if omit is not None:
                del defaults[omit]
            self.server.append(
                ServerMethod(
                    method=self.definition,
                    broadcast=self._verify,
                    defaults=defaults,
                    can_offer=can_offer,
                )
            )
        self.client = ClientMethod(method=self.definition, create_credential=self._credential)

    async def _verify(self, context: VerifyContext) -> Receipt:
        token = cast(ContractPayload, context.credential.payload).token
        if token in REJECTIONS:
            raise REJECTIONS[token]
        self.settled.append(token)
        return Receipt.success(f"ref-{token}", method=context.credential.challenge.method)

    async def _credential(self, params: CredentialParams) -> str:
        credential = Credential(challenge=params.challenge.to_echo(), payload={"token": self.token})
        return credential.to_authorization()


def make_server(*methods: ContractMethod, **options: Any) -> Mpp:
    configured: Any = (
        methods[0].server[0]
        if len(methods) == 1 and len(methods[0].server) == 1
        else [m.server for m in methods]
    )
    return Mpp(methods=configured, realm=REALM, secret_key=SECRET, **options)


def record(target: Any) -> list[tuple[str, dict[str, Any]]]:
    """Record every event a server or client emits, in order."""
    events: list[tuple[str, dict[str, Any]]] = []
    target.on("*", lambda event: events.append((str(event.name), dict(event.payload))))
    return events


def paid_endpoint(decorate: Callable[..., Any]) -> Any:
    @decorate
    async def endpoint(request: Any, credential: Credential, receipt: Receipt) -> Any:
        payload = credential.payload
        token = payload.get("token") if isinstance(payload, dict) else payload.token
        return JSONResponse(
            {"payer": token, "reference": receipt.reference},
            headers={"Payment-Receipt": receipt.to_payment_receipt()},
        )

    return endpoint


def app(routes: Mapping[str, ComposedHandler], methods: list[str] | None = None) -> Starlette:
    return Starlette(
        routes=[
            Route(path, paid_endpoint(pay(handler)), methods=methods or ["GET", "POST"])
            for path, handler in routes.items()
        ]
    )


def http(application: Starlette) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application), base_url="http://testserver"
    )


def paying(
    application: Starlette, *methods: ContractMethod, **options: Any
) -> tuple[httpx.AsyncClient, PaymentTransport]:
    transport = PaymentTransport(
        methods=[m.client for m in methods],
        inner=httpx.ASGITransport(app=application),
        **options,
        allowed_origins=ANY_ORIGIN,
    )
    return httpx.AsyncClient(transport=transport, base_url="http://testserver"), transport


def offers(response: Any) -> list[Challenge]:
    headers = (
        response.challenge.headers if isinstance(response, PaymentRequired) else response.headers
    )
    return [
        Challenge.from_www_authenticate(value) for value in headers.get_list("www-authenticate")
    ]


def authorization(challenge: Challenge, token: str = "ok") -> dict[str, str]:
    credential = Credential(challenge=challenge.to_echo(), payload={"token": token})
    return {"Authorization": credential.to_authorization()}


def engine_request(headers: dict[str, str] | None = None) -> Request:
    return Request("GET", URL, headers=headers)


async def issue(handler: ComposedHandler) -> Challenge:
    [issued] = offers(await handler(engine_request()))
    return issued


def failures(events: list[tuple[str, dict[str, Any]]]) -> list[Exception]:
    return [payload["error"] for name, payload in events if name == "payment.failed"]


class TestRoundTrip:
    async def test_client_pays_and_both_sides_emit_events_in_order(self) -> None:
        method = ContractMethod()
        server = make_server(method)
        server_events = record(server)
        client, transport = paying(app({"/paid": server.charge(amount="1.25")}), ContractMethod())
        client_events = record(transport)

        async with client:
            response = await client.get("/paid")

        assert response.status_code == 200
        assert response.json() == {"payer": "ok", "reference": "ref-ok"}
        receipt = Receipt.from_payment_receipt(response.headers["payment-receipt"])
        assert (receipt.status, receipt.reference, receipt.method) == (
            "success",
            "ref-ok",
            "contract",
        )
        assert method.settled == ["ok"]

        assert [name for name, _ in server_events] == ["challenge.created", "payment.success"]
        assert [name for name, _ in client_events] == [
            "challenge.received",
            "credential.created",
            "payment.response",
        ]
        for name, payload in server_events:
            assert payload.keys() == SERVER_EVENT_KEYS[name], name
        for name, payload in client_events:
            assert payload.keys() == CLIENT_EVENT_KEYS[name], name

        created, success = (payload for _, payload in server_events)
        assert created["method"] == success["method"] == "contract"
        assert created["intent"] == success["intent"] == "charge"
        assert created["request"]["amount"] == "125"
        # The success event carries the challenge the client paid.
        assert success["challenge"].id == created["challenge"].id
        assert success["receipt"].reference == "ref-ok"
        assert client_events[2][1]["response"].status_code == 200

    async def test_unpaid_response_shape(self) -> None:
        server = make_server(ContractMethod())
        async with http(app({"/paid": server.charge(amount="1", description="One item")})) as c:
            response = await c.get("/paid")

        assert response.status_code == 402
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["content-type"].startswith("application/problem+json")
        [challenge] = offers(response)
        assert challenge.realm == REALM
        assert (challenge.method, challenge.intent) == ("contract", "charge")
        assert challenge.description == "One item"
        assert challenge.expires is not None
        assert challenge.request["amount"] == "100"
        assert challenge.request["currency"] == "contract-usd"
        assert challenge.request["recipient"] == "contract-merchant"
        problem = response.json()
        assert problem["type"] == f"{PROBLEMS}/payment-required"
        assert problem["status"] == 402
        assert problem["challengeId"] == challenge.id

    async def test_each_unpaid_request_gets_a_distinct_challenge(self) -> None:
        server = make_server(ContractMethod())
        async with http(app({"/paid": server.charge(amount="1")})) as c:
            first, second = offers(await c.get("/paid")), offers(await c.get("/paid"))
        assert first[0].id != second[0].id
        assert first[0].request == second[0].request


class TestChallengeBinding:
    """A credential pays only for the route, path, query, method and body it was issued for."""

    @pytest.mark.parametrize(
        ("verb", "url"),
        [
            ("GET", "/items/1?page=2"),
            ("GET", "/items/2?page=1"),
            ("GET", "/other/1?page=1"),
            ("POST", "/items/1?page=1"),
        ],
        ids=["query", "path", "route", "method"],
    )
    async def test_credential_is_bound_to_its_request(self, verb: str, url: str) -> None:
        method = ContractMethod()
        server = make_server(method)
        events = record(server)
        handler = server.charge(amount="1")
        application = app({"/items/{id}": handler, "/other/{id}": handler})
        async with http(application) as c:
            [issued] = offers(await c.get("/items/1?page=1"))
            assert issued.request["_mppx_scope"] == {
                "http_method": "GET",
                "query": "page=1",
                "resource": "/items/1",
                "route": "/items/{id}",
            }
            refused = await c.request(verb, url, headers=authorization(issued))
            assert refused.status_code == 402
            assert offers(refused)[0].id != issued.id
            assert method.settled == []
            [error] = failures(events)
            assert isinstance(error, InvalidChallengeError)

            accepted = await c.get("/items/1?page=1", headers=authorization(issued))
            assert accepted.status_code == 200
        assert method.settled == ["ok"]

    async def test_async_body_callback_binds_the_body_digest(self) -> None:
        method = ContractMethod()
        server = make_server(method)

        async def body(request: Request) -> bytes:
            return request.body or b""

        async with http(app({"/paid": server.charge(amount="1", body=body)})) as c:
            [issued] = offers(await c.post("/paid", content=b'{"q": 1}'))
            assert issued.digest is not None and issued.digest.startswith("sha-256=")
            tampered = await c.post("/paid", content=b'{"q": 2}', headers=authorization(issued))
            assert tampered.status_code == 402
            assert method.settled == []
            paid = await c.post("/paid", content=b'{"q": 1}', headers=authorization(issued))
            assert paid.status_code == 200
        assert method.settled == ["ok"]

    async def test_body_bound_route_refuses_credential_without_digest(self) -> None:
        method = ContractMethod()
        server = make_server(method)
        events = record(server)
        issued = await issue(server.charge(amount="1"))
        assert issued.digest is None

        result = await server.charge(amount="1", body=b"{}")(engine_request(authorization(issued)))
        [retry] = offers(result)
        assert retry.digest is not None
        [error] = failures(events)
        assert isinstance(error, InvalidChallengeError)
        assert "missing body digest" in str(error)
        assert method.settled == []

    async def test_amount_is_bound(self) -> None:
        method = ContractMethod()
        server = make_server(method)
        cheap = await issue(server.charge(amount="0.01"))
        result = await server.charge(amount="1")(engine_request(authorization(cheap)))
        [retry] = offers(result)
        assert retry.request["amount"] == "100"
        assert method.settled == []

    async def test_credential_from_another_server_secret_is_refused(self) -> None:
        method = ContractMethod()
        server = make_server(method)
        events = record(server)
        other = Mpp(methods=ContractMethod().server[0], realm=REALM, secret_key="other-secret")
        foreign = await issue(other.charge(amount="1"))
        result = await server.charge(amount="1")(engine_request(authorization(foreign)))
        assert offers(result)
        assert isinstance(failures(events)[0], InvalidChallengeError)
        assert method.settled == []


class TestDigestRouteOption:
    def _route(self) -> tuple[ContractMethod, Starlette]:
        method = ContractMethod()
        server = make_server(method)
        return method, app({"/upload": server.charge(amount="1", digest=True)})

    async def test_a_challenge_binds_the_request_body(self) -> None:
        _, application = self._route()
        async with http(application) as c:
            [issued] = offers(await c.post("/upload", content=b"hello"))
            [bodiless] = offers(await c.get("/upload"))
        expected = base64.b64encode(hashlib.sha256(b"hello").digest()).decode()
        assert issued.digest == f"sha-256=:{expected}:"
        assert bodiless.digest is None

    async def test_a_credential_pays_only_with_the_body_it_binds(self) -> None:
        method, application = self._route()
        async with http(application) as c:
            [issued] = offers(await c.post("/upload", content=b"hello"))
            tampered = await c.post("/upload", content=b"tampered", headers=authorization(issued))
            paid = await c.post("/upload", content=b"hello", headers=authorization(issued))
        assert tampered.status_code == 402
        assert paid.status_code == 200
        assert len(method.settled) == 1

    async def test_a_route_without_digest_checks_a_digest_against_the_request_body(self) -> None:
        # Like mppx: a route that binds no body takes a credential whose digest matches the
        # request's own body, and refuses one whose digest doesn't.
        method = ContractMethod()
        server = make_server(method)
        # One server issues from the route with digest=True, then serves it without.
        async with http(app({"/upload": server.charge(amount="1", digest=True)})) as c:
            [issued] = offers(await c.post("/upload", content=b"hello"))
        route = server.charge(amount="1")
        url = "http://testserver/upload"

        def post(body: bytes) -> Request:
            return Request("POST", url, headers=authorization(issued), body=body, route="/upload")

        tampered = await route(post(b"tampered"))
        assert isinstance(tampered, PaymentRequired)
        paid = await route(post(b"hello"))
        assert not isinstance(paid, PaymentRequired)
        assert len(method.settled) == 1

    async def test_validate_credential_checks_a_digest_against_the_http_request(self) -> None:
        method = ContractMethod()
        server = make_server(method)
        application = app({"/upload": server.charge(amount="1", digest=True)})
        async with http(application) as c:
            [issued] = offers(await c.post("/upload", content=b"hello"))
        header = authorization(issued)["Authorization"]
        url = "http://testserver/upload"
        hello = Request("POST", url, body=b"hello", route="/upload")
        tampered = Request("POST", url, body=b"x", route="/upload")
        # The digest matches, so validation gets past it to the method, which can't validate.
        with pytest.raises(VerificationFailedError, match="non-mutating"):
            await server.validate_credential(header, request={"amount": "1"}, http_request=hello)
        with pytest.raises(InvalidChallengeError, match="does not match the challenge digest"):
            await server.validate_credential(header, request={"amount": "1"}, http_request=tampered)
        with pytest.raises(InvalidChallengeError, match="request body was not provided"):
            await server.validate_credential(header, request={"amount": "1"})
        # Without a route context, the digest still binds the request's own body, and the
        # error tells a caller whose route binds another value to pass body=.
        with pytest.raises(InvalidChallengeError, match="digest; pass body= when the route binds"):
            await server.validate_credential(header, http_request=tampered)

    async def test_a_composed_body_bound_offer_outranks_an_unbound_one(self) -> None:
        method = ContractMethod()
        server = make_server(method)
        [plain] = method.server
        handler = server.compose((plain, {"amount": "1", "digest": True}), (plain, {"amount": "1"}))
        async with http(app({"/upload": handler})) as c:
            [bound, _unbound] = offers(await c.post("/upload", content=b"hello"))
            assert bound.digest is not None
            paid = await c.post("/upload", content=b"hello", headers=authorization(bound))
        assert paid.status_code == 200
        assert len(method.settled) == 1

    async def test_offer_selection_hashes_the_body_once_and_never_for_a_forged_echo(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import importlib
        import types

        from mpp import _body_digest  # pyright: ignore[reportPrivateUsage]

        compose = importlib.import_module("mpp.server.compose")

        scans: list[object] = []

        def verify(digest: str, body: Any) -> bool:
            scans.append(body)
            return _body_digest.verify(digest, body)

        counting = types.SimpleNamespace(**vars(_body_digest))
        counting.verify = verify
        monkeypatch.setattr(compose, "_body_digest", counting)
        method = ContractMethod()
        server = make_server(method)
        [plain] = method.server
        # The bound offer makes the route read the body for the unbound ones too.
        handler = server.compose(
            (plain, {"amount": "2", "digest": True}),
            *[(plain, {"amount": "1", "description": str(i)}) for i in range(4)],
        )
        digest = _body_digest.compute(b"hello")
        async with http(app({"/upload": handler})) as c:
            [bound, first, *_] = offers(await c.post("/upload", content=b"hello"))
            assert first.digest is None
            forged = replace(first, id="forged", digest=digest)
            rejected = await c.post("/upload", content=b"hello", headers=authorization(forged))
            assert rejected.status_code == 402
            assert scans == []
            paid = await c.post("/upload", content=b"hello", headers=authorization(bound))
        assert paid.status_code == 200
        assert len(scans) == 1

    async def test_the_unpadded_and_colonless_forms_also_verify(self) -> None:
        from mpp import _body_digest  # pyright: ignore[reportPrivateUsage]

        encoded = base64.b64encode(hashlib.sha256(b"hello").digest()).decode()
        for form in (
            f"sha-256={encoded}",
            f"sha-256=:{encoded}:",
            f"sha-256=:{encoded.rstrip('=')}:",
        ):
            assert _body_digest.verify(form, b"hello")
        assert not _body_digest.verify(f"sha-256=:{encoded}:", b"tampered")

    def test_a_method_that_takes_digest_input_keeps_it(self) -> None:
        from mpp.server.mpp import _digest_option  # pyright: ignore[reportPrivateUsage]

        [plain] = ContractMethod().server
        takes_digest = replace(plain, defaults={**(plain.defaults or {}), "digest": True})
        assert _digest_option({"digest": False}, [takes_digest]) == {"digest": False}
        assert "body" not in _digest_option({"digest": True}, [takes_digest])
        assert _digest_option({"digest": False}, [plain]) == {}
        assert callable(_digest_option({"digest": True}, [plain])["body"])

    async def test_a_method_whose_request_model_declares_digest_keeps_it(self) -> None:
        class DigestInput(BaseModel):
            amount: str
            digest: bool

        [plain] = ContractMethod().server
        declared = replace(
            plain, defaults=None, method=replace(plain.method, request_model=DigestInput)
        )
        server = make_server(ContractMethod())
        from mpp.server.mpp import HandlerFactory

        for digest in (False, True):
            handler = HandlerFactory(server, [declared])(amount="1", digest=digest)
            async with http(app({"/upload": handler})) as c:
                [issued] = offers(await c.post("/upload", content=b"hello"))
            assert issued.digest is None
            assert issued.request["digest"] is digest

    async def test_a_dropped_method_that_takes_digest_input_keeps_body_binding(self) -> None:
        from mpp.server.mpp import HandlerFactory

        method = ContractMethod()
        server = make_server(method)
        [plain] = method.server
        takes_digest = replace(
            plain, defaults={**(plain.defaults or {}), "amount": "2", "digest": True}
        )
        handler = HandlerFactory(server, [plain, takes_digest])(amount="1", digest=True)
        async with http(app({"/upload": handler})) as c:
            [issued] = offers(await c.post("/upload", content=b"hello"))
        expected = base64.b64encode(hashlib.sha256(b"hello").digest()).decode()
        assert issued.digest == f"sha-256=:{expected}:"

    async def test_an_output_only_digest_alias_keeps_body_binding(self) -> None:
        from pydantic import Field

        from mpp.server.mpp import HandlerFactory

        class TaggedInput(BaseModel):
            model_config = ConfigDict(extra="ignore")
            amount: str
            body_tag: str = Field("fixed", alias="digest", validation_alias="bodyTag")

        [plain] = ContractMethod().server
        tagged = replace(plain, method=replace(plain.method, request_model=TaggedInput))
        handler = HandlerFactory(make_server(ContractMethod()), [tagged])(amount="1", digest=True)
        async with http(app({"/upload": handler})) as c:
            [issued] = offers(await c.post("/upload", content=b"hello"))
        expected = base64.b64encode(hashlib.sha256(b"hello").digest()).decode()
        assert issued.digest == f"sha-256=:{expected}:"

    async def test_a_nested_digest_alias_path_keeps_body_binding(self) -> None:
        from pydantic import AliasPath, Field

        from mpp.server.mpp import HandlerFactory

        class NestedInput(BaseModel):
            model_config = ConfigDict(extra="ignore")
            amount: str
            body_tag: str = Field("fixed", validation_alias=AliasPath("digest", "tag"))

        [plain] = ContractMethod().server
        nested = replace(plain, method=replace(plain.method, request_model=NestedInput))
        handler = HandlerFactory(make_server(ContractMethod()), [nested])(amount="1", digest=True)
        async with http(app({"/upload": handler})) as c:
            [issued] = offers(await c.post("/upload", content=b"hello"))
        expected = base64.b64encode(hashlib.sha256(b"hello").digest()).decode()
        assert issued.digest == f"sha-256=:{expected}:"

    async def test_a_disabled_digest_alias_keeps_body_binding(self) -> None:
        from pydantic import Field

        from mpp.server.mpp import HandlerFactory

        class NameOnlyInput(BaseModel):
            model_config = ConfigDict(
                extra="ignore", validate_by_alias=False, validate_by_name=True
            )
            amount: str
            body_tag: str = Field("fixed", validation_alias="digest")

        [plain] = ContractMethod().server
        name_only = replace(plain, method=replace(plain.method, request_model=NameOnlyInput))
        handler = HandlerFactory(make_server(ContractMethod()), [name_only])(
            amount="1", digest=True
        )
        async with http(app({"/upload": handler})) as c:
            [issued] = offers(await c.post("/upload", content=b"hello"))
        expected = base64.b64encode(hashlib.sha256(b"hello").digest()).decode()
        assert issued.digest == f"sha-256=:{expected}:"

    async def test_a_field_named_digest_without_name_validation_keeps_body_binding(
        self,
    ) -> None:
        from pydantic import Field

        from mpp.server.mpp import HandlerFactory

        class AliasOnlyInput(BaseModel):
            model_config = ConfigDict(extra="ignore", populate_by_name=True, validate_by_name=False)
            amount: str
            digest: str = Field("fixed", validation_alias="bodyTag")

        [plain] = ContractMethod().server
        alias_only = replace(plain, method=replace(plain.method, request_model=AliasOnlyInput))
        handler = HandlerFactory(make_server(ContractMethod()), [alias_only])(
            amount="1", digest=True
        )
        async with http(app({"/upload": handler})) as c:
            [issued] = offers(await c.post("/upload", content=b"hello"))
        expected = base64.b64encode(hashlib.sha256(b"hello").digest()).decode()
        assert issued.digest == f"sha-256=:{expected}:"

    async def test_pay_raises_when_a_bound_body_cannot_be_read(self) -> None:
        from starlette.requests import ClientDisconnect
        from starlette.requests import Request as StarletteRequest

        server = make_server(ContractMethod())

        @pay(server.charge(amount="1", digest=True))
        async def endpoint(request: Any) -> dict[str, str]:
            return {"data": "paid"}

        async def receive() -> dict[str, Any]:
            return {"type": "http.disconnect"}

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/upload",
            "headers": [(b"host", b"contract.example.com")],
            "query_string": b"",
            "scheme": "https",
            "server": ("contract.example.com", 443),
        }
        with pytest.raises(ClientDisconnect):
            await endpoint(StarletteRequest(scope, receive))

    async def test_pay_reads_an_unreadable_body_as_none_when_no_offer_binds_it(self) -> None:
        from starlette.requests import Request as StarletteRequest

        from mpp.server.mpp import HandlerFactory

        [plain] = ContractMethod().server
        reads_body = replace(plain, needs_request_body=True)

        @pay(HandlerFactory(make_server(ContractMethod()), [reads_body])(amount="1"))
        async def endpoint(request: Any) -> dict[str, str]:
            return {"data": "paid"}

        async def receive() -> dict[str, Any]:
            return {"type": "http.disconnect"}

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/upload",
            "headers": [(b"host", b"contract.example.com")],
            "query_string": b"",
            "scheme": "https",
            "server": ("contract.example.com", 443),
        }
        response = await endpoint(StarletteRequest(scope, receive))
        assert getattr(response, "status_code", None) == 402

    def test_digest_and_body_cannot_both_be_set(self) -> None:
        server = make_server(ContractMethod())
        with pytest.raises(ValueError, match="digest"):
            server.charge(amount="1", digest=True, body=b"x")


class TestHttpsOnly:
    @pytest.mark.parametrize(
        ("url", "headers", "allowed"),
        [
            ("http://api.example.com/paid", {}, False),
            ("https://api.example.com/paid", {}, True),
            ("http://127.0.0.1:8000/paid", {}, True),
            ("http://localhost/paid", {}, True),
            ("http://api.example.com/paid", {"X-Forwarded-Proto": "https"}, True),
            ("https://api.example.com/paid", {"X-Forwarded-Proto": "http"}, False),
        ],
    )
    async def test_server_refuses_plain_http(
        self, url: str, headers: dict[str, str], allowed: bool
    ) -> None:
        method = ContractMethod()
        server = make_server(method, require_https=True)
        result = await server.charge(amount="1")(Request("GET", url, headers=headers))
        assert isinstance(result, PaymentRequired)
        response = result.challenge
        if allowed:
            assert response.status == 402
            return
        assert response.status == 400
        assert response.headers.get("www-authenticate") is None
        assert json.loads(response.body or b"")["type"] == f"{PROBLEMS}/bad-request"

    async def test_server_mode_follows_the_environment(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("MPP_REQUIRE_HTTPS", "1")
        assert make_server(ContractMethod()).require_https is True
        monkeypatch.setenv("MPP_REQUIRE_HTTPS", "0")
        assert make_server(ContractMethod()).require_https is False
        assert make_server(ContractMethod(), require_https=True).require_https is True

    @pytest.mark.parametrize("strict_first", [True, False])
    async def test_composed_route_honors_any_server_requiring_https(
        self, strict_first: bool
    ) -> None:
        first, second = ContractMethod("first"), ContractMethod("second")
        lax = Mpp(methods=first.server[0], realm="one.example.com", secret_key="one")
        strict = Mpp(
            methods=second.server[0],
            realm="two.example.com",
            secret_key="two",
            require_https=True,
        )
        handlers = [
            lax.compose((first.server[0], {"amount": "1"})),
            strict.compose((second.server[0], {"amount": "2"})),
        ]
        if strict_first:
            handlers.reverse()
        result = await compose(*handlers)(Request("GET", "http://api.example.com/paid"))
        assert isinstance(result, PaymentRequired)
        assert result.challenge.status == 400
        assert result.challenge.headers.get("www-authenticate") is None

    async def test_client_refuses_to_pay_over_plain_http(self) -> None:
        method = ContractMethod()
        server = make_server(method)
        transport = PaymentTransport(
            methods=[method.client],
            inner=httpx.ASGITransport(app=app({"/paid": server.charge(amount="1")})),
            require_https=True,
            allowed_origins=ANY_ORIGIN,
        )
        async with httpx.AsyncClient(transport=transport) as client:
            with pytest.raises(PaymentError, match="HTTPS is required"):
                await client.get("http://api.example.com/paid")
            loopback = await client.get("http://127.0.0.1/paid")
        assert loopback.status_code == 200
        assert len(method.settled) == 1


class TestClientSpendingOptions:
    @pytest.mark.parametrize("headroom", [0, -1])
    async def test_max_payment_bounds_any_method(self, headroom: int) -> None:
        from mpp.client.spend import AssetLimit
        from mpp.errors import PaymentLimitExceededError

        method = ContractMethod()
        server = make_server(method)
        application = app({"/paid": server.charge(amount="1")})
        async with http(application) as c:
            [issued] = offers(await c.get("/paid"))
        limit = AssetLimit(
            network="contract",
            asset=issued.request["currency"],
            amount=int(issued.request["amount"]) + headroom,
        )
        client, _ = paying(application, ContractMethod(), max_payment=[limit])
        async with client:
            if headroom == 0:
                assert (await client.get("/paid")).status_code == 200
            else:
                with pytest.raises(PaymentLimitExceededError):
                    await client.get("/paid")
        assert len(method.settled) == (1 if headroom == 0 else 0)


class TestSecretRotation:
    async def test_a_rotated_server_accepts_challenges_issued_under_the_previous_secret(
        self,
    ) -> None:
        method = ContractMethod()
        before = Mpp(methods=method.server[0], realm=REALM, secret_key="old-secret")
        issued = await issue(before.charge(amount="1"))
        after = Mpp(methods=method.server[0], realm=REALM, secret_key=["new-secret", "old-secret"])
        assert after.secret_key == "new-secret"
        assert after.secret_keys == ("new-secret", "old-secret")
        result = await after.charge(amount="1")(engine_request(authorization(issued)))
        assert isinstance(result, PaymentVerified)
        fresh = await issue(after.charge(amount="1"))
        assert fresh.verify("new-secret", REALM)
        assert not fresh.verify("old-secret", REALM)

    async def test_a_secret_dropped_from_the_rotation_no_longer_verifies(self) -> None:
        method = ContractMethod()
        before = Mpp(methods=method.server[0], realm=REALM, secret_key="old-secret")
        issued = await issue(before.charge(amount="1"))
        after = Mpp(methods=method.server[0], realm=REALM, secret_key=["new-secret"])
        result = await after.charge(amount="1")(engine_request(authorization(issued)))
        assert not isinstance(result, PaymentVerified)
        assert method.settled == []

    @pytest.mark.parametrize(
        "secret_key",
        [
            [],
            ["new-secret", ""],
            ["new-secret", "  "],
            ["new-secret", "\ud800"],
            {"current": "new-secret", "previous": "old-secret"},
        ],
        ids=["empty", "empty-key", "blank-key", "non-utf8-key", "mapping"],
    )
    def test_an_unusable_rotation_is_refused(self, secret_key: Any) -> None:
        with pytest.raises(ValueError, match="secret_key"):
            Mpp(methods=ContractMethod().server[0], realm=REALM, secret_key=secret_key)

    async def test_assigning_the_secret_key_replaces_the_rotation(self) -> None:
        method = ContractMethod()
        server = Mpp(methods=method.server[0], realm=REALM, secret_key=["new-secret", "old"])
        issued = await issue(
            Mpp(methods=method.server[0], realm=REALM, secret_key="old").charge(amount="1")
        )
        server.secret_key = "newest-secret"
        assert server.secret_keys == ("newest-secret",)
        result = await server.charge(amount="1")(engine_request(authorization(issued)))
        assert not isinstance(result, PaymentVerified)
        fresh = await issue(server.charge(amount="1"))
        assert fresh.verify("newest-secret", REALM)


class TestFailureResponses:
    """Status codes, problem types and challenges for rejected credentials over HTTP."""

    async def _paid_route(self) -> tuple[Mpp, ContractMethod, list[Any], Starlette]:
        method = ContractMethod()
        server = make_server(method)
        return server, method, record(server), app({"/paid": server.charge(amount="1")})

    @pytest.mark.parametrize(
        "header",
        ["Payment !!!not-base64!!!", "Payment " + "A" * 20_000],
        ids=["unparseable", "oversized"],
    )
    async def test_malformed_credential_gets_a_fresh_challenge(self, header: str) -> None:
        server, method, events, application = await self._paid_route()
        async with http(application) as c:
            response = await c.get("/paid", headers={"Authorization": header})
        assert response.status_code == 402
        assert response.json()["type"] == f"{PROBLEMS}/malformed-credential"
        assert len(offers(response)) == 1
        [error] = failures(events)
        assert isinstance(error, MalformedCredentialError)
        assert method.settled == []

    @pytest.mark.parametrize("fields", ["both_fields", "comma_joined"])
    async def test_more_than_one_payment_credential_is_a_bad_request(self, fields: str) -> None:
        server, method, events, application = await self._paid_route()
        async with http(application) as c:
            [issued] = offers(await c.get("/paid"))
            credential = authorization(issued)["Authorization"]
            if fields == "both_fields":
                headers = {"Authorization": credential, "Payment-Authorization": credential}
            else:
                headers = {"Authorization": f"{credential}, {credential}"}
            response = await c.get("/paid", headers=headers)
        assert response.status_code == 400
        assert response.headers["cache-control"] == "no-store"
        assert response.json()["type"] == f"{PROBLEMS}/bad-request"
        assert "www-authenticate" not in response.headers
        assert method.settled == []

    @pytest.mark.parametrize(
        ("headers", "count"),
        [
            ({}, 0),
            ({"Authorization": "Bearer token"}, 0),
            ({"Authorization": "Payment abc"}, 1),
            ({"Authorization": 'Digest realm="a, Payment x", Payment abc'}, 1),
            ({"Authorization": "payment abc, Payment def"}, 2),
            ({"Authorization": "Payment abc", "Payment-Authorization": "Payment def"}, 2),
            ({"Authorization": "Payment " + "A" * 70_000}, 0),
            ({"Authorization": "Bearer x, Payment abc"}, 1),
            ({"Authorization": 'Example realm="app", Payment = "extension"'}, 0),
            ({"Authorization": "Example realm=app, Payment=extension"}, 0),
            ({"Authorization": 'Payment abc, Payment def"'}, 2),
            ({"Authorization": 'Payment abc, x="\\'}, 1),
            ({"Authorization": 'x="a\\", Payment b", Payment c'}, 1),
            ({"Authorization": 'x="a\\\\", Payment b, Payment c'}, 2),
            ({"Authorization": 'x="a" Payment b, Payment c'}, 1),
            ({"Authorization": 'x="a",Payment b, Payment c'}, 2),
            ({"Authorization": 'Payment "a", ' + '""' * 1_000 + ", Payment b"}, 2),
        ],
    )
    def test_payment_credential_count(self, headers: dict[str, str], count: int) -> None:
        from mpp.server.verify import (
            _payment_credential_count,  # pyright: ignore[reportPrivateUsage]
        )

        assert _payment_credential_count(engine_request(headers).headers) == count

    @pytest.mark.parametrize(
        "value",
        [
            'x="' + '\\"' * 30_000 + '", Payment a',
            'Basic a="' + ", payment x" * 6_000 + '"',
            ", payment" * 7_000,
            "Payment a, " + '""' * 32_000,
            "Payment a, " + '""' * 32_000 + ", Payment b",
        ],
    )
    def test_payment_credential_count_stays_small_on_a_large_field(self, value: str) -> None:
        import tracemalloc

        from mpp.server.verify import (
            _payment_credential_count,  # pyright: ignore[reportPrivateUsage]
        )

        headers = engine_request({"Authorization": value}).headers
        tracemalloc.start()
        try:
            _payment_credential_count(headers)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < 1_000_000

    async def test_non_payment_authorization_is_a_silent_challenge(self) -> None:
        server, _, events, application = await self._paid_route()
        async with http(application) as c:
            response = await c.get("/paid", headers={"Authorization": "Bearer app-token"})
        assert response.status_code == 402
        assert [name for name, _ in events] == ["challenge.created"]

    async def test_credential_for_an_unknown_method_gets_a_fresh_challenge(self) -> None:
        server, method, events, application = await self._paid_route()
        other = Mpp(methods=ContractMethod("other").server[0], realm=REALM, secret_key=SECRET)
        foreign = await issue(other.charge(amount="1"))
        async with http(application) as c:
            response = await c.get("/paid", headers=authorization(foreign))
        assert response.status_code == 402
        assert response.json()["type"] == f"{PROBLEMS}/invalid-challenge"
        assert offers(response)[0].method == "contract"
        [error] = failures(events)
        assert isinstance(error, InvalidChallengeError)
        assert method.settled == []

    async def test_credential_from_another_secret_gets_invalid_challenge(self) -> None:
        server, method, _, application = await self._paid_route()
        other = Mpp(methods=ContractMethod().server[0], realm=REALM, secret_key="other-secret")
        foreign = await issue(other.charge(amount="1"))
        async with http(application) as c:
            response = await c.get("/paid", headers=authorization(foreign))
        assert response.status_code == 402
        assert response.json()["type"] == f"{PROBLEMS}/invalid-challenge"
        [retry] = offers(response)
        assert response.json()["challengeId"] == retry.id
        assert method.settled == []

    async def test_expired_challenge_gets_payment_expired(self) -> None:
        method = ContractMethod()
        server = make_server(method)
        application = app({"/paid": server.charge(amount="1", expires="2020-01-01T00:00:00Z")})
        async with http(application) as c:
            [issued] = offers(await c.get("/paid"))
            response = await c.get("/paid", headers=authorization(issued))
        assert response.status_code == 402
        assert response.json()["type"] == f"{PROBLEMS}/payment-expired"
        assert len(offers(response)) == 1
        assert method.settled == []

    @pytest.mark.parametrize(
        ("token", "status", "problem", "same_challenge"),
        [
            ("verification-failed", 402, "verification-failed", True),
            ("invalid-payload", 402, "invalid-payload", False),
            ("unsupported", 402, "method-unsupported", True),
            ("replayed", 402, "invalid-challenge", False),
        ],
    )
    async def test_intent_rejections(
        self, token: str, status: int, problem: str, same_challenge: bool | None
    ) -> None:
        server, _, events, application = await self._paid_route()
        async with http(application) as c:
            [issued] = offers(await c.get("/paid"))
            response = await c.get("/paid", headers=authorization(issued, token))

        assert response.status_code == status
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["content-type"].startswith("application/problem+json")
        assert response.json()["type"] == f"{PROBLEMS}/{problem}"
        assert "payment-receipt" not in response.headers
        if same_challenge is None:
            # A spent payment is final: no challenge invites the client to pay again.
            assert "www-authenticate" not in response.headers
        else:
            [retry] = offers(response)
            assert (retry.id == issued.id) is same_challenge
            assert response.json()["challengeId"] == retry.id
        [error] = failures(events)
        assert error is REJECTIONS[token]
        assert [name for name, _ in events][-1] == "payment.failed"

    async def test_rejection_is_reported_to_the_paying_client(self) -> None:
        server = make_server(ContractMethod())
        client, transport = paying(
            app({"/paid": server.charge(amount="1")}), ContractMethod(token="replayed")
        )
        client_events = record(transport)
        async with client:
            response = await client.get("/paid")
        # A replayed credential may already have paid: the client tries once and
        # returns the server's invalid-challenge 402 as final (mppx Fetch).
        assert response.status_code == 402
        assert response.json()["type"] == f"{PROBLEMS}/invalid-challenge"
        assert [name for name, _ in client_events] == [
            "challenge.received",
            "credential.created",
        ]

    async def test_responses_without_starlette(self, monkeypatch: pytest.MonkeyPatch) -> None:
        server = make_server(ContractMethod("first"), ContractMethod("second"))
        decorated = paid_endpoint(pay(server.charge(amount="1")))
        monkeypatch.setitem(sys.modules, "starlette.responses", None)

        class PlainRequest:
            method = "GET"
            path = "/paid"

            def __init__(self, headers: dict[str, str] | None = None) -> None:
                self.headers = headers or {}

        unpaid = await decorated(PlainRequest())
        assert unpaid["_mpp_challenge"] is True
        assert unpaid["status"] == 402
        assert unpaid["headers"]["Cache-Control"] == "no-store"
        values = unpaid["headers"]["WWW-Authenticate"]
        assert [Challenge.from_www_authenticate(v).method for v in values] == ["first", "second"]
        assert json.loads(unpaid["body"])["type"] == f"{PROBLEMS}/payment-required"

        issued = Challenge.from_www_authenticate(values[0])
        replay = await decorated(PlainRequest(authorization(issued, "replayed")))
        assert replay["_mpp_challenge"] is True
        assert replay["status"] == 402
        assert json.loads(replay["body"])["type"] == f"{PROBLEMS}/invalid-challenge"


class TestComposedOffers:
    @pytest.mark.parametrize(
        ("accept", "expected"),
        [
            ("first/charge;q=0.5, second/charge", ["second", "first"]),
            ("second/charge, first/charge;q=0", ["second"]),
            ("first/charge;q=0, second/charge;q=0", ["first", "second"]),
        ],
    )
    async def test_offers_follow_accept_payment(self, accept: str, expected: list[str]) -> None:
        server = make_server(ContractMethod("first"), ContractMethod("second"))
        application = app({"/paid": server.charge(amount="1")})
        async with http(application) as c:
            response = await c.get("/paid", headers={"Accept-Payment": accept})
        assert response.status_code == 402
        assert [offer.method for offer in offers(response)] == expected

    async def test_offers_follow_entry_order_and_server_preference_wins(self) -> None:
        first, second = ContractMethod("first"), ContractMethod("second")
        server = make_server(first, second)
        handler = server.compose(
            ("second/charge", {"amount": "2"}),
            (first.server[0], {"amount": "1"}),
        )
        application = app({"/paid": handler})
        async with http(application) as c:
            unpaid = await c.get("/paid")
        assert [(o.method, o.request["amount"]) for o in offers(unpaid)] == [
            ("second", "200"),
            ("first", "100"),
        ]
        assert unpaid.json()["challengeId"] == offers(unpaid)[0].id

        # The client pays the server's first offer it supports, whatever its own order.
        client, _ = paying(application, ContractMethod("first"), ContractMethod("second"))
        async with client:
            assert (await client.get("/paid")).status_code == 200
        assert (first.settled, second.settled) == ([], ["ok"])

        # A client that supports only a later offer pays that one.
        client, _ = paying(application, ContractMethod("first"))
        async with client:
            assert (await client.get("/paid")).status_code == 200
        assert (first.settled, second.settled) == (["ok"], ["ok"])

    async def test_server_with_methods_offers_every_method_in_order(self) -> None:
        server = make_server(ContractMethod("first"), ContractMethod("second"))
        async with http(app({"/paid": server.charge(amount="1")})) as c:
            unpaid = await c.get("/paid")
        assert [o.method for o in offers(unpaid)] == ["first", "second"]

        charged = await server.charge(amount="1")(engine_request())
        assert [c.method for c in offers(charged)] == ["first", "second"]

    async def test_multi_currency_method_offers_each_currency_in_order(self) -> None:
        method = ContractMethod(currencies=("usd-a", "usd-b"))
        server = make_server(method)
        async with http(app({"/paid": server.charge(amount="1")})) as c:
            unpaid = await c.get("/paid")
            assert [o.request["currency"] for o in offers(unpaid)] == ["usd-a", "usd-b"]
            # A per-route currency yields a single offer.
            single = make_server(method).charge(amount="1", currency="usd-b")
        async with http(app({"/paid": single})) as c:
            assert [o.request["currency"] for o in offers(await c.get("/paid"))] == ["usd-b"]

    async def test_static_compose_keeps_each_server(self) -> None:
        first, second = ContractMethod("first"), ContractMethod("second")
        one = Mpp(methods=first.server[0], realm="one.example.com", secret_key="one")
        two = Mpp(methods=second.server[0], realm="two.example.com", secret_key="two")
        handler = compose(
            one.compose((first.server[0], {"amount": "1"})),
            two.compose((second.server[0], {"amount": "2"})),
        )
        application = app({"/paid": handler})
        async with http(application) as c:
            unpaid = await c.get("/paid")
        assert [o.realm for o in offers(unpaid)] == ["one.example.com", "two.example.com"]
        client, _ = paying(application, ContractMethod("second"))
        async with client:
            assert (await client.get("/paid")).status_code == 200
        assert second.settled == ["ok"]

    async def test_no_available_offer_is_a_configuration_error(self) -> None:
        method = ContractMethod(can_offer=lambda request: False)
        handler = make_server(method).compose((method.server[0], {"amount": "1"}))
        with pytest.raises(ValueError, match="No payment offers are available"):
            await handler(engine_request())

    def test_compose_rejects_invalid_handlers(self) -> None:
        with pytest.raises(ValueError, match="at least one configured handler"):
            compose()
        with pytest.raises(TypeError, match="only configured handlers"):
            ComposedHandler(cast(Any, object()))

    @pytest.mark.parametrize(
        ("entry", "message"),
        [
            (("contract/charge/extra", {"amount": "1"}), "not registered"),
            (("/charge", {"amount": "1"}), "not registered"),
            (("contract",), "tuples"),
            ((ContractMethod().server[0], {"amount": "1"}), "not registered"),
            (("contract", [("amount", "1")]), "mapping"),
            (("contract", {"amount": "  "}), "amount is required"),
            (
                ("contract", {"amount": "1", "expires": "x", "expires_in": timedelta(1)}),
                "cannot both be set",
            ),
            (
                ("contract", {"amount": "1", "expires": "2026-01-01T00:00:00"}),
                "Invalid expires format",
            ),
            (
                ("contract", {"amount": "1", "splits": [{}], "fee_payer": True}),
                "splits and fee_payer",
            ),
        ],
    )
    def test_compose_rejects_invalid_entries(self, entry: Any, message: str) -> None:
        with pytest.raises(ValueError, match=message):
            make_server(ContractMethod()).compose(entry)

    @pytest.mark.parametrize("missing", ["currency", "recipient"])
    def test_compose_requires_currency_and_recipient(self, missing: str) -> None:
        method = ContractMethod(omit=missing)
        with pytest.raises(ValueError, match=missing):
            make_server(method).compose((method.server[0], {"amount": "1"}))


class TestRouteConfiguration:
    @pytest.mark.parametrize(
        ("options", "message"),
        [
            ({"splits": [{"amount": "1", "recipient": "x"}], "fee_payer": True}, "splits"),
            ({"expires": "2030-01-01T00:00:00Z", "expires_in": timedelta(minutes=1)}, "both"),
            ({"meta": {"_mpp_nonce": "x"}}, "reserved"),
            ({"unknown_option": True}, "unknown_option"),
        ],
    )
    async def test_charge_rejects_invalid_options(
        self, options: dict[str, Any], message: str
    ) -> None:
        # Rejected when the route is configured, or at the latest when it issues a challenge.
        with pytest.raises((ValueError, TypeError), match=message):
            await make_server(ContractMethod()).charge(amount="1", **options)(engine_request())

    async def test_meta_is_bound_into_opaque(self) -> None:
        method = ContractMethod()
        server = make_server(method)
        issued = await issue(server.charge(amount="1", meta={"account": "acct_1"}))
        assert issued.opaque is not None and issued.opaque["account"] == "acct_1"
        header = authorization(issued)
        other = await server.charge(amount="1", meta={"account": "acct_2"})(engine_request(header))
        assert isinstance(other, PaymentRequired)
        paid = await server.charge(amount="1", meta={"account": "acct_1"})(engine_request(header))
        assert isinstance(paid, PaymentVerified)
        assert method.settled == ["ok"]

    async def test_requires_auth_reads_only_payment_authorization(self) -> None:
        method = ContractMethod()
        server = make_server(method, requires_auth=True)
        application = app({"/paid": server.charge(amount="1")})
        async with http(application) as c:
            [issued] = offers(await c.get("/paid"))
            assert issued.credential_header == "Payment-Authorization"
            wrong_header = await c.get("/paid", headers=authorization(issued))
            assert wrong_header.status_code == 402
        assert method.settled == []

        client, _ = paying(application, ContractMethod())
        async with client:
            response = await client.get("/paid", headers={"Authorization": "Bearer app"})
        assert response.status_code == 200
        assert method.settled == ["ok"]


class TestFrameworkScope:
    """Route scope bound into challenges for non-Starlette request objects."""

    @staticmethod
    async def scope_of(request: Any) -> dict[str, str]:
        server = make_server(ContractMethod())
        response = await paid_endpoint(pay(server.charge(amount="1")))(request)
        return offers_from(response)[0].request["_mppx_scope"]

    async def test_flask_style_request(self) -> None:
        class Rule:
            rule = "/items/<int:id>"

        class URL:
            path = "/items/7"
            query = "page=2"

        class FlaskRequest:
            headers: dict[str, str] = {}
            method = "get"
            url_rule = Rule()
            url = URL()

        assert await self.scope_of(FlaskRequest()) == {
            "http_method": "GET",
            "query": "page=2",
            "resource": "/items/7",
            "route": "/items/<int:id>",
        }

    async def test_django_style_request(self) -> None:
        class Match:
            route = "items/<int:id>/"

        class DjangoRequest:
            META = {"QUERY_STRING": "page=3"}
            method = "POST"
            path = "/items/9/"
            resolver_match = Match()

        assert await self.scope_of(DjangoRequest()) == {
            "http_method": "POST",
            "query": "page=3",
            "resource": "/items/9/",
            "route": "items/<int:id>/",
        }

    async def test_path_template_request(self) -> None:
        class Generic:
            headers: dict[str, str] = {}
            method = "PUT"
            path = "/a/1"
            path_template = "/a/{id}"
            query_string = b"x=1"

        assert await self.scope_of(Generic()) == {
            "http_method": "PUT",
            "query": "x=1",
            "resource": "/a/1",
            "route": "/a/{id}",
        }

    async def test_asgi_scope_matched_through_the_router(self) -> None:
        async def endpoint() -> None: ...

        class Candidate:
            path = "/r/{id}"

        candidate = Candidate()
        candidate.endpoint = endpoint  # type: ignore[attr-defined]

        class Router:
            routes = [candidate]

        class AsgiRequest:
            headers: dict[str, str] = {}
            scope = {
                "endpoint": endpoint,
                "method": "DELETE",
                "path": "/r/5",
                "query_string": b"",
                "router": Router(),
            }

        assert await self.scope_of(AsgiRequest()) == {
            "http_method": "DELETE",
            "resource": "/r/5",
            "route": "/r/{id}",
        }


def offers_from(response: Any) -> list[Challenge]:
    return [
        Challenge.from_www_authenticate(value.decode())
        for name, value in response.raw_headers
        if name.lower() == b"www-authenticate"
    ]


class TestAmounts:
    @pytest.mark.parametrize(
        ("amount", "wire"),
        [(" 0.01 ", "1"), ("1", "100"), ("0", "0"), ("12.34", "1234")],
    )
    async def test_human_amounts_convert_to_base_units(self, amount: str, wire: str) -> None:
        issued = await issue(make_server(ContractMethod(decimals=2)).charge(amount=amount))
        assert issued.request["amount"] == wire

    @pytest.mark.parametrize("amount", ["abc", "-1", "0.001", "", "nan"])
    async def test_invalid_amounts_are_rejected(self, amount: str) -> None:
        with pytest.raises(ValueError):
            await make_server(ContractMethod(decimals=2)).charge(amount=amount)(engine_request())


class TestMcpToolIdentity:
    async def test_tool_identity_is_required(self) -> None:
        pytest.importorskip("mcp")
        from mpp.extensions.mcp import pay as mcp_pay
        from mpp.extensions.mcp import verify_or_challenge

        handler = make_server(ContractMethod()).charge(amount="1")
        with pytest.raises(ValueError, match="tool must be"):
            await verify_or_challenge(handler, meta=None, tool="")
        with pytest.raises(ValueError, match="tool must be"):
            mcp_pay(handler, tool="")


UNKNOWN_HASH = "0x" + "ab" * 32


class UnknownOutcomeMethod(ContractMethod):
    """A contract method whose first ``unknown`` settlements broadcast with an unknown outcome."""

    def __init__(self, unknown: int) -> None:
        self.unknown = unknown
        # The Challenge and token of every credential the server settled, and how many
        # credentials the client created.
        self.verified: list[tuple[str, str]] = []
        self.created = 0
        super().__init__()

    async def _verify(self, context: VerifyContext) -> Receipt:
        payload = cast(ContractPayload, context.credential.payload)
        self.verified.append((context.credential.challenge.id, payload.token))
        if len(self.verified) <= self.unknown:
            raise _BroadcastOutcomeUnknownError(UNKNOWN_HASH) from TimeoutError("lost")
        return await super()._verify(context)

    async def _credential(self, params: CredentialParams) -> str:
        self.created += 1
        return await super()._credential(params)


class TestPaymentOutcomeUnknown:
    """An unknown broadcast outcome is answered with payment-outcome-unknown and no Challenge,
    and the client sends the same credential again (mppx#1658)."""

    async def test_answers_402_without_a_challenge(self) -> None:
        method = UnknownOutcomeMethod(unknown=1)
        server = make_server(method)
        server_events = record(server)
        async with http(app({"/paid": server.charge(amount="1")})) as client:
            [challenge] = offers(await client.get("/paid"))
            credential = Credential(challenge=challenge.to_echo(), payload={"token": "ok"})
            response = await client.get(
                "/paid", headers={"Authorization": credential.to_authorization()}
            )

        assert response.status_code == 402
        assert "www-authenticate" not in response.headers
        assert response.headers["content-type"].startswith("application/problem+json")
        problem = response.json()
        assert problem["type"] == f"{PROBLEMS}/payment-outcome-unknown"
        assert challenge.id in problem["detail"]
        # No Challenge is issued for the answer.
        assert [name for name, _ in server_events] == ["challenge.created", "payment.failed"]
        error = server_events[1][1]["error"]
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert error.transaction_hash == UNKNOWN_HASH
        assert error.credential.challenge.id == challenge.id
        assert isinstance(error.cause, TimeoutError)

    async def test_a_client_that_pays_only_offered_challenges_pays_once(self) -> None:
        server = make_server(UnknownOutcomeMethod(unknown=99))
        signed = 0
        async with http(app({"/paid": server.charge(amount="1")})) as client:
            response = await client.get("/paid")
            for _ in range(3):
                offered = offers(response)
                if response.status_code != 402 or not offered:
                    break
                signed += 1
                credential = Credential(challenge=offered[0].to_echo(), payload={"token": "ok"})
                response = await client.get(
                    "/paid", headers={"Authorization": credential.to_authorization()}
                )

        assert response.status_code == 402
        assert signed == 1

    async def test_client_sends_the_same_credential_again(self) -> None:
        method = UnknownOutcomeMethod(unknown=1)
        server = make_server(method)
        client, transport = paying(app({"/paid": server.charge(amount="1")}), method)
        failed: list[Any] = []
        transport.on("payment.failed", failed.append)

        async with client:
            response = await client.get("/paid")

        assert response.status_code == 200
        assert method.created == 1
        assert len(method.verified) == 2
        assert method.verified[0] == method.verified[1]
        assert method.settled == ["ok"]
        assert failed == []

    async def test_client_reports_the_credential_when_resends_run_out(self) -> None:
        method = UnknownOutcomeMethod(unknown=99)
        server = make_server(method)
        client, transport = paying(app({"/paid": server.charge(amount="1")}), method)
        failed: list[Any] = []
        transport.on("payment.failed", failed.append)

        async with client:
            response = await client.get("/paid")

        assert response.status_code == 402
        assert response.json()["type"] == f"{PROBLEMS}/payment-outcome-unknown"
        assert method.created == 1
        assert len(method.verified) == 3
        assert len(set(method.verified)) == 1
        [payload] = failed
        error = payload["error"]
        assert isinstance(error, PaymentOutcomeUnknownError)
        assert isinstance(error.credential, Credential)
        assert error.credential.challenge.id == method.verified[0][0]
