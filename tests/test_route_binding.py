"""A Credential issued for one route is rejected on a route with different terms, per method.

The binding runs once in `mpp.server.verify._bind_credential`, before any method hook, so the hooks
never see a Credential whose echoed Challenge is not the route's.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest

from mpp import Credential, Receipt
from mpp._validation import Validation
from mpp.errors import InvalidChallengeError
from mpp.events import PAYMENT_FAILED
from mpp.methods.stripe import server as stripe_server
from mpp.methods.tempo import server as tempo_server
from mpp.server import Mpp, PaymentRequired
from mpp.server.method import ServerMethod
from mpp.server.verify import _bind_credential  # pyright: ignore[reportPrivateUsage]
from mpp.store import MemoryStore
from tests import challenge, http_request
from tests.test_evm import server_method as evm_method
from tests.test_session_chain import CHAIN_ID, CURRENCY, PAYEE, RPC

REALM = "api.example.com"
SECRET = "route-binding-secret"
URL = "https://api.example.com/paid"
OTHER_CURRENCY = "0x20C0000000000000000000000000000000000001"
OTHER_RECIPIENT = "0x" + "ab" * 20


def _rpc_client() -> httpx.AsyncClient:
    """A node that only knows its chain ID, which a session Challenge's issuance reads."""

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        result = hex(CHAIN_ID) if body["method"] == "eth_chainId" else None
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@dataclass
class Spy:
    """Records every call a method hook receives."""

    calls: list[str] = field(default_factory=lambda: [])

    def wrap(self, method: ServerMethod) -> ServerMethod:
        async def broadcast(context: Any) -> Receipt:
            self.calls.append("broadcast")
            return Receipt.success("paid")

        async def validate(context: Any) -> Validation:
            self.calls.append("validate")
            return Validation(
                credential=context.credential,
                details={},
                intent=method.intent,
                request=dict(context.challenge.request),
            )

        return dataclasses.replace(method, broadcast=broadcast, validate=validate)


@dataclass(frozen=True)
class Case:
    """A payment method, its route, and what a route with different terms may change."""

    id: str
    method: Callable[[], ServerMethod | list[ServerMethod]]
    route: str
    base: dict[str, Any]
    other_terms: list[dict[str, Any]]


CASES = [
    Case(
        "tempo-charge",
        lambda: tempo_server.charge(recipient=PAYEE.address, currencies=[CURRENCY, OTHER_CURRENCY]),
        "charge",
        {"amount": "1.00", "currency": CURRENCY},
        [
            {"amount": "2.00"},
            {"currency": OTHER_CURRENCY},
            {"recipient": OTHER_RECIPIENT},
            {"external_id": "order-2"},
            {"splits": [{"amount": "1", "recipient": OTHER_RECIPIENT}]},
        ],
    ),
    Case(
        "tempo-session",
        lambda: tempo_server.session(
            account=PAYEE,
            currency=CURRENCY,
            rpc_url=RPC,
            http_client=_rpc_client(),
            store=MemoryStore(),
        ),
        "session",
        {"amount": "0.0001", "unit_type": "request"},
        [{"amount": "0.0002"}, {"unit_type": "token"}, {"recipient": OTHER_RECIPIENT}],
    ),
    Case(
        "stripe-charge",
        lambda: stripe_server.charge(
            network_id="bn_test", secret_key="sk_test_123", currency="usd", external_id="order-1"
        ),
        "charge",
        {"amount": "1.50"},
        [{"amount": "3.00"}, {"currency": "eur"}, {"external_id": "order-2"}],
    ),
    Case(
        "evm-charge",
        lambda: evm_method(),
        "charge",
        {"amount": "0.01"},
        [{"amount": "0.02"}, {"recipient": OTHER_RECIPIENT}, {"external_id": "order-2"}],
    ),
]

# Terms every method's routes take that the Challenge binds: the application metadata and body.
COMMON_TERMS: list[dict[str, Any]] = [{"meta": {"order": "two"}}, {"body": b"another body"}]


def _server(case: Case, spy: Spy, realm: str = REALM) -> Mpp:
    built = case.method()
    methods = built if isinstance(built, list) else [built]
    return Mpp(methods=[spy.wrap(method) for method in methods], realm=realm, secret_key=SECRET)


async def _credential(server: Mpp, case: Case, **options: Any) -> Credential:
    handler = getattr(server, case.route)
    issued = challenge(await handler(**options)(http_request(url=URL)))
    return Credential(challenge=issued.to_echo(), payload={}, source=None)


async def _submit(server: Mpp, case: Case, credential: Credential, **options: Any) -> Any:
    handler = getattr(server, case.route)
    return await handler(**options)(http_request(credential.to_authorization(), url=URL))


async def _failures(server: Mpp) -> list[Exception]:
    failures: list[Exception] = []

    async def on_failed(context: Any) -> None:
        failures.append(context["error"])

    server.on(PAYMENT_FAILED, on_failed)
    return failures


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.id)
class TestCredentialIsBoundToItsRoute:
    async def test_rejected_on_a_route_with_different_terms(self, case: Case) -> None:
        for terms in [*case.other_terms, *COMMON_TERMS]:
            spy = Spy()
            server = _server(case, spy)
            failures = await _failures(server)
            credential = await _credential(server, case, **case.base)
            result = await _submit(server, case, credential, **{**case.base, **terms})
            # A fresh Challenge answers, and no method hook ran for the credential.
            assert isinstance(result, PaymentRequired), terms
            assert spy.calls == [], terms
            assert [type(error) for error in failures] == [InvalidChallengeError], terms
            if "body" not in terms:
                assert "does not match this route" in str(failures[0]), terms

    async def test_rejected_on_another_path(self, case: Case) -> None:
        spy = Spy()
        server = _server(case, spy)
        credential = await _credential(server, case, **case.base)
        handler = getattr(server, case.route)
        other = http_request(credential.to_authorization(), url=URL + "/other")
        assert isinstance(await handler(**case.base)(other), PaymentRequired)
        assert spy.calls == []

    async def test_rejected_on_another_realm(self, case: Case) -> None:
        spy = Spy()
        issuer = _server(case, spy)
        credential = await _credential(issuer, case, **case.base)
        # The same secret and terms, served under another realm.
        other = _server(case, spy, realm="other.example.com")
        assert isinstance(await _submit(other, case, credential, **case.base), PaymentRequired)
        assert spy.calls == []

    async def test_rejected_when_its_expiry_is_changed(self, case: Case) -> None:
        spy = Spy()
        server = _server(case, spy)
        failures = await _failures(server)
        credential = await _credential(server, case, **case.base)
        echo = dataclasses.replace(credential.challenge, expires="2099-01-01T00:00:00Z")
        tampered = dataclasses.replace(credential, challenge=echo)
        assert isinstance(await _submit(server, case, tampered, **case.base), PaymentRequired)
        assert spy.calls == []
        assert [type(error) for error in failures] == [InvalidChallengeError]
        assert "not issued by this server" in str(failures[0])

    async def test_binding_passes_on_its_own_route(self, case: Case) -> None:
        # The dummy payload then fails the method's own payload check, so it is no binding error.
        server = _server(case, Spy())
        failures = await _failures(server)
        credential = await _credential(server, case, **case.base)
        await _submit(server, case, credential, **case.base)
        assert failures
        assert not any(isinstance(error, InvalidChallengeError) for error in failures)


async def test_bind_credential_is_the_single_binding_check() -> None:
    from mpp import Challenge

    request = {"amount": "1000", "currency": CURRENCY, "recipient": PAYEE.address}
    issued = Challenge.create(
        secret_key=SECRET,
        realm=REALM,
        method="tempo",
        intent="charge",
        request=request,
        expires="2099-01-01T00:00:00Z",
    )
    credential = Credential(challenge=issued.to_echo(), payload={})

    def bind(**override: Any) -> Any:
        terms = {
            "realm": REALM,
            "method": "tempo",
            "intent": "charge",
            "request": request,
            "secret_key": SECRET,
            **override,
        }
        return _bind_credential(credential, **terms)

    bound = bind()
    assert bound.request == request and bound.echo_request == request
    for override in (
        {"realm": "other"},
        {"method": "stripe"},
        {"intent": "session"},
        {"request": {**request, "amount": "1"}},
        {"request": {**request, "recipient": OTHER_RECIPIENT}},
        {"request": {**request, "externalId": "x"}},
        {"request": {**request, "methodDetails": {"memo": "0x" + "00" * 32}}},
        {"meta": {"order": "one"}},
        {"body": b"body"},
        {"secret_key": "another-secret"},
    ):
        with pytest.raises(InvalidChallengeError):
            bind(**override)
    unsigned = dataclasses.replace(credential.challenge, expires=None)
    with pytest.raises(InvalidChallengeError):
        _bind_credential(
            Credential(challenge=unsigned, payload={}),
            realm=REALM,
            method="tempo",
            intent="charge",
            request=request,
            secret_key=SECRET,
        )
