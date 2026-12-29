"""Real ASGI requests exercise FastAPI signature inspection and response handling."""

import inspect
import sys
import typing
from collections import abc
from typing import Annotated, Any, Generic, Optional, TypeVar

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi import Response as FrameworkResponse
from fastapi.responses import JSONResponse

from mpp import Challenge, Receipt
from mpp.server import Mpp, pay
from tests.test_compose import MockMethod, credential

# FastAPI endpoints use the one `pay` decorator; the old module's alias is tested apart.
paid = pay
_A = TypeVar("_A")
_B = TypeVar("_B")
_DEPRECATED = "ignore:mpp.server.fastapi.pay is deprecated:DeprecationWarning"


@pytest.mark.asyncio
@pytest.mark.parametrize("native", [False, True])
async def test_fastapi_payment(native):
    app = FastAPI()
    server = Mpp(
        methods=[MockMethod("first").server, MockMethod("second").server],
        realm="api.example.com",
        secret_key="test",
    )
    charge = server.charge(amount="0.50", digest=True)
    calls = []
    if native:

        @app.post("/items/{item}")
        @paid(charge)
        async def data(item: int, response: FrameworkResponse, receipt: Receipt, q: str = ""):
            response.headers["Cache-Control"] = "public, s-maxage=60"
            calls.append(item)
            return {"item": item, "q": q, "ref": receipt.reference}
    else:

        @app.post("/items/{item}")
        @pay(charge)
        async def concrete(request: Request, item: int, *, receipt: Receipt, q: str = ""):
            calls.append(item)
            return JSONResponse({"item": item, "q": q, "ref": receipt.reference})

    params = app.openapi()["paths"]["/items/{item}"]["post"]["parameters"]
    assert {p["name"] for p in params} == {"item", "q"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.example.com"
    ) as client:
        invalid = await client.post("/items/not-an-int", content=b"input")
        assert invalid.status_code == 422
        assert "www-authenticate" not in invalid.headers
        path = "/items/42?q=ok"
        unpaid = await client.post(path, content=b"input")
        assert unpaid.status_code == 402
        first, second = unpaid.headers.get_list("www-authenticate")
        assert first != second
        challenge = Challenge.from_www_authenticate(second)
        headers = {"Authorization": credential(challenge).to_authorization()}
        mismatch = await client.post(path, content=b"other", headers=headers)
        assert mismatch.status_code == 402
        assert not calls
        response = await client.post(path, content=b"input", headers=headers)
    assert calls == [42]
    assert response.json() == {"item": 42, "q": "ok", "ref": "second"}
    assert response.headers["payment-receipt"]
    assert response.headers["cache-control"] == "private"


@pytest.mark.asyncio
async def test_method_response_skips_endpoint():
    from unittest.mock import AsyncMock

    from mpp.server import ComposedHandler, PaymentVerified, Response

    app = FastAPI()
    handled = Response(204, headers={"X-Handled": "yes"})
    handler = AsyncMock(spec=ComposedHandler)
    handler.methods = ()
    handler.return_value = PaymentVerified(
        credential(Challenge(id="test", method="tempo", intent="charge", request={})),
        Receipt.success("ref"),
        response=handled,
    )

    @app.get("/paid/{item}")
    @paid(handler)
    async def endpoint(item: int):
        pytest.fail("handled by the method")

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        invalid = await client.get(
            "https://example.com/paid/bad", headers={"Authorization": "Payment x"}
        )
        assert invalid.status_code == 422
        handler.assert_not_awaited()
        response = await client.get("https://example.com/paid/1")
    assert response.status_code == 204
    assert response.headers["x-handled"] == "yes"


@pytest.mark.asyncio
async def test_decorator_keeps_positional_parameters_without_payment_arguments():
    from tests import MockRequest

    server = Mpp(methods=MockMethod("first").server, realm="api.example.com", secret_key="test")

    @pay(server.charge(amount="1"))
    async def handler(request, item, *, name):
        return JSONResponse({"item": item, "name": name})

    unpaid = await handler(MockRequest(path="/paid"), 1, name="one")
    challenge = Challenge.from_www_authenticate(unpaid.headers["www-authenticate"])
    request = MockRequest(path="/paid", authorization=credential(challenge).to_authorization())
    response = await handler(request, 1, name="one")
    assert response.body == b'{"item":1,"name":"one"}'
    assert response.headers["payment-receipt"]


@pytest.mark.filterwarnings(_DEPRECATED)
def test_named_parameter_contract():
    from mpp.server.fastapi import pay as paid

    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")

    async def variadic(*args):
        pass

    async def reserved(_mpp_request: str):
        pass

    with pytest.raises(TypeError, match="named parameters"):
        paid(handler)(variadic)
    with pytest.raises(TypeError, match="reserved"):
        paid(handler)(reserved)


@pytest.mark.asyncio
async def test_fastapi_explicit_response_and_request():
    app = FastAPI()
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")

    @app.get("/paid")
    @paid(handler)
    async def concrete(request: Request):
        return JSONResponse({"path": request.url.path})

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        url = "https://example.com/paid"
        unpaid = await client.get(url)
        challenge = Challenge.from_www_authenticate(unpaid.headers["www-authenticate"])
        response = await client.get(
            url, headers={"Authorization": credential(challenge).to_authorization()}
        )
    assert response.json() == {"path": "/paid"}
    assert response.headers["payment-receipt"]


@pytest.mark.asyncio
@pytest.mark.parametrize("opaque", [False, True])
async def test_legacy_decorator_ignores_unclaimed_framework_arguments(opaque):
    from tests import MockRequest

    server = Mpp(methods=MockMethod("first").server, secret_key="test")

    async def endpoint(request, credential, receipt):
        return JSONResponse({"ref": receipt.reference})

    async def wrapper(*args, **kwargs):
        return await endpoint(*args, **kwargs)

    view = pay(server.charge(amount="1"))(wrapper if opaque else endpoint)
    unpaid = await view(MockRequest(path="/paid"), 42, pk=42)
    offer = Challenge.from_www_authenticate(unpaid.headers["www-authenticate"])
    request = MockRequest(path="/paid", authorization=credential(offer).to_authorization())
    assert (await view(request, 42, pk=42)).body == b'{"ref":"first"}'


@pytest.mark.asyncio
async def test_consumed_body_points_to_asgi():
    from mpp.server.decorator import _run_payment

    async def receive():
        return {"type": "http.request", "body": b"raw", "more_body": False}

    request = Request({"type": "http", "headers": []}, receive)
    async for _ in request.stream():
        pass
    server = Mpp(methods=MockMethod("first").server, secret_key="test")
    from mpp.server import PaymentRequired

    result = await _run_payment(server.charge(amount="1", digest=True), request)
    assert isinstance(result, PaymentRequired)
    assert result.challenge.status == 400
    assert b"ASGI middleware" in (result.challenge.body or b"")


@pytest.mark.asyncio
async def test_positional_receipt_after_default():
    from tests import MockRequest

    server = Mpp(methods=MockMethod("first").server, secret_key="test")

    @pay(server.charge(amount="1"))
    async def endpoint(request, label="ok", receipt=None, /):
        assert receipt is not None
        return JSONResponse([label, receipt.reference])

    unpaid = await endpoint(MockRequest(path="/paid"))
    offer = Challenge.from_www_authenticate(unpaid.headers["www-authenticate"])
    request = MockRequest(path="/paid", authorization=credential(offer).to_authorization())
    assert (await endpoint(request)).body == b'["ok","first"]'


@pytest.mark.filterwarnings(_DEPRECATED)
def test_fastapi_rejects_incompatible_endpoints_at_registration():
    from typing import Any

    from mpp.server.fastapi import pay as paid

    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")

    def sync_endpoint() -> Any:
        return {}

    async def positional(receipt, /):
        return {}

    with pytest.raises(TypeError, match="async def"):
        paid(handler)(sync_endpoint)
    with pytest.raises(TypeError, match="named parameters"):
        paid(handler)(positional)


def test_framework_inputs_are_not_replaced_by_payment_values():
    from typing import Annotated

    from fastapi import Depends

    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")
    dependency = Depends(lambda: True)

    async def endpoint(identity=dependency):
        return identity

    async def annotated(credential: Annotated[bool, dependency]):
        return credential

    async def kwargs(request, **receipt):
        return receipt

    for view in (endpoint, annotated):
        with pytest.raises(TypeError, match="rename framework dependencies"):
            paid(handler)(view)
    with pytest.raises(TypeError, match="named payment parameter"):
        pay(handler)(kwargs)
    sessions = Mpp(methods=MockMethod("first", intent="session").server, secret_key="test")
    with pytest.raises(TypeError, match="ASGI middleware"):
        paid(sessions.session(amount="1"))(endpoint)


@pytest.mark.asyncio
async def test_variadic_receipt():
    from tests import MockRequest

    server = Mpp(methods=MockMethod("first").server, secret_key="test")

    @pay(server.charge(amount="1"))
    async def endpoint(request, credential, *receipt):
        return JSONResponse(receipt[0].reference)

    unpaid = await endpoint(MockRequest(path="/paid"))
    offer = Challenge.from_www_authenticate(unpaid.headers["www-authenticate"])
    request = MockRequest(path="/paid", authorization=credential(offer).to_authorization())
    assert (await endpoint(request)).body == b'"first"'


@pytest.mark.asyncio
@pytest.mark.parametrize("unused", ["receipt", "credential"])
async def test_one_unused_payment_argument(unused):
    from tests import MockRequest

    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")

    async def with_receipt(request, _credential, receipt):
        return JSONResponse(receipt.reference)

    async def with_credential(request, credential, _receipt):
        return JSONResponse(credential.challenge.method)

    view = pay(handler)(with_receipt if unused == "credential" else with_credential)
    unpaid = await view(MockRequest(path="/paid"))
    offer = Challenge.from_www_authenticate(unpaid.headers["www-authenticate"])
    request = MockRequest(path="/paid", authorization=credential(offer).to_authorization())
    assert (await view(request)).body == b'"first"'


@pytest.mark.parametrize("future", [True, False] if sys.version_info >= (3, 14) else [True])
def test_fastapi_type_only_payment_imports(future):
    namespace = {}
    exec(
        ("from __future__ import annotations\n" if future else "")
        + "from typing import TYPE_CHECKING\n"
        "if TYPE_CHECKING:\n    from mpp import Credential, Receipt\n"
        "async def view(item: int, receipt: Receipt, credential: Credential): pass",
        namespace,
    )
    app = FastAPI()
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")
    app.get("/items/{item}")(paid(handler)(namespace["view"]))
    params = app.openapi()["paths"]["/items/{item}"]["get"]["parameters"]
    assert [p["name"] for p in params] == ["item"]


def test_partial_uses_application_annotations():
    from functools import partial
    from typing import Any

    namespace: dict[str, Any] = {"Item": int}
    exec(
        "from __future__ import annotations\n"
        "async def view(prefix: str, item: Item, receipt: Receipt): pass",
        namespace,
    )
    app = FastAPI()
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")
    app.get("/items/{item}")(paid(handler)(partial(namespace["view"], "prefix")))
    params = app.openapi()["paths"]["/items/{item}"]["get"]["parameters"]
    assert params[0]["schema"]["type"] == "integer"


@pytest.mark.asyncio
async def test_generic_alias_preserves_fastapi_dependency():
    from fastapi import Depends, HTTPException

    def check():
        raise HTTPException(status_code=403)

    app = FastAPI()
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")
    dependency = Depends(check)

    @app.get("/paid")
    @pay(handler)
    async def view(request: Request, _credential=dependency, receipt=None):
        pytest.fail("unexpected endpoint call")

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        assert (await client.get("https://example.com/paid")).status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "annotation",
    [
        "Union[Receipt, None]",
        "typing.Union[None, mpp.Receipt]",
        "mpp.Receipt",
        "Optional[Receipt]",
        "Receipt | None",
        "Any",
        "object",
        Receipt | None,
        Optional["Receipt"],
        Any | None,
        object | None,
    ],
)
async def test_legacy_receipt_annotations(annotation):
    from tests import MockRequest

    async def endpoint(request, credential, _receipt):
        return JSONResponse(_receipt.reference)

    endpoint.__annotations__["_receipt"] = annotation
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")
    view = pay(handler)(endpoint)
    unpaid = await view(MockRequest(path="/paid"))
    offer = Challenge.from_www_authenticate(unpaid.headers["www-authenticate"])
    request = MockRequest(path="/paid", authorization=credential(offer).to_authorization())
    assert (await view(request)).body == b'"first"'


def test_missing_fastapi_names_the_extra(monkeypatch):
    import importlib

    importlib.import_module("mpp.server.fastapi")
    monkeypatch.delitem(sys.modules, "mpp.server.fastapi")
    monkeypatch.setitem(sys.modules, "fastapi", None)
    with pytest.raises(ImportError, match=r"pympp\[fastapi\]"):
        importlib.import_module("mpp.server.fastapi")


@pytest.mark.filterwarnings(_DEPRECATED)
def test_unknown_application_annotation_is_not_a_payment_type():
    from mpp.server.fastapi import pay as paid

    namespace = {}
    exec("async def view(item: 'UnknownItem', receipt): pass", namespace)
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")
    with pytest.raises(NameError, match="UnknownItem"):
        paid(handler)(namespace["view"])


@pytest.mark.asyncio
async def test_nonpositional_payment_aliases_are_framework_inputs():
    from typing import Any

    from tests import MockRequest

    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")

    @pay(handler)
    async def view(request, *, _receipt: Any, **_credential: Any):
        return JSONResponse([_receipt, _credential])

    unpaid = await view(MockRequest(path="/paid"), _receipt="app")
    offer = Challenge.from_www_authenticate(unpaid.headers["www-authenticate"])
    request = MockRequest(path="/paid", authorization=credential(offer).to_authorization())
    assert (await view(request, _receipt="app", extra=1)).body == b'["app",{"extra":1}]'


def test_explicitly_quoted_payment_annotations():
    namespace = {}
    exec(
        "from __future__ import annotations\n"
        "from typing import Annotated\n"
        "from fastapi import Depends\n"
        "async def check(): pass\n"
        'async def view(identity: "Annotated[str, Depends(check)]"): pass\n'
        'async def plain(receipt: "Receipt"): pass',
        namespace,
    )
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")
    with pytest.raises(TypeError, match="plain parameter"):
        paid(handler)(namespace["view"])
    paid(handler)(namespace["plain"])


@pytest.mark.parametrize("annotation", ["Union[Receipt, None]", "Unknown", "int | str"])
def test_legacy_alias_keeps_application_types(annotation):
    import inspect
    from functools import partial

    namespace: dict[str, Any] = {"Receipt": int}
    exec("async def view(request, credential, _receipt): pass", namespace)
    endpoint = namespace["view"]
    endpoint.__annotations__["_receipt"] = annotation
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")
    assert "_receipt" in inspect.signature(pay(handler)(partial(endpoint))).parameters


def test_callable_alias_uses_call_module():
    import inspect
    from functools import partial

    namespace: dict[str, Any] = {"Receipt": int}
    exec(
        "from __future__ import annotations\n"
        "class View:\n"
        "    async def __call__(self, request, credential, _receipt: Receipt): pass",
        namespace,
    )
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")
    endpoint = namespace["View"]()
    for view in (endpoint, partial(endpoint)):
        assert "_receipt" in inspect.signature(pay(handler)(view)).parameters


@pytest.mark.asyncio
async def test_annotated_framework_parameters():
    app = FastAPI()
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")

    @app.get("/paid")
    @paid(handler)
    async def view(
        req: Annotated[Request, "incoming"], res: Annotated[FrameworkResponse, "outgoing"]
    ):
        res.headers["x-handler"] = "called"
        return req.url.path

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        url = "https://example.com/paid"
        unpaid = await client.get(url)
        offer = Challenge.from_www_authenticate(unpaid.headers["www-authenticate"])
        response = await client.get(
            url, headers={"Authorization": credential(offer).to_authorization()}
        )
    assert response.json() == "/paid"
    assert response.headers["x-handler"] == "called"
    assert response.headers["payment-receipt"]


def _parameters(endpoint) -> list[str]:
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")
    return list(inspect.signature(pay(handler)(endpoint)).parameters)


def test_pay_selects_fastapi_endpoints_by_signature():
    from enum import Enum
    from uuid import UUID

    from fastapi import Depends, Query
    from pydantic import BaseModel

    class CustomRequest:
        pass

    class Kind(Enum):
        one = 1

    class OrderRequest(BaseModel):
        item: int

    http_request = type("HttpRequest", (), {"__module__": "django.http"})

    async def no_parameters():
        return {}

    async def only_payment(receipt: Receipt, credential):
        return {}

    async def route_parameters(item: int, receipt: Receipt):
        return {}

    async def body_named_request(order: OrderRequest, receipt: Receipt):
        return {}

    async def values(kind: Kind, ids: list[int], key: UUID | None, receipt: Receipt):
        return {}

    dependency, query = Depends(lambda: 1), Query(None)

    async def marked(user=dependency, q=query, *, receipt: Receipt):
        return {}

    async def annotated_marker(q: Annotated[str, Query()], receipt: Receipt):
        return {}

    async def response_parameter(request: Request, response: FrameworkResponse):
        return {}

    async def starlette_request_first(request: Request, item: int, receipt: Receipt):
        return {}

    async def django_request_first(request: http_request, pk: int, receipt: Receipt):
        return {}

    async def untyped_request_first(request, receipt):
        return {}

    async def custom_request_first(_request: CustomRequest, receipt: Receipt):
        return {}

    async def untyped_first(item, receipt: Receipt):
        return {}

    def sync_view(item: int, receipt: Receipt):
        return {}

    # FastAPI endpoints gain the request and response the wrapper reads.
    for fastapi_endpoint, public in (
        (no_parameters, ["_mpp_request", "_mpp_response"]),
        (only_payment, ["_mpp_request", "_mpp_response"]),
        (route_parameters, ["item", "_mpp_request", "_mpp_response"]),
        (body_named_request, ["order", "_mpp_request", "_mpp_response"]),
        (values, ["kind", "ids", "key", "_mpp_request", "_mpp_response"]),
        (marked, ["user", "q", "_mpp_request", "_mpp_response"]),
        (annotated_marker, ["q", "_mpp_request", "_mpp_response"]),
        (response_parameter, ["request", "response"]),
    ):
        assert _parameters(fastapi_endpoint) == public
    # Endpoints that take the request first keep it, and gain nothing.
    assert _parameters(starlette_request_first) == ["request", "item"]
    assert _parameters(django_request_first) == ["request", "pk"]
    assert _parameters(untyped_request_first) == ["request"]
    assert _parameters(custom_request_first) == ["_request"]
    assert _parameters(untyped_first) == ["item"]
    assert _parameters(sync_view) == ["item"]


def test_pay_without_fastapi_keeps_the_request_first_contract(monkeypatch):
    async def paid_item(item: int, receipt: Receipt):
        return {}

    monkeypatch.setitem(sys.modules, "fastapi", None)
    assert _parameters(paid_item) == ["item"]


@pytest.mark.asyncio
async def test_deprecated_fastapi_pay_forwards():
    from mpp.server.fastapi import pay as deprecated

    app = FastAPI()
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")
    with pytest.warns(DeprecationWarning, match=r"use mpp.server.pay"):
        decorate = deprecated(handler)

    @app.get("/status")
    @decorate
    async def status(receipt: Receipt):
        return {"ref": receipt.reference}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        url = "https://example.com/status"
        unpaid = await client.get(url)
        offer = Challenge.from_www_authenticate(unpaid.headers["www-authenticate"])
        response = await client.get(
            url, headers={"Authorization": credential(offer).to_authorization()}
        )
    assert response.json() == {"ref": "first"}
    assert response.headers["payment-receipt"]


def test_missing_fastapi_names_the_extra_for_payment_endpoints(monkeypatch):
    import importlib

    importlib.import_module("mpp.server._fastapi")
    monkeypatch.delitem(sys.modules, "mpp.server._fastapi")
    monkeypatch.setitem(sys.modules, "fastapi", None)
    with pytest.raises(ImportError, match=r"pympp\[fastapi\]"):
        importlib.import_module("mpp.server._fastapi")


def test_pay_classifies_optional_and_parameterized_first_parameters():
    class CustomRequest:
        pass

    async def optional_value(item: int | None, receipt: Receipt):
        return {}

    async def optional_legacy(item: Optional[int], receipt: Receipt):  # noqa: UP045
        return {}

    async def optional_request(request: Request | None, receipt: Receipt):
        return {}

    async def optional_custom(request: CustomRequest | None, receipt: Receipt):
        return {}

    async def parameterized(items: list[int], receipt: Receipt):
        return {}

    fastapi_public = ["_mpp_request", "_mpp_response"]
    assert _parameters(optional_value) == ["item", *fastapi_public]
    assert _parameters(optional_legacy) == ["item", *fastapi_public]
    assert _parameters(parameterized) == ["items", *fastapi_public]
    assert _parameters(optional_request) == ["request"]
    assert _parameters(optional_custom) == ["request"]


def test_pay_keeps_the_request_first_contract_for_legacy_payment_aliases():
    async def aliased(request: Request, response: FrameworkResponse, _credential, _receipt):
        return {}

    assert _parameters(aliased) == ["request", "response"]


def test_pay_classifies_generic_dataclass_and_typeddict_first_parameters():
    from dataclasses import dataclass
    from typing import TypedDict

    class GenericRequest(Generic[_A, _B]):
        pass

    @dataclass
    class Item:
        name: str

    class Payload(TypedDict):
        name: str

    async def generic_request(request: GenericRequest[int, str], receipt: Receipt):
        return {}

    async def dataclass_body(item: Item, receipt: Receipt):
        return {}

    async def typeddict_body(payload: Payload, receipt: Receipt):
        return {}

    assert _parameters(generic_request) == ["request"]
    fastapi_public = ["_mpp_request", "_mpp_response"]
    assert _parameters(dataclass_body) == ["item", *fastapi_public]
    assert _parameters(typeddict_body) == ["payload", *fastapi_public]


@pytest.mark.asyncio
async def test_fastapi_response_subclass_parameter_is_the_response():
    app = FastAPI()
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")

    @app.get("/paid")
    @paid(handler)
    async def subclass(response: JSONResponse, receipt: Receipt):
        response.headers["x-seen"] = "1"
        return {"ref": receipt.reference}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        url = "https://example.com/paid"
        unpaid = await client.get(url)
        offer = Challenge.from_www_authenticate(unpaid.headers["www-authenticate"])
        response = await client.get(
            url, headers={"Authorization": credential(offer).to_authorization()}
        )
    assert response.json() == {"ref": "first"}
    assert response.headers["x-seen"] == "1"
    assert response.headers["payment-receipt"]


def test_pay_keeps_request_first_endpoints_the_fastapi_decorator_rejects():
    async def variadic(request: Request, *receipt, response: FrameworkResponse):
        return {}

    async def session_view(request: Request, response: FrameworkResponse):
        return {}

    assert _parameters(variadic) == ["request", "response"]
    sessions = Mpp(methods=MockMethod("first", intent="session").server, secret_key="test")
    wrapped = pay(sessions.session(amount="1"))(session_view)
    assert list(inspect.signature(wrapped).parameters) == ["request", "response"]


def test_pay_classifies_untyped_defaults_and_dependency_subclasses():
    from fastapi.params import Depends

    class Dependency(Depends):
        pass

    marker = Dependency(dependency=lambda: 1)

    async def untyped_query(q=None, *, receipt: Receipt):
        return {}

    async def custom_dependency(user=marker, *, receipt: Receipt):
        return {}

    fastapi_public = ["_mpp_request", "_mpp_response"]
    assert _parameters(untyped_query) == ["q", *fastapi_public]
    assert _parameters(custom_dependency) == ["user", *fastapi_public]


def test_fastapi_endpoints_ignore_type_only_return_and_quoted_response_annotations():
    namespace: dict[str, Any] = {}
    exec(
        "from __future__ import annotations\n"
        "from fastapi import Request, Response\n"
        "async def returns(item: int, receipt: Receipt) -> Missing: pass\n"
        'async def quoted(request: Request, response: "Response"): pass',
        namespace,
    )
    assert _parameters(namespace["returns"]) == ["item", "_mpp_request", "_mpp_response"]
    assert _parameters(namespace["quoted"]) == ["request", "response"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "annotation",
    [
        abc.Mapping,
        abc.Mapping[str, float],
        typing.Mapping[str, float],
        abc.Mapping[str, float] | None,
    ],
)
async def test_fastapi_mapping_body_is_not_the_request(annotation):
    app = FastAPI()
    handler = Mpp(methods=MockMethod("first").server, secret_key="test").charge(amount="1")

    async def total(payload, receipt: Receipt):
        return {"total": sum(payload.values()), "ref": receipt.reference}

    total.__annotations__["payload"] = annotation
    app.post("/total")(pay(handler)(total))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        url = "https://example.com/total"
        unpaid = await client.post(url, json={"a": 1, "b": 2})
        assert unpaid.status_code == 402
        offer = Challenge.from_www_authenticate(unpaid.headers["www-authenticate"])
        response = await client.post(
            url,
            json={"a": 1, "b": 2},
            headers={"Authorization": credential(offer).to_authorization()},
        )
    assert response.status_code == 200
    assert response.json() == {"total": 3, "ref": "first"}


def test_pay_classifies_abstract_collections_but_not_mapping_requests():
    class MappingRequest(abc.Mapping[str, Any]):
        """A framework request that is also a mapping, as aiohttp's is."""

    async def sequence(tags: abc.Sequence[str], receipt: Receipt):
        return {}

    async def mapping_request(request: MappingRequest, receipt: Receipt):
        return {}

    assert _parameters(sequence) == ["tags", "_mpp_request", "_mpp_response"]
    assert _parameters(mapping_request) == ["request"]


@pytest.mark.asyncio
@pytest.mark.parametrize("intent", ["charge", "session"])
async def test_pay_keeps_an_untyped_request_with_a_default_request_first(intent):
    async def view(request=None, *, receipt):
        assert request is not None
        return JSONResponse({"ref": receipt.reference})

    server = Mpp(methods=MockMethod("first", intent=intent).server, secret_key="test")
    wrapped = pay(getattr(server, intent)(amount="1"))(view)
    request = httpx.Request("GET", "https://example.com/paid")
    unpaid = await wrapped(request)
    assert unpaid.status_code == 402
    offer = Challenge.from_www_authenticate(unpaid.headers["www-authenticate"])
    request.headers["Authorization"] = credential(offer).to_authorization()
    response = await wrapped(request)
    assert response.status_code == 200
    assert response.headers["payment-receipt"]


def test_pay_keeps_conventional_request_names_with_defaults_request_first():
    from fastapi import Depends

    async def private(_request=None, *, receipt):
        return {}

    async def short(req=None, *, receipt):
        return {}

    marker = Depends(lambda: 1)

    async def dependency(request=marker, *, receipt: Receipt):
        return {}

    assert _parameters(private) == ["_request"]
    assert _parameters(short) == ["req"]
    assert _parameters(dependency) == ["request", "_mpp_request", "_mpp_response"]
