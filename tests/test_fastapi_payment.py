"""Real ASGI requests exercise FastAPI signature inspection and response handling."""

from typing import Annotated

import httpx
import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse

from mpp import Challenge, Receipt
from mpp.server import Mpp, pay
from mpp.server.fastapi import payment
from tests.test_compose import MockMethod, credential


@pytest.mark.asyncio
@pytest.mark.parametrize("dependency", [False, True])
async def test_fastapi_payment(dependency):
    app = FastAPI()
    server = Mpp(
        methods=[MockMethod("first").server, MockMethod("second").server],
        realm="api.example.com",
        secret_key="test",
    )
    charge = server.charge(amount="0.50", digest=True)
    calls = []
    if dependency:
        paid = payment(app, charge)

        @app.post("/items/{item}")
        async def data(item: int, receipt: Annotated[Receipt, Depends(paid)], q: str = ""):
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
    handler.return_value = PaymentVerified(
        credential(Challenge(id="test", method="tempo", intent="charge", request={})),
        Receipt.success("ref"),
        response=handled,
    )

    @app.get("/paid", dependencies=[Depends(payment(app, handler))])
    async def endpoint():
        pytest.fail("handled by the method")

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        response = await client.get("https://example.com/paid")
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
