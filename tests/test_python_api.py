"""Public Python shortcuts use the same payment engine and wire format."""

from decimal import Decimal, localcontext

import httpx
import pytest
from eth_account import Account

from mpp import Challenge, Client, Server, tempo
from mpp.client import ANY_ORIGIN
from mpp.server import PaymentRequired
from tests import challenges, http_request
from tests.test_client import MockMethod, MockTransport

ADDRESS = "0x" + "12" * 20


@pytest.mark.asyncio
async def test_httpx_client():
    offer = Challenge(id="test-id", method="tempo", intent="charge", request={"amount": "1000"})

    class FalseyTransport(MockTransport):
        def __bool__(self):
            return False

    inner = FalseyTransport(
        [
            httpx.Response(
                402, headers={"www-authenticate": offer.to_www_authenticate("example.com")}
            ),
            httpx.Response(200, json={"ok": True}),
            httpx.Response(200, content=b"ok"),
        ]
    )
    async with Client(
        MockMethod().client,
        transport=inner,
        base_url="https://example.com",
        allowed_origins=ANY_ORIGIN,
    ) as client:
        assert (await client.post("/paid", content=b"input")).json() == {"ok": True}
        async with client.stream("GET", "/free") as response:
            assert await response.aread() == b"ok"
    assert client.is_closed
    assert inner.requests[1].headers["authorization"].startswith("Payment ")
    assert inner.requests[1].content == b"input"


@pytest.mark.asyncio
async def test_tempo_shortcuts():
    account = tempo.TempoAccount.from_key(Account.create().key.hex())
    method = tempo.charge(account=account, chain_id=42431)
    async with Client(
        [method], transport=MockTransport([httpx.Response(200)]), allowed_origins=ANY_ORIGIN
    ) as client:
        assert (await client.get("https://example.com")).status_code == 200
    with pytest.raises(TypeError):
        tempo.charge(account=account, recipient=ADDRESS)
    server = Server(tempo.charge(recipient=ADDRESS, chain_id=42431), secret_key="test")
    with localcontext() as context:
        context.prec = 2
        result = await server.charge(amount=Decimal("1.234567"))(http_request())
    assert isinstance(result, PaymentRequired)
    assert result.response is result.challenge
    assert {c.request["amount"] for c in challenges(result)} == {"1234567"}


@pytest.mark.parametrize("value", [0.1, Decimal("-1"), Decimal("NaN"), Decimal("Infinity")])
def test_no_ambiguous_amounts(value):
    server = Server(tempo.charge(recipient=ADDRESS), secret_key="test")
    with pytest.raises(ValueError):
        server.charge(amount=value)


def test_unknown_export():
    import mpp

    with pytest.raises(AttributeError):
        getattr(mpp, "unknown_export")  # noqa: B009


@pytest.mark.asyncio
async def test_client_quickstart(monkeypatch, httpx_mock, capsys):
    from datetime import UTC, datetime
    from pathlib import Path

    from mpp import Receipt

    monkeypatch.setenv("MPP_PRIVATE_KEY", Account.create().key.hex())
    readme = (Path(__file__).parents[1] / "README.md").read_text()
    code = readme.split("### Client", 1)[1].split("```python\n", 1)[1].split("```", 1)[0]
    # The README shows a whole script; run its main() on this test's event loop.
    assert code.startswith("import asyncio\n")
    assert code.endswith("\nasyncio.run(main())\n")
    scope = {}
    exec(code.removesuffix("asyncio.run(main())\n"), scope)
    reference = "0x" + "ab" * 32
    receipt = Receipt(status="success", timestamp=datetime.now(UTC), reference=reference)
    httpx_mock.add_response(
        url="https://mpp.dev/api/ping/paid",
        status_code=200,
        headers={"Payment-Receipt": receipt.to_payment_receipt()},
        text="pong",
    )
    await scope["main"]()
    assert capsys.readouterr().out == f"Status: 200\nReference: {reference}\nBody: pong\n"


@pytest.mark.asyncio
async def test_per_route_recipient():
    server = Server(tempo.charge(chain_id=42431), secret_key="test")
    result = await server.charge(recipient=ADDRESS, amount=Decimal("0.50"))(http_request())
    assert {c.request["recipient"] for c in challenges(result)} == {ADDRESS}


@pytest.mark.asyncio
async def test_decimal_expected_request():
    from tests.test_lifecycle import _bound, _server

    server = _server()
    await server.validate_credential(
        _bound({"amount": "1000"}), request={"amount": Decimal("1000")}
    )


@pytest.mark.parametrize("amount", ["1E+999999999", "1E-999999999"])
def test_decimal_exponent_bounds(amount):
    server = Server(tempo.charge(recipient=ADDRESS), secret_key="test")
    with pytest.raises(ValueError, match="decimal range"):
        server.charge(amount=Decimal(amount))


@pytest.mark.asyncio
@pytest.mark.parametrize("price", ["2", "2.0", "2.00"])
async def test_decimal_selects_matching_offer(price):
    from dataclasses import replace

    from pydantic import field_validator

    from tests.test_compose import MockInput, MockMethod

    class Price(MockInput):
        @field_validator("amount", mode="before")
        @classmethod
        def units(cls, value):
            return str(value) if isinstance(value, Decimal) else "0"

    method = MockMethod("test", intent="session").server
    method = replace(method, method=replace(method.method, request_model=Price))
    offers = [
        replace(
            method, defaults={**(method.defaults or {}), "recipient": recipient, "amount": value}
        )
        for recipient, value in [("first", "1.00"), ("second", "2.00")]
    ]
    result = await Server(offers, secret_key="test").session(amount=Decimal(price))(http_request())
    assert challenges(result)[0].request["amount"] == "200"
    assert [c.request["recipient"] for c in challenges(result)] == ["second"]


@pytest.mark.asyncio
async def test_decimal_native_method_keeps_input_type():
    from dataclasses import replace

    from pydantic import BaseModel, ConfigDict

    from tests.test_compose import MockMethod

    class Price(BaseModel):
        model_config = ConfigDict(strict=True)
        amount: Decimal

    method = MockMethod("custom").server
    method = replace(method, method=replace(method.method, request_model=Price))
    route = Server(method, secret_key="test").charge(amount=Decimal("1.20"))
    result = await route(http_request())
    assert challenges(result)[0].request["amount"] == "1.20"


@pytest.mark.asyncio
async def test_custom_resolver_receives_decimal_before_validation():
    from dataclasses import replace

    from tests.test_compose import MockMethod

    def resolve(context):
        assert isinstance(context.request["amount"], Decimal)
        return {**context.request, "amount": "2.00"}

    method = replace(MockMethod("custom").server, resolve_request=resolve)
    result = await Server(method, secret_key="test").charge(amount=Decimal("2"))(http_request())
    assert challenges(result)[0].request["amount"] == "200"
