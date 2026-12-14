"""Public Python shortcuts use the same payment engine and wire format."""

from decimal import Decimal, localcontext

import httpx
import pytest
from eth_account import Account

from mpp import Challenge, Client, Server, tempo
from mpp.server import PaymentRequired
from tests import challenges, http_request
from tests.test_client import MockMethod, MockTransport

ADDRESS = "0x" + "12" * 20


@pytest.mark.asyncio
async def test_httpx_client():
    offer = Challenge(id="test-id", method="tempo", intent="charge", request={"amount": "1000"})
    inner = MockTransport(
        [
            httpx.Response(
                402, headers={"www-authenticate": offer.to_www_authenticate("example.com")}
            ),
            httpx.Response(200, json={"ok": True}),
            httpx.Response(200, content=b"ok"),
        ]
    )
    async with Client(
        MockMethod().client, transport=inner, base_url="https://example.com"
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
    async with Client([method], transport=MockTransport([httpx.Response(200)])) as client:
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
async def test_client_quickstart(monkeypatch, httpx_mock):
    from pathlib import Path
    from textwrap import indent

    monkeypatch.setenv("TEMPO_PRIVATE_KEY", Account.create().key.hex())
    readme = (Path(__file__).parents[1] / "README.md").read_text()
    code = readme.split("### Client", 1)[1].split("```python\n", 1)[1].split("```", 1)[0]
    scope = {}
    exec("async def main():\n" + indent(code, "    ") + "    return response\n", scope)
    httpx_mock.add_response(url="https://mpp.dev/api/ping/paid", status_code=200)
    assert (await scope["main"]()).status_code == 200
