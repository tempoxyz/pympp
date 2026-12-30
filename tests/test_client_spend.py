"""Client spending options independent of the payment method (mppx Spend)."""

from __future__ import annotations

import asyncio
import pickle
from collections.abc import Sequence
from dataclasses import replace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from pydantic import BaseModel, ConfigDict

from mpp import Challenge, Credential
from mpp._spend_fee import fee_limit
from mpp.client import ANY_ORIGIN
from mpp.client.spend import AssetLimit, Context, Plan, Split, check, requirement
from mpp.client.transport import PaymentTransport, _FeeRefusedError
from mpp.errors import PaymentError, PaymentExpiredError, PaymentLimitExceededError
from mpp.events import PAYMENT_FAILED
from mpp.methods import Method
from mpp.runtime import ChallengeCandidate, ClientMethod, CredentialParams
from mpp.x402._client import X402Challenge

TOKEN = "0x20c0000000000000000000000000000000000000"
"""A token address, matched in any case."""


def challenge(**request: Any) -> Challenge:
    defaults: dict[str, Any] = {"amount": "1000", "currency": "USD", "recipient": "merchant"}
    fields = {
        key: request.pop(key, default)
        for key, default in [
            ("id", "ch"),
            ("method", "tempo"),
            ("intent", "charge"),
            ("expires", "2099-01-01T00:00:00Z"),
        ]
    }
    return Challenge(**fields, request={**defaults, **request}, description="Costs 1 cent")


def test_requirement_names_the_chain_when_the_challenge_does() -> None:
    assert requirement(challenge()).network == "tempo"
    detailed = challenge(methodDetails={"chainId": 4217})
    assert requirement(detailed).network == "eip155:4217"
    assert requirement(detailed).amount == 1000
    assert requirement(detailed).recipient == "merchant"


def test_requirement_lists_the_splits_a_charge_pays() -> None:
    split = challenge(methodDetails={"splits": [{"recipient": "partner", "amount": "100"}]})
    assert requirement(split).splits == (Split(recipient="partner", amount=100),)


def test_stripe_requirement_pays_its_network_id_on_no_chain() -> None:
    stripe = challenge(
        method="stripe",
        currency="usd",
        methodDetails={"chainId": 4217, "networkId": "profile_1"},
    )
    assert requirement(stripe).network == "stripe"
    assert requirement(stripe).recipient == "profile_1"


def test_x402_requirement_reads_the_offer_fields() -> None:
    offer = X402Challenge(
        id="x402-0",
        method="evm",
        intent="charge",
        request={
            "scheme": "exact",
            "network": "eip155:8453",
            "amount": "1000",
            "asset": TOKEN,
            "payTo": "0xpayee",
        },
        realm="example.com",
    )
    needed = requirement(offer)
    assert (needed.network, needed.asset, needed.amount, needed.recipient) == (
        "eip155:8453",
        TOKEN,
        1000,
        "0xpayee",
    )


def _x402_offer(network: str) -> X402Challenge:
    return X402Challenge(
        id="x402-0",
        method="evm",
        intent="charge",
        request={
            "scheme": "exact",
            "network": network,
            "amount": "1000",
            "asset": TOKEN,
            "payTo": "0xpayee",
        },
        realm="example.com",
    )


@pytest.mark.parametrize("network", ["eip155:08453", "eip155:+8453", "eip155: 8453"])
async def test_x402_chain_aliases_meet_the_limit_for_the_chain_the_signer_pays(
    network: str,
) -> None:
    offer = _x402_offer(network)
    assert requirement(offer).network == "eip155:8453"
    with pytest.raises(PaymentLimitExceededError) as raised:
        await check(
            offer,
            max_payment=[AssetLimit(network="eip155:8453", asset=TOKEN, amount=999)],
            authorize=None,
        )
    assert raised.value.reason == "amount"


@pytest.mark.parametrize("network", ["eip155:0", "eip155:-1", "eip155:base", "eip155:"])
def test_x402_requirement_refuses_a_network_naming_no_chain(network: str) -> None:
    with pytest.raises(PaymentLimitExceededError) as raised:
        requirement(_x402_offer(network))
    assert raised.value.reason == "asset"


def test_x402_requirement_keeps_other_networks() -> None:
    assert requirement(_x402_offer("solana:mainnet")).network == "solana:mainnet"


@pytest.mark.parametrize(
    "request_fields",
    [
        {"amount": "²"},
        {"methodDetails": {"chainId": "4217"}},
        {"methodDetails": {"chainId": True}},
        {"chainId": 1, "methodDetails": {"chainId": 4217}},
        {"methodDetails": {"splits": [{"recipient": "partner", "amount": "1000"}]}},
        {"methodDetails": {"splits": [{"amount": "1"}]}},
        {"method": "stripe"},
    ],
)
def test_requirement_refuses_what_it_cannot_check(request_fields: dict[str, Any]) -> None:
    with pytest.raises(PaymentLimitExceededError) as raised:
        requirement(challenge(**request_fields))
    assert raised.value.reason == "asset"


async def test_no_options_allow_every_payment() -> None:
    await check(challenge(intent="session"), max_payment=None, authorize=None)


@pytest.mark.parametrize(
    ("request_fields", "reason"),
    [
        ({"amount": "1001"}, "amount"),
        ({"currency": "EUR"}, "asset"),
        ({"currency": "usd"}, "asset"),
        ({"intent": "session"}, "intent"),
        ({"amount": "abc"}, "asset"),
    ],
)
async def test_max_payment_refuses(request_fields: dict[str, Any], reason: str) -> None:
    with pytest.raises(PaymentLimitExceededError) as raised:
        await check(
            challenge(**request_fields),
            max_payment=[AssetLimit(network="tempo", asset="USD", amount=1000)],
            authorize=None,
        )
    assert raised.value.reason == reason


async def test_max_payment_allows_a_payment_within_it() -> None:
    await check(
        challenge(amount="1000", currency=TOKEN.upper().replace("0X", "0x")),
        max_payment=[AssetLimit(network="tempo", asset=TOKEN, amount=1000)],
        authorize=None,
    )


async def test_authorize_sees_the_requirement_and_can_refuse() -> None:
    seen: list[tuple[Plan, Context]] = []

    async def authorize(plan: Plan, context: Context) -> None:
        seen.append((plan, context))
        if plan.requirement.recipient != "merchant":
            raise ValueError("recipient not allowed")

    await check(challenge(), max_payment=None, authorize=authorize)
    with pytest.raises(ValueError, match="recipient"):
        await check(challenge(recipient="stranger"), max_payment=None, authorize=authorize)
    assert seen[0][0].requirement.amount == 1000
    assert seen[0][1].challenge.description == "Costs 1 cent"


async def test_authorize_only_refusals_name_authorize() -> None:
    with pytest.raises(PaymentLimitExceededError) as raised:
        await check(challenge(amount="x"), max_payment=None, authorize=lambda plan, context: None)
    copy = pickle.loads(pickle.dumps(raised.value))
    assert (copy.limit, str(copy)) == ("authorize", str(raised.value))
    assert "authorize" in str(copy)


async def test_an_expired_challenge_is_never_authorized() -> None:
    expired = Challenge(
        id="ch",
        method="tempo",
        intent="charge",
        request={"amount": "1", "currency": "USD"},
        expires="2020-01-01T00:00:00Z",
    )
    with pytest.raises(PaymentExpiredError):
        await check(expired, max_payment=None, authorize=lambda plan, context: None)


class Model(BaseModel):
    """Accepts any request or payload."""

    model_config = ConfigDict(extra="allow")


class Server(httpx.AsyncBaseTransport):
    """Answers with the given responses in order."""

    def __init__(self, *responses: httpx.Response) -> None:
        self.responses = list(responses)
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.responses.pop(0)


def offer(*challenges: Challenge) -> httpx.Response:
    return httpx.Response(
        402,
        headers=[("www-authenticate", c.to_www_authenticate("example.com")) for c in challenges],
    )


def tempo_client() -> tuple[ClientMethod, AsyncMock]:
    paid = AsyncMock()

    async def create(params: CredentialParams) -> str:
        await paid(params.challenge)
        return Credential(challenge=params.challenge.to_echo(), payload={}).to_authorization()

    method = Method(name="tempo", intent="charge", request_model=Model, payload_model=Model)
    return ClientMethod(method=method, create_credential=create), paid


LIMIT = [AssetLimit(network="tempo", asset="USD", amount=1000)]


@pytest.mark.parametrize(
    ("refused_fields", "reason"),
    [({"amount": "5000"}, "amount"), ({"currency": "EUR"}, "asset")],
    ids=["amount", "asset"],
)
async def test_transport_refuses_the_first_offer_over_max_payment(
    refused_fields: dict[str, Any], reason: str
) -> None:
    # As mppx does: the selected offer is refused rather than paying a later one it allows.
    method, paid = tempo_client()
    over, within = challenge(id="over", **refused_fields), challenge(id="within")
    server = Server(offer(over, within), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentLimitExceededError) as refused:
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert (refused.value.limit, refused.value.reason) == ("max_payment", reason)
    paid.assert_not_awaited()
    assert len(server.requests) == 1


async def test_transport_pays_the_first_offer_when_max_payment_allows_it() -> None:
    method, paid = tempo_client()
    within, over = challenge(id="within"), challenge(id="over", amount="5000")
    server = Server(offer(within, over), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert response.status_code == 200
    assert [call.args[0].id for call in paid.await_args_list] == ["within"]


async def test_transport_refuses_the_first_offer_authorize_refuses() -> None:
    method, paid = tempo_client()

    def authorize(plan: Plan, context: Context) -> None:
        if context.challenge.id == "refused":
            raise PaymentLimitExceededError("amount", limit="authorize")

    server = Server(offer(challenge(id="refused"), challenge(id="allowed")), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method], inner=server, authorize=authorize, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentLimitExceededError):
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    paid.assert_not_awaited()


def fee_client(
    fees: dict[str, int | Exception | list[int | Exception]],
) -> tuple[ClientMethod, AsyncMock, list[str]]:
    """A client method that quotes each challenge's fee from fees, by challenge ID: a list
    gives each quote in turn."""
    method, paid = tempo_client()
    quoted: list[str] = []

    async def spending_fee(challenge: Challenge, request: Any) -> int:
        quoted.append(challenge.id)
        fee = fees.get(challenge.id, 0)
        if isinstance(fee, list):
            fee = fee.pop(0)
        if isinstance(fee, Exception):
            raise fee
        return fee

    return replace(method, spending_fee=spending_fee), paid, quoted


async def raise_zone_fee(challenge: Challenge) -> None:
    """Pay the challenge with ID ``zone`` with a fee 1 larger than the one counted."""
    if challenge.id == "zone":
        limit = fee_limit(challenge)
        assert limit is not None
        await limit.check(limit.fee + 1)


async def test_transport_refuses_the_first_offer_its_fee_takes_over_max_payment() -> None:
    method, paid, quoted = fee_client({"zone": 5})
    server = Server(offer(challenge(id="zone"), challenge(id="direct")), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentLimitExceededError) as refused:
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert refused.value.reason == "amount"
    paid.assert_not_awaited()
    # Only the selected offer is quoted.
    assert quoted == ["zone"]


async def test_transport_refuses_an_offer_after_a_foreign_realm_proof_its_fee_takes_over() -> None:
    # The zero-amount proof for another realm is skipped, so the offer paid is the one checked.
    # A second quote fails the test rather than quoting the same 402 again without end.
    method, paid, quoted = fee_client({"zone": [5, AssertionError("quoted again")]})
    proof = challenge(id="proof", amount="0")
    server = Server(
        httpx.Response(
            402,
            headers=[
                ("www-authenticate", proof.to_www_authenticate("elsewhere.example")),
                ("www-authenticate", challenge(id="zone").to_www_authenticate("example.com")),
            ],
        ),
        httpx.Response(200),
    )
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    request = httpx.Request("GET", "https://example.com")
    with pytest.raises(PaymentLimitExceededError) as refused:
        await transport.handle_async_request(request)
    assert refused.value.reason == "amount"
    paid.assert_not_awaited()
    assert quoted == ["zone"]
    assert len(server.requests) == 1


class TrackedStream(httpx.AsyncByteStream):
    """A 402 body that records when its connection is released."""

    def __init__(self) -> None:
        self.closed = False

    async def __aiter__(self):  # type: ignore[override]
        yield b"payment required"

    async def aclose(self) -> None:
        self.closed = True


async def test_transport_releases_the_402_before_quoting_a_fee() -> None:
    # A quote may share the transport's connection pool, so the 402 holds no connection.
    method, paid, _ = fee_client({})
    stream = TrackedStream()
    open_at_quote: list[bool] = []
    quote = method.spending_fee
    assert quote is not None

    async def spending_fee(challenge: Challenge, request: Any) -> int:
        open_at_quote.append(not stream.closed)
        return await quote(challenge, request)

    first = offer(challenge(id="zone"))
    server = Server(httpx.Response(402, headers=first.headers, stream=stream), httpx.Response(200))
    transport = PaymentTransport(
        methods=[replace(method, spending_fee=spending_fee)],
        inner=server,
        max_payment=LIMIT,
        allowed_origins=ANY_ORIGIN,
    )
    response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert response.status_code == 200
    assert open_at_quote and not any(open_at_quote)
    paid.assert_awaited_once()


def test_transport_releases_the_402_before_quoting_a_fee_under_trio() -> None:
    trio = pytest.importorskip("trio")
    method, paid, _ = fee_client({})
    stream = TrackedStream()
    open_at_quote: list[bool] = []
    quote = method.spending_fee
    assert quote is not None

    async def spending_fee(challenge: Challenge, request: Any) -> int:
        open_at_quote.append(not stream.closed)
        return await quote(challenge, request)

    first = offer(challenge(id="zone"))
    server = Server(httpx.Response(402, headers=first.headers, stream=stream), httpx.Response(200))
    transport = PaymentTransport(
        methods=[replace(method, spending_fee=spending_fee)],
        inner=server,
        max_payment=LIMIT,
        allowed_origins=ANY_ORIGIN,
    )

    async def main() -> httpx.Response:
        return await transport.handle_async_request(httpx.Request("GET", "https://example.com"))

    response = trio.run(main)
    assert response.status_code == 200
    assert open_at_quote and not any(open_at_quote)
    paid.assert_awaited_once()


async def test_transport_returns_a_readable_402_after_a_fee_refusal_on_retry() -> None:
    # The 402 buffered for the quote stays readable when it is the final answer.
    method, _, _ = fee_client({"zone": 5})
    server = Server(
        offer(challenge(id="direct")),
        httpx.Response(
            402,
            headers=offer(challenge(id="zone")).headers,
            stream=httpx.ByteStream(b"no"),
        ),
    )
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert response.status_code == 402
    assert await response.aread() in (b"no", b"")


async def test_transport_refuses_when_every_offer_fee_takes_it_over_max_payment() -> None:
    method, paid, _ = fee_client({"zone": 5})
    server = Server(offer(challenge(id="zone")))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentLimitExceededError) as refused:
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert refused.value.reason == "amount"
    paid.assert_not_awaited()


async def test_transport_refuses_when_a_fee_quoted_on_payment_is_over() -> None:
    # The quote fails while offers are selected, so the offer is quoted again when paid.
    method, paid, quoted = fee_client({"zone": [RuntimeError("fee unavailable"), 5]})
    server = Server(offer(challenge(id="zone"), challenge(id="direct")), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentLimitExceededError):
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    paid.assert_not_awaited()
    assert quoted == ["zone", "zone"]


@pytest.mark.parametrize("later", [True, False])
async def test_transport_refuses_when_a_fee_rises_while_paid(later: bool) -> None:
    # The method's fee rose after it was counted, and max_payment refuses the larger one:
    # the refusal is reported, whether or not a later offer exists.
    method, paid, _ = fee_client({})
    paid.side_effect = raise_zone_fee
    offers = [challenge(id="zone"), challenge(id="direct")] if later else [challenge(id="zone")]
    server = Server(offer(*offers), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentLimitExceededError):
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert [call.args[0].id for call in paid.await_args_list] == ["zone"]
    assert len(server.requests) == 1


async def test_transport_refuses_when_a_fee_rises_while_paid_and_the_order_changes() -> None:
    # The refusal stands when the 402 is answered again with another offer ordered first.
    method, paid, _ = fee_client({})
    paid.side_effect = raise_zone_fee
    orders = 0

    def order(candidates: Sequence[ChallengeCandidate]) -> list[ChallengeCandidate]:
        nonlocal orders
        orders += 1
        return list(candidates) if orders == 1 else list(reversed(candidates))

    server = Server(offer(challenge(id="zone"), challenge(id="direct")), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method],
        inner=server,
        max_payment=LIMIT,
        order_challenges=order,
        allowed_origins=ANY_ORIGIN,
    )
    with pytest.raises(PaymentLimitExceededError):
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert [call.args[0].id for call in paid.await_args_list] == ["zone"]
    assert len(server.requests) == 1


async def test_transport_returns_a_readable_402_when_a_fee_refuses_a_paid_retry() -> None:
    method, paid, _ = fee_client({})
    paid.side_effect = raise_zone_fee
    streamed = offer(challenge(id="zone"))
    streamed = httpx.Response(402, headers=streamed.headers, stream=Stream())
    server = Server(offer(challenge(id="first")), streamed)
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    # After a paid retry, the 402 is the server's answer, readable once its offer is refused.
    assert response.status_code == 402
    assert await response.aread() == b""
    assert [call.args[0].id for call in paid.await_args_list] == ["first", "zone"]


@pytest.mark.parametrize("max_payment", [LIMIT, None])
async def test_transport_raises_a_limit_refusal_a_method_raises(
    max_payment: list[AssetLimit] | None,
) -> None:
    # Only the transport's own fee check moves to the next offer: a method's own refusal is
    # raised, after one attempt, whatever the spending options.
    method, paid, _ = fee_client({})
    paid.side_effect = PaymentLimitExceededError("amount")
    server = Server(offer(challenge(id="zone"), challenge(id="direct")), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=max_payment, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentLimitExceededError):
        await asyncio.wait_for(
            transport.handle_async_request(httpx.Request("GET", "https://example.com")), 5
        )
    assert [call.args[0].id for call in paid.await_args_list] == ["zone"]


async def test_transport_raises_a_limit_refusal_a_fee_quote_raises() -> None:
    # A quote's own refusal is reported when the offer is paid, not taken for max_payment's.
    method, paid, _ = fee_client({"zone": PaymentLimitExceededError("amount")})
    server = Server(offer(challenge(id="zone"), challenge(id="direct")), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentLimitExceededError):
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    paid.assert_not_awaited()


async def test_transport_refuses_when_a_payment_it_joined_is_refused() -> None:
    # Two requests pay the same Challenge through one signing, started by the first: its fee
    # rose over the first's max_payment, and over the one that joined's, so both refuse.
    method, paid, _ = fee_client({})
    signing: list[asyncio.Task[None]] = []
    joined = asyncio.Event()

    async def create(challenge: Challenge) -> None:
        if challenge.id != "zone":
            return
        if not signing:

            async def sign() -> None:
                await joined.wait()
                await raise_zone_fee(challenge)

            signing.append(asyncio.create_task(sign()))
        else:
            joined.set()
        await signing[0]

    paid.side_effect = create
    first = PaymentTransport(
        methods=[method],
        inner=Server(offer(challenge(id="zone"))),
        max_payment=LIMIT,
        allowed_origins=ANY_ORIGIN,
    )
    second = PaymentTransport(
        methods=[method],
        inner=Server(offer(challenge(id="zone"), challenge(id="direct")), httpx.Response(200)),
        max_payment=LIMIT,
        allowed_origins=ANY_ORIGIN,
    )
    refused, joined_refused = await asyncio.wait_for(
        asyncio.gather(
            first.handle_async_request(httpx.Request("GET", "https://example.com")),
            second.handle_async_request(httpx.Request("GET", "https://example.com")),
            return_exceptions=True,
        ),
        5,
    )
    assert isinstance(refused, PaymentLimitExceededError)
    assert isinstance(joined_refused, PaymentLimitExceededError)
    assert [call.args[0].id for call in paid.await_args_list] == ["zone", "zone"]


async def test_transport_pays_again_when_a_payment_it_joined_is_refused_under_a_lower_limit() -> (
    None
):
    # The fee rose over the max_payment of the request that started the signing, but not over
    # this one's: it pays the same offer again rather than the next one.
    method, paid, _ = fee_client({})
    signing: list[asyncio.Task[None]] = []
    joined = asyncio.Event()

    async def create(challenge: Challenge) -> None:
        if signing and signing[0].done():
            return  # Paid afresh, no fee rise.
        if not signing:

            async def sign() -> None:
                await joined.wait()
                await raise_zone_fee(challenge)

            signing.append(asyncio.create_task(sign()))
        else:
            joined.set()
        await signing[0]

    paid.side_effect = create
    asked = AsyncMock(return_value=True)
    first = PaymentTransport(
        methods=[method],
        inner=Server(offer(challenge(id="zone"))),
        max_payment=LIMIT,
        allowed_origins=ANY_ORIGIN,
    )
    second = PaymentTransport(
        methods=[method],
        inner=Server(offer(challenge(id="zone"), challenge(id="direct")), httpx.Response(200)),
        max_payment=[AssetLimit(network="tempo", asset="USD", amount=1001)],
        on_challenge=asked,
        allowed_origins=ANY_ORIGIN,
    )
    refused, response = await asyncio.wait_for(
        asyncio.gather(
            first.handle_async_request(httpx.Request("GET", "https://example.com")),
            second.handle_async_request(httpx.Request("GET", "https://example.com")),
            return_exceptions=True,
        ),
        5,
    )
    assert isinstance(refused, PaymentLimitExceededError)
    assert isinstance(response, httpx.Response)
    assert response.status_code == 200
    assert [call.args[0].id for call in paid.await_args_list] == ["zone", "zone", "zone"]
    # The hook is asked before each new credential, the one paid again included.
    assert [call.args[0].id for call in asked.await_args_list] == ["zone", "zone"]


async def test_transport_raises_a_fee_refusal_the_authorize_hook_raises() -> None:
    # A hook's refusal is raised, even one another transport's fee check raised for an offer
    # with the same Challenge ID.
    method, paid, _ = fee_client({})

    def authorize(plan: Plan, context: Context) -> None:
        if context.challenge.id == "zone":
            refused = _FeeRefusedError("amount")
            refused.challenge_id = "zone"
            raise refused

    server = Server(offer(challenge(id="zone"), challenge(id="direct")), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method],
        inner=server,
        max_payment=LIMIT,
        authorize=authorize,
        allowed_origins=ANY_ORIGIN,
    )
    with pytest.raises(PaymentLimitExceededError):
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    paid.assert_not_awaited()


def joined_refusal(challenge: Challenge) -> _FeeRefusedError:
    """The refusal of a signing this request joined, under the starter's max_payment."""
    refused = _FeeRefusedError("amount")
    refused.challenge_id = challenge.id
    refused.fee = 1
    refused.owner = object()
    return refused


@pytest.mark.parametrize(
    "options",
    [{}, {"authorize": lambda plan, context: None}, {"max_payment": None}],
    ids=["none", "authorize", "no-max-payment"],
)
async def test_transport_pays_again_when_a_payment_it_joined_is_refused_with_no_limit(
    options: dict[str, Any],
) -> None:
    # Its own options allow any fee, so it pays the same offer again rather than raise.
    method, paid, _ = fee_client({})
    refusals = [joined_refusal(challenge(id="zone"))]

    async def create(challenge: Challenge) -> None:
        if refusals:
            raise refusals.pop()

    paid.side_effect = create
    server = Server(offer(challenge(id="zone")), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method], inner=server, **options, allowed_origins=ANY_ORIGIN
    )
    response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert response.status_code == 200
    assert [call.args[0].id for call in paid.await_args_list] == ["zone", "zone"]


async def test_transport_raises_a_joined_refusal_again_with_no_limit() -> None:
    # Paid again once: a second joined refusal is raised.
    method, paid, _ = fee_client({})
    paid.side_effect = lambda challenge: (_ for _ in ()).throw(joined_refusal(challenge))
    server = Server(offer(challenge(id="zone")), httpx.Response(200))
    transport = PaymentTransport(methods=[method], inner=server, allowed_origins=ANY_ORIGIN)
    with pytest.raises(PaymentLimitExceededError):
        await asyncio.wait_for(
            transport.handle_async_request(httpx.Request("GET", "https://example.com")), 5
        )
    assert [call.args[0].id for call in paid.await_args_list] == ["zone", "zone"]


async def test_transport_returns_a_readable_402_when_a_joined_offer_is_refused_again() -> None:
    # Paid again after a joined refusal, the offer's fresh quote is over: after a paid retry,
    # the 402 is the server's answer, readable once its offer is refused.
    method, paid, _ = fee_client({"zone": [0, 5]})
    refusals = [joined_refusal(challenge(id="zone"))]

    async def create(challenge: Challenge) -> None:
        if challenge.id == "zone" and refusals:
            raise refusals.pop()

    paid.side_effect = create
    streamed = offer(challenge(id="zone"))
    streamed = httpx.Response(402, headers=streamed.headers, stream=Stream())
    server = Server(offer(challenge(id="first")), streamed)
    limit = [AssetLimit(network="tempo", asset="USD", amount=1001)]
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=limit, allowed_origins=ANY_ORIGIN
    )
    response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert response.status_code == 402
    assert await response.aread() == b""
    assert [call.args[0].id for call in paid.await_args_list] == ["first", "zone"]


async def test_transport_pays_the_selected_method_offer_again_once_after_a_joined_refusal() -> None:
    # Two methods offered under one Challenge ID: the selected one's joined refusal is paid
    # again once, and a second refusal is raised rather than paying the other method's offer.
    tempo, tempo_paid, _ = fee_client({})
    other, other_paid, _ = fee_client({})
    other = replace(other, method=replace(other.method, name="other"))
    tempo_paid.side_effect = lambda challenge: (_ for _ in ()).throw(joined_refusal(challenge))
    refusals = [joined_refusal(challenge(id="zone"))]

    async def create(challenge: Challenge) -> None:
        if refusals:
            raise refusals.pop()

    other_paid.side_effect = create
    server = Server(
        offer(challenge(id="zone"), challenge(id="zone", method="other")), httpx.Response(200)
    )
    # Each allows the amount plus the refused fee.
    limits = [
        AssetLimit(network=network, asset="USD", amount=1001) for network in ["tempo", "other"]
    ]
    transport = PaymentTransport(
        methods=[tempo, other], inner=server, max_payment=limits, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentLimitExceededError):
        await asyncio.wait_for(
            transport.handle_async_request(httpx.Request("GET", "https://example.com")), 5
        )
    assert len(tempo_paid.await_args_list) == 2
    other_paid.assert_not_awaited()


async def test_transport_reports_a_negative_fee_quoted_while_offers_are_selected() -> None:
    method, paid, quoted = fee_client({"zone": -1})
    server = Server(offer(challenge(id="zone"), challenge(id="direct")))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    failed: list[Any] = []
    transport.on(PAYMENT_FAILED, failed.append)
    with pytest.raises(ValueError, match="negative fee"):
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    paid.assert_not_awaited()
    # Quoted again when paid, where the failure is reported.
    assert quoted == ["zone", "zone"]
    assert len(failed) == 1


async def test_transport_reports_a_fee_quote_that_fails() -> None:
    method, paid, quoted = fee_client({"zone": RuntimeError("fee unavailable")})
    server = Server(offer(challenge(id="zone"), challenge(id="direct")))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(RuntimeError, match="fee unavailable"):
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    paid.assert_not_awaited()
    assert quoted == ["zone", "zone"]


@pytest.mark.parametrize(
    ("url", "options"),
    [
        ("http://example.com", {"require_https": True}),
        ("https://example.com", {"allowed_origins": ["https://other.example"]}),
    ],
)
async def test_transport_quotes_no_fee_for_a_request_it_refuses_to_pay(
    url: str, options: dict[str, Any]
) -> None:
    method, paid, quoted = fee_client({"zone": 1})
    server = Server(offer(challenge(id="zone")))
    options.setdefault("allowed_origins", ANY_ORIGIN)
    transport = PaymentTransport(methods=[method], inner=server, max_payment=LIMIT, **options)
    with pytest.raises(PaymentError):
        await transport.handle_async_request(httpx.Request("GET", url))
    paid.assert_not_awaited()
    assert quoted == []


async def test_transport_refuses_when_no_offer_is_allowed() -> None:
    method, paid = tempo_client()
    server = Server(offer(challenge(amount="5000")))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentLimitExceededError):
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    paid.assert_not_awaited()


async def test_transport_raises_for_an_expired_challenge() -> None:
    method, paid = tempo_client()
    authorize = AsyncMock()
    server = Server(offer(challenge(expires="2020-01-01T00:00:00Z")))
    transport = PaymentTransport(
        methods=[method], inner=server, authorize=authorize, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentExpiredError):
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    authorize.assert_not_awaited()
    paid.assert_not_awaited()


async def test_transport_returns_a_final_402_after_a_paid_retry() -> None:
    method, paid = tempo_client()
    authorize = AsyncMock()
    server = Server(offer(challenge(id="first")), offer(challenge(id="second", amount="5000")))
    transport = PaymentTransport(
        methods=[method],
        inner=server,
        max_payment=LIMIT,
        authorize=authorize,
        allowed_origins=ANY_ORIGIN,
    )
    response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert response.status_code == 402
    assert authorize.await_count == 1
    assert paid.await_count == 1


async def test_authorize_runs_after_the_402_is_released() -> None:
    method, _ = tempo_client()
    closed: list[bool] = []
    stream = Stream()

    def authorize(plan: Plan, context: Context) -> None:
        closed.append(stream.closed)

    server = Server(
        httpx.Response(
            402,
            headers={"www-authenticate": challenge().to_www_authenticate("example.com")},
            stream=stream,
        ),
        httpx.Response(200),
    )
    transport = PaymentTransport(
        methods=[method], inner=server, authorize=authorize, allowed_origins=ANY_ORIGIN
    )
    await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert closed == [True]


def test_requirement_reads_an_empty_split_list_as_unsplit() -> None:
    # Spend caps read ``splits: []`` as unsplit (the Tempo signer refuses to pay it).
    assert requirement(challenge(methodDetails={"splits": []})).splits == ()
    # Even at a zero amount, where any listed split would leave the recipient nothing.
    zero = challenge(amount="0", methodDetails={"splits": []})
    assert requirement(zero) == requirement(challenge(amount="0"))


async def test_transport_pays_an_only_offer_with_an_empty_split_list() -> None:
    method, paid = tempo_client()
    unsplit = challenge(id="unsplit", methodDetails={"splits": []})
    server = Server(offer(unsplit), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert response.status_code == 200
    assert [call.args[0].id for call in paid.await_args_list] == ["unsplit"]


def test_stripe_requirement_lists_no_splits() -> None:
    # The Stripe token pays the whole amount to ``networkId``, whatever splits the request lists.
    stripe = challenge(
        method="stripe",
        currency="usd",
        methodDetails={"networkId": "profile_1", "splits": [{"recipient": "a", "amount": "1"}]},
    )
    assert (requirement(stripe).recipient, requirement(stripe).splits) == ("profile_1", ())


def test_requirement_refuses_an_amount_longer_than_a_uint256() -> None:
    with pytest.raises(PaymentLimitExceededError) as raised:
        requirement(challenge(amount="1" * 4301))
    assert raised.value.reason == "asset"
    with pytest.raises(PaymentLimitExceededError):
        requirement(challenge(methodDetails={"splits": [{"recipient": "a", "amount": "1" * 79}]}))


def test_requirement_reads_zero_padded_amounts_as_the_signer_does() -> None:
    padded = challenge(
        amount="0" * 100 + "1000",
        methodDetails={"splits": [{"recipient": "a", "amount": "0" * 100 + "1"}]},
    )
    assert (requirement(padded).amount, requirement(padded).splits[0].amount) == (1000, 1)


def test_requirement_refuses_a_padded_amount_the_signer_cannot_parse() -> None:
    with pytest.raises(PaymentLimitExceededError) as raised:
        requirement(challenge(amount="0" * 5000 + "1"))
    assert raised.value.reason == "asset"


async def test_transport_refuses_an_offer_with_an_unparseable_padded_amount() -> None:
    method, paid = tempo_client()
    padded = challenge(id="padded", amount="0" * 5000 + "1")
    within = challenge(id="within")
    server = Server(offer(padded, within), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentLimitExceededError) as refused:
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert refused.value.reason == "asset"
    paid.assert_not_awaited()


async def test_transport_skips_an_offer_with_an_oversized_amount() -> None:
    method, paid = tempo_client()
    within = challenge(id="within")
    oversized = challenge(id="oversized", amount="1" * 4301)
    server = Server(offer(within, oversized), httpx.Response(200))
    transport = PaymentTransport(
        methods=[method], inner=server, max_payment=LIMIT, allowed_origins=ANY_ORIGIN
    )
    response = await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    assert response.status_code == 200
    assert [call.args[0].id for call in paid.await_args_list] == ["within"]


async def test_transport_raises_what_authorize_raises() -> None:
    method, paid = tempo_client()

    def authorize(plan: Plan, context: Context) -> None:
        raise PaymentExpiredError("refused by the hook")

    server = Server(offer(challenge()))
    transport = PaymentTransport(
        methods=[method], inner=server, authorize=authorize, allowed_origins=ANY_ORIGIN
    )
    with pytest.raises(PaymentExpiredError, match="refused by the hook"):
        await transport.handle_async_request(httpx.Request("GET", "https://example.com"))
    paid.assert_not_awaited()


class Stream(httpx.AsyncByteStream):
    def __init__(self) -> None:
        self.closed = False

    async def __aiter__(self):  # noqa: ANN204
        yield b""

    async def aclose(self) -> None:
        self.closed = True
