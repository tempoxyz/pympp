"""ServerMethod(credential_grace_ms=): an expiry grace for custom methods (mppx)."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict

from mpp import Challenge, Credential, Receipt, _b64_decode
from mpp import _credential_expiry as expiry
from mpp._canonical import canonical_b64url
from mpp.errors import CredentialReplayedError, InvalidChallengeError, PaymentExpiredError
from mpp.methods import Method
from mpp.server import (
    Mpp,
    PaymentRequired,
    PaymentVerified,
    ServerMethod,
    Validation,
    VerifyContext,
)
from mpp.server.method import ValidateContext
from tests import challenge, challenges, http_request

MARK = "_mppx_expiry_grace"
REALM = "test.example.com"
SECRET = "credential-grace-secret-key-of-32-bytes"
PROBLEMS = "https://paymentauth.org/problems/"


class _Request(BaseModel):
    amount: str
    currency: str = "usd"


class _ScopedRequest(_Request):
    model_config = ConfigDict(extra="allow")


class _Payload(BaseModel):
    hash: str


class Clock:
    """Moves the clock the expiry checks read; issued Challenges expire a minute after its start."""

    def __init__(self) -> None:
        self.start = datetime.now(UTC)
        self.expires = (self.start + timedelta(minutes=1)).isoformat()
        self.ms: float = 0

    def after_expiry(self, ms: float) -> None:
        self.ms = 60_000 + ms


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    real = expiry.is_expired

    def is_expired(expires: datetime, now: datetime, grace: float = 0.0) -> bool:
        return real(expires, clock.start + timedelta(milliseconds=clock.ms), grace)

    monkeypatch.setattr(expiry, "is_expired", is_expired)
    return clock


class Deposit:
    """A push method: the payer sends the payment, then presents its transaction hash."""

    def __init__(self, grace_ms: int | None = None, *, used: set[str] | None = None) -> None:
        self.validated: list[str] = []
        self.broadcasts: list[str] = []
        self.used = used if used is not None else set[str]()
        options: dict[str, Any] = {} if grace_ms is None else {"credential_grace_ms": grace_ms}
        self.method = ServerMethod(
            method=Method(
                name="deposit", intent="charge", request_model=_Request, payload_model=_Payload
            ),
            validate=self.validate,
            broadcast=self.broadcast,
            **options,
        )

    async def validate(self, context: ValidateContext) -> Validation:
        payload: Any = context.credential.payload
        self.validated.append(payload.hash)
        return Validation(
            credential=context.credential,
            details={},
            intent="charge",
            request=context.request,
        )

    async def broadcast(self, context: VerifyContext) -> Receipt:
        payload: Any = context.credential.payload
        if payload.hash in self.used:
            raise CredentialReplayedError()
        self.used.add(payload.hash)
        self.broadcasts.append(payload.hash)
        return Receipt.success(payload.hash, method="deposit")


def server(*deposits: Deposit) -> Mpp:
    return Mpp(methods=[d.method for d in deposits], realm=REALM, secret_key=SECRET)


def options(clock: Clock) -> dict[str, Any]:
    return {"amount": "1", "expires": clock.expires}


def present(issued: Challenge, payload: Any = None) -> str:
    credential = Credential(challenge=issued.to_echo(), payload=payload or {"hash": "tx-1"})
    return credential.to_authorization()


async def issue(deposit: Deposit, clock: Clock) -> Challenge:
    return challenge(await server(deposit).charge(**options(clock))(http_request()))


async def pay(deposit: Deposit, clock: Clock, authorization: str) -> Any:
    return await server(deposit).charge(**options(clock))(http_request(authorization))


def problem(result: Any) -> str:
    assert isinstance(result, PaymentRequired)
    return json.loads(result.challenge.body or b"")["type"].removeprefix(PROBLEMS)


@pytest.mark.parametrize("grace_ms", [None, 0])
async def test_without_a_grace_an_expired_credential_is_rejected_first(
    clock: Clock, grace_ms: int | None
) -> None:
    deposit = Deposit(grace_ms)
    issued = await issue(deposit, clock)
    assert MARK not in (issued.opaque or {})
    clock.after_expiry(0)
    assert problem(await pay(deposit, clock, present(issued))) == "payment-expired"
    assert deposit.validated == deposit.broadcasts == []


async def test_a_credential_is_accepted_until_the_grace_ends(clock: Clock) -> None:
    deposit = Deposit(30_000)
    issued = await issue(deposit, clock)
    assert issued.opaque is not None and issued.opaque[MARK] == "ms=30000"

    clock.after_expiry(29_999)
    assert isinstance(await pay(deposit, clock, present(issued)), PaymentVerified)
    assert deposit.validated == deposit.broadcasts == ["tx-1"]

    clock.after_expiry(30_000)
    late = await pay(deposit, clock, present(issued, {"hash": "tx-2"}))
    assert problem(late) == "payment-expired"
    assert deposit.broadcasts == ["tx-1"]


async def test_an_invalid_payload_within_the_grace_is_reported_as_one(clock: Clock) -> None:
    deposit = Deposit(30_000)
    authorization = present(await issue(deposit, clock), {"other": "field"})
    clock.after_expiry(1)
    assert problem(await pay(deposit, clock, authorization)) == "invalid-payload"
    clock.after_expiry(30_000)
    assert problem(await pay(deposit, clock, authorization)) == "payment-expired"


@pytest.mark.parametrize(("issued_ms", "now_ms"), [(30_000, 90_000), (90_000, 30_000)])
async def test_changing_the_option_only_shortens_an_issued_grace(
    clock: Clock, issued_ms: int, now_ms: int
) -> None:
    issued = await issue(Deposit(issued_ms), clock)
    deposit = Deposit(now_ms)
    clock.after_expiry(29_999)
    assert isinstance(await pay(deposit, clock, present(issued)), PaymentVerified)
    clock.after_expiry(30_000)
    assert problem(await pay(deposit, clock, present(issued))) == "payment-expired"


async def test_removing_the_option_ends_the_grace(clock: Clock) -> None:
    issued = await issue(Deposit(30_000), clock)
    clock.after_expiry(1)
    assert problem(await pay(Deposit(), clock, present(issued))) == "payment-expired"


async def test_a_challenge_issued_without_the_option_gets_no_grace(clock: Clock) -> None:
    issued = await issue(Deposit(), clock)
    deposit = Deposit(30_000)
    clock.after_expiry(1)
    assert problem(await pay(deposit, clock, present(issued))) == "payment-expired"

    # Adding the mark breaks the Challenge's HMAC.
    echo = issued.to_echo()
    opaque = _b64_decode(echo.opaque) if echo.opaque else {}
    marked = replace(echo, opaque=canonical_b64url({**opaque, MARK: "ms=30000"}))
    forged = Credential(challenge=marked, payload={"hash": "tx-1"}).to_authorization()
    assert problem(await pay(deposit, clock, forged)) == "invalid-challenge"
    assert deposit.validated == []


@pytest.mark.parametrize(
    "mark", ["1", "2", "ms=", "ms=-1", "ms=1.5", "ms=٣٠", "ms=30000\n", "30000"]
)
async def test_other_marks_give_a_custom_method_no_grace(clock: Clock, mark: str) -> None:
    deposit = Deposit(30_000)
    issued = Challenge.create(
        secret_key=SECRET,
        realm=REALM,
        method="deposit",
        intent="charge",
        request={"amount": "1", "currency": "usd"},
        expires=clock.expires,
        meta={MARK: mark},
    )
    clock.after_expiry(1)
    with pytest.raises(PaymentExpiredError):
        await server(deposit).broadcast_credential(present(issued))


async def test_a_route_cannot_set_the_mark_in_its_own_metadata(clock: Clock) -> None:
    route = {**options(clock), "meta": {"order": "1", MARK: "ms=90000"}}
    plain = challenge(await server(Deposit()).charge(**route)(http_request()))
    assert plain.opaque is not None and MARK not in plain.opaque
    graced = challenge(await server(Deposit(30_000)).charge(**route)(http_request()))
    assert graced.opaque is not None
    assert (graced.opaque["order"], graced.opaque[MARK]) == ("1", "ms=30000")


async def test_standalone_validation_and_broadcast_give_the_grace(clock: Clock) -> None:
    deposit = Deposit(30_000)
    authorization = present(await issue(deposit, clock))
    mpp = server(deposit)
    clock.after_expiry(29_999)
    await mpp.validate_credential(authorization)
    await mpp.broadcast_credential(authorization)
    assert deposit.broadcasts == ["tx-1"]
    clock.after_expiry(30_000)
    with pytest.raises(PaymentExpiredError):
        await mpp.validate_credential(authorization)


@pytest.mark.parametrize("order", [(10_000, 90_000), (90_000, 10_000)])
@pytest.mark.parametrize("with_request", [False, True])
async def test_standalone_broadcast_picks_the_copy_that_issued_the_grace(
    clock: Clock, order: tuple[int, int], with_request: bool
) -> None:
    # Copies of one configuration share their hooks, so any of them settles alike.
    deposit = Deposit(90_000)
    authorization = present(await issue(deposit, clock))
    copies = [replace(deposit.method, credential_grace_ms=grace) for grace in order]
    mpp = Mpp(methods=copies, realm=REALM, secret_key=SECRET)
    clock.after_expiry(60_000)
    request = {"amount": "1", "currency": "usd"} if with_request else None
    await mpp.broadcast_credential(authorization, request=request)
    assert deposit.broadcasts == ["tx-1"]


@pytest.mark.parametrize("other", ["b", None])
async def test_standalone_broadcast_picks_the_scope_before_the_grace(
    clock: Clock, other: str | None
) -> None:
    # Copies that share their hooks but derive another scope; the issuer's grace was lowered.
    deposit = Deposit(60_000)

    def scoped(scope: str | None, grace_ms: int) -> ServerMethod:
        return replace(
            deposit.method,
            method=Method(
                name="deposit",
                intent="charge",
                request_model=_ScopedRequest,
                payload_model=_Payload,
            ),
            resolve_request=lambda context: (
                {**context.request, "_mppx_scope": scope} if scope else context.request
            ),
            credential_grace_ms=grace_ms,
        )

    before = Mpp(methods=scoped("a", 60_000), realm=REALM, secret_key=SECRET)
    issued = challenge(await before.charge(**options(clock))(http_request()))
    after = Mpp(
        methods=[scoped(other, 50_000), scoped("a", 10_000)], realm=REALM, secret_key=SECRET
    )
    await after.broadcast_credential(present(issued), request={"amount": "1"})
    assert deposit.broadcasts == ["tx-1"]
    # Only the issuer's lowered grace counts, though the other copy gives a longer one.
    clock.after_expiry(20_000)
    with pytest.raises(PaymentExpiredError):
        await after.validate_credential(present(issued), request={"amount": "1"})


@pytest.mark.parametrize(("first_ms", "second_ms"), [(0, 30_000), (30_000, 0), (10_000, 50_000)])
async def test_standalone_broadcast_never_guesses_between_separate_methods(
    clock: Clock, first_ms: int, second_ms: int
) -> None:
    # Separately configured methods may keep separate records of used payments, so their graces
    # don't tell them apart.
    first, second = Deposit(first_ms), Deposit(second_ms)
    authorization = present(await issue(second, clock))
    for request in (None, {"amount": "1"}):
        with pytest.raises(InvalidChallengeError, match="several configured methods"):
            await server(first, second).broadcast_credential(authorization, request=request)
    assert first.broadcasts == second.broadcasts == []


async def test_standalone_broadcast_picks_the_named_currency_before_the_grace(
    clock: Clock,
) -> None:
    deposit = Deposit(60_000)
    authorization = present(await issue(deposit, clock))
    copies = [
        replace(deposit.method, defaults={"currency": currency}, credential_grace_ms=grace_ms)
        for currency, grace_ms in (("eur", 60_000), ("usd", 10_000))
    ]
    mpp = Mpp(methods=copies, realm=REALM, secret_key=SECRET)
    clock.after_expiry(20_000)
    for request in (None, {"amount": "1", "currency": "usd"}):
        with pytest.raises(PaymentExpiredError):
            await mpp.broadcast_credential(authorization, request=request)


async def test_standalone_broadcast_finds_the_grace_of_a_route_that_set_its_currency(
    clock: Clock,
) -> None:
    # The route's currency is no copy's default, so only the grace tells the copies apart.
    deposit = Deposit(60_000)
    copies = [
        replace(deposit.method, defaults={"currency": currency}, credential_grace_ms=grace_ms)
        for currency, grace_ms in (("eur", 0), ("usd", 60_000))
    ]
    issuer = Mpp(methods=copies[1], realm=REALM, secret_key=SECRET)
    route = {**options(clock), "currency": "gbp"}
    issued = challenge(await issuer.charge(**route)(http_request()))
    mpp = Mpp(methods=copies, realm=REALM, secret_key=SECRET)
    clock.after_expiry(20_000)
    for request in (None, {"amount": "1", "currency": "gbp"}):
        await mpp.validate_credential(present(issued), request=request)
    assert deposit.validated == ["tx-1", "tx-1"]


def reusable(deposit: Deposit) -> ServerMethod:
    """The method with Challenges that pay any amount, such as a session's."""
    return replace(deposit.method, stable_binding=lambda request: {"currency": request["currency"]})


@pytest.mark.parametrize("strict_issuer", [False, True])
async def test_a_grace_never_picks_a_composed_offer_with_other_terms(
    clock: Clock, strict_issuer: bool
) -> None:
    # The issuer's grace was lowered, and a dearer reusable offer now has the Credential's mark.
    before, issuer, dearer = Deposit(60_000), Deposit(10_000), Deposit(60_000)
    build = (lambda deposit: deposit.method) if strict_issuer else reusable
    issued = challenge(
        await Mpp(methods=build(before), realm=REALM, secret_key=SECRET).charge(**options(clock))(
            http_request()
        )
    )
    methods = [build(issuer), reusable(dearer)]
    handler = Mpp(methods=methods, realm=REALM, secret_key=SECRET).compose(
        (methods[0], options(clock)), (methods[1], {**options(clock), "amount": "2"})
    )
    result = await handler(http_request(present(issued)))
    assert dearer.broadcasts == []
    if strict_issuer:
        # A strict and a reusable offer that both match stay ambiguous, as without a grace.
        assert isinstance(result, PaymentRequired)
    else:
        assert isinstance(result, PaymentVerified) and issuer.broadcasts == ["tx-1"]


async def test_a_changed_reusable_quote_falls_back_to_the_first_offer(clock: Clock) -> None:
    before, first, twin, dearer = Deposit(60_000), Deposit(10_000), Deposit(50_000), Deposit(60_000)
    issued = challenge(
        await Mpp(methods=reusable(before), realm=REALM, secret_key=SECRET).charge(
            **options(clock)
        )(http_request())
    )
    methods = [reusable(deposit) for deposit in (first, twin, dearer)]
    handler = Mpp(methods=methods, realm=REALM, secret_key=SECRET).compose(
        *(
            (method, {**options(clock), "amount": amount})
            for method, amount in zip(methods, ("3", "3", "4"), strict=True)
        )
    )
    # No offer quotes the signed amount: the grace only decides between the first and its twin.
    assert isinstance(await handler(http_request(present(issued))), PaymentVerified)
    assert (first.broadcasts, twin.broadcasts, dearer.broadcasts) == ([], ["tx-1"], [])


async def test_a_grace_keeps_route_bound_x402_payments_working() -> None:
    pytest.importorskip("eth_account")
    from tests.test_x402_server import (
        PAYER,
        URL,
        decode_payment_required,
        evm_method,
        payment_required,
        sign_x402_payment,
        x402_request,
    )

    mpp = Mpp(
        methods=replace(evm_method(), credential_grace_ms=30_000), realm=REALM, secret_key=SECRET
    )
    handler = mpp.charge(amount="0.01", meta={"order": "1"})
    header = payment_required(await handler(x402_request()))
    assert header is not None
    required = decode_payment_required(header)
    extensions = dict(required.get("extensions", {}))
    assert _b64_decode(extensions["mppx"]["info"]["opaque"]) == {"order": "1"}
    signature = sign_x402_payment(PAYER, dict(required["accepts"][0]), URL, extensions=extensions)
    assert isinstance(await handler(x402_request(signature)), PaymentVerified)


async def test_a_kept_record_refuses_the_payment_with_another_challenge(clock: Clock) -> None:
    # Servers that share a secret key and a record of used payments, but not their grace.
    used: set[str] = set()
    short, long = Deposit(30_000, used=used), Deposit(90_000, used=used)
    first, second = present(await issue(long, clock)), present(await issue(long, clock))
    await server(short).broadcast_credential(first)
    clock.after_expiry(60_000)
    for authorization in (first, second):
        with pytest.raises(CredentialReplayedError):
            await server(long).broadcast_credential(authorization)


async def pay_composed(
    clock: Clock,
    issuers: list[Deposit],
    index: int,
    late_ms: int,
    deposits: list[Deposit],
    mcp: bool,
) -> None:
    """Pay the offer that composed ``issuers`` make at an index to composed ``deposits``, that
    long after its Challenge expired."""

    def compose(offers: list[Deposit]) -> Any:
        return server(*offers).compose(*((d.method, options(clock)) for d in offers))

    if not mcp:
        issued = challenges(await compose(issuers)(http_request()))[index]
        clock.after_expiry(late_ms)
        assert isinstance(await compose(deposits)(http_request(present(issued))), PaymentVerified)
        return
    pytest.importorskip("mcp")
    from mpp.extensions.mcp import MCPCredential, verify_or_challenge

    offered = await verify_or_challenge(compose(issuers), tool="paid", meta=None)
    assert isinstance(offered, list)
    core = Credential(challenge=offered[index].to_core().to_echo(), payload={"hash": "tx-1"})
    meta = MCPCredential.from_core(core, offered[index]).to_meta()
    clock.after_expiry(late_ms)
    assert isinstance(await verify_or_challenge(compose(deposits), tool="paid", meta=meta), tuple)


@pytest.mark.parametrize("mcp", [False, True])
@pytest.mark.parametrize(
    ("issuer_ms", "other_ms"), [(0, 30_000), (30_000, 0), (90_000, 30_000), (30_000, 90_000)]
)
async def test_a_composed_credential_goes_to_the_offer_that_issued_it(
    clock: Clock, issuer_ms: int, other_ms: int, mcp: bool
) -> None:
    issuer, other = Deposit(issuer_ms), Deposit(other_ms)
    await pay_composed(clock, [other, issuer], 1, issuer_ms - 1, [other, issuer], mcp)
    assert (issuer.broadcasts, other.broadcasts) == (["tx-1"], [])


@pytest.mark.parametrize("mcp", [False, True])
async def test_after_the_option_changes_the_longest_grace_wins(clock: Clock, mcp: bool) -> None:
    short, long = Deposit(10_000), Deposit(50_000)
    await pay_composed(clock, [Deposit(60_000)], 0, 20_000, [short, long], mcp)
    assert (short.broadcasts, long.broadcasts) == ([], ["tx-1"])


async def test_identical_offers_with_one_grace_stay_ambiguous(clock: Clock) -> None:
    first, second = Deposit(30_000), Deposit(30_000)
    handler = server(first, second).compose(
        (first.method, options(clock)), (second.method, options(clock))
    )
    issued = challenges(await handler(http_request()))[0]
    assert isinstance(await handler(http_request(present(issued))), PaymentRequired)
    assert first.broadcasts == second.broadcasts == []


@pytest.mark.parametrize(
    "grace_ms", [-1, 1.5, float("nan"), float("inf"), "30000", True, None, 2**53]
)
def test_an_invalid_grace_is_refused(grace_ms: Any) -> None:
    method = Deposit().method
    with pytest.raises(ValueError, match="deposit/charge: credential_grace_ms must be"):
        replace(method, credential_grace_ms=grace_ms)


async def test_the_longest_graces_are_told_apart(clock: Clock) -> None:
    # In seconds, as floats, these two are equal.
    shorter, longer = Deposit(2**53 - 4), Deposit(2**53 - 3)
    await pay_composed(clock, [Deposit(2**53 - 1)], 0, 1, [shorter, longer], False)
    assert (shorter.broadcasts, longer.broadcasts) == ([], ["tx-1"])


async def test_the_longest_grace_does_not_overflow(clock: Clock) -> None:
    deposit = Deposit(2**53 - 1)
    issued = await issue(deposit, clock)
    assert issued.opaque is not None and issued.opaque[MARK] == "ms=9007199254740991"
    clock.after_expiry(10**12)
    assert isinstance(await pay(deposit, clock, present(issued)), PaymentVerified)


def test_a_route_that_settles_after_its_handler_refuses_a_grace() -> None:
    pytest.importorskip("eth_account")
    from tests.test_settle_after_handler import make_server, route

    evm, _ = make_server()
    [method] = evm.methods
    graced = Mpp(
        methods=replace(method, credential_grace_ms=30_000), realm=REALM, secret_key=SECRET
    )
    graced.charge(amount="0.01")
    with pytest.raises(
        TypeError, match="settle='after-handler' doesn't support credential_grace_ms"
    ):
        route(graced)


def test_the_tempo_charge_keeps_its_own_mark() -> None:
    from mpp.methods.tempo import server as tempo
    from mpp.store import MemoryStore

    recipient = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
    [method, *_] = tempo.charge(
        recipient=recipient, chain_id=42431, store=MemoryStore(), credential_grace_ms=60_000
    )
    assert method.credential_grace_ms == 0
    # It checks late Credentials itself, so it can't take the generic option too.
    with pytest.raises(ValueError, match="tempo/charge decides its own credential grace"):
        replace(method, credential_grace_ms=30_000)
    [plain, *_] = tempo.charge(recipient=recipient, chain_id=42431, store=MemoryStore())
    with pytest.raises(ValueError, match="tempo/charge decides its own credential grace"):
        replace(plain, credential_grace_ms=30_000)
    assert expiry.issuance_meta(method, None) == {MARK: "2"}
    # A Challenge that binds a length isn't one of its own.
    echo = Challenge.create(
        secret_key=SECRET,
        realm=REALM,
        method="tempo",
        intent="charge",
        request={"amount": "1"},
        meta={MARK: "ms=60000"},
    ).to_echo()
    credential = Credential(challenge=echo, payload={"type": "hash", "hash": "0x" + "12" * 32})
    assert expiry.grace_of(method, credential) == 0
