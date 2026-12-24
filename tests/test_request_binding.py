import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from starlette.testclient import TestClient

from mpp import Challenge, Credential, Receipt
from mpp.errors import InvalidChallengeError, VerificationError
from mpp.events import PAYMENT_FAILED, PAYMENT_SUCCESS, EventDispatcher
from mpp.server import Mpp, PaymentRequired, PaymentVerified, pay
from mpp.server.verify import verify_or_challenge
from tests import (
    MockRequest,
    challenge,
    challenge_from_402,
    http_request,
    make_bound_credential,
    server_method,
)


async def _shared(context):
    return Receipt.success("shared")


class _Paid:
    """A charge intent for verify_or_challenge that always settles."""

    name = "charge"

    async def verify(self, credential, request):
        return Receipt.success("paid")


def _mpp(method, **kwargs):
    return Mpp(methods=method, realm="example.com", secret_key="secret", **kwargs)


@pytest.mark.asyncio
@pytest.mark.parametrize("api", ["charge", "pay"])
async def test_direct_metadata_binding(api):
    calls = []

    async def paid(context):
        calls.append(context.credential)
        return Receipt.success("paid")

    server = _mpp(server_method(broadcast=paid))

    async def run(meta, authorization=None):
        if api == "charge":
            return await server.charge(amount="1", meta=meta)(http_request(authorization))

        @pay(server.charge(amount="1", meta=meta))
        async def handler(request, credential, receipt):
            return "paid"

        return await handler(MockRequest(authorization=authorization))

    first = await run({"order": "one"})
    issued = challenge(first) if api == "charge" else challenge_from_402(first)
    credential = Credential(challenge=issued.to_echo(), payload={})
    rejected = await run({"order": "two"}, credential.to_authorization())
    assert not calls
    if api == "charge":
        assert isinstance(rejected, PaymentRequired)
    else:
        assert isinstance(rejected, Response) and rejected.status_code == 402
    await run({"order": "one"}, credential.to_authorization())
    assert len(calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("meta", [None, {}, {"order": "one"}])
async def test_fixed_expiry_nonce(meta):
    options = {
        "intent": _Paid(),
        "request": {"amount": "100"},
        "realm": "example.com",
        "secret_key": "secret",
        "expires": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
        "meta": meta,
    }
    first = await verify_or_challenge(authorization=None, **options)
    second = await verify_or_challenge(authorization=None, **options)
    assert isinstance(first, Challenge) and isinstance(second, Challenge)
    assert first.id != second.id
    assert first.opaque is not None and second.opaque is not None
    assert first.opaque["_mpp_nonce"] != second.opaque["_mpp_nonce"]
    assert meta is None or "_mpp_nonce" not in meta
    credential = Credential(challenge=first.to_echo(), payload={})
    assert isinstance(
        await verify_or_challenge(authorization=credential.to_authorization(), **options), tuple
    )
    tampered = dict(first.opaque, _mpp_nonce=second.opaque["_mpp_nonce"])
    from mpp import _b64url_encode

    credential = replace(
        credential,
        challenge=replace(credential.challenge, opaque=_b64url_encode(json.dumps(tampered))),
    )
    assert isinstance(
        await verify_or_challenge(authorization=credential.to_authorization(), **options), Challenge
    )


@pytest.mark.parametrize("configured_scope", [{"custom": "scope"}, "scope"])
def test_http_verbs_cannot_share_credential(configured_scope):
    calls = []

    async def paid(context):
        calls.append(context.credential)
        return Receipt.success("paid")

    server = Mpp(
        methods=server_method(broadcast=paid, request={"_mppx_scope": configured_scope}),
        realm="testserver",
        secret_key="secret",
    )

    @pay(server.charge(amount="100"))
    async def handler(request, credential, receipt):
        return JSONResponse({"paid": True})

    app = Starlette(routes=[Route("/paid", handler, methods=["GET", "POST"])])
    with TestClient(app) as client:
        issued = Challenge.from_www_authenticate(client.get("/paid").headers["WWW-Authenticate"])
        credential = Credential(challenge=issued.to_echo(), payload={})
        headers = {"Authorization": credential.to_authorization()}
        assert client.post("/paid", headers=headers).status_code == 402
        assert not calls
        assert client.get("/paid", headers=headers).status_code == 200
        assert len(calls) == 1


@pytest.mark.asyncio
async def test_nonce_bound_lifecycle_and_legacy_empty_metadata():
    from tests import make_bound_credential
    from tests.test_lifecycle import VerifiableCharge, charge_method

    charge = VerifiableCharge()
    payment = Mpp(methods=charge_method(charge), realm="api.example.com", secret_key="test-secret")
    request = {"amount": "1000"}
    for unique in [False, True]:
        issued = await verify_or_challenge(
            authorization=None,
            intent=charge,
            request=request,
            realm=payment.realm,
            secret_key=payment.secret_key,
            meta={},
            unique_challenges=unique,
        )
        assert isinstance(issued, Challenge)
        credential = Credential(challenge=issued.to_echo(), payload={})
        await payment.validate_credential(credential, request=request, meta={})
        await payment.broadcast_credential(credential, request=request, meta={})
    legacy = make_bound_credential(
        payload={}, request=request, realm=payment.realm, secret_key=payment.secret_key, meta={}
    )
    result = await verify_or_challenge(
        authorization=legacy.to_authorization(),
        intent=charge,
        request=request,
        realm=payment.realm,
        secret_key=payment.secret_key,
        meta={},
    )
    assert isinstance(result, tuple)


@pytest.mark.asyncio
@pytest.mark.parametrize("opaque", [1, True, "text", [1, 2]])
async def test_composed_malformed_opaque_is_rejected(opaque):
    from mpp import _b64url_encode

    payment = _mpp(server_method(broadcast=_shared))
    gate = payment.compose((payment.methods[0], {"amount": "1.00"}))
    initial = await gate(http_request())
    echo = replace(challenge(initial).to_echo(), opaque=_b64url_encode(json.dumps(opaque)))
    result = await gate(http_request(Credential(challenge=echo, payload={}).to_authorization()))
    assert isinstance(result, PaymentRequired)


@pytest.mark.asyncio
async def test_transient_failure_reuses_authenticated_challenge():
    from mpp.errors import VerificationFailedError

    class Unconfirmed:
        name = "charge"

        async def verify(self, credential, request):
            raise VerificationFailedError("receipt not visible")

    options = {
        "intent": Unconfirmed(),
        "request": {"amount": "100"},
        "realm": "example.com",
        "secret_key": "secret",
    }
    issued = await verify_or_challenge(authorization=None, **options)
    assert isinstance(issued, Challenge)
    credential = Credential(challenge=issued.to_echo(), payload={})
    with pytest.raises(VerificationFailedError) as error:
        await verify_or_challenge(authorization=credential.to_authorization(), **options)
    assert error.value.retry_challenge is not None
    assert error.value.retry_challenge.id == issued.id


@pytest.mark.asyncio
async def test_staged_rollout_switch_applies_to_direct_and_composed():
    payment = _mpp(server_method(broadcast=_shared), unique_challenges=False)
    direct = challenge(await payment.charge(amount="1.00")(http_request()))
    assert not direct.opaque
    gate = payment.compose((payment.methods[0], {"amount": "1.00"}))
    assert not challenge(await gate(http_request())).opaque
    payment.unique_challenges = True
    current = challenge(await gate(http_request()))
    assert current.opaque
    payment.unique_challenges = False
    result = await gate(
        http_request(Credential(challenge=current.to_echo(), payload={}).to_authorization())
    )
    assert isinstance(result, PaymentVerified)


@pytest.mark.asyncio
@pytest.mark.parametrize("key", ["route", "resource", "query", "http_method", "custom"])
async def test_custom_business_scope_cannot_be_overwritten(key):
    calls = []

    async def paid(context):
        calls.append(context.credential)
        return Receipt.success("paid")

    server = Mpp(methods=server_method(broadcast=paid), realm="testserver", secret_key="secret")

    def handler(account):
        return server.charge(amount="100", _mppx_scope={key: account})

    url = "https://testserver/paid?item=one"
    issued = challenge(await handler("invoice:42")(http_request(url=url)))
    assert isinstance(issued, Challenge)
    authorization = Credential(challenge=issued.to_echo(), payload={}).to_authorization()
    rejected = await handler("invoice:43")(http_request(authorization, url=url))
    assert isinstance(rejected, PaymentRequired)
    assert not calls
    paid_result = await handler("invoice:42")(http_request(authorization, url=url))
    assert isinstance(paid_result, PaymentVerified)
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_stable_binding_settles_against_the_issued_memo():
    seen = []

    class _Recording(_Paid):
        async def verify(self, credential, request):
            seen.append(request["methodDetails"].get("memo"))
            return Receipt.success("paid")

    def options(memo):
        details = {"feePayer": True} if memo is None else {"feePayer": True, "memo": memo}
        return {
            "intent": _Recording(),
            "request": {"amount": "100", "methodDetails": details},
            "realm": "example.com",
            "secret_key": "secret",
            "stable_binding": lambda request: {"amount": request["amount"]},
        }

    issued = await verify_or_challenge(authorization=None, **options("0x" + "aa" * 32))
    assert isinstance(issued, Challenge)
    authorization = Credential(challenge=issued.to_echo(), payload={}).to_authorization()
    for current in ("0x" + "bb" * 32, None):
        result = await verify_or_challenge(authorization=authorization, **options(current))
        assert isinstance(result, tuple)
    assert seen == ["0x" + "aa" * 32] * 2
    # A Credential rejected after matching gets a Challenge for the route's current memo.
    retry = await verify_or_challenge(
        authorization=authorization, **options("0x" + "bb" * 32), meta={"order": "other"}
    )
    assert isinstance(retry, Challenge)
    assert retry.request["methodDetails"]["memo"] == "0x" + "bb" * 32
    issued = await verify_or_challenge(authorization=None, **options(None))
    assert isinstance(issued, Challenge)
    authorization = Credential(challenge=issued.to_echo(), payload={}).to_authorization()
    seen.clear()
    assert isinstance(
        await verify_or_challenge(authorization=authorization, **options("0x" + "bb" * 32)), tuple
    )
    assert seen == [None]


@pytest.mark.asyncio
async def test_stable_binding_memo_substitution_is_limited_to_checked_tempo_charges():
    seen = []

    class _Recording(_Paid):
        async def verify(self, credential, request):
            seen.append(request["methodDetails"].get("memo"))
            return Receipt.success("paid")

    def options(memo, binding, method=None):
        return {
            "intent": _Recording(),
            "method": method,
            "request": {"amount": "100", "methodDetails": {"feePayer": True, "memo": memo}},
            "realm": "example.com",
            "secret_key": "secret",
            "stable_binding": binding,
        }

    def amount(request):
        return {"amount": request["amount"]}

    issued_memo, current = "0x" + "aa" * 32, "0x" + "bb" * 32
    # Another method settles against the route's own request.
    issued = await verify_or_challenge(authorization=None, **options(issued_memo, amount, "other"))
    assert isinstance(issued, Challenge)
    authorization = Credential(challenge=issued.to_echo(), payload={}).to_authorization()
    result = await verify_or_challenge(
        authorization=authorization, **options(current, amount, "other")
    )
    assert isinstance(result, tuple)
    assert seen == [current]

    # A binding whose projection the substituted memo would change is refused.
    def paired(request):
        details = request["methodDetails"]
        return {"amount": request["amount"], "paired": details["memo"] == details.get("tag")}

    def tagged(memo):
        values = options(memo, paired)
        values["request"]["methodDetails"]["tag"] = memo
        return values

    issued = await verify_or_challenge(authorization=None, **tagged(issued_memo))
    assert isinstance(issued, Challenge)
    authorization = Credential(challenge=issued.to_echo(), payload={}).to_authorization()
    seen.clear()
    retry = await verify_or_challenge(authorization=authorization, **tagged(current))
    assert isinstance(retry, Challenge)
    assert seen == []
    # One it leaves unchanged settles against the issued memo.
    issued = await verify_or_challenge(authorization=None, **options(issued_memo, amount))
    assert isinstance(issued, Challenge)
    authorization = Credential(challenge=issued.to_echo(), payload={}).to_authorization()
    assert isinstance(
        await verify_or_challenge(authorization=authorization, **options(current, amount)), tuple
    )
    assert seen == [issued_memo]


@pytest.mark.asyncio
async def test_stable_binding_events_report_the_issued_memo():
    events = EventDispatcher()
    reported = []
    events.on(
        PAYMENT_SUCCESS, lambda p: reported.append(("ok", p["request"]["methodDetails"]["memo"]))
    )
    events.on(
        PAYMENT_FAILED, lambda p: reported.append(("fail", p["request"]["methodDetails"]["memo"]))
    )

    class _Failing(_Paid):
        async def verify(self, credential, request):
            raise VerificationError("declined")

    def options(intent, memo):
        return {
            "events": events,
            "intent": intent,
            "request": {"amount": "100", "methodDetails": {"feePayer": True, "memo": memo}},
            "realm": "example.com",
            "secret_key": "secret",
            "stable_binding": lambda request: {"amount": request["amount"]},
        }

    issued = await verify_or_challenge(authorization=None, **options(_Paid(), "0x" + "aa" * 32))
    assert isinstance(issued, Challenge)
    authorization = Credential(challenge=issued.to_echo(), payload={}).to_authorization()
    current = "0x" + "bb" * 32
    assert isinstance(
        await verify_or_challenge(authorization=authorization, **options(_Paid(), current)), tuple
    )
    with pytest.raises(VerificationError):
        await verify_or_challenge(authorization=authorization, **options(_Failing(), current))
    issued_memo = "0x" + "aa" * 32
    assert reported == [("ok", issued_memo), ("fail", issued_memo)]
    # A Credential the route refuses before settlement is reported, and
    # challenged again, with the route's own memo.
    reported.clear()
    retry = await verify_or_challenge(
        authorization=authorization, **options(_Paid(), current), meta={"order": "other"}
    )
    assert isinstance(retry, Challenge)
    assert retry.request["methodDetails"]["memo"] == current
    assert reported == [("fail", current)]


@pytest.mark.asyncio
async def test_composed_stable_binding_settles_against_the_whole_echoed_request():
    seen = []

    async def verify(context):
        seen.append(context.challenge.request["methodDetails"]["memo"])
        return Receipt.success("paid")

    def paired(request):
        details = request["methodDetails"]
        return {"amount": request["amount"], "paired": details["memo"] == details.get("tag")}

    def gate(memo):
        details = {"feePayer": True, "memo": memo, "tag": memo}
        method = server_method(
            request={"methodDetails": details}, stable_binding=paired, broadcast=verify
        )
        payment = _mpp(method)
        return payment.compose((payment.methods[0], {"amount": "1.00"}))

    issued_memo, current = "0x" + "aa" * 32, "0x" + "bb" * 32
    issued = challenge(await gate(issued_memo)(http_request()))
    authorization = Credential(challenge=issued.to_echo(), payload={}).to_authorization()
    # The echoed request and the route's current one agree under the binding, so the
    # composed offer settles against the echoed request instead of a mix of the two.
    result = await gate(current)(http_request(authorization))
    assert isinstance(result, PaymentVerified)
    assert seen == [issued_memo]


@pytest.mark.asyncio
@pytest.mark.parametrize("fails", [False, True])
async def test_composed_stable_binding_events_report_the_echoed_request(fails):
    reported = []

    async def verify(context):
        if fails:
            raise VerificationError("transfer not found")
        return Receipt.success("paid")

    def paired(request):
        details = request["methodDetails"]
        return {"amount": request["amount"], "paired": details["memo"] == details.get("tag")}

    def gate(memo):
        details = {"feePayer": True, "memo": memo, "tag": memo}
        method = server_method(
            request={"methodDetails": details}, stable_binding=paired, broadcast=verify
        )
        payment = _mpp(method)
        for name in (PAYMENT_SUCCESS, PAYMENT_FAILED):
            payment.on(name, lambda payload, name=name: reported.append((name, payload)))
        return payment.compose((payment.methods[0], {"amount": "1.00"}))

    issued_memo, current = "0x" + "aa" * 32, "0x" + "bb" * 32
    issued = challenge(await gate(issued_memo)(http_request()))
    authorization = Credential(challenge=issued.to_echo(), payload={}).to_authorization()
    await gate(current)(http_request(authorization))
    # Settlement events name the memo the payment settled against, not the route's
    # current one.
    settled = [
        payload["request"]["methodDetails"]["memo"]
        for name, payload in reported
        if name == (PAYMENT_FAILED if fails else PAYMENT_SUCCESS)
    ]
    assert settled == [issued_memo]


CHECKSUMMED = "0x742d35Cc6634C0532925a3b844Bc9e7595f8fE00"


def _address_request(address, *, nested=False):
    if nested:
        return {"amount": "1", "methodDetails": {"currency": address, "recipient": address}}
    return {"amount": "1", "currency": address, "recipient": address}


async def _verify_address_binding(issued, route, *, nested=False, stable_binding=None):
    credential = make_bound_credential(
        payload={},
        request=_address_request(issued, nested=nested),
        secret_key="secret",
        realm="example.com",
    )
    return await verify_or_challenge(
        authorization=credential.to_authorization(),
        intent=_Paid(),
        request=_address_request(route, nested=nested),
        realm="example.com",
        secret_key="secret",
        stable_binding=stable_binding,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("nested", [False, True], ids=["top-level", "method-details"])
@pytest.mark.parametrize(
    ("issued", "route"),
    [(CHECKSUMMED, CHECKSUMMED.lower()), (CHECKSUMMED.lower(), CHECKSUMMED)],
    ids=["checksummed-challenge", "lowercase-challenge"],
)
async def test_binds_hex_addresses_case_insensitively(issued, route, nested):
    result = await _verify_address_binding(issued, route, nested=nested)
    assert isinstance(result, tuple), result


@pytest.mark.asyncio
async def test_stable_binding_compares_hex_addresses_case_insensitively():
    def binding(request):
        return {"currency": request["currency"], "recipient": request["recipient"]}

    result = await _verify_address_binding(CHECKSUMMED, CHECKSUMMED.lower(), stable_binding=binding)
    assert isinstance(result, tuple), result


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("issued", "route"),
    [(CHECKSUMMED, "0x0000000000000000000000000000000000000002"), ("0xAbC", "0xabc")],
    ids=["another-address", "not-an-address"],
)
async def test_binding_still_rejects_another_currency_or_recipient(issued, route):
    assert isinstance(await _verify_address_binding(issued, route), Challenge)


@pytest.mark.asyncio
async def test_mpp_binds_hex_addresses_case_insensitively():
    server = _mpp(server_method(broadcast=_shared))
    credential = make_bound_credential(
        payload={},
        request=_address_request(CHECKSUMMED),
        secret_key="secret",
        realm="example.com",
    )
    receipt = await server.broadcast_credential(
        credential, request=_address_request(CHECKSUMMED.lower())
    )
    assert receipt.reference == "shared"
    with pytest.raises(InvalidChallengeError):
        await server.broadcast_credential(
            credential, request=_address_request("0x0000000000000000000000000000000000000002")
        )
