# pympp

Python SDK for the [**Machine Payments Protocol**](https://mpp.dev)

[![PyPI](https://img.shields.io/pypi/v/pympp.svg)](https://pypi.org/project/pympp/)
[![License](https://img.shields.io/pypi/l/pympp.svg)](LICENSE)

## Documentation

Full documentation, API reference, and guides are available at **[mpp.dev/sdk/python](https://mpp.dev/sdk/python)**.

## Install

```bash
pip install "pympp[tempo,fastapi]" uvicorn
```

For a Tempo client alone, install `pympp[tempo]`. The base `pympp` package includes
the protocol and server core. Use `pympp[stripe-card]` for Stripe without Tempo
or `pympp[stripe]` for both. The `server` extra remains a compatibility alias.
The `dev` extra is deprecated; contributors use `uv sync --all-extras --dev`.

## Quick Start

### Server

Set `MPP_SECRET_KEY` to a persistent random secret shared by your server instances.
Without it, creating `Mpp` raises `ValueError: Missing secret key`. Generate it once
and keep it out of source control:

```bash
export MPP_SECRET_KEY="$(openssl rand -hex 32)"
```

A complete FastAPI server: `GET /resource` costs 0.1 OUSD on Moderato, Tempo's testnet.

```python
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from mpp import Credential, Receipt
from mpp.methods.tempo import OUSD
from mpp.methods.tempo import server as tempo
from mpp.server import Mpp, pay
from mpp.store import MemoryStore

app = FastAPI()

# Reads MPP_SECRET_KEY from the environment.
payment = Mpp(
    methods=tempo.charge(
        chain_id=42431,  # Tempo testnet (Moderato)
        currencies=[OUSD],
        recipient="0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",  # Your address
    ),
    # Replay protection needs a store. MemoryStore is scoped to this process: share a
    # RedisStore or SQLStore across instances.
    store=MemoryStore(),
)


# @pay returns the 402 Challenge until the request carries a valid Credential.
@app.get("/resource")
@pay(payment.charge(amount="0.1"))
async def resource(request: Request, credential: Credential, receipt: Receipt):
    return JSONResponse({"data": "..."})
```

Save it as `server.py` and start it with `uvicorn server:app --port 3000`. Without
`currencies`, the server offers OUSD first by default.

`pay` also takes FastAPI endpoints that don't declare the request first. Apply it
below the route decorator. It runs after FastAPI validates inputs. Return ordinary
data or a response object. Declare only the payment parameters you use
(`credential`, `receipt`, or `identity`).

```python
@app.get("/report/{item}")
@pay(payment.charge(amount="0.50"))
async def report(item: int, receipt: Receipt):
    return {"item": item, "payer": receipt.payer}


@app.get("/status")
@pay(payment.charge(amount="0.01"))
async def status():
    return {"status": "ok"}
```

Without a framework decorator, call the route handler with the framework-neutral
`Request`. It returns `PaymentRequired` (a `402` response to send as-is) or
`PaymentVerified`:

```python
from decimal import Decimal

from mpp.server import Request, Response

charge = payment.charge(amount=Decimal("0.50"))


async def handle(request: Request) -> Response:
    result = await charge(request)
    if result.response is not None:
        return result.response  # a Challenge, rejection or method-handled response
    return result.with_receipt(Response.json({"data": "..."}))
```

A `tempo.charge(fee_payer=...)` server sponsors its payers' fees on every route, as
mppx does; pass `fee_payer=False` to a route to opt out. As in mppx, a sponsored
challenge must expire at least 15 seconds after it is issued, so a shorter-lived route
on such a server raises unless it passes `fee_payer=False` (zero-amount and push-only
routes are exempt). Before broadcasting a sponsored charge it simulates it with
`eth_call`, which every public Tempo RPC serves.

If the endpoint already uses `Authorization` (API keys, Bearer tokens), create the server with `requires_auth=True`. Challenges then advertise `header="Payment-Authorization"`, and clients send the Payment credential in that header instead of `Authorization`.

```python
payment = Mpp(methods=tempo.charge(recipient="0x..."), store=store, requires_auth=True)
```

### Serve x402 clients

The `evm` method charges with EIP-3009 authorizations (USDC on Base and other
EVM chains). It serves native MPP clients and x402 v2 `exact` clients from the
same endpoint: unpaid responses carry `PAYMENT-REQUIRED` next to
`WWW-Authenticate`, x402 clients pay with `PAYMENT-SIGNATURE`, and paid x402
responses carry `PAYMENT-RESPONSE`. An x402 facilitator settles payments.

```bash
pip install "pympp[evm]"
```

```python
from mpp.methods.evm import BASE_USDC
from mpp.methods.evm import server as evm
from mpp.server import Mpp

server = Mpp(
    methods=evm.charge(
        currency=BASE_USDC,
        recipient="0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
        facilitator="https://facilitator.example.com",
    ),
)


@app.get("/paid")
@pay(server.charge(amount="0.01"))
async def handler(request: Request, credential, receipt):
    return JSONResponse({"data": "..."})
```

To settle on Base mainnet through Coinbase's facilitator, install the `cdp` extra
and pass `mpp.x402.cdp.facilitator()`. It reads `CDP_API_KEY_ID` and
`CDP_API_KEY_SECRET` and signs a JWT for each request, as `@coinbase/x402` does.
Other facilitators that need per-endpoint auth take
`HttpFacilitator(url, create_auth_headers=...)`.

```python
from mpp.x402 import cdp

method = evm.charge(currency=BASE_USDC, recipient="0x...", facilitator=cdp.facilitator())
```

Routes bind x402 payments the way mppx does. Routes are scoped to their HTTP
method, path and query, and with the default `route_binding="required"` they only
accept clients that sign mppx's `extensions.mppx` route binding. To accept
standard x402 clients there, such as Coinbase's SDK, pass
`route_binding="resource"` to `evm.charge()`; they're then bound by the echoed terms and
resource URL.

Return a response object so pympp can add `PAYMENT-RESPONSE`. Pass
`methods=[tempo.charge(...), evm.charge(...)]` to offer both on one route. The `402` response of
a route handler already carries `PAYMENT-REQUIRED`. Send paid responses with
`Cache-Control: private` so shared caches can't serve them to callers who didn't
pay. `with_receipt()` adds it, and `PAYMENT-RESPONSE`, when the handler returns a
response object rather than plain data.

### Client

A complete client that pays the [paid ping demo](https://mpp.dev/api/ping/paid) on Moderato
with the key in `MPP_PRIVATE_KEY` (see [Testnet](#testnet) to create and fund one). Save it
as `client.py` and run `python client.py`:

```python
import asyncio
import os

from mpp import Receipt
from mpp.amount import Amount
from mpp.client import PaymentClient
from mpp.methods.tempo import OUSD, PATH_USD, TempoAccount
from mpp.methods.tempo import client as tempo


async def main() -> None:
    method = tempo.charge(
        account=TempoAccount.from_key(os.environ["MPP_PRIVATE_KEY"]),
        allowed_chain_ids=[42431],  # Tempo testnet (Moderato)
        currencies=[OUSD, PATH_USD],  # Stablecoins this client pays with
        max_amount=Amount.from_units("0.10", decimals=6),  # Pay at most 0.10 per request
    )

    async with PaymentClient(allowed_origins=["https://mpp.dev"], methods=[method]) as payment:
        response = await payment.fetch("https://mpp.dev/api/ping/paid")

    print("Status:", response.status_code)
    if header := response.headers.get("payment-receipt"):
        receipt = Receipt.from_payment_receipt(header)
        print("Reference:", receipt.reference)
    print("Body:", response.text)


asyncio.run(main())
```

To pay the server above, fetch `http://localhost:3000/resource` and allow
`http://localhost:3000`.

`allowed_origins` authorizes automatic payment only to exact HTTP origins. Without it, or
with an empty list, a client pays nothing: the `402` raises a `PaymentError`. Pass
`allowed_origins=ANY_ORIGIN` (`from mpp.client import ANY_ORIGIN`, the string `"*"`) to pay
any origin, only when every URL you request is trusted. `max_amount` caps each payment and
requires `currency` or `currencies`.

For a Tempo charge, `receipt.reference` is the transaction hash: look it up with
`eth_getTransactionReceipt` on the chain's RPC. The `Payment-Receipt` header doesn't name
the payer, so `receipt.payer` is set only on the server.

Pass `transport=payment.payment_transport` to your own HTTPX client or call
`payment.client()`. `from mpp import Client` is an async HTTPX client that takes the same
methods, `allowed_origins` and a `max_payment` spending limit.

A `402` with no challenge a configured method can pay raises `NoMethodFoundError`
(a `PaymentError`), as mppx does; a `402` answering a paid retry is returned. To
choose among payable challenges, pass `order_challenges`: it gets the
`ChallengeCandidate`s (challenge, method, index) in default order and returns them in
preference order, and the first is paid.

```python
from mpp.client import PaymentClient

mpp = PaymentClient(
    methods=[tempo.charge(account=account)],
    allowed_origins=["https://api.example.com"],
    order_challenges=lambda candidates: [
        c for c in candidates if c.challenge.request.get("currency") == OUSD
    ],
)
```

`PaymentClient` and `Client` use the `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` environment variables as
HTTPX does, and addresses in a `NO_PROXY` range such as `100.64.0.0/10` go direct. A
`PaymentTransport` you pass to your own `httpx` client goes direct unless you set
`trust_env=True`.

### Testnet

Moderato, Tempo's testnet (chain ID `42431`), pays with free test stablecoins. Create a key and
fund it from the faucet:

```bash
export MPP_PRIVATE_KEY="0x$(openssl rand -hex 32)"
ADDRESS=$(python -c "import os; from mpp.methods.tempo import TempoAccount; print(TempoAccount.from_key(os.environ['MPP_PRIVATE_KEY']).address)")
curl -s https://rpc.moderato.tempo.xyz -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tempo_fundAddress\",\"params\":[\"$ADDRESS\"]}"
```

The [faucet page](https://tempo.com/developers/docs/quickstart/faucet) funds an address too. The
quick start pins Moderato with `chain_id=42431` on the server and `allowed_chain_ids=[42431]`
on the client. Before going live, use `4217` (Tempo mainnet) in both and fund a mainnet account.

### Identity

A route can require who is calling, not only payment, as mppx's identity primitives do. Its
`identity` option takes verifiers (from `mpp.identity`), all of which must pass before the
`402` is issued, and an optional payment check that runs on the paid retry before the
credential settles. A rejection gets a fixed status (401 missing or invalid, 403 forbidden,
503 unavailable), never a fresh `402`.

```python
from mpp import identity
from mpp.extensions.identity import tempo

mpp = Mpp(methods=tempo_method, requires_auth=True)  # Authorization is the identity's
tempo_id = tempo.server.create(audience="https://api.example.com", client_id="app_...", store=store)

handler = mpp.charge(amount="0.01", identity=identity.Route(payment=tempo_id.payment_check))
result = await handler(request)
if result.status != 200:
    return result.challenge  # a 402 listing Identity-Required, or the identity rejection
payer = result.identity.get(tempo_id.payment_check)  # tempo.Payer: user, accounts, email
```

`identity.from_fn` builds a verifier from your own lookup (return the identity, None when the
request carries none, or raise `identity.RejectionError`), and `identity.any_of` accepts the
first of several. Tempo ID's payment check requires a `tempo` payment from an account the
user's token grants to the app; install it with `pip install "pympp[tempo-id]"`.

On the client, provers add identity proofs to requests to their scope:

```python
prover = tempo.client.prover(
    access_token=session.access_token,
    dpop=tempo.client.DpopKey(session_key),  # omit to send a Bearer token
    scope=["https://api.example.com"],
)
async with PaymentClient(
    methods=[tempo_client_method],
    identity=[prover],
    allowed_origins=["https://api.example.com"],
) as mpp:
    response = await mpp.fetch("https://api.example.com/paid")
```

### Pay x402 servers

The `evm` client method also pays x402 v2 `exact` servers (EIP-3009 USDC),
such as ones built with Coinbase's x402 SDK, as mppx's client does. On a `402`
carrying `PAYMENT-REQUIRED`, the client picks an offer in its currency and chain
within `max_amount`, signs it and retries with `PAYMENT-SIGNATURE`. When a
server offers both an MPP challenge the client can pay and x402, it pays MPP.

```python
from mpp.client import PaymentClient
from mpp.methods.evm import BASE_USDC
from mpp.methods.evm import client as evm
from mpp.x402 import payment_response

method = evm.charge(currency=BASE_USDC, account=account, max_amount="0.01")
async with PaymentClient(methods=[method], allowed_origins=["https://api.example.com"]) as mpp:
    response = await mpp.fetch("https://api.example.com/x402/paid")
    receipt = payment_response(response)  # PAYMENT-RESPONSE: transaction, payer, network
```

Permit2 offers are not paid.

Custom transports can reuse method matching and credential creation without
depending on HTTPX:

```python
from mpp.client import PaymentTransport
from mpp.runtime import PaymentRuntime

payments = PaymentRuntime([method])
challenge, method = payments.match_challenge(challenges)
credential = await payments.create_credential(challenge, method)

transport = PaymentTransport(runtime=payments, allowed_origins=["https://api.example.com"])
```

## Examples

Stripe charges verify Shared Payment Tokens:

```python
from mpp.methods.stripe import server as stripe

server = Mpp(
    methods=stripe.charge(secret_key="sk_...", network_id="bn_...", currency="usd"),
    store=store,
)
```

Stripe charge and composed-offer inputs accept `payment_intent_options` as a
mapping or a sync/async callable receiving `PaymentIntentContext`. The supported
fields are `customer`, `receipt_email`, `metadata`, and
`hooks.inputs.tax.calculation`. The input stays out of the signed challenge.
Resolvers run in the terminal payment operation, after available credential
validation; `validate_credential()` never invokes them.

```python
async def options(context):
    return {"metadata": {"order_id": "order_123"}}


handler = server.charge(amount="0.50", payment_intent_options=options)
# Also supported in compose offer mappings.
```

Both Stripe rails include SDK/challenge analytics. Existing configured metadata
retains its precedence, including the forced `machine_payment="true"` flag;
the new options' metadata overrides all generated/configured metadata. Crypto
recording retries a definitive optional-field rejection once without optional
fields, and remains best-effort after settlement.

Custom methods define a `mpp.methods.Method` (wire name, intent and pydantic
request and payload models) and wrap it in a `mpp.server.ServerMethod` (`verify`,
or `validate` and `broadcast` hooks) or a `mpp.client.ClientMethod`
(`create_credential`). A request model may consume private route input, such as
`payment_intent_options`, by leaving it out of the wire request.

| Example | Description |
|---------|-------------|
| [api-server](./examples/api-server/) | Payment-gated API server |
| [fetch](./examples/fetch/) | CLI tool for fetching URLs with automatic payment handling |
| [mcp-server](./examples/mcp-server/) | MCP server with payment-protected tools |
| [x402-client](./examples/x402-client/) | pympp client paying an official x402 server |
| [session-metered-api](./examples/session-metered-api/) | Sub-cent metered API and an agent paying 500 calls through one session (Docker Compose) |

## Protocol

Built on the ["Payment" HTTP Authentication Scheme](https://datatracker.ietf.org/doc/draft-ryan-httpauth-payment/). See [mpp-specs](https://tempoxyz.github.io/mpp-specs/) for the full specification.

## License

MIT OR Apache-2.0

### Deprecated names

These names still work and emit a `DeprecationWarning`. Move to the new names.

| Deprecated | Use instead |
|------------|-------------|
| `mpp.client.Mpp` (also `mpp.client.transport.Mpp`), the client class, named like the server's `mpp.server.Mpp` | `mpp.client.PaymentClient`, the same class |
| `mpp.server.fastapi.pay` | `mpp.server.pay`, which treats an `async def` endpoint that doesn't take the request first, or declares a `Response` parameter, as a FastAPI endpoint |

`mpp.server.Mpp` is unchanged.

### Replay store required

A `tempo.charge()`, `tempo.session()` or `stripe.charge()` built without a store, directly or
through `Mpp(store=...)`, now raises instead of keeping replay protection or channel state in
memory. Pass a shared `RedisStore`, `SQLStore` or `SQLiteStore`, or `MemoryStore()` to accept
state scoped to one process. Claims are written under the same keys as before.

### Removed deprecated APIs

These APIs were removed, as in mppx 0.24.0. Passing a removed option now raises a
`TypeError` instead of being accepted.

| Removed | Use |
| --- | --- |
| `currency` on server `tempo.charge()` | `currencies=[currency]` |
| `zone_credential_grace_ms` on `tempo.charge()`, `zone_credential_grace` on `ChargeIntent` | `credential_grace_ms`, `credential_grace` |
| `ServerMethod`'s `verify` hook and the `VerifyFn` type | `broadcast` (now required), with an optional non-mutating `validate`; `BroadcastFn` |
| `on_payment_success` on `tempo.charge()`, `tempo.session()`, `evm.charge()`, `evm()`, `stripe.charge()` and `ServerMethod` | `mpp.on("payment.success", handler)`, checking `payload["method"]` and `payload["intent"]` |
| `on_session_settlement`, `on_session_settlement_failure` on `tempo.session()` | `mpp.on("settlement.success", handler)`, `mpp.on("settlement.failed", handler)`: the payload is a dict of the same fields plus `method` |
| `rebuild_challenge_on_failure` on `ServerMethod` | Nothing: the retry Challenge is always the original one |
| client `on_challenge_received(h)`, `on_credential_created(h)`, `on_payment_failed(h)`, `on_payment_response(h)` | `on("challenge.received", h)`, `on("credential.created", h)`, `on("payment.failed", h)`, `on("payment.response", h)` |
| server `Mpp.on_challenge_created(h)`, `on_payment_failed(h)`, `on_payment_success(h)` | `on("challenge.created", h)`, `on("payment.failed", h)`, `on("payment.success", h)` |

### Restrict automatic payment origins

A client pays only the origins you list. Origins include the scheme and port; paths and
credentials are rejected. An empty allowlist, or none, disables automatic payments. To pay
any directly requested origin, pass `allowed_origins=ANY_ORIGIN` (`"*"`); do this only when
every URL you request is trusted, because a URL chosen by someone else can then spend from
your account.

```python
async with PaymentClient(
    methods=[tempo.charge(account=account)],
    allowed_origins=["https://api.example.com"],
) as mpp:
    response = await mpp.fetch("https://api.example.com/paid")
```

Use method-level amount, currency, and recipient limits as well. A challenge realm
is a protection-space name, not an authenticated origin. This policy prevents
payments to unapproved origins; it cannot identify a relayed challenge served by
an origin you have already approved.

### Hosted fee-payer services

`tempo.charge(fee_payer=...)` also takes a hosted fee payer: its URL, or
`{"url": ..., "headers": ...}` (or a `RemoteFeePayer`), where `headers` may be a
sync or async callable returning them per request. Hosted sponsorship is on by
default. Local account sponsorship requires route-level `fee_payer=True`;
otherwise access-key clients retain an unsponsored payment path.
The server enforces its sponsor policy and simulates the calls before asking the
service to co-sign with `eth_fillTransaction`, keeps only the returned
`feePayerSignature` and `feeToken` (`allowed_fee_tokens` restricts it), simulates
the final transaction with the recovered sponsor, and broadcasts it itself.
Challenges never name the service; a `feePayerUrl` in an old challenge is ignored.

```python
server = Mpp(
    methods=tempo.charge(
        recipient="0x...",
        fee_payer={
            "url": "https://sponsor.example/rpc",
            "headers": {"Authorization": "Bearer ..."},
        },
    )
)
```

Treat the returned signature as a spending capability: callers can broadcast it
without passing through pympp. Before signing, the service must validate the
complete transaction and caller authorization, simulate execution, and enforce
gas-price, gas-limit, per-caller, and aggregate spending budgets. Simulation is a
point-in-time check; state can change before inclusion, so it does not replace
hard spending limits. pympp's checks cannot protect a sponsor that also accepts
direct signing requests.

### Sponsored recovery records

Sponsored charge recovery records now retain the original signed transaction.
Legacy records containing only a fee-token address can recover confirmed
receipts while the original sponsor key is available. A missing receipt for a
reconstructed transaction is not proof that the original payment failed, so
these records remain non-payable until reconciled.

Before rotating sponsor keys, drain outstanding sponsored submissions. To
migrate a remaining legacy record, pause payment traffic and replace its value
under the existing `mpp:charge-broadcast:<client-envelope-hash>` key with the
original canonical signed `0x76` transaction from your submission log. Keep the
key unchanged and use the actual submitted bytes, not a transaction signed with
a replacement key. Resume traffic after the migration; retries will reconcile
the stored transaction. If the original bytes or key are unavailable, retain the
record for operator reconciliation rather than deleting an unknown payment.

Recovery records created by `MemoryStore`, `SQLiteStore`, and `RedisStore` expire
after both the authenticated challenge's expiry and the signed transaction's
`valid_before` plus the inclusion grace period. Retries do not extend this deadline, and a store-wide TTL does not shorten it. Replay claims
last until the challenge's expiry plus any credential grace, as in mppx. Memory
and SQLite reclaim abandoned expired records during subsequent store activity;
Redis expires them automatically.
Each record is written with `update` and then given its expiry with
`put(key, value, ttl_ms=...)`, so a custom `mpp.store.AtomicStore` supports this
cleanup by honoring `ttl_ms`. Challenges without an expiry retain durable recovery
records. Existing records keep their original retention.

### Payment request context

Route handlers bind `meta` into their signed challenges:

```python
handler = server.charge(amount="1.00", meta={"account": authenticated_account_id})
```

Derive `authenticated_account_id` from trusted session authentication, not an
unverified request field. Route handlers also bind the HTTP method, path and
query, and the route template that framework decorators report. Configured `_mppx_scope` is preserved in full
under the signed scope’s `custom` key, alongside trusted framework fields.
Custom request objects should expose their HTTP `method`.

Server issuance adds random opaque `_mpp_nonce` metadata; this key is reserved.
Nonces prevent identical challenges across callers even with fixed expirations,
but do not authenticate a presenter who stole the entire credential. Low-level
`Challenge.create()` remains deterministic; custom issuance must provide its own
unique authenticated context. Nonce-free challenges remain valid when their
other bindings match, but Tempo charge accepts only pull (`transaction`)
credentials for them and rejects push (`hash`, Zone) and proof credentials, as
mppx does. Custom issuance that offers those must put a fresh random `_mpp_nonce`
in the challenge's `meta`, or advertise `supported_modes=["pull"]`. A zero-amount
charge takes only a proof credential, so it always needs that nonce. HTTP credentials lacking method scope or using the old custom-scope representation
will be rejected after upgrading. Keep credentials confidential and share an
atomic replay store across workers and replicas.

This release changes HTTP method scope, custom scope representation, and direct
metadata binding as well as nonce issuance. Dict request bodies are now digested
like mppx (`JSON.stringify` key order) instead of with sorted keys; verifiers
still accept the old sorted-key digest, but older verifiers reject new ones. Use an atomic rollout with payment
traffic drained, or pin challenge issuance and all credential retries to the
same version until outstanding challenges expire. Merely switching all replicas
at once can still strand payments already issued by the old version.

`unique_challenges=False` (`Mpp`) disables only nonce issuance; it does **not** make this
release compatible with old verifiers. It cannot disable the new method,
custom-scope, or metadata bindings. Mixing versions can reject already settled
hash payments and cause a client to pay again. Nonce-only staging is useful only
when all other challenge bindings already match; it temporarily retains the
fixed-expiry collision risk. Shared application authentication is still required.
While it is off, Tempo charge accepts only pull credentials, so set its
`supported_modes` to `["pull"]`. Zero-amount Tempo charges accept only proof
credentials, so they can't be paid while it is off: keep `unique_challenges=True`
on any server with zero-amount routes.

Fixed Tempo split memos must not use the MPP attribution format: such a transfer
can otherwise also pay the challenge named by its memo. Omit a split's memo to
let the client bind it to the current challenge, or use an application memo
outside the MPP format. Servers reject this configuration before issuing a
challenge, and clients reject it before signing or broadcasting. Drain or
replace outstanding challenges with fixed MPP memos before upgrading; their
transfers cannot safely authorize the enclosing split charge.

Local fee sponsorship verifies secp256k1, P256 and WebAuthn root signatures
before co-signing. Keychain sponsorship is refused locally: root-account
`eth_call` does not enforce access-key authorization or spending limits, so even
a cryptographically valid access-key signature is insufficient. Keychain and
unsupported signature formats require an independently authorizing hosted sponsor
that enforces those permissions before spending its gas. For locally configured
charge and session routes, pass `fee_payer=False` to offer unsponsored payments.
Local charge sponsorship is opt-in (`fee_payer=True` on the route); configuring
a local sponsor alone does not make every charge route inaccessible to access keys.

Push payments require more than 15 seconds of challenge lifetime before signing
and again immediately before submission. Their signed inclusion deadline leaves
15 seconds for returning the hash credential. This margin reduces expiry races;
applications must still allow enough time for network delays and recovery.

Local sponsored charges atomically bind each payer and challenge to its first
submitted transaction and allow only one pending sponsored charge per payer on
a chain, across currencies. Busy payers wait up to five seconds (bounded by the
new transaction's expiry). A preflight rejection releases its claims without
consuming sponsorship. Submitted transactions keep their challenge binding for
its acceptance window.

Unknown payer claims remain until a receipt or chain-time non-inclusion check
resolves them. Wall-clock expiry alone does not release a claim; a later request
for that payer performs reconciliation. Provision storage for retained records
and apply capacity limits rather than evicting pending payments.

Use an atomic `SponsorBudget(store=...)` backend or a replay store implementing
`mpp.store.AtomicStore` (`update`). The Redis adapter requires permission to
execute its compare-and-swap Lua script (`EVAL`). Admission probes the operation
before creating payment claims or sending transactions; an adapter whose CAS operation is disabled is rejected.
Failed conditional cleanup retains the claim rather than deleting another
request's reservation. Without a configured store these claims are process-local,
so use a shared atomic store across server instances.

### Session sponsorship limits

Sponsored session transactions use rolling 24-hour allowances tracked per sponsor in
two separate buckets so channel opens and closes do not starve top-ups:

- **Top-ups**: five attempts per payer across its channels, 100 attempts across all
  payers, and an aggregate fee allowance of 100 default maximum envelope fees.
- **Channel opens and zero-capture closes**: five attempts per payer across its
  channels, 1,000 attempts across all payers, and an aggregate fee allowance of
  1,000 default maximum envelope fees. Sponsored opens also require a content
  request (bare `POST` and `HEAD` requests are rejected).

After sender-side simulation succeeds, each sponsored open or top-up reserves its
full configured maximum fee for the window before sponsor simulation or broadcast,
even after success, a mined revert, or an uncertain result. Retries of the same
sender-signed transaction reuse the reservation, including concurrent retries on
different instances. Invalid signatures and failed sender-side simulations consume
no allowance. Sponsored top-ups must be signed by the channel payer. For
zero-capture closes, each distinct signed close transaction reserves a slot before
broadcast: rebroadcasting the exact same signed close transaction reuses its
reservation, while signing a fresh close transaction (for example after a mined
revert) consumes a new slot. This is conservative: unused fee allowance is not
refunded. Unsponsored opens and top-ups, and positive-capture server settlement
and close transactions, are unaffected.

```python
from mpp.methods.tempo.session.server import SessionSponsorshipLimit

method = tempo.session(
    account=operator,
    fee_payer=sponsor,
    store=shared_store,
    top_up_sponsorship_limit=SessionSponsorshipLimit(per_payer=10, max_transactions=200),
)
```

Passing `top_up_sponsorship_limit` applies that `SessionSponsorshipLimit` policy
to both buckets (top-ups, and opens/zero-capture closes). Use the same shared
compare-and-set store and policy on every instance using a sponsor; a
`MemoryStore` protects only one process. The policy is operator-owned: route
inputs cannot increase its limits. Reaching a limit rejects the sponsored
transaction before broadcast. Raising the count does not raise the separate fee
allowance; configure `max_total_fee` explicitly when needed. The aggregate cap is a
sponsor-wide availability limit: once exhausted for opens, new challenges omit
`feePayer` and valid self-paid (`0x76`) open transactions remain accepted on
sponsored routes until capacity returns. Co-sponsored zero-capture closes fall back
to unsponsored closes paid by the payee account when the allowance is exhausted,
while same-account closes (`fee_payer=True`) do not use sponsorship quota. A
signed `0x78` sponsorship envelope cannot be automatically converted to a
payer-funded transaction without a new payer signature.
